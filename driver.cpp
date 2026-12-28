#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <fuzzer/FuzzedDataProvider.h>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

#include "driver.h"
#include <bitcoinfuzz/basemodule.h>
#include <bitcoinfuzz/module_registry.h>
#include <bitcoinfuzz/util.h>

namespace bitcoinfuzz {
template <typename T>
void Driver::LogResponse(const std::string &module_name,
                         const T &response) const {
  if (!log_outputs)
    return;
  std::cout << "Module: " << module_name << std::endl;
  std::cout << "Result: " << response << std::endl;
}

template <typename T>
void Driver::VerifyMatchingResponse(std::optional<T> &last_response,
                                    std::string &last_module_name,
                                    const std::string &module_name,
                                    const T &response,
                                    std::string_view failure_message) const {
  if (last_response.has_value() && response != *last_response) {
    std::cout << failure_message << std::endl;
    std::cout << "Module: " << module_name << std::endl;
    std::cout << "Result: " << response << std::endl;
    std::cout << "Module: " << last_module_name << std::endl;
    std::cout << "Result: " << *last_response << std::endl;
    std::abort();
  }

  LogResponse(module_name, response);
  last_response = response;
  last_module_name = module_name;
}

void Driver::LoadModule(std::shared_ptr<BaseModule> module) {
  modules[module->name] = module;
  module_logger.addModule(module->name);
}

void Driver::ScriptTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
    std::optional<std::string> res{module.second->script_parse(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Script parse failed");
  }
}

void Driver::BlockDeserializationTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
    std::optional<std::string> res{module.second->deserialize_block(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Block deserialization failed");
  }
}

void Driver::ScriptEvalTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  std::vector<uint8_t> input_data = provider.ConsumeBytes<uint8_t>(
      provider.ConsumeIntegralInRange<size_t>(0, 1024));

  auto flags = provider.ConsumeIntegral<unsigned int>();

  std::optional<bool> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
#ifdef BTCD
    const bool has_btcd_unsupported_sigop =
        std::ranges::find(input_data, 0xAC) != input_data.end() ||
        std::ranges::find(input_data, 0xAE) != input_data.end() ||
        std::ranges::find(input_data, 0xAF) != input_data.end();
    if (module.first == "Btcd" && has_btcd_unsupported_sigop)
      continue;
#endif
    std::optional<bool> res{
        module.second->script_eval(input_data, flags, /*version=*/0)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Script evaluation failed");
  }
}

void Driver::CoinbaseBip34Target(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  // Keep the height in Bitcoin Core's domain: ContextualCheckBlock passes the
  // chain height as a non-negative int.
  const uint32_t height = provider.ConsumeIntegral<uint32_t>() & 0x7fffffff;
  const std::vector<uint8_t> script_data =
      provider.ConsumeRemainingBytes<uint8_t>();

  std::optional<bool> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
    std::optional<bool> res{module.second->coinbase_bip34(script_data, height)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Coinbase BIP34 check failed");
  }
}

void Driver::VerifyScriptTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  std::vector<uint8_t> script_sig = provider.ConsumeBytes<uint8_t>(
      provider.ConsumeIntegralInRange<size_t>(0, 1024));

  std::vector<uint8_t> script_pubkey = provider.ConsumeBytes<uint8_t>(
      provider.ConsumeIntegralInRange<size_t>(0, 1024));

  std::optional<bool> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
#if defined(BTCD) || defined(GOCOIN)
    // Skip these opcodes only for implementations that disagree with Core's
    // FindAndDelete handling, while continuing to compare all other modules.
    auto opcodes_to_skip = [](unsigned char op) {
      return op >= 0xAC && op <= 0xAF;
    };
    bool has_opcode_mismatch =
        std::ranges::any_of(script_sig, opcodes_to_skip) ||
        std::ranges::any_of(script_pubkey, opcodes_to_skip);
    if (has_opcode_mismatch &&
        (module.first == "Btcd" || module.first == "Gocoin"))
      continue;
#endif
    std::optional<bool> res{
        module.second->verify_script(script_sig, script_pubkey)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Script verification failed");
  }
}

void Driver::DescriptorParseTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  std::string desc{provider.ConsumeRemainingBytesAsString()};
  std::optional<bool> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
    std::optional<bool> res{module.second->descriptor_parse(desc)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Descriptor parse failed for " + desc);
  }
}

void Driver::MiniscriptParseTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  std::string miniscript{provider.ConsumeRemainingBytesAsString()};
  // Skip these cases
  if (strcmp(miniscript.c_str(), "1") == 0 ||
      strcmp(miniscript.c_str(), "0") == 0)
    return;
  std::optional<bool> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
    std::optional<bool> res{module.second->miniscript_parse(miniscript)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Miniscript parse failed for " + miniscript);
  }
}

void Driver::InvoiceDeserializationTarget(
    std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  std::string invoice{provider.ConsumeRemainingBytesAsString()};
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->deserialize_invoice(invoice)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Invoice deserialization failed for " + invoice);
  }
}

void Driver::AddressParseTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  std::string address{provider.ConsumeRemainingBytesAsString()};

  // Two independent comparison chains.
  //
  // Segwit addresses whose version and program size match none of the defined
  // output types -- witness versions 2..16, and version 1 programs that are not
  // 32 bytes -- land in the second chain, tagged "WITNESS_UNKNOWN:v<version>:
  // <program>". Whether to decode such an address at all is a policy call
  // rather than a consensus one (btcd refuses outright, Core hands back a
  // WitnessUnknown destination), so an accept-versus-reject split there is not
  // a bug and belongs in its own chain. What must still agree is the version
  // and program recovered by the modules that do accept -- which is precisely
  // the BIP-350 bech32m boundary, and which the previous blanket "UNK:" skip
  // dropped from the comparison entirely.
  //
  // "UNK:" is still skipped. It is what modules report when they cannot
  // classify a result at all, and it is not reached along a single shared code
  // path: libbitcoin also uses it for legacy addresses carrying a non-mainnet
  // version byte, which the mainnet-pinned modules reject as "INVALID".
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;
  std::optional<std::string> last_witness_unknown{std::nullopt};
  std::string last_witness_unknown_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->address_parse(address)};
    if (!res.has_value() || res->starts_with("UNK:"))
      continue;

    const bool witness_unknown{res->starts_with("WITNESS_UNKNOWN:")};
    std::optional<std::string> &last{witness_unknown ? last_witness_unknown
                                                     : last_response};
    std::string &last_name{witness_unknown ? last_witness_unknown_module_name
                                           : last_module_name};

    LogResponse(module.first, *res);

    if (last.has_value()) {
      if (*res != *last) {
        std::cout << "Input address: " << address << "\n";
        std::cout << "MISMATCH DETECTED between " << last_name << " and "
                  << module.first << "!"
                  << "\n";
        std::cout << "  " << last_name << ": " << *last << "\n";
        std::cout << "  " << module.first << ": " << *res << std::endl;
        std::abort();
      }
    }
    last = *res;
    last_name = module.first;
  }
}

// Modules return std::nullopt for PSBTs of the other version, so each target
// only compares the implementations that actually parsed its version.
void Driver::PSBTv0ParseTarget(std::span<const uint8_t> buffer) const {
  PSBTParseCompare(buffer, &BaseModule::psbt_v0_parse);
}

void Driver::PSBTv2ParseTarget(std::span<const uint8_t> buffer) const {
  PSBTParseCompare(buffer, &BaseModule::psbt_v2_parse);
}

void Driver::PSBTParseCompare(std::span<const uint8_t> buffer,
                              PSBTParseFn parse) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{((*module.second).*parse)(buffer)};
    if (!res.has_value())
      continue;

    // Treat malformed parses consistently across modules. For this target, an
    // empty result or a zero-input/zero-output transaction is not a meaningful
    // successful parse and should not participate in differential comparison.
    if (res->empty() || res->find("inputs=0") != std::string::npos ||
        res->find("outputs=0") != std::string::npos)
      continue;

    LogResponse(module.first, *res);

    if (last_response.has_value()) {
      if (*res != *last_response) {
        std::cout << "Input PSBT (truncated): ";
        for (size_t i = 0; i < std::min(size_t(32), buffer.size()); ++i)
          printf("%02x", buffer[i]);
        if (buffer.size() > 32)
          std::cout << "...";
        std::cout << " (" << buffer.size() << " bytes)\n";

        std::cout << "MISMATCH DETECTED between " << last_module_name << " and "
                  << module.first << "!"
                  << "\n";

        // Find and highlight the differences
        std::string last = *last_response;
        std::string current = *res;

        // Print the full outputs only if they're reasonably sized
        if (last.size() < 1000 && current.size() < 1000) {
          std::cout << "  " << last_module_name << ": " << last << "\n";
          std::cout << "  " << module.first << ": " << current << "\n";
        } else {
          // Find first differing position
          size_t pos = 0;
          while (pos < last.size() && pos < current.size() &&
                 last[pos] == current[pos])
            pos++;

          // Print context around the difference
          size_t context = 20;
          size_t start = (pos > context) ? pos - context : 0;

          std::cout << "  Difference at position " << pos << "\n";
          std::cout << "  " << last_module_name << " (excerpt): ..."
                    << last.substr(start, context * 2) << "...\n";
          std::cout << "  " << module.first << " (excerpt): ..."
                    << current.substr(start, context * 2) << "...\n";
        }
        std::abort();
      }
    }
    last_response = *res;
    last_module_name = module.first;
  }
}

void Driver::AddrV2Target(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
    std::optional<std::string> res{module.second->addrv2_parse(buffer)};
    if (!res.has_value())
      continue;

    LogResponse(module.first, *res);

    if (last_response.has_value()) {
      if (*res != *last_response) {
#ifdef BTCD
        // Skip mismatches involving btcd when i2p or cjdns addresses are
        // present (btcd always skips i2p and cjdns)
        bool involves_btcd =
            (module.first == "Btcd" || last_module_name == "Btcd");
        bool has_i2p_or_cjdns =
            (res->find("i2p") != std::string::npos ||
             res->find("cjdns") != std::string::npos ||
             last_response->find("i2p") != std::string::npos ||
             last_response->find("cjdns") != std::string::npos);
        if (involves_btcd && has_i2p_or_cjdns) {
          // Btcd drops i2p/cjdns entries, so don't make it the baseline: the
          // modules on either side of it must still be compared.
          if (module.first != "Btcd") {
            last_response = *res;
            last_module_name = module.first;
          }
          continue;
        }
#endif
        std::cout << "Addrv2 parse failed" << std::endl;
        std::cout << "Module: " << module.first << std::endl;
        std::cout << "Result: " << *res << std::endl;
        std::cout << "Module: " << last_module_name << std::endl;
        std::cout << "Result: " << *last_response << std::endl;
        std::abort();
      }
    }
#ifdef BTCD
    // Same rule when btcd matches: if it became the baseline, the next
    // module's i2p/cjdns mismatches with the module before btcd would be
    // skipped against btcd instead of compared.
    if (module.first == "Btcd" && last_response.has_value())
      continue;
#endif
    last_response = *res;
    last_module_name = module.first;
  }
}

void Driver::Bolt12InvoiceDeserializationTarget(
    std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  std::string invoice{provider.ConsumeRemainingBytesAsString()};
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->deserialize_bolt12_invoice(invoice)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "BOLT12 invoice deserialization failed for " +
                               invoice);
  }
}

void Driver::OfferDeserializationTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  std::string offer{provider.ConsumeRemainingBytesAsString()};
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->deserialize_offer(offer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Offer deserialization failed for " + offer);
  }
}

void Driver::CompactBlocksTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->cmpctblocks_parse(buffer)};
    if (!res.has_value())
      continue;

    LogResponse(module.first, *res);
    const std::string comparable_response{res->starts_with("ERR:") ? "ERR"
                                                                   : *res};

    if (last_response.has_value()) {
      if (comparable_response != *last_response) {
        if (!buffer.empty()) {
          for (size_t i = 0; i < std::min(size_t(32), buffer.size()); ++i)
            printf("%02x", buffer[i]);
          if (buffer.size() > 32)
            std::cout << "...";
        }

        std::cout << " (" << buffer.size() << "bytes)\n";
        std::cout << "MISMATCH DETECTED between " << last_module_name << " and "
                  << module.first << "!"
                  << "\n";
        std::cout << "  " << last_module_name << ": " << *last_response << "\n";
        std::cout << "  " << module.first << ": " << comparable_response
                  << "\n";
        std::abort();
      }
    }
    last_response = comparable_response;
    last_module_name = module.first;
  }
}

void Driver::ParseP2PMessageTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->parse_p2p_message(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "P2P message parsing failed");
  }
}

void Driver::TransactionEvalTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->transaction_eval(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Transaction evaluation failed");
  }
}

void Driver::KernelBlockTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->kernel_block(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(
        last_response, last_module_name, module.first, *res,
        "Block parsing from libbitcoinkernel binding failed:");
  }
}

void Driver::KernelTransactionTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->kernel_transaction(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(
        last_response, last_module_name, module.first, *res,
        "Transaction parsing from libbitcoinkernel binding failed:");
  }
}

void Driver::KernelBlockCheckTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->kernel_block_check(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(
        last_response, last_module_name, module.first, *res,
        "Block validation from libbitcoinkernel binding failed:");
  }
}

void Driver::KernelTransactionCheckTarget(
    std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->kernel_transaction_check(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Kernel transaction check failed:");
  }
}

void Driver::ParseLightningP2pMessageTarget(
    std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->parse_p2p_lightning_message(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Lightning P2P message parsing failed");
  }
}
void Driver::Bip32MasterKeygenTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->bip32_master_keygen(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "BIP32 master keygen failed");
  }
}

void Driver::PrivateToPublicKeyTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  if (buffer.size() < 32)
    return;

  std::vector<uint8_t> privkey_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->private_to_public_key(privkey_buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "PrivateToPublicKey Target failed");
  }
}

void Driver::PubkeyParseTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

#ifdef RUST_K256
  // Known SEC1 encoding-policy splits, skipped for K256 only to keep the
  // differential meaningful: its sec1 layer has no hybrid tag (rejects
  // 0x06/0x07 where libsecp256k1 and decred's secp256k1 accept them) and
  // additionally accepts the compact point encoding (0x05) everyone else
  // rejects.
  const bool is_hybrid =
      buffer.size() == 65 && (buffer[0] == 0x06 || buffer[0] == 0x07);
  const bool is_compact = buffer.size() == 33 && buffer[0] == 0x05;
#endif

  for (auto &module : modules) {
#ifdef RUST_K256
    if (module.first == "K256" && (is_hybrid || is_compact))
      continue;
#endif
    std::optional<std::string> res{module.second->pubkey_parse(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Public key parse failed");
  }
}

void Driver::SignCompactTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  if (buffer.size() < 64)
    return;

  std::vector<uint8_t> privkey_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> hash_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->sign_compact(privkey_buffer, hash_buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "SignCompact Target failed");
  }
}

void Driver::SignDerTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  if (buffer.size() < 64)
    return;

  std::vector<uint8_t> privkey_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> hash_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->sign_der(privkey_buffer, hash_buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "SignDer Target failed");
  }
}

void Driver::SignVerifyTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  if (buffer.size() < 72)
    return;

  std::vector<uint8_t> privkey_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> hash_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> sign_buffer = provider.ConsumeRemainingBytes<uint8_t>();
  std::optional<bool> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<bool> res{
        module.second->sign_verify(privkey_buffer, hash_buffer, sign_buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "SignVerify Target failed");
  }
}

void Driver::ECDHTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  if (buffer.size() < 65)
    return;

  std::vector<uint8_t> privkey_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> pubkey_buffer = provider.ConsumeBytes<uint8_t>(33);
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->ecdh(privkey_buffer, pubkey_buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "ECDH Target failed");
  }
}

void Driver::SignSchnorrTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  if (buffer.size() < 96)
    return;

  std::vector<uint8_t> privkey_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> hash_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> aux_buffer = provider.ConsumeBytes<uint8_t>(32);
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->sign_schnorr(privkey_buffer, hash_buffer, aux_buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "SignSchnorr Target failed");
  }
}

void Driver::Bip32DeserializeExtendedKeyTarget(
    std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->bip32_deserialize_extended_key(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "BIP32 deserialize extended key failed");
  }
}

void Driver::DecodeEllswiftTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  if (buffer.size() != 64)
    return;

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->decode_ellswift(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "DecodeEllswiftTarget Target failed");
  }
}

void Driver::EllswiftRoundTripXTarget(std::span<const uint8_t> buffer) const {
  if (buffer.size() != 32)
    return;

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->roundtrip_ellswift(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "EllswiftRoundTripXTarget failed");
  }
}

void Driver::SchnorrVerifyTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  if (buffer.size() != 128)
    return;

  std::vector<uint8_t> privkey = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> hash = provider.ConsumeBytes<uint8_t>(32);
  std::vector<uint8_t> sign = provider.ConsumeBytes<uint8_t>(64);
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->schnorr_verify(privkey, hash, sign)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "SchnorrVerifyTarget failed");
  }
}

void Driver::DecodeOnionTarget(std::span<const uint8_t> buffer) const {
  // A payment onion is 1366 bytes, after the 32-byte node key.
  if (buffer.size() < 32 + 1366)
    return;

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->decode_onion(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Onion decoding failed");
  }
}

void Driver::ShachainTarget(std::span<const uint8_t> buffer) const {
  // Keep the whole ops up to the first unknown tag or truncated payload.
  size_t end = 0;
  while (end < buffer.size()) {
    size_t payload_size;
    if (buffer[end] == SHACHAIN_INSERT)
      payload_size = SHACHAIN_SECRET_SIZE;
    else if (buffer[end] == SHACHAIN_LOOKUP)
      payload_size = SHACHAIN_INDEX_SIZE;
    else if (buffer[end] == SHACHAIN_RESTORE)
      payload_size = 0;
    else if (buffer[end] == SHACHAIN_GENERATE)
      payload_size = SHACHAIN_SECRET_SIZE + SHACHAIN_INDEX_SIZE;
    else
      break;
    if (buffer.size() - end - 1 < payload_size)
      break;
    end += 1 + payload_size;
  }
  if (end == 0)
    return;
  const std::span<const uint8_t> ops{buffer.first(end)};

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->shachain(ops)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Shachain failed");
  }
}

void Driver::StumpModifyAddTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  std::vector<std::vector<uint8_t>> add_hashes;
  while (true) {
    auto hash = provider.ConsumeBytes<uint8_t>(32);
    if (hash.size() < 32) {
      break;
    }
    // Skip all-zero hashes because Utreexod's dynamic accumulator
    // implementation treats them as a special case (empty tree), but other
    // implementations may handle that differently.
    if (std::all_of(hash.begin(), hash.end(),
                    [](uint8_t byte) { return byte == 0; })) {
      continue;
    }
    add_hashes.push_back(std::move(hash));
  }

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->stump_modify_add(add_hashes)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "StumpModifyAddTarget failed");
  }
}

void Driver::MerkleRootComputeTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  std::vector<std::vector<uint8_t>> hashes;
  while (true) {
    auto hash = provider.ConsumeBytes<uint8_t>(32);
    if (hash.size() < 32) {
      break;
    }
    hashes.push_back(std::move(hash));
  }

  // Skip empty lists: the empty-tree result differs by design across
  // implementations (Bitcoin Core returns the zero hash, rust-bitcoin
  // returns None, gocoin's CalcMerkle would index out of range). An empty
  // transaction list is consensus-invalid anyway, so there is no
  // interesting differential to compare here.
  if (hashes.empty())
    return;

  // Each module response is either the sentinel "REJECTED" (the library
  // refuses to compute a root for this list, e.g. rust-bitcoin rejects
  // CVE-2012-2459-mutated lists) or "<root_hex>;mutated=<0|1>". Roots are
  // compared across all modules that produce one, while the mutation
  // *detection* is compared across every responding module: a module that
  // reports "mutated=1" and a module that answers "REJECTED" agree.
  std::optional<std::string> last_root{std::nullopt};
  std::string last_root_module;
  std::optional<bool> last_detected{std::nullopt};
  std::string last_detected_module;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->merkle_root_compute(hashes)};
    if (!res.has_value())
      continue;

    std::optional<std::string> root{std::nullopt};
    bool detected{false};
    if (*res == "REJECTED") {
      detected = true;
    } else {
      const auto sep{res->rfind(";mutated=")};
      // A non-sentinel response must carry the mutation flag; anything else
      // is a bug in the module wrapper itself.
      if (sep == std::string::npos)
        std::abort();
      const std::string flag{res->substr(sep + 9)};
      if (flag != "0" && flag != "1")
        std::abort();
      root = res->substr(0, sep);
      detected = flag == "1";
    }

    if (root.has_value()) {
      VerifyMatchingResponse(last_root, last_root_module, module.first, *root,
                             "Merkle root computation failed");
    }
    VerifyMatchingResponse(last_detected, last_detected_module, module.first,
                           detected, "Merkle mutation detection failed");
  }
}

void Driver::PartialMerkleTreeTarget(std::span<const uint8_t> buffer) const {
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->partial_merkle_tree(buffer)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Partial merkle tree extraction failed");
  }
}

// Returns false when the script has a truncated data push (the only parse
// failure mode of a script). Sighash preimage construction differs across
// libraries in how the unparseable tail is treated for legacy scripts
// (Bitcoin Core's serializer emits the truncated push's opcode/length header
// bytes, gocoin drops them, btcd's exported API rejects the script), which
// is a separate known divergence class; gating it here keeps the target
// focused on the comparable, parseable-script space.
static bool ScriptParsesCleanly(std::span<const uint8_t> script) {
  size_t i = 0;
  while (i < script.size()) {
    const uint8_t op = script[i++];
    size_t push_len = 0;
    if (op < 0x4c) {
      push_len = op;
    } else if (op == 0x4c) {
      if (script.size() - i < 1)
        return false;
      push_len = script[i];
      i += 1;
    } else if (op == 0x4d) {
      if (script.size() - i < 2)
        return false;
      push_len = static_cast<size_t>(script[i]) |
                 (static_cast<size_t>(script[i + 1]) << 8);
      i += 2;
    } else if (op == 0x4e) {
      if (script.size() - i < 4)
        return false;
      push_len = static_cast<size_t>(script[i]) |
                 (static_cast<size_t>(script[i + 1]) << 8) |
                 (static_cast<size_t>(script[i + 2]) << 16) |
                 (static_cast<size_t>(script[i + 3]) << 24);
      i += 4;
    } else {
      continue; // non-push opcode
    }
    if (push_len > script.size() - i)
      return false;
    i += push_len;
  }
  return true;
}

void Driver::SighashComputeTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  SighashComputeInput input;
  // Integrals are consumed from the tail of the buffer, byte chunks from the
  // front; keep this order fixed so the input layout is stable.
  input.sighash_type = provider.ConsumeIntegral<uint32_t>();
  input.amount = provider.ConsumeIntegral<uint64_t>();
  input.input_index = provider.ConsumeIntegral<uint32_t>();
  input.n_codesep = provider.ConsumeIntegral<uint32_t>();
  const bool embed_sig = provider.ConsumeBool();
  const uint32_t embed_pos = provider.ConsumeIntegral<uint32_t>();
  input.is_segwit_v0 = provider.ConsumeBool();
  input.script = provider.ConsumeBytes<uint8_t>(
      provider.ConsumeIntegralInRange<size_t>(0, 4096));
  input.sig_to_delete = provider.ConsumeBytes<uint8_t>(
      provider.ConsumeIntegralInRange<size_t>(0, 100));
  input.tx_bytes = provider.ConsumeRemainingBytes<uint8_t>();

  // The legacy FindAndDelete path only triggers when the script actually
  // contains a push of the signature being checked, which never happens by
  // chance on random bytes. Deliberately splice a canonical push of
  // sig_to_delete into the script so that code path is exercised. This is
  // pure input construction: every module receives the same final script and
  // still runs its own deletion logic.
  if (embed_sig && !input.sig_to_delete.empty()) {
    std::vector<uint8_t> push;
    const size_t sig_size = input.sig_to_delete.size();
    if (sig_size < 0x4c) {
      push.push_back(static_cast<uint8_t>(sig_size));
    } else {
      // OP_PUSHDATA1 (sig_size is capped at 100 by construction)
      push.push_back(0x4c);
      push.push_back(static_cast<uint8_t>(sig_size));
    }
    push.insert(push.end(), input.sig_to_delete.begin(),
                input.sig_to_delete.end());
    const size_t pos =
        std::min(static_cast<size_t>(embed_pos), input.script.size());
    input.script.insert(input.script.begin() + pos, push.begin(), push.end());
  }

  // Legacy only: skip scripts with a truncated push (see ScriptParsesCleanly).
  // The segwit v0 preimage commits to the script bytes verbatim, so it needs
  // no such gate.
  if (!input.is_segwit_v0 && !ScriptParsesCleanly(input.script))
    return;

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->sighash_compute(input)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Sighash computation failed");
  }
}

void Driver::Bip32DeriveFromPathTarget(std::span<const uint8_t> buffer) const {
  // The whole buffer is the derivation path; modules parse it themselves.
  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->bip32_derive_from_path(buffer)};
    if (!res.has_value())
      continue;
    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "BIP32 derive from path failed");
  }
}

void Driver::Musig2KeyAggTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  // Number of signers to aggregate (MuSig2 requires at least one key).
  size_t num_keys = provider.ConsumeIntegralInRange<size_t>(1, 100);

  // Concatenated 32-byte private keys, one per signer. Each module derives the
  // corresponding public key and aggregates. Feeding scalars (rather than raw
  // pubkeys) keeps ~100% of inputs valid, so the fuzzer spends its budget in
  // the BIP-327 aggregation logic instead of failing pubkey parsing.
  std::vector<uint8_t> seckeys = provider.ConsumeBytes<uint8_t>(num_keys * 32);
  if (seckeys.size() != num_keys * 32)
    return; // Not enough data for the requested number of keys.

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    // nullopt: an input scalar was invalid (rare, symmetric) -> skip.
    // "AGG_FAIL": aggregation itself was rejected -> compared, so an
    // accept-vs-reject disagreement between modules aborts the fuzz worker.
    std::optional<std::string> res{module.second->musig2_key_agg(seckeys)};
    if (!res.has_value())
      continue;
    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "MuSig2 Key Aggregation failed");
  }
}

void Driver::Musig2SignSessionTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  const size_t num_keys = provider.ConsumeIntegralInRange<size_t>(1, 6);

  Musig2SignSessionInput input;
  input.seckeys = provider.ConsumeBytes<uint8_t>(num_keys * 32);
  input.msg32 = provider.ConsumeBytes<uint8_t>(32);
  input.nonce_seeds = provider.ConsumeBytes<uint8_t>(num_keys * 32);
  if (input.seckeys.size() != num_keys * 32 || input.msg32.size() != 32 ||
      input.nonce_seeds.size() != num_keys * 32) {
    return;
  }

  input.use_extra_input = provider.ConsumeBool();
  if (input.use_extra_input) {
    input.extra_input = provider.ConsumeBytes<uint8_t>(32);
    if (input.extra_input.size() != 32)
      return;
  }

  // Chained tweaks in fuzzer-chosen type and order.
  const size_t num_tweaks = provider.ConsumeIntegralInRange<size_t>(0, 4);
  for (size_t i = 0; i < num_tweaks; ++i) {
    Musig2Tweak tweak;
    tweak.is_xonly = provider.ConsumeBool();
    const std::vector<uint8_t> tweak_bytes = provider.ConsumeBytes<uint8_t>(32);
    if (tweak_bytes.size() != 32)
      return;
    std::copy(tweak_bytes.begin(), tweak_bytes.end(), tweak.tweak.begin());
    input.tweaks.push_back(tweak);
  }

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->musig2_sign_session(input)};
    if (!res.has_value())
      continue;
    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "MuSig2 signing session failed");
  }
}

void Driver::Aes256CbcTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());
  // key(32) + iv(16) + pad flag(1) + at least one data byte. Empty data is
  // excluded because Bitcoin Core's CBC routines reject it while other
  // implementations accept it, which is not an interesting difference.
  if (buffer.size() < 50)
    return;

  std::vector<uint8_t> key = ConsumeFixedLengthByteVector(provider, 32);
  std::vector<uint8_t> iv = ConsumeFixedLengthByteVector(provider, 16);
  const bool pad = provider.ConsumeBool();
  std::vector<uint8_t> data = provider.ConsumeRemainingBytes<uint8_t>();
  if (data.empty())
    return;

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->aes256_cbc(key, iv, pad, data)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "AES256-CBC Target failed");
  }
}

void Driver::SilentPaymentsCreateOutputsTarget(
    std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  // BIP-352 requires at least one eligible input and one recipient. The upper
  // bounds keep a single execution cheap; the recipient group limit (2323) is
  // far out of reach for a fuzzer anyway.
  const size_t num_inputs = provider.ConsumeIntegralInRange<size_t>(1, 8);
  const size_t num_recipients = provider.ConsumeIntegralInRange<size_t>(1, 8);
  // Recipients draw their scan key from a smaller pool so that several of them
  // share one scan key. Sharing is what makes a recipient "group" in BIP-352,
  // and groups are where the k counter is incremented per output.
  const size_t num_scan_keys =
      provider.ConsumeIntegralInRange<size_t>(1, num_recipients);
  // Labels come from a small pool rather than one per recipient: support is
  // thin and inconsistent across implementations, and the interesting shapes
  // are a label reused by several recipients and a labeled address sharing a
  // group with an unlabeled one. An empty pool leaves every recipient
  // unlabeled, which keeps the modules that have no label API in the
  // comparison for those inputs.
  const size_t num_labels = provider.ConsumeIntegralInRange<size_t>(0, 3);

  SilentPaymentsCreateOutputsInput input;

  const std::vector<uint8_t> outpoint = provider.ConsumeBytes<uint8_t>(36);
  if (outpoint.size() != 36)
    return;
  std::copy(outpoint.begin(), outpoint.end(), input.outpoint_smallest.begin());

  input.input_seckeys = provider.ConsumeBytes<uint8_t>(num_inputs * 32);
  if (input.input_seckeys.size() != num_inputs * 32)
    return;
  for (size_t i = 0; i < num_inputs; ++i) {
    input.input_is_taproot.push_back(provider.ConsumeBool() ? 1 : 0);
  }

  const std::vector<uint8_t> scan_key_pool =
      provider.ConsumeBytes<uint8_t>(num_scan_keys * 32);
  if (scan_key_pool.size() != num_scan_keys * 32)
    return;

  std::vector<uint32_t> label_pool;
  label_pool.reserve(num_labels);
  for (size_t i = 0; i < num_labels; ++i) {
    label_pool.push_back(provider.ConsumeIntegral<uint32_t>());
  }

  input.scan_seckeys.reserve(num_recipients * 32);
  input.spend_seckeys = provider.ConsumeBytes<uint8_t>(num_recipients * 32);
  if (input.spend_seckeys.size() != num_recipients * 32)
    return;
  for (size_t i = 0; i < num_recipients; ++i) {
    const size_t scan_key_index =
        provider.ConsumeIntegralInRange<size_t>(0, num_scan_keys - 1);
    const auto begin = scan_key_pool.begin() + (scan_key_index * 32);
    input.scan_seckeys.insert(input.scan_seckeys.end(), begin, begin + 32);

    const bool is_labeled = !label_pool.empty() && provider.ConsumeBool();
    input.recipient_is_labeled.push_back(is_labeled ? 1 : 0);
    input.recipient_labels.push_back(
        is_labeled ? label_pool[provider.ConsumeIntegralInRange<size_t>(
                         0, num_labels - 1)]
                   : 0);
  }

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    // Rejections are reported as sentinels ("INVALID_SECKEY", "CREATE_FAIL")
    // rather than as nullopt, so they are compared like any other response and
    // an accept-vs-reject disagreement between modules aborts the fuzz worker.
    // nullopt is left for modules that do not implement the target at all.
    std::optional<std::string> res{
        module.second->silentpayments_create_outputs(input)};
    if (!res.has_value())
      continue;
    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Silent Payments output creation failed");
  }
}

namespace {
std::optional<std::vector<std::array<uint8_t, 32>>>
DecodeXOnlyHexOutputs(std::string_view hex, size_t expected_count) {
  if (hex.size() != expected_count * 64)
    return std::nullopt;

  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9')
      return c - '0';
    if (c >= 'a' && c <= 'f')
      return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
      return c - 'A' + 10;
    return -1;
  };

  std::vector<std::array<uint8_t, 32>> out;
  out.reserve(expected_count);
  for (size_t i = 0; i < expected_count; ++i) {
    std::array<uint8_t, 32> key{};
    for (size_t b = 0; b < 32; ++b) {
      const int hi = nibble(hex[i * 64 + b * 2]);
      const int lo = nibble(hex[i * 64 + b * 2 + 1]);
      if (hi < 0 || lo < 0)
        return std::nullopt;
      key[b] = static_cast<uint8_t>((hi << 4) | lo);
    }
    out.push_back(key);
  }
  return out;
}
} // namespace

void Driver::SilentPaymentsScanOutputsTarget(
    std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  constexpr size_t MAX_TX_OUTPUTS = 24;
  const size_t num_inputs = provider.ConsumeIntegralInRange<size_t>(1, 8);

  SilentPaymentsScanOutputsInput input;
  input.input_outpoints.reserve(num_inputs);
  for (size_t i = 0; i < num_inputs; ++i) {
    const std::vector<uint8_t> op = provider.ConsumeBytes<uint8_t>(36);
    if (op.size() != 36)
      return;
    std::array<uint8_t, 36> outpoint{};
    std::copy(op.begin(), op.end(), outpoint.begin());
    // Ensure distinct outpoints so map-keyed APIs (Bitcoin Core's coins map)
    // accept every input without colliding on duplicate outpoints.
    while (std::find(input.input_outpoints.begin(), input.input_outpoints.end(),
                     outpoint) != input.input_outpoints.end()) {
      for (size_t b = 36; b > 0; --b) {
        if (++outpoint[b - 1] != 0)
          break;
      }
    }
    input.input_outpoints.push_back(outpoint);
  }
  input.outpoint_smallest = *std::min_element(input.input_outpoints.begin(),
                                              input.input_outpoints.end());

  input.input_seckeys = provider.ConsumeBytes<uint8_t>(num_inputs * 32);
  if (input.input_seckeys.size() != num_inputs * 32)
    return;
  input.input_is_taproot.reserve(num_inputs);
  for (size_t i = 0; i < num_inputs; ++i) {
    input.input_is_taproot.push_back(provider.ConsumeBool() ? 1 : 0);
  }
  // Occasionally duplicate input 0's secret key with opposite taproot parity
  // into input 1 so zero-sum (num_inputs == 2) and intermediate-zero-sum
  // (num_inputs >= 3) input key sums are reachable during fuzzing.
  if (num_inputs >= 2 && provider.ConsumeIntegralInRange<uint8_t>(0, 15) == 0) {
    std::copy_n(input.input_seckeys.begin(), 32,
                input.input_seckeys.begin() + 32);
    input.input_is_taproot[1] = input.input_is_taproot[0] ? 0 : 1;
  }

  const std::vector<uint8_t> scan_sk = provider.ConsumeBytes<uint8_t>(32);
  const std::vector<uint8_t> spend_sk = provider.ConsumeBytes<uint8_t>(32);
  if (scan_sk.size() != 32 || spend_sk.size() != 32)
    return;
  std::copy(scan_sk.begin(), scan_sk.end(), input.scan_seckey.begin());
  std::copy(spend_sk.begin(), spend_sk.end(), input.spend_seckey.begin());

  input.labels_enabled = provider.ConsumeBool();
  if (input.labels_enabled) {
    const size_t num_extra = provider.ConsumeIntegralInRange<size_t>(0, 3);
    for (size_t i = 0; i < num_extra; ++i) {
      uint32_t m = provider.ConsumeIntegralInRange<uint32_t>(
          1, std::numeric_limits<uint32_t>::max());
      if (std::find(input.extra_labels.begin(), input.extra_labels.end(), m) ==
          input.extra_labels.end()) {
        input.extra_labels.push_back(m);
      }
    }
  }
  // Optional unregistered label that a sender batch may target so scanners are
  // tested against labeled outputs not present in their label cache.
  uint32_t unregistered_label = provider.ConsumeIntegralInRange<uint32_t>(
      1, std::numeric_limits<uint32_t>::max());
  while (std::find(input.extra_labels.begin(), input.extra_labels.end(),
                   unregistered_label) != input.extra_labels.end()) {
    unregistered_label =
        unregistered_label == std::numeric_limits<uint32_t>::max()
            ? 1
            : unregistered_label + 1;
  }

  // Synthesize realistic SP outputs via a loaded module's sender API (without
  // embedding any EC math in the driver), then hand the exact same concrete
  // tx_outputs bytes to every scanning module. The sender is the first module,
  // by name, that returns decodable outputs, and how many it returns decides
  // how the rest of the input is consumed. The same input therefore decodes to
  // a different transaction under a different MODULES set, so a crash or corpus
  // only replays as found with the module set it was produced with.
  auto synthesize_batch = [&](const SilentPaymentsCreateOutputsInput &batch)
      -> std::vector<std::array<uint8_t, 32>> {
    const size_t n_rec = batch.scan_seckeys.size() / 32;
    for (const auto &module : modules) {
      std::optional<std::string> res =
          module.second->silentpayments_create_outputs(batch);
      if (!res.has_value())
        continue;
      auto decoded = DecodeXOnlyHexOutputs(*res, n_rec);
      if (decoded.has_value())
        return *decoded;
    }
    return {};
  };

  // Running 0..3 independent sender batches with the same scan key deliberately
  // produces: zero-SP-output txs (0 batches), sequential k (1 batch), and
  // repeated-k outputs (2..3 batches: e.g. labeled + unlabeled at the same k,
  // two labels at the same k, or colliding k across outputs).
  const size_t num_batches = provider.ConsumeIntegralInRange<size_t>(0, 3);
  for (size_t b = 0;
       b < num_batches && input.tx_outputs.size() < MAX_TX_OUTPUTS; ++b) {
    const size_t batch_size = provider.ConsumeIntegralInRange<size_t>(1, 6);
    SilentPaymentsCreateOutputsInput batch;
    batch.outpoint_smallest = input.outpoint_smallest;
    batch.input_seckeys = input.input_seckeys;
    batch.input_is_taproot = input.input_is_taproot;
    batch.scan_seckeys.reserve(batch_size * 32);
    batch.spend_seckeys.reserve(batch_size * 32);
    batch.recipient_is_labeled.reserve(batch_size);
    batch.recipient_labels.reserve(batch_size);

    for (size_t r = 0; r < batch_size; ++r) {
      batch.scan_seckeys.insert(batch.scan_seckeys.end(),
                                input.scan_seckey.begin(),
                                input.scan_seckey.end());
      batch.spend_seckeys.insert(batch.spend_seckeys.end(),
                                 input.spend_seckey.begin(),
                                 input.spend_seckey.end());
      // Mode: 0 = unlabeled, 1 = change label (m=0), 2 = registered extra label
      // (unregistered if there are none), 3 = unregistered label.
      const uint8_t label_mode = provider.ConsumeIntegralInRange<uint8_t>(0, 3);
      if (label_mode == 0) {
        batch.recipient_is_labeled.push_back(0);
        batch.recipient_labels.push_back(0);
      } else if (label_mode == 1) {
        batch.recipient_is_labeled.push_back(1);
        batch.recipient_labels.push_back(0);
      } else if (label_mode == 2 && !input.extra_labels.empty()) {
        batch.recipient_is_labeled.push_back(1);
        const size_t idx = provider.ConsumeIntegralInRange<size_t>(
            0, input.extra_labels.size() - 1);
        batch.recipient_labels.push_back(input.extra_labels[idx]);
      } else {
        batch.recipient_is_labeled.push_back(1);
        batch.recipient_labels.push_back(unregistered_label);
      }
    }

    auto outputs = synthesize_batch(batch);
    for (const auto &out_key : outputs) {
      if (input.tx_outputs.size() >= MAX_TX_OUTPUTS)
        break;
      // Action: 0..5 = keep, 6 = drop (creates a k-gap), 7 = duplicate.
      const uint8_t action = provider.ConsumeIntegralInRange<uint8_t>(0, 7);
      if (action == 6) {
        continue;
      }
      input.tx_outputs.push_back(out_key);
      if (action == 7 && input.tx_outputs.size() < MAX_TX_OUTPUTS) {
        input.tx_outputs.push_back(out_key);
      }
    }
  }

  // Add 0..12 raw 32-byte outputs (naturally mixing valid noise P2TR keys with
  // malformed/off-curve x-only keys), guaranteeing at least 1 output total and
  // allowing tx_outputs to cross libsecp256k1's LABEL_BATCH_SIZE = 8.
  const size_t remaining_cap = MAX_TX_OUTPUTS - input.tx_outputs.size();
  const size_t min_noise = input.tx_outputs.empty() ? 1 : 0;
  const size_t max_noise = std::min<size_t>(remaining_cap, 12);
  const size_t num_noise =
      provider.ConsumeIntegralInRange<size_t>(min_noise, max_noise);
  for (size_t i = 0; i < num_noise; ++i) {
    const std::vector<uint8_t> raw = provider.ConsumeBytes<uint8_t>(32);
    if (raw.size() != 32)
      break;
    std::array<uint8_t, 32> key{};
    std::copy(raw.begin(), raw.end(), key.begin());
    input.tx_outputs.push_back(key);
  }
  if (input.tx_outputs.empty())
    return;

  // Optionally shuffle tx_outputs so labeled-before-unlabeled and batch
  // boundary interactions are thoroughly explored.
  if (input.tx_outputs.size() > 1 && provider.ConsumeBool()) {
    for (size_t i = input.tx_outputs.size() - 1; i > 0; --i) {
      const size_t j = provider.ConsumeIntegralInRange<size_t>(0, i);
      std::swap(input.tx_outputs[i], input.tx_outputs[j]);
    }
  }

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;
  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->silentpayments_scan_outputs(input)};
    if (!res.has_value())
      continue;
    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "Silent Payments output scanning failed");
  }
}

namespace {
// Number of 5-bit groups in the data part of a segwit address: one group for
// the witness version, plus the zero-padded regrouping of the program.
size_t Bech32DataLength(size_t program_len) {
  return 1 + (program_len * 8 + 4) / 5;
}

std::string HexString(std::span<const uint8_t> bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const uint8_t b : bytes) {
    out.push_back(kDigits[b >> 4]);
    out.push_back(kDigits[b & 0x0f]);
  }
  return out;
}
} // namespace

void Driver::Bech32ConvertBitsTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  Bech32ConvertBitsInput input;
  // 5->8 is the decode direction (unpacking base32 groups into bytes), 8->5
  // the encode direction.
  const bool unpack{provider.ConsumeBool()};
  input.from_bits = unpack ? 5 : 8;
  input.to_bits = unpack ? 8 : 5;
  input.pad = provider.ConsumeBool();
  input.data = provider.ConsumeRemainingBytes<uint8_t>();
  // 5-bit groups are masked to their range. A group above 31 is outside the
  // contract of every implementation here, and they diverge on it by design
  // rather than by accident: Core folds the excess bits into the accumulator
  // (and documents that callers must range-check), btcd drops them. Feeding
  // such groups in would only ever report that known split, so the budget goes
  // to the in-contract rules instead: incomplete trailing groups, non-zero
  // padding bits, and padding on versus off.
  if (input.from_bits == 5) {
    for (uint8_t &b : input.data)
      b &= 0x1f;
  }

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->bech32_convert_bits(input)};
    if (!res.has_value())
      continue;

    LogResponse(module.first, *res);

    if (last_response.has_value() && *res != *last_response) {
      std::cout << "Input convert bits: " << static_cast<int>(input.from_bits)
                << "->" << static_cast<int>(input.to_bits)
                << " pad=" << (input.pad ? "1" : "0")
                << " data=" << HexString(input.data) << "\n";
      std::cout << "MISMATCH DETECTED between " << last_module_name << " and "
                << module.first << "!" << "\n";
      std::cout << "  " << last_module_name << ": " << *last_response << "\n";
      std::cout << "  " << module.first << ": " << *res << std::endl;
      std::abort();
    }
    last_response = *res;
    last_module_name = module.first;
  }
}

void Driver::Bech32RoundtripTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  Bech32SegwitInput input;
  input.witver = provider.ConsumeIntegralInRange<uint8_t>(0, 16);
  // BIP-141 fixes the version 0 program at 20 or 32 bytes. Generating only
  // those keeps version 0 inputs valid instead of burning the budget on a
  // length check every implementation performs before touching the checksum.
  const size_t program_len{
      input.witver == 0 ? (provider.ConsumeBool() ? 20u : 32u)
                        : provider.ConsumeIntegralInRange<size_t>(2, 40)};

  // BIP-173 caps a segwit address at 90 characters, and the HRP at 83. How
  // much of the HRP range fits under the cap depends on the program: 78
  // characters for a 2 byte program, but only 18 for a 40 byte one. Drawing
  // the length uniformly from 1..83 would leave most inputs with a long
  // program over the cap, where they are executed but not compared (see
  // below). So the draw is biased: usually from the range that fits plus a
  // couple of characters past it, which is where the off-by-one bugs in the
  // length checks live, and occasionally from the full range so that
  // over-long HRPs still reach the encoders' output buffers.
  const size_t data_len{Bech32DataLength(program_len)};
  const size_t max_fitting_hrp_len{90 - 1 - data_len - 6};
  const size_t hrp_len{
      provider.ConsumeIntegralInRange<uint8_t>(0, 7) == 0
          ? provider.ConsumeIntegralInRange<size_t>(1, 83)
          : provider.ConsumeIntegralInRange<size_t>(
                1, std::min<size_t>(max_fitting_hrp_len + 2, 83))};

  input.program = ConsumeFixedLengthByteVector(provider, program_len);
  input.hrp.reserve(hrp_len);
  for (size_t i = 0; i < hrp_len; ++i) {
    // BIP-173 allows any US-ASCII character in [33,126] in the HRP. Uppercase
    // is folded rather than rejected: an uppercase HRP makes the encoding
    // invalid by definition and asserts inside some encoders, so it would only
    // ever produce noise.
    uint8_t c{provider.ConsumeIntegralInRange<uint8_t>(33, 126)};
    if (c >= 'A' && c <= 'Z')
      c += 'a' - 'A';
    input.hrp.push_back(static_cast<char>(c));
  }

  // Over-cap inputs are still handed to every module -- an over-long HRP is
  // exactly what walks an encoder off the end of a fixed-size output buffer --
  // but their responses are not compared: implementations legitimately split
  // between refusing to encode and emitting a string their own decoder then
  // rejects, and that split would bury the checksum divergences this target is
  // looking for.
  const size_t encoded_len{input.hrp.size() + 1 + data_len + 6};
  const bool compare{encoded_len <= 90};

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{
        module.second->bech32_segwit_roundtrip(input)};
    if (!res.has_value())
      continue;

    LogResponse(module.first, *res);
    if (!compare)
      continue;

    if (last_response.has_value() && *res != *last_response) {
      std::cout << "Input hrp: " << input.hrp << "\n";
      std::cout << "Input witness version: " << static_cast<int>(input.witver)
                << "\n";
      std::cout << "Input witness program: " << HexString(input.program)
                << "\n";
      std::cout << "MISMATCH DETECTED between " << last_module_name << " and "
                << module.first << "!" << "\n";
      std::cout << "  " << last_module_name << ": " << *last_response << "\n";
      std::cout << "  " << module.first << ": " << *res << std::endl;
      std::abort();
    }
    last_response = *res;
    last_module_name = module.first;
  }
}

namespace {
constexpr uint8_t OP_RETURN_OPCODE = 0x6a;

void AppendLe32(std::vector<uint8_t> &out, uint32_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xff));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
  out.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
}

void AppendLe64(std::vector<uint8_t> &out, uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xff));
  }
}

void AppendCompactSize(std::vector<uint8_t> &out, size_t n) {
  if (n < 0xfd) {
    out.push_back(static_cast<uint8_t>(n));
  } else if (n <= 0xffff) {
    out.push_back(0xfd);
    out.push_back(static_cast<uint8_t>(n & 0xff));
    out.push_back(static_cast<uint8_t>((n >> 8) & 0xff));
  } else {
    out.push_back(0xfe);
    AppendLe32(out, static_cast<uint32_t>(n));
  }
}

void AppendVarBytes(std::vector<uint8_t> &out,
                    const std::vector<uint8_t> &bytes) {
  AppendCompactSize(out, bytes.size());
  out.insert(out.end(), bytes.begin(), bytes.end());
}

std::vector<uint8_t>
GenerateBip158Script(FuzzedDataProvider &provider,
                     std::vector<std::vector<uint8_t>> &pool,
                     bool allow_duplicates) {
  const uint8_t kind = provider.ConsumeIntegralInRange<uint8_t>(0, 7);
  std::vector<uint8_t> script;
  if (kind == 0) {
    // Empty script: excluded by BIP-158 in both outputs and prevouts.
    return script;
  } else if (kind == 1) {
    // OP_RETURN script: excluded in outputs, included in spent prevouts.
    const size_t payload_len = provider.ConsumeIntegralInRange<size_t>(0, 40);
    script.reserve(1 + payload_len);
    script.push_back(OP_RETURN_OPCODE);
    auto payload = provider.ConsumeBytes<uint8_t>(payload_len);
    script.insert(script.end(), payload.begin(), payload.end());
  } else if (kind == 2 && allow_duplicates && !pool.empty()) {
    // Reuse a previously generated script to exercise set deduplication.
    const size_t idx =
        provider.ConsumeIntegralInRange<size_t>(0, pool.size() - 1);
    return pool[idx];
  } else if (kind == 3) {
    // Long script crossing the 252-byte CompactSize script-length boundary.
    const size_t len = provider.ConsumeIntegralInRange<size_t>(253, 300);
    script = provider.ConsumeBytes<uint8_t>(len);
  } else {
    const size_t len = provider.ConsumeIntegralInRange<size_t>(1, 40);
    script = provider.ConsumeBytes<uint8_t>(len);
  }
  if (pool.size() < 64) {
    pool.push_back(script);
  }
  return script;
}

std::vector<uint8_t>
GenerateBip158Query(FuzzedDataProvider &provider,
                    const std::vector<std::vector<uint8_t>> &pool) {
  const uint8_t kind = provider.ConsumeIntegralInRange<uint8_t>(0, 5);
  if (kind == 0) {
    return {};
  } else if (kind == 1 && !pool.empty()) {
    const size_t idx =
        provider.ConsumeIntegralInRange<size_t>(0, pool.size() - 1);
    return pool[idx];
  } else if (kind == 2 && !pool.empty()) {
    const size_t idx =
        provider.ConsumeIntegralInRange<size_t>(0, pool.size() - 1);
    std::vector<uint8_t> mutated = pool[idx];
    if (!mutated.empty()) {
      const size_t pos =
          provider.ConsumeIntegralInRange<size_t>(0, mutated.size() - 1);
      mutated[pos] ^= provider.ConsumeIntegralInRange<uint8_t>(1, 255);
    } else {
      mutated.push_back(provider.ConsumeIntegral<uint8_t>());
    }
    return mutated;
  } else if (kind == 3) {
    const size_t payload_len = provider.ConsumeIntegralInRange<size_t>(0, 20);
    std::vector<uint8_t> s;
    s.reserve(1 + payload_len);
    s.push_back(OP_RETURN_OPCODE);
    auto payload = provider.ConsumeBytes<uint8_t>(payload_len);
    s.insert(s.end(), payload.begin(), payload.end());
    return s;
  }
  const size_t len = provider.ConsumeIntegralInRange<size_t>(1, 40);
  return provider.ConsumeBytes<uint8_t>(len);
}

void AppendSerializedTx(std::vector<uint8_t> &out, uint32_t version,
                        bool is_coinbase, bool use_witness,
                        const std::vector<std::vector<uint8_t>> &script_sigs,
                        uint32_t &next_vout,
                        const std::vector<std::vector<uint8_t>> &output_scripts,
                        uint32_t locktime,
                        const std::vector<uint8_t> &witness_item) {
  AppendLe32(out, version);
  if (use_witness) {
    out.push_back(0x00);
    out.push_back(0x01);
  }
  AppendCompactSize(out, script_sigs.size());
  for (size_t i = 0; i < script_sigs.size(); ++i) {
    if (is_coinbase) {
      out.insert(out.end(), 32, 0x00);
      AppendLe32(out, 0xffffffffu);
    } else {
      out.push_back(0x01);
      out.insert(out.end(), 31, 0x00);
      AppendLe32(out, next_vout++);
    }
    AppendVarBytes(out, script_sigs[i]);
    AppendLe32(out, 0xffffffffu);
  }
  AppendCompactSize(out, output_scripts.size());
  for (const auto &spk : output_scripts) {
    AppendLe64(out, 0);
    AppendVarBytes(out, spk);
  }
  if (use_witness) {
    for (size_t i = 0; i < script_sigs.size(); ++i) {
      if (i == 0) {
        // BIP-144 requires at least one non-empty witness stack when the
        // witness flag is present.
        AppendCompactSize(out, 1);
        AppendVarBytes(out, witness_item);
      } else {
        AppendCompactSize(out, 0);
      }
    }
  }
  AppendLe32(out, locktime);
}
} // namespace

void Driver::Bip158BlockFilterTarget(std::span<const uint8_t> buffer) const {
  FuzzedDataProvider provider(buffer.data(), buffer.size());

  Bip158BlockFilterInput input;

  std::vector<uint8_t> tx_section;
  std::vector<std::vector<uint8_t>> pool;
  uint32_t next_vout = 0;

  // Mode 0: empty filter (N = 0, all outputs empty/OP_RETURN, prevouts empty).
  // Mode 1: high-cardinality block crossing CompactSize N = 253 (0xfd).
  // Modes 2..15: general structured blocks with mixed scripts, duplicates,
  // OP_RETURN outputs/prevouts, and optional BIP-144 witness transactions.
  const uint8_t mode = provider.ConsumeIntegralInRange<uint8_t>(0, 15);
  const std::vector<uint8_t> coinbase_sig{0x03, 0x01, 0x02, 0x03};
  const std::vector<uint8_t> witness_item{0x01, 0x02, 0x03, 0x04};

  if (mode == 0) {
    const size_t num_non_cb = provider.ConsumeIntegralInRange<size_t>(0, 2);
    AppendCompactSize(tx_section, 1 + num_non_cb);

    std::vector<std::vector<uint8_t>> cb_outputs;
    const size_t n_out = provider.ConsumeIntegralInRange<size_t>(1, 3);
    for (size_t i = 0; i < n_out; ++i) {
      if (provider.ConsumeBool()) {
        cb_outputs.push_back({});
      } else {
        std::vector<uint8_t> opret{OP_RETURN_OPCODE};
        auto payload = provider.ConsumeBytes<uint8_t>(
            provider.ConsumeIntegralInRange<size_t>(0, 16));
        opret.insert(opret.end(), payload.begin(), payload.end());
        pool.push_back(opret);
        cb_outputs.push_back(std::move(opret));
      }
    }
    AppendSerializedTx(tx_section, 2, /*is_coinbase=*/true,
                       provider.ConsumeBool(), {coinbase_sig}, next_vout,
                       cb_outputs, 0, witness_item);

    for (size_t t = 0; t < num_non_cb; ++t) {
      const size_t n_in = provider.ConsumeIntegralInRange<size_t>(1, 3);
      std::vector<std::vector<uint8_t>> sigs(n_in);
      for (size_t i = 0; i < n_in; ++i) {
        input.prevout_scripts.push_back({});
      }
      std::vector<std::vector<uint8_t>> outs{{OP_RETURN_OPCODE, 0x01}};
      AppendSerializedTx(tx_section, 2, /*is_coinbase=*/false,
                         provider.ConsumeBool(), sigs, next_vout, outs, 0,
                         witness_item);
    }
  } else if (mode == 1) {
    const size_t n_cb_outs = provider.ConsumeIntegralInRange<size_t>(128, 140);
    const size_t n_prevouts = provider.ConsumeIntegralInRange<size_t>(125, 135);
    const uint8_t salt = provider.ConsumeIntegral<uint8_t>();

    AppendCompactSize(tx_section, 2);

    std::vector<std::vector<uint8_t>> cb_outputs;
    cb_outputs.reserve(n_cb_outs);
    for (size_t i = 0; i < n_cb_outs; ++i) {
      std::vector<uint8_t> spk{0x51, static_cast<uint8_t>(i & 0xff),
                               static_cast<uint8_t>((i >> 8) & 0xff), salt};
      if (i < 16)
        pool.push_back(spk);
      cb_outputs.push_back(std::move(spk));
    }
    AppendSerializedTx(tx_section, 2, /*is_coinbase=*/true,
                       /*use_witness=*/false, {coinbase_sig}, next_vout,
                       cb_outputs, 0, witness_item);

    std::vector<std::vector<uint8_t>> sigs(n_prevouts);
    input.prevout_scripts.reserve(n_prevouts);
    for (size_t i = 0; i < n_prevouts; ++i) {
      std::vector<uint8_t> spk{0x00, static_cast<uint8_t>(i & 0xff),
                               static_cast<uint8_t>((i >> 8) & 0xff), salt};
      if (i < 16)
        pool.push_back(spk);
      input.prevout_scripts.push_back(std::move(spk));
    }
    std::vector<std::vector<uint8_t>> spend_outs{{OP_RETURN_OPCODE}};
    AppendSerializedTx(tx_section, 2, /*is_coinbase=*/false,
                       /*use_witness=*/false, sigs, next_vout, spend_outs, 0,
                       witness_item);
  } else {
    const size_t num_non_cb = provider.ConsumeIntegralInRange<size_t>(0, 5);
    AppendCompactSize(tx_section, 1 + num_non_cb);

    const size_t n_cb_outs = provider.ConsumeIntegralInRange<size_t>(1, 6);
    std::vector<std::vector<uint8_t>> cb_outputs;
    cb_outputs.reserve(n_cb_outs);
    for (size_t i = 0; i < n_cb_outs; ++i) {
      cb_outputs.push_back(GenerateBip158Script(provider, pool, true));
    }
    AppendSerializedTx(tx_section, 2, /*is_coinbase=*/true,
                       provider.ConsumeBool(), {coinbase_sig}, next_vout,
                       cb_outputs, 0, witness_item);

    for (size_t t = 0; t < num_non_cb; ++t) {
      const size_t n_in = provider.ConsumeIntegralInRange<size_t>(1, 5);
      const size_t n_out = provider.ConsumeIntegralInRange<size_t>(1, 5);
      std::vector<std::vector<uint8_t>> sigs;
      sigs.reserve(n_in);
      for (size_t i = 0; i < n_in; ++i) {
        sigs.push_back(provider.ConsumeBytes<uint8_t>(
            provider.ConsumeIntegralInRange<size_t>(0, 8)));
        input.prevout_scripts.push_back(
            GenerateBip158Script(provider, pool, true));
      }
      std::vector<std::vector<uint8_t>> outs;
      outs.reserve(n_out);
      for (size_t i = 0; i < n_out; ++i) {
        outs.push_back(GenerateBip158Script(provider, pool, true));
      }
      AppendSerializedTx(tx_section, 2, /*is_coinbase=*/false,
                         provider.ConsumeBool(), sigs, next_vout, outs, 0,
                         witness_item);
    }
  }

  const size_t num_queries = provider.ConsumeIntegralInRange<size_t>(0, 16);
  input.query_elements.reserve(num_queries);
  for (size_t i = 0; i < num_queries; ++i) {
    input.query_elements.push_back(GenerateBip158Query(provider, pool));
  }
  input.single_query = GenerateBip158Query(provider, pool);

  // Consume the 80-byte block header and 32-byte previous filter header after
  // scripts and queries so small inputs still generate non-empty filters while
  // larger inputs vary the full header (SipHash key) and prev_filter_header.
  std::vector<uint8_t> header = ConsumeFixedLengthByteVector(provider, 80);
  std::vector<uint8_t> prev_hdr = ConsumeFixedLengthByteVector(provider, 32);
  std::copy(prev_hdr.begin(), prev_hdr.end(), input.prev_filter_header.begin());

  input.block_bytes.reserve(header.size() + tx_section.size());
  input.block_bytes.insert(input.block_bytes.end(), header.begin(),
                           header.end());
  input.block_bytes.insert(input.block_bytes.end(), tx_section.begin(),
                           tx_section.end());

  std::optional<std::string> last_response{std::nullopt};
  std::string last_module_name;

  for (auto &module : modules) {
    std::optional<std::string> res{module.second->bip158_block_filter(input)};
    if (!res.has_value())
      continue;

    VerifyMatchingResponse(last_response, last_module_name, module.first, *res,
                           "BIP-158 block filter mismatch");
  }
}

void Driver::Run(const uint8_t *data, const size_t size,
                 const std::string &target) const {
  std::span<const uint8_t> buffer{data, size};
  if (target == "script") {
    this->ScriptTarget(buffer);
  } else if (target == "deserialize_block") {
    this->BlockDeserializationTarget(buffer);
  } else if (target == "script_eval") {
    this->ScriptEvalTarget(buffer);
  } else if (target == "coinbase_bip34") {
    this->CoinbaseBip34Target(buffer);
  } else if (target == "verify_script") {
    this->VerifyScriptTarget(buffer);
  } else if (target == "descriptor_parse") {
    this->DescriptorParseTarget(buffer);
  } else if (target == "miniscript_parse") {
    this->MiniscriptParseTarget(buffer);
  } else if (target == "deserialize_invoice") {
    this->InvoiceDeserializationTarget(buffer);
  } else if (target == "address_parse") {
    this->AddressParseTarget(buffer);
  } else if (target == "psbt_v0_parse") {
    this->PSBTv0ParseTarget(buffer);
  } else if (target == "psbt_v2_parse") {
    this->PSBTv2ParseTarget(buffer);
  } else if (target == "addrv2") {
    this->AddrV2Target(buffer);
  } else if (target == "deserialize_offer") {
    this->OfferDeserializationTarget(buffer);
  } else if (target == "deserialize_bolt12_invoice") {
    this->Bolt12InvoiceDeserializationTarget(buffer);
  } else if (target == "cmpctblocks_parse") {
    this->CompactBlocksTarget(buffer);
  } else if (target == "parse_p2p_message") {
    this->ParseP2PMessageTarget(buffer);
  } else if (target == "parse_p2p_lightning_message") {
    this->ParseLightningP2pMessageTarget(buffer);
  } else if (target == "transaction_eval") {
    this->TransactionEvalTarget(buffer);
  } else if (target == "bip32_master_keygen") {
    this->Bip32MasterKeygenTarget(buffer);
  } else if (target == "kernel_block") {
    this->KernelBlockTarget(buffer);
  } else if (target == "kernel_transaction") {
    this->KernelTransactionTarget(buffer);
  } else if (target == "kernel_block_check") {
    this->KernelBlockCheckTarget(buffer);
  } else if (target == "kernel_transaction_check") {
    this->KernelTransactionCheckTarget(buffer);
  } else if (target == "private_to_public_key") {
    this->PrivateToPublicKeyTarget(buffer);
  } else if (target == "pubkey_parse") {
    this->PubkeyParseTarget(buffer);
  } else if (target == "sign_compact") {
    this->SignCompactTarget(buffer);
  } else if (target == "sign_der") {
    this->SignDerTarget(buffer);
  } else if (target == "sign_verify") {
    this->SignVerifyTarget(buffer);
  } else if (target == "ecdh") {
    this->ECDHTarget(buffer);
  } else if (target == "sign_schnorr") {
    this->SignSchnorrTarget(buffer);
  } else if (target == "bip32_deserialize_extended_key") {
    this->Bip32DeserializeExtendedKeyTarget(buffer);
  } else if (target == "decode_ellswift") {
    this->DecodeEllswiftTarget(buffer);
  } else if (target == "roundtrip_ellswift") {
    this->EllswiftRoundTripXTarget(buffer);
  } else if (target == "schnorr_verify") {
    this->SchnorrVerifyTarget(buffer);
  } else if (target == "decode_onion") {
    this->DecodeOnionTarget(buffer);
  } else if (target == "shachain") {
    this->ShachainTarget(buffer);
  } else if (target == "stump_modify_add") {
    this->StumpModifyAddTarget(buffer);
  } else if (target == "merkle_root_compute") {
    this->MerkleRootComputeTarget(buffer);
  } else if (target == "partial_merkle_tree") {
    this->PartialMerkleTreeTarget(buffer);
  } else if (target == "sighash_compute") {
    this->SighashComputeTarget(buffer);
  } else if (target == "bip32_derive_from_path") {
    this->Bip32DeriveFromPathTarget(buffer);
  } else if (target == "musig2_key_agg") {
    this->Musig2KeyAggTarget(buffer);
  } else if (target == "aes256_cbc") {
    this->Aes256CbcTarget(buffer);
  } else if (target == "musig2_sign_session") {
    this->Musig2SignSessionTarget(buffer);
  } else if (target == "silentpayments_create_outputs") {
    this->SilentPaymentsCreateOutputsTarget(buffer);
  } else if (target == "silentpayments_scan_outputs") {
    this->SilentPaymentsScanOutputsTarget(buffer);
  } else if (target == "bech32_roundtrip") {
    this->Bech32RoundtripTarget(buffer);
  } else if (target == "bech32_convert_bits") {
    this->Bech32ConvertBitsTarget(buffer);
  } else if (target == "bip158_block_filter") {
    this->Bip158BlockFilterTarget(buffer);
  } else {
    std::cout << "Unknown target: " << target << std::endl;
    std::abort();
  }
};

} // namespace bitcoinfuzz
