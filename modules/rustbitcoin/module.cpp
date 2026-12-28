#include <span>

#include "module.h"
#include "rust_bitcoin_lib/rust_bitcoin_lib.h"

namespace bitcoinfuzz {
namespace module {
Rustbitcoin::Rustbitcoin(void) : BaseModule("Rustbitcoin") {}

std::optional<std::string>
Rustbitcoin::script_parse(std::span<const uint8_t> buffer) const {
  return TakeResult(rust_bitcoin_script(buffer.data(), buffer.size()));
}

std::optional<std::string>
Rustbitcoin::deserialize_block(std::span<const uint8_t> buffer) const {
  return TakeResult(rust_bitcoin_des_block(buffer.data(), buffer.size()));
}

std::optional<std::string> Rustbitcoin::address_parse(std::string str) const {
  return TakeResult(rust_bitcoin_address_parse(
      reinterpret_cast<const uint8_t *>(str.data()), str.size()));
}

std::optional<std::string>
Rustbitcoin::addrv2_parse(std::span<const uint8_t> buffer) const {
  return TakeResult(rust_bitcoin_addrv2(buffer.data(), buffer.size()));
}

std::optional<std::string>
Rustbitcoin::cmpctblocks_parse(std::span<const uint8_t> buffer) const {
  return TakeResult(
      rust_bitcoin_cmpctblocks_parse(buffer.data(), buffer.size()));
}

std::optional<std::string>
Rustbitcoin::parse_p2p_message(std::span<const uint8_t> buffer) const {
  return TakeResult(
      rust_bitcoin_parse_p2p_message(buffer.data(), buffer.size()));
}

std::optional<std::string>
Rustbitcoin::bip32_master_keygen(std::span<const uint8_t> buffer) const {
  return TakeResult(
      rust_bitcoin_bip32_master_keygen(buffer.data(), buffer.size()));
}

std::optional<std::string> Rustbitcoin::bip32_deserialize_extended_key(
    std::span<const uint8_t> buffer) const {
  return TakeResult(rust_bitcoin_bip32_deserialize_extended_key(buffer.data(),
                                                                buffer.size()));
}

std::optional<std::string>
Rustbitcoin::bip32_derive_from_path(std::span<const uint8_t> buffer) const {
  return TakeResult(
      rust_bitcoin_bip32_derive_from_path(buffer.data(), buffer.size()));
}

std::optional<std::string>
Rustbitcoin::decode_ellswift(std::span<const uint8_t> buffer) const {
  return TakeResult(rust_bitcoin_decode_ellswift(buffer.data(), buffer.size()));
}

std::optional<std::string>
Rustbitcoin::roundtrip_ellswift(std::span<const uint8_t> privkey) const {
  return TakeResult(
      rust_bitcoin_roundtrip_ellswift(privkey.data(), privkey.size()));
}

std::optional<std::string> Rustbitcoin::merkle_root_compute(
    const std::vector<std::vector<uint8_t>> &hashes) const {
  // Flatten the 32-byte hashes into a single buffer for the FFI call.
  std::vector<uint8_t> flat;
  flat.reserve(hashes.size() * 32);
  for (const auto &hash : hashes) {
    if (hash.size() != 32)
      return Skip();
    flat.insert(flat.end(), hash.begin(), hash.end());
  }

  return TakeResult(rust_bitcoin_merkle_root_compute(flat.data(), flat.size()));
}

std::optional<std::string>
Rustbitcoin::partial_merkle_tree(std::span<const uint8_t> buffer) const {
  return TakeResult(
      rust_bitcoin_partial_merkle_tree(buffer.data(), buffer.size()));
}

std::optional<std::string>
Rustbitcoin::bech32_segwit_roundtrip(const Bech32SegwitInput &input) const {
  return TakeResult(rust_bitcoin_bech32_segwit_roundtrip(
      reinterpret_cast<const uint8_t *>(input.hrp.data()), input.hrp.size(),
      input.witver, input.program.data(), input.program.size()));
}

std::optional<std::string>
Rustbitcoin::sighash_compute(const SighashComputeInput &input) const {
  return TakeResult(rust_bitcoin_sighash_compute(
      input.tx_bytes.data(), input.tx_bytes.size(), input.script.data(),
      input.script.size(), input.sig_to_delete.data(),
      input.sig_to_delete.size(), input.input_index, input.n_codesep,
      input.amount, input.sighash_type, input.is_segwit_v0));
}

namespace {
std::vector<uint8_t>
EncodeLenPrefixedList(const std::vector<std::vector<uint8_t>> &items) {
  std::vector<uint8_t> flat;
  for (const auto &item : items) {
    const uint32_t len = static_cast<uint32_t>(item.size());
    flat.push_back(static_cast<uint8_t>(len & 0xff));
    flat.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
    flat.push_back(static_cast<uint8_t>((len >> 16) & 0xff));
    flat.push_back(static_cast<uint8_t>((len >> 24) & 0xff));
    flat.insert(flat.end(), item.begin(), item.end());
  }
  return flat;
}
} // namespace

std::optional<std::string>
Rustbitcoin::bip158_block_filter(const Bip158BlockFilterInput &input) const {
  const auto prevouts_flat = EncodeLenPrefixedList(input.prevout_scripts);
  const auto queries_flat = EncodeLenPrefixedList(input.query_elements);
  return TakeResult(rust_bitcoin_bip158_block_filter(
      input.block_bytes.data(), input.block_bytes.size(), prevouts_flat.data(),
      prevouts_flat.size(), input.prev_filter_header.data(),
      input.prev_filter_header.size(), queries_flat.data(), queries_flat.size(),
      input.single_query.data(), input.single_query.size()));
}

} // namespace module
} // namespace bitcoinfuzz
