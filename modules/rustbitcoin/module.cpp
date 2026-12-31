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

std::optional<std::string> Rustbitcoin::taproot_sighash_compute(
    const TaprootSighashComputeInput &input) const {
  std::vector<uint8_t> flat_prevouts;
  for (const auto &prevout : input.prevouts) {
    const uint64_t amt = static_cast<uint64_t>(prevout.amount);
    for (int shift = 0; shift < 64; shift += 8) {
      flat_prevouts.push_back(static_cast<uint8_t>((amt >> shift) & 0xff));
    }
    const uint32_t spk_len =
        static_cast<uint32_t>(prevout.script_pubkey.size());
    for (int shift = 0; shift < 32; shift += 8) {
      flat_prevouts.push_back(static_cast<uint8_t>((spk_len >> shift) & 0xff));
    }
    flat_prevouts.insert(flat_prevouts.end(), prevout.script_pubkey.begin(),
                         prevout.script_pubkey.end());
  }

  return TakeResult(rust_bitcoin_taproot_sighash_compute(
      input.tx_bytes.data(), input.tx_bytes.size(), flat_prevouts.data(),
      flat_prevouts.size(), input.prevouts.size(), input.input_index,
      input.sighash_type, input.is_script_path, input.has_annex,
      input.annex.data(), input.annex.size(), input.leaf_version,
      input.leaf_script.data(), input.leaf_script.size(), input.codesep_pos));
}

} // namespace module
} // namespace bitcoinfuzz
