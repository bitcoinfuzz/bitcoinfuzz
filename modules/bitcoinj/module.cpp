#include "module.h"
#include <jnibridge.h>
#include <span>
#include <string>

namespace bitcoinfuzz {
namespace module {
BitcoinJ::BitcoinJ(void) : BaseModule("BitcoinJ") {}

std::optional<std::string>
BitcoinJ::bip32_master_keygen(std::span<const uint8_t> buffer) const {
  return CallJvm("bitcoinj/Wrapper", "createMasterKey", buffer);
}

std::optional<std::string> BitcoinJ::bip32_deserialize_extended_key(
    std::span<const uint8_t> buffer) const {
  return CallJvm("bitcoinj/Wrapper", "deserializeExtendedKey", buffer);
}

std::optional<std::string> BitcoinJ::address_parse(std::string str) const {
  return CallJvm(
      "bitcoinj/Wrapper", "parseAddress",
      std::span(reinterpret_cast<const uint8_t *>(str.data()), str.size()));
}
} // namespace module
} // namespace bitcoinfuzz
