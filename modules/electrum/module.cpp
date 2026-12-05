#include "module.h"
#include <pybridge.h>
#include <span>
#include <string>

namespace bitcoinfuzz {
namespace module {

Electrum::Electrum(void) : BaseModule("Electrum") {}

std::optional<std::string>
Electrum::bip32_master_keygen(std::span<const uint8_t> buffer) const {
  return CallPython("electrum", "bip32_master_keygen", buffer);
}

std::optional<std::string> Electrum::bip32_deserialize_extended_key(
    std::span<const uint8_t> buffer) const {
  return CallPython("electrum", "bip32_deserialize_extended_key", buffer);
}

std::optional<std::string> Electrum::address_parse(std::string str) const {
  return CallPython(
      "electrum", "address_parse",
      std::span(reinterpret_cast<const uint8_t *>(str.data()), str.size()));
}

} // namespace module
} // namespace bitcoinfuzz
