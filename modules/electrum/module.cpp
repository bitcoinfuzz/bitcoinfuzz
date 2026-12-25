#include "module.h"
#include <pybridge.h>
#include <span>
#include <string>
#include <vector>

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

std::optional<std::string>
Electrum::bech32_convert_bits(const Bech32ConvertBitsInput &input) const {
  std::vector<uint8_t> buffer{input.from_bits, input.to_bits,
                              static_cast<uint8_t>(input.pad ? 1 : 0)};
  buffer.insert(buffer.end(), input.data.begin(), input.data.end());
  return CallPython("electrum", "bech32_convert_bits", buffer);
}

std::optional<std::string>
Electrum::bech32_segwit_roundtrip(const Bech32SegwitInput &input) const {
  const size_t hrp_len = input.hrp.size();
  std::vector<uint8_t> buffer{
      input.witver,
      static_cast<uint8_t>(hrp_len & 0xff),
      static_cast<uint8_t>((hrp_len >> 8) & 0xff),
  };
  buffer.insert(buffer.end(), input.hrp.begin(), input.hrp.end());
  buffer.insert(buffer.end(), input.program.begin(), input.program.end());
  return CallPython("electrum", "bech32_segwit_roundtrip", buffer);
}

} // namespace module
} // namespace bitcoinfuzz
