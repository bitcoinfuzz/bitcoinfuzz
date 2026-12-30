#include "module.h"
#include <pybridge.h>
#include <span>
#include <vector>

namespace bitcoinfuzz {
namespace module {

Pycoin::Pycoin(void) : BaseModule("Pycoin") {}

std::optional<std::string>
Pycoin::bip32_master_keygen(std::span<const uint8_t> buffer) const {
  return CallPython("pycoin", "bip32_master_keygen", buffer);
}

std::optional<std::string>
Pycoin::bip32_deserialize_extended_key(std::span<const uint8_t> buffer) const {
  return CallPython("pycoin", "bip32_deserialize_extended_key", buffer);
}

std::optional<std::string>
Pycoin::bech32_convert_bits(const Bech32ConvertBitsInput &input) const {
  std::vector<uint8_t> buffer{input.from_bits, input.to_bits,
                              static_cast<uint8_t>(input.pad ? 1 : 0)};
  buffer.insert(buffer.end(), input.data.begin(), input.data.end());
  return CallPython("pycoin", "bech32_convert_bits", buffer);
}

} // namespace module
} // namespace bitcoinfuzz
