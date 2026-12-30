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
Pycoin::bech32_segwit_roundtrip(const Bech32SegwitInput &input) const {
  const size_t hrp_len = input.hrp.size();
  std::vector<uint8_t> buffer{
      input.witver,
      static_cast<uint8_t>(hrp_len & 0xff),
      static_cast<uint8_t>((hrp_len >> 8) & 0xff),
  };
  buffer.insert(buffer.end(), input.hrp.begin(), input.hrp.end());
  buffer.insert(buffer.end(), input.program.begin(), input.program.end());
  return CallPython("pycoin", "bech32_segwit_roundtrip", buffer);
}

} // namespace module
} // namespace bitcoinfuzz
