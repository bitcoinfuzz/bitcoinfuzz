#include <bitcoinfuzz/basemodule.h>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace bitcoinfuzz {
namespace module {
class Electrum : public BaseModule {
public:
  Electrum(void);
  std::optional<std::string>
  bip32_master_keygen(std::span<const uint8_t> buffer) const override;
  std::optional<std::string> bip32_deserialize_extended_key(
      std::span<const uint8_t> buffer) const override;
  std::optional<std::string> address_parse(std::string str) const override;
  std::optional<std::string>
  bech32_convert_bits(const Bech32ConvertBitsInput &input) const override;
  std::optional<std::string>
  bech32_segwit_roundtrip(const Bech32SegwitInput &input) const override;
  ~Electrum() noexcept override = default;
};

} // namespace module
} // namespace bitcoinfuzz
