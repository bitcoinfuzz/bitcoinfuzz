#include <bitcoinfuzz/basemodule.h>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace bitcoinfuzz {
namespace module {
class Pycoin : public BaseModule {
public:
  Pycoin(void);
  std::optional<std::string>
  bip32_master_keygen(std::span<const uint8_t> buffer) const override;
  std::optional<std::string> bip32_deserialize_extended_key(
      std::span<const uint8_t> buffer) const override;
  std::optional<std::string>
  bech32_convert_bits(const Bech32ConvertBitsInput &input) const override;
  ~Pycoin() noexcept override = default;
};

} // namespace module
} // namespace bitcoinfuzz
