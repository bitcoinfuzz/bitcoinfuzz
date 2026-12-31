#include <bitcoinfuzz/basemodule.h>
#include <optional>
#include <span>
#include <string>

namespace bitcoinfuzz {
namespace module {
class Hashstone : public BaseModule {
public:
  Hashstone(void);
  std::optional<std::string>
  shrincs_verify(std::span<const uint8_t> pubkey,
                 std::span<const uint8_t> message, std::span<const uint8_t> ctx,
                 std::span<const uint8_t> signature) const override;
  ~Hashstone() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
