#include <bitcoinfuzz/basemodule.h>
#include <optional>
#include <string>

namespace bitcoinfuzz {
namespace module {
class ShrincsC : public BaseModule {
public:
  ShrincsC(void);
  std::optional<std::string>
  shrincs_sign(const ShrincsSignInput &input) const override;
  ~ShrincsC() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
