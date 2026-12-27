#include <bitcoinfuzz/basemodule.h>
#include <optional>
#include <string>

namespace bitcoinfuzz {
namespace module {
class PyShrincs : public BaseModule {
public:
  PyShrincs(void);
  std::optional<std::string>
  shrincs_sign(const ShrincsSignInput &input) const override;
  ~PyShrincs() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
