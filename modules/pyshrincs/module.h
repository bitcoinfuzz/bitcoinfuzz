#include <bitcoinfuzz/basemodule.h>

namespace bitcoinfuzz {
namespace module {
class PyShrincs : public BaseModule {
public:
  PyShrincs(void);
  ~PyShrincs() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
