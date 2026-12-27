#include <bitcoinfuzz/basemodule.h>

namespace bitcoinfuzz {
namespace module {
class ShrincsC : public BaseModule {
public:
  ShrincsC(void);
  ~ShrincsC() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
