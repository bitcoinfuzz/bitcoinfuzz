#include <bitcoinfuzz/basemodule.h>

namespace bitcoinfuzz {
namespace module {
class Hashstone : public BaseModule {
public:
  Hashstone(void);
  ~Hashstone() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
