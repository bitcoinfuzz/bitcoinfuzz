#include <bitcoinfuzz/basemodule.h>

namespace bitcoinfuzz {
namespace module {
class Hashcover : public BaseModule {
public:
  Hashcover(void);
  ~Hashcover() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
