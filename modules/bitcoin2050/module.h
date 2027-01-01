#include <bitcoinfuzz/basemodule.h>
#include <cstdint>
#include <optional>
#include <vector>

namespace bitcoinfuzz {
namespace module {
class Bitcoin2050 : public BaseModule {
public:
  Bitcoin2050(void);
  std::optional<bool>
  verify_script(const std::vector<uint8_t> &script_sig,
                const std::vector<uint8_t> &script_pubkey) const override;
  ~Bitcoin2050() noexcept override = default;
};

} // namespace module
} // namespace bitcoinfuzz
