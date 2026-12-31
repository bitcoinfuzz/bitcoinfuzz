#include "module.h"
#include <array>
#include <pybridge.h>
#include <vector>

namespace bitcoinfuzz {
namespace module {

PyShrincs::PyShrincs(void) : BaseModule("PyShrincs") {}

std::optional<std::string>
PyShrincs::shrincs_sign(const ShrincsSignInput &input) const {
  // seed[48] || sf_structure[2] || has_state_ctr[1] || state_ctr[8, BE] ||
  // has_opt_rand[1] || opt_rand[16] || ctx_len[2, BE] || ctx || message
  std::vector<uint8_t> packed(input.seed.begin(), input.seed.end());
  packed.insert(packed.end(), input.sf_structure.begin(),
                input.sf_structure.end());
  packed.push_back(input.state_ctr.has_value());
  const uint64_t state_ctr{input.state_ctr.value_or(0)};
  for (int shift = 56; shift >= 0; shift -= 8)
    packed.push_back(static_cast<uint8_t>(state_ctr >> shift));
  packed.push_back(input.opt_rand.has_value());
  const std::array<uint8_t, 16> opt_rand{
      input.opt_rand.value_or(std::array<uint8_t, 16>{})};
  packed.insert(packed.end(), opt_rand.begin(), opt_rand.end());
  packed.push_back(static_cast<uint8_t>(input.ctx.size() >> 8));
  packed.push_back(static_cast<uint8_t>(input.ctx.size()));
  packed.insert(packed.end(), input.ctx.begin(), input.ctx.end());
  packed.insert(packed.end(), input.message.begin(), input.message.end());
  return CallPython("pyshrincs", "shrincs_sign", packed);
}

std::optional<std::string> PyShrincs::shrincs_verify(
    std::span<const uint8_t> pubkey, std::span<const uint8_t> message,
    std::span<const uint8_t> ctx, std::span<const uint8_t> signature) const {
  // pubkey[48] || ctx_len[2, BE] || message_len[2, BE] || ctx || message ||
  // signature
  std::vector<uint8_t> packed(pubkey.begin(), pubkey.end());
  packed.push_back(static_cast<uint8_t>(ctx.size() >> 8));
  packed.push_back(static_cast<uint8_t>(ctx.size()));
  packed.push_back(static_cast<uint8_t>(message.size() >> 8));
  packed.push_back(static_cast<uint8_t>(message.size()));
  packed.insert(packed.end(), ctx.begin(), ctx.end());
  packed.insert(packed.end(), message.begin(), message.end());
  packed.insert(packed.end(), signature.begin(), signature.end());
  return CallPython("pyshrincs", "shrincs_verify", packed);
}

} // namespace module
} // namespace bitcoinfuzz
