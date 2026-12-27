#include "module.h"
#include <bitcoinfuzz/result.h>
#include <crypto/shrincs.h>

namespace bitcoinfuzz {
namespace module {

Hashstone::Hashstone(void) : BaseModule("Hashstone") {}

std::optional<std::string> Hashstone::shrincs_verify(
    std::span<const uint8_t> pubkey, std::span<const uint8_t> message,
    std::span<const uint8_t> ctx, std::span<const uint8_t> signature) const {
  return Ok(shrincs::Verify(message, signature, ctx, pubkey) ? "VALID"
                                                             : "INVALID");
}

} // namespace module
} // namespace bitcoinfuzz
