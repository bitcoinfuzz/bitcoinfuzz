#include "module.h"
#include <bitcoinfuzz/result.h>
#include <crypto/shrincs.h>

namespace bitcoinfuzz {
namespace module {

Hashcover::Hashcover(void) : BaseModule("Hashcover") {}

std::optional<std::string> Hashcover::shrincs_verify(
    std::span<const uint8_t> pubkey, std::span<const uint8_t> message,
    std::span<const uint8_t> ctx, std::span<const uint8_t> signature) const {
  return Ok(shrincs::Verify(message, signature, ctx, pubkey) ? "VALID"
                                                             : "INVALID");
}

} // namespace module
} // namespace bitcoinfuzz
