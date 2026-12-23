#include "module.h"
#include "gostdlib_wrapper/ffi.h"

#include <limits>

namespace bitcoinfuzz {
namespace module {
namespace {
constexpr size_t MAX_FFI_INPUT_SIZE = std::numeric_limits<int>::max();

GoStdlibBytes Borrow(std::span<const uint8_t> input) {
  return {input.data(), static_cast<int>(input.size())};
}
} // namespace

GoStdlib::GoStdlib() : BaseModule("GoStdlib") {}

std::optional<std::string>
GoStdlib::p521_private_to_public_key(std::span<const uint8_t> secret) const {
  if (secret.size() > MAX_FFI_INPUT_SIZE)
    return Fail("INVALID");
  return TakeResult(GoStdlibP521PrivateToPublicKey(Borrow(secret)));
}
} // namespace module
} // namespace bitcoinfuzz
