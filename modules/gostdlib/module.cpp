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

std::optional<std::string>
GoStdlib::p521_pubkey_parse(std::span<const uint8_t> pubkey) const {
  if (pubkey.size() > MAX_FFI_INPUT_SIZE)
    return Fail("INVALID");
  return TakeResult(GoStdlibP521PubkeyParse(Borrow(pubkey)));
}
} // namespace module
} // namespace bitcoinfuzz
