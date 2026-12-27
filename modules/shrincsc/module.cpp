#include "module.h"
#include <bitcoinfuzz/result.h>
#include <shrincs.h>

#include <array>
#include <string>

namespace bitcoinfuzz {
namespace module {
namespace {
std::string Hex(const uint8_t *data, size_t size) {
  static constexpr char DIGITS[] = "0123456789abcdef";
  std::string out;
  out.reserve(size * 2);
  for (size_t i = 0; i < size; ++i) {
    out.push_back(DIGITS[data[i] >> 4]);
    out.push_back(DIGITS[data[i] & 0x0f]);
  }
  return out;
}
} // namespace

ShrincsC::ShrincsC(void) : BaseModule("ShrincsC") {}

std::optional<std::string>
ShrincsC::shrincs_sign(const ShrincsSignInput &input) const {
  std::array<uint8_t, SHRINCS_SECKEY_BYTES> seckey;
  std::array<uint8_t, SHRINCS_PUBKEY_BYTES> pubkey;
  if (::shrincs_keygen(seckey.data(), pubkey.data(), input.seed.data(),
                       input.sf_structure.data()) != SHRINCS_OK)
    return Fail("KEYGEN_FAIL");

  std::array<uint8_t, SHRINCS_SIG_BYTES_MAX> sig;
  size_t sig_len{0};
  if (::shrincs_sign(
          sig.data(), &sig_len, input.message.data(), input.message.size(),
          input.ctx.data(), input.ctx.size(), seckey.data(),
          input.state_ctr ? &*input.state_ctr : nullptr,
          input.opt_rand ? input.opt_rand->data() : nullptr) != SHRINCS_OK)
    return Fail("SIGN_FAIL");
  const bool valid{::shrincs_verify(input.message.data(), input.message.size(),
                                    sig.data(), sig_len, input.ctx.data(),
                                    input.ctx.size(), pubkey.data()) == 1};

  return Ok("pk=" + Hex(pubkey.data(), pubkey.size()) + ";sig=" +
            Hex(sig.data(), sig_len) + ";verify=" + (valid ? "1" : "0"));
}

std::optional<std::string> ShrincsC::shrincs_verify(
    std::span<const uint8_t> pubkey, std::span<const uint8_t> message,
    std::span<const uint8_t> ctx, std::span<const uint8_t> signature) const {
  return Ok(::shrincs_verify(message.data(), message.size(), signature.data(),
                             signature.size(), ctx.data(), ctx.size(),
                             pubkey.data()) == 1
                ? "VALID"
                : "INVALID");
}

} // namespace module
} // namespace bitcoinfuzz
