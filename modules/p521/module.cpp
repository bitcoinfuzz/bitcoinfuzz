#include "module.h"

#include <array>
#include <bitcoinfuzz/result.h>
#include <new>
#include <utility>

namespace {
std::optional<std::string> serialize_pubkey(
    const p521_context *context,
    const std::array<uint8_t, bitcoinfuzz::P521_SCALAR_SIZE> &pubkey) {
  std::array<uint8_t, bitcoinfuzz::P521_UNCOMPRESSED_SIZE> encoded;
  if (!p521_pubkey_to_sec1(context, encoded.data(), encoded.size(),
                           pubkey.data())) {
    return bitcoinfuzz::Fail("INVALID");
  }

  constexpr char HEX[] = "0123456789abcdef";
  std::string hex(encoded.size() * 2, '\0');
  for (size_t i = 0; i < encoded.size(); ++i) {
    hex[2 * i] = HEX[encoded[i] >> 4];
    hex[2 * i + 1] = HEX[encoded[i] & 0x0f];
  }
  return bitcoinfuzz::Ok(std::move(hex));
}
} // namespace

namespace bitcoinfuzz {
namespace module {
P521Lib::P521Lib()
    : BaseModule("P521"),
      context_(p521_context_create(), &p521_context_destroy) {
  if (!context_) {
    throw std::bad_alloc();
  }
}

std::optional<std::string>
P521Lib::p521_private_to_public_key(std::span<const uint8_t> secret) const {
  if (secret.size() != P521_SCALAR_SIZE) {
    return Fail("INVALID");
  }
  std::array<uint8_t, P521_SCALAR_SIZE> pubkey;
  if (!p521_pubkey_create(context_.get(), pubkey.data(), secret.data())) {
    return Fail("INVALID");
  }
  return serialize_pubkey(context_.get(), pubkey);
}

std::optional<std::string>
P521Lib::p521_pubkey_parse(std::span<const uint8_t> pubkey) const {
  std::array<uint8_t, P521_SCALAR_SIZE> packed;
  if (!p521_pubkey_from_sec1(context_.get(), packed.data(), pubkey.data(),
                             pubkey.size())) {
    return Fail("INVALID");
  }
  return serialize_pubkey(context_.get(), packed);
}
} // namespace module
} // namespace bitcoinfuzz
