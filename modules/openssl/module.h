#pragma once

#include <bitcoinfuzz/basemodule.h>

namespace bitcoinfuzz {
namespace module {

class OpenSSL : public BaseModule {
public:
  OpenSSL();
  std::optional<std::string>
  p521_private_to_public_key(std::span<const uint8_t> secret) const override;
  std::optional<std::string>
  p521_pubkey_parse(std::span<const uint8_t> pubkey) const override;
  std::optional<std::string>
  p521_ecdsa_verify(std::span<const uint8_t> pubkey,
                    std::span<const uint8_t> hash,
                    std::span<const uint8_t> signature) const override;
};

} // namespace module
} // namespace bitcoinfuzz
