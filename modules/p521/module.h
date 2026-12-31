#pragma once

#include "p521-exp/include/p521.h"
#include <bitcoinfuzz/basemodule.h>
#include <memory>

namespace bitcoinfuzz {
namespace module {
class P521Lib : public BaseModule {
public:
  P521Lib();
  ~P521Lib() noexcept override = default;

  std::optional<std::string>
  p521_private_to_public_key(std::span<const uint8_t> secret) const override;
  std::optional<std::string>
  p521_pubkey_parse(std::span<const uint8_t> pubkey) const override;
  std::optional<std::string>
  p521_ecdsa_verify(std::span<const uint8_t> pubkey,
                    std::span<const uint8_t> hash,
                    std::span<const uint8_t> signature) const override;

private:
  std::unique_ptr<p521_context, decltype(&p521_context_destroy)> context_;
  std::unique_ptr<p521_scratch, decltype(&p521_scratch_destroy)> scratch_;
};
} // namespace module
} // namespace bitcoinfuzz
