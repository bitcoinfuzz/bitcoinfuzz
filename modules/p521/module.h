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

private:
  std::unique_ptr<p521_context, decltype(&p521_context_destroy)> context_;
};
} // namespace module
} // namespace bitcoinfuzz
