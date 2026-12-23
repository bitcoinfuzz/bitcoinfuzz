#pragma once

#include <bitcoinfuzz/basemodule.h>

namespace bitcoinfuzz {
namespace module {

class OpenSSL : public BaseModule {
public:
  OpenSSL();
  std::optional<std::string>
  p521_private_to_public_key(std::span<const uint8_t> secret) const override;
};

} // namespace module
} // namespace bitcoinfuzz
