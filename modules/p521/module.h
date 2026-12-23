#pragma once

#include <bitcoinfuzz/basemodule.h>

namespace bitcoinfuzz {
namespace module {
class P521Lib : public BaseModule {
public:
  P521Lib();
  ~P521Lib() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
