#pragma once

#include <bitcoinfuzz/basemodule.h>

namespace bitcoinfuzz {
namespace module {
class GoStdlib : public BaseModule {
public:
  GoStdlib();
  ~GoStdlib() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
