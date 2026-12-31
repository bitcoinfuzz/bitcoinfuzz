#include <span>

#include "module.h"
#include "rust_miniscript_lib/rust_miniscript_lib.h"
#include <bitcoinfuzz/result.h>

namespace bitcoinfuzz {
namespace module {
Rustminiscript::Rustminiscript(void) : BaseModule("Rustminiscript") {}

std::optional<bool> Rustminiscript::descriptor_parse(std::string str) const {
  // Skip some descriptors
  if ((str.find("raw") != std::string::npos) ||
      (str.find("combo") != std::string::npos))
    return Skip();
  return rust_miniscript_descriptor_parse(
      reinterpret_cast<const uint8_t *>(str.data()), str.size());
}

std::optional<bool> Rustminiscript::miniscript_parse(std::string str) const {
  return rust_miniscript_miniscript_parse(
      reinterpret_cast<const uint8_t *>(str.data()), str.size());
}
} // namespace module
} // namespace bitcoinfuzz
