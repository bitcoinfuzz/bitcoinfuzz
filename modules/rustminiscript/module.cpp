#include <span>

#include "module.h"
#include <bitcoinfuzz/result.h>

extern "C" bool rust_miniscript_descriptor_parse(const char *input);
extern "C" bool rust_miniscript_miniscript_parse(const uint8_t *input,
                                               size_t input_len);

namespace bitcoinfuzz {
namespace module {
Rustminiscript::Rustminiscript(void) : BaseModule("Rustminiscript") {}

std::optional<bool> Rustminiscript::descriptor_parse(std::string str) const {
  // Skip some descriptors
  if ((str.find("raw") != std::string::npos) ||
      (str.find("combo") != std::string::npos))
    return Skip();
  return rust_miniscript_descriptor_parse(str.c_str());
}

std::optional<bool> Rustminiscript::miniscript_parse(std::string str) const {
  return rust_miniscript_miniscript_parse(
      reinterpret_cast<const uint8_t *>(str.data()), str.size());
}
} // namespace module
} // namespace bitcoinfuzz
