#include <cstddef>
#include <cstdint>

extern "C" bool rust_miniscript_descriptor_parse(const char *input);
extern "C" bool rust_miniscript_miniscript_parse(const uint8_t *input,
                                                size_t input_len);
