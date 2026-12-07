#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

bool rust_miniscript_descriptor_parse(const uint8_t *data, size_t len);
bool rust_miniscript_miniscript_parse(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif
