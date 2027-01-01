#include <bitcoinfuzz/ffi.h>

extern "C" {
bool bitcoin2050_verify_script(const uint8_t *script_sig, size_t script_sig_len,
                               const uint8_t *script_pubkey,
                               size_t script_pubkey_len);
}
