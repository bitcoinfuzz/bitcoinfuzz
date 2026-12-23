#ifndef BITCOINFUZZ_GOSTDLIB_FFI_H
#define BITCOINFUZZ_GOSTDLIB_FFI_H

#include <bitcoinfuzz/ffi.h>

// Borrowed input, valid only for the duration of the wrapper call.
typedef struct {
  const uint8_t *data;
  int length;
} GoStdlibBytes;

#ifdef __cplusplus
extern "C" {
#endif

bf_result GoStdlibP521PrivateToPublicKey(GoStdlibBytes secret);
bf_result GoStdlibP521PubkeyParse(GoStdlibBytes pubkey);
bf_result GoStdlibP521ECDSAVerify(GoStdlibBytes pubkey, GoStdlibBytes hash,
                                  GoStdlibBytes signature);

#ifdef __cplusplus
}
#endif

#endif // BITCOINFUZZ_GOSTDLIB_FFI_H
