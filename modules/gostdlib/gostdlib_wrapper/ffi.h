#ifndef BITCOINFUZZ_GOSTDLIB_FFI_H
#define BITCOINFUZZ_GOSTDLIB_FFI_H

#include <bitcoinfuzz/ffi.h>

// Borrowed input, valid only for the duration of the wrapper call.
typedef struct {
  const uint8_t *data;
  int length;
} GoStdlibBytes;

#endif // BITCOINFUZZ_GOSTDLIB_FFI_H
