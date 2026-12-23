# Go standard library

Thin adapters over Go's `crypto/ecdh`, `crypto/elliptic`, and `crypto/ecdsa`
P-521 APIs. No third-party cryptography package is used.

Requires Go, Clang with libFuzzer/ASan, GNU binutils, and make. The Makefile pins
`GOTOOLCHAIN=go1.26.10`; Go downloads it if needed. `GO_VERSION` or `GOTOOLCHAIN`
can explicitly override the pin for a comparison with another Go release.

```sh
make -C modules/gostdlib CC=clang CXX=clang++
```

Build bitcoinfuzz with `-DGO_STDLIB`; the runtime module selector is `GO_STDLIB`.
The c-archive is coverage/ASan-instrumented and its cgo symbols are prefixed to
coexist with other Go modules. Inputs are borrowed only during each wrapper
call; result buffers follow bitcoinfuzz's shared `bf_result` ownership contract.

See [P-521 targets](../../RUNNING.md#p-521-targets) for the combined three-library
build, target formats, seed generation, and the native hybrid-encoding policy.
