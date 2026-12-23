# Go standard library

Build integration for Go's standard library, pinned to Go **1.26.10**.
No third-party cryptography package is used.

Requires Go, Clang with libFuzzer/ASan, GNU binutils, and make. Go downloads
the pinned toolchain if needed; `GO_VERSION` or `GOTOOLCHAIN` can explicitly
override it for a comparison with another release.

```sh
make -C modules/gostdlib CC=clang CXX=clang++
```

Build bitcoinfuzz with `-DGO_STDLIB`; the runtime module selector is `GO_STDLIB`.
The c-archive is coverage/ASan-instrumented and its cgo symbols are prefixed to
coexist with other Go modules.
