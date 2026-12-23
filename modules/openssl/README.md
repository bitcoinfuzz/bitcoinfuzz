# OpenSSL

Build integration for OpenSSL **4.1.1**. The Makefile downloads the release,
checks its pinned SHA-256 digest, and builds a static `libcrypto.a` with ASan
and libFuzzer coverage. The module does not depend on the system OpenSSL version.

Requires Clang with libFuzzer/ASan, curl, Perl, tar, SHA-256 utilities, GNU
binutils, and make.

```sh
make -C modules/openssl CC=clang CXX=clang++
```

Build bitcoinfuzz with `-DOPENSSL`; the runtime module selector is `OPENSSL`.
The top-level Makefile adds the required `-ldl -pthread` link dependencies.
