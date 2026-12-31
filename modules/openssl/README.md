# OpenSSL

Thin P-521 adapters over OpenSSL's EVP key import, private/public key checks,
SEC1 conversion, and raw-digest ECDSA verification APIs. Raw `r || s` signatures
are converted with OpenSSL's own `ECDSA_SIG` encoder; the adapter does not hash
digests, normalize scalars, or implement signature verification.

Requires Clang with libFuzzer/ASan, curl, Perl, tar, SHA-256 utilities, GNU
binutils, and make. The Makefile downloads OpenSSL **4.1.1**, checks its pinned
SHA-256 digest, and builds a static, instrumented `libcrypto.a`. The module does
not depend on the system OpenSSL version. Its EVP private-key import relies on
OpenSSL 4.1's native public-key derivation.

```sh
make -C modules/openssl CC=clang CXX=clang++
```

Build bitcoinfuzz with `-DOPENSSL`; the runtime module selector is `OPENSSL`.
The top-level Makefile adds the required `-ldl -pthread` link dependencies.

OpenSSL's documented X9.62 hybrid-point support differs from Go and p521-exp.
The adapter skips only successful hybrid results; malformed hybrids and invalid
signatures remain compared. See [P-521 targets](../../RUNNING.md#p-521-targets)
for the specification references, full input contract, combined build, and seeds.
