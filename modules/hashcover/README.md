# hashcover module

Upstream: [bitcoin-hashcover/bitcoin](https://github.com/bitcoin-hashcover/bitcoin),
branch `p2mr-checkshrincs`, pinned as the shallow `external/hashcover`
submodule. Only its SHRINCS verifier (`src/crypto/shrincs.cpp`) and SHA-256 are
built; their symbols are prefixed with `hashcover_` so the module links next to
the bitcoin module.

Used by the `shrincs_verify` target. Hashcover implements verification only.

## Build

```bash
git submodule update --init --depth 1 external/hashcover
cd modules/hashcover
make
export CXXFLAGS="$CXXFLAGS -DHASHCOVER"
```
