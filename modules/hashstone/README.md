# hashstone module

Upstream: [bitcoin-hashstone/bitcoin](https://github.com/bitcoin-hashstone/bitcoin),
branch `p2mr-checkshrincs`, pinned as the shallow `external/hashstone`
submodule. Only its SHRINCS verifier (`src/crypto/shrincs.cpp`) and SHA-256 are
built; their symbols are prefixed with `hashstone_` so the module links next to
the bitcoin module.

Used by the `shrincs_verify` target. Hashstone implements verification only.

## Build

```bash
git submodule update --init --depth 1 external/hashstone
cd modules/hashstone
make
export CXXFLAGS="$CXXFLAGS -DHASHSTONE"
```
