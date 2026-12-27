# shrincsc module

Upstream: [21Fruits/shrincs-c](https://github.com/21Fruits/shrincs-c), pinned
as the `external/shrincs-c` submodule.

Used by the `shrincs_sign` and `shrincs_verify` targets.

## Build

```bash
git submodule update --init external/shrincs-c
cd modules/shrincsc
make
export CXXFLAGS="$CXXFLAGS -DSHRINCS_C"
```
