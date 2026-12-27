# pyshrincs module

Upstream: [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), the
SHRINCS reference implementation in `impl/shrincs.py`, at commit `f6ec72b`.
shrincs-bip is not packaged at that commit, so it is installed from the
`pyproject-f6ec72b` branch of
[ekzyis/shrincs-bip](https://github.com/ekzyis/shrincs-bip), which only adds
packaging on top of it.

Used by the `shrincs_sign` and `shrincs_verify` targets. The reference
implementation is deliberately naive: every `shrincs_sign` input costs at least
one XMSS root computation in pure Python, seconds per input. `shrincs_sign`
needs it, as SHRINCS_C is the only other signer. `shrincs_verify` can be fuzzed
without it, and its findings replayed with it:

```bash
MODULES="SHRINCS_C,HASHSTONE" FUZZ=shrincs_verify ./bitcoinfuzz -max_len=32768
```

A stateless signature takes 5777 bytes, more than libFuzzer's default
`-max_len` of 4096.

## Dependencies

```bash
cd modules/pyshrincs
pip install -r ./requirements.txt
```

## Build

```bash
cd modules/pyshrincs
make
export CXXFLAGS="$CXXFLAGS -DPYSHRINCS"
```
