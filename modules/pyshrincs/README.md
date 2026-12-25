# pyshrincs module

Upstream: [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), the
SHRINCS reference implementation in `impl/shrincs.py`, at commit `f6ec72b`.
shrincs-bip is not packaged at that commit, so it is installed from the
`pyproject-f6ec72b` branch of
[ekzyis/shrincs-bip](https://github.com/ekzyis/shrincs-bip), which adds a
`pyproject.toml` on top of it and changes nothing else.

Used by the `shrincs_sign` and `shrincs_verify` targets. The reference
implementation is deliberately naive: every `shrincs_sign` input costs at least one XMSS root
computation in pure Python. Leave it out with `MODULES=` for fast fuzzing and
replay the findings with it.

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
