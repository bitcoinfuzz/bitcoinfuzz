# pyshrincs module

Upstream: [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), the
SHRINCS reference implementation in `impl/shrincs.py`, at commit `f6ec72b`.
shrincs-bip is not packaged at that commit, so it is installed from the
`pyproject-f6ec72b` branch of
[ekzyis/shrincs-bip](https://github.com/ekzyis/shrincs-bip), which only adds
packaging on top of it.

Used by the `shrincs_sign` target. The reference implementation is
deliberately naive: every `shrincs_sign` input costs at least one XMSS root
computation in pure Python, seconds per input. `shrincs_sign` needs it, as
SHRINCS_C is the only other signer.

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
