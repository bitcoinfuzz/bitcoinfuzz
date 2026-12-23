# pyshrincs module

Upstream: [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), the
SHRINCS reference implementation in `impl/shrincs.py`, at commit `f6ec72b`.
shrincs-bip is not packaged at that commit, so it is installed from the
`pyproject-f6ec72b` branch of
[ekzyis/shrincs-bip](https://github.com/ekzyis/shrincs-bip), which adds a
`pyproject.toml` on top of it and changes nothing else.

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
