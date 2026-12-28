# pycoin module

Upstream: [pycoin](https://github.com/richardkiss/pycoin)

## Dependencies

To run the fuzzer with the `pycoin` module, you need to install the `pycoin`
library:

```bash
cd modules/pycoin
pip install -r ./requirements.txt
```

## Supported targets

- `bip32_master_keygen`
- `bip32_deserialize_extended_key`
- `bech32_convert_bits`

## Build

```bash
cd modules/pycoin
make
export CXXFLAGS="$CXXFLAGS -DPYCOIN"
```
