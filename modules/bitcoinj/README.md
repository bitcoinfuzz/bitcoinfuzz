# bitcoinj module

Upstream: [bitcoinj](https://github.com/bitcoinj/bitcoinj)

## Supported targets

- `bip32_master_keygen`
- `bip32_deserialize_extended_key`
- `address_parse`

## Build

```bash
cd modules/bitcoinj
make
export CXXFLAGS="$CXXFLAGS -DBITCOINJ"
```
