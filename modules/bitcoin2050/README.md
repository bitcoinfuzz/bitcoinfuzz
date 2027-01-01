# Bitcoin 2050 module

Upstream: [bitcoin-2050](https://github.com/bitcoin-2050), a Bitcoin full node
written in Rust. The module uses its libraries as published on crates.io, pinned
to an exact version. They do not use Bitcoin Core's code or libbitcoinkernel;
ECDSA and Schnorr signatures go through libsecp256k1.

| Crate | Targets |
| --- | --- |
| [bitcoin2050-script](https://crates.io/crates/bitcoin2050-script) | `verify_script` |

## Build

```bash
cd modules/bitcoin2050
make
export CXXFLAGS="$CXXFLAGS -DBITCOIN2050"
```
