# rust-bitcoin module

Upstream: [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin)

## Build

```bash
cd modules/rustbitcoin
make
export CXXFLAGS="$CXXFLAGS -DRUST_BITCOIN"
```

## Overriding the upstream commit

By default, the module builds the commit pinned in `rust_bitcoin_lib/Cargo.toml`.
To build against a different revision without modifying tracked files, pass one of
`COMMIT`, `BRANCH`, or `PR` (optionally with `REPO` for a fork):

```bash
make COMMIT=<commit-sha>
make BRANCH=<branch-name>
make PR=<pr-number>
make REPO=https://github.com/<user>/rust-bitcoin.git BRANCH=<branch-name>
```

Module-prefixed variables (`RUST_BITCOIN_COMMIT`, `RUST_BITCOIN_BRANCH`,
`RUST_BITCOIN_PR`, `RUST_BITCOIN_REPO`) are also supported and take precedence
when building multiple modules via `scripts/auto_build.py`.
