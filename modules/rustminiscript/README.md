# rust-miniscript module

Upstream: [rust-miniscript](https://git.rust-bitcoin.org/rust-bitcoin/rust-miniscript)

## Build

```bash
cd modules/rustminiscript
make
export CXXFLAGS="$CXXFLAGS -DRUST_MINISCRIPT"
```

## Overriding the upstream commit

By default, the module builds the commit pinned in `rust_miniscript_lib/Cargo.toml`.
To build against a different revision without modifying tracked files, pass one of
`COMMIT`, `BRANCH`, or `PR` (optionally with `REPO` for a fork):

```bash
make COMMIT=<commit-sha>
make BRANCH=<branch-name>
make PR=<pr-number>
make REPO=https://github.com/<user>/rust-miniscript.git BRANCH=<branch-name>
```

Module-prefixed variables (`RUST_MINISCRIPT_COMMIT`, `RUST_MINISCRIPT_BRANCH`,
`RUST_MINISCRIPT_PR`, `RUST_MINISCRIPT_REPO`) are also supported and take precedence
when building multiple modules via `scripts/auto_build.py`.
