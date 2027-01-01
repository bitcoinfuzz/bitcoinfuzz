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
`RUST_MINISCRIPT_PR`, `RUST_MINISCRIPT_REPO`) are also supported (both on the
command line and from the environment, e.g. when building via
`scripts/auto_build.py`). Generic `COMMIT`/`BRANCH`/`PR`/`REPO` variables are
only honored when passed on the `make` command line (environment values are
ignored) and only when no `RUST_MINISCRIPT_*` variable is set.
