all: module.a

CXXFLAGS += -Wall -Wextra -O2 -std=c++20 -I ../../include
# An explicit --target keeps RUSTFLAGS (sanitizer/sancov) off proc-macro crates
# and build scripts, which cannot be built with sanitizers.
RUST_TARGET ?= $(shell rustc +nightly -vV | sed -n 's/^host: //p')
RUST_LIB_PATH := ./rust_bitcoin_lib/target/$(RUST_TARGET)/release/librust_bitcoin_lib.a

# Namespace this module's vendored libsecp256k1 so it can be linked alongside
# other Rust modules pinning the same secp256k1-sys version.
SYMBOL_PREFIX ?= rustbitcoin

RUST_BITCOIN_DEFAULT_REPO := https://github.com/rust-bitcoin/rust-bitcoin.git

# Generic COMMIT/BRANCH/PR/REPO are common environment variable names; ignore
# them when inherited from the environment so a plain `make` never silently
# enables an override.
CLI_COMMIT :=
CLI_BRANCH :=
CLI_PR :=
CLI_REPO :=
ifeq ($(origin COMMIT),command line)
CLI_COMMIT := $(COMMIT)
endif
ifeq ($(origin BRANCH),command line)
CLI_BRANCH := $(BRANCH)
endif
ifeq ($(origin PR),command line)
CLI_PR := $(PR)
endif
ifeq ($(origin REPO),command line)
CLI_REPO := $(REPO)
endif

# Fall back to generic CLI variables only when no module-prefixed variable is set.
RUST_BITCOIN_PREFIXED_OVERRIDE := $(strip $(RUST_BITCOIN_COMMIT)$(RUST_BITCOIN_BRANCH)$(RUST_BITCOIN_PR)$(RUST_BITCOIN_REPO))
ifneq ($(RUST_BITCOIN_PREFIXED_OVERRIDE),)
RUST_BITCOIN_EFF_COMMIT := $(RUST_BITCOIN_COMMIT)
RUST_BITCOIN_EFF_BRANCH := $(RUST_BITCOIN_BRANCH)
RUST_BITCOIN_EFF_PR := $(RUST_BITCOIN_PR)
RUST_BITCOIN_EFF_REPO := $(RUST_BITCOIN_REPO)
else
RUST_BITCOIN_EFF_COMMIT := $(CLI_COMMIT)
RUST_BITCOIN_EFF_BRANCH := $(CLI_BRANCH)
RUST_BITCOIN_EFF_PR := $(CLI_PR)
RUST_BITCOIN_EFF_REPO := $(CLI_REPO)
endif

RUST_BITCOIN_OVERRIDE := $(strip $(RUST_BITCOIN_EFF_COMMIT)$(RUST_BITCOIN_EFF_BRANCH)$(RUST_BITCOIN_EFF_PR)$(RUST_BITCOIN_EFF_REPO))

ifneq ($(RUST_BITCOIN_OVERRIDE),)
CARGO_MANIFEST_FLAGS := --manifest-path target/override/Cargo.toml --target-dir target
else
CARGO_MANIFEST_FLAGS :=
endif

$(RUST_LIB_PATH):
ifneq ($(RUST_BITCOIN_OVERRIDE),)
	COMMIT='$(RUST_BITCOIN_EFF_COMMIT)' \
	BRANCH='$(RUST_BITCOIN_EFF_BRANCH)' \
	PR='$(RUST_BITCOIN_EFF_PR)' \
	REPO='$(RUST_BITCOIN_EFF_REPO)' \
		bash ../../scripts/cargo_override.sh \
			./rust_bitcoin_lib/Cargo.toml \
			$(RUST_BITCOIN_DEFAULT_REPO) \
			./rust_bitcoin_lib/target/override/Cargo.toml
endif
	cd rust_bitcoin_lib && \
	RUSTFLAGS="\
		-Z sanitizer=address \
		-C passes=sancov-module \
		-C llvm-args=-sanitizer-coverage-inline-8bit-counters \
		-C llvm-args=-sanitizer-coverage-trace-compares \
		-C llvm-args=-sanitizer-coverage-pc-table \
		-C llvm-args=-sanitizer-coverage-level=4 \
		-C llvm-args=-simplifycfg-branch-fold-threshold=0" \
	cargo +nightly build --release $(CARGO_MANIFEST_FLAGS) --target $(RUST_TARGET)

cargo: $(RUST_LIB_PATH)

module.a: module.o $(RUST_LIB_PATH)
	bash ../../scripts/merge.sh module.a $(RUST_LIB_PATH) module.o
	bash ../../scripts/rename_rust_secp_symbols.sh module.a $(SYMBOL_PREFIX)
	ranlib module.a

module.o: module.cpp module.h
	$(CXX) $(CXXFLAGS) -I . -fPIC -c module.cpp -o module.o

format:
	clang-format -i ./module.cpp ./module.h ./rust_bitcoin_lib/rust_bitcoin_lib.h
	cd rust_bitcoin_lib && cargo fmt

check-format:
	clang-format -Werror --fail-on-incomplete-format -n ./module.cpp ./module.h ./rust_bitcoin_lib/rust_bitcoin_lib.h
	cd rust_bitcoin_lib && cargo fmt --check

clean:
	rm -rf *.o module.a
	cd rust_bitcoin_lib && cargo clean

.PHONY: all cargo clean format check-format $(RUST_LIB_PATH)
