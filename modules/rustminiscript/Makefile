all: module.a

CXXFLAGS += -Wall -Wextra -O2 -std=c++20 -I ../../include
RUST_MINISCRIPT_LIB_PATH := ./rust_miniscript_lib/target/release/librust_miniscript_lib.a

# Namespace this module's vendored libsecp256k1 so it can be linked alongside
# other Rust modules pinning the same secp256k1-sys version.
SYMBOL_PREFIX ?= rustminiscript

RUST_MINISCRIPT_DEFAULT_REPO := https://git.rust-bitcoin.org/rust-bitcoin/rust-miniscript.git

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
RUST_MINISCRIPT_PREFIXED_OVERRIDE := $(strip $(RUST_MINISCRIPT_COMMIT)$(RUST_MINISCRIPT_BRANCH)$(RUST_MINISCRIPT_PR)$(RUST_MINISCRIPT_REPO))
ifneq ($(RUST_MINISCRIPT_PREFIXED_OVERRIDE),)
RUST_MINISCRIPT_EFF_COMMIT := $(RUST_MINISCRIPT_COMMIT)
RUST_MINISCRIPT_EFF_BRANCH := $(RUST_MINISCRIPT_BRANCH)
RUST_MINISCRIPT_EFF_PR := $(RUST_MINISCRIPT_PR)
RUST_MINISCRIPT_EFF_REPO := $(RUST_MINISCRIPT_REPO)
else
RUST_MINISCRIPT_EFF_COMMIT := $(CLI_COMMIT)
RUST_MINISCRIPT_EFF_BRANCH := $(CLI_BRANCH)
RUST_MINISCRIPT_EFF_PR := $(CLI_PR)
RUST_MINISCRIPT_EFF_REPO := $(CLI_REPO)
endif

RUST_MINISCRIPT_OVERRIDE := $(strip $(RUST_MINISCRIPT_EFF_COMMIT)$(RUST_MINISCRIPT_EFF_BRANCH)$(RUST_MINISCRIPT_EFF_PR)$(RUST_MINISCRIPT_EFF_REPO))

ifneq ($(RUST_MINISCRIPT_OVERRIDE),)
CARGO_MANIFEST_FLAGS := --manifest-path target/override/Cargo.toml --target-dir target
else
CARGO_MANIFEST_FLAGS :=
endif

$(RUST_MINISCRIPT_LIB_PATH):
ifneq ($(RUST_MINISCRIPT_OVERRIDE),)
	COMMIT='$(RUST_MINISCRIPT_EFF_COMMIT)' \
	BRANCH='$(RUST_MINISCRIPT_EFF_BRANCH)' \
	PR='$(RUST_MINISCRIPT_EFF_PR)' \
	REPO='$(RUST_MINISCRIPT_EFF_REPO)' \
		bash ../../scripts/cargo_override.sh \
			./rust_miniscript_lib/Cargo.toml \
			$(RUST_MINISCRIPT_DEFAULT_REPO) \
			./rust_miniscript_lib/target/override/Cargo.toml
endif
	cd rust_miniscript_lib && \
	RUSTFLAGS="\
		-Z sanitizer=address \
		-C passes=sancov-module \
		-C llvm-args=-sanitizer-coverage-inline-8bit-counters \
		-C llvm-args=-sanitizer-coverage-trace-compares \
		-C llvm-args=-sanitizer-coverage-pc-table \
		-C llvm-args=-sanitizer-coverage-level=4 \
		-C llvm-args=-simplifycfg-branch-fold-threshold=0" \
	cargo +nightly build --release $(CARGO_MANIFEST_FLAGS)

cargo: $(RUST_MINISCRIPT_LIB_PATH)

module.a: module.o $(RUST_MINISCRIPT_LIB_PATH)
	bash ../../scripts/merge.sh module.a $(RUST_MINISCRIPT_LIB_PATH) module.o
	bash ../../scripts/rename_rust_secp_symbols.sh module.a $(SYMBOL_PREFIX)
	ranlib module.a

module.o: module.cpp module.h
	$(CXX) $(CXXFLAGS) -I . -fPIC -c module.cpp -o module.o

format:
	clang-format -i ./module.cpp ./module.h ./rust_miniscript_lib/rust_miniscript_lib.h
	cd rust_miniscript_lib && cargo fmt

check-format:
	clang-format -Werror --fail-on-incomplete-format -n ./module.cpp ./module.h ./rust_miniscript_lib/rust_miniscript_lib.h
	cd rust_miniscript_lib && cargo fmt --check

clean:
	rm -rf *.o module.a
	cd rust_miniscript_lib && cargo clean

.PHONY: all cargo clean format check-format $(RUST_MINISCRIPT_LIB_PATH)
