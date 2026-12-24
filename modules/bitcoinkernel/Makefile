all: module.a

CXXFLAGS += -Wall -Wextra -std=c++20 -fsanitize=address,fuzzer-no-link -O1 -I ../../include

BITCOIN_DIR := bitcoin
BITCOINKERNEL_URL ?= https://github.com/bitcoin/bitcoin.git
KERNEL_BUILD_DIR := $(BITCOIN_DIR)/build-kernel
KERNEL_LIB := $(KERNEL_BUILD_DIR)/lib/libbitcoinkernel.a

SYMBOL_PREFIX ?= bitcoinkernel

# Detect objcopy command
OBJCOPY := $(shell command -v objcopy 2> /dev/null)
ifeq ($(OBJCOPY),)
$(error objcopy not found. Install with: apt-get install binutils)
endif

# Resolve Version Reference
DEFAULT_REF:= master
BITCOINKERNEL_REF ?=
ifeq ($(strip $(BITCOINKERNEL_REF)),)
$(warning BITCOINKERNEL_REF not set. Defaulting to $(DEFAULT_REF).)
BITCOINKERNEL_REF := $(DEFAULT_REF)
endif

# libbitcoinkernel bundles a full copy of Bitcoin Core's consensus/validation
# code (validation.cpp, secp256k1, ...) as plain, non-weak symbols. Other
# modules (e.g. modules/bitcoin) embed their own copy of the same code, so
# linking both into one binary causes multiple-definition errors. Prefix
# every symbol in the kernel library so it can't collide. Same pattern as
# modules/bitcoinkernelvariant/Makefile.
bitcoinkernel_symbols.map: $(KERNEL_LIB)
	@echo "Generating symbol map for $(SYMBOL_PREFIX)..."
	@{ \
		nm -g --defined-only $(KERNEL_LIB) | awk '{print $$3}'; \
		nm --defined-only $(KERNEL_LIB) | awk '$$2 == "n" {print $$3}'; \
	} | grep -Ev '^$$' | sort -u | while read sym; do \
		echo "$$sym $(SYMBOL_PREFIX)_$$sym"; \
	done > $@
	@sort -u -o $@ $@
	@echo "Generated $$(wc -l < $@) symbol mappings"

module.a: $(KERNEL_LIB) bitcoinkernel_symbols.map module.o
	bash ../../scripts/merge.sh module_temp.a $(KERNEL_LIB) module.o
	$(OBJCOPY) --redefine-syms=bitcoinkernel_symbols.map module_temp.a module.a
	rm -f module_temp.a
	ranlib module.a

# AFL images keep afl-clang-fast as CC and CXX for the harness. Bitcoin Core tip
# needs Clang 19 or newer. Set these so kernel cmake does not use the wrappers.
BITCOINKERNEL_CMAKE_CC ?= $(CC)
BITCOINKERNEL_CMAKE_CXX ?= $(CXX)

$(KERNEL_LIB): bitcoin-sync
	cd $(BITCOIN_DIR) && \
	cmake -S . -B build-kernel -G "Unix Makefiles" \
		-DCMAKE_C_COMPILER=$(BITCOINKERNEL_CMAKE_CC) \
		-DCMAKE_CXX_COMPILER=$(BITCOINKERNEL_CMAKE_CXX) \
		-DBUILD_KERNEL_LIB=ON \
		-DBUILD_SHARED_LIBS=OFF \
		-DENABLE_IPC=OFF \
		-DBUILD_BITCOIN_BIN=OFF \
		-DBUILD_DAEMON=OFF \
		-DBUILD_CLI=OFF \
		-DBUILD_TESTS=OFF \
		-DBUILD_TX=OFF \
		-DBUILD_UTIL=OFF \
		-DBUILD_KERNEL_TEST=OFF \
		-DENABLE_WALLET=OFF \
		-DBUILD_WALLET_TOOL=OFF \
		-DENABLE_EXTERNAL_SIGNER=OFF \
		-DSANITIZERS=fuzzer
	cmake --build $(KERNEL_BUILD_DIR) -j"$$(nproc)" --target bitcoinkernel

bitcoin-sync:
	bash ../../scripts/sync_kernel_checkout.sh "$(BITCOIN_DIR)" "$(BITCOINKERNEL_URL)" "$(BITCOINKERNEL_REF)"

module.o: module.cpp module.h bitcoin-sync
	$(CXX) $(CXXFLAGS) -I $(BITCOIN_DIR)/src -fPIC -c $< -o $@

format:
	clang-format -i module.h module.cpp

check-format:
	clang-format -Werror --fail-on-incomplete-format -n module.h module.cpp

clean:
	rm -rf *.o module.a module_temp.a bitcoinkernel_symbols.map bitcoin/build-kernel

.PHONY: all format check-format clean bitcoin-sync
