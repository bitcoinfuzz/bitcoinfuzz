all: module.a

HASHSTONE_SRC = ../../external/hashstone/src

HASHSTONE_CXXFLAGS := -std=c++20 -fsanitize=fuzzer-no-link,address -O1 -fPIC \
                      -I $(HASHSTONE_SRC)
CXXFLAGS += -Wall -Wextra $(HASHSTONE_CXXFLAGS) -I ../../include

# Only the verifier and its hash. The generic SHA-256 needs no build config.
HASHSTONE_OBJS := build/crypto/shrincs.o build/crypto/sha256.o
HASHSTONE_LIB := build/libhashstone.a
SYMBOL_PREFIX ?= hashstone

OBJCOPY := $(shell command -v objcopy 2> /dev/null)
ifeq ($(OBJCOPY),)
$(error objcopy not found. Install with: apt-get install binutils)
endif

build/%.o: $(HASHSTONE_SRC)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(HASHSTONE_CXXFLAGS) -DDISABLE_OPTIMIZED_SHA256 -c $< -o $@

$(HASHSTONE_LIB): $(HASHSTONE_OBJS)
	$(AR) rcs $@ $^

# Hashstone is a Bitcoin Core tree: prefix every global symbol it defines
# (CSHA256 and the rest) so it can link next to the bitcoin module.
hashstone_symbols.map: $(HASHSTONE_LIB)
	nm -g --defined-only $(HASHSTONE_LIB) | awk 'NF == 3 {print $$3}' | sort -u | \
		while read sym; do echo "$$sym $(SYMBOL_PREFIX)_$$sym"; done > $@

module.a: module.o $(HASHSTONE_LIB) hashstone_symbols.map
	bash ../../scripts/merge.sh module_temp.a $(HASHSTONE_LIB) module.o
	$(OBJCOPY) --redefine-syms=hashstone_symbols.map module_temp.a $@
	ranlib $@
	rm -f module_temp.a

module.o: module.cpp module.h
	$(CXX) $(CXXFLAGS) -c module.cpp -o module.o

format:
	clang-format -i ./module.cpp ./module.h

check-format:
	clang-format -Werror --fail-on-incomplete-format -n ./module.cpp ./module.h

clean:
	rm -rf *.o *.a *.map build

.PHONY: all clean format check-format
