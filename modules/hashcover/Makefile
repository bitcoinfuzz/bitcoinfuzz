all: module.a

HASHCOVER_SRC = ../../external/hashcover/src

HASHCOVER_CXXFLAGS := -std=c++20 -fsanitize=fuzzer-no-link,address -O1 -fPIC \
                      -I $(HASHCOVER_SRC)
CXXFLAGS += -Wall -Wextra $(HASHCOVER_CXXFLAGS) -I ../../include

# Only the verifier and its hash. The generic SHA-256 needs no build config.
HASHCOVER_OBJS := build/crypto/shrincs.o build/crypto/sha256.o
HASHCOVER_LIB := build/libhashcover.a
SYMBOL_PREFIX ?= hashcover

OBJCOPY := $(shell command -v objcopy 2> /dev/null)
ifeq ($(OBJCOPY),)
$(error objcopy not found. Install with: apt-get install binutils)
endif

build/%.o: $(HASHCOVER_SRC)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(HASHCOVER_CXXFLAGS) -DDISABLE_OPTIMIZED_SHA256 -c $< -o $@

$(HASHCOVER_LIB): $(HASHCOVER_OBJS)
	$(AR) rcs $@ $^

# Hashcover is a Bitcoin Core tree: prefix every global symbol it defines
# (CSHA256 and the rest) so it can link next to the bitcoin module.
hashcover_symbols.map: $(HASHCOVER_LIB)
	nm -g --defined-only $(HASHCOVER_LIB) | awk 'NF == 3 {print $$3}' | sort -u | \
		while read sym; do echo "$$sym $(SYMBOL_PREFIX)_$$sym"; done > $@

module.a: module.o $(HASHCOVER_LIB) hashcover_symbols.map
	bash ../../scripts/merge.sh module_temp.a $(HASHCOVER_LIB) module.o
	$(OBJCOPY) --redefine-syms=hashcover_symbols.map module_temp.a $@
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
