all: module.a

ifeq ($(origin CC), default)
CC := clang
endif
ifeq ($(origin CXX), default)
CXX := clang++
endif

override CXXFLAGS += -Wall -Wextra -std=c++20 -O1 -g -fPIC \
                    -fsanitize=address,fuzzer-no-link \
                    -I ../../include -I build/include -I source/include

OPENSSL_VERSION := 4.1.1
OPENSSL_SHA256 := cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
OPENSSL_ARCHIVE := openssl-$(OPENSSL_VERSION).tar.gz
OPENSSL_URL := https://github.com/openssl/openssl/releases/download/openssl-$(OPENSSL_VERSION)/$(OPENSSL_ARCHIVE)
OPENSSL_CFLAGS := -O1 -g -fPIC -fsanitize=address,fuzzer-no-link
OPENSSL_LIB := build/libcrypto.a

$(OPENSSL_ARCHIVE):
	curl --fail --location $(OPENSSL_URL) --output $@.tmp
	printf '%s  %s\n' '$(OPENSSL_SHA256)' '$@.tmp' | sha256sum --check -
	mv $@.tmp $@

source/.unpacked: $(OPENSSL_ARCHIVE)
	mkdir -p source
	tar -xzf $< --strip-components=1 -C source
	touch $@

build/Makefile: source/.unpacked Makefile
	mkdir -p build
	cd build && CC="$(CC)" CFLAGS="$(OPENSSL_CFLAGS)" \
		perl ../source/Configure no-shared no-tests no-apps no-module

$(OPENSSL_LIB): build/Makefile
	$(MAKE) -C build build_generated
	$(MAKE) -C build libcrypto.a

# Waiting for libcrypto also guarantees that generated OpenSSL headers exist.
module.o: module.cpp module.h ../../include/bitcoinfuzz/basemodule.h \
          ../../include/bitcoinfuzz/result.h $(OPENSSL_LIB)
	$(CXX) $(CXXFLAGS) -c module.cpp -o $@

module.a: module.o $(OPENSSL_LIB)
	bash ../../scripts/merge.sh $@ $(OPENSSL_LIB) module.o

format:
	clang-format -i module.cpp module.h

check-format:
	clang-format -Werror --fail-on-incomplete-format -n module.cpp module.h

clean:
	rm -f module.o module.a
	rm -rf build

.PHONY: all format check-format clean
.DELETE_ON_ERROR:
