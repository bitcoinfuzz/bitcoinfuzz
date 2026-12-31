ifeq ($(origin CC), default)
CC := clang
endif
ifeq ($(origin CXX), default)
CXX := clang++
endif

CXXFLAGS += -Wall -Wextra -std=c++20 -O1 \
            -fsanitize=fuzzer-no-link,address -I. -I../../include

GO_VERSION ?= 1.26.10
GOTOOLCHAIN ?= go$(GO_VERSION)
export GOTOOLCHAIN

WRAPPER_DIR = gostdlib_wrapper
WRAPPER_LIB = $(WRAPPER_DIR)/libgostdlib_wrapper.a

all: module.a

module.a: module.o $(WRAPPER_LIB)
	bash ../../scripts/merge.sh $@ $(WRAPPER_LIB) module.o
	ranlib $@

$(WRAPPER_LIB): $(WRAPPER_DIR)/wrapper.go $(WRAPPER_DIR)/ffi.h $(WRAPPER_DIR)/go.mod ../../include/bitcoinfuzz/ffi.h ../../scripts/rename_cgo_symbols.sh
	cd $(WRAPPER_DIR) && CC="$(CC)" CGO_ENABLED=1 go build -asan -o libgostdlib_wrapper.a -buildmode=c-archive -tags=libfuzzer -gcflags=all=-d=libfuzzer .
	bash ../../scripts/rename_cgo_symbols.sh $@ gostdlib

module.o: module.cpp module.h $(WRAPPER_DIR)/ffi.h ../../include/bitcoinfuzz/basemodule.h ../../include/bitcoinfuzz/ffi.h ../../include/bitcoinfuzz/result.h
	$(CXX) $(CXXFLAGS) -fPIC -c module.cpp -o $@

format:
	clang-format -i module.cpp module.h $(WRAPPER_DIR)/ffi.h
	cd $(WRAPPER_DIR) && go fmt

check-format:
	clang-format -Werror --fail-on-incomplete-format -n module.cpp module.h $(WRAPPER_DIR)/ffi.h
	set -e; cd $(WRAPPER_DIR); files=$$(gofmt -l wrapper.go); if [ -n "$$files" ]; then echo "Unformatted files:"; echo "$$files"; exit 1; fi

clean:
	rm -f module.o module.a $(WRAPPER_LIB) $(WRAPPER_DIR)/libgostdlib_wrapper.h

.PHONY: all format check-format clean $(WRAPPER_LIB)
