CXXFLAGS += -Wall -Wextra -std=c++20 -O2 -I. -I ../../include -I./decredsecp256k1_wrapper

SYMBOL_PREFIX ?= decredsecp256k1

all: module.a

module.a: module.o decredsecp256k1_wrapper/libdecredsecp256k1_wrapper.a
	bash ../../scripts/merge.sh module.a decredsecp256k1_wrapper/libdecredsecp256k1_wrapper.a module.o
	ranlib module.a

decredsecp256k1_wrapper/libdecredsecp256k1_wrapper.a:
	cd decredsecp256k1_wrapper && go build -o libdecredsecp256k1_wrapper.a -buildmode=c-archive -tags=libfuzzer -gcflags=all=-d=libfuzzer wrapper.go
	bash ../../scripts/rename_cgo_symbols.sh decredsecp256k1_wrapper/libdecredsecp256k1_wrapper.a $(SYMBOL_PREFIX)

module.o: module.cpp
	$(CXX) $(CXXFLAGS) -fPIC -c module.cpp -o module.o

format:
	clang-format -i ./module.cpp ./module.h
	cd decredsecp256k1_wrapper && go fmt

check-format:
	clang-format -Werror --fail-on-incomplete-format -n ./module.cpp ./module.h
	set -e; cd decredsecp256k1_wrapper; files=$$(gofmt -l .); if [ -n "$$files" ]; then echo "Unformatted files:"; echo "$$files"; exit 1; fi

clean:
	rm -f *.o *.a decredsecp256k1_wrapper/*.a

.PHONY: all clean format check-format decredsecp256k1_wrapper/libdecredsecp256k1_wrapper.a
