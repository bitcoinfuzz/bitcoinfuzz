CXXFLAGS += -Wall -Wextra -std=c++20 -O2 -I. -I ../../include -I./lnd_wrapper

SYMBOL_PREFIX ?= lnd

all: module.a

module.a: module.o lnd_wrapper/liblnd_wrapper.a
	bash ../../scripts/merge.sh module.a lnd_wrapper/liblnd_wrapper.a module.o
	ranlib module.a

lnd_wrapper/liblnd_wrapper.a:
	cd lnd_wrapper && go build -o liblnd_wrapper.a -buildmode=c-archive -tags=libfuzzer -gcflags=all=-d=libfuzzer wrapper.go
	bash ../../scripts/rename_cgo_symbols.sh lnd_wrapper/liblnd_wrapper.a $(SYMBOL_PREFIX)

golang: lnd_wrapper/liblnd_wrapper.a

module.o: module.cpp
	$(CXX) $(CXXFLAGS) -lscript -L. -fPIC -c module.cpp -o module.o

format:
	clang-format -i ./module.cpp ./module.h
	cd lnd_wrapper && go fmt

check-format:
	clang-format -Werror --fail-on-incomplete-format -n ./module.cpp ./module.h
	set -e; cd lnd_wrapper; files=$$(gofmt -l .); if [ -n "$$files" ]; then echo "Unformatted files:"; echo "$$files"; exit 1; fi

clean:
	rm -f *.o *.a

.PHONY: all golang clean format check-format lnd_wrapper/liblnd_wrapper.a
