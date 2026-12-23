all: module.a

ifeq ($(origin CC),default)
CC = clang
endif
ifeq ($(origin CXX),default)
CXX = clang++
endif

P521_REVISION := 155bd1c10d5bc6cf402217fe081f4dc638a8f039
P521_SOURCE_STAMP := .source-$(P521_REVISION)
P521_HEADER := p521-exp/include/p521.h
P521_BUILD := $(abspath build)
P521_LIB := $(P521_BUILD)/libp521.a
P521_SOURCES := $(wildcard p521-exp/src/*.c p521-exp/src/*.h)
P521_CFLAGS := -O1 -g -std=c99 -Wall -Wextra -fPIC \
               -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address

CXXFLAGS += -Wall -Wextra -std=c++20 -O1 -g -fPIC \
            -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address \
            -I ../../include -I p521-exp/include

$(P521_SOURCE_STAMP): Makefile
	@if [ -e p521-exp ]; then \
		test "$$(git -C p521-exp rev-parse HEAD)" = "$(P521_REVISION)" || \
		{ printf '%s\n' 'p521-exp must be at $(P521_REVISION); existing checkout left unchanged' >&2; exit 1; }; \
	else \
		git clone --no-checkout https://github.com/Davidson-Souza/p521-exp.git p521-exp && \
		git -C p521-exp checkout --detach $(P521_REVISION) || exit $$?; \
	fi
	@test -f $(P521_HEADER)
	@touch $@

$(P521_HEADER): | $(P521_SOURCE_STAMP)
	@test -f $@

$(P521_LIB): $(P521_SOURCE_STAMP) $(P521_HEADER) $(P521_SOURCES) Makefile
	$(MAKE) -C p521-exp BACKEND=58 BUILD="$(P521_BUILD)" \
		CC="$(CC)" AR="$(AR)" CFLAGS="$(P521_CFLAGS)" "$(P521_LIB)"

module.o: module.cpp module.h $(P521_HEADER) \
          ../../include/bitcoinfuzz/basemodule.h ../../include/bitcoinfuzz/result.h
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c module.cpp -o $@

module.a: $(P521_LIB) module.o
	bash ../../scripts/merge.sh $@ $(P521_LIB) module.o

format:
	clang-format -i module.cpp module.h

check-format:
	clang-format -Werror --fail-on-incomplete-format -n module.cpp module.h

clean:
	rm -f module.o module.a
	rm -rf build

.PHONY: all format check-format clean
