all: module.a

SHRINCS_C_SRC = ../../external/shrincs-c/src

CFLAGS += -std=c99 -fsanitize=address,fuzzer-no-link -O1 -fPIC
CXXFLAGS += -Wall -Wextra -std=c++20 \
            -fsanitize=fuzzer-no-link,address -O1 \
            -I . \
            -I ../../include \
            -I $(SHRINCS_C_SRC)

SHRINCS_C_OBJS := build/shrincs.o build/sha256.o

build/%.o: $(SHRINCS_C_SRC)/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

module.a: module.o $(SHRINCS_C_OBJS)
	$(AR) rcs $@ $^
	ranlib $@

module.o: module.cpp module.h
	$(CXX) $(CXXFLAGS) -fPIC -c module.cpp -o module.o

format:
	clang-format -i ./module.cpp ./module.h

check-format:
	clang-format -Werror --fail-on-incomplete-format -n ./module.cpp ./module.h

clean:
	rm -rf *.o *.a build

.PHONY: all clean format check-format
