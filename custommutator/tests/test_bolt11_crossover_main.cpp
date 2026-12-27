#include "../mutators/bolt11.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>

extern "C" size_t LLVMFuzzerMutate(uint8_t *, size_t size, size_t) {
  return size;
}

int main() {
  const std::string input =
      bech32::Encode(bech32::Encoding::BECH32, "ab", {1, 2});

  assert(input.size() >= 9);

  std::array<uint8_t, 9> output{};
  std::array<bool, 2> branches_tested{};

  for (unsigned seed = 0;
       seed < 100 && (!branches_tested[0] || !branches_tested[1]); ++seed) {
    std::srand(seed);
    int branch = std::rand() % 2;

    if (branches_tested[branch]) {
      continue;
    }

    size_t result = LLVMFuzzerCustomCrossOver(
        reinterpret_cast<const uint8_t *>(input.data()), input.size(),
        reinterpret_cast<const uint8_t *>(input.data()), input.size(),
        output.data(), output.size(), seed);

    assert(result == 0);
    branches_tested[branch] = true;
  }

  assert(branches_tested[0] && branches_tested[1]);

  std::printf("BOLT11 crossover regression tests passed\n");
}