#include "../mutators/bolt11.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>

extern "C" size_t LLVMFuzzerMutate(uint8_t *, size_t size, size_t) {
  return size;
}

// Find a seed selecting the requested outer branch and overwrite_part().
unsigned find_overwrite_seed(int expected_branch) {
  for (unsigned seed = 0; seed < 100000; ++seed) {
    std::srand(seed);
    int branch = std::rand() % 2;
    unsigned crossover_seed = static_cast<unsigned>(std::rand());

    std::srand(crossover_seed);
    int crossover_strategy = std::rand() % 2;

    if (branch == expected_branch && crossover_strategy == 0) {
      return seed;
    }
  }

  assert(false && "Could not find a seed selecting overwrite_part()");
  return 0;
}

unsigned find_branch_seed(int expected_branch) {
  for (unsigned seed = 0; seed < 100000; ++seed) {
    std::srand(seed);
    if (std::rand() % 2 == expected_branch) {
      return seed;
    }
  }

  assert(false && "Could not find requested crossover branch");
  return 0;
}

int main() {
  const std::string input =
      bech32::Encode(bech32::Encoding::BECH32, "ab", {1, 2});

  std::array<uint8_t, 9> output{};

  // Exercise both outer branches with overwrite_part selected.
  for (int branch = 0; branch < 2; ++branch) {
    unsigned seed = find_overwrite_seed(branch);

    size_t result = LLVMFuzzerCustomCrossOver(
        reinterpret_cast<const uint8_t *>(input.data()), input.size(),
        reinterpret_cast<const uint8_t *>(input.data()), input.size(),
        output.data(), output.size(), seed);

    assert(result == 0);
  }

  // HRP crossover with exactly zero bytes available for the HRP.
  unsigned hrp_seed = find_branch_seed(1);
  std::array<uint8_t, 10> boundary_output{};

  size_t boundary_result = LLVMFuzzerCustomCrossOver(
      reinterpret_cast<const uint8_t *>(input.data()), input.size(),
      reinterpret_cast<const uint8_t *>(input.data()), input.size(),
      boundary_output.data(), boundary_output.size(), hrp_seed);

  assert(boundary_result == 0);

  std::printf("BOLT11 crossover regression tests passed\n");
}
