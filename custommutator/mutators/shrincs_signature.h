#ifndef BITCOINFUZZ_CUSTOMMUTATOR_SHRINCS_SIGNATURE_H
#define BITCOINFUZZ_CUSTOMMUTATOR_SHRINCS_SIGNATURE_H

// Signs with the shrincs-c build of the SHRINCS_C module. A second copy here
// would win at link time over the instrumented one the module tests.
#ifndef SHRINCS_C
#error "CUSTOM_MUTATOR_SHRINCS_SIGNATURE requires -DSHRINCS_C"
#endif

#include <external/shrincs-c/src/shrincs.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <random>
#include <utility>
#include <vector>

extern "C" size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize);

namespace shrincs_mutator {
// The shrincs_verify input: pubkey[48] || ctx_len[2, BE] ||
// message_len[2, BE] || ctx || message || signature.
constexpr size_t HEADER_SIZE = SHRINCS_PUBKEY_BYTES + 4;

// Unbalanced depths around the leaf depths where the encoded leaf index grows
// a byte, balanced ones small enough to compute their auth paths quickly.
constexpr std::array<std::array<uint8_t, 2>, 15> STRUCTURES{{{0, 1},
                                                             {0, 2},
                                                             {0, 3},
                                                             {0, 8},
                                                             {0, 9},
                                                             {0, 31},
                                                             {0, 32},
                                                             {0, 33},
                                                             {0, 64},
                                                             {0, 65},
                                                             {0, 255},
                                                             {1, 1},
                                                             {1, 2},
                                                             {1, 4},
                                                             {1, 6}}};
constexpr size_t KEY_SEEDS = 4;

struct Key {
  std::array<uint8_t, SHRINCS_SECKEY_BYTES> seckey;
  std::array<uint8_t, SHRINCS_PUBKEY_BYTES> pubkey;
};

// Keygen computes a height-9 XMSS root, so keys come from a small pool and are
// generated once.
inline const Key &GetKey(size_t seed_index, size_t structure_index) {
  static std::map<std::pair<size_t, size_t>, Key> keys;
  const auto [it, inserted] =
      keys.try_emplace({seed_index, structure_index}, Key{});
  if (inserted) {
    std::array<uint8_t, SHRINCS_SEED_BYTES> seed;
    for (size_t i = 0; i < seed.size(); ++i)
      seed[i] = static_cast<uint8_t>(seed_index * seed.size() + i);
    if (shrincs_keygen(it->second.seckey.data(), it->second.pubkey.data(),
                       seed.data(),
                       STRUCTURES[structure_index].data()) != SHRINCS_OK)
      std::abort();
  }
  return it->second;
}

inline uint64_t Leaves(const std::array<uint8_t, 2> &structure) {
  return structure[0] == SHRINCS_SHAPE_BALANCED ? uint64_t{1} << structure[1]
                                                : uint64_t{structure[1]} + 1;
}

// Changes the signature in one place: a random bit, the indicator byte, or its
// length by one byte.
inline void Corrupt(std::vector<uint8_t> &sig, std::mt19937_64 &rng) {
  switch (rng() % 4) {
  case 0:
    sig[rng() % sig.size()] ^= static_cast<uint8_t>(1u << (rng() % 8));
    break;
  case 1:
    sig[0] = static_cast<uint8_t>(rng());
    break;
  case 2:
    sig.pop_back();
    break;
  case 3:
    sig.push_back(static_cast<uint8_t>(rng()));
    break;
  }
}
} // namespace shrincs_mutator

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *fuzz_data, size_t size,
                                          size_t max_size, unsigned int seed) {
  using namespace shrincs_mutator;
  size_t new_size = LLVMFuzzerMutate(fuzz_data, size, max_size);

  std::mt19937_64 rng(seed);
  // Mostly keep the plain mutation: it mutates the signatures this mutator
  // wrote earlier and reaches inputs no signer produces. Signing costs far more
  // than verifying.
  if (rng() % 4 != 0)
    return new_size;

  // Sign the context and message the input carries, when its header is intact.
  std::vector<uint8_t> ctx;
  std::vector<uint8_t> message;
  if (new_size >= HEADER_SIZE) {
    const uint8_t *lengths{fuzz_data + SHRINCS_PUBKEY_BYTES};
    const size_t ctx_len{size_t{lengths[0]} << 8 | lengths[1]};
    const size_t message_len{size_t{lengths[2]} << 8 | lengths[3]};
    if (HEADER_SIZE + ctx_len + message_len <= new_size) {
      const uint8_t *ctx_begin{fuzz_data + HEADER_SIZE};
      ctx.assign(ctx_begin, ctx_begin + ctx_len);
      message.assign(ctx_begin + ctx_len, ctx_begin + ctx_len + message_len);
    }
  }

  const size_t structure_index{rng() % STRUCTURES.size()};
  const Key &key{GetKey(rng() % KEY_SEEDS, structure_index)};
  // A stateful leaf, or 1 in 32 times a stateless signature: without a counter
  // or with the first counter past the tree. Stateless signing costs about a
  // thousand times more, and the corpus keeps the stateless signatures it
  // already has.
  const uint64_t leaves{Leaves(STRUCTURES[structure_index])};
  const uint64_t path{rng() % 64};
  const bool stateless{path == 0};
  const uint64_t state_ctr{path == 1 ? leaves : rng() % leaves};
  std::array<uint8_t, 16> opt_rand;
  for (uint8_t &b : opt_rand)
    b = static_cast<uint8_t>(rng());
  const bool hedged{rng() % 2 == 0};

  // Signing costs far more than the rest, so give up before it when even the
  // smallest signature of this kind cannot fit.
  const size_t min_sig_size{stateless || state_ctr >= leaves
                                ? size_t{SHRINCS_SL_SIG_BYTES}
                                : size_t{SHRINCS_SF_SIG_BYTES_MIN}};
  if (HEADER_SIZE + ctx.size() + message.size() + min_sig_size > max_size)
    return new_size;

  std::vector<uint8_t> sig(SHRINCS_SIG_BYTES_MAX);
  size_t sig_len{0};
  if (shrincs_sign(sig.data(), &sig_len, message.data(), message.size(),
                   ctx.data(), ctx.size(), key.seckey.data(),
                   stateless ? nullptr : &state_ctr,
                   hedged ? opt_rand.data() : nullptr) != SHRINCS_OK)
    return new_size;
  sig.resize(sig_len);
  if (rng() % 4 == 0)
    Corrupt(sig, rng);

  const size_t out_size{HEADER_SIZE + ctx.size() + message.size() + sig.size()};
  if (out_size > max_size)
    return new_size;
  uint8_t *out{std::copy(key.pubkey.begin(), key.pubkey.end(), fuzz_data)};
  *out++ = static_cast<uint8_t>(ctx.size() >> 8);
  *out++ = static_cast<uint8_t>(ctx.size());
  *out++ = static_cast<uint8_t>(message.size() >> 8);
  *out++ = static_cast<uint8_t>(message.size());
  out = std::copy(ctx.begin(), ctx.end(), out);
  out = std::copy(message.begin(), message.end(), out);
  std::copy(sig.begin(), sig.end(), out);
  return out_size;
}

#endif // BITCOINFUZZ_CUSTOMMUTATOR_SHRINCS_SIGNATURE_H
