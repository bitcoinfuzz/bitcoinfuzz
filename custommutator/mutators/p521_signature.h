#ifndef BITCOINFUZZ_CUSTOMMUTATOR_P521_SIGNATURE_H
#define BITCOINFUZZ_CUSTOMMUTATOR_P521_SIGNATURE_H

#ifndef P521
#error "CUSTOM_MUTATOR_P521_SIGNATURE requires the P521 module"
#endif

#include <bitcoinfuzz/basemodule.h>
#include <modules/p521/p521-exp/include/p521.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <random>
#include <span>

namespace bitcoinfuzz::p521_mutator {
struct Context {
  p521_context *ctx = p521_context_create();
  p521_scratch *scratch = p521_scratch_create();

  Context() {
    if (!ctx || !scratch)
      std::abort();
  }
  ~Context() {
    p521_scratch_destroy(scratch);
    p521_context_destroy(ctx);
  }
};
} // namespace bitcoinfuzz::p521_mutator

extern "C" size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max_size);

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                                          size_t max_size, unsigned int seed) {
  using namespace bitcoinfuzz;
  const size_t mutated_size = LLVMFuzzerMutate(data, size, max_size);
  static const bool SIGNATURE_TARGET = [] {
    const char *target = std::getenv("FUZZ");
    return target && std::strcmp(target, "p521_ecdsa_verify") == 0;
  }();
  if (!SIGNATURE_TARGET)
    return mutated_size;

  std::minstd_rand random(seed);
  // Mostly keep raw mutations: they reach inputs no signer produces and avoid
  // paying for a fresh key and signature on every mutation.
  if (random() % 4 != 0)
    return mutated_size;

  constexpr size_t HEADER_SIZE = 2 + P521_SIGNATURE_SIZE;
  const size_t pubkey_size =
      (seed & 4) ? P521_COMPRESSED_SIZE : P521_UNCOMPRESSED_SIZE;
  const size_t prefix_size = HEADER_SIZE + pubkey_size;
  if (max_size < prefix_size)
    return mutated_size;

  auto hash = std::span<const uint8_t>(data, mutated_size);
  if (mutated_size >= HEADER_SIZE) {
    const size_t old_pubkey_size = size_t{data[0]} | (size_t{data[1]} << 8);
    if (old_pubkey_size <= mutated_size - HEADER_SIZE)
      hash = hash.subspan(HEADER_SIZE + old_pubkey_size);
  }
  hash = hash.first(std::min(hash.size(), max_size - prefix_size));

  // These keys are synthetic corpus material, never application secrets.
  std::array<uint8_t, P521_SCALAR_SIZE> secret;
  std::array<uint8_t, 32> aux;
  for (auto &byte : secret)
    byte = static_cast<uint8_t>(random());
  secret[0] &= 1;
  for (auto &byte : aux)
    byte = static_cast<uint8_t>(random());

  static p521_mutator::Context context;
  std::array<uint8_t, P521_SCALAR_SIZE> packed;
  std::array<uint8_t, P521_UNCOMPRESSED_SIZE> pubkey;
  std::array<uint8_t, P521_SIGNATURE_SIZE> signature;
  if (!p521_pubkey_create(context.ctx, packed.data(), secret.data()) ||
      !p521_pubkey_to_sec1(context.ctx, pubkey.data(), pubkey_size,
                           packed.data()) ||
      !p521_ecdsa_sign(context.ctx, context.scratch, signature.data(),
                       hash.data(), hash.size(), secret.data(), aux.data()))
    return mutated_size;

  // Keep the frame and public key intact so corrupted signatures reach the
  // native verifiers instead of failing the driver's framing checks.
  if (random() % 4 == 0) {
    switch (random() % 3) {
    case 0:
      signature[random() % signature.size()] ^=
          static_cast<uint8_t>(1u << (random() % 8));
      break;
    case 1:
      std::fill_n(signature.data() + (random() % 2) * P521_SCALAR_SIZE,
                  P521_SCALAR_SIZE, uint8_t{0});
      break;
    case 2:
      signature[(random() % 2) * P521_SCALAR_SIZE] |= 0x80;
      break;
    }
  }

  if (!hash.empty())
    std::memmove(data + prefix_size, hash.data(), hash.size());
  data[0] = static_cast<uint8_t>(pubkey_size);
  data[1] = static_cast<uint8_t>(pubkey_size >> 8);
  std::memcpy(data + 2, signature.data(), signature.size());
  std::memcpy(data + HEADER_SIZE, pubkey.data(), pubkey_size);
  return prefix_size + hash.size();
}

#endif // BITCOINFUZZ_CUSTOMMUTATOR_P521_SIGNATURE_H
