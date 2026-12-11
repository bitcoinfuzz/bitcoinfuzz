#ifndef BITCOINFUZZ_CUSTOMMUTATOR_ADDRESS_PARSE_H
#define BITCOINFUZZ_CUSTOMMUTATOR_ADDRESS_PARSE_H

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <custommutator/utils/base58.h>
#include <custommutator/utils/bech32.h>
#include <iterator>
#include <random>
#include <span>
#include <string>
#include <vector>

extern "C" size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize);

namespace address_parse_mutator {

constexpr size_t MAX_PROGRAM_LEN = 80;

inline bool ConvertBits(const std::vector<uint8_t> &in, int from, int to,
                        bool pad, std::vector<uint8_t> &out) {
  uint32_t acc = 0;
  int bits = 0;
  const uint32_t maxv = (1u << to) - 1;
  const uint32_t max_acc = (1u << (from + to - 1)) - 1;
  for (uint8_t v : in) {
    if ((v >> from) != 0)
      return false;
    acc = ((acc << from) | v) & max_acc;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push_back((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits)
      out.push_back((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv)) {
    return false;
  }
  return true;
}

inline std::string Trim(const std::string &s) {
  const char *ws = " \t\n\v\f\r";
  size_t b = s.find_first_not_of(ws);
  if (b == std::string::npos)
    return "";
  size_t e = s.find_last_not_of(ws);
  return s.substr(b, e - b + 1);
}

inline std::vector<uint8_t> RandomBytes(std::mt19937 &rng, size_t n) {
  std::vector<uint8_t> v(n);
  for (auto &b : v)
    b = static_cast<uint8_t>(rng());
  return v;
}

inline void MutateProgram(std::mt19937 &rng, std::vector<uint8_t> &p) {
  static constexpr size_t lens[] = {0, 1, 2, 16, 20, 31, 32, 33, 40};
  switch (rng() % 4) {
  case 0: {
    size_t n = lens[rng() % std::size(lens)];
    size_t old = p.size();
    p.resize(n);
    for (size_t i = old; i < n; i++)
      p[i] = static_cast<uint8_t>(rng());
    break;
  }
  case 1: {
    size_t old = std::min(p.size(), MAX_PROGRAM_LEN);
    p.resize(MAX_PROGRAM_LEN);
    p.resize(LLVMFuzzerMutate(p.data(), old, MAX_PROGRAM_LEN));
    break;
  }
  case 2:
    if (!p.empty())
      p[rng() % p.size()] ^= static_cast<uint8_t>(1u << (rng() % 8));
    break;
  default:
    break;
  }
  if (p.size() > MAX_PROGRAM_LEN)
    p.resize(MAX_PROGRAM_LEN);
}

inline std::string EncodeSegwit(const std::string &hrp, uint8_t version,
                                const std::vector<uint8_t> &program,
                                bech32::Encoding enc) {
  std::vector<uint8_t> data{version};
  ConvertBits(program, 8, 5, true, data);
  return bech32::Encode(enc, hrp, data);
}

// Usually the BIP-350 pairing (v0 -> bech32, else bech32m), sometimes flipped.
inline bech32::Encoding PickEncoding(std::mt19937 &rng, uint8_t version) {
  bool m = version != 0;
  if (rng() % 4 == 0)
    m = !m;
  return m ? bech32::Encoding::BECH32M : bech32::Encoding::BECH32;
}

inline std::string EncodeLegacy(uint8_t version,
                                const std::vector<uint8_t> &hash) {
  std::vector<unsigned char> payload{version};
  payload.insert(payload.end(), hash.begin(), hash.end());
  return EncodeBase58Check(std::span<const unsigned char>{payload});
}

inline std::string InitialAddress(std::mt19937 &rng) {
  switch (rng() % 3) {
  case 0:
    return EncodeLegacy(0x00, RandomBytes(rng, 20));
  case 1:
    return EncodeSegwit("bc", 0, RandomBytes(rng, 20),
                        bech32::Encoding::BECH32);
  default:
    return EncodeSegwit("bc", 1, RandomBytes(rng, 32),
                        bech32::Encoding::BECH32M);
  }
}

inline std::string MutateBech32(std::mt19937 &rng, std::string hrp,
                                const std::vector<uint8_t> &data) {
  static const char *const hrps[] = {"bc", "tb", "bcrt"};
  uint8_t version = data.empty() ? 0 : data[0];
  std::vector<uint8_t> program;
  if (data.size() > 1) {
    std::vector<uint8_t> tail(data.begin() + 1, data.end());
    if (!ConvertBits(tail, 5, 8, false, program))
      program.clear();
  }
  if (rng() % 3 == 0)
    hrp = hrps[rng() % std::size(hrps)];
  if (rng() % 3 == 0)
    version = rng() % 4 == 0 ? rng() % 32 : rng() % 17;
  if (rng() % 2 == 0)
    MutateProgram(rng, program);
  return EncodeSegwit(hrp, version, program, PickEncoding(rng, version));
}

inline std::string MutateBase58(std::mt19937 &rng,
                                const std::vector<unsigned char> &payload) {
  static constexpr uint8_t versions[] = {0x00, 0x05, 0x6f, 0xc4, 0x80, 0xef};
  uint8_t version = payload.empty() ? 0 : payload[0];
  std::vector<uint8_t> hash;
  if (payload.size() > 1)
    hash.assign(payload.begin() + 1, payload.end());
  if (rng() % 2 == 0)
    version = rng() % 4 == 0 ? static_cast<uint8_t>(rng())
                             : versions[rng() % std::size(versions)];
  if (rng() % 2 == 0)
    MutateProgram(rng, hash);
  return EncodeLegacy(version, hash);
}

inline std::string Postprocess(std::mt19937 &rng, std::string s,
                               bool is_bech32) {
  static const char cs[] =
      "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
  if (is_bech32 && rng() % 16 == 0)
    for (char &c : s)
      c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  if (rng() % 16 == 0 && !s.empty())
    s[rng() % s.size()] = cs[rng() % (sizeof(cs) - 1)];
  if (rng() % 32 == 0)
    s = std::string(rng() % 2, ' ') + s + std::string(rng() % 2, ' ');
  return s;
}

} // namespace address_parse_mutator

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *fuzz_data, size_t size,
                                          size_t max_size, unsigned int seed) {
  using namespace address_parse_mutator;
  std::mt19937 rng(seed);
  std::string input =
      Trim(std::string(reinterpret_cast<const char *>(fuzz_data), size));

  std::string out;
  bool is_bech32 = false;
  std::vector<unsigned char> payload;
  bech32::DecodeResult dec =
      bech32::Decode(input, bech32::CharLimit::CUSTOM_MUTATOR);
  if (dec.encoding != bech32::Encoding::INVALID) {
    is_bech32 = true;
    out = MutateBech32(rng, dec.hrp, dec.data);
  } else if (DecodeBase58Check(input, payload, 100)) {
    out = MutateBase58(rng, payload);
  } else if (rng() % 2 == 0) {
    return LLVMFuzzerMutate(fuzz_data, size, max_size);
  } else {
    out = InitialAddress(rng);
    is_bech32 = out.size() > 2 && out[0] == 'b';
  }
  out = Postprocess(rng, out, is_bech32);

  if (out.size() > max_size)
    return LLVMFuzzerMutate(fuzz_data, size, max_size);
  std::memcpy(fuzz_data, out.data(), out.size());
  return out.size();
}

#endif // BITCOINFUZZ_CUSTOMMUTATOR_ADDRESS_PARSE_H
