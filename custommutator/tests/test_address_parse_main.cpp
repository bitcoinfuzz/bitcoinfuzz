// Tests for the address_parse mutator: bit conversion and encoding helpers,
// max_size enforcement, and coverage of valid Base58Check, Bech32, Bech32m,
// and invalid mutations.
#include "../mutators/address_parse.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static size_t raw_mutations = 0;

extern "C" size_t LLVMFuzzerMutate(uint8_t *data, size_t size,
                                   size_t max_size) {
  ++raw_mutations;
  if (size > max_size)
    return max_size;
  if (size < max_size)
    data[size++] = 'x';
  else if (size > 0)
    data[0] ^= 0x01;
  return size;
}

namespace {
using namespace address_parse_mutator;

void TestConvertBits() {
  std::vector<uint8_t> prog20(20);
  for (size_t i = 0; i < prog20.size(); ++i)
    prog20[i] = static_cast<uint8_t>(i * 7 + 3);

  std::vector<uint8_t> five_bit;
  assert(ConvertBits(prog20, 8, 5, true, five_bit));

  std::vector<uint8_t> roundtrip;
  assert(ConvertBits(five_bit, 5, 8, false, roundtrip));
  assert(roundtrip == prog20);

  // Reject value outside [0, 2^from).
  std::vector<uint8_t> bad_val{32};
  std::vector<uint8_t> out;
  assert(!ConvertBits(bad_val, 5, 8, false, out));

  // Reject non-zero padding bits when pad is false.
  std::vector<uint8_t> bad_pad{0, 1};
  out.clear();
  assert(!ConvertBits(bad_pad, 5, 8, false, out));
}

void TestTrim() {
  assert(Trim("") == "");
  assert(Trim(" \t\r\n\v\f ") == "");
  assert(Trim("  bc1qtest\t\n") == "bc1qtest");
  assert(Trim("1A1zP1") == "1A1zP1");
}

void TestEncodeRoundtrips() {
  std::vector<uint8_t> hash20(20, 0x42);
  for (uint8_t ver : {uint8_t{0x00}, uint8_t{0x05}}) {
    std::string addr = EncodeLegacy(ver, hash20);
    std::vector<unsigned char> decoded;
    assert(DecodeBase58Check(addr, decoded, 100));
    assert(decoded.size() == 21);
    assert(decoded[0] == ver);
    assert(std::equal(hash20.begin(), hash20.end(), decoded.begin() + 1));
  }

  std::vector<uint8_t> prog32(32, 0xab);
  std::string p2wpkh = EncodeSegwit("bc", 0, hash20, bech32::Encoding::BECH32);
  bech32::DecodeResult dec0 =
      bech32::Decode(p2wpkh, bech32::CharLimit::CUSTOM_MUTATOR);
  assert(dec0.encoding == bech32::Encoding::BECH32);
  assert(dec0.hrp == "bc");
  assert(!dec0.data.empty() && dec0.data[0] == 0);
  std::vector<uint8_t> tail0(dec0.data.begin() + 1, dec0.data.end());
  std::vector<uint8_t> out0;
  assert(ConvertBits(tail0, 5, 8, false, out0));
  assert(out0 == hash20);

  std::string p2tr = EncodeSegwit("bc", 1, prog32, bech32::Encoding::BECH32M);
  bech32::DecodeResult dec1 =
      bech32::Decode(p2tr, bech32::CharLimit::CUSTOM_MUTATOR);
  assert(dec1.encoding == bech32::Encoding::BECH32M);
  assert(dec1.hrp == "bc");
  assert(!dec1.data.empty() && dec1.data[0] == 1);
  std::vector<uint8_t> tail1(dec1.data.begin() + 1, dec1.data.end());
  std::vector<uint8_t> out1;
  assert(ConvertBits(tail1, 5, 8, false, out1));
  assert(out1 == prog32);
}

void TestMaxSizeBounds() {
  const std::vector<uint8_t> h20(20, 0x11);
  const std::vector<uint8_t> h32(32, 0x22);
  const std::string p2pkh = EncodeLegacy(0x00, h20);
  const std::string p2wpkh =
      EncodeSegwit("bc", 0, h20, bech32::Encoding::BECH32);
  const std::string p2tr =
      EncodeSegwit("bc", 1, h32, bech32::Encoding::BECH32M);
  const std::string inputs[] = {"", "not-an-address", p2pkh, p2wpkh, p2tr};
  const size_t limits[] = {0, 1, 5, 16, 30};

  for (size_t max_size : limits) {
    for (const std::string &input : inputs) {
      for (unsigned int seed = 0; seed < 64; ++seed) {
        std::vector<uint8_t> buf(max_size > 0 ? max_size : 1, 0);
        size_t copy_len = std::min(input.size(), max_size);
        if (copy_len > 0)
          std::memcpy(buf.data(), input.data(), copy_len);
        size_t out_len =
            LLVMFuzzerCustomMutator(buf.data(), copy_len, max_size, seed);
        assert(out_len <= max_size);
      }
    }
  }
}

void TestMutatorOutputs() {
  const std::vector<uint8_t> h20(20, 0x33);
  const std::vector<uint8_t> h32(32, 0x44);
  const std::string p2pkh = EncodeLegacy(0x00, h20);
  const std::string p2sh = EncodeLegacy(0x05, h20);
  const std::string p2wpkh =
      EncodeSegwit("bc", 0, h20, bech32::Encoding::BECH32);
  const std::string p2wsh =
      EncodeSegwit("bc", 0, h32, bech32::Encoding::BECH32);
  const std::string p2tr =
      EncodeSegwit("bc", 1, h32, bech32::Encoding::BECH32M);
  const std::string seeds[] = {"", "bad", p2pkh, p2sh, p2wpkh, p2wsh, p2tr};

  constexpr size_t MAX_SIZE = 256;
  size_t valid_base58 = 0;
  size_t valid_bech32 = 0;
  size_t valid_bech32m = 0;
  size_t invalid_out = 0;

  for (const std::string &initial : seeds) {
    for (unsigned int seed = 0; seed < 200; ++seed) {
      std::vector<uint8_t> buf(MAX_SIZE, 0);
      std::memcpy(buf.data(), initial.data(), initial.size());
      size_t n =
          LLVMFuzzerCustomMutator(buf.data(), initial.size(), MAX_SIZE, seed);
      assert(n <= MAX_SIZE);

      std::string out(reinterpret_cast<const char *>(buf.data()), n);
      std::vector<unsigned char> payload;
      bech32::DecodeResult dec =
          bech32::Decode(out, bech32::CharLimit::CUSTOM_MUTATOR);
      if (dec.encoding == bech32::Encoding::BECH32)
        ++valid_bech32;
      else if (dec.encoding == bech32::Encoding::BECH32M)
        ++valid_bech32m;
      else if (DecodeBase58Check(out, payload, 100))
        ++valid_base58;
      else
        ++invalid_out;
    }
  }

  assert(valid_base58 > 0);
  assert(valid_bech32 > 0);
  assert(valid_bech32m > 0);
  assert(invalid_out > 0);
  assert(raw_mutations > 0);
}
} // namespace

int main() {
  TestConvertBits();
  TestTrim();
  TestEncodeRoundtrips();
  TestMaxSizeBounds();
  TestMutatorOutputs();
  std::puts("test_address_parse: OK");
  return 0;
}
