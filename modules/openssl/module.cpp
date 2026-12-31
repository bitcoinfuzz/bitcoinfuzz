#include "module.h"

#include <array>
#include <bitcoinfuzz/result.h>
#include <climits>
#include <memory>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdexcept>

namespace {

using bitcoinfuzz::Fail;
using bitcoinfuzz::Ok;
using bitcoinfuzz::P521_SCALAR_SIZE;
using bitcoinfuzz::P521_SIGNATURE_SIZE;
using bitcoinfuzz::P521_UNCOMPRESSED_SIZE;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Number = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using Signature = std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)>;

struct ImportContext {
  Context context{EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr),
                  EVP_PKEY_CTX_free};

  ImportContext() {
    if (!context || EVP_PKEY_fromdata_init(context.get()) != 1) {
      throw std::runtime_error("OpenSSL EC key import initialization failed");
    }
  }
};

Key import_key(OSSL_PARAM key_parameter, int selection) {
  // EVP contexts are mutable: reuse one per thread, never across threads.
  static thread_local ImportContext importer;
  char group[] = "secp521r1";
  OSSL_PARAM parameters[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
      key_parameter, OSSL_PARAM_construct_end()};
  EVP_PKEY *key = nullptr;
  const int result =
      EVP_PKEY_fromdata(importer.context.get(), &key, selection, parameters);
  Key owned_key(key, EVP_PKEY_free);
  if (result != 1) {
    return Key(nullptr, EVP_PKEY_free);
  }
  return owned_key;
}

Key import_public_key(std::span<const uint8_t> pubkey) {
  return import_key(OSSL_PARAM_construct_octet_string(
                        OSSL_PKEY_PARAM_PUB_KEY,
                        const_cast<uint8_t *>(pubkey.data()), pubkey.size()),
                    EVP_PKEY_PUBLIC_KEY);
}

std::optional<std::string> serialize_public_key(EVP_PKEY *key) {
  std::array<uint8_t, P521_UNCOMPRESSED_SIZE> encoded;
  size_t length = 0;
  if (EVP_PKEY_set_utf8_string_param(key,
                                     OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                     "uncompressed") != 1 ||
      EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                      encoded.data(), encoded.size(),
                                      &length) != 1 ||
      length != encoded.size()) {
    return Fail("INVALID");
  }

  constexpr char HEX[] = "0123456789abcdef";
  std::string hex(2 * encoded.size(), '\0');
  for (size_t i = 0; i < encoded.size(); ++i) {
    hex[2 * i] = HEX[encoded[i] >> 4];
    hex[2 * i + 1] = HEX[encoded[i] & 0x0f];
  }
  return Ok(std::move(hex));
}

// OpenSSL supports X9.62 hybrids; Go and p521-exp reject them under SEC1 v2
// section 2.3.4. Only successful native results using that extension are
// skipped.
bool is_hybrid(std::span<const uint8_t> pubkey) {
  return pubkey.size() == P521_UNCOMPRESSED_SIZE &&
         (pubkey[0] == 0x06 || pubkey[0] == 0x07);
}

} // namespace

namespace bitcoinfuzz {
namespace module {

OpenSSL::OpenSSL() : BaseModule("OpenSSL") {}

std::optional<std::string>
OpenSSL::p521_private_to_public_key(std::span<const uint8_t> secret) const {
  ERR_clear_error();
  if (secret.size() != P521_SCALAR_SIZE) {
    return Fail("INVALID");
  }
  Number scalar(BN_bin2bn(secret.data(), secret.size(), nullptr),
                BN_clear_free);
  std::array<uint8_t, P521_SCALAR_SIZE> native;
  OSSL_PARAM parameter = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY,
                                                 native.data(), native.size());
  if (!scalar || OSSL_PARAM_set_BN(&parameter, scalar.get()) != 1) {
    return Fail("INVALID");
  }

  // OpenSSL 4.1 derives the missing public key during EC private-key import.
  Key key = import_key(parameter, EVP_PKEY_KEYPAIR);
  if (!key) {
    return Fail("INVALID");
  }
  Context check(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
                EVP_PKEY_CTX_free);
  if (!check || EVP_PKEY_private_check(check.get()) != 1) {
    return Fail("INVALID");
  }
  return serialize_public_key(key.get());
}

std::optional<std::string>
OpenSSL::p521_pubkey_parse(std::span<const uint8_t> pubkey) const {
  ERR_clear_error();
  // The native SEC1 decoder deliberately retains hybrid-point acceptance.
  Key key = import_public_key(pubkey);
  if (!key) {
    return Fail("INVALID");
  }
  Context check(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
                EVP_PKEY_CTX_free);
  if (!check || EVP_PKEY_public_check(check.get()) != 1) {
    return Fail("INVALID");
  }
  if (is_hybrid(pubkey))
    return Skip();
  return serialize_public_key(key.get());
}

std::optional<std::string>
OpenSSL::p521_ecdsa_verify(std::span<const uint8_t> pubkey,
                           std::span<const uint8_t> hash,
                           std::span<const uint8_t> signature) const {
  ERR_clear_error();
  // The provider's ECDSA implementation passes the digest length as an int.
  if (signature.size() != P521_SIGNATURE_SIZE || hash.size() > INT_MAX) {
    return Fail("INVALID");
  }
  Key key = import_public_key(pubkey);
  if (!key) {
    return Fail("INVALID");
  }
  Context context(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
                  EVP_PKEY_CTX_free);
  if (!context || EVP_PKEY_public_check(context.get()) != 1) {
    return Fail("INVALID");
  }

  Number r(BN_bin2bn(signature.data(), P521_SCALAR_SIZE, nullptr),
           BN_clear_free);
  Number s(
      BN_bin2bn(signature.data() + P521_SCALAR_SIZE, P521_SCALAR_SIZE, nullptr),
      BN_clear_free);
  Signature parsed(ECDSA_SIG_new(), ECDSA_SIG_free);
  if (!r || !s || !parsed ||
      ECDSA_SIG_set0(parsed.get(), r.get(), s.get()) != 1) {
    return Fail("INVALID");
  }
  r.release();
  s.release();

  // Convert r||s through OpenSSL's ASN.1 encoder; do not normalize either
  // scalar.
  std::array<uint8_t, P521_SIGNATURE_SIZE + 16> der;
  const int der_length = i2d_ECDSA_SIG(parsed.get(), nullptr);
  if (der_length <= 0 || static_cast<size_t>(der_length) > der.size()) {
    return Fail("INVALID");
  }
  uint8_t *cursor = der.data();
  if (i2d_ECDSA_SIG(parsed.get(), &cursor) != der_length ||
      EVP_PKEY_verify_init(context.get()) != 1) {
    return Fail("INVALID");
  }
  // No digest algorithm is selected: EVP verifies the supplied digest verbatim.
  constexpr uint8_t EMPTY_DIGEST = 0;
  const uint8_t *digest = hash.empty() ? &EMPTY_DIGEST : hash.data();
  if (EVP_PKEY_verify(context.get(), der.data(), der_length, digest,
                      hash.size()) != 1)
    return Fail("INVALID");
  return is_hybrid(pubkey) ? Skip() : Ok("VALID");
}

} // namespace module
} // namespace bitcoinfuzz
