#include "module.h"

#include <array>
#include <bitcoinfuzz/result.h>
#include <memory>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdexcept>

namespace {

using bitcoinfuzz::Fail;
using bitcoinfuzz::Ok;
using bitcoinfuzz::P521_SCALAR_SIZE;
using bitcoinfuzz::P521_UNCOMPRESSED_SIZE;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Number = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;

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

} // namespace module
} // namespace bitcoinfuzz
