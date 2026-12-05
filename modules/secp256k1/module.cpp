#define template c_template // avoid C++ keyword conflict just during includes

extern "C" {
#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#include <secp256k1_ellswift.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_musig.h>
#include <secp256k1_schnorrsig.h>
#include <secp256k1_silentpayments.h>
}

#undef template

#include "module.h"
#include <algorithm>
#include <array>
#include <assert.h>
#include <bitcoinfuzz/result.h>
#include <iomanip>
#include <map>
#include <sstream>

#define SECP256K1_PUBKEY_COMPRESSED_LEN 33
#define SECP256K1_SIGNATURE_COMPACT_LEN 64
#define SECP256K1_SIGNATURE_DER_MAX_LEN 74
#define SECP256K1_SHARED_SECRET_LEN 32
#define SECP256K1_MUSIG_NONCE_SER_LEN 66
#define SECP256K1_MUSIG_PARTIAL_SIG_SER_LEN 32

// Internal linkage: several modules define helpers with these names (init,
// hex_encode, ...) and any two of them would otherwise collide at link time
// when both modules are built into the same binary.
namespace {

using bitcoinfuzz::Fail;
using bitcoinfuzz::Ok;
using bitcoinfuzz::Skip;

secp256k1_context *secp256k1_ctx;

void init(int *argc, char ***argv) {
  if (!secp256k1_ctx) {
    secp256k1_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    assert(secp256k1_ctx);
  }
}

std::string hex_encode(const unsigned char *data, size_t len) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (size_t i = 0; i < len; ++i) {
    oss << std::setw(2) << static_cast<int>(data[i]);
  }
  return oss.str();
}

std::optional<std::string>
secp256k1_private_to_public_key(std::span<const uint8_t> buffer) {
  int ret = 0;
  secp256k1_pubkey pubkey;
  size_t pubkey_len = SECP256K1_PUBKEY_COMPRESSED_LEN;
  std::vector<uint8_t> pubkey_compressed(pubkey_len);
  const uint8_t *privkey = buffer.data();

  if (!secp256k1_ec_seckey_verify(secp256k1_ctx, privkey)) {
    return Skip();
  }

  ret = secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkey, privkey);
  ret = ret && secp256k1_ec_pubkey_serialize(
                   secp256k1_ctx, pubkey_compressed.data(), &pubkey_len,
                   &pubkey, SECP256K1_EC_COMPRESSED);
  if (!ret) {
    return Fail();
  }

  return Ok(hex_encode(pubkey_compressed.data(), pubkey_len));
}

// Parses a SEC1-encoded public key and returns the canonical compressed
// encoding, so the driver compares both acceptance and the accepted point.
std::optional<std::string>
secp256k1_pubkey_parse(std::span<const uint8_t> buffer) {
  secp256k1_pubkey pubkey;
  if (!secp256k1_ec_pubkey_parse(secp256k1_ctx, &pubkey, buffer.data(),
                                 buffer.size())) {
    return Fail("ERR");
  }
  size_t out_len = SECP256K1_PUBKEY_COMPRESSED_LEN;
  std::vector<uint8_t> out(out_len);
  // A pubkey that parsed always serializes: the only failure path in
  // secp256k1_ec_pubkey_serialize is secp256k1_pubkey_load rejecting the
  // object, which cannot happen for one just filled in by a successful parse.
  assert(secp256k1_ec_pubkey_serialize(secp256k1_ctx, out.data(), &out_len,
                                       &pubkey, SECP256K1_EC_COMPRESSED) == 1);
  return Ok("OK:" + hex_encode(out.data(), out_len));
}

std::optional<std::string>
secp256k1_sign_compact(std::span<const uint8_t> buffer,
                       std::span<const uint8_t> hash) {
  int ret = 0;
  secp256k1_ecdsa_signature signature;
  std::vector<uint8_t> signature_compact(SECP256K1_SIGNATURE_COMPACT_LEN);
  const uint8_t *privkey = buffer.data();

  if (!secp256k1_ec_seckey_verify(secp256k1_ctx, privkey)) {
    return Skip();
  }

  ret = secp256k1_ecdsa_sign(secp256k1_ctx, &signature, hash.data(), privkey,
                             nullptr, nullptr);
  ret = ret && secp256k1_ecdsa_signature_serialize_compact(
                   secp256k1_ctx, signature_compact.data(), &signature);
  if (!ret) {
    return Fail();
  }

  return Ok(
      hex_encode(signature_compact.data(), SECP256K1_SIGNATURE_COMPACT_LEN));
}

std::optional<std::string> secp256k1_sign_der(std::span<const uint8_t> buffer,
                                              std::span<const uint8_t> hash) {
  int ret = 0;
  secp256k1_ecdsa_signature signature;
  size_t signature_der_len = SECP256K1_SIGNATURE_DER_MAX_LEN;
  std::vector<uint8_t> signature_der(signature_der_len);
  const uint8_t *privkey = buffer.data();

  if (!secp256k1_ec_seckey_verify(secp256k1_ctx, privkey)) {
    return Skip();
  }

  ret = secp256k1_ecdsa_sign(secp256k1_ctx, &signature, hash.data(), privkey,
                             nullptr, nullptr);
  ret = ret && secp256k1_ecdsa_signature_serialize_der(
                   secp256k1_ctx, signature_der.data(), &signature_der_len,
                   &signature);
  if (!ret) {
    return Fail();
  }

  return Ok(hex_encode(signature_der.data(), signature_der_len));
}

std::optional<bool> secp256k1_sign_verify(std::span<const uint8_t> buffer,
                                          std::span<const uint8_t> hash,
                                          std::span<const uint8_t> sign) {
  int ret = 0;
  secp256k1_ecdsa_signature signature;
  secp256k1_pubkey pubkey;
  const uint8_t *privkey = buffer.data();

  if (!secp256k1_ec_seckey_verify(secp256k1_ctx, privkey)) {
    return Skip();
  }

  ret = secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkey, privkey);
  ret = ret && secp256k1_ecdsa_signature_parse_der(secp256k1_ctx, &signature,
                                                   sign.data(), sign.size());
  ret = ret &&
        secp256k1_ecdsa_verify(secp256k1_ctx, &signature, hash.data(), &pubkey);

  return ret == 1;
}

std::optional<std::string>
secp256k1_ecdh_generate(std::span<const uint8_t> buffer,
                        std::span<const uint8_t> pubkey_buf) {
  int ret = 0;
  secp256k1_pubkey pubkey;
  std::vector<uint8_t> shared_secret(SECP256K1_SHARED_SECRET_LEN);
  const uint8_t *privkey = buffer.data();

  if (!secp256k1_ec_seckey_verify(secp256k1_ctx, privkey)) {
    return Skip();
  }

  if (!secp256k1_ec_pubkey_parse(secp256k1_ctx, &pubkey, pubkey_buf.data(),
                                 pubkey_buf.size())) {
    return Skip();
  }
  ret = secp256k1_ecdh(secp256k1_ctx, shared_secret.data(), &pubkey, privkey,
                       nullptr, nullptr);
  if (!ret) {
    return Fail();
  }

  return Ok(hex_encode(shared_secret.data(), SECP256K1_SHARED_SECRET_LEN));
}

std::optional<std::string>
secp256k1_sign_schnorr(std::span<const uint8_t> buffer,
                       std::span<const uint8_t> hash,
                       std::span<const uint8_t> aux) {
  int ret = 0;
  secp256k1_keypair keypair;
  std::vector<uint8_t> signature(64);
  const uint8_t *privkey = buffer.data();

  if (!secp256k1_ec_seckey_verify(secp256k1_ctx, privkey)) {
    return Skip();
  }

  ret = secp256k1_keypair_create(secp256k1_ctx, &keypair, privkey);
  if (!ret)
    return Fail();

  ret = secp256k1_schnorrsig_sign32(secp256k1_ctx, signature.data(),
                                    hash.data(), &keypair, aux.data());

  if (!ret) {
    return Fail();
  }

  return Ok(hex_encode(signature.data(), 64));
}

std::optional<std::string>
secp256k1_decode_ellswift(std::span<const uint8_t> buffer) {
  size_t pubkey_len = SECP256K1_PUBKEY_COMPRESSED_LEN;
  std::vector<uint8_t> pubkey_compressed(pubkey_len);
  secp256k1_pubkey pubkey;
  secp256k1_ellswift_decode(secp256k1_ctx, &pubkey, buffer.data());

  secp256k1_ec_pubkey_serialize(secp256k1_ctx, pubkey_compressed.data(),
                                &pubkey_len, &pubkey, SECP256K1_EC_COMPRESSED);

  return Ok(hex_encode(pubkey_compressed.data(), pubkey_len));
}

std::optional<std::string>
secp256k1_roundtrip_ellswift(std::span<const uint8_t> privkey) {
  if (!secp256k1_ec_seckey_verify(secp256k1_ctx, privkey.data())) {
    return Skip();
  }

  uint8_t ell64[64];
  if (!secp256k1_ellswift_create(secp256k1_ctx, ell64, privkey.data(),
                                 nullptr)) {
    return Skip();
  }

  secp256k1_pubkey pubkey;
  secp256k1_ellswift_decode(secp256k1_ctx, &pubkey, ell64);

  uint8_t pubkey_compressed[SECP256K1_PUBKEY_COMPRESSED_LEN];
  size_t pubkey_len = SECP256K1_PUBKEY_COMPRESSED_LEN;
  secp256k1_ec_pubkey_serialize(secp256k1_ctx, pubkey_compressed, &pubkey_len,
                                &pubkey, SECP256K1_EC_COMPRESSED);

  return Ok(hex_encode(pubkey_compressed, pubkey_len));
}

bool secp256k1_musig2_prepare_keys(
    std::span<const uint8_t> seckey_buffer,
    std::vector<secp256k1_pubkey> &pubkeys,
    std::vector<const secp256k1_pubkey *> &pubkey_ptrs,
    std::vector<secp256k1_keypair> *keypairs) {
  const size_t num_keys = seckey_buffer.size() / 32;
  if (pubkeys.size() != num_keys || pubkey_ptrs.size() != num_keys ||
      (keypairs != nullptr && keypairs->size() != num_keys)) {
    return false;
  }

  for (size_t i = 0; i < num_keys; ++i) {
    const uint8_t *seckey = seckey_buffer.data() + (i * 32);
    if (!secp256k1_ec_seckey_verify(secp256k1_ctx, seckey) ||
        !secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkeys[i], seckey) ||
        (keypairs != nullptr &&
         !secp256k1_keypair_create(secp256k1_ctx, &(*keypairs)[i], seckey))) {
      return false;
    }
    pubkey_ptrs[i] = &pubkeys[i];
  }

  return true;
}

std::optional<std::string>
secp256k1_schnorr_verify(std::span<const uint8_t> privkey,
                         std::span<const uint8_t> hash,
                         std::span<const uint8_t> sig) {
  secp256k1_pubkey pubkey;
  secp256k1_xonly_pubkey xonly_pubkey;
  int pk_parity;

  if (!secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkey, privkey.data())) {
    return Ok("INVALID");
  }
  secp256k1_xonly_pubkey_from_pubkey(secp256k1_ctx, &xonly_pubkey, &pk_parity,
                                     &pubkey);
  if (secp256k1_schnorrsig_verify(secp256k1_ctx, sig.data(), hash.data(),
                                  hash.size(), &xonly_pubkey) == 0) {
    return Ok("INVALID");
  }
  return Ok("VALID");
}

std::optional<std::string>
secp256k1_musig2_key_agg(std::span<const uint8_t> seckey_buffer) {
  // Input is num_keys concatenated 32-byte private keys. The corresponding
  // public keys are derived here so that nearly every input reaches the
  // aggregation step (a random pubkey rarely lands on the curve).
  size_t num_keys = seckey_buffer.size() / 32;

  // Derive a pubkey for each scalar, preserving input order: BIP-327 key
  // aggregation is order-sensitive (sorting is a separate, optional step), so
  // neither this module nor the differential peer must reorder the keys.
  std::vector<secp256k1_pubkey> pubkeys(num_keys);
  std::vector<const secp256k1_pubkey *> pubkey_ptrs(num_keys);
  if (!secp256k1_musig2_prepare_keys(seckey_buffer, pubkeys, pubkey_ptrs,
                                     nullptr)) {
    return Skip();
  }

  // Perform key aggregation with cache to get full pubkey
  secp256k1_xonly_pubkey agg_xonly_pk;
  secp256k1_musig_keyagg_cache keyagg_cache;
  if (!secp256k1_musig_pubkey_agg(secp256k1_ctx, &agg_xonly_pk, &keyagg_cache,
                                  pubkey_ptrs.data(), num_keys)) {
    // Aggregation rejected: Fail, not Skip, so the driver compares it and an
    // accept-vs-reject disagreement becomes a finding.
    return Fail("AGG_FAIL");
  }

  // Get full pubkey (with parity) from cache
  secp256k1_pubkey agg_pk;
  if (!secp256k1_musig_pubkey_get(secp256k1_ctx, &agg_pk, &keyagg_cache)) {
    return Skip();
  }

  // Serialize as compressed (33 bytes with 02/03 prefix for parity)
  size_t agg_pk_len = 33;
  std::vector<uint8_t> agg_pk_serialized(33);
  if (!secp256k1_ec_pubkey_serialize(secp256k1_ctx, agg_pk_serialized.data(),
                                     &agg_pk_len, &agg_pk,
                                     SECP256K1_EC_COMPRESSED)) {
    return Skip();
  }

  return Ok(hex_encode(agg_pk_serialized.data(), 33));
}

std::optional<std::string> secp256k1_musig2_sign_session(
    const bitcoinfuzz::Musig2SignSessionInput &input) {
  const size_t num_keys = input.seckeys.size() / 32;
  if (num_keys == 0 || input.seckeys.size() != num_keys * 32 ||
      input.msg32.size() != 32 || input.nonce_seeds.size() != num_keys * 32) {
    return Skip();
  }
  if (input.use_extra_input && input.extra_input.size() != 32) {
    return Skip();
  }

  std::vector<secp256k1_pubkey> pubkeys(num_keys);
  std::vector<const secp256k1_pubkey *> pubkey_ptrs(num_keys);
  std::vector<secp256k1_keypair> keypairs(num_keys);
  if (!secp256k1_musig2_prepare_keys(input.seckeys, pubkeys, pubkey_ptrs,
                                     &keypairs)) {
    return Skip();
  }

  secp256k1_xonly_pubkey aggregate_xonly_pubkey;
  secp256k1_musig_keyagg_cache keyagg_cache;
  if (!secp256k1_musig_pubkey_agg(secp256k1_ctx, &aggregate_xonly_pubkey,
                                  &keyagg_cache, pubkey_ptrs.data(),
                                  num_keys)) {
    return Fail("AGG_FAIL");
  }

  std::vector<secp256k1_musig_secnonce> secnonces(num_keys);
  std::vector<secp256k1_musig_pubnonce> pubnonces(num_keys);
  std::vector<const secp256k1_musig_pubnonce *> pubnonce_ptrs(num_keys);
  for (size_t i = 0; i < num_keys; ++i) {
    const uint8_t *seckey = input.seckeys.data() + (i * 32);
    // nonce_gen takes a mutable session_secrand32 (it clears the seed after
    // use), so copy the seed into a local writable buffer.
    std::array<unsigned char, 32> nonce_seed{};
    std::copy_n(input.nonce_seeds.data() + (i * 32), nonce_seed.size(),
                nonce_seed.begin());
    if (!secp256k1_musig_nonce_gen(
            secp256k1_ctx, &secnonces[i], &pubnonces[i], nonce_seed.data(),
            seckey, &pubkeys[i], input.msg32.data(), &keyagg_cache,
            input.use_extra_input ? input.extra_input.data() : nullptr)) {
      return Fail("NONCE_GEN_FAIL");
    }
    // Roundtrip serialize/parse and continue the session on the parser's
    // output, so the parser is exercised with honest values.
    uint8_t pubnonce_ser[SECP256K1_MUSIG_NONCE_SER_LEN];
    if (!secp256k1_musig_pubnonce_serialize(secp256k1_ctx, pubnonce_ser,
                                            &pubnonces[i]) ||
        !secp256k1_musig_pubnonce_parse(secp256k1_ctx, &pubnonces[i],
                                        pubnonce_ser)) {
      return Fail("NONCE_GEN_FAIL");
    }
    pubnonce_ptrs[i] = &pubnonces[i];
  }

  secp256k1_musig_aggnonce aggnonce;
  if (!secp256k1_musig_nonce_agg(secp256k1_ctx, &aggnonce, pubnonce_ptrs.data(),
                                 num_keys)) {
    return Fail("NONCE_AGG_FAIL");
  }

  // The serialized aggnonce is part of the compared response, so a nonce
  // derivation divergence is caught (and pinpointed) even when the final
  // signatures happen to match. Reparse it so the session runs on the
  // parser's output.
  uint8_t aggnonce_ser[SECP256K1_MUSIG_NONCE_SER_LEN];
  if (!secp256k1_musig_aggnonce_serialize(secp256k1_ctx, aggnonce_ser,
                                          &aggnonce) ||
      !secp256k1_musig_aggnonce_parse(secp256k1_ctx, &aggnonce, aggnonce_ser)) {
    return Fail("NONCE_AGG_FAIL");
  }

  for (const auto &tw : input.tweaks) {
    const int ok =
        tw.is_xonly
            ? secp256k1_musig_pubkey_xonly_tweak_add(
                  secp256k1_ctx, nullptr, &keyagg_cache, tw.tweak.data())
            : secp256k1_musig_pubkey_ec_tweak_add(
                  secp256k1_ctx, nullptr, &keyagg_cache, tw.tweak.data());
    if (!ok) {
      return Fail("TWEAK_FAIL");
    }
  }

  secp256k1_pubkey final_pubkey;
  secp256k1_xonly_pubkey final_xonly_pubkey;
  if (!secp256k1_musig_pubkey_get(secp256k1_ctx, &final_pubkey,
                                  &keyagg_cache) ||
      !secp256k1_xonly_pubkey_from_pubkey(secp256k1_ctx, &final_xonly_pubkey,
                                          nullptr, &final_pubkey)) {
    return Fail("PUBKEY_GET_FAIL");
  }

  secp256k1_musig_session session;
  if (!secp256k1_musig_nonce_process(secp256k1_ctx, &session, &aggnonce,
                                     input.msg32.data(), &keyagg_cache)) {
    return Fail("NONCE_PROCESS_FAIL");
  }

  std::vector<secp256k1_musig_partial_sig> partial_sigs(num_keys);
  std::vector<const secp256k1_musig_partial_sig *> partial_sig_ptrs(num_keys);
  std::string partial_sigs_hex;
  for (size_t i = 0; i < num_keys; ++i) {
    if (!secp256k1_musig_partial_sign(secp256k1_ctx, &partial_sigs[i],
                                      &secnonces[i], &keypairs[i],
                                      &keyagg_cache, &session)) {
      return Fail("PARTIAL_SIGN_FAIL");
    }
    // Roundtrip serialize/parse and aggregate the parser's output. The hex
    // also goes into the compared response, pinpointing which signer
    // diverged on a mismatch.
    uint8_t partial_sig_ser[SECP256K1_MUSIG_PARTIAL_SIG_SER_LEN];
    if (!secp256k1_musig_partial_sig_serialize(secp256k1_ctx, partial_sig_ser,
                                               &partial_sigs[i]) ||
        !secp256k1_musig_partial_sig_parse(secp256k1_ctx, &partial_sigs[i],
                                           partial_sig_ser)) {
      return Fail("PARTIAL_SIGN_FAIL");
    }
    // An honest signer's partial signature must verify.
    assert(secp256k1_musig_partial_sig_verify(secp256k1_ctx, &partial_sigs[i],
                                              &pubnonces[i], &pubkeys[i],
                                              &keyagg_cache, &session) == 1);
    partial_sig_ptrs[i] = &partial_sigs[i];
    if (i > 0)
      partial_sigs_hex += ",";
    partial_sigs_hex +=
        hex_encode(partial_sig_ser, SECP256K1_MUSIG_PARTIAL_SIG_SER_LEN);
  }

  std::array<uint8_t, SECP256K1_SIGNATURE_COMPACT_LEN> final_sig{};
  if (!secp256k1_musig_partial_sig_agg(secp256k1_ctx, final_sig.data(),
                                       &session, partial_sig_ptrs.data(),
                                       num_keys)) {
    return Fail("PARTIAL_SIG_AGG_FAIL");
  }

  // An honest session must yield a signature valid under the (tweaked)
  // aggregate key.
  assert(secp256k1_schnorrsig_verify(secp256k1_ctx, final_sig.data(),
                                     input.msg32.data(), input.msg32.size(),
                                     &final_xonly_pubkey) == 1);

  // aggnonce:partial_sig1,...,partial_sigN:final_sig so both modules are
  // compared at every stage, not just on the final signature.
  return Ok(hex_encode(aggnonce_ser, SECP256K1_MUSIG_NONCE_SER_LEN) + ":" +
            partial_sigs_hex + ":" +
            hex_encode(final_sig.data(), final_sig.size()));
}

// Returned when a secret key is out of range. It is a response like any other,
// not a skip: both libraries see the same bytes, so both must reject them.
constexpr const char *SILENTPAYMENTS_INVALID_SECKEY = "INVALID_SECKEY";

// Returned when deriving a labeled spend public key is rejected. Both steps
// only fail on a hash landing outside the curve order or on a label that
// negates the spend key, so any module reaching this while another succeeds is
// a real disagreement rather than a shared edge case.
constexpr const char *SILENTPAYMENTS_LABEL_FAIL = "LABEL_FAIL";

std::optional<std::string> secp256k1_silentpayments_create_outputs(
    const bitcoinfuzz::SilentPaymentsCreateOutputsInput &input) {
  const size_t num_inputs = input.input_seckeys.size() / 32;
  const size_t num_recipients = input.scan_seckeys.size() / 32;
  if (num_inputs == 0 || num_recipients == 0 ||
      input.input_seckeys.size() != num_inputs * 32 ||
      input.input_is_taproot.size() != num_inputs ||
      input.scan_seckeys.size() != num_recipients * 32 ||
      input.spend_seckeys.size() != num_recipients * 32 ||
      input.recipient_is_labeled.size() != num_recipients ||
      input.recipient_labels.size() != num_recipients) {
    return Skip();
  }

  // The API takes taproot inputs as keypairs (their secret keys are negated to
  // the even-Y form before summing) and non-taproot inputs as raw secret keys.
  // Size the keypair storage up front: pointers into it are handed to the API
  // and must stay valid.
  const size_t num_keypairs =
      std::count(input.input_is_taproot.begin(), input.input_is_taproot.end(),
                 static_cast<uint8_t>(1));
  std::vector<secp256k1_keypair> keypairs(num_keypairs);
  std::vector<const secp256k1_keypair *> keypair_ptrs;
  std::vector<const unsigned char *> seckey_ptrs;
  keypair_ptrs.reserve(num_keypairs);
  seckey_ptrs.reserve(num_inputs - num_keypairs);

  for (size_t i = 0; i < num_inputs; ++i) {
    const unsigned char *seckey = input.input_seckeys.data() + (i * 32);
    if (!secp256k1_ec_seckey_verify(secp256k1_ctx, seckey)) {
      return Fail(SILENTPAYMENTS_INVALID_SECKEY);
    }
    if (input.input_is_taproot[i]) {
      secp256k1_keypair *keypair = &keypairs[keypair_ptrs.size()];
      if (!secp256k1_keypair_create(secp256k1_ctx, keypair, seckey)) {
        return Fail(SILENTPAYMENTS_INVALID_SECKEY);
      }
      keypair_ptrs.push_back(keypair);
    } else {
      seckey_ptrs.push_back(seckey);
    }
  }

  // Recipient addresses are derived from secret keys rather than parsed, so
  // once the keys are in range the scan and spend public keys are valid curve
  // points and the fuzzer budget goes into the protocol logic.
  std::vector<secp256k1_silentpayments_recipient> recipients(num_recipients);
  std::vector<const secp256k1_silentpayments_recipient *> recipient_ptrs(
      num_recipients);
  for (size_t i = 0; i < num_recipients; ++i) {
    const unsigned char *scan_seckey = input.scan_seckeys.data() + (i * 32);
    const unsigned char *spend_seckey = input.spend_seckeys.data() + (i * 32);
    if (!secp256k1_ec_seckey_verify(secp256k1_ctx, scan_seckey) ||
        !secp256k1_ec_seckey_verify(secp256k1_ctx, spend_seckey)) {
      return Fail(SILENTPAYMENTS_INVALID_SECKEY);
    }
    if (!secp256k1_ec_pubkey_create(secp256k1_ctx, &recipients[i].scan_pubkey,
                                    scan_seckey) ||
        !secp256k1_ec_pubkey_create(secp256k1_ctx, &recipients[i].spend_pubkey,
                                    spend_seckey)) {
      return Fail(SILENTPAYMENTS_INVALID_SECKEY);
    }
    // A labeled address carries B_spend + m*G in place of the spend pubkey.
    // The sender does not know the difference, so the only thing being compared
    // here is that every module derives the same label tweak.
    if (input.recipient_is_labeled[i]) {
      secp256k1_silentpayments_label label;
      unsigned char label_tweak32[32];
      // Not written in place: the call clears its output before reading its
      // input, so aliasing the two would hand it a zeroed spend pubkey.
      secp256k1_pubkey labeled_spend_pubkey;
      if (!secp256k1_silentpayments_recipient_label_create(
              secp256k1_ctx, &label, label_tweak32, scan_seckey,
              input.recipient_labels[i]) ||
          !secp256k1_silentpayments_recipient_create_labeled_spend_pubkey(
              secp256k1_ctx, &labeled_spend_pubkey, &recipients[i].spend_pubkey,
              &label)) {
        return Fail(SILENTPAYMENTS_LABEL_FAIL);
      }
      recipients[i].spend_pubkey = labeled_spend_pubkey;
    }
    recipients[i].index = i;
    recipient_ptrs[i] = &recipients[i];
  }

  std::vector<secp256k1_xonly_pubkey> outputs(num_recipients);
  std::vector<secp256k1_xonly_pubkey *> output_ptrs(num_recipients);
  for (size_t i = 0; i < num_recipients; ++i) {
    output_ptrs[i] = &outputs[i];
  }

  // The call may reorder recipient_ptrs in place (it groups them by scan
  // pubkey), but generated_outputs stays in the original recipient order.
  if (!secp256k1_silentpayments_sender_create_outputs(
          secp256k1_ctx, output_ptrs.data(), recipient_ptrs.data(),
          num_recipients, input.outpoint_smallest.data(),
          keypair_ptrs.empty() ? nullptr : keypair_ptrs.data(),
          keypair_ptrs.size(),
          seckey_ptrs.empty() ? nullptr : seckey_ptrs.data(),
          seckey_ptrs.size())) {
    return Fail("CREATE_FAIL");
  }

  std::string result;
  for (size_t i = 0; i < num_recipients; ++i) {
    std::array<unsigned char, 32> output_ser{};
    if (!secp256k1_xonly_pubkey_serialize(secp256k1_ctx, output_ser.data(),
                                          &outputs[i])) {
      return Fail("SERIALIZE_FAIL");
    }
    result += hex_encode(output_ser.data(), output_ser.size());
  }

  return Ok(result);
}

using SilentPaymentsLabelCache =
    std::map<std::array<unsigned char, 33>, std::array<unsigned char, 32>>;

const unsigned char *
secp256k1_silentpayments_label_lookup_cb(const unsigned char *label33,
                                         const void *label_context) {
  const auto *cache =
      static_cast<const SilentPaymentsLabelCache *>(label_context);
  std::array<unsigned char, 33> key{};
  std::copy_n(label33, 33, key.begin());
  const auto it = cache->find(key);
  if (it == cache->end()) {
    return nullptr;
  }
  return it->second.data();
}

std::optional<std::string> secp256k1_silentpayments_scan_outputs(
    const bitcoinfuzz::SilentPaymentsScanOutputsInput &input) {
  const size_t num_inputs = input.input_seckeys.size() / 32;
  if (num_inputs == 0 || input.input_outpoints.size() != num_inputs ||
      input.input_seckeys.size() != num_inputs * 32 ||
      input.input_is_taproot.size() != num_inputs || input.tx_outputs.empty()) {
    return Skip();
  }

  const size_t num_taproot =
      std::count(input.input_is_taproot.begin(), input.input_is_taproot.end(),
                 static_cast<uint8_t>(1));
  std::vector<secp256k1_xonly_pubkey> xonly_pubkeys(num_taproot);
  std::vector<const secp256k1_xonly_pubkey *> xonly_ptrs;
  std::vector<secp256k1_pubkey> plain_pubkeys(num_inputs - num_taproot);
  std::vector<const secp256k1_pubkey *> plain_ptrs;
  xonly_ptrs.reserve(num_taproot);
  plain_ptrs.reserve(num_inputs - num_taproot);

  for (size_t i = 0; i < num_inputs; ++i) {
    const unsigned char *seckey = input.input_seckeys.data() + (i * 32);
    secp256k1_pubkey pubkey;
    if (!secp256k1_ec_seckey_verify(secp256k1_ctx, seckey) ||
        !secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkey, seckey)) {
      return Fail(SILENTPAYMENTS_INVALID_SECKEY);
    }
    if (input.input_is_taproot[i]) {
      secp256k1_xonly_pubkey *xonly = &xonly_pubkeys[xonly_ptrs.size()];
      if (!secp256k1_xonly_pubkey_from_pubkey(secp256k1_ctx, xonly, nullptr,
                                              &pubkey)) {
        return Fail(SILENTPAYMENTS_INVALID_SECKEY);
      }
      xonly_ptrs.push_back(xonly);
    } else {
      secp256k1_pubkey *plain = &plain_pubkeys[plain_ptrs.size()];
      *plain = pubkey;
      plain_ptrs.push_back(plain);
    }
  }

  secp256k1_pubkey unlabeled_spend_pubkey;
  if (!secp256k1_ec_seckey_verify(secp256k1_ctx, input.scan_seckey.data()) ||
      !secp256k1_ec_seckey_verify(secp256k1_ctx, input.spend_seckey.data()) ||
      !secp256k1_ec_pubkey_create(secp256k1_ctx, &unlabeled_spend_pubkey,
                                  input.spend_seckey.data())) {
    return Fail(SILENTPAYMENTS_INVALID_SECKEY);
  }

  SilentPaymentsLabelCache label_cache;
  if (input.labels_enabled) {
    auto register_label = [&](uint32_t m) -> bool {
      secp256k1_silentpayments_label label;
      std::array<unsigned char, 32> label_tweak{};
      secp256k1_pubkey labeled_spend;
      std::array<unsigned char, 33> label33{};
      if (!secp256k1_silentpayments_recipient_label_create(
              secp256k1_ctx, &label, label_tweak.data(),
              input.scan_seckey.data(), m) ||
          !secp256k1_silentpayments_recipient_create_labeled_spend_pubkey(
              secp256k1_ctx, &labeled_spend, &unlabeled_spend_pubkey, &label) ||
          !secp256k1_silentpayments_recipient_label_serialize(
              secp256k1_ctx, label33.data(), &label)) {
        return false;
      }
      label_cache[label33] = label_tweak;
      return true;
    };
    if (!register_label(0)) {
      return Fail(SILENTPAYMENTS_LABEL_FAIL);
    }
    for (const uint32_t m : input.extra_labels) {
      if (!register_label(m)) {
        return Fail(SILENTPAYMENTS_LABEL_FAIL);
      }
    }
  }

  secp256k1_silentpayments_prevouts_summary prevouts_summary;
  if (!secp256k1_silentpayments_recipient_prevouts_summary_create(
          secp256k1_ctx, &prevouts_summary, input.outpoint_smallest.data(),
          xonly_ptrs.empty() ? nullptr : xonly_ptrs.data(), xonly_ptrs.size(),
          plain_ptrs.empty() ? nullptr : plain_ptrs.data(),
          plain_ptrs.size())) {
    return Fail("SCAN_FAIL");
  }

  // Per BIP-352, taproot outputs whose 32-byte witness program is not a valid
  // x-only public key are ignored when scanning.
  std::vector<secp256k1_xonly_pubkey> tx_output_objs;
  tx_output_objs.reserve(input.tx_outputs.size());
  for (const auto &raw : input.tx_outputs) {
    secp256k1_xonly_pubkey pk;
    if (secp256k1_xonly_pubkey_parse(secp256k1_ctx, &pk, raw.data())) {
      tx_output_objs.push_back(pk);
    }
  }
  if (tx_output_objs.empty()) {
    return Ok("");
  }

  std::vector<const secp256k1_xonly_pubkey *> tx_output_ptrs(
      tx_output_objs.size());
  std::vector<secp256k1_silentpayments_found_output> found_objs(
      tx_output_objs.size());
  std::vector<secp256k1_silentpayments_found_output *> found_ptrs(
      tx_output_objs.size());
  for (size_t i = 0; i < tx_output_objs.size(); ++i) {
    tx_output_ptrs[i] = &tx_output_objs[i];
    found_ptrs[i] = &found_objs[i];
  }

  uint32_t n_found = 0;
  if (!secp256k1_silentpayments_recipient_scan_outputs(
          secp256k1_ctx, found_ptrs.data(), &n_found, tx_output_ptrs.data(),
          tx_output_ptrs.size(), input.scan_seckey.data(), &prevouts_summary,
          &unlabeled_spend_pubkey,
          input.labels_enabled ? secp256k1_silentpayments_label_lookup_cb
                               : nullptr,
          input.labels_enabled ? &label_cache : nullptr)) {
    return Fail("SCAN_FAIL");
  }

  std::vector<std::string> entries;
  entries.reserve(n_found);
  for (uint32_t i = 0; i < n_found; ++i) {
    std::array<unsigned char, 32> output_ser{};
    if (!secp256k1_xonly_pubkey_serialize(secp256k1_ctx, output_ser.data(),
                                          &found_objs[i].output)) {
      return Fail("SCAN_FAIL");
    }
    std::string label_str = "none";
    if (found_objs[i].found_with_label) {
      std::array<unsigned char, 33> label33{};
      if (!secp256k1_silentpayments_recipient_label_serialize(
              secp256k1_ctx, label33.data(), &found_objs[i].label)) {
        return Fail("SCAN_FAIL");
      }
      const auto it = label_cache.find(label33);
      if (it == label_cache.end()) {
        return Fail("SCAN_FAIL");
      }
      label_str = hex_encode(it->second.data(), it->second.size());
    }
    entries.push_back(hex_encode(output_ser.data(), output_ser.size()) + ":" +
                      hex_encode(found_objs[i].tweak, 32) + ":" + label_str);
  }

  std::sort(entries.begin(), entries.end());
  std::string result;
  for (size_t i = 0; i < entries.size(); ++i) {
    if (i > 0)
      result += ",";
    result += entries[i];
  }
  return Ok(result);
}

} // namespace

namespace bitcoinfuzz {
namespace module {
Secp256k1::Secp256k1(void) : BaseModule("Secp256k1") { init(nullptr, nullptr); }

std::optional<std::string>
Secp256k1::private_to_public_key(std::span<const uint8_t> buffer) const {
  return secp256k1_private_to_public_key(buffer);
}

std::optional<std::string>
Secp256k1::pubkey_parse(std::span<const uint8_t> buffer) const {
  return secp256k1_pubkey_parse(buffer);
}

std::optional<std::string>
Secp256k1::sign_compact(std::span<const uint8_t> buffer,
                        std::span<const uint8_t> hash) const {
  return secp256k1_sign_compact(buffer, hash);
}

std::optional<std::string>
Secp256k1::sign_der(std::span<const uint8_t> buffer,
                    std::span<const uint8_t> hash) const {
  return secp256k1_sign_der(buffer, hash);
}

std::optional<bool>
Secp256k1::sign_verify(std::span<const uint8_t> buffer,
                       std::span<const uint8_t> hash,
                       std::span<const uint8_t> sign) const {
  return secp256k1_sign_verify(buffer, hash, sign);
}

std::optional<std::string>
Secp256k1::ecdh(std::span<const uint8_t> buffer,
                std::span<const uint8_t> pubkey) const {
  return secp256k1_ecdh_generate(buffer, pubkey);
}

std::optional<std::string>
Secp256k1::sign_schnorr(std::span<const uint8_t> buffer,
                        std::span<const uint8_t> hash,
                        std::span<const uint8_t> aux) const {
  return secp256k1_sign_schnorr(buffer, hash, aux);
}

std::optional<std::string>
Secp256k1::decode_ellswift(std::span<const uint8_t> buffer) const {
  return secp256k1_decode_ellswift(buffer);
}
std::optional<std::string>
Secp256k1::roundtrip_ellswift(std::span<const uint8_t> privkey) const {
  return secp256k1_roundtrip_ellswift(privkey);
}
std::optional<std::string>
Secp256k1::schnorr_verify(std::span<const uint8_t> privkey,
                          std::span<const uint8_t> hash,
                          std::span<const uint8_t> sign) const {
  return secp256k1_schnorr_verify(privkey, hash, sign);
}

std::optional<std::string>
Secp256k1::musig2_key_agg(std::span<const uint8_t> seckeys) const {
  return secp256k1_musig2_key_agg(seckeys);
}

std::optional<std::string>
Secp256k1::musig2_sign_session(const Musig2SignSessionInput &input) const {
  return secp256k1_musig2_sign_session(input);
}

std::optional<std::string> Secp256k1::silentpayments_create_outputs(
    const SilentPaymentsCreateOutputsInput &input) const {
  return secp256k1_silentpayments_create_outputs(input);
}

std::optional<std::string> Secp256k1::silentpayments_scan_outputs(
    const SilentPaymentsScanOutputsInput &input) const {
  return secp256k1_silentpayments_scan_outputs(input);
}

} // namespace module
} // namespace bitcoinfuzz
