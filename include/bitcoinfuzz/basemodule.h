#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace bitcoinfuzz {
// Op tags and payload sizes of the shachain target, see BaseModule::shachain.
constexpr uint8_t SHACHAIN_INSERT = 0x00;
constexpr uint8_t SHACHAIN_LOOKUP = 0x01;
constexpr uint8_t SHACHAIN_RESTORE = 0x02;
constexpr uint8_t SHACHAIN_GENERATE = 0x03;
constexpr size_t SHACHAIN_SECRET_SIZE = 32;
constexpr size_t SHACHAIN_INDEX_SIZE = 6;

struct Musig2Tweak {
  bool is_xonly{false};
  std::array<uint8_t, 32> tweak{};
};

struct Musig2SignSessionInput {
  std::vector<uint8_t> seckeys;
  std::vector<uint8_t> msg32;
  std::vector<uint8_t> nonce_seeds;
  // Optional 32-byte extra input mixed into BIP-327 nonce generation.
  bool use_extra_input{false};
  std::vector<uint8_t> extra_input;
  // Applied in order; BIP-327 allows arbitrary chains of x-only and plain
  // tweaks (e.g. plain BIP32 tweaks followed by an x-only taproot tweak).
  std::vector<Musig2Tweak> tweaks;
};

// Sender-side input for BIP-352 Silent Payments output creation.
//
// Both the inputs being spent and the recipient addresses are described by
// secret keys rather than serialized public keys: every module derives the
// public keys itself, which keeps ~100% of fuzzer inputs valid so the budget
// is spent inside the protocol logic instead of on pubkey parsing.
struct SilentPaymentsCreateOutputsInput {
  // Serialized smallest outpoint (lexicographically) of the transaction
  // inputs, as required by BIP-352.
  std::array<uint8_t, 36> outpoint_smallest{};
  // Concatenated 32-byte secret keys of the Silent Payments eligible inputs.
  std::vector<uint8_t> input_seckeys;
  // One flag per input key. Taproot keys are negated to their even-Y form
  // before being summed; non-taproot keys are summed as-is. Not
  // std::vector<bool>: the bytes are handed to a C FFI, so they must be
  // contiguous and addressable.
  std::vector<uint8_t> input_is_taproot;
  // Concatenated 32-byte scan and spend secret keys, one pair per recipient.
  // Recipient i is (scan_seckeys[i*32..], spend_seckeys[i*32..]). Scan keys
  // repeat across recipients so the BIP-352 grouping and k-increment logic is
  // reachable.
  std::vector<uint8_t> scan_seckeys;
  std::vector<uint8_t> spend_seckeys;
  // One flag per recipient, non-zero when that recipient's address is labeled.
  // A labeled address replaces its spend public key with B_spend + m*G, where
  // m = hash_BIP0352/Label(scan_seckey || ser32(label)), so each module has to
  // derive the tweak with its own label API before sending. Modules without one
  // return nullopt for these inputs.
  std::vector<uint8_t> recipient_is_labeled;
  // One label integer per recipient, meaningful only where the flag is set.
  // Drawn from a small pool so the same label repeats across recipients.
  std::vector<uint32_t> recipient_labels;
};

// Recipient-side input for BIP-352 Silent Payments output scanning.
//
// Input prevout public keys and the recipient's spend public key are derived
// from 32-byte secret keys inside each module so the fuzzing budget stays in
// the scanning protocol. tx_outputs carries raw 32-byte x-only pubkeys (which
// may include invalid/off-curve keys, repeated-k outputs, k-gaps, labeled and
// unlabeled outputs, and noise).
struct SilentPaymentsScanOutputsInput {
  // Serialized 36-byte outpoints (<txid_le:32><vout_le:4>), one per input,
  // distinct so map-keyed APIs accept them while fuzzing each library's
  // lexicographic smallest-outpoint selection.
  std::vector<std::array<uint8_t, 36>> input_outpoints;
  // Lexicographically smallest 36-byte outpoint among input_outpoints, for
  // libraries whose API delegates smallest-outpoint selection to the caller.
  std::array<uint8_t, 36> outpoint_smallest{};
  // Concatenated 32-byte secret keys of the Silent Payments eligible inputs.
  std::vector<uint8_t> input_seckeys;
  // One flag per input key: non-zero for a taproot (x-only) input, zero for a
  // non-taproot (compressed pubkey) input.
  std::vector<uint8_t> input_is_taproot;
  // Recipient's 32-byte scan secret key and 32-byte spend secret key (from
  // which each module derives B_spend).
  std::array<uint8_t, 32> scan_seckey{};
  std::array<uint8_t, 32> spend_seckey{};
  // When false, no labels are registered (not even m = 0), exercising
  // label-free scanning paths; modules that unconditionally register m = 0
  // skip. When true, m = 0 (change label) is always registered alongside every
  // distinct label integer in extra_labels (all >= 1).
  bool labels_enabled{false};
  std::vector<uint32_t> extra_labels;
  // Raw 32-byte candidate P2TR x-only output pubkeys in transaction order
  // (1..24 entries, crossing libsecp256k1's LABEL_BATCH_SIZE = 8).
  std::vector<std::array<uint8_t, 32>> tx_outputs;
};

// BIP-173/BIP-350 segwit address encode + decode round-trip input.
//
// The fields are generated already conformant (witness version 0..16, program
// 2..40 bytes, 20 or 32 for version 0) so nearly every input reaches the
// checksum code instead of being rejected by a length check up front. The HRP
// is deliberately not restricted to "bc"/"tb"/"bcrt": the encoders take it as a
// parameter, and a long HRP is what pushes the encoded string against the
// BIP-173 90 character limit where the off-by-one bugs live.
struct Bech32SegwitInput {
  // Human-readable part: 1..83 characters, all in the BIP-173 range [33,126]
  // and lowercased, since an uppercase HRP makes encoding unconditionally
  // invalid (and trips an assertion in some encoders).
  std::string hrp;
  // Witness version, 0..16. Selects bech32 (version 0) or bech32m (1..16).
  uint8_t witver{0};
  // Witness program, 2..40 bytes; exactly 20 or 32 when witver is 0.
  std::vector<uint8_t> program;
};

// Input for the 5 <-> 8 bit regrouping primitive that sits under every bech32
// codec. Exposed on its own because an address encoder only ever produces
// well-formed groups, leaving the padding rules -- incomplete trailing groups,
// non-zero padding bits, padding on versus off -- untested along that path.
// Every 5-bit group fits in 5 bits: values above 31 are outside the contract
// of these helpers and the implementations diverge on them by design.
struct Bech32ConvertBitsInput {
  // Source group size in bits. Either 5 or 8; to_bits is always the other one.
  uint8_t from_bits{8};
  uint8_t to_bits{5};
  // Whether a trailing incomplete group is zero-padded (encode direction) or
  // must be absent/zero (decode direction).
  bool pad{false};
  std::vector<uint8_t> data;
};

// Input for the sighash_compute target. Each module is expected to emulate
// what its interpreter does for an OP_CHECKSIG execution: truncate the script
// after the n-th executed OP_CODESEPARATOR (using its own script tokenizer),
// and for legacy additionally remove the pushed signature blob (FindAndDelete)
// before computing the digest.
struct SighashComputeInput {
  // Serialized transaction (witness data tolerated; it never enters the
  // sighash preimage).
  std::vector<uint8_t> tx_bytes;
  // Index of the input being signed; modules clamp with idx % vin.size().
  uint32_t input_index;
  // The script being executed (scriptCode), with OP_CODESEPARATORs intact.
  std::vector<uint8_t> script;
  // Truncate the script right after the n-th executed OP_CODESEPARATOR
  // (0 = no truncation; if the script contains fewer, clamp to the last one).
  uint32_t n_codesep;
  // Legacy only: remove canonical pushes of this signature blob from the
  // (truncated) script before hashing. Empty = no deletion.
  std::vector<uint8_t> sig_to_delete;
  // Spend output amount in satoshis (segwit v0 only; ignored by legacy).
  uint64_t amount;
  // Raw sighash type, deliberately NOT restricted to standard values.
  uint32_t sighash_type;
  // false = legacy (SigVersion::BASE), true = segwit v0 (BIP143).
  bool is_segwit_v0;
};

struct TaprootPrevout {
  // Output amount in satoshis. Usually in [0, MAX_MONEY] so every library
  // (including rust-bitcoin's bounded Amount) participates, occasionally an
  // arbitrary 64-bit value so libraries without a type-level cap still compare.
  int64_t amount{0};
  // Serialized scriptPubKey of the spent output. The input being signed carries
  // a 34-byte P2TR scriptPubKey (OP_1 OP_PUSHBYTES_32 <32B>); sibling inputs
  // carry arbitrary scriptPubKeys.
  std::vector<uint8_t> script_pubkey;
};

// Input for the taproot_sighash_compute target (BIP-341 / BIP-342). Covers both
// Taproot key-path (SigVersion::TAPROOT) and Tapscript script-path
// (SigVersion::TAPSCRIPT) sighash computation across all sighash types,
// multi-input prevout commitments, optional BIP-341 annex, leaf version, and
// OP_CODESEPARATOR position.
struct TaprootSighashComputeInput {
  // Consensus-serialized transaction (with or without witness data).
  std::vector<uint8_t> tx_bytes;
  // Spent outputs, one per transaction input in order.
  std::vector<TaprootPrevout> prevouts;
  // Index of the input being signed (< prevouts.size()).
  uint32_t input_index{0};
  // Raw 1-byte BIP-341 sighash type (valid 0x00..0x03 / 0x81..0x83, or an
  // invalid byte to exercise rejection).
  uint8_t sighash_type{0};
  // false = key-path spend (ext_flag = 0), true = Tapscript spend (ext_flag =
  // 1).
  bool is_script_path{false};
  // Whether a BIP-341 annex is present in the witness stack.
  bool has_annex{false};
  // Raw annex bytes (starts with 0x50 when has_annex is true).
  std::vector<uint8_t> annex;
  // Tapscript leaf version (even byte != 0x50; typically 0xc0).
  uint8_t leaf_version{0xc0};
  // Tapscript leaf script bytes (used when is_script_path is true).
  std::vector<uint8_t> leaf_script;
  // Opcode position of the last executed OP_CODESEPARATOR (0xFFFFFFFF if none).
  uint32_t codesep_pos{0xffffffff};
};

class BaseModule {
public:
  const std::string name;

  BaseModule(const std::string &name) : name(name) {}

  virtual std::optional<std::string>
  script_parse(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  deserialize_block(std::span<const uint8_t> buffer) const;
  virtual std::optional<bool>
  script_eval(const std::vector<uint8_t> &input_data, unsigned int flags,
              size_t version) const;
  virtual std::optional<bool>
  coinbase_bip34(const std::vector<uint8_t> &script_data,
                 uint32_t height) const;
  virtual std::optional<bool>
  verify_script(const std::vector<uint8_t> &script_sig,
                const std::vector<uint8_t> &script_pubkey) const;
  virtual std::optional<bool> descriptor_parse(std::string str) const;
  virtual std::optional<bool> miniscript_parse(std::string str) const;
  virtual std::optional<std::string> deserialize_invoice(std::string str) const;
  virtual std::optional<std::string> address_parse(std::string str) const;
  virtual std::optional<std::string>
  psbt_v0_parse(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  psbt_v2_parse(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  addrv2_parse(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string> deserialize_offer(std::string str) const;
  virtual std::optional<std::string>
  deserialize_bolt12_invoice(std::string str) const;
  virtual std::optional<std::string>
  cmpctblocks_parse(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  parse_p2p_message(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  parse_p2p_lightning_message(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  transaction_eval(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  bip32_master_keygen(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  kernel_block(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  kernel_transaction(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  kernel_block_check(std::span<const uint8_t> buffer) const;
  // Runs the public kernel transaction lifecycle on the raw bytes: create,
  // copy, destroy the original, prime a validation state with a parseable
  // but invalid empty transaction, serialize, then check against that same
  // state. Returns Fail("parse") when creation rejects the bytes,
  // Fail("serialize") when serialization fails, otherwise
  // Ok("bytes=<hex>;verdict=<0|1>;mode=<n>;result=<n>") where mode/result
  // are the numeric btck_ValidationMode/btck_TxValidationResult.
  virtual std::optional<std::string>
  kernel_transaction_check(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  private_to_public_key(std::span<const uint8_t> buffer) const;
  // Parses a serialized secp256k1 public key (SEC1: 33-byte compressed
  // 0x02/0x03, 65-byte uncompressed 0x04, ...). Returns "ERR" on rejection,
  // or "OK:<33-byte canonical compressed encoding, hex>" on acceptance, so
  // that accept-vs-reject and accepted-point divergences both surface.
  virtual std::optional<std::string>
  pubkey_parse(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  sign_compact(std::span<const uint8_t> buffer,
               std::span<const uint8_t> hash) const;
  virtual std::optional<std::string>
  sign_der(std::span<const uint8_t> buffer,
           std::span<const uint8_t> hash) const;
  virtual std::optional<bool> sign_verify(std::span<const uint8_t> buffer,
                                          std::span<const uint8_t> hash,
                                          std::span<const uint8_t> sign) const;
  virtual std::optional<std::string>
  ecdh(std::span<const uint8_t> buffer, std::span<const uint8_t> pubkey) const;
  virtual std::optional<std::string>
  decode_onion(std::span<const uint8_t> buffer) const;

  // Runs ops against a fresh BOLT3 per-commitment secret store. `ops` is a
  // sequence of whole ops (the driver drops anything after the last one):
  //   SHACHAIN_INSERT || secret[32]  insert the counterparty's next secret, at
  //                                  index 2^48-1 for the first accepted one
  //                                  and one less for each accepted after it
  //   SHACHAIN_LOOKUP || index[6]    look up the secret at a 48-bit
  //                                  big-endian BOLT3 index
  //   SHACHAIN_RESTORE               serialize the store with the library's
  //                                  own format and continue with the copy
  //                                  read back from those bytes
  //   SHACHAIN_GENERATE || seed[32] || index[6]
  //                                  derive our own secret at index from seed
  //                                  (BOLT3 generate_from_seed); stateless
  // A rejected insert leaves the store unchanged, so the next insert retries
  // the same index. Returns Ok with one entry per op, joined by ';': "OK" or
  // "ERR" for an insert or restore, the lowercase hex secret or "NONE" for a
  // lookup, the lowercase hex secret or "ERR" for a generate.
  virtual std::optional<std::string>
  shachain(std::span<const uint8_t> ops) const;

  virtual std::optional<std::string>
  sign_schnorr(std::span<const uint8_t> buffer, std::span<const uint8_t> hash,
               std::span<const uint8_t> aux) const;
  virtual std::optional<std::string>
  decode_ellswift(std::span<const uint8_t> buffer) const;

  virtual std::optional<std::string>
  roundtrip_ellswift(std::span<const uint8_t> privkey) const;

  virtual std::optional<std::string>
  bip32_deserialize_extended_key(std::span<const uint8_t> buffer) const;

  virtual std::optional<std::string>
  schnorr_verify(std::span<const uint8_t> privkey,
                 std::span<const uint8_t> hash,
                 std::span<const uint8_t> sign) const;

  virtual std::optional<std::string>
  stump_modify_add(const std::vector<std::vector<uint8_t>> &add_hashes) const;

  // Computes the merkle root over a list of raw 32-byte hashes (given in
  // internal byte order, as serialized in a block). The response is either
  // "<root_hex>;mutated=0|1" (root in display byte order, plus whether a
  // CVE-2012-2459-style duplicated subtree was detected) or the sentinel
  // "REJECTED" when the library refuses to compute a root for the list at
  // all (e.g. rust-bitcoin returns None for mutated lists).
  virtual std::optional<std::string>
  merkle_root_compute(const std::vector<std::vector<uint8_t>> &hashes) const;
  // Parses a BIP37 partial Merkle tree (nTransactions u32 LE | CompactSize n
  // | n*32-byte hashes | CompactSize m | m flag bytes) and extracts the
  // matched transactions, emulating CMerkleBlock extraction semantics.
  // Returns one of:
  //   "PARSE_ERR"  — the byte stream is malformed (truncated, non-canonical
  //                  CompactSize, ...)
  //   "REJECT"     — parsed but the tree is invalid (Core's ExtractMatches
  //                  returning the zero hash; covers nTransactions==0,
  //                  too many transactions/hashes, bit/hash underflow during
  //                  traversal, CVE-2012-2459 duplicated branches, trailing
  //                  unconsumed bits or hashes)
  //   "<root_hex>;m=<txid>@<idx>,..." — root and matched txids with their
  //                  leaf indices, in traversal order (display byte order)
  virtual std::optional<std::string>
  partial_merkle_tree(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  sighash_compute(const SighashComputeInput &input) const;
  virtual std::optional<std::string>
  taproot_sighash_compute(const TaprootSighashComputeInput &input) const;

  virtual std::optional<std::string>
  bip32_derive_from_path(std::span<const uint8_t> buffer) const;
  virtual std::optional<std::string>
  musig2_key_agg(std::span<const uint8_t> seckeys) const;
  virtual std::optional<std::string>
  aes256_cbc(std::span<const uint8_t> key, std::span<const uint8_t> iv,
             bool pad, std::span<const uint8_t> data) const;
  virtual std::optional<std::string>
  musig2_sign_session(const Musig2SignSessionInput &input) const;
  virtual std::optional<std::string> silentpayments_create_outputs(
      const SilentPaymentsCreateOutputsInput &input) const;
  virtual std::optional<std::string> silentpayments_scan_outputs(
      const SilentPaymentsScanOutputsInput &input) const;

  // Encodes (hrp, witver, program) as a segwit address and decodes the result
  // back with the same implementation. Returns "ENC:FAIL" when the encoder
  // rejects the input, otherwise "ENC:<address>|DEC:v<version>:<program-hex>"
  // or "ENC:<address>|DEC:FAIL" when an implementation cannot read back its own
  // output.
  virtual std::optional<std::string>
  bech32_segwit_roundtrip(const Bech32SegwitInput &input) const;
  // Regroups input.data from input.from_bits to input.to_bits. Returns
  // "OK:<hex>" or "ERR" when the implementation rejects the input.
  virtual std::optional<std::string>
  bech32_convert_bits(const Bech32ConvertBitsInput &input) const;

  virtual ~BaseModule() noexcept;
};
} // namespace bitcoinfuzz
