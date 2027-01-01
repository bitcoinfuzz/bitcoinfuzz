#define template c_template // avoid C++ keyword conflict just during includes
// Elements support must be disabled and the user must define
// `WALLY_ABI_NO_ELEMENTS` before including all wally header files.
#define WALLY_ABI_NO_ELEMENTS
extern "C" {
#include <ccan/str/hex/hex.h>
#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_crypto.h>
#include <wally_psbt.h>
}

#undef WALLY_ABI_NO_ELEMENTS
#undef template

#include "module.h"
#include <algorithm>
#include <assert.h>
#include <bitcoinfuzz/result.h>
#include <iomanip>
#include <sstream>

namespace {
// Minimal, self-contained CompactSize (Bitcoin's little-endian varint)
// decoder operating directly on the raw PSBT bytes, for the few things the
// parsed struct can't tell (see V2InputHasExplicitSequence and
// PsbtHasValueLibwallyRefuses below); everything else about the parse is
// handled by libwally itself.
uint64_t ReadLE(const uint8_t *p, size_t bytes) {
  uint64_t v = 0;
  for (size_t i = 0; i < bytes; i++) {
    v |= static_cast<uint64_t>(p[i]) << (8 * i);
  }
  return v;
}

struct CompactSizeResult {
  bool valid = false;
  uint64_t value = 0;
  size_t bytes_read = 0;
};

CompactSizeResult DecodeCompactSize(const uint8_t *data, size_t available) {
  CompactSizeResult r;
  if (available < 1) {
    return r;
  }
  const uint8_t first = data[0];
  if (first < 253) {
    r.valid = true;
    r.value = first;
    r.bytes_read = 1;
  } else if (first == 253) {
    if (available < 3) {
      return r;
    }
    const uint64_t v = ReadLE(data + 1, 2);
    if (v < 253) {
      return r; // non-canonical
    }
    r.valid = true;
    r.value = v;
    r.bytes_read = 3;
  } else if (first == 254) {
    if (available < 5) {
      return r;
    }
    const uint64_t v = ReadLE(data + 1, 4);
    if (v < 0x10000u) {
      return r; // non-canonical
    }
    r.valid = true;
    r.value = v;
    r.bytes_read = 5;
  } else {
    if (available < 9) {
      return r;
    }
    const uint64_t v = ReadLE(data + 1, 8);
    if (v < 0x100000000ULL) {
      return r; // non-canonical
    }
    r.valid = true;
    r.value = v;
    r.bytes_read = 9;
  }
  return r;
}

// Reads one PSBT key-value map at `offset` (a run of records terminated by
// a zero-length key), calling `check(key, value)` for each record and
// advancing `offset` past the map. Returns false if the buffer is
// malformed/truncated before reaching the terminator.
template <typename Check>
bool ForEachPsbtRecord(std::span<const uint8_t> buf, size_t &offset,
                       Check check) {
  while (true) {
    if (offset > buf.size()) {
      return false;
    }
    const CompactSizeResult keylen =
        DecodeCompactSize(buf.data() + offset, buf.size() - offset);
    if (!keylen.valid) {
      return false;
    }
    offset += keylen.bytes_read;
    if (keylen.value == 0) {
      return true; // separator
    }
    if (keylen.value > buf.size() - offset) {
      return false;
    }
    const std::span<const uint8_t> key = buf.subspan(offset, keylen.value);
    offset += keylen.value;

    const CompactSizeResult vallen =
        DecodeCompactSize(buf.data() + offset, buf.size() - offset);
    if (!vallen.valid) {
      return false;
    }
    offset += vallen.bytes_read;
    if (vallen.value > buf.size() - offset) {
      return false;
    }
    check(key, buf.subspan(offset, vallen.value));
    offset += vallen.value;
  }
}

// Advances `offset` past one PSBT key-value map.
bool SkipPsbtMap(std::span<const uint8_t> buf, size_t &offset) {
  return ForEachPsbtRecord(buf, offset, [](auto, auto) {});
}

// Scans the map starting at `offset` (advancing it past the map) for a
// record whose key is the single byte `key_type` with no key data. If found
// and `out_value` is non-null, its raw value bytes are copied there.
bool PsbtMapHasSingleByteKey(std::span<const uint8_t> buf, size_t &offset,
                             uint8_t key_type,
                             std::vector<uint8_t> *out_value = nullptr) {
  bool found = false;
  const bool ok = ForEachPsbtRecord(buf, offset, [&](auto key, auto value) {
    if (key.size() == 1 && key[0] == key_type) {
      found = true;
      if (out_value) {
        out_value->assign(value.begin(), value.end());
      }
    }
  });
  return ok && found;
}

constexpr uint8_t kPsbtMagic[5] = {'p', 's', 'b', 't', 0xff};

// Checks the PSBT magic and sets `offset` right after it.
bool SkipPsbtMagic(std::span<const uint8_t> buffer, size_t &offset) {
  if (buffer.size() < sizeof(kPsbtMagic) ||
      !std::equal(kPsbtMagic, kPsbtMagic + sizeof(kPsbtMagic),
                  buffer.begin())) {
    return false;
  }
  offset = sizeof(kPsbtMagic);
  return true;
}

// Advances `offset` past the global map and the first `target_input_index`
// input maps, positioning it at the start of the target input's map.
bool SeekToInputMap(std::span<const uint8_t> buffer, size_t target_input_index,
                    size_t &offset) {
  if (!SkipPsbtMagic(buffer, offset) || !SkipPsbtMap(buffer, offset)) {
    return false; // magic or global map
  }
  for (size_t i = 0; i < target_input_index; i++) {
    if (!SkipPsbtMap(buffer, offset)) {
      return false;
    }
  }
  return true;
}

// libwally represents an input's sequence number as a plain uint32_t,
// defaulting to WALLY_TX_SEQUENCE_FINAL (0xffffffff) both when
// PSBT_IN_SEQUENCE is explicitly set to that value and when it's omitted
// entirely (BIP-370: omitted sequence is interpreted as final), so the
// struct alone can't distinguish the two. Bitcoin Core/rust-psbt's PSBT
// structs use an optional field and format an *omitted* sequence as an
// empty string, so match that here only for the ambiguous case by
// re-scanning the raw input map for an explicit PSBT_IN_SEQUENCE record.
constexpr uint8_t PSBT_IN_SEQUENCE_KEY = 0x10;
constexpr uint8_t PSBT_IN_OUTPUT_INDEX_KEY = 0x0f;

bool V2InputHasExplicitSequence(std::span<const uint8_t> buffer,
                                size_t target_input_index) {
  size_t offset;
  if (!SeekToInputMap(buffer, target_input_index, offset)) {
    return false;
  }
  return PsbtMapHasSingleByteKey(buffer, offset, PSBT_IN_SEQUENCE_KEY);
}

// libwally's wally_psbt_input::index has its top 2 bits masked off
// unconditionally (WALLY_TX_INDEX_MASK = 0x3fffffff, in
// wally_psbt_input_set_output_index/psbt.c), a behavior inherited from
// Elements' repurposing of those bits as pegin/issuance flags that applies
// even though this build has Elements support disabled. BIP-370 doesn't
// restrict PSBT_IN_OUTPUT_INDEX's range and Bitcoin Core reads it literally,
// so silently trusting libwally's masked field would format a different
// (truncated) index whenever the top bits are set. Read the true on-the-wire
// value ourselves instead.
std::optional<uint32_t> V2InputRawOutputIndex(std::span<const uint8_t> buffer,
                                              size_t target_input_index) {
  size_t offset;
  if (!SeekToInputMap(buffer, target_input_index, offset)) {
    return std::nullopt;
  }
  std::vector<uint8_t> value;
  if (!PsbtMapHasSingleByteKey(buffer, offset, PSBT_IN_OUTPUT_INDEX_KEY,
                               &value) ||
      value.size() != 4) {
    return std::nullopt;
  }
  return static_cast<uint32_t>(ReadLE(value.data(), 4));
}

// libwally is stricter than Bitcoin Core in a few places while parsing a PSBT.
// These aren't bugs on either side, so such PSBTs are skipped instead of
// compared:
// - amounts above WALLY_SATOSHI_MAX (21M BTC) in the unsigned tx, UTXOs and
//   PSBT_OUT_AMOUNT; Core only range-checks them in CheckTransaction, and
//   BIP 174/370 set no limit
// - empty script fields (redeem/witness script, final scriptSig, PoR
//   commitment, witness UTXO scriptPubKey); Core reads an empty CScript
// - a PoR commitment key with key data; Core keeps it as an unknown key
// - x-only keys that aren't on the curve in taproot leaf scripts and
//   derivations; Core reads them as bytes
// - bits 3-7 set in PSBT_GLOBAL_TX_MODIFIABLE; BIP 370 only defines bits 0-2,
//   and Core keeps the byte as is
// - PSBT_GLOBAL_TX_VERSION below 2; BIP 370 asks the Creator for at least 2
//   but doesn't make it a parse error, and Core reads it as is
// - PSBT_IN_SIGHASH_TYPE that differs from the sighash byte of a partial
//   signature; Core doesn't compare them when parsing
// - a PSBT_GLOBAL_XPUB that isn't an xpub or tpub, or whose depth doesn't
//   match the length of its derivation path; Core reads both as is
// These helpers find such values in the raw bytes, so a failed parse can be
// skipped.
constexpr uint64_t SATOSHI_MAX = 21000000ULL * 100000000ULL;

bool IsValidXOnlyKey(std::span<const uint8_t> key) {
  return wally_ec_xonly_public_key_verify(key.data(), key.size()) == WALLY_OK;
}

// Walks a serialized tx (legacy or segwit) and reports whether an output pays
// more than SATOSHI_MAX. Stores the input/output counts if requested.
bool TxHasAmountAboveMax(std::span<const uint8_t> tx, size_t *num_inputs,
                         size_t *num_outputs) {
  size_t off = 4; // version
  if (tx.size() < off + 1) {
    return false;
  }
  if (tx[off] == 0x00 && tx.size() > off + 1 && tx[off + 1] == 0x01) {
    off += 2; // segwit marker and flag
  }
  const CompactSizeResult ins =
      DecodeCompactSize(tx.data() + off, tx.size() - off);
  if (!ins.valid) {
    return false;
  }
  off += ins.bytes_read;
  for (uint64_t i = 0; i < ins.value; i++) {
    if (tx.size() - off < 36) {
      return false;
    }
    off += 36; // prevout
    const CompactSizeResult script =
        DecodeCompactSize(tx.data() + off, tx.size() - off);
    if (!script.valid || script.value > tx.size() - off - script.bytes_read) {
      return false;
    }
    off += script.bytes_read + script.value;
    if (tx.size() - off < 4) {
      return false;
    }
    off += 4; // sequence
  }
  const CompactSizeResult outs =
      DecodeCompactSize(tx.data() + off, tx.size() - off);
  if (!outs.valid) {
    return false;
  }
  off += outs.bytes_read;
  bool above = false;
  for (uint64_t i = 0; i < outs.value; i++) {
    if (tx.size() - off < 8) {
      return false;
    }
    above = above || ReadLE(tx.data() + off, 8) > SATOSHI_MAX;
    off += 8;
    const CompactSizeResult script =
        DecodeCompactSize(tx.data() + off, tx.size() - off);
    if (!script.valid || script.value > tx.size() - off - script.bytes_read) {
      return false;
    }
    off += script.bytes_read + script.value;
  }
  if (num_inputs) {
    *num_inputs = ins.value;
  }
  if (num_outputs) {
    *num_outputs = outs.value;
  }
  return above;
}

// Whether the raw PSBT has one of the values listed above.
bool PsbtHasValueLibwallyRefuses(std::span<const uint8_t> buffer) {
  size_t offset = 0;
  if (!SkipPsbtMagic(buffer, offset)) {
    return false;
  }
  bool refused = false;
  size_t num_inputs = 0, num_outputs = 0;
  const bool global_ok =
      ForEachPsbtRecord(buffer, offset, [&](auto key, auto value) {
        if (key[0] == 0x01 && key.size() == 79) {
          // PSBT_GLOBAL_XPUB: the key holds the serialized xpub (version,
          // then depth), the value its fingerprint and path
          constexpr uint8_t kXpub[4] = {0x04, 0x88, 0xb2, 0x1e};
          constexpr uint8_t kTpub[4] = {0x04, 0x35, 0x87, 0xcf};
          const auto version = key.subspan(1, 4);
          refused |= !std::ranges::equal(version, kXpub) &&
                     !std::ranges::equal(version, kTpub);
          refused |= !value.empty() && value.size() % 4 == 0 &&
                     key[5] != value.size() / 4 - 1;
          return;
        }
        if (key.size() != 1) {
          return;
        }
        if (key[0] == 0x00) { // PSBT_GLOBAL_UNSIGNED_TX
          refused |= TxHasAmountAboveMax(value, &num_inputs, &num_outputs);
        } else if (key[0] == 0x02 && value.size() == 4) {
          // PSBT_GLOBAL_TX_VERSION
          refused |= ReadLE(value.data(), 4) < 2;
        } else if (key[0] == 0x06 && value.size() == 1) {
          // PSBT_GLOBAL_TX_MODIFIABLE
          refused |= (value[0] & ~0x07) != 0;
        } else if ((key[0] == 0x04 || key[0] == 0x05) && !value.empty()) {
          // PSBT_GLOBAL_INPUT_COUNT, PSBT_GLOBAL_OUTPUT_COUNT
          const CompactSizeResult n =
              DecodeCompactSize(value.data(), value.size());
          if (n.valid) {
            (key[0] == 0x04 ? num_inputs : num_outputs) = n.value;
          }
        }
      });
  if (!global_ok) {
    return false;
  }
  for (size_t i = 0; i < num_inputs; i++) {
    uint64_t sighash = 0;
    std::vector<uint8_t> sig_sighashes;
    const bool ok =
        ForEachPsbtRecord(buffer, offset, [&](auto key, auto value) {
          switch (key[0]) {
          case 0x00: // PSBT_IN_NON_WITNESS_UTXO
            refused |=
                key.size() == 1 && TxHasAmountAboveMax(value, nullptr, nullptr);
            break;
          case 0x01: // PSBT_IN_WITNESS_UTXO: amount, then scriptPubKey
            refused |=
                key.size() == 1 && value.size() > 8 &&
                (ReadLE(value.data(), 8) > SATOSHI_MAX || value[8] == 0x00);
            break;
          case 0x02: // PSBT_IN_PARTIAL_SIG
            if (!value.empty()) {
              sig_sighashes.push_back(value.back());
            }
            break;
          case 0x03: // PSBT_IN_SIGHASH_TYPE
            if (key.size() == 1 && value.size() == 4) {
              sighash = ReadLE(value.data(), 4);
            }
            break;
          case 0x04: // PSBT_IN_REDEEM_SCRIPT
          case 0x05: // PSBT_IN_WITNESS_SCRIPT
          case 0x07: // PSBT_IN_FINAL_SCRIPTSIG
            refused |= key.size() == 1 && value.empty();
            break;
          case 0x09: // PSBT_IN_POR_COMMITMENT
            refused |= key.size() > 1 || value.empty();
            break;
          case 0x15: // PSBT_IN_TAP_LEAF_SCRIPT, key data is the control block
            refused |= key.size() >= 34 && !IsValidXOnlyKey(key.subspan(2, 32));
            break;
          case 0x16: // PSBT_IN_TAP_BIP32_DERIVATION
            refused |= key.size() == 33 && !IsValidXOnlyKey(key.subspan(1, 32));
            break;
          }
        });
    if (!ok) {
      return refused;
    }
    refused |= sighash != 0 && std::ranges::any_of(sig_sighashes, [&](auto b) {
                 return b != sighash;
               });
  }
  for (size_t i = 0; i < num_outputs; i++) {
    const bool ok =
        ForEachPsbtRecord(buffer, offset, [&](auto key, auto value) {
          switch (key[0]) {
          case 0x00: // PSBT_OUT_REDEEM_SCRIPT
          case 0x01: // PSBT_OUT_WITNESS_SCRIPT
            refused |= key.size() == 1 && value.empty();
            break;
          case 0x03: // PSBT_OUT_AMOUNT
            refused |= key.size() == 1 && value.size() == 8 &&
                       ReadLE(value.data(), 8) > SATOSHI_MAX;
            break;
          case 0x07: // PSBT_OUT_TAP_BIP32_DERIVATION
            refused |= key.size() == 33 && !IsValidXOnlyKey(key.subspan(1, 32));
            break;
          }
        });
    if (!ok) {
      return refused;
    }
  }
  return refused;
}

// Computes the BIP-370 "effective" lock time for a PSBTv2, mirroring the
// same algorithm used by the Bitcoin Core and rust-psbt modules
// (v2::Psbt::determine_lock_time). Returns std::nullopt if inputs disagree
// on whether a time- or height-based lock time is required.
std::optional<uint32_t> DetermineV2LockTime(const struct wally_psbt *psbt) {
  bool require_time = false;
  bool require_height = false;
  bool have_lock_time = false;
  for (size_t i = 0; i < psbt->num_inputs; i++) {
    const wally_psbt_input &input = psbt->inputs[i];
    const bool has_time = input.required_locktime != 0;
    const bool has_height = input.required_lockheight != 0;
    if (has_time || has_height) {
      have_lock_time = true;
    }
    if (has_time && !has_height) {
      require_time = true;
    }
    if (has_height && !has_time) {
      require_height = true;
    }
  }
  if (require_time && require_height) {
    return std::nullopt;
  }
  if (!have_lock_time) {
    return psbt->has_fallback_locktime ? psbt->fallback_locktime : 0;
  }
  std::optional<uint32_t> result;
  for (size_t i = 0; i < psbt->num_inputs; i++) {
    const wally_psbt_input &input = psbt->inputs[i];
    const uint32_t candidate =
        require_time ? input.required_locktime : input.required_lockheight;
    if (candidate != 0) {
      result = result.has_value() ? std::max(*result, candidate) : candidate;
    }
  }
  return result;
}

// BIP-174 keytypes for redeem/witness scripts. Unlike Bitcoin Core/rust-psbt,
// libwally doesn't expose these as dedicated struct fields on
// wally_psbt_input/wally_psbt_output; they live in the generic per-field map
// (`psbt_fields`), keyed by these values (see
// external/libwally-core/src/psbt_io.h).
constexpr uint32_t PSBT_IN_REDEEM_SCRIPT_KT = 0x04;
constexpr uint32_t PSBT_IN_WITNESS_SCRIPT_KT = 0x05;
constexpr uint32_t PSBT_IN_FINAL_SCRIPTSIG_KT = 0x07;
constexpr uint32_t PSBT_OUT_REDEEM_SCRIPT_KT = 0x00;
constexpr uint32_t PSBT_OUT_WITNESS_SCRIPT_KT = 0x01;

// Returns the hex-encoded value stored under `keytype` in `fields`, or an
// empty string if absent.
std::string GetMapFieldHex(const wally_map &fields, uint32_t keytype) {
  const wally_map_item *item = wally_map_get_integer(&fields, keytype);
  if (!item || item->value_len == 0) {
    return std::string{};
  }
  std::vector<char> hex(item->value_len * 2 + 1);
  bool ok = hex_encode(item->value, item->value_len, hex.data(), hex.size());
  assert(ok);
  return std::string(hex.data());
}

// Whether the input carries a *non-empty* final scriptSig or scriptWitness.
// Deliberately not wally_psbt_input_is_finalized(), which keys off the mere
// presence of `final_witness`: Bitcoin Core stores its final witness as a plain
// CScriptWitness whose IsNull() is just stack.empty(), so Core cannot
// distinguish an absent PSBT_IN_FINAL_SCRIPTWITNESS key from one present with a
// zero-item stack. Comparing on emptiness keeps the `fin` flag comparable
// across modules for that degenerate input -- and an empty witness finalizes
// nothing anyway.
bool IsFinalized(const wally_psbt_input &input) {
  if (input.final_witness != nullptr && input.final_witness->num_items > 0) {
    return true;
  }
  return !GetMapFieldHex(input.psbt_fields, PSBT_IN_FINAL_SCRIPTSIG_KT).empty();
}
} // namespace

namespace bitcoinfuzz {
namespace module {
LibwallyCore::LibwallyCore(void) : BaseModule("LibwallyCore") {}

namespace {
// BIP 373 (MuSig2) key types. libwally doesn't implement BIP 373 yet and keeps
// them as unknowns, while Core parses them and rejects malformed ones.
// TODO: remove once BIP 373 support lands upstream
// (https://github.com/ElementsProject/libwally-core/issues/533).
constexpr uint8_t BIP373_INPUT_KEY_TYPES[] = {0x1a, 0x1b, 0x1c};
constexpr uint8_t BIP373_OUTPUT_KEY_TYPE = 0x08;

bool MapHasKeyType(const struct wally_map &map, uint8_t key_type) {
  for (size_t i = 0; i < map.num_items; i++) {
    const struct wally_map_item &item = map.items[i];
    if (item.key && item.key_len > 0 && item.key[0] == key_type) {
      return true;
    }
  }
  return false;
}

bool HasBip373Fields(const struct wally_psbt *psbt) {
  for (size_t i = 0; i < psbt->num_inputs; i++) {
    for (uint8_t key_type : BIP373_INPUT_KEY_TYPES) {
      if (MapHasKeyType(psbt->inputs[i].unknowns, key_type)) {
        return true;
      }
    }
  }
  for (size_t i = 0; i < psbt->num_outputs; i++) {
    if (MapHasKeyType(psbt->outputs[i].unknowns, BIP373_OUTPUT_KEY_TYPE)) {
      return true;
    }
  }
  return false;
}

// Parses `buffer` and formats it for the PSBT differential targets. Skips
// when the PSBT decodes fine but is of the other version (v2 vs anything
// else), so it is left to the other target.
std::optional<std::string> ParsePSBT(std::span<const uint8_t> buffer,
                                     bool want_v2) {
  struct wally_psbt *psbt;
  int res = wally_psbt_from_bytes(
      buffer.data(), buffer.size(),
      WALLY_PSBT_PARSE_FLAG_STRICT | WALLY_PSBT_PARSE_FLAG_COMPLETE, &psbt);
  if (res != WALLY_OK) {
    // Stricter policy, not a bug: see PsbtHasValueLibwallyRefuses above.
    if (PsbtHasValueLibwallyRefuses(buffer)) {
      return Skip();
    }
    return Fail("INVALID");
  }
  if ((psbt->version == WALLY_PSBT_VERSION_2) != want_v2) {
    wally_psbt_free(psbt);
    return Skip();
  }
  // Unsupported feature, not a bug: see BIP373_*_KEY_TYPE(S) above.
  if (HasBip373Fields(psbt)) {
    wally_psbt_free(psbt);
    return Skip();
  }

  std::ostringstream result;

  if (psbt->tx) {
    // PSBTv0: the global unsigned tx carries version/locktime/inputs/outputs.
    result << "tx_version=" << psbt->tx->version << ";";
    result << "lock_time=" << psbt->tx->locktime << ";";
    result << "inputs=" << psbt->tx->num_inputs << ";";
    result << "outputs=" << psbt->tx->num_outputs << ";";

    for (size_t i = 0; i < psbt->tx->num_inputs; i++) {
      if (i < psbt->num_inputs) {
        wally_tx_input txin = psbt->tx->inputs[i];
        wally_psbt_input psbt_input = psbt->inputs[i];
        std::array<uint8_t, 32> txhash_reversed;
        std::reverse_copy(txin.txhash, txin.txhash + 32,
                          txhash_reversed.begin());

        std::vector<char> txhash_hex(65);
        bool ok = hex_encode(txhash_reversed.data(), 32, txhash_hex.data(),
                             txhash_hex.size());
        assert(ok);
        result << "input" << i << "previous_output=" << txhash_hex.data() << ":"
               << txin.index << ";";
        result << "input" << i << "sequence=" << txin.sequence << ";";

        if (psbt_input.utxo || psbt_input.witness_utxo) {
          result << "input" << i << "utxo=1" << ";";
        }

        result << "input" << i
               << "partial_signatures=" << psbt_input.signatures.num_items
               << ";";

        result << "input" << i << "redeem_script="
               << GetMapFieldHex(psbt_input.psbt_fields,
                                 PSBT_IN_REDEEM_SCRIPT_KT)
               << ";";
        result << "input" << i << "witness_script="
               << GetMapFieldHex(psbt_input.psbt_fields,
                                 PSBT_IN_WITNESS_SCRIPT_KT)
               << ";";
        result << "input" << i << "sighash_type=" << psbt_input.sighash << ";";
        result << "input" << i << "bip32=" << psbt_input.keypaths.num_items
               << ";";

        if (IsFinalized(psbt_input)) {
          result << "input" << i << "finalized=1;";
        }
      }
    }

    for (size_t i = 0; i < psbt->tx->num_outputs; i++) {
      wally_tx_output txout = psbt->tx->outputs[i];
      size_t hex_len = txout.script_len * 2 + 1;
      std::vector<char> script_hex(hex_len);

      bool ok = hex_encode(txout.script, txout.script_len, script_hex.data(),
                           script_hex.size());

      assert(ok);
      // Cast to int64_t to match the Bitcoin Core/rust-bitcoin modules'
      // convention (see modules/bitcoin/module.cpp), so a fuzzer-generated
      // amount near UINT64_MAX formats identically instead of one module
      // printing it as a huge unsigned value and the others as negative.
      result << "output" << i << "val=" << static_cast<int64_t>(txout.satoshi)
             << ";";
      result << "output" << i << "script=" << script_hex.data() << ";";

      if (i < psbt->num_outputs) {
        const wally_psbt_output &psbt_output = psbt->outputs[i];
        result << "output" << i << "redeem_script="
               << GetMapFieldHex(psbt_output.psbt_fields,
                                 PSBT_OUT_REDEEM_SCRIPT_KT)
               << ";";
        result << "output" << i << "witness_script="
               << GetMapFieldHex(psbt_output.psbt_fields,
                                 PSBT_OUT_WITNESS_SCRIPT_KT)
               << ";";
        result << "output" << i << "bip32=" << psbt_output.keypaths.num_items
               << ";";
      }
    }
  } else {
    // PSBTv2 (BIP-370): tx data is per-input/output instead of a global
    // unsigned tx.
    const std::optional<uint32_t> lock_time = DetermineV2LockTime(psbt);
    if (!lock_time.has_value()) {
      wally_psbt_free(psbt);
      // Conflicting per-input lock time requirements (BIP-370). This is a
      // well-defined "reject" outcome, not a generic parse failure, so fail
      // with a named reason (the driver's PSBT targets skip empty results
      // from comparison entirely) to confirm every module agrees on
      // rejecting it, mirroring the other PSBTv2-aware modules.
      return Fail("CONFLICTING_LOCKTIME");
    }

    result << "tx_version=" << psbt->tx_version << ";";
    result << "fallback_locktime=";
    if (psbt->has_fallback_locktime) {
      result << psbt->fallback_locktime;
    }
    result << ";";
    // An absent PSBT_GLOBAL_TX_MODIFIABLE reads back as 0.
    result << "tx_modifiable=" << psbt->tx_modifiable_flags << ";";
    result << "lock_time=" << *lock_time << ";";
    result << "inputs=" << psbt->num_inputs << ";";
    result << "outputs=" << psbt->num_outputs << ";";

    for (size_t i = 0; i < psbt->num_inputs; i++) {
      const wally_psbt_input &psbt_input = psbt->inputs[i];
      std::array<uint8_t, 32> txhash_reversed;
      std::reverse_copy(psbt_input.txhash, psbt_input.txhash + 32,
                        txhash_reversed.begin());

      std::vector<char> txhash_hex(65);
      bool ok = hex_encode(txhash_reversed.data(), 32, txhash_hex.data(),
                           txhash_hex.size());
      assert(ok);
      result << "input" << i << "previous_output=" << txhash_hex.data() << ":"
             << V2InputRawOutputIndex(buffer, i).value_or(psbt_input.index)
             << ";";

      if (psbt_input.sequence != WALLY_TX_SEQUENCE_FINAL ||
          V2InputHasExplicitSequence(buffer, i)) {
        result << "input" << i << "sequence=" << psbt_input.sequence << ";";
      } else {
        result << "input" << i << "sequence=" << ";";
      }

      // 0 means "not given"; BIP-370 makes 0 invalid for both fields.
      result << "input" << i << "required_time=";
      if (psbt_input.required_locktime != 0) {
        result << psbt_input.required_locktime;
      }
      result << ";";
      result << "input" << i << "required_height=";
      if (psbt_input.required_lockheight != 0) {
        result << psbt_input.required_lockheight;
      }
      result << ";";

      if (psbt_input.utxo || psbt_input.witness_utxo) {
        result << "input" << i << "utxo=1" << ";";
      }

      result << "input" << i
             << "partial_signatures=" << psbt_input.signatures.num_items << ";";

      result << "input" << i << "redeem_script="
             << GetMapFieldHex(psbt_input.psbt_fields, PSBT_IN_REDEEM_SCRIPT_KT)
             << ";";
      result << "input" << i << "witness_script="
             << GetMapFieldHex(psbt_input.psbt_fields,
                               PSBT_IN_WITNESS_SCRIPT_KT)
             << ";";
      result << "input" << i << "sighash_type=" << psbt_input.sighash << ";";
      result << "input" << i << "bip32=" << psbt_input.keypaths.num_items
             << ";";

      if (IsFinalized(psbt_input)) {
        result << "input" << i << "finalized=1;";
      }
    }

    for (size_t i = 0; i < psbt->num_outputs; i++) {
      const wally_psbt_output &psbt_output = psbt->outputs[i];
      size_t hex_len = psbt_output.script_len * 2 + 1;
      std::vector<char> script_hex(hex_len);

      bool ok = hex_encode(psbt_output.script, psbt_output.script_len,
                           script_hex.data(), script_hex.size());
      assert(ok);
      result << "output" << i << "val="
             << static_cast<int64_t>(psbt_output.has_amount ? psbt_output.amount
                                                            : 0)
             << ";";
      result << "output" << i << "script=" << script_hex.data() << ";";

      result << "output" << i << "redeem_script="
             << GetMapFieldHex(psbt_output.psbt_fields,
                               PSBT_OUT_REDEEM_SCRIPT_KT)
             << ";";
      result << "output" << i << "witness_script="
             << GetMapFieldHex(psbt_output.psbt_fields,
                               PSBT_OUT_WITNESS_SCRIPT_KT)
             << ";";
      result << "output" << i << "bip32=" << psbt_output.keypaths.num_items
             << ";";
    }
  }

  wally_psbt_free(psbt);

  return Ok(result.str());
}
} // namespace

std::optional<std::string>
LibwallyCore::psbt_v0_parse(std::span<const uint8_t> buffer) const {
  return ParsePSBT(buffer, /*want_v2=*/false);
}

std::optional<std::string>
LibwallyCore::psbt_v2_parse(std::span<const uint8_t> buffer) const {
  return ParsePSBT(buffer, /*want_v2=*/true);
}

std::optional<std::string>
LibwallyCore::bip32_master_keygen(std::span<const uint8_t> seed) const {
  struct ext_key *master_key = nullptr;
  if (seed.size() != BIP32_ENTROPY_LEN_128 &&
      seed.size() != BIP32_ENTROPY_LEN_256 &&
      seed.size() != BIP32_ENTROPY_LEN_512) {
    return Skip(); // libwally accepts only 128, 256 or 512 bit seeds, see
                   // is_valid_seed_len(size_t len) in bip32.c
  }
  if (bip32_key_from_seed_alloc(seed.data(), seed.size(),
                                BIP32_VER_MAIN_PRIVATE, 0,
                                &master_key) != WALLY_OK) {
    return Fail("INVALID");
  }

  char *base58 = nullptr;

  int res = bip32_key_to_base58(master_key,
                                0, // 0 = private key
                                &base58);

  wally_free(master_key);

  if (res != WALLY_OK || !base58)
    return Fail("INVALID");

  std::string result(base58);
  wally_free(base58);

  return Ok(result);
}

std::optional<std::string> LibwallyCore::bip32_deserialize_extended_key(
    std::span<const uint8_t> buffer) const {

  struct ext_key key;

  int res = bip32_key_from_base58_n(
      reinterpret_cast<const char *>(buffer.data()), buffer.size(), &key);

  if (res != WALLY_OK) {
    return Fail("INVALID");
  }

  std::ostringstream result;

  result << std::hex << std::setfill('0');

  result << "depth=" << std::setw(2) << (int)key.depth << ";";
  result << "fp=";
  for (int i = 0; i < 4; ++i)
    result << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<int>(key.parent160[i]);
  result << ";";
  result << "child=" << std::setw(8) << key.child_num << ";";

  result << "chaincode=";
  for (size_t i = 0; i < sizeof(key.chain_code); ++i)
    result << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<int>(key.chain_code[i]);
  result << ";";

  bool is_private = key.version == BIP32_VER_MAIN_PRIVATE ||
                    key.version == BIP32_VER_TEST_PRIVATE;

  result << "key=";
  if (is_private) {
    for (size_t i = 1; i < sizeof(key.priv_key); ++i) // skip prefix byte
      result << std::setw(2) << std::setfill('0')
             << static_cast<int>(key.priv_key[i]);
  } else {
    for (size_t i = 0; i < sizeof(key.pub_key); ++i)
      result << std::setw(2) << std::setfill('0')
             << static_cast<int>(key.pub_key[i]);
  }
  return Ok(result.str());
}

std::optional<std::string>
LibwallyCore::bech32_segwit_roundtrip(const Bech32SegwitInput &input) const {
  // libwally takes and returns the scriptPubKey rather than a bare witness
  // version and program: OP_0 / OP_1..OP_16, a direct push opcode, then the
  // program. Programs here are at most 40 bytes, so the push is always a
  // single-byte length.
  std::vector<unsigned char> script_pubkey;
  script_pubkey.reserve(input.program.size() + 2);
  script_pubkey.push_back(
      input.witver == 0 ? 0x00
                        : static_cast<unsigned char>(0x50 + input.witver));
  script_pubkey.push_back(static_cast<unsigned char>(input.program.size()));
  script_pubkey.insert(script_pubkey.end(), input.program.begin(),
                       input.program.end());

  char *encoded = nullptr;
  if (wally_addr_segwit_from_bytes(script_pubkey.data(), script_pubkey.size(),
                                   input.hrp.c_str(), 0,
                                   &encoded) != WALLY_OK ||
      encoded == nullptr)
    return Fail("ENC:FAIL");

  const std::string address{encoded};
  wally_free_string(encoded);

  unsigned char decoded[WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN];
  size_t written = 0;
  if (wally_addr_segwit_to_bytes(address.c_str(), input.hrp.c_str(), 0, decoded,
                                 sizeof(decoded), &written) != WALLY_OK ||
      written < 2)
    return Ok("ENC:" + address + "|DEC:FAIL");

  const unsigned char version_opcode = decoded[0];
  const unsigned int version =
      version_opcode == 0x00 ? 0u : version_opcode - 0x50u;

  std::ostringstream program;
  program << std::hex << std::setfill('0');
  for (size_t i = 2; i < written; ++i)
    program << std::setw(2) << static_cast<unsigned int>(decoded[i]);

  return Ok("ENC:" + address + "|DEC:v" + std::to_string(version) + ":" +
            program.str());
}

} // namespace module
} // namespace bitcoinfuzz
