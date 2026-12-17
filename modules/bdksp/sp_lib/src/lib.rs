use bdk_sp::{
    bitcoin::{
        absolute::LockTime,
        hashes::Hash,
        key::{Parity, Secp256k1, TweakedPublicKey},
        secp256k1::{All, PublicKey, Scalar, SecretKey},
        transaction::Version,
        Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
        WPubkeyHash, Witness,
    },
    encoding::SilentPaymentCode,
    receive::scan::Scanner,
    send::{create_silentpayment_partial_secret, create_silentpayment_scriptpubkeys},
};
use std::collections::{BTreeMap, HashMap};
use std::slice;

#[path = "../../../../include/bitcoinfuzz/ffi.rs"]
mod ffi;
use ffi::BfResult;

/// Kept byte-for-byte in sync with the peer modules' sentinel: the driver
/// compares the responses verbatim, so a different spelling would read as a
/// mismatch instead of as agreement on rejecting the key.
const INVALID_SECKEY: &str = "INVALID_SECKEY";

/// Returned when tweaking a spend key with its label is rejected, which needs a
/// label hash outside the curve order or a label that negates the spend key.
/// Kept distinct from CREATE_FAIL so a disagreement points at the step.
const LABEL_FAIL: &str = "LABEL_FAIL";

/// Creates the BIP-352 Silent Payments outputs for a set of recipients, mirroring
/// the `secp256k1` module's `secp256k1_silentpayments_create_outputs` so the C++
/// driver can compare the two byte-for-byte.
///
/// `bdk_sp` selects the input keys eligible for the shared secret by inspecting
/// each input's script pubkey, so a placeholder P2TR or P2WPKH script is built
/// per input key according to `input_is_taproot`. That mirrors libsecp256k1's
/// split of the same keys into taproot keypairs (negated to even-Y before being
/// summed) and plain secret keys.
///
/// # Arguments
/// * `outpoint36` - the serialized 36-byte smallest outpoint of the transaction
/// * `input_seckeys` - `n_inputs` concatenated 32-byte input secret keys
/// * `input_is_taproot` - `n_inputs` flags, non-zero for a taproot input
/// * `n_inputs` - number of inputs being spent
/// * `scan_seckeys` - `n_recipients` concatenated 32-byte scan secret keys
/// * `spend_seckeys` - `n_recipients` concatenated 32-byte spend secret keys
/// * `recipient_is_labeled` - `n_recipients` flags, non-zero for a labeled address
/// * `recipient_labels` - `n_recipients` label integers, read where the flag is set
/// * `n_recipients` - number of recipients
///
/// # Returns
/// * the concatenated 32-byte x-only outputs in recipient order, hex-encoded;
/// * the "CREATE_FAIL" sentinel when output creation is rejected;
/// * the "INVALID_SECKEY" sentinel when a secret key is out of range;
/// * the "LABEL_FAIL" sentinel when tweaking a spend key with its label fails;
/// * skip for the known upstream divergence described on
///   [`diverges_on_intermediate_zero_sum`], or when the arguments themselves
///   are malformed.
///
/// The sentinels are failure reasons: the driver compares them against the peer
/// module, so an accept-vs-reject disagreement trips its assert.
///
/// # Safety
/// `outpoint36` must point to 36 valid bytes, `input_seckeys` to `n_inputs * 32`,
/// `input_is_taproot` to `n_inputs`, `scan_seckeys` and `spend_seckeys` to
/// `n_recipients * 32` each, and `recipient_is_labeled` and `recipient_labels`
/// to `n_recipients` elements each.
#[no_mangle]
pub unsafe extern "C" fn bdk_sp_create_outputs(
    outpoint36: *const u8,
    input_seckeys: *const u8,
    input_is_taproot: *const u8,
    n_inputs: usize,
    scan_seckeys: *const u8,
    spend_seckeys: *const u8,
    recipient_is_labeled: *const u8,
    recipient_labels: *const u32,
    n_recipients: usize,
) -> BfResult {
    if outpoint36.is_null()
        || input_seckeys.is_null()
        || input_is_taproot.is_null()
        || scan_seckeys.is_null()
        || spend_seckeys.is_null()
        || recipient_is_labeled.is_null()
        || recipient_labels.is_null()
        || n_inputs == 0
        || n_recipients == 0
    {
        return BfResult::skip();
    }

    let outpoint: [u8; 36] = match slice::from_raw_parts(outpoint36, 36).try_into() {
        Ok(arr) => arr,
        Err(_) => return BfResult::skip(),
    };
    let input_seckeys = slice::from_raw_parts(input_seckeys, n_inputs * 32);
    let is_taproot = slice::from_raw_parts(input_is_taproot, n_inputs);
    let scan_seckeys = slice::from_raw_parts(scan_seckeys, n_recipients * 32);
    let spend_seckeys = slice::from_raw_parts(spend_seckeys, n_recipients * 32);
    let is_labeled = slice::from_raw_parts(recipient_is_labeled, n_recipients);
    let labels = slice::from_raw_parts(recipient_labels, n_recipients);

    let secp = Secp256k1::new();

    let mut spks_with_keys: Vec<(ScriptBuf, SecretKey)> = Vec::with_capacity(n_inputs);
    for i in 0..n_inputs {
        let seckey = match parse_seckey(&input_seckeys[i * 32..(i + 1) * 32]) {
            Some(sk) => sk,
            None => return BfResult::fail_with(INVALID_SECKEY),
        };
        let spk = if is_taproot[i] != 0 {
            let (x_only_pubkey, _) = seckey.x_only_public_key(&secp);
            // The script only has to be recognized as P2TR: bdk_sp derives the
            // even-Y form from the secret key itself, not from the script.
            ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(x_only_pubkey))
        } else {
            let pubkey = PublicKey::from_secret_key(&secp, &seckey);
            ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&pubkey.serialize()))
        };
        spks_with_keys.push((spk, seckey));
    }

    // Every key is parsed before any protocol step runs, because libsecp256k1
    // validates all of them up front too. Interleaving the two would let one
    // library answer INVALID_SECKEY where the other answers CREATE_FAIL for the
    // same input, which the driver would report as a mismatch.
    let mut sp_codes: Vec<SilentPaymentCode> = Vec::with_capacity(n_recipients);
    for i in 0..n_recipients {
        let scan_seckey = match parse_seckey(&scan_seckeys[i * 32..(i + 1) * 32]) {
            Some(sk) => sk,
            None => return BfResult::fail_with(INVALID_SECKEY),
        };
        let spend_seckey = match parse_seckey(&spend_seckeys[i * 32..(i + 1) * 32]) {
            Some(sk) => sk,
            None => return BfResult::fail_with(INVALID_SECKEY),
        };
        let sp_code = SilentPaymentCode::new_v0(
            PublicKey::from_secret_key(&secp, &scan_seckey),
            PublicKey::from_secret_key(&secp, &spend_seckey),
            Network::Bitcoin,
        );
        // A labeled address carries B_spend + m*G in place of the spend key.
        // The sender cannot tell the difference, so all this compares is that
        // every module derives the same label tweak.
        sp_codes.push(if is_labeled[i] != 0 {
            let label = SilentPaymentCode::get_label(scan_seckey, labels[i]);
            match sp_code.add_label(label) {
                Ok(labeled) => labeled,
                Err(_) => return BfResult::fail_with(LABEL_FAIL),
            }
        } else {
            sp_code
        });
    }

    // TODO: remove with diverges_on_intermediate_zero_sum once bdk_sp stops
    // rejecting a zero intermediate input key sum. Upstream already knows about
    // it, so comparing it would only stop the target from reaching anything else.
    if diverges_on_intermediate_zero_sum(&secp, &spks_with_keys) {
        return BfResult::skip();
    }

    let partial_secret = match create_silentpayment_partial_secret(&outpoint, &spks_with_keys) {
        Ok(secret) => secret,
        Err(_) => return BfResult::fail_with("CREATE_FAIL"),
    };

    let payments = match create_silentpayment_scriptpubkeys(partial_secret, &sp_codes) {
        Ok(payments) => payments,
        Err(_) => return BfResult::fail_with("CREATE_FAIL"),
    };

    // The returned map groups the outputs per payment code, with each group in
    // recipient order. Walk the recipients in their original order and take the
    // n-th output of their code, so the response lines up with libsecp256k1's
    // recipient-ordered output array.
    let mut seen_per_code = <HashMap<&SilentPaymentCode, usize>>::new();
    let mut result = String::with_capacity(n_recipients * 64);
    for sp_code in sp_codes.iter() {
        let nth = seen_per_code.entry(sp_code).or_insert(0);
        let output = match payments.get(sp_code).and_then(|outputs| outputs.get(*nth)) {
            Some(output) => output,
            None => return BfResult::fail_with("CREATE_FAIL"),
        };
        *nth += 1;
        result.push_str(&hex::encode(output.serialize()));
    }

    BfResult::ok(result)
}

#[no_mangle]
pub unsafe extern "C" fn bdk_sp_scan_outputs(
    input_outpoints: *const u8,
    input_seckeys: *const u8,
    input_is_taproot: *const u8,
    n_inputs: usize,
    scan_seckey32: *const u8,
    spend_seckey32: *const u8,
    labels_enabled: u8,
    extra_labels: *const u32,
    n_extra_labels: usize,
    tx_outputs32: *const u8,
    n_tx_outputs: usize,
) -> BfResult {
    if input_outpoints.is_null()
        || input_seckeys.is_null()
        || input_is_taproot.is_null()
        || scan_seckey32.is_null()
        || spend_seckey32.is_null()
        || tx_outputs32.is_null()
        || n_inputs == 0
        || n_tx_outputs == 0
        || (n_extra_labels > 0 && extra_labels.is_null())
    {
        return BfResult::skip();
    }

    let outpoints = slice::from_raw_parts(input_outpoints, n_inputs * 36);
    let input_seckeys = slice::from_raw_parts(input_seckeys, n_inputs * 32);
    let is_taproot = slice::from_raw_parts(input_is_taproot, n_inputs);
    let scan_seckey_bytes = slice::from_raw_parts(scan_seckey32, 32);
    let spend_seckey_bytes = slice::from_raw_parts(spend_seckey32, 32);
    let extra_labels = if n_extra_labels == 0 {
        &[]
    } else {
        slice::from_raw_parts(extra_labels, n_extra_labels)
    };
    let tx_outputs = slice::from_raw_parts(tx_outputs32, n_tx_outputs * 32);

    let secp = Secp256k1::new();

    let mut tx_inputs: Vec<TxIn> = Vec::with_capacity(n_inputs);
    let mut prevouts: Vec<TxOut> = Vec::with_capacity(n_inputs);
    for i in 0..n_inputs {
        let seckey = match parse_seckey(&input_seckeys[i * 32..(i + 1) * 32]) {
            Some(sk) => sk,
            None => return BfResult::fail_with(INVALID_SECKEY),
        };
        let op = &outpoints[i * 36..(i + 1) * 36];
        let txid = match Txid::from_slice(&op[..32]) {
            Ok(id) => id,
            Err(_) => return BfResult::skip(),
        };
        let vout = u32::from_le_bytes([op[32], op[33], op[34], op[35]]);
        let (spk, witness) = if is_taproot[i] != 0 {
            let (xonly, _) = seckey.x_only_public_key(&secp);
            (
                ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(xonly)),
                Witness::from_slice(&[[0x01u8; 64]]),
            )
        } else {
            let pk = PublicKey::from_secret_key(&secp, &seckey);
            let pk_bytes = pk.serialize();
            (
                ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&pk_bytes)),
                Witness::from_slice(&[&[0x01u8; 71][..], &pk_bytes[..]]),
            )
        };
        tx_inputs.push(TxIn {
            previous_output: OutPoint::new(txid, vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        });
        prevouts.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: spk,
        });
    }

    let scan_sk = match parse_seckey(scan_seckey_bytes) {
        Some(sk) => sk,
        None => return BfResult::fail_with(INVALID_SECKEY),
    };
    let spend_sk = match parse_seckey(spend_seckey_bytes) {
        Some(sk) => sk,
        None => return BfResult::fail_with(INVALID_SECKEY),
    };
    let scan_pk = PublicKey::from_secret_key(&secp, &scan_sk);
    let spend_pk = PublicKey::from_secret_key(&secp, &spend_sk);

    let mut label_lookup: BTreeMap<PublicKey, (Scalar, u32)> = BTreeMap::new();
    let mut label_tweaks: HashMap<u32, [u8; 32]> = HashMap::new();
    if labels_enabled != 0 {
        let base_code = SilentPaymentCode::new_v0(scan_pk, spend_pk, Network::Bitcoin);
        for &m in std::iter::once(&0u32).chain(extra_labels.iter()) {
            let label_scalar = SilentPaymentCode::get_label(scan_sk, m);
            if base_code.add_label(label_scalar).is_err() {
                return BfResult::fail_with(LABEL_FAIL);
            }
            let tweak_bytes = label_scalar.to_be_bytes();
            let label_sk = match SecretKey::from_slice(&tweak_bytes) {
                Ok(sk) => sk,
                Err(_) => return BfResult::fail_with(LABEL_FAIL),
            };
            let label_pk = PublicKey::from_secret_key(&secp, &label_sk);
            label_lookup.insert(label_pk, (label_scalar, m));
            label_tweaks.insert(m, tweak_bytes);
        }
    }

    let mut tx_outs: Vec<TxOut> = Vec::with_capacity(n_tx_outputs);
    for i in 0..n_tx_outputs {
        let mut script_bytes = Vec::with_capacity(34);
        script_bytes.push(0x51);
        script_bytes.push(0x20);
        script_bytes.extend_from_slice(&tx_outputs[i * 32..(i + 1) * 32]);
        tx_outs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(script_bytes),
        });
    }

    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: tx_inputs,
        output: tx_outs,
    };

    let scanner = Scanner::new(scan_sk, spend_pk, label_lookup.clone());
    let found = match scanner.scan_tx(&tx, &prevouts) {
        Ok(spouts) => spouts,
        Err(_) => return BfResult::fail_with("SCAN_FAIL"),
    };

    // TODO: remove with diverges_on_swap_remove_reorder once bdk_sp preserves
    // transaction output order instead of calling Vec::swap_remove when
    // removing matched outputs, see
    // https://github.com/bitcoindevkit/bdk-sp/issues/81.
    if diverges_on_swap_remove_reorder(&secp, spend_pk, &label_lookup, &tx.output, &found) {
        return BfResult::skip();
    }

    let mut entries: Vec<String> = Vec::with_capacity(found.len());
    for spout in found {
        let spk_bytes = spout.script_pubkey.as_bytes();
        if spk_bytes.len() != 34 {
            return BfResult::fail_with("SCAN_FAIL");
        }
        let label_str = match spout.label {
            Some(m) => match label_tweaks.get(&m) {
                Some(tweak) => hex::encode(tweak),
                None => return BfResult::fail_with("SCAN_FAIL"),
            },
            None => "none".to_owned(),
        };
        entries.push(format!(
            "{}:{}:{}",
            hex::encode(&spk_bytes[2..34]),
            hex::encode(spout.tweak.secret_bytes()),
            label_str
        ));
    }

    entries.sort();
    BfResult::ok(entries.join(","))
}

/// Reports the input shape where `bdk_sp`'s `find_spout_for_tweak` diverges
/// from BIP-352, libsecp256k1, and Bitcoin Core.
///
/// `find_spout_for_tweak` removes each matched output with
/// `outputs.swap_remove(pos)`, which moves the last remaining output into
/// `pos` and destroys transaction `vout` order for subsequent `k` iterations.
/// When a later `k` has two competing outputs and `swap_remove` moved the
/// originally-later one ahead of the originally-earlier one, `bdk_sp` matches
/// the swapped-forward output instead of the earliest matching `vout`.
///
/// TODO: delete this function and its call site once `bdk_sp` preserves output
/// order across `k` instead of using `swap_remove`, see
/// https://github.com/bitcoindevkit/bdk-sp/issues/81.
fn diverges_on_swap_remove_reorder(
    secp: &Secp256k1<All>,
    spend_pk: PublicKey,
    label_lookup: &BTreeMap<PublicKey, (Scalar, u32)>,
    tx_outputs: &[TxOut],
    found: &[bdk_sp::receive::SpOut],
) -> bool {
    if found.len() <= 1 {
        return false;
    }

    let label_by_m: HashMap<u32, Scalar> = label_lookup
        .values()
        .map(|&(scalar, m)| (m, scalar))
        .collect();

    for spout in found.iter().skip(1) {
        let matched_vout = spout.outpoint.vout as usize;
        if matched_vout == 0 {
            continue;
        }
        let t_k = match spout.label {
            None => spout.tweak,
            Some(m) => {
                let Some(label_scalar) = label_by_m.get(&m) else {
                    continue;
                };
                let Ok(label_sk) = SecretKey::from_slice(&label_scalar.to_be_bytes()) else {
                    continue;
                };
                let neg_label = Scalar::from(label_sk.negate());
                match spout.tweak.add_tweak(&neg_label) {
                    Ok(sk) => sk,
                    Err(_) => continue,
                }
            }
        };
        let p_k = match spend_pk.combine(&t_k.public_key(secp)) {
            Ok(pk) => pk,
            Err(_) => continue,
        };
        let neg_p_k = p_k.negate(secp);

        for earlier in &tx_outputs[..matched_vout] {
            // An identical copy of the matched output produces the same
            // entry, so matching the later copy is not visible in the result.
            if earlier.script_pubkey == spout.script_pubkey {
                continue;
            }
            let bytes = earlier.script_pubkey.as_bytes();
            if bytes.len() != 34 {
                continue;
            }
            let Ok(xonly) = bdk_sp::bitcoin::XOnlyPublicKey::from_slice(&bytes[2..34]) else {
                continue;
            };
            for parity in [Parity::Even, Parity::Odd] {
                let pk = xonly.public_key(parity);
                if pk == p_k {
                    return true;
                }
                if let Ok(diff) = pk.combine(&neg_p_k) {
                    if label_lookup.contains_key(&diff) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn parse_seckey(bytes: &[u8]) -> Option<SecretKey> {
    SecretKey::from_slice(bytes).ok()
}

/// Reports the one input shape where `bdk_sp` knowingly disagrees with BIP-352,
/// so the caller can drop the response instead of letting the driver flag a
/// mismatch that is already known.
///
/// BIP-352 constrains only the total: "Let ''a = a_1 + a_2 + ... + a_n'' [...]
/// If ''a = 0'', fail". `create_silentpayment_partial_secret` folds the keys
/// with `SecretKey::add_tweak`, which rejects zero at every step, so it also
/// fails when an intermediate sum is zero and the total is not. libsecp256k1
/// only checks the total and succeeds, which is the divergence. It is reachable
/// with, for instance, one taproot input whose key is negated to even-Y and one
/// non-taproot input holding that same key.
///
/// Upstream already tracks this: bdk_sp ships the BIP-352 vector "Input keys
/// intermediate sum is zero but final sum is non-zero" marked
/// `#[ignore = "currently fails due to intermediate sum being zero"]`. Skipping
/// keeps every other input comparing bdk_sp's own key summation.
///
/// TODO: delete this function and its call site once bdk_sp sums the input keys
/// without rejecting intermediate zeros. The target then covers these inputs
/// like any other, and the skip would start hiding real regressions.
fn diverges_on_intermediate_zero_sum(
    secp: &Secp256k1<All>,
    spks_with_keys: &[(ScriptBuf, SecretKey)],
) -> bool {
    // Mirrors create_silentpayment_partial_secret's selection: taproot keys are
    // negated to their even-Y form, the other eligible script types are summed
    // as they are.
    let keys = spks_with_keys
        .iter()
        .filter_map(|(spk, sk)| {
            if spk.is_p2tr() {
                let (_, parity) = sk.x_only_public_key(secp);
                Some(if parity == Parity::Odd {
                    sk.negate()
                } else {
                    *sk
                })
            } else if spk.is_p2pkh() || spk.is_p2sh() || spk.is_p2wpkh() {
                Some(*sk)
            } else {
                None
            }
        })
        .collect::<Vec<SecretKey>>();

    let Some((first, rest)) = keys.split_first() else {
        return false;
    };

    // add_tweak rejects an in-range secret key only when the running sum reaches
    // zero, so an error here is the intermediate zero itself.
    let mut running = *first;
    let mut hit_zero = false;
    for sk in rest {
        match running.add_tweak(&Scalar::from(*sk)) {
            Ok(sum) => running = sum,
            Err(_) => {
                hit_zero = true;
                break;
            }
        }
    }
    if !hit_zero {
        return false;
    }

    // A zero total is a genuine BIP-352 failure that both libraries report, so
    // only a non-zero total diverges. Summing the public keys decides that
    // without tripping over the intermediate zero: point addition stays defined
    // for every partial sum and fails only if the total is the point at
    // infinity, which is exactly a = 0.
    let pubkeys = keys
        .iter()
        .map(|sk| sk.public_key(secp))
        .collect::<Vec<PublicKey>>();
    let pubkey_refs = pubkeys.iter().collect::<Vec<&PublicKey>>();
    PublicKey::combine_keys(&pubkey_refs).is_ok()
}
