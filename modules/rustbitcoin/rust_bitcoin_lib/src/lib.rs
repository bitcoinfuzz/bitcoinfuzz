use bitcoin::address::Address;
use bitcoin::amount::error::OutOfRangeError;
use bitcoin::bip32::AbsoluteDerivationPath;
use bitcoin::bip32::Bip32Seed;
use bitcoin::bip32::ChainCode;
use bitcoin::bip32::ChildNumber;
use bitcoin::bip32::Fingerprint;
use bitcoin::bip32::RelativeDerivationPath;
use bitcoin::bip32::Xpriv;
use bitcoin::bip32::Xpub;
use bitcoin::encoding::{
    decode_from_slice, decode_from_slice_unbounded, encode_to_vec, Decode, Decoder,
    UnexpectedEofError,
};
use bitcoin::script::ScriptExt;
use bitcoin::script::ScriptPubKeyBuf;
use bitcoin::secp256k1::ellswift::ElligatorSwift;
use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::transaction::TransactionDecoderError;
use bitcoin::Block;
use bitcoin::NetworkKind;
use bitcoin::Transaction;
use p2p::address::{AddrV2, AddrV2DecoderError};
use p2p::bip152::HeaderAndShortIds;
use p2p::message::{
    AddrV2Payload, FeeFilter, FeeFilterDecoderError, NetworkMessage, V1MessageHeader,
    V1NetworkMessage,
};
use p2p::message_bloom::{BloomFlagsDecoderError, FilterLoad};
use p2p::message_network::{
    Reject, RejectReasonDecoderError, UserAgentDecoderError, VersionMessage,
};
use p2p::Magic;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::slice;
use std::str::FromStr;

#[path = "../../../../include/bitcoinfuzz/ffi.rs"]
mod ffi;
use ffi::BfResult;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Returns true if `needle` appears in the `Display` output of `err` or any of
/// its sources.
///
/// The new `bitcoin-consensus-encoding` errors wrap inner decode errors and
/// (with the `std` feature) only render their own top-level message via
/// `Display`, exposing the underlying cause through `Error::source()`. Matching
/// against a single `to_string()` is therefore unreliable, so we walk the whole
/// source chain.
fn error_chain_contains(err: &dyn std::error::Error, needle: &str) -> bool {
    let mut current: Option<&dyn std::error::Error> = Some(err);
    while let Some(e) = current {
        if e.to_string().contains(needle) {
            return true;
        }
        current = e.source();
    }
    false
}

/// Legacy sigop limit of Bitcoin Core's `CheckBlock` (`bad-blk-sigops`):
/// MAX_BLOCK_SIGOPS_COST / WITNESS_SCALE_FACTOR.
const MAX_BLOCK_SIGOPS_LEGACY: usize = 80_000 / 4;

/// The rules of Bitcoin Core's `CheckBlock` that `Block::validate` does not
/// cover (it only checks for a leading coinbase, the merkle root and the
/// witness commitment), plus the block-internal spend rule shared by all
/// deserialize_block modules (see `has_internal_spend_conflict`). The block
/// and transaction size limits are left out: a block needs more than 1 MB of
/// non-witness data to break them, far beyond the fuzzer's input size.
fn check_block_context_free(txs: &[bitcoin::Transaction]) -> bool {
    // bad-cb-multiple
    if txs.iter().skip(1).any(|tx| tx.is_coinbase()) {
        return false;
    }
    let mut sigops: usize = 0;
    for tx in txs {
        if !check_transaction_context_free(tx) {
            return false;
        }
        for input in &tx.inputs {
            sigops = sigops.saturating_add(input.script_sig.count_sigops_legacy());
        }
        for output in &tx.outputs {
            sigops = sigops.saturating_add(output.script_pubkey.count_sigops_legacy());
        }
    }
    sigops <= MAX_BLOCK_SIGOPS_LEGACY && !has_internal_spend_conflict(txs)
}

/// Bitcoin Core's `CheckTransaction`, minus the size limit (see above).
/// Individual outputs above MAX_MONEY never get here: the decoder rejects
/// them and the caller skips the input.
fn check_transaction_context_free(tx: &bitcoin::Transaction) -> bool {
    // bad-txns-vin-empty / bad-txns-vout-empty. This also rejects the
    // zero-input transactions that rust-bitcoin deliberately decodes from the
    // BIP-0141 format, which Bitcoin Core refuses as "Superfluous witness
    // record".
    if tx.inputs.is_empty() || tx.outputs.is_empty() {
        return false;
    }
    // bad-txns-txouttotal-toolarge
    let mut total: u64 = 0;
    for output in &tx.outputs {
        total = match total.checked_add(output.amount.to_sat()) {
            Some(sum) if sum <= bitcoin::Amount::MAX.to_sat() => sum,
            _ => return false,
        };
    }
    // bad-txns-inputs-duplicate
    let mut seen = std::collections::HashSet::with_capacity(tx.inputs.len());
    if !tx
        .inputs
        .iter()
        .all(|input| seen.insert(input.previous_output))
    {
        return false;
    }
    if tx.is_coinbase() {
        // bad-cb-length
        (2..=100).contains(&tx.inputs[0].script_sig.len())
    } else {
        // bad-txns-prevout-null
        tx.inputs
            .iter()
            .all(|input| input.previous_output != bitcoin::OutPoint::COINBASE_PREVOUT)
    }
}

/// True if a non-coinbase input spends an outpoint already spent earlier in
/// the block, or an output of a later transaction (forward reference). Such a
/// block can never connect, but Bitcoin Core only rejects it in
/// `ConnectBlock`, while libbitcoin-system's context-free `block::check()`
/// already does (`is_internal_double_spend`, `is_forward_reference`). All
/// deserialize_block modules apply this rule so they agree.
fn has_internal_spend_conflict(txs: &[bitcoin::Transaction]) -> bool {
    let mut last_index = std::collections::HashMap::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        last_index.insert(tx.compute_txid(), i);
    }
    let mut spent = std::collections::HashSet::new();
    for (i, tx) in txs.iter().enumerate().skip(1) {
        for input in &tx.inputs {
            let prevout = input.previous_output;
            if !spent.insert(prevout) {
                return true;
            }
            if matches!(last_index.get(&prevout.txid), Some(&j) if j > i) {
                return true;
            }
        }
    }
    false
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_des_block(data: *const u8, len: usize) -> BfResult {
    let data_slice = std::slice::from_raw_parts(data, len);
    let mut cursor = data_slice;
    let res = decode_from_slice_unbounded::<Block>(&mut cursor);

    match res {
        Ok(res) => {
            let block = match res.validate() {
                Ok(block_checked) => block_checked,
                Err(_) => return BfResult::fail_with("0"),
            };
            if !check_block_context_free(block.transactions()) {
                return BfResult::fail_with("0");
            }
            let block_hash = block.block_hash();
            return BfResult::ok(block_hash.to_string());
        }
        Err(err) => {
            // The decoder errors are opaque, so walk the source chain to find
            // the unsupported segwit flag and out-of-range amount cases.
            let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&err);
            while let Some(e) = source {
                if e.to_string()
                    .starts_with("we only support segwit flag value 0x01")
                    || e.is::<OutOfRangeError>()
                {
                    return BfResult::skip();
                }
                source = e.source();
            }
            return BfResult::fail_with("0");
        }
    };
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_script(data: *const u8, len: usize) -> BfResult {
    // Safety: Ensure that the data pointer is valid for the given length
    let data_slice = slice::from_raw_parts(data, len);

    let mut cursor = data_slice;
    let script = decode_from_slice_unbounded::<ScriptPubKeyBuf>(&mut cursor);
    match script {
        Err(_) => BfResult::fail_with("0"),
        Ok(s) => {
            if s.is_op_return() || s.len() > 10_000 {
                return BfResult::fail_with("0");
            }
            let mut final_res = s.count_sigops_legacy().to_string();
            final_res.push_str(if s.is_witness_program() { "1" } else { "0" });
            final_res.push_str(if s.is_push_only() { "1" } else { "0" });
            BfResult::ok(final_res)
        }
    }
}

/// Returns true if `err`'s source chain contains an `E` satisfying `matches`.
fn error_chain_has<E: std::error::Error + 'static>(
    err: &(dyn std::error::Error + 'static),
    matches: impl Fn(&E) -> bool,
) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if e.downcast_ref::<E>().is_some_and(&matches) {
            return true;
        }
        current = e.source();
    }
    false
}

/// Returns true if decoding `payload` as `T` fails with an `E` in the error
/// source chain that satisfies `matches`.
fn payload_fails_with<T, E>(payload: &[u8], matches: impl Fn(&E) -> bool) -> bool
where
    T: Decode,
    <T::Decoder as Decoder>::Error: std::error::Error + 'static,
    E: std::error::Error + 'static,
{
    match decode_from_slice::<T>(payload) {
        Ok(_) => false,
        Err(e) => error_chain_has::<E>(&e, matches),
    }
}

/// Returns true if decoding a `bitcoin::Transaction` failed solely because an
/// output amount is outside `0..=MAX_MONEY` or the sum of outputs exceeds
/// `MAX_MONEY`.
fn is_out_of_range_amount_decode_error(err: &(dyn std::error::Error + 'static)) -> bool {
    error_chain_has::<OutOfRangeError>(err, |_| true)
        || error_chain_has::<TransactionDecoderError>(err, |e| {
            e.to_string().starts_with("sum of output values ")
        })
}

/// `TransactionDecoderError` messages for the context-free validity rules that
/// rust-bitcoin enforces while decoding. Bitcoin Core has the same rules in
/// `CheckTransaction`, which runs after deserialization.
const TX_VALIDITY_ERRORS: [&str; 6] = [
    "transaction has no outputs",
    "sum of output values ",
    "duplicate input",
    "null prevout in non-coinbase transaction",
    "coinbase scriptSig too",
    "transaction weight ",
];

/// Returns true if decoding `payload` as `T` fails because a transaction
/// breaks a validity rule: an out-of-range amount or one of
/// `TX_VALIDITY_ERRORS`.
fn is_invalid_tx_payload<T>(payload: &[u8]) -> bool
where
    T: Decode,
    <T::Decoder as Decoder>::Error: std::error::Error + 'static,
{
    payload_fails_with::<T, OutOfRangeError>(payload, |_| true)
        // The error's inner enum is private, so match on its message, as
        // rust-bitcoin's own fuzz targets do.
        || payload_fails_with::<T, TransactionDecoderError>(payload, |e| {
            let msg = e.to_string();
            TX_VALIDITY_ERRORS.iter().any(|prefix| msg.starts_with(prefix))
        })
}

/// Returns true if `data` is a mainnet message that rust-bitcoin rejects for a
/// known reason that other implementations accept at the decoding layer.
///
/// The message decoder error is opaque, so the payload is decoded again on its
/// own to recover the cause.
fn is_known_p2p_divergence(data: &[u8]) -> bool {
    let mut payload = data;
    let header = match decode_from_slice_unbounded::<V1MessageHeader>(&mut payload) {
        Ok(h) => h,
        Err(_) => return false,
    };
    if header.magic != Magic::BITCOIN {
        return false;
    }
    match header.command.to_string().as_str() {
        "version" => {
            // rust-bitcoin requires every `version` field, while Bitcoin Core
            // and btcd treat the fields after `addr_recv` as optional.
            // TODO: remove once https://github.com/rust-bitcoin/rust-bitcoin/issues/5730
            // is fixed (PR #7166).
            payload_fails_with::<VersionMessage, UnexpectedEofError>(payload, |_| true)
                // rust-bitcoin requires a UTF-8 user agent, while Bitcoin Core
                // and btcd accept any bytes (BIP14 defines no encoding).
                // TODO: remove once https://github.com/rust-bitcoin/rust-bitcoin/issues/7193
                // is fixed.
                || payload_fails_with::<VersionMessage, UserAgentDecoderError>(payload, |e| {
                    matches!(e, UserAgentDecoderError::InvalidUtf8)
                })
        }
        // rust-bitcoin enforces transaction validity rules while decoding.
        // Bitcoin Core and btcd decode such a transaction and reject it
        // later, in transaction validation.
        "tx" => is_invalid_tx_payload::<Transaction>(payload),
        "block" => is_invalid_tx_payload::<Block>(payload),
        // rust-bitcoin rejects a fee rate above MAX_MONEY on purpose. Bitcoin
        // Core parses the message and ignores the value, btcd accepts it.
        "feefilter" => payload_fails_with::<FeeFilter, FeeFilterDecoderError>(payload, |e| {
            matches!(e, FeeFilterDecoderError::InvalidFeeRate(_))
        }),
        // rust-bitcoin decodes filterload flags into an enum, so it rejects
        // anything but the BIP37 values 0, 1 and 2 on purpose. Bitcoin Core
        // reads only the low two bits, btcd accepts any byte.
        "filterload" => payload_fails_with::<FilterLoad, BloomFlagsDecoderError>(payload, |e| {
            matches!(e, BloomFlagsDecoderError::UnknownFlag(_))
        }),
        // rust-bitcoin rejects the whole message on purpose for a CJDNS address
        // outside fc00::/8 or an IPv6 address in the IPv4-mapped, OnionCat or
        // internal range. Bitcoin Core and btcd decode it and handle the entry.
        "addrv2" => payload_fails_with::<AddrV2Payload, AddrV2DecoderError>(payload, |e| {
            matches!(
                e,
                AddrV2DecoderError::NotCjdns
                    | AddrV2DecoderError::WrappedIpv4
                    | AddrV2DecoderError::WrappedOnionCat
                    | AddrV2DecoderError::InternalInIpv6
            )
        }),
        // a reject without the hash, valid for btcd, ends early here.
        // TODO: remove once https://github.com/rust-bitcoin/rust-bitcoin/issues/7074
        // is fixed.
        "reject" => {
            payload_fails_with::<Reject, UnexpectedEofError>(payload, |_| true)
                // rust-bitcoin only accepts the reject codes listed in BIP61,
                // while btcd accepts any byte.
                || payload_fails_with::<Reject, RejectReasonDecoderError>(payload, |e| {
                    matches!(e, RejectReasonDecoderError::UnknownRejectCode(_))
                })
        }
        _ => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_parse_p2p_message(data: *const u8, len: usize) -> BfResult {
    let data_slice = slice::from_raw_parts(data, len);

    let message: V1NetworkMessage = match decode_from_slice(data_slice) {
        Ok(m) => m,
        Err(_) if is_known_p2p_divergence(data_slice) => return BfResult::skip(),
        Err(_) => return BfResult::fail_with("0"),
    };

    if message.magic() != &Magic::BITCOIN {
        return BfResult::fail_with("0");
    }

    // rust-bitcoin always reads a 32-byte hash at the end of a `reject`, while
    // BIP61 and btcd only have it for `block` and `tx` rejects, so btcd fails
    // on the extra bytes of any other reject that decodes here.
    // TODO: remove once https://github.com/rust-bitcoin/rust-bitcoin/issues/7074
    // is fixed.
    if let NetworkMessage::Reject(reject) = message.payload() {
        if reject.message != "block" && reject.message != "tx" {
            return BfResult::skip();
        }
    }

    // rust-bitcoin reads a header's tx count as one byte, while Bitcoin Core
    // and btcd read a CompactSize, so 0xfd..0xff frame the message differently.
    // The count is always 0 for compliant peers, where both encodings agree.
    if let NetworkMessage::Headers(headers) = message.payload() {
        if headers.0.iter().any(|h| h.length >= 0xfd) {
            return BfResult::skip();
        }
    }

    // rust-bitcoin decodes a zero-input transaction with the SegWit marker and
    // flag on purpose (see its `Transaction` docs). Bitcoin Core and btcd reject
    // the flag when no input has a witness.
    let txs: &[Transaction] = match message.payload() {
        NetworkMessage::Tx(tx) => slice::from_ref(tx),
        NetworkMessage::Block(block) => block.as_parts().1,
        _ => &[],
    };
    if txs.iter().any(|tx| tx.inputs.is_empty()) {
        return BfResult::skip();
    }

    let cmd = message.cmd();
    match cmd {
        "unknown" => BfResult::fail_with("0"),
        _ => BfResult::ok(cmd),
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_address_parse(data: *const u8, len: usize) -> BfResult {
    let data_slice = slice::from_raw_parts(data, len);
    let address_str = match std::str::from_utf8(data_slice) {
        Ok(s) => s,
        Err(_) => return BfResult::fail_with("INVALID"),
    };

    match Address::from_str(address_str) {
        Ok(addr_unchecked) => {
            match addr_unchecked.require_network(bitcoin::address::AddressParams::MAINNET) {
                Ok(addr) => {
                    let prefix = match addr.address_type() {
                        Some(bitcoin::address::AddressType::P2pkh) => "PKH:",
                        Some(bitcoin::address::AddressType::P2sh) => "SH:",
                        Some(bitcoin::address::AddressType::P2wpkh) => "WPKH:",
                        Some(bitcoin::address::AddressType::P2wsh) => "WSH:",
                        Some(bitcoin::address::AddressType::P2tr) => "TR:",
                        // Witness programs with no defined output type: versions
                        // 2..16, and version 1 programs that are not taproot (P2A).
                        // Reported with the decoded version and program rather than
                        // as an opaque "UNK:", so the driver can still compare what
                        // was decoded against the other implementations that accept
                        // these addresses.
                        _ => match addr.witness_program() {
                            Some(program) => {
                                let result = format!(
                                    "WITNESS_UNKNOWN:v{}:{}",
                                    program.version().to_num(),
                                    to_hex(program.program().as_bytes())
                                );
                                return BfResult::ok(result);
                            }
                            None => "UNK:",
                        },
                    };

                    let result = format!("{}{:}", prefix, addr);
                    BfResult::ok(result)
                }
                Err(_) => BfResult::fail_with("INVALID"),
            }
        }
        Err(_) => BfResult::fail_with("INVALID"),
    }
}

/// Converts AddrV2 to hex string representation of its raw bytes
fn addrv2_to_hex(addr: &AddrV2) -> String {
    match addr {
        AddrV2::Ipv4(ip) => ip.octets().iter().map(|b| format!("{:02x}", b)).collect(),
        AddrV2::Ipv6(ip) => ip.octets().iter().map(|b| format!("{:02x}", b)).collect(),
        AddrV2::TorV3(bytes) => bytes.iter().map(|b| format!("{:02x}", b)).collect(),
        AddrV2::I2p(bytes) => bytes.iter().map(|b| format!("{:02x}", b)).collect(),
        AddrV2::Cjdns(ip) => ip.octets().iter().map(|b| format!("{:02x}", b)).collect(),
        AddrV2::Unknown(network_id, bytes) => {
            format!(
                "{:02x}:{}",
                network_id,
                bytes
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<String>()
            )
        }
    }
}

/// Returns the type string for an AddrV2 address
fn addrv2_type(addr: &AddrV2) -> &'static str {
    match addr {
        AddrV2::Ipv4(_) => "ipv4",
        AddrV2::Ipv6(_) => "ipv6",
        AddrV2::TorV3(_) => "tor",
        AddrV2::I2p(_) => "i2p",
        AddrV2::Cjdns(_) => "cjdns",
        AddrV2::Unknown(_, _) => "unknown",
    }
}

fn is_routable_ipv4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();

    // 0.0.0.0/8 - "This" network
    if octets[0] == 0 {
        return false;
    }

    // Loopback, broadcast, private (RFC 1918)
    if ip.is_loopback() || ip.is_broadcast() || ip.is_private() {
        return false;
    }

    // RFC 2544 - Benchmarking - 198.18.0.0/15
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return false;
    }

    // RFC 3927 - Link-Local - 169.254.0.0/16
    if ip.is_link_local() {
        return false;
    }

    // RFC 6598 - Shared Address Space (CGNAT) - 100.64.0.0/10
    if octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127) {
        return false;
    }

    // RFC 5737 - Documentation (TEST-NET-1, TEST-NET-2, TEST-NET-3)
    if ip.is_documentation() {
        return false;
    }

    true
}

// Matches Bitcoin Core's INTERNAL_IN_IPV6_PREFIX (netaddress.h).
const INTERNAL_IN_IPV6_PREFIX: [u8; 6] = [0xFD, 0x6B, 0x88, 0xC0, 0x87, 0x24];

fn is_routable_ipv6(ip: &Ipv6Addr) -> bool {
    let octets = ip.octets();

    // TODO: remove once rust-bitcoin checks this itself.
    // https://github.com/rust-bitcoin/rust-bitcoin/issues/6924
    // Internal (fake) address embedded in IPv6 - never routable.
    if octets[..INTERNAL_IN_IPV6_PREFIX.len()] == INTERNAL_IN_IPV6_PREFIX {
        return false;
    }

    // Unspecified, loopback, unique local (RFC 4193 - fc00::/7)
    if ip.is_unspecified() || ip.is_loopback() || ip.is_unique_local() {
        return false;
    }

    // RFC 4843 - ORCHID - 2001:10::/28
    if octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x00 && (octets[3] & 0xF0) == 0x10 {
        return false;
    }

    // RFC 4862 - Link-local - fe80::/64
    if octets[..8] == [0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] {
        return false;
    }

    // RFC 7343 - ORCHIDv2 - 2001:20::/28
    if octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x00 && (octets[3] & 0xf0) == 0x20 {
        return false;
    }

    true
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_addrv2(data: *const u8, len: usize) -> BfResult {
    // Safety: Ensure that the data pointer is valid for the given length
    let data_slice = slice::from_raw_parts(data, len);

    let mut cursor = data_slice;
    let addr = decode_from_slice_unbounded::<AddrV2Payload>(&mut cursor);
    match addr {
        Err(e) => {
            if error_chain_contains(&e, "CJDNS") || error_chain_contains(&e, "wrapped IPv4") {
                return BfResult::skip();
            }
            BfResult::fail_with("[]")
        }
        Ok(payload) => {
            let mut entries: Vec<String> = Vec::new();
            for a in payload.0 {
                if matches!(a.addr, AddrV2::Unknown(..)) {
                    continue;
                }
                // Match the same behavior as isRoutable() function from core.
                if let AddrV2::Ipv4(ip) = &a.addr {
                    if !is_routable_ipv4(ip) {
                        continue;
                    }
                }
                if let AddrV2::Ipv6(ip) = &a.addr {
                    if !is_routable_ipv6(ip) {
                        continue;
                    }
                }
                let addr_hex = addrv2_to_hex(&a.addr);
                let addr_type = addrv2_type(&a.addr);
                let time = a.time;
                let services = a.services.to_u64();
                let port = a.port;
                entries.push(format!(
                    "{{\"addr\":\"{}\",\"type\":\"{}\",\"time\":\"{}\",\"services\":\"{}\",\"port\":\"{}\"}}",
                    addr_hex, addr_type, time, services, port
                ));
            }
            let result = format!("[{}]", entries.join(","));
            BfResult::ok(result)
        }
    }
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_cmpctblocks_parse(data: *const u8, len: usize) -> BfResult {
    // Safety: Ensure that the data pointer is valid for the given length
    let data_slice = slice::from_raw_parts(data, len);

    let mut cursor = data_slice;
    match decode_from_slice_unbounded::<HeaderAndShortIds>(&mut cursor) {
        Ok(header_and_short_ids) => {
            if !cursor.is_empty() {
                return BfResult::fail_with("ERR:trailing_bytes");
            }
            if header_and_short_ids
                .prefilled_txs
                .iter()
                .any(|prefilled_tx| prefilled_tx.tx.inputs.is_empty())
            {
                return BfResult::skip();
            }
            let serialized_data = encode_to_vec(&header_and_short_ids);
            let result = format!(
                "OK:header={};tx_count={};ser={}",
                header_and_short_ids.header.block_hash(),
                header_and_short_ids.short_ids.len() + header_and_short_ids.prefilled_txs.len(),
                hex_encode(&serialized_data)
            );
            BfResult::ok(result)
        }
        Err(err) => {
            if error_chain_contains(&err, "segwit flag") {
                return BfResult::skip();
            }
            BfResult::fail_with("ERR:parse")
        }
    }
}

/// Computes the merkle root over a list of raw 32-byte hashes (internal byte
/// order, concatenated). Prints the root in display byte order.
///
/// `TxMerkleNode::calculate_root` returns `None` for empty lists and for
/// lists containing the consecutive duplicates that trigger CVE-2012-2459.
/// The driver never feeds empty lists, so `None` here maps to the "REJECTED"
/// sentinel: refusing to compute a mutated root is treated as agreeing with
/// modules that compute the root but report `mutated=1` (Bitcoin Core,
/// gocoin).
#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_merkle_root_compute(data: *const u8, len: usize) -> BfResult {
    if len % 32 != 0 {
        return BfResult::skip();
    }

    let data_slice = slice::from_raw_parts(data, len);
    let leaves = data_slice
        .chunks_exact(32)
        .map(|chunk| bitcoin::Txid::from_byte_array(chunk.try_into().expect("chunk of 32 bytes")));

    match bitcoin::merkle_tree::TxMerkleNode::calculate_root(leaves) {
        Some(root) => BfResult::ok(format!("{};mutated=0", root)),
        None => BfResult::fail_with("REJECTED"),
    }
}

/// Parses a BIP37 partial Merkle tree (nTransactions | hashes | flag bytes)
/// and extracts the matched transactions, mirroring Bitcoin Core's
/// CPartialMerkleTree::ExtractMatches. Trailing bytes are tolerated, matching
/// Core's DataStream behavior. Rejection reasons are normalized to "REJECT"
/// because Core collapses all of them into a zero-hash return.
#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_partial_merkle_tree(data: *const u8, len: usize) -> BfResult {
    let data_slice = slice::from_raw_parts(data, len);
    let mut cursor = data_slice;
    let pmt = match decode_from_slice_unbounded::<p2p::merkle_tree::PartialMerkleTree>(&mut cursor)
    {
        Ok(pmt) => pmt,
        Err(_) => return BfResult::fail_with("PARSE_ERR"),
    };

    let mut matches: Vec<bitcoin::Txid> = Vec::new();
    let mut indexes: Vec<u32> = Vec::new();
    match pmt.extract_matches(&mut matches, &mut indexes) {
        Err(_) => BfResult::fail_with("REJECT"),
        Ok(root) => {
            // Core signals every extraction failure with the zero hash, so a
            // zero root is indistinguishable from rejection in its API (and
            // is treated as rejection by all its callers); map to the same
            // sentinel for comparability.
            if root == bitcoin::TxMerkleNode::from_byte_array([0u8; 32]) {
                return BfResult::fail_with("REJECT");
            }
            let mut result = format!("{};m=", root);
            for (i, (txid, idx)) in matches.iter().zip(indexes.iter()).enumerate() {
                if i > 0 {
                    result.push(',');
                }
                result.push_str(&format!("{}@{}", txid, idx));
            }
            BfResult::ok(result)
        }
    }
}

/// Minimal port of Bitcoin Core's CScript::GetOp advance: returns the opcode
/// and the offset just past it (including any pushed data), or None when the
/// script ends mid-push.
fn get_op(script: &[u8], pc: usize) -> Option<(u8, usize)> {
    if pc >= script.len() {
        return None;
    }
    let opcode = script[pc];
    let mut i = pc + 1;
    if opcode <= 0x4e {
        // OP_PUSHDATA1/2/4 or a direct push (OP_0..OP_PUSHDATA4 range)
        let n_size = if opcode < 0x4c {
            opcode as usize
        } else if opcode == 0x4c {
            if script.len() - i < 1 {
                return None;
            }
            let v = script[i] as usize;
            i += 1;
            v
        } else if opcode == 0x4d {
            if script.len() - i < 2 {
                return None;
            }
            let v = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
            i += 2;
            v
        } else {
            if script.len() - i < 4 {
                return None;
            }
            let v = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                as usize;
            i += 4;
            v
        };
        if script.len() - i < n_size {
            return None;
        }
        i += n_size;
    }
    Some((opcode, i))
}

/// Returns the subscript starting right after the n-th OP_CODESEPARATOR
/// (0 = no truncation). If the script contains fewer than n separators,
/// truncates after the last one. Mirrors pbegincodehash in the interpreter.
fn truncate_after_codesep(script: &[u8], n: u32) -> &[u8] {
    if n == 0 {
        return script;
    }
    let mut seen = 0u32;
    let mut start = 0usize;
    let mut pc = 0usize;
    while let Some((opcode, next)) = get_op(script, pc) {
        if opcode == 0xab {
            // OP_CODESEPARATOR
            start = next;
            seen += 1;
            if seen == n {
                break;
            }
        }
        pc = next;
    }
    &script[start..]
}

/// Canonical (minimal) script push encoding of `data`, i.e. what
/// CScript() << data produces in Bitcoin Core.
fn push_encode(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut out = Vec::with_capacity(n + 5);
    if n < 0x4c {
        out.push(n as u8);
    } else if n <= 0xff {
        out.extend_from_slice(&[0x4c, n as u8]);
    } else if n <= 0xffff {
        out.push(0x4d);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        out.push(0x4e);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// Exact port of Bitcoin Core's FindAndDelete(script, CScript() << sig):
/// walks the script opcode by opcode and removes every occurrence of the
/// canonical push encoding of `sig`, including matches starting mid-opcode
/// after a previous deletion.
///
/// rust-bitcoin has no FindAndDelete equivalent (its sighash API documents
/// that it does not support OP_CODESEPARATOR-era script munging), so the
/// interpreter step is emulated here with Core semantics.
fn find_and_delete(script: &[u8], sig: &[u8]) -> Vec<u8> {
    if sig.is_empty() || script.is_empty() {
        return script.to_vec();
    }
    let b = push_encode(sig);
    let mut result: Vec<u8> = Vec::new();
    let (mut pc, mut pc2, mut found) = (0usize, 0usize, 0usize);
    loop {
        result.extend_from_slice(&script[pc2..pc]);
        while script.len() - pc >= b.len() && script[pc..pc + b.len()] == b[..] {
            pc += b.len();
            found += 1;
        }
        pc2 = pc;
        match get_op(script, pc) {
            Some((_, next)) => pc = next,
            None => break,
        }
    }
    if found == 0 {
        return script.to_vec();
    }
    result.extend_from_slice(&script[pc2..]);
    result
}

/// Removes all OP_CODESEPARATOR opcodes, like Bitcoin Core's
/// CTransactionSignatureSerializer::SerializeScriptCode does for legacy
/// sighashes.
fn strip_codeseps(script: &[u8]) -> Vec<u8> {
    if !script.contains(&0xab) {
        return script.to_vec();
    }
    let mut out = Vec::with_capacity(script.len());
    let mut pc = 0usize;
    let mut seg_start = 0usize;
    while let Some((opcode, next)) = get_op(script, pc) {
        if opcode == 0xab {
            out.extend_from_slice(&script[seg_start..pc]);
            seg_start = next;
        }
        pc = next;
    }
    out.extend_from_slice(&script[seg_start..]);
    out
}

/// Computes the legacy (SigVersion::BASE) or segwit v0 (BIP143) signature
/// hash for an input. Returns the digest in display byte order.
///
/// rust-bitcoin's segwit v0 API takes a typed EcdsaSighashType and
/// re-serializes its normalized value (EcdsaSighashType::to_u32) into the
/// preimage, while Bitcoin Core hashes the raw u32 from the signature. For
/// non-standard sighash bytes the two therefore differ *by API design*, so
/// this wrapper skips them for segwit v0 instead of manufacturing a permanent
/// mismatch. The legacy API accepts a raw u32 and needs no such skip.
#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_sighash_compute(
    tx_data: *const u8,
    tx_len: usize,
    script_data: *const u8,
    script_len: usize,
    sig_data: *const u8,
    sig_len: usize,
    input_index: u32,
    n_codesep: u32,
    amount: u64,
    sighash_type: u32,
    is_segwit_v0: bool,
) -> BfResult {
    let tx_slice = slice::from_raw_parts(tx_data, tx_len);
    let mut cursor = tx_slice;
    let tx: bitcoin::Transaction = match decode_from_slice_unbounded(&mut cursor) {
        Ok(tx) => tx,
        Err(_) => return BfResult::skip(),
    };
    if tx.inputs.is_empty() {
        return BfResult::skip();
    }
    let idx = (input_index as usize) % tx.inputs.len();

    let script = slice::from_raw_parts(script_data, script_len);
    let script = truncate_after_codesep(script, n_codesep);

    let mut cache = bitcoin::sighash::SighashCache::new(&tx);
    let digest = if is_segwit_v0 {
        // See doc comment: only the 6 standard types round-trip through the
        // typed segwit-v0 API.
        let standard = matches!(sighash_type, 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83);
        if !standard {
            return BfResult::skip();
        }
        let amount = match bitcoin::Amount::from_sat(amount) {
            Ok(a) => a,
            Err(_) => return BfResult::skip(),
        };
        let sighash_type = bitcoin::sighash::EcdsaSighashType::from_consensus(sighash_type);
        match cache.p2wsh_signature_hash(
            idx,
            bitcoin::WitnessScript::from_bytes(script),
            amount,
            sighash_type,
        ) {
            Ok(h) => h.to_byte_array(),
            Err(_) => return BfResult::fail_with("ERR"),
        }
    } else {
        // Legacy: drop the signature being checked, then all remaining
        // OP_CODESEPARATORs (the order matches Core: FindAndDelete runs
        // before the serializer strips separators).
        let sig = slice::from_raw_parts(sig_data, sig_len);
        let cleaned = strip_codeseps(&find_and_delete(script, sig));
        match cache.legacy_signature_hash(
            idx,
            bitcoin::ScriptPubKey::from_bytes(&cleaned),
            bitcoin::sighash::EcdsaSighashType::from_consensus(sighash_type),
        ) {
            Ok(h) => h.to_byte_array(),
            Err(_) => return BfResult::fail_with("ERR"),
        }
    };

    // Display order is the reverse of the internal byte order.
    let reversed: Vec<u8> = digest.iter().rev().copied().collect();
    BfResult::ok(hex_encode(&reversed))
}

/// Computes the BIP-341 / BIP-342 Taproot signature hash (key-path or
/// Tapscript script-path) for an input. Returns the 32-byte digest in raw
/// SHA256 (Schnorr message) byte order as lowercase hex, or `ERR` on
/// consensus rejection (invalid sighash type or `SIGHASH_SINGLE` with a
/// missing output).
#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_taproot_sighash_compute(
    tx_data: *const u8,
    tx_len: usize,
    prevouts_data: *const u8,
    prevouts_len: usize,
    num_prevouts: usize,
    input_index: u32,
    sighash_type: u8,
    is_script_path: bool,
    has_annex: bool,
    annex_data: *const u8,
    annex_len: usize,
    leaf_version: u8,
    leaf_script_data: *const u8,
    leaf_script_len: usize,
    codesep_pos: u32,
) -> BfResult {
    let bytes_from_raw = |ptr: *const u8, len: usize| -> &[u8] {
        if len == 0 || ptr.is_null() {
            &[]
        } else {
            slice::from_raw_parts(ptr, len)
        }
    };

    let tx_slice = bytes_from_raw(tx_data, tx_len);
    // rust-bitcoin's Amount is statically bounded to 0..=MAX_MONEY and
    // TransactionDecoder rejects output sums > MAX_MONEY. Only skip on those
    // known out-of-range amount errors; report any other decode failure.
    let tx: bitcoin::Transaction = match decode_from_slice(tx_slice) {
        Ok(tx) => tx,
        Err(e) if is_out_of_range_amount_decode_error(&e) => return BfResult::skip(),
        Err(_) => return BfResult::fail_with("DECODE_ERR"),
    };
    let idx = input_index as usize;
    if tx.inputs.is_empty() || tx.inputs.len() != num_prevouts || idx >= tx.inputs.len() {
        return BfResult::fail_with("DECODE_ERR");
    }

    let prevouts_slice = bytes_from_raw(prevouts_data, prevouts_len);
    let mut prevouts = Vec::with_capacity(num_prevouts);
    let mut off = 0usize;
    for _ in 0..num_prevouts {
        if prevouts_slice.len().saturating_sub(off) < 12 {
            return BfResult::fail_with("DECODE_ERR");
        }
        let amt_raw = i64::from_le_bytes(prevouts_slice[off..off + 8].try_into().unwrap());
        off += 8;
        if amt_raw < 0 {
            return BfResult::skip();
        }
        let amount = match bitcoin::Amount::from_sat(amt_raw as u64) {
            Ok(a) => a,
            Err(_) => return BfResult::skip(),
        };
        let spk_len = u32::from_le_bytes(prevouts_slice[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if prevouts_slice.len().saturating_sub(off) < spk_len {
            return BfResult::fail_with("DECODE_ERR");
        }
        let spk = ScriptPubKeyBuf::from_bytes(prevouts_slice[off..off + spk_len].to_vec());
        off += spk_len;
        prevouts.push(bitcoin::TxOut {
            amount,
            script_pubkey: spk,
        });
    }
    if off != prevouts_slice.len() {
        return BfResult::fail_with("DECODE_ERR");
    }

    let sighash_type = match bitcoin::sighash::TapSighashType::from_consensus_u8(sighash_type) {
        Ok(t) => t,
        Err(_) => return BfResult::fail_with("ERR"),
    };

    let annex = if has_annex {
        let annex_slice = bytes_from_raw(annex_data, annex_len);
        match bitcoin::sighash::Annex::new(annex_slice) {
            Ok(a) => Some(a),
            Err(_) => return BfResult::fail_with("ERR"),
        }
    } else {
        None
    };

    let prevouts_ref = bitcoin::sighash::Prevouts::All(&prevouts);
    let mut cache = bitcoin::sighash::SighashCache::new(&tx);
    let digest = if is_script_path {
        let leaf_ver = match bitcoin::taproot::LeafVersion::from_consensus(leaf_version) {
            Ok(v) => v,
            Err(_) => return BfResult::fail_with("ERR"),
        };
        let leaf_script_slice = bytes_from_raw(leaf_script_data, leaf_script_len);
        let tap_script = bitcoin::TapScript::from_bytes(leaf_script_slice);
        let leaf_hash = bitcoin::sighash::ScriptPath::new(tap_script, leaf_ver).leaf_hash();
        let codesep = if codesep_pos == 0xffffffff {
            None
        } else {
            Some(codesep_pos)
        };
        match cache.taproot_script_spend_signature_hash(
            idx,
            &prevouts_ref,
            leaf_hash,
            sighash_type,
            annex,
            codesep,
        ) {
            Ok(h) => h.to_byte_array(),
            Err(_) => return BfResult::fail_with("ERR"),
        }
    } else {
        match cache.taproot_key_spend_signature_hash(idx, &prevouts_ref, sighash_type, annex) {
            Ok(h) => h.to_byte_array(),
            Err(_) => return BfResult::fail_with("ERR"),
        }
    };

    BfResult::ok(hex_encode(&digest))
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_bip32_master_keygen(data: *const u8, len: usize) -> BfResult {
    let seed = slice::from_raw_parts(data, len);
    // `new_master` now requires a validated `Bip32Seed` (16..=64 bytes). For
    // out-of-range lengths we can no longer produce a key, so skip this module
    // instead of comparing against a value we can't compute.
    let seed = match <&Bip32Seed>::try_from(seed) {
        Ok(s) => s,
        Err(_) => return BfResult::skip(),
    };
    let sk = Xpriv::new_master(NetworkKind::Main, seed);
    BfResult::ok(sk.to_string())
}

//helper func
fn format_ext_key_common(
    depth: u8,
    fingerprint: Fingerprint,
    child_number: ChildNumber,
    chain_code: ChainCode,
    key_bytes: &[u8],
) -> String {
    let hex_key_bytes: String = key_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    let child_u32: u32 = child_number.into();
    format!(
        "depth={:02x};fp={:02x}{:02x}{:02x}{:02x};child={:08x};chaincode={};key={}",
        depth,
        fingerprint[0],
        fingerprint[1],
        fingerprint[2],
        fingerprint[3],
        child_u32,
        chain_code,
        hex_key_bytes
    )
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_bip32_deserialize_extended_key(
    data: *const u8,
    len: usize,
) -> BfResult {
    let data_slice = slice::from_raw_parts(data, len);
    let ext_str = match std::str::from_utf8(data_slice) {
        Ok(s) => s,
        Err(_) => return BfResult::fail_with("INVALID"),
    };
    if let Ok(xprv) = Xpriv::from_str(&ext_str) {
        let xprv = xprv.to_parts();
        //format the result to string
        let result = format_ext_key_common(
            xprv.depth,
            xprv.parent_fingerprint,
            xprv.child_number,
            xprv.chain_code,
            &xprv.private_key.to_secret_bytes(), // as bytes
        );
        //return formatted string
        BfResult::ok(result)
    } else {
        if let Ok(xpub) = Xpub::from_str(&ext_str) {
            let xpub = xpub.to_parts();
            //format the result to string
            let result = format_ext_key_common(
                xpub.depth,
                xpub.parent_fingerprint,
                xpub.child_number,
                xpub.chain_code,
                &xpub.public_key.serialize(), // as bytes
            );
            //return formatted string
            BfResult::ok(result)
        } else {
            BfResult::fail_with("INVALID")
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_bip32_derive_from_path(
    data: *const u8,
    len: usize,
) -> BfResult {
    let data_slice = slice::from_raw_parts(data, len);
    let path_str = match std::str::from_utf8(data_slice) {
        Ok(s) => s,
        Err(_) => return BfResult::fail_with("INVALID"),
    };

    // if buffer contains a '+', SKIP
    if path_str.as_bytes().iter().any(|&b| b == b'+') {
        return BfResult::skip();
    }

    // if buffer contains a trailing slash, SKIP
    if path_str.as_bytes().last() == Some(&b'/') {
        return BfResult::skip();
    }

    // if buffer contains a whitespace, SKIP
    if path_str.chars().any(|c| c.is_whitespace()) {
        return BfResult::skip();
    }

    // if index is too large (> 0x7FFFFFFF), SKIP
    let mut start = 0usize;
    let path_bytes = path_str.as_bytes();

    while start < path_bytes.len() {
        let mut end = start;
        while end < path_bytes.len() && path_bytes[end] != b'/' {
            end += 1;
        }

        let part = &path_str[start..end];

        // strip trailing '\'' or 'h' if present
        let part = part
            .strip_suffix('\'')
            .or_else(|| part.strip_suffix('h'))
            .unwrap_or(part);

        if !part.is_empty() {
            if let Ok(val) = part.parse::<u64>() {
                if val > 0x7FFF_FFFF {
                    return BfResult::skip();
                }
            }
        }

        if end == path_bytes.len() {
            break;
        }
        start = end + 1;
    }

    // The old `DerivationPath` accepted both absolute ("m/0'/1") and relative
    // ("0'/1") notation. That type was split into `AbsoluteDerivationPath` and
    // `RelativeDerivationPath`, so try the absolute form first and fall back to
    // the relative one to preserve the previous behavior.
    let path = match AbsoluteDerivationPath::from_str(path_str) {
        Ok(abs) => abs.into_relative(),
        Err(_) => match RelativeDerivationPath::from_str(path_str) {
            Ok(rel) => rel,
            Err(_) => return BfResult::fail_with("INVALID"),
        },
    };

    if path.as_ref().is_empty() {
        return BfResult::fail_with("INVALID");
    }

    let seed: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];

    let master_key = Xpriv::new_master(NetworkKind::Main, &seed);
    match master_key.derive_from_path(&path) {
        Ok(derived_key) => BfResult::ok(derived_key.to_string()),
        Err(_) => BfResult::fail_with("INVALID"),
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_decode_ellswift(data: *const u8, len: usize) -> BfResult {
    if data.is_null() || len != 64 {
        return BfResult::skip();
    }

    let encoded_bytes: [u8; 64] = slice::from_raw_parts(data, len).try_into().unwrap();
    let encoded = ElligatorSwift::from_array(encoded_bytes);
    let public_key = PublicKey::from_ellswift(encoded);
    BfResult::ok(public_key.to_string())
}

#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_roundtrip_ellswift(data: *const u8, len: usize) -> BfResult {
    if data.is_null() || len != 32 {
        return BfResult::skip();
    }

    let secret_bytes: [u8; 32] = slice::from_raw_parts(data, len).try_into().unwrap();
    let secret_key = match SecretKey::from_secret_bytes(secret_bytes) {
        Ok(secret_key) => secret_key,
        Err(_) => return BfResult::skip(),
    };

    let encoded = ElligatorSwift::from_seckey(secret_key, None);
    let public_key = PublicKey::from_ellswift(encoded);
    BfResult::ok(public_key.to_string())
}

/// Encodes a segwit address from a human-readable part, witness version and
/// witness program, then decodes the result back with the same implementation.
///
/// # Safety
/// `hrp` and `program` must point to at least `hrp_len` / `program_len`
/// readable bytes, or be null when the corresponding length is zero.
#[no_mangle]
pub unsafe extern "C" fn rust_bitcoin_bech32_segwit_roundtrip(
    hrp: *const u8,
    hrp_len: usize,
    witver: u8,
    program: *const u8,
    program_len: usize,
) -> BfResult {
    use bitcoin::bech32::segwit;
    use bitcoin::bech32::{Fe32, Hrp};

    let hrp_bytes = if hrp.is_null() || hrp_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(hrp, hrp_len)
    };
    let program_bytes = if program.is_null() || program_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(program, program_len)
    };

    let hrp = match std::str::from_utf8(hrp_bytes)
        .ok()
        .and_then(|s| Hrp::parse(s).ok())
    {
        Some(hrp) => hrp,
        None => return BfResult::fail_with("ENC:FAIL"),
    };
    // The witness version travels as a single base32 field element.
    let version = match Fe32::try_from(witver) {
        Ok(version) => version,
        Err(_) => return BfResult::fail_with("ENC:FAIL"),
    };

    // segwit::encode applies the BIP-173 90 character limit and the witness
    // program length rules itself, so no extra checks are needed here.
    let address = match segwit::encode(hrp, version, program_bytes) {
        Ok(address) => address,
        Err(_) => return BfResult::fail_with("ENC:FAIL"),
    };

    match segwit::decode(&address) {
        Ok((decoded_hrp, decoded_version, decoded_program)) if decoded_hrp == hrp => {
            BfResult::ok(format!(
                "ENC:{}|DEC:v{}:{}",
                address,
                decoded_version.to_u8(),
                to_hex(&decoded_program)
            ))
        }
        _ => BfResult::ok(format!("ENC:{}|DEC:FAIL", address)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_internal_ipv6_addresses() {
        let internal_ip = Ipv6Addr::new(
            0xFD6B, 0x88C0, 0x8724, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005,
        );
        assert!(!is_routable_ipv6(&internal_ip));
    }

    #[test]
    fn accepts_normal_public_ipv6_addresses() {
        let public_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        assert!(is_routable_ipv6(&public_ip));
    }

    #[test]
    fn rejects_unique_local_ipv6_addresses() {
        let unique_local_ip = Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1);
        assert!(!is_routable_ipv6(&unique_local_ip));
    }
}
