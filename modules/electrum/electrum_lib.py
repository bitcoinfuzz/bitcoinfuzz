"""Electrum adapter for bitcoinfuzz differential fuzzing."""

from bfresult import fail, ok, skip
from electrum import constants, segwit_addr
from electrum.bip32 import BIP32Node
from electrum.bitcoin import (
    BitcoinException,
    OnchainOutputType,
    address_to_payload,
    hash160_to_p2pkh,
    hash160_to_p2sh,
    hash_to_segwit_addr,
)


def bip32_master_keygen(data):
    try:
        node = BIP32Node.from_rootseed(data, xtype="standard")
        return ok(node.to_xprv())
    except Exception:
        return fail("INVALID")


def bip32_deserialize_extended_key(data):
    try:
        text = data.decode()
    except Exception:
        return fail("INVALID")
    # electrum pins a specific network and by default it's mainnet
    if not text.startswith(("xprv", "xpub")):
        return skip()
    try:
        node = BIP32Node.from_xkey(text, allow_custom_headers=False)
    except Exception:
        return fail("INVALID")
    if node.is_private():
        key = node.eckey.get_secret_bytes()  # 32-byte secret
    else:
        key = node.eckey.get_public_key_bytes(compressed=True)
    try:
        return ok(
            f"depth={node.depth:02x};"
            f"fp={node.fingerprint.hex()};"
            f"child={node.child_number.hex()};"
            f"chaincode={node.chaincode.hex()};"
            f"key={key.hex()}"
        )
    except Exception:
        return fail("INVALID")


def bech32_convert_bits(data):
    # data is from_bits, to_bits and pad, one byte each, then the groups to regroup.
    from_bits, to_bits, pad = data[0], data[1], data[2] != 0
    out = segwit_addr.convertbits(data[3:], from_bits, to_bits, pad)
    if out is None:
        return fail("ERR")
    return ok("OK:" + bytes(out).hex())


def bech32_segwit_roundtrip(data):
    # data is witver (1B), hrp_len (2B LE), hrp bytes, then witness program bytes.
    witver = data[0]
    hrp_len = int.from_bytes(data[1:3], "little")
    try:
        hrp = data[3 : 3 + hrp_len].decode("ascii")
    except UnicodeDecodeError:
        return fail("ENC:FAIL")
    program = data[3 + hrp_len :]
    address = segwit_addr.encode_segwit_address(hrp, witver, program)
    if address is None:
        return fail("ENC:FAIL")
    decoded_ver, decoded_prog = segwit_addr.decode_segwit_address(hrp, address)
    if decoded_prog is None:
        return ok(f"ENC:{address}|DEC:FAIL")
    return ok(f"ENC:{address}|DEC:v{decoded_ver}:{bytes(decoded_prog).hex()}")


ADDRESS_PREFIXES = {
    OnchainOutputType.P2PKH: ("PKH:", hash160_to_p2pkh),
    OnchainOutputType.P2SH: ("SH:", hash160_to_p2sh),
    OnchainOutputType.WITVER0_P2WPKH: ("WPKH:", lambda p: hash_to_segwit_addr(p, 0)),
    OnchainOutputType.WITVER0_P2WSH: ("WSH:", lambda p: hash_to_segwit_addr(p, 0)),
    OnchainOutputType.WITVER1_P2TR: ("TR:", lambda p: hash_to_segwit_addr(p, 1)),
}


def address_parse(data):
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return fail("INVALID")
    # electrum defaults to mainnet, the network the other modules are pinned to
    try:
        kind, payload = address_to_payload(text)
    except BitcoinException:
        # electrum accepts witness versions 2..16 and non-taproot v1 programs as
        # addresses but has no output type for them; report the decoded program
        # with the same tag as the other modules (see driver.cpp).
        witver, witprog = segwit_addr.decode_segwit_address(
            constants.net.SEGWIT_HRP, text
        )
        if witprog is None:
            return fail("INVALID")
        return ok(f"WITNESS_UNKNOWN:v{witver}:{bytes(witprog).hex()}")
    prefix, encode = ADDRESS_PREFIXES[kind]
    return ok(prefix + encode(payload))
