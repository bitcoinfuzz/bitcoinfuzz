import os

# python-hdwallet depends on pycryptodome, which dlopens its native extensions
# with RTLD_DEEPBIND. That flag is incompatible with the sanitizer runtime the
# fuzzer is built with, so opt out before hdwallet (and thus Crypto) is imported.
os.environ.setdefault("PYCRYPTODOME_DISABLE_DEEPBIND", "1")

from bfresult import BfResult, fail, ok, skip  # noqa: E402
from hdwallet.consts import PUBLIC_KEY_TYPES  # noqa: E402
from hdwallet.cryptocurrencies import Bitcoin  # noqa: E402
from hdwallet.hds import BIP32HD  # noqa: E402
from hdwallet.libs.base58 import check_decode  # noqa: E402

# python-hdwallet rejects seeds shorter than 16 bytes, while other modules
# (e.g. pycoin) derive a master key from any length. Skip those inputs
# instead of reporting them as invalid to avoid false mismatches.
MIN_SEED_LEN = 16

XPRV_VERSION = Bitcoin.NETWORKS.MAINNET.XPRIVATE_KEY_VERSIONS.P2PKH


def bip32_master_keygen(data: bytes) -> BfResult:
    if len(data) < MIN_SEED_LEN:
        return skip()
    try:
        hd = BIP32HD(ecc=Bitcoin.ECC, public_key_type=PUBLIC_KEY_TYPES.COMPRESSED)
        hd.from_seed(seed=data)
        return ok(hd.root_xprivate_key(version=XPRV_VERSION))
    except Exception:
        return fail("INVALID")


def bip32_deserialize_extended_key(data: bytes) -> BfResult:
    try:
        text = data.decode()
    except Exception:
        return fail("INVALID")

    # Match electrum: pin to mainnet xprv/xpub to avoid false mismatches
    if not text.startswith(("xprv", "xpub")):
        return skip()

    is_private = text.startswith("xprv")

    try:
        raw = check_decode(text)
        if len(raw) != 78:
            return fail("INVALID")
        if raw[4] == 0 and raw[5:13] != bytes(8):
            return fail("INVALID")
        if is_private and raw[45] != 0:
            return fail("INVALID")

        hd = BIP32HD(ecc=Bitcoin.ECC, public_key_type=PUBLIC_KEY_TYPES.COMPRESSED)
        if is_private:
            hd.from_xprivate_key(xprivate_key=text, encoded=True, strict=False)
        else:
            hd.from_xpublic_key(xpublic_key=text, encoded=True, strict=False)
    except Exception:
        return fail("INVALID")

    try:
        depth = hd.depth()
        fp = hd.parent_fingerprint()
        child_index = hd.index()
        chaincode = hd.chain_code()
        key = hd.private_key() if is_private else hd.public_key()

        if None in (depth, fp, child_index, chaincode, key):
            return fail("INVALID")

        return ok(
            f"depth={depth:02x};"
            f"fp={fp.rjust(8, '0')};"
            f"child={child_index:08x};"
            f"chaincode={chaincode};"
            f"key={key}"
        )
    except Exception:
        return fail("INVALID")
