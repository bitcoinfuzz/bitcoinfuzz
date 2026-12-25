from bfresult import BfResult, fail, ok, skip
from shrincs import Err, shrincs_keygen
from shrincs import shrincs_sign as sign
from shrincs import shrincs_verify as verify

# At f6ec72b the reference takes ctx as Bytes[:255] and raises when it encodes
# a longer one, which the other implementations reject.
# TODO: drop the skips once the pin includes
# https://github.com/SHRINCS/shrincs-bip/pull/150, where shrincs_sign returns
# ContextTooLong and shrincs_verify returns False for such a context.
MAX_CONTEXT_SIZE = 255
CONTEXT_ERRORS = (AssertionError, OverflowError)


def shrincs_sign(data: bytes) -> BfResult:
    """Unpacks the layout written by module.cpp."""
    seed = data[0:48]
    sf_structure = data[48:50]
    state_ctr = int.from_bytes(data[51:59], "big") if data[50] else None
    opt_rand = data[60:76] if data[59] else None
    ctx_len = int.from_bytes(data[76:78], "big")
    ctx = data[78 : 78 + ctx_len]
    message = data[78 + ctx_len :]

    keys = shrincs_keygen(seed, sf_structure)
    if isinstance(keys, Err):
        return fail("KEYGEN_FAIL")
    seckey, pubkey = keys

    try:
        signature = sign(message, ctx, seckey, state_ctr, opt_rand)
    except CONTEXT_ERRORS:
        if len(ctx) > MAX_CONTEXT_SIZE:
            return skip()
        raise
    if isinstance(signature, Err):
        return fail("SIGN_FAIL")
    valid = verify(message, signature, ctx, pubkey)

    return ok(f"pk={pubkey.hex()};sig={signature.hex()};verify={int(valid)}")


def shrincs_verify(data: bytes) -> BfResult:
    """Unpacks the layout written by module.cpp."""
    pubkey = data[0:48]
    ctx_len = int.from_bytes(data[48:50], "big")
    message_len = int.from_bytes(data[50:52], "big")
    ctx = data[52 : 52 + ctx_len]
    message = data[52 + ctx_len : 52 + ctx_len + message_len]
    signature = data[52 + ctx_len + message_len :]
    try:
        valid = verify(message, signature, ctx, pubkey)
    except CONTEXT_ERRORS:
        if len(ctx) > MAX_CONTEXT_SIZE:
            return skip()
        raise
    return ok("VALID" if valid else "INVALID")
