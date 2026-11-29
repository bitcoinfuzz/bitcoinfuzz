use std::ffi::CStr;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::os::raw::c_char;
use std::str::{FromStr, Utf8Error};

use miniscript::bitcoin::hashes::{hash160, ripemd160, sha256};
use miniscript::bitcoin::secp256k1;
use miniscript::descriptor::ShInner;
use miniscript::hash256;
use miniscript::miniscript::types::Base;
use miniscript::{
    Descriptor, DescriptorPublicKey, Miniscript, MiniscriptKey, ScriptContext, Segwitv0, Tap,
};

unsafe fn c_str_to_str<'a>(input: *const c_char) -> Result<&'a str, Utf8Error> {
    CStr::from_ptr(input).to_str()
}

/// Synthetic key matching Bitcoin Core's `miniscript_parse` ParserContext contract:
/// keys are 1–2 hex digits indexing the dummy key table (see #480 / #670).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FuzzKey(String);

impl Hash for FuzzKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Display for FuzzKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for FuzzKey {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if (s.len() == 1 || s.len() == 2) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(FuzzKey(s.to_owned()))
        } else {
            Err(format!(
                "invalid fuzz key {s:?}: expected 1-2 ASCII hex digits"
            ))
        }
    }
}

impl MiniscriptKey for FuzzKey {
    type Sha256 = sha256::Hash;
    type Hash256 = hash256::Hash;
    type Ripemd160 = ripemd160::Hash;
    type Hash160 = hash160::Hash;

    fn is_x_only_key(&self) -> bool {
        false
    }

    fn num_der_paths(&self) -> usize {
        0
    }
}

/// Port of the `sanity_check` methods removed upstream in rust-miniscript
/// f7756f5. Upstream now validates only taproot leaves against the sane
/// parameters at parse time, and those parameters skip the resource limit
/// check, so keep applying the old checks to every descriptor. The base type
/// check restores the old parse-time rejection of non-B top-level scripts,
/// e.g. `wsh(v:pk(..))`, which upstream no longer does outside taproot.
fn ms_sanity_check<Ctx: ScriptContext>(ms: &Miniscript<DescriptorPublicKey, Ctx>) -> bool {
    ms.ty.corr.base == Base::B
        && ms.non_malleable_and_requires_sig()
        && ms.is_non_malleable()
        && ms.within_resource_limits()
        && !ms.has_repeated_keys()
        && !ms.has_mixed_timelocks()
}

fn sanity_check(desc: &Descriptor<DescriptorPublicKey>) -> bool {
    match desc {
        Descriptor::Bare(bare) => ms_sanity_check(bare.as_inner()),
        Descriptor::Pkh(_) => true,
        Descriptor::Wpkh(wpkh) => !wpkh.as_inner().is_uncompressed(),
        Descriptor::Wsh(wsh) => ms_sanity_check(wsh.as_inner()),
        Descriptor::Sh(sh) => match sh.as_inner() {
            ShInner::Wsh(wsh) => ms_sanity_check(wsh.as_inner()),
            ShInner::Wpkh(wpkh) => !wpkh.as_inner().is_uncompressed(),
            ShInner::Ms(ms) => ms_sanity_check(ms),
        },
        Descriptor::Tr(tr) => tr.leaves().all(|leaf| ms_sanity_check(leaf.miniscript())),
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_miniscript_descriptor_parse(input: *const c_char) -> bool {
    let Ok(desc) = c_str_to_str(input) else {
        return false;
    };

    let secp = &secp256k1::Secp256k1::signing_only();
    match Descriptor::<DescriptorPublicKey>::parse_descriptor(secp, desc) {
        Err(_) => false,
        Ok((d, _)) => sanity_check(&d),
    }
}

/// Parse a miniscript string for differential fuzzing against Bitcoin Core.
///
/// Uses `from_str` (sane) rather than `from_str_insane` so acceptance matches
/// Core's `IsSane()` gate. Takes an explicit length so embedded NULs are not
/// truncated by `CStr` (see #670).
#[no_mangle]
pub unsafe extern "C" fn rust_miniscript_miniscript_parse(
    input: *const u8,
    input_len: usize,
) -> bool {
    if input.is_null() && input_len != 0 {
        return false;
    }
    let bytes = if input_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(input, input_len)
    };
    let Ok(desc) = std::str::from_utf8(bytes) else {
        return false;
    };

    match Miniscript::<FuzzKey, Segwitv0>::from_str(desc) {
        Ok(_) => true,
        Err(_) => Miniscript::<FuzzKey, Tap>::from_str(desc).is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> bool {
        unsafe { rust_miniscript_miniscript_parse(s.as_ptr(), s.len()) }
    }

    #[test]
    fn accepts_sane_hex_key() {
        assert!(parse("pk(02)"));
        assert!(parse("and_v(v:pk(01),pk(02))"));
    }

    #[test]
    fn rejects_insane_timelocks() {
        // from_str_insane accepted these; from_str (and Core IsSane) reject.
        assert!(!parse("older(1)"));
        assert!(!parse("after(1)"));
    }

    #[test]
    fn rejects_non_hex_keys() {
        assert!(!parse("pk(0*2)"));
        assert!(!parse("pkh(099)"));
    }

    #[test]
    fn rejects_short_hash() {
        assert!(!parse("sha256(212)"));
    }

    #[test]
    fn respects_embedded_nul_length() {
        // c_str truncation would parse only "pk(02)"; full buffer is invalid.
        let mut buf = b"pk(02)".to_vec();
        buf.push(0);
        buf.extend_from_slice(b"junk");
        let ok = unsafe { rust_miniscript_miniscript_parse(buf.as_ptr(), buf.len()) };
        assert!(!ok);
    }
}
