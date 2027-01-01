//! `verify_script`: a scriptSig and the output script it spends.

use bitcoin2050_script::{
    verify_script, InputScripts, ScriptError, SignatureChecker, SignatureVerifier,
    SignatureVersion, TaprootSpendData, VerificationFlags,
};

use crate::bytes::borrowed;

/// Accepts every signature and every lock, as the checkers of this target's
/// other modules do: there is no transaction behind the scripts.
struct AcceptingChecker;

impl SignatureChecker for AcceptingChecker {
    fn is_valid_ecdsa_signature(
        &self,
        _signature: &[u8],
        _public_key: &[u8],
        _script_code: &[u8],
        _version: SignatureVersion,
    ) -> bool {
        true
    }

    fn is_lock_time_satisfied(&self, _required_lock_time: i64) -> bool {
        true
    }

    fn is_sequence_satisfied(&self, _required_sequence: i64) -> bool {
        true
    }

    fn check_schnorr_signature(
        &self,
        _signature: &[u8],
        _public_key: &[u8; 32],
        _spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        Ok(())
    }
}

/// # Safety
/// Each pointer must be valid for its length, or the length must be 0.
#[no_mangle]
pub unsafe extern "C" fn bitcoin2050_verify_script(
    script_sig: *const u8,
    script_sig_len: usize,
    script_pubkey: *const u8,
    script_pubkey_len: usize,
) -> bool {
    let scripts = InputScripts {
        script_sig: borrowed(script_sig, script_sig_len),
        script_pubkey: borrowed(script_pubkey, script_pubkey_len),
        witness: &[],
    };
    let verdict = verify_script(
        &SignatureVerifier::new(),
        &scripts,
        VerificationFlags::NONE,
        &AcceptingChecker,
    );
    verdict.is_ok()
}
