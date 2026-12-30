//! Rust mirror of include/bitcoinfuzz/ffi.h.
//!
//! Crates pull this in with `#[path]` instead of depending on a shared crate,
//! so each staticlib compiles its own copy and several can link into one
//! binary without duplicate symbols.
//!
//! A BfResult hands its Vec's buffer to the harness, which frees it with
//! free(). That holds because Rust's default allocator is malloc on Unix, so
//! wrapper crates must not set a #[global_allocator].

// Not every wrapper uses every constructor.
#![allow(dead_code)]

use std::mem::ManuallyDrop;
use std::os::raw::c_char;

#[cfg(test)]
use std::os::raw::c_void;

const BF_OK: u8 = 0;
const BF_SKIP: u8 = 1;
const BF_FAIL: u8 = 2;

#[repr(C)]
pub struct BfResult {
    status: u8,
    data: *mut c_char,
    len: usize,
}

const _: () = assert!(std::mem::size_of::<BfResult>() == 24);

impl BfResult {
    /// Pass an owned String to hand it over without a copy.
    pub fn ok(value: impl Into<Vec<u8>>) -> Self {
        Self::new(BF_OK, value.into())
    }

    pub fn skip() -> Self {
        Self::new(BF_SKIP, Vec::new())
    }

    pub fn fail() -> Self {
        Self::new(BF_FAIL, Vec::new())
    }

    /// The driver compares the reason, so it must match what the target's other
    /// modules return on rejection (e.g. "INVALID").
    pub fn fail_with(reason: impl Into<Vec<u8>>) -> Self {
        Self::new(BF_FAIL, reason.into())
    }

    fn new(status: u8, bytes: Vec<u8>) -> Self {
        // An empty Vec holds no allocation to hand over.
        if bytes.is_empty() {
            return Self {
                status,
                data: std::ptr::null_mut(),
                len: 0,
            };
        }
        let mut bytes = ManuallyDrop::new(bytes);
        Self {
            status,
            data: bytes.as_mut_ptr().cast(),
            len: bytes.len(),
        }
    }
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TestBfStatus {
    Ok,
    Skip,
    Fail,
}

#[cfg(test)]
impl BfResult {
    /// Copies the result bytes and releases the buffer using the C ABI
    /// ownership contract.
    pub(crate) fn into_test_parts(self) -> (TestBfStatus, Vec<u8>) {
        #[cfg(unix)]
        unsafe extern "C" {
            fn free(ptr: *mut c_void);
        }

        let bytes = if self.len == 0 {
            assert!(self.data.is_null());
            Vec::new()
        } else {
            assert!(!self.data.is_null());
            unsafe { std::slice::from_raw_parts(self.data.cast::<u8>(), self.len).to_vec() }
        };

        #[cfg(unix)]
        if !self.data.is_null() {
            unsafe { free(self.data.cast()) };
        }

        let status = match self.status {
            BF_OK => TestBfStatus::Ok,
            BF_SKIP => TestBfStatus::Skip,
            BF_FAIL => TestBfStatus::Fail,
            other => panic!("invalid BfResult status {other}"),
        };

        (status, bytes)
    }
}
