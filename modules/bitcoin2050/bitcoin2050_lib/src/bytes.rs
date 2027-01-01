//! What every entry point does with the bytes the harness lends it.

use std::slice;

/// The bytes lent by the harness. An empty `std::span` may hold a null pointer,
/// which `slice::from_raw_parts` does not accept.
///
/// # Safety
/// `data` must be valid for `len` bytes, or `len` must be 0.
pub unsafe fn borrowed<'harness>(data: *const u8, len: usize) -> &'harness [u8] {
    if len == 0 {
        return &[];
    }
    slice::from_raw_parts(data, len)
}
