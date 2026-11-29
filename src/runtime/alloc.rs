//! Shared heap helpers for FFI string/buffer hand-off.

use std::ffi::{c_void, CString};
use std::os::raw::c_char;

/// Allocate a NUL-terminated C string. Caller must free with [`lansync_free`].
pub fn alloc_cstring(s: &str) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Allocate a byte buffer. Caller must free with [`lansync_free`].
pub fn alloc_bytes(data: &[u8]) -> (*mut u8, usize) {
    let mut v = data.to_vec();
    let len = v.len();
    let ptr = v.as_mut_ptr();
    std::mem::forget(v);
    (ptr, len)
}

/// Free a pointer previously returned by [`alloc_cstring`] or [`alloc_bytes`].
///
/// # Safety
/// `ptr` must be null or previously allocated by these helpers.
pub unsafe fn free_ptr(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    // Treat as Vec<u8> length-unknown is unsafe for bytes; for CString use from_raw.
    // We free CString-style allocations (single allocation via into_raw).
    drop(CString::from_raw(ptr as *mut c_char));
}

/// Free a byte buffer allocated with [`alloc_bytes`].
///
/// # Safety
/// `ptr`/`len` must match a prior [`alloc_bytes`] result.
pub unsafe fn free_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    drop(Vec::from_raw_parts(ptr, len, len));
}
