//! C ABI for embedding LAN Sync in C++ / HarmonyOS NAPI.
//!
//! Enable with Cargo feature `ffi`.

use crate::runtime::alloc::{alloc_cstring, free_bytes, free_ptr};
use crate::runtime::{HostNodeCallbacks, ProductConfig, SyncClient, SyncServer};
use std::ffi::{c_void, CStr};
use std::os::raw::c_char;
use std::ptr;

/// Opaque handle — either server or client.
pub enum LanSyncHandle {
    /// Desktop / NAS sync server.
    Server(SyncServer),
    /// Phone / desktop sync client.
    Client(SyncClient),
}

thread_local! {
    static LAST_ERROR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn set_last_error(msg: impl Into<String>) {
    LAST_ERROR.with(|e| *e.borrow_mut() = msg.into());
}

#[cfg(test)]
mod alloc_string_tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn lansync_alloc_string_lossy_utf8() {
        // café 的 latin1 写法：c a f 0xE9 —— 非法 UTF-8，旧逻辑会返回 null。
        let mut bytes = b"{\"title\":\"caf".to_vec();
        bytes.push(0xE9);
        bytes.extend_from_slice(b"\"}");
        bytes.push(0);
        let ptr = lansync_alloc_string(bytes.as_ptr() as *const c_char);
        assert!(!ptr.is_null(), "lossy alloc must succeed for invalid utf-8");
        let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        unsafe { lansync_free(ptr as *mut c_void) };
        assert!(s.contains("caf"));
        assert!(s.contains('\u{FFFD}') || s.contains('?'));
    }

    #[test]
    fn lansync_alloc_string_roundtrip_valid_utf8() {
        let input = std::ffi::CString::new("你好 MusicPlayer").unwrap();
        let ptr = lansync_alloc_string(input.as_ptr());
        assert!(!ptr.is_null());
        let out = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { lansync_free(ptr as *mut c_void) };
        assert_eq!(out, "你好 MusicPlayer");
    }

    #[test]
    fn lansync_alloc_string_null_input() {
        assert!(lansync_alloc_string(std::ptr::null()).is_null());
    }
}

fn err_to_code(e: &crate::error::Error) -> i32 {
    set_last_error(e.to_string());
    match e.code() {
        Some(c) => c.http_status() as i32,
        None => -1,
    }
}

/// Last FFI error message (NUL-terminated). Free with [`lansync_free`]. Empty if none.
#[no_mangle]
pub extern "C" fn lansync_last_error() -> *mut c_char {
    LAST_ERROR.with(|e| {
        let s = e.borrow();
        if s.is_empty() {
            ptr::null_mut()
        } else {
            alloc_cstring(&s)
        }
    })
}

fn set_out_string(out: *mut *mut c_char, s: &str) -> i32 {
    if out.is_null() {
        return -2;
    }
    let p = alloc_cstring(s);
    if p.is_null() {
        return -3;
    }
    unsafe {
        *out = p;
    }
    0
}

/// Allocate a C string (NUL-terminated). Free with [`lansync_free`].
///
/// 媒体标签常有非 UTF-8 字节；严格校验会让快照整页失败（鸿蒙端表现为 500）。
/// 非法序列按 lossy 替换为 U+FFFD，保证仍能返回可用 JSON。
#[no_mangle]
pub extern "C" fn lansync_alloc_string(s: *const c_char) -> *mut c_char {
    if s.is_null() {
        return ptr::null_mut();
    }
    let bytes = unsafe { CStr::from_ptr(s) }.to_bytes();
    let owned = String::from_utf8_lossy(bytes);
    alloc_cstring(owned.as_ref())
}

/// Allocate a byte buffer copy. Free with [`lansync_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn lansync_alloc_bytes(
    data: *const u8,
    len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if data.is_null() || out_ptr.is_null() || out_len.is_null() {
        return -1;
    }
    let slice = std::slice::from_raw_parts(data, len);
    let (p, n) = crate::runtime::alloc::alloc_bytes(slice);
    *out_ptr = p;
    *out_len = n;
    0
}

/// Free a C string from [`lansync_alloc_string`] / API out-params.
///
/// # Safety
/// `ptr` must be null or allocated by this library as a CString.
#[no_mangle]
pub unsafe extern "C" fn lansync_free(ptr: *mut c_void) {
    free_ptr(ptr);
}

/// Free a byte buffer from [`lansync_alloc_bytes`].
///
/// # Safety
/// Must match a prior alloc_bytes length.
#[no_mangle]
pub unsafe extern "C" fn lansync_free_bytes(ptr: *mut u8, len: usize) {
    free_bytes(ptr, len);
}

fn cstr<'a>(p: *const c_char) -> Result<&'a str, i32> {
    if p.is_null() {
        return Err(-2);
    }
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map_err(|_| -3)
}

/// Create a sync server. Caller owns the handle; destroy with [`lansync_destroy`].
#[no_mangle]
pub extern "C" fn lansync_server_create(
    data_dir: *const c_char,
    display_name: *const c_char,
    callbacks: HostNodeCallbacks,
) -> *mut LanSyncHandle {
    let Ok(dir) = cstr(data_dir) else {
        return ptr::null_mut();
    };
    let Ok(name) = cstr(display_name) else {
        return ptr::null_mut();
    };
    let config = ProductConfig::music_player(name, dir);
    match SyncServer::create(config, callbacks) {
        Ok(server) => Box::into_raw(Box::new(LanSyncHandle::Server(server))),
        Err(_) => ptr::null_mut(),
    }
}

/// Start HTTPS + mDNS.
#[no_mangle]
pub extern "C" fn lansync_server_start(handle: *mut LanSyncHandle) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Server(s) => match s.start() {
            Ok(()) => 0,
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Create pairing session; `out_json` = `{"passcode":"...","pairing_id":"..."}`.
#[no_mangle]
pub extern "C" fn lansync_server_create_pairing(
    handle: *mut LanSyncHandle,
    out_json: *mut *mut c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Server(s) => match s.create_pairing() {
            Ok((passcode, pairing_id)) => {
                let json = serde_json::json!({
                    "passcode": passcode,
                    "pairing_id": pairing_id,
                })
                .to_string();
                set_out_string(out_json, &json)
            }
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Approve verified pairing.
#[no_mangle]
pub extern "C" fn lansync_server_approve_pairing(handle: *mut LanSyncHandle) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Server(s) => match s.approve_pairing() {
            Ok(()) => 0,
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Reject verified pairing.
#[no_mangle]
pub extern "C" fn lansync_server_reject_pairing(handle: *mut LanSyncHandle) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Server(s) => match s.reject_pairing() {
            Ok(()) => 0,
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// List devices JSON.
#[no_mangle]
pub extern "C" fn lansync_server_list_devices(
    handle: *mut LanSyncHandle,
    out_json: *mut *mut c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Server(s) => match s.list_devices_json() {
            Ok(json) => set_out_string(out_json, &json),
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Admin pairing status JSON for local UI polling.
#[no_mangle]
pub extern "C" fn lansync_server_pairing_status(
    handle: *mut LanSyncHandle,
    out_json: *mut *mut c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Server(s) => match s.pairing_status_json() {
            Ok(json) => set_out_string(out_json, &json),
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Cancel active pairing session (dialog dismissed).
#[no_mangle]
pub extern "C" fn lansync_server_cancel_pairing(handle: *mut LanSyncHandle) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Server(s) => match s.cancel_pairing() {
            Ok(()) => 0,
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Remove a paired device; returns 0 if removed, 1 if not found, <0 on error.
#[no_mangle]
pub extern "C" fn lansync_server_revoke_device(
    handle: *mut LanSyncHandle,
    device_id: *const c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    let id = unsafe {
        match device_id.as_ref() {
            Some(p) => match CStr::from_ptr(p).to_str() {
                Ok(s) => s,
                Err(_) => return -2,
            },
            None => return -2,
        }
    };
    match h {
        LanSyncHandle::Server(s) => match s.revoke_device(id) {
            Ok(true) => 0,
            Ok(false) => 1,
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Stop server listener.
#[no_mangle]
pub extern "C" fn lansync_server_stop(handle: *mut LanSyncHandle) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Server(s) => {
            s.stop();
            0
        }
        _ => -4,
    }
}

/// Create a sync client.
#[no_mangle]
pub extern "C" fn lansync_client_create(
    data_dir: *const c_char,
    display_name: *const c_char,
    device_type: *const c_char,
    callbacks: HostNodeCallbacks,
) -> *mut LanSyncHandle {
    let Ok(dir) = cstr(data_dir) else {
        return ptr::null_mut();
    };
    let Ok(name) = cstr(display_name) else {
        return ptr::null_mut();
    };
    let dtype = cstr(device_type).unwrap_or("phone");
    let mut config = if dtype == "desktop" {
        ProductConfig::music_player(name, dir)
    } else {
        ProductConfig::harmony_client(name, dir)
    };
    config.device_type = dtype.to_string();
    match SyncClient::create(config, callbacks) {
        Ok(client) => Box::into_raw(Box::new(LanSyncHandle::Client(client))),
        Err(e) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
    }
}

/// Discover servers; `out_json` = candidate array.
#[no_mangle]
pub extern "C" fn lansync_client_discover(
    handle: *mut LanSyncHandle,
    timeout_ms: u64,
    out_json: *mut *mut c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Client(c) => match c.discover(timeout_ms) {
            Ok(json) => set_out_string(out_json, &json),
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Add manual host:port.
#[no_mangle]
pub extern "C" fn lansync_client_add_manual(
    handle: *mut LanSyncHandle,
    host: *const c_char,
    port: u16,
    out_json: *mut *mut c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    let Ok(host) = cstr(host) else {
        return -2;
    };
    match h {
        LanSyncHandle::Client(c) => match c.add_manual_server(host, port) {
            Ok(json) => set_out_string(out_json, &json),
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Pair with server_id + passcode.
#[no_mangle]
pub extern "C" fn lansync_client_pair(
    handle: *mut LanSyncHandle,
    server_id: *const c_char,
    passcode: *const c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    let Ok(sid) = cstr(server_id) else {
        return -2;
    };
    let Ok(code) = cstr(passcode) else {
        return -2;
    };
    match h {
        LanSyncHandle::Client(c) => match c.pair(sid, code) {
            Ok(()) => 0,
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Connect session to paired server.
#[no_mangle]
pub extern "C" fn lansync_client_connect(handle: *mut LanSyncHandle) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Client(c) => {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.connect())) {
                Ok(Ok(())) => 0,
                Ok(Err(e)) => err_to_code(&e),
                Err(_) => {
                    set_last_error("native panic in connect");
                    -99
                }
            }
        }
        _ => -4,
    }
}

/// Run one sync cycle; optional summary JSON.
#[no_mangle]
pub extern "C" fn lansync_client_sync_once(
    handle: *mut LanSyncHandle,
    out_json: *mut *mut c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Client(c) => {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.sync_once())) {
                Ok(Ok(json)) => {
                    if out_json.is_null() {
                        0
                    } else {
                        set_out_string(out_json, &json)
                    }
                }
                Ok(Err(e)) => err_to_code(&e),
                Err(_) => {
                    set_last_error("native panic in sync_once");
                    -99
                }
            }
        }
        _ => -4,
    }
}

/// Enqueue LocalChange JSON array into the client outbox. Returns enqueued count (>=0) or <0.
#[no_mangle]
pub extern "C" fn lansync_client_enqueue_changes(
    handle: *mut LanSyncHandle,
    changes_json: *const c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    let Ok(json) = cstr(changes_json) else {
        set_last_error("invalid changes_json");
        return -2;
    };
    match h {
        LanSyncHandle::Client(c) => match c.enqueue_changes(json) {
            Ok(n) => n as i32,
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Download one file into the host FileReceiver; optional summary JSON.
#[no_mangle]
pub extern "C" fn lansync_client_download_file(
    handle: *mut LanSyncHandle,
    file_id: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    let Ok(id) = cstr(file_id) else {
        set_last_error("invalid file_id");
        return -2;
    };
    match h {
        LanSyncHandle::Client(c) => {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.download_file(id))) {
                Ok(Ok(json)) => {
                    if out_json.is_null() {
                        0
                    } else {
                        set_out_string(out_json, &json)
                    }
                }
                Ok(Err(e)) => err_to_code(&e),
                Err(_) => {
                    set_last_error("native panic in download_file");
                    -99
                }
            }
        }
        _ => -4,
    }
}

/// Persisted pairing JSON (`{}` if unpaired).
#[no_mangle]
pub extern "C" fn lansync_client_pairing_status(
    handle: *mut LanSyncHandle,
    out_json: *mut *mut c_char,
) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Client(c) => match c.pairing_status_json() {
            Ok(json) => set_out_string(out_json, &json),
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Unpair.
#[no_mangle]
pub extern "C" fn lansync_client_unpair(handle: *mut LanSyncHandle) -> i32 {
    let Some(h) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match h {
        LanSyncHandle::Client(c) => match c.unpair() {
            Ok(()) => 0,
            Err(e) => err_to_code(&e),
        },
        _ => -4,
    }
}

/// Destroy handle.
#[no_mangle]
pub extern "C" fn lansync_destroy(handle: *mut LanSyncHandle) {
    if handle.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(handle));
    }
}
