//! Host-language node callbacks bridged into Rust traits via JSON.

use crate::error::{Error, Result};
use crate::node::{ContentProvider, ContentReceiver, FileProvider, FileReceiver, RecvBegin};
use crate::types::change::{Change, Entity};
use crate::types::file::FileStat;
use crate::types::sync::{
    ApplyContext, ChangeApplyResult, CollectionSpec, SnapshotApplyResult, SnapshotPage,
};
use async_trait::async_trait;
use std::ffi::{c_char, c_void};

/// Opaque transaction token for host databases (unused by memory adapters).
#[derive(Default)]
pub struct HostTx;

/// C-compatible callbacks. All string buffers are UTF-8; JSON payloads use
/// the protocol entity / change shapes. Return 0 on success, non-zero on error.
/// Output buffers must be allocated with [`crate::ffi::lansync_alloc`] when used
/// from FFI (the runtime frees them).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HostNodeCallbacks {
    /// User data passed to every callback.
    pub userdata: *mut c_void,
    /// `out_json` receives a JSON array of `{name, schema_version}`.
    pub collections: Option<
        unsafe extern "C" fn(userdata: *mut c_void, out_json: *mut *mut c_char) -> i32,
    >,
    /// Read snapshot page; `out_json` is SnapshotPage JSON.
    pub read_snapshot: Option<
        unsafe extern "C" fn(
            userdata: *mut c_void,
            collection: *const c_char,
            cursor: *const c_char,
            limit: usize,
            out_json: *mut *mut c_char,
        ) -> i32,
    >,
    /// Apply snapshot items JSON array; `out_json` is SnapshotApplyResult.
    pub apply_snapshot: Option<
        unsafe extern "C" fn(
            userdata: *mut c_void,
            items_json: *const c_char,
            context_json: *const c_char,
            out_json: *mut *mut c_char,
        ) -> i32,
    >,
    /// Apply changes JSON array; `out_json` is ChangeApplyResult.
    pub apply_changes: Option<
        unsafe extern "C" fn(
            userdata: *mut c_void,
            changes_json: *const c_char,
            context_json: *const c_char,
            out_json: *mut *mut c_char,
        ) -> i32,
    >,
    /// Stat file; `out_json` is FileStat.
    pub file_stat: Option<
        unsafe extern "C" fn(
            userdata: *mut c_void,
            file_id: *const c_char,
            out_json: *mut *mut c_char,
        ) -> i32,
    >,
    /// Read plaintext chunk; `out_len` / `out_buf` receive bytes (caller frees with lansync_free).
    pub file_read_chunk: Option<
        unsafe extern "C" fn(
            userdata: *mut c_void,
            file_id: *const c_char,
            chunk_index: u32,
            out_buf: *mut *mut u8,
            out_len: *mut usize,
        ) -> i32,
    >,
    /// Begin receiving a file (FileStat JSON).
    /// Return 0 to receive chunks, 1 if local content already matches sha256 (skip transfer),
    /// or <0 on error.
    pub file_begin: Option<
        unsafe extern "C" fn(userdata: *mut c_void, meta_json: *const c_char) -> i32,
    >,
    /// Write plaintext chunk.
    pub file_write_chunk: Option<
        unsafe extern "C" fn(
            userdata: *mut c_void,
            file_id: *const c_char,
            chunk_index: u32,
            data: *const u8,
            len: usize,
        ) -> i32,
    >,
    /// Complete file with sha256 hex.
    pub file_complete: Option<
        unsafe extern "C" fn(
            userdata: *mut c_void,
            file_id: *const c_char,
            sha256_hex: *const c_char,
        ) -> i32,
    >,
    /// Abort receive.
    pub file_abort: Option<
        unsafe extern "C" fn(userdata: *mut c_void, file_id: *const c_char) -> i32,
    >,
}

// SAFETY: host is responsible for userdata lifetime and thread-safety.
unsafe impl Send for HostNodeCallbacks {}
unsafe impl Sync for HostNodeCallbacks {}

/// Default no-op callbacks (empty collections / reject writes).
impl Default for HostNodeCallbacks {
    fn default() -> Self {
        Self {
            userdata: std::ptr::null_mut(),
            collections: None,
            read_snapshot: None,
            apply_snapshot: None,
            apply_changes: None,
            file_stat: None,
            file_read_chunk: None,
            file_begin: None,
            file_write_chunk: None,
            file_complete: None,
            file_abort: None,
        }
    }
}

/// Node adapter that calls into [`HostNodeCallbacks`].
pub struct JsonHostNode {
    cb: HostNodeCallbacks,
}

impl JsonHostNode {
    /// Wrap host callbacks.
    pub fn new(cb: HostNodeCallbacks) -> Self {
        Self { cb }
    }

    fn take_cstr(ptr: *mut c_char) -> Result<String> {
        if ptr.is_null() {
            return Err(Error::Node("null output string".into()));
        }
        // SAFETY: host allocated with CString / lansync_alloc.
        let s = unsafe {
            let c = std::ffi::CString::from_raw(ptr);
            c.into_string()
                .map_err(|e| Error::Node(format!("utf8: {e}")))?
        };
        Ok(s)
    }
}

#[async_trait]
impl ContentProvider for JsonHostNode {
    type Tx = HostTx;

    async fn collections(&self) -> Result<Vec<CollectionSpec>> {
        let Some(f) = self.cb.collections else {
            return Ok(crate::runtime::collections::all_specs());
        };
        let mut out: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { f(self.cb.userdata, &mut out) };
        if rc != 0 {
            return Err(Error::Node(format!("collections callback failed: {rc}")));
        }
        let json = Self::take_cstr(out)?;
        serde_json::from_str(&json).map_err(|e| Error::Node(e.to_string()))
    }

    async fn read_snapshot(
        &self,
        _tx: &mut Self::Tx,
        collection: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<SnapshotPage> {
        let Some(f) = self.cb.read_snapshot else {
            return Ok(SnapshotPage {
                items: vec![],
                next_cursor: None,
                done: true,
            });
        };
        let col = std::ffi::CString::new(collection)
            .map_err(|e| Error::Node(e.to_string()))?;
        let cur = cursor
            .map(|c| std::ffi::CString::new(c).map_err(|e| Error::Node(e.to_string())))
            .transpose()?;
        let mut out: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            f(
                self.cb.userdata,
                col.as_ptr(),
                cur.as_ref().map(|c| c.as_ptr()).unwrap_or(std::ptr::null()),
                limit,
                &mut out,
            )
        };
        if rc != 0 {
            return Err(Error::Node(format!("read_snapshot failed: {rc}")));
        }
        let json = Self::take_cstr(out)?;
        serde_json::from_str(&json).map_err(|e| {
            let preview: String = json.chars().take(240).collect();
            Error::Node(format!(
                "read_snapshot json for `{collection}`: {e}; preview={preview}"
            ))
        })
    }
}

#[async_trait]
impl ContentReceiver for JsonHostNode {
    type Tx = HostTx;

    async fn apply_snapshot(
        &self,
        _tx: &mut Self::Tx,
        items: &[Entity],
        context: &ApplyContext,
    ) -> Result<SnapshotApplyResult> {
        let Some(f) = self.cb.apply_snapshot else {
            return Ok(SnapshotApplyResult::Applied);
        };
        let items_json = serde_json::to_string(items)?;
        let ctx_json = serde_json::to_string(context)?;
        let items_c = std::ffi::CString::new(items_json)
            .map_err(|e| Error::Node(e.to_string()))?;
        let ctx_c = std::ffi::CString::new(ctx_json).map_err(|e| Error::Node(e.to_string()))?;
        let mut out: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { f(self.cb.userdata, items_c.as_ptr(), ctx_c.as_ptr(), &mut out) };
        if rc != 0 {
            return Err(Error::Node(format!("apply_snapshot failed: {rc}")));
        }
        if out.is_null() {
            return Ok(SnapshotApplyResult::Applied);
        }
        let json = Self::take_cstr(out)?;
        serde_json::from_str(&json).map_err(|e| Error::Node(e.to_string()))
    }

    async fn apply_changes(
        &self,
        _tx: &mut Self::Tx,
        changes: &[Change],
        context: &ApplyContext,
    ) -> Result<ChangeApplyResult> {
        let Some(f) = self.cb.apply_changes else {
            let results = changes
                .iter()
                .map(|c| crate::types::sync::ChangeResult::Applied {
                    operation_id: c.operation_id.clone(),
                })
                .collect();
            return Ok(ChangeApplyResult { results });
        };
        let changes_json = serde_json::to_string(changes)?;
        let ctx_json = serde_json::to_string(context)?;
        let changes_c = std::ffi::CString::new(changes_json)
            .map_err(|e| Error::Node(e.to_string()))?;
        let ctx_c = std::ffi::CString::new(ctx_json).map_err(|e| Error::Node(e.to_string()))?;
        let mut out: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { f(self.cb.userdata, changes_c.as_ptr(), ctx_c.as_ptr(), &mut out) };
        if rc != 0 {
            return Err(Error::Node(format!("apply_changes failed: {rc}")));
        }
        let json = Self::take_cstr(out)?;
        serde_json::from_str(&json).map_err(|e| Error::Node(e.to_string()))
    }
}

#[async_trait]
impl FileProvider for JsonHostNode {
    async fn stat(&self, file_id: &str) -> Result<FileStat> {
        let Some(f) = self.cb.file_stat else {
            return Err(Error::Node("file_stat not implemented".into()));
        };
        let id = std::ffi::CString::new(file_id).map_err(|e| Error::Node(e.to_string()))?;
        let mut out: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { f(self.cb.userdata, id.as_ptr(), &mut out) };
        if rc != 0 {
            return Err(Error::Node(format!("file_stat failed: {rc}")));
        }
        let json = Self::take_cstr(out)?;
        serde_json::from_str(&json).map_err(|e| Error::Node(e.to_string()))
    }

    async fn read_chunk(&self, file_id: &str, chunk_index: u32) -> Result<Vec<u8>> {
        let Some(f) = self.cb.file_read_chunk else {
            return Err(Error::Node("file_read_chunk not implemented".into()));
        };
        let id = std::ffi::CString::new(file_id).map_err(|e| Error::Node(e.to_string()))?;
        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        let rc = unsafe { f(self.cb.userdata, id.as_ptr(), chunk_index, &mut buf, &mut len) };
        if rc != 0 {
            return Err(Error::Node(format!("file_read_chunk failed: {rc}")));
        }
        if buf.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: host allocated with lansync_alloc_bytes / alloc_bytes.
        let slice = unsafe { std::slice::from_raw_parts(buf, len) };
        let data = slice.to_vec();
        unsafe {
            crate::runtime::alloc::free_bytes(buf, len);
        }
        Ok(data)
    }
}

#[async_trait]
impl FileReceiver for JsonHostNode {
    async fn begin(&self, meta: &FileStat) -> Result<RecvBegin> {
        let Some(f) = self.cb.file_begin else {
            return Ok(RecvBegin::Continue);
        };
        let json = serde_json::to_string(meta)?;
        let c = std::ffi::CString::new(json).map_err(|e| Error::Node(e.to_string()))?;
        let rc = unsafe { f(self.cb.userdata, c.as_ptr()) };
        match rc {
            0 => Ok(RecvBegin::Continue),
            1 => Ok(RecvBegin::Skipped),
            _ => Err(Error::Node(format!("file_begin failed: {rc}"))),
        }
    }

    async fn write_chunk(&self, file_id: &str, chunk_index: u32, data: &[u8]) -> Result<()> {
        let Some(f) = self.cb.file_write_chunk else {
            return Ok(());
        };
        let id = std::ffi::CString::new(file_id).map_err(|e| Error::Node(e.to_string()))?;
        let rc = unsafe {
            f(
                self.cb.userdata,
                id.as_ptr(),
                chunk_index,
                data.as_ptr(),
                data.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Node(format!("file_write_chunk failed: {rc}")));
        }
        Ok(())
    }

    async fn complete(&self, file_id: &str, sha256: &str) -> Result<()> {
        let Some(f) = self.cb.file_complete else {
            return Ok(());
        };
        let id = std::ffi::CString::new(file_id).map_err(|e| Error::Node(e.to_string()))?;
        let hash = std::ffi::CString::new(sha256).map_err(|e| Error::Node(e.to_string()))?;
        let rc = unsafe { f(self.cb.userdata, id.as_ptr(), hash.as_ptr()) };
        if rc != 0 {
            return Err(Error::Node(format!("file_complete failed: {rc}")));
        }
        Ok(())
    }

    async fn abort(&self, file_id: &str) -> Result<()> {
        let Some(f) = self.cb.file_abort else {
            return Ok(());
        };
        let id = std::ffi::CString::new(file_id).map_err(|e| Error::Node(e.to_string()))?;
        let rc = unsafe { f(self.cb.userdata, id.as_ptr()) };
        if rc != 0 {
            return Err(Error::Node(format!("file_abort failed: {rc}")));
        }
        Ok(())
    }
}
