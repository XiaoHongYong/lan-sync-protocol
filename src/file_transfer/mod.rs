//! File transfer coordination.

use crate::constants::{FILE_CHUNK_SIZE, FILE_TRANSFER_TTL_MS, KEY_LEN, MAX_FILE_CHUNKS, MAX_FILE_SIZE};
use crate::crypto::chunk::{decrypt_chunk, derive_transfer_key, encrypt_chunk, ChunkAad, TransferKey};
use crate::error::{Error, ErrorCode, Result};
use crate::ids::{DeviceId, TransferId};
use crate::node::{FileProvider, FileReceiver};
use crate::store::TransferStore;
use crate::types::file::{TransferDirection, TransferRecord, TransferState};
use crate::util::now_ms;
use std::sync::Arc;

/// File transfer manager used by both server and client roles.
pub struct FileTransferManager<S: TransferStore> {
    store: Arc<S>,
}

impl<S: TransferStore> FileTransferManager<S> {
    /// Create a manager.
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Prepare an upload transfer owned by `device_id`.
    pub async fn prepare_upload(
        &self,
        receiver: &impl FileReceiver,
        device_id: &DeviceId,
        file_id: &str,
        size: u64,
        sha256: &str,
        chunk_size: u64,
        total_chunks: u32,
    ) -> Result<TransferRecord> {
        validate_file_params(size, chunk_size, total_chunks)?;
        if let Some(existing) = self.store.find_by_file(file_id, sha256).await? {
            if existing.direction == TransferDirection::Upload
                && existing.owner_device_id.as_ref() == Some(device_id)
                && existing.state != TransferState::Cancelled
                && existing.state != TransferState::Expired
                && now_ms() < existing.expires_at
            {
                return Ok(existing);
            }
        }

        let meta = crate::types::file::FileStat {
            file_id: file_id.to_string(),
            size,
            sha256: sha256.to_string(),
            chunk_size,
            total_chunks,
        };
        match receiver.begin(&meta).await? {
            crate::node::RecvBegin::Continue => {}
            crate::node::RecvBegin::Skipped => {
                return Err(Error::Node(
                    "FileReceiver skipped begin during upload prepare".into(),
                ));
            }
        }

        let record = TransferRecord {
            transfer_id: TransferId::generate(),
            owner_device_id: Some(device_id.clone()),
            file_id: file_id.to_string(),
            direction: TransferDirection::Upload,
            size,
            sha256: sha256.to_string(),
            chunk_size,
            total_chunks,
            received_chunks: vec![],
            expires_at: now_ms() + FILE_TRANSFER_TTL_MS,
            state: TransferState::Uploading,
        };
        self.store.put(&record).await?;
        Ok(record)
    }

    /// Prepare a download transfer from a provider, owned by `device_id`.
    pub async fn prepare_download(
        &self,
        provider: &impl FileProvider,
        device_id: &DeviceId,
        file_id: &str,
    ) -> Result<TransferRecord> {
        let stat = provider.stat(file_id).await?;
        validate_file_params(stat.size, stat.chunk_size, stat.total_chunks)?;
        let record = TransferRecord {
            transfer_id: TransferId::generate(),
            owner_device_id: Some(device_id.clone()),
            file_id: stat.file_id,
            direction: TransferDirection::Download,
            size: stat.size,
            sha256: stat.sha256,
            chunk_size: stat.chunk_size,
            total_chunks: stat.total_chunks,
            received_chunks: vec![],
            expires_at: now_ms() + FILE_TRANSFER_TTL_MS,
            state: TransferState::Downloading,
        };
        self.store.put(&record).await?;
        Ok(record)
    }

    /// Load a transfer and verify it belongs to `device_id`.
    pub async fn get_for_device(
        &self,
        transfer_id: &TransferId,
        device_id: &DeviceId,
    ) -> Result<TransferRecord> {
        let record = self
            .store
            .get(transfer_id)
            .await?
            .ok_or_else(|| Error::protocol(ErrorCode::NotFound, "transfer not found"))?;
        ensure_owner(&record, device_id)?;
        Ok(record)
    }

    /// Derive the transfer key for a direction.
    pub fn transfer_key(
        &self,
        session_dir_key: &[u8; KEY_LEN],
        transfer_id: &TransferId,
    ) -> Result<TransferKey> {
        derive_transfer_key(session_dir_key, transfer_id)
    }

    /// Encrypt an outbound chunk.
    pub fn seal_chunk(
        &self,
        key: &TransferKey,
        record: &TransferRecord,
        chunk_index: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let aad = chunk_aad(record, chunk_index);
        encrypt_chunk(key, &aad, plaintext)
    }

    /// Decrypt an inbound chunk and deliver to FileReceiver.
    pub async fn open_chunk(
        &self,
        key: &TransferKey,
        receiver: &impl FileReceiver,
        record: &TransferRecord,
        chunk_index: u32,
        body: &[u8],
    ) -> Result<()> {
        self.ensure_active(record)?;
        let aad = chunk_aad(record, chunk_index);
        let plain = decrypt_chunk(key, &aad, body)?;
        receiver
            .write_chunk(&record.file_id, chunk_index, &plain)
            .await?;
        self.store.mark_chunk(&record.transfer_id, chunk_index).await?;
        Ok(())
    }

    /// Read and encrypt a chunk from FileProvider.
    pub async fn read_sealed_chunk(
        &self,
        key: &TransferKey,
        provider: &impl FileProvider,
        record: &TransferRecord,
        chunk_index: u32,
    ) -> Result<Vec<u8>> {
        self.ensure_active(record)?;
        let plain = provider.read_chunk(&record.file_id, chunk_index).await?;
        self.seal_chunk(key, record, chunk_index, &plain)
    }

    /// Complete a transfer after all chunks.
    pub async fn complete(
        &self,
        receiver: &impl FileReceiver,
        device_id: &DeviceId,
        transfer_id: &TransferId,
        sha256: &str,
    ) -> Result<TransferRecord> {
        let mut record = self.get_for_device(transfer_id, device_id).await?;
        self.ensure_active(&record)?;
        if sha256 != record.sha256 {
            return Err(Error::protocol(
                ErrorCode::Conflict,
                "sha256 mismatch",
            ));
        }
        if record.received_chunks.len() as u32 != record.total_chunks
            && record.direction == TransferDirection::Upload
        {
            // For upload, server must have all chunks. Download completion is client-local.
            return Err(Error::protocol(
                ErrorCode::Conflict,
                "missing chunks",
            ));
        }
        receiver.complete(&record.file_id, sha256).await?;
        record.state = TransferState::Complete;
        self.store.put(&record).await?;
        Ok(record)
    }

    /// Cancel a transfer.
    pub async fn cancel(
        &self,
        receiver: &impl FileReceiver,
        device_id: &DeviceId,
        transfer_id: &TransferId,
    ) -> Result<()> {
        let mut record = self.get_for_device(transfer_id, device_id).await?;
        let _ = receiver.abort(&record.file_id).await;
        record.state = TransferState::Cancelled;
        self.store.put(&record).await?;
        Ok(())
    }

    /// Load a transfer record.
    pub async fn get(&self, transfer_id: &TransferId) -> Result<Option<TransferRecord>> {
        self.store.get(transfer_id).await
    }

    fn ensure_active(&self, record: &TransferRecord) -> Result<()> {
        if now_ms() >= record.expires_at {
            return Err(Error::protocol(ErrorCode::Conflict, "transfer expired"));
        }
        if matches!(
            record.state,
            TransferState::Cancelled | TransferState::Expired | TransferState::Complete
        ) {
            return Err(Error::protocol(
                ErrorCode::Conflict,
                "transfer not active",
            ));
        }
        Ok(())
    }
}

fn ensure_owner(record: &TransferRecord, device_id: &DeviceId) -> Result<()> {
    match &record.owner_device_id {
        Some(owner) if owner == device_id => Ok(()),
        Some(_) => Err(Error::protocol(
            ErrorCode::Forbidden,
            "transfer owned by another device",
        )),
        None => Err(Error::protocol(
            ErrorCode::Forbidden,
            "transfer has no owner",
        )),
    }
}

fn chunk_aad(record: &TransferRecord, chunk_index: u32) -> ChunkAad<'_> {
    ChunkAad {
        transfer_id: &record.transfer_id,
        chunk_index,
        total_chunks: record.total_chunks,
        file_size: record.size,
        file_sha256: &record.sha256,
        direction: record.direction,
    }
}

fn validate_file_params(size: u64, chunk_size: u64, total_chunks: u32) -> Result<()> {
    if size > MAX_FILE_SIZE {
        return Err(Error::protocol(
            ErrorCode::PayloadTooLarge,
            "file too large",
        ));
    }
    if chunk_size == 0 || chunk_size > FILE_CHUNK_SIZE {
        return Err(Error::protocol(
            ErrorCode::BadRequest,
            "invalid chunk_size",
        ));
    }
    if total_chunks == 0 || total_chunks > MAX_FILE_CHUNKS {
        return Err(Error::protocol(
            ErrorCode::BadRequest,
            "invalid total_chunks",
        ));
    }
    let expected = size.div_ceil(chunk_size) as u32;
    if expected != total_chunks && !(size == 0 && total_chunks == 1) {
        // Allow empty file as 1 empty chunk or 0 — require consistency for non-empty.
        if size > 0 {
            return Err(Error::protocol(
                ErrorCode::BadRequest,
                "total_chunks inconsistent with size",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::memory::MemoryTransferStore;
    use crate::types::file::FileStat;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemFiles {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
        begun: Mutex<Vec<String>>,
        aborted: Mutex<Vec<String>>,
        completed: Mutex<Vec<(String, String)>>,
    }

    #[async_trait]
    impl FileProvider for MemFiles {
        async fn stat(&self, file_id: &str) -> Result<FileStat> {
            let blobs = self.blobs.lock().unwrap();
            let data = blobs
                .get(file_id)
                .ok_or_else(|| Error::protocol(ErrorCode::NotFound, "file missing"))?;
            let chunk_size = 4u64;
            let total_chunks = data.len().div_ceil(chunk_size as usize).max(1) as u32;
            Ok(FileStat {
                file_id: file_id.to_string(),
                size: data.len() as u64,
                sha256: format!("sha-{file_id}"),
                chunk_size,
                total_chunks,
            })
        }

        async fn read_chunk(&self, file_id: &str, chunk_index: u32) -> Result<Vec<u8>> {
            let blobs = self.blobs.lock().unwrap();
            let data = blobs
                .get(file_id)
                .ok_or_else(|| Error::protocol(ErrorCode::NotFound, "file missing"))?;
            let chunk_size = 4usize;
            let start = chunk_index as usize * chunk_size;
            if start >= data.len() && !(data.is_empty() && chunk_index == 0) {
                return Err(Error::protocol(ErrorCode::BadRequest, "chunk oob"));
            }
            let end = (start + chunk_size).min(data.len());
            Ok(data.get(start..end).unwrap_or(&[]).to_vec())
        }
    }

    #[async_trait]
    impl FileReceiver for MemFiles {
        async fn begin(&self, meta: &FileStat) -> Result<crate::node::RecvBegin> {
            self.begun.lock().unwrap().push(meta.file_id.clone());
            self.blobs
                .lock()
                .unwrap()
                .entry(meta.file_id.clone())
                .or_default();
            Ok(crate::node::RecvBegin::Continue)
        }

        async fn write_chunk(&self, file_id: &str, chunk_index: u32, data: &[u8]) -> Result<()> {
            let mut blobs = self.blobs.lock().unwrap();
            let buf = blobs
                .get_mut(file_id)
                .ok_or_else(|| Error::protocol(ErrorCode::NotFound, "not begun"))?;
            let start = chunk_index as usize * 4;
            if buf.len() < start {
                buf.resize(start, 0);
            }
            if buf.len() < start + data.len() {
                buf.resize(start + data.len(), 0);
            }
            buf[start..start + data.len()].copy_from_slice(data);
            Ok(())
        }

        async fn complete(&self, file_id: &str, sha256: &str) -> Result<()> {
            self.completed
                .lock()
                .unwrap()
                .push((file_id.to_string(), sha256.to_string()));
            Ok(())
        }

        async fn abort(&self, file_id: &str) -> Result<()> {
            self.aborted.lock().unwrap().push(file_id.to_string());
            Ok(())
        }
    }

    fn mgr() -> (FileTransferManager<MemoryTransferStore>, Arc<MemFiles>, DeviceId) {
        let files = Arc::new(MemFiles::default());
        let store = Arc::new(MemoryTransferStore::default());
        (FileTransferManager::new(store), files, DeviceId::generate())
    }

    #[tokio::test]
    async fn upload_chunk_roundtrip_and_complete() {
        let (mgr, files, device) = mgr();
        let size = 10u64;
        let chunk_size = 4u64;
        let total_chunks = 3u32;
        let sha = "deadbeef";
        let record = mgr
            .prepare_upload(
                files.as_ref(),
                &device,
                "f1",
                size,
                sha,
                chunk_size,
                total_chunks,
            )
            .await
            .unwrap();
        assert_eq!(record.state, TransferState::Uploading);
        assert_eq!(record.owner_device_id.as_ref(), Some(&device));
        assert_eq!(files.begun.lock().unwrap().as_slice(), ["f1"]);

        let session_key = [9u8; KEY_LEN];
        let key = mgr.transfer_key(&session_key, &record.transfer_id).unwrap();
        let parts: [&[u8]; 3] = [b"aaaa", b"bbbb", b"cc"];
        for (i, part) in parts.iter().enumerate() {
            let sealed = mgr.seal_chunk(&key, &record, i as u32, part).unwrap();
            mgr.open_chunk(&key, files.as_ref(), &record, i as u32, &sealed)
                .await
                .unwrap();
        }
        let updated = mgr.get(&record.transfer_id).await.unwrap().unwrap();
        assert_eq!(updated.received_chunks, vec![0, 1, 2]);

        let done = mgr
            .complete(files.as_ref(), &device, &record.transfer_id, sha)
            .await
            .unwrap();
        assert_eq!(done.state, TransferState::Complete);
        assert_eq!(
            files.completed.lock().unwrap().as_slice(),
            [("f1".into(), sha.into())]
        );
    }

    #[tokio::test]
    async fn prepare_upload_resumes_active_transfer() {
        let (mgr, files, device) = mgr();
        let a = mgr
            .prepare_upload(files.as_ref(), &device, "same", 8, "sha1", 4, 2)
            .await
            .unwrap();
        let b = mgr
            .prepare_upload(files.as_ref(), &device, "same", 8, "sha1", 4, 2)
            .await
            .unwrap();
        assert_eq!(a.transfer_id, b.transfer_id);
        assert_eq!(files.begun.lock().unwrap().len(), 1);

        // 其他设备不能续上同一条传输记录。
        let other = DeviceId::generate();
        let c = mgr
            .prepare_upload(files.as_ref(), &other, "same", 8, "sha1", 4, 2)
            .await
            .unwrap();
        assert_ne!(a.transfer_id, c.transfer_id);
        assert_eq!(c.owner_device_id.as_ref(), Some(&other));
    }

    #[tokio::test]
    async fn prepare_upload_rejects_bad_params() {
        let (mgr, files, device) = mgr();
        let too_big = mgr
            .prepare_upload(
                files.as_ref(),
                &device,
                "x",
                MAX_FILE_SIZE + 1,
                "s",
                1024,
                1,
            )
            .await
            .unwrap_err();
        assert_eq!(too_big.code(), Some(ErrorCode::PayloadTooLarge));

        let bad_chunk = mgr
            .prepare_upload(files.as_ref(), &device, "x", 10, "s", 0, 1)
            .await
            .unwrap_err();
        assert_eq!(bad_chunk.code(), Some(ErrorCode::BadRequest));

        let inconsistent = mgr
            .prepare_upload(files.as_ref(), &device, "x", 10, "s", 4, 99)
            .await
            .unwrap_err();
        assert_eq!(inconsistent.code(), Some(ErrorCode::BadRequest));
        assert!(inconsistent.to_string().contains("total_chunks"));
    }

    #[tokio::test]
    async fn prepare_download_reads_provider_stat() {
        let (mgr, files, device) = mgr();
        files
            .blobs
            .lock()
            .unwrap()
            .insert("song".into(), b"0123456789".to_vec());
        let rec = mgr
            .prepare_download(files.as_ref(), &device, "song")
            .await
            .unwrap();
        assert_eq!(rec.direction, TransferDirection::Download);
        assert_eq!(rec.size, 10);
        assert_eq!(rec.total_chunks, 3);
        assert_eq!(rec.state, TransferState::Downloading);
        assert_eq!(rec.owner_device_id.as_ref(), Some(&device));
    }

    #[tokio::test]
    async fn open_chunk_rejects_tampered_ciphertext() {
        let (mgr, files, device) = mgr();
        let rec = mgr
            .prepare_upload(files.as_ref(), &device, "f", 4, "s", 4, 1)
            .await
            .unwrap();
        let key = mgr
            .transfer_key(&[1u8; KEY_LEN], &rec.transfer_id)
            .unwrap();
        let mut sealed = mgr.seal_chunk(&key, &rec, 0, b"data").unwrap();
        sealed[0] ^= 0xff;
        let err = mgr
            .open_chunk(&key, files.as_ref(), &rec, 0, &sealed)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::BadRequest));
    }

    #[tokio::test]
    async fn complete_requires_all_upload_chunks_and_matching_sha() {
        let (mgr, files, device) = mgr();
        let rec = mgr
            .prepare_upload(files.as_ref(), &device, "f", 8, "good", 4, 2)
            .await
            .unwrap();
        let key = mgr
            .transfer_key(&[2u8; KEY_LEN], &rec.transfer_id)
            .unwrap();
        let sealed = mgr.seal_chunk(&key, &rec, 0, b"1111").unwrap();
        mgr.open_chunk(&key, files.as_ref(), &rec, 0, &sealed)
            .await
            .unwrap();

        let missing = mgr
            .complete(files.as_ref(), &device, &rec.transfer_id, "good")
            .await
            .unwrap_err();
        assert!(missing.to_string().contains("missing chunks"));

        let sealed2 = mgr.seal_chunk(&key, &rec, 1, b"2222").unwrap();
        mgr.open_chunk(&key, files.as_ref(), &rec, 1, &sealed2)
            .await
            .unwrap();
        let bad_sha = mgr
            .complete(files.as_ref(), &device, &rec.transfer_id, "bad")
            .await
            .unwrap_err();
        assert!(bad_sha.to_string().contains("sha256 mismatch"));
    }

    #[tokio::test]
    async fn cancel_marks_transfer_and_blocks_further_chunks() {
        let store = Arc::new(MemoryTransferStore::default());
        let mgr = FileTransferManager::new(store);
        let files = Arc::new(MemFiles::default());
        let device = DeviceId::generate();
        let rec = mgr
            .prepare_upload(files.as_ref(), &device, "f", 4, "s", 4, 1)
            .await
            .unwrap();
        mgr.cancel(files.as_ref(), &device, &rec.transfer_id)
            .await
            .unwrap();
        assert_eq!(files.aborted.lock().unwrap().as_slice(), ["f"]);
        let cancelled = mgr.get(&rec.transfer_id).await.unwrap().unwrap();
        assert_eq!(cancelled.state, TransferState::Cancelled);

        let key = mgr
            .transfer_key(&[3u8; KEY_LEN], &rec.transfer_id)
            .unwrap();
        let sealed = mgr.seal_chunk(&key, &cancelled, 0, b"zzzz").unwrap();
        let err = mgr
            .open_chunk(&key, files.as_ref(), &cancelled, 0, &sealed)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("transfer not active"));
    }

    #[tokio::test]
    async fn expired_transfer_rejected() {
        let store = Arc::new(MemoryTransferStore::default());
        let mgr = FileTransferManager::new(store.clone());
        let files = Arc::new(MemFiles::default());
        let device = DeviceId::generate();
        let mut rec = mgr
            .prepare_upload(files.as_ref(), &device, "f", 4, "s", 4, 1)
            .await
            .unwrap();
        rec.expires_at = now_ms() - 1;
        store.put(&rec).await.unwrap();
        let key = mgr
            .transfer_key(&[4u8; KEY_LEN], &rec.transfer_id)
            .unwrap();
        let sealed = mgr.seal_chunk(&key, &rec, 0, b"zzzz").unwrap();
        let err = mgr
            .open_chunk(&key, files.as_ref(), &rec, 0, &sealed)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("transfer expired"));
    }

    #[tokio::test]
    async fn cancel_unknown_transfer_not_found() {
        let (mgr, files, device) = mgr();
        let err = mgr
            .cancel(files.as_ref(), &device, &TransferId::generate())
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::NotFound));
    }

    #[tokio::test]
    async fn get_for_device_rejects_other_owner() {
        let (mgr, files, device) = mgr();
        let rec = mgr
            .prepare_upload(files.as_ref(), &device, "f", 4, "s", 4, 1)
            .await
            .unwrap();
        let err = mgr
            .get_for_device(&rec.transfer_id, &DeviceId::generate())
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::Forbidden));
    }

    #[tokio::test]
    async fn download_read_sealed_chunk() {
        let (mgr, files, device) = mgr();
        files
            .blobs
            .lock()
            .unwrap()
            .insert("dl".into(), b"ABCDEFGH".to_vec());
        let rec = mgr
            .prepare_download(files.as_ref(), &device, "dl")
            .await
            .unwrap();
        let key = mgr
            .transfer_key(&[5u8; KEY_LEN], &rec.transfer_id)
            .unwrap();
        let sealed = mgr
            .read_sealed_chunk(&key, files.as_ref(), &rec, 0)
            .await
            .unwrap();
        let plain = decrypt_chunk(
            &key,
            &chunk_aad(&rec, 0),
            &sealed,
        )
        .unwrap();
        assert_eq!(plain, b"ABCD");
    }

    #[test]
    fn validate_file_params_table() {
        assert!(validate_file_params(0, 1024, 1).is_ok());
        assert!(validate_file_params(1024, 1024, 1).is_ok());
        assert!(validate_file_params(1025, 1024, 2).is_ok());
        assert!(validate_file_params(10, FILE_CHUNK_SIZE + 1, 1).is_err());
        assert!(validate_file_params(10, 4, 0).is_err());
        assert!(validate_file_params(10, 4, MAX_FILE_CHUNKS + 1).is_err());
    }
}
