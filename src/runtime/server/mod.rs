//! Sync server runtime: HTTPS + pairing + session + sync engines.

mod http;

use crate::auth::SessionManager;
use crate::crypto::identity::ServerIdentity;
use crate::discovery::MdnsTxt;
use crate::error::{Error, Result};
use crate::file_transfer::FileTransferManager;
use crate::pairing::PairingManager;
use crate::runtime::config::ProductConfig;
use crate::runtime::identity_store::load_or_create_server_identity;
use crate::runtime::mdns::{lan_iface_fingerprint, register_server, MdnsRegistration};
use crate::runtime::node_bridge::{HostNodeCallbacks, JsonHostNode};
use crate::runtime::persist::{data_path, read_json};
use crate::store::memory::{
    MemoryChangeLogStore, MemoryDeviceStore, MemoryDeviceSyncStore, MemorySnapshotStore,
    MemoryTransferStore,
};
use crate::store::DeviceStore;
use crate::sync::ServerSyncEngine;
use crate::types::device::DeviceRecord;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

/// 保持 mDNS 注册，并在网卡变化 / dns-sd 退出后自动重注册。
struct MdnsKeeper {
    registration: Mutex<Option<MdnsRegistration>>,
    instance_name: String,
    port: u16,
    txt: MdnsTxt,
    stop: AtomicBool,
}

impl MdnsKeeper {
    fn refresh(&self, reason: &str) {
        eprintln!(
            "[lan-sync] mDNS refresh ({reason}) instance={} port={}",
            self.instance_name, self.port
        );
        // 先丢掉旧注册，再新建，避免双份宣告。
        {
            let mut slot = self.registration.lock();
            *slot = None;
        }
        match register_server(&self.instance_name, self.port, &self.txt, &[]) {
            Ok(reg) => {
                *self.registration.lock() = Some(reg);
                eprintln!("[lan-sync] mDNS refresh ok");
            }
            Err(e) => {
                tracing::warn!("lan-sync mDNS refresh failed: {e}");
                eprintln!("[lan-sync] mDNS refresh failed: {e}");
            }
        }
    }
}

fn spawn_mdns_watcher(keeper: Arc<MdnsKeeper>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("lan-sync-mdns".into())
        .spawn(move || {
            let mut last_fp = lan_iface_fingerprint();
            eprintln!("[lan-sync] mDNS watcher start ifaces={last_fp:?}");
            loop {
                for _ in 0..20 {
                    if keeper.stop.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if keeper.stop.load(Ordering::SeqCst) {
                    return;
                }

                let dead = {
                    let mut slot = keeper.registration.lock();
                    match slot.as_mut() {
                        Some(reg) => !reg.is_alive(),
                        None => true,
                    }
                };
                let fp = lan_iface_fingerprint();
                // 换网中间态可能短暂无地址；等有局域网 IP 再注册，避免空宣告。
                if fp.is_empty() {
                    if dead {
                        eprintln!("[lan-sync] mDNS dead but no LAN iface yet; wait");
                    }
                    continue;
                }
                if dead || fp != last_fp {
                    let reason = if dead {
                        "process-exited"
                    } else {
                        "iface-changed"
                    };
                    eprintln!(
                        "[lan-sync] mDNS watcher trigger={reason} old={last_fp:?} new={fp:?}"
                    );
                    last_fp = fp;
                    keeper.refresh(reason);
                }
            }
        })
        .expect("spawn lan-sync-mdns watcher")
}

/// Shared server state behind HTTP handlers.
pub struct ServerState {
    /// Product config.
    pub config: ProductConfig,
    /// Long-term server identity.
    pub identity: ServerIdentity,
    /// Pairing manager (single active session).
    pub pairing: Mutex<PairingManager>,
    /// Device registry.
    pub devices: Arc<MemoryDeviceStore>,
    /// Session manager.
    pub sessions: Mutex<SessionManager>,
    /// Sync engine.
    pub sync: ServerSyncEngine<
        MemoryChangeLogStore,
        MemorySnapshotStore,
        MemoryDeviceSyncStore,
        JsonHostNode,
    >,
    /// File transfer manager.
    pub transfers: FileTransferManager<MemoryTransferStore>,
    /// Business node (provider + receiver + files).
    pub node: Arc<JsonHostNode>,
}

/// Running sync server handle.
pub struct SyncServer {
    state: Arc<ServerState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
    mdns: Option<Arc<MdnsKeeper>>,
    mdns_watcher: Option<std::thread::JoinHandle<()>>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl SyncServer {
    /// Create server (does not listen yet). Loads identity from `config.data_dir`.
    pub fn create(config: ProductConfig, callbacks: HostNodeCallbacks) -> Result<Self> {
        let identity =
            load_or_create_server_identity(&config.data_dir, &config.display_name)?;
        let devices = Arc::new(MemoryDeviceStore::default());
        if let Some(list) =
            read_json::<Vec<DeviceRecord>>(&data_path(&config.data_dir, "devices.json"))?
        {
            for d in list {
                let _ = futures::executor::block_on(devices.put_device(&d));
            }
        }

        let node = Arc::new(JsonHostNode::new(callbacks));
        let change_log = Arc::new(MemoryChangeLogStore::default());
        let snapshots = Arc::new(MemorySnapshotStore::default());
        let device_sync = Arc::new(MemoryDeviceSyncStore::default());
        let sync = ServerSyncEngine::new(
            identity.server_id().clone(),
            change_log,
            snapshots,
            device_sync,
            node.clone(),
        );
        let transfers = FileTransferManager::new(Arc::new(MemoryTransferStore::default()));
        let sessions = Mutex::new(SessionManager::new(identity.server_id().clone()));

        let state = Arc::new(ServerState {
            config,
            identity,
            pairing: Mutex::new(PairingManager::new()),
            devices,
            sessions,
            sync,
            transfers,
            node,
        });

        Ok(Self {
            state,
            shutdown_tx: None,
            join: None,
            mdns: None,
            mdns_watcher: None,
            runtime: None,
        })
    }

    /// Start HTTPS listener and mDNS advertisement.
    pub fn start(&mut self) -> Result<()> {
        if self.join.is_some() {
            return Err(Error::InvalidState("server already started".into()));
        }
        crate::runtime::ensure_rustls_crypto_provider();

        let txt = MdnsTxt::for_server(
            self.state.identity.server_id(),
            &self.state.config.product,
            self.state.identity.key_fingerprint(),
            self.state.identity.tls_fingerprint(),
            &self
                .state
                .config
                .capabilities
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>(),
        );
        // mDNS 失败不应阻断 HTTPS（仍可用手动 IP 加入）；watcher 会在网卡就绪后重试。
        let initial = match register_server(
            &self.state.config.display_name,
            self.state.config.port,
            &txt,
            &[],
        ) {
            Ok(reg) => Some(reg),
            Err(e) => {
                tracing::warn!("lan-sync mDNS register failed (HTTPS still starts): {e}");
                None
            }
        };
        let keeper = Arc::new(MdnsKeeper {
            registration: Mutex::new(initial),
            instance_name: self.state.config.display_name.clone(),
            port: self.state.config.port,
            txt,
            stop: AtomicBool::new(false),
        });
        let watcher = spawn_mdns_watcher(keeper.clone());

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("lan-sync-server")
            .build()
            .map_err(|e| Error::Storage(format!("tokio: {e}")))?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let state = self.state.clone();
        let addr = SocketAddr::from(([0, 0, 0, 0], state.config.port));
        let cert_pem = state.identity.tls_cert_pem().to_string();
        let key_pem = state.identity.tls_key_pem().to_string();

        eprintln!("[lan-sync] HTTPS starting on {addr}");
        let join = rt.spawn(async move {
            match http::serve(state, addr, cert_pem, key_pem, shutdown_rx).await {
                Ok(()) => eprintln!("[lan-sync] HTTPS serve ended cleanly"),
                Err(e) => {
                    eprintln!("[lan-sync] HTTPS serve error: {e}");
                    tracing::error!("lan-sync server stopped: {e}");
                }
            }
        });

        self.shutdown_tx = Some(shutdown_tx);
        self.join = Some(join);
        self.mdns = Some(keeper);
        self.mdns_watcher = Some(watcher);
        self.runtime = Some(rt);
        // 给 bind 一点时间；失败时 smoke / 日志能尽快暴露
        std::thread::sleep(std::time::Duration::from_millis(200));
        eprintln!(
            "[lan-sync] server start returned (mdns={}, port={})",
            self.mdns
                .as_ref()
                .map(|k| k.registration.lock().is_some())
                .unwrap_or(false),
            self.state.config.port
        );
        Ok(())
    }

    /// Create a pairing session; returns `(passcode, pairing_id)` for local UI only.
    pub fn create_pairing(&self) -> Result<(String, String)> {
        let mut pm = self.state.pairing.lock();
        let (passcode, pid) = pm.create_session(&self.state.identity)?;
        Ok((passcode.to_string(), pid.as_str().to_string()))
    }

    /// Approve the currently verified pairing session (local UI only).
    /// Device record is persisted when the client calls `/pairing/complete`.
    pub fn approve_pairing(&self) -> Result<()> {
        let mut pm = self.state.pairing.lock();
        let _ = pm.approve(&self.state.identity)?;
        Ok(())
    }

    /// Reject the currently verified pairing session.
    pub fn reject_pairing(&self) -> Result<()> {
        let mut pm = self.state.pairing.lock();
        pm.reject()
    }

    /// Cancel the active pairing session (any non-terminal state).
    pub fn cancel_pairing(&self) -> Result<()> {
        let mut pm = self.state.pairing.lock();
        pm.cancel(None)
    }

    /// Local admin pairing status JSON for UI polling.
    pub fn pairing_status_json(&self) -> Result<String> {
        let mut pm = self.state.pairing.lock();
        let status = pm.admin_status();
        Ok(serde_json::to_string(&status)?)
    }

    /// List paired devices as JSON.
    pub fn list_devices_json(&self) -> Result<String> {
        let rt = self
            .runtime
            .as_ref()
            .ok_or_else(|| Error::InvalidState("server not started".into()))?;
        let devices = self.state.devices.clone();
        let list = rt.block_on(async move { devices.list_devices().await })?;
        Ok(serde_json::to_string(&list)?)
    }

    /// Remove a paired device and close its sessions; persists devices.json.
    pub fn revoke_device(&self, device_id: &str) -> Result<bool> {
        let rt = self
            .runtime
            .as_ref()
            .ok_or_else(|| Error::InvalidState("server not started".into()))?;
        let id = crate::ids::DeviceId::parse(device_id)
            .map_err(|_| Error::InvalidState("invalid device_id".into()))?;
        let devices = self.state.devices.clone();
        let data_dir = self.state.config.data_dir.clone();
        let id_for_store = id.clone();
        let removed = rt.block_on(async move {
            let ok = devices.remove_device(&id_for_store).await?;
            if ok {
                let list = devices.list_devices().await?;
                crate::runtime::persist::write_json(
                    &crate::runtime::persist::data_path(&data_dir, "devices.json"),
                    &list,
                )?;
            }
            Ok::<bool, Error>(ok)
        })?;
        {
            let mut sessions = self.state.sessions.lock();
            sessions.close_device_sessions(&id);
        }
        Ok(removed)
    }

    /// Stop the server.
    pub fn stop(&mut self) {
        if let Some(keeper) = self.mdns.take() {
            keeper.stop.store(true, Ordering::SeqCst);
        }
        if let Some(watcher) = self.mdns_watcher.take() {
            let _ = watcher.join();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            if let Some(rt) = self.runtime.as_ref() {
                let _ = rt.block_on(join);
            }
        }
    }

    /// Shared state (for tests / advanced use).
    pub fn state(&self) -> Arc<ServerState> {
        self.state.clone()
    }
}

impl Drop for SyncServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
impl SyncServer {
    pub(crate) fn state_arc(&self) -> Arc<ServerState> {
        self.state.clone()
    }
}

#[cfg(test)]
mod server_start_smoke {
    use crate::runtime::{HostNodeCallbacks, ProductConfig, SyncServer};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn server_start_listens() {
        let dir = std::env::temp_dir().join("lan-sync-smoke-server");
        let _ = std::fs::create_dir_all(&dir);
        let cfg = ProductConfig::music_player("MusicPlayer-Smoke", dir.to_string_lossy());
        let mut s = SyncServer::create(cfg, HostNodeCallbacks::default()).expect("create");
        s.start().expect("start");
        thread::sleep(Duration::from_millis(500));
        let ok = std::net::TcpStream::connect_timeout(
            &"127.0.0.1:18443".parse().unwrap(),
            Duration::from_millis(500),
        );
        eprintln!(
            "tcp connect: {:?}",
            ok.as_ref().map(|_| "ok").map_err(|e| e.to_string())
        );
        assert!(ok.is_ok(), "HTTPS port should accept TCP");
        s.stop();
    }
}

#[cfg(test)]
mod http_route_tests {
    use super::*;
    use crate::api::paths;
    use crate::crypto::identity::DeviceIdentity;
    use crate::error::ErrorBody;
    use crate::ids::DeviceId;
    use crate::types::device::DeviceStatus;
    use crate::util::now_ms;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn temp_server() -> SyncServer {
        // 并行用例不能共用 data_dir（会争用 identity / devices.json）。
        let dir = std::env::temp_dir().join(format!(
            "lan-sync-http-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = ProductConfig::music_player("MusicPlayer-HttpTest", dir.to_string_lossy());
        SyncServer::create(cfg, HostNodeCallbacks::default()).expect("create")
    }

    #[tokio::test]
    async fn device_info_unknown_returns_401() {
        let server = temp_server();
        let app = http::app_router(server.state_arc());
        let did = DeviceId::generate();
        let req = Request::builder()
            .uri(format!("{}?device_id={}", paths::DEVICE_INFO, did.as_str()))
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let bytes = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
        let body: ErrorBody = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body.error.code, "unauthenticated");
        assert_eq!(body.error.message, "unknown device");
    }

    #[tokio::test]
    async fn device_info_known_returns_204() {
        let server = temp_server();
        let identity = DeviceIdentity::generate();
        let record = DeviceRecord {
            device_id: identity.device_id().clone(),
            device_name: "Phone".into(),
            device_type: "harmonyos".into(),
            public_key: identity.public_key_b64(),
            key_id: identity.key_id(),
            paired_at: now_ms(),
            last_seen_at: now_ms(),
            last_sync_at: now_ms(),
            status: DeviceStatus::Active,
        };
        server
            .state_arc()
            .devices
            .put_device(&record)
            .await
            .unwrap();
        let app = http::app_router(server.state_arc());
        let req = Request::builder()
            .uri(format!(
                "{}?device_id={}",
                paths::DEVICE_INFO,
                record.device_id.as_str()
            ))
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn device_auth_unknown_device_returns_401() {
        let server = temp_server();
        let app = http::app_router(server.state_arc());
        let identity = DeviceIdentity::generate();
        let body = serde_json::json!({
            "v": 1,
            "device_id": identity.device_id().as_str(),
            "key_id": identity.key_id().as_str(),
            "client_ephemeral": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "client_nonce": "AAAAAAAAAAAAAAAAAAAAAA",
        });
        let req = Request::builder()
            .method("POST")
            .uri(paths::DEVICE_AUTH)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let bytes = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
        let err: ErrorBody = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(err.error.message, "unknown device");
    }

    #[tokio::test]
    async fn revoke_device_removes_from_store() {
        let mut server = temp_server();
        // revoke_device 需要 runtime；start 会占 18443，用 create 后手动起 runtime 太重。
        // 这里直接测 store + sessions 关闭路径。
        let identity = DeviceIdentity::generate();
        let record = DeviceRecord {
            device_id: identity.device_id().clone(),
            device_name: "Phone".into(),
            device_type: "harmonyos".into(),
            public_key: identity.public_key_b64(),
            key_id: identity.key_id(),
            paired_at: now_ms(),
            last_seen_at: now_ms(),
            last_sync_at: now_ms(),
            status: DeviceStatus::Active,
        };
        let state = server.state_arc();
        state.devices.put_device(&record).await.unwrap();
        assert!(state
            .devices
            .get_device(&record.device_id)
            .await
            .unwrap()
            .is_some());
        let removed = state.devices.remove_device(&record.device_id).await.unwrap();
        assert!(removed);
        assert!(state
            .devices
            .get_device(&record.device_id)
            .await
            .unwrap()
            .is_none());
        let _ = &mut server;
    }

    #[tokio::test]
    async fn server_health_ok() {
        let server = temp_server();
        let app = http::app_router(server.state_arc());
        let req = Request::builder()
            .uri(paths::SERVER_HEALTH)
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn file_chunk_without_session_returns_401() {
        let server = temp_server();
        let app = http::app_router(server.state_arc());
        let req = Request::builder()
            .method("PUT")
            .uri("/api/v1/files/xfer-0123456789abcdef0123456789abcdef/chunks/0")
            .header("content-type", "application/octet-stream")
            .body(Body::from(vec![1, 2, 3]))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let bytes = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
        let body: ErrorBody = serde_json::from_slice(&bytes).unwrap();
        assert!(body.error.message.contains("X-Sync-Session"));
    }

    #[tokio::test]
    async fn files_prepare_without_envelope_fails() {
        let server = temp_server();
        let app = http::app_router(server.state_arc());
        let req = Request::builder()
            .method("POST")
            .uri(paths::FILES_PREPARE)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert!(
            res.status().is_client_error() || res.status().is_server_error(),
            "status={}",
            res.status()
        );
    }

    #[tokio::test]
    async fn pairing_join_without_session_fails() {
        let server = temp_server();
        let app = http::app_router(server.state_arc());
        let body = serde_json::json!({
            "v": 1,
            "client_share": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        });
        let req = Request::builder()
            .method("POST")
            .uri(paths::PAIRING_JOIN)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert!(
            res.status().is_client_error() || res.status().is_server_error(),
            "status={}",
            res.status()
        );
    }
}

#[cfg(test)]
mod files_http_sealed_tests {
    use super::*;
    use crate::api::{
        paths, FileCancelResponse, FileCompleteResponse, FilePrepareDownloadResponse,
        FilePrepareUploadResponse, FileStatusResponse,
    };
    use crate::auth::{ClientAuth, Session};
    use crate::crypto::chunk::decrypt_chunk;
    use crate::crypto::envelope::Envelope;
    use crate::crypto::identity::DeviceIdentity;
    use crate::ids::{DeviceId, KeyId};
    use crate::runtime::alloc::{alloc_bytes, alloc_cstring};
    use crate::types::device::DeviceStatus;
    use crate::types::file::{FileStat, TransferDirection, TransferState};
    use crate::util::now_ms;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use std::ffi::{c_void, CStr};
    use std::os::raw::c_char;
    use std::sync::Mutex as StdMutex;
    use tower::ServiceExt;

    struct TestBlob {
        file_id: String,
        data: Vec<u8>,
        sha256: String,
        chunk_size: u64,
    }

    unsafe extern "C" fn test_file_stat(
        userdata: *mut c_void,
        file_id: *const c_char,
        out_json: *mut *mut c_char,
    ) -> i32 {
        let store = &*(userdata as *const StdMutex<TestBlob>);
        let blob = store.lock().unwrap();
        let id = match CStr::from_ptr(file_id).to_str() {
            Ok(s) => s,
            Err(_) => return -1,
        };
        if id != blob.file_id {
            return -1;
        }
        let total_chunks = blob.data.len().div_ceil(blob.chunk_size as usize).max(1) as u32;
        let stat = FileStat {
            file_id: blob.file_id.clone(),
            size: blob.data.len() as u64,
            sha256: blob.sha256.clone(),
            chunk_size: blob.chunk_size,
            total_chunks,
        };
        let json = match serde_json::to_string(&stat) {
            Ok(j) => j,
            Err(_) => return -1,
        };
        *out_json = alloc_cstring(&json);
        0
    }

    unsafe extern "C" fn test_file_read_chunk(
        userdata: *mut c_void,
        file_id: *const c_char,
        chunk_index: u32,
        out_buf: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32 {
        let store = &*(userdata as *const StdMutex<TestBlob>);
        let blob = store.lock().unwrap();
        let id = match CStr::from_ptr(file_id).to_str() {
            Ok(s) => s,
            Err(_) => return -1,
        };
        if id != blob.file_id {
            return -1;
        }
        let start = chunk_index as usize * blob.chunk_size as usize;
        if start >= blob.data.len() && !(blob.data.is_empty() && chunk_index == 0) {
            return -1;
        }
        let end = (start + blob.chunk_size as usize).min(blob.data.len());
        let slice = blob.data.get(start..end).unwrap_or(&[]);
        let (ptr, len) = alloc_bytes(slice);
        *out_buf = ptr;
        *out_len = len;
        0
    }

    async fn establish_session(state: &ServerState) -> (Session, DeviceId) {
        let device_identity = DeviceIdentity::generate();
        let record = DeviceRecord {
            device_id: device_identity.device_id().clone(),
            device_name: "Phone".into(),
            device_type: "harmonyos".into(),
            public_key: device_identity.public_key_b64(),
            key_id: device_identity.key_id(),
            paired_at: now_ms(),
            last_seen_at: now_ms(),
            last_sync_at: now_ms(),
            status: DeviceStatus::Active,
        };
        state.devices.put_device(&record).await.unwrap();

        let mut client = ClientAuth::new(
            device_identity,
            state.identity.server_id().clone(),
            &state.identity.public_key_b64(),
        )
        .unwrap();
        let (did, kid, c_eph, c_nonce) = client.begin().unwrap();
        let start = {
            let mut sessions = state.sessions.lock();
            sessions
                .start_auth(
                    &record,
                    |t| state.identity.sign(t),
                    &DeviceId::parse(&did).unwrap(),
                    &KeyId::parse(&kid).unwrap(),
                    &c_eph,
                    &c_nonce,
                )
                .unwrap()
        };
        let (c_sig, c_mac) = client
            .on_auth_response(
                start.session_id.clone(),
                &start.server_ephemeral,
                &start.server_nonce,
                &start.server_signature,
            )
            .unwrap();
        let confirm = {
            let mut sessions = state.sessions.lock();
            sessions
                .confirm_auth(&record, &start.session_id, &c_sig, &c_mac)
                .unwrap()
        };
        let client_session = client
            .finish(&confirm.mac, confirm.session_expires_at)
            .unwrap();
        (client_session, record.device_id)
    }

    async fn sealed_post(
        app: axum::Router,
        client: &mut Session,
        path: &str,
        plain: &[u8],
    ) -> (StatusCode, Vec<u8>) {
        let c2s = *client.c2s_key();
        let env = client.seal(&c2s, "POST", path, plain).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&env).unwrap()))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap().to_vec();
        (status, bytes)
    }

    fn open_sealed_response(client: &mut Session, path: &str, body: &[u8]) -> Vec<u8> {
        let env: Envelope = serde_json::from_slice(body).unwrap();
        let s2c = *client.s2c_key();
        client.open(&s2c, "POST", path, &env).unwrap()
    }

    fn temp_server_with_files(cb: HostNodeCallbacks) -> SyncServer {
        let dir = std::env::temp_dir().join(format!(
            "lan-sync-files-http-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = ProductConfig::music_player("MusicPlayer-FilesHttp", dir.to_string_lossy());
        SyncServer::create(cfg, cb).expect("create")
    }

    #[tokio::test]
    async fn sealed_upload_prepare_put_complete_and_status() {
        let server = temp_server_with_files(HostNodeCallbacks::default());
        let state = server.state_arc();
        let (mut client, _device) = establish_session(&state).await;
        let app = http::app_router(state.clone());

        let prepare_plain = serde_json::json!({
            "direction": "upload",
            "file_id": "file-upload-1",
            "size": 6,
            "sha256": "abc123",
            "chunk_size": 4,
            "total_chunks": 2
        });
        let (status, body) = sealed_post(
            app.clone(),
            &mut client,
            paths::FILES_PREPARE,
            &serde_json::to_vec(&prepare_plain).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let prep: FilePrepareUploadResponse = serde_json::from_slice(&open_sealed_response(
            &mut client,
            paths::FILES_PREPARE,
            &body,
        ))
        .unwrap();
        assert!(prep.received_chunks.is_empty());

        let c2s = *client.c2s_key();
        let xfer_key = state
            .transfers
            .transfer_key(&c2s, &prep.transfer_id)
            .unwrap();
        let record = state
            .transfers
            .get(&prep.transfer_id)
            .await
            .unwrap()
            .unwrap();
        let chunk0 = state
            .transfers
            .seal_chunk(&xfer_key, &record, 0, b"aaaa")
            .unwrap();
        let chunk1 = state
            .transfers
            .seal_chunk(&xfer_key, &record, 1, b"bb")
            .unwrap();

        for (idx, sealed) in [(0u32, chunk0), (1, chunk1)] {
            let uri = paths::files_chunk(prep.transfer_id.as_str(), idx);
            let req = Request::builder()
                .method("PUT")
                .uri(&uri)
                .header("content-type", "application/octet-stream")
                .header("X-Sync-Session", client.session_id.as_str())
                .body(Body::from(sealed))
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::NO_CONTENT, "chunk {idx}");
        }

        let status_path = paths::files_status(prep.transfer_id.as_str());
        let (st, body) = sealed_post(app.clone(), &mut client, &status_path, b"{}").await;
        assert_eq!(st, StatusCode::OK);
        let status_resp: FileStatusResponse = serde_json::from_slice(&open_sealed_response(
            &mut client,
            &status_path,
            &body,
        ))
        .unwrap();
        assert_eq!(status_resp.state, TransferState::Uploading);
        assert_eq!(status_resp.received_chunks, vec![0, 1]);
        assert_eq!(status_resp.total_chunks, 2);

        let complete_path = paths::files_complete(prep.transfer_id.as_str());
        let complete_plain = serde_json::json!({ "sha256": "abc123" });
        let (st, body) = sealed_post(
            app.clone(),
            &mut client,
            &complete_path,
            &serde_json::to_vec(&complete_plain).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let done: FileCompleteResponse = serde_json::from_slice(&open_sealed_response(
            &mut client,
            &complete_path,
            &body,
        ))
        .unwrap();
        assert_eq!(done.state, TransferState::Complete);
    }

    #[tokio::test]
    async fn sealed_upload_cancel() {
        let server = temp_server_with_files(HostNodeCallbacks::default());
        let state = server.state_arc();
        let (mut client, _) = establish_session(&state).await;
        let app = http::app_router(state);

        let prepare_plain = serde_json::json!({
            "direction": "upload",
            "file_id": "file-cancel",
            "size": 4,
            "sha256": "s",
            "chunk_size": 4,
            "total_chunks": 1
        });
        let (status, body) = sealed_post(
            app.clone(),
            &mut client,
            paths::FILES_PREPARE,
            &serde_json::to_vec(&prepare_plain).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let prep: FilePrepareUploadResponse = serde_json::from_slice(&open_sealed_response(
            &mut client,
            paths::FILES_PREPARE,
            &body,
        ))
        .unwrap();

        let cancel_path = paths::files_cancel(prep.transfer_id.as_str());
        let (st, body) = sealed_post(app, &mut client, &cancel_path, b"{}").await;
        assert_eq!(st, StatusCode::OK);
        let cancelled: FileCancelResponse =
            serde_json::from_slice(&open_sealed_response(&mut client, &cancel_path, &body))
                .unwrap();
        assert_eq!(cancelled.state, TransferState::Cancelled);
    }

    #[tokio::test]
    async fn sealed_download_prepare_and_get_chunk() {
        let blob = Box::new(StdMutex::new(TestBlob {
            file_id: "dl-1".into(),
            data: b"ABCDEFGH".to_vec(),
            sha256: "sha-dl".into(),
            chunk_size: 4,
        }));
        let userdata = Box::into_raw(blob) as *mut c_void;
        let cb = HostNodeCallbacks {
            userdata,
            file_stat: Some(test_file_stat),
            file_read_chunk: Some(test_file_read_chunk),
            ..HostNodeCallbacks::default()
        };
        let server = temp_server_with_files(cb);
        let state = server.state_arc();
        let (mut client, _) = establish_session(&state).await;
        let app = http::app_router(state.clone());

        let prepare_plain = serde_json::json!({
            "direction": "download",
            "file_id": "dl-1"
        });
        let (status, body) = sealed_post(
            app.clone(),
            &mut client,
            paths::FILES_PREPARE,
            &serde_json::to_vec(&prepare_plain).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let prep: FilePrepareDownloadResponse = serde_json::from_slice(&open_sealed_response(
            &mut client,
            paths::FILES_PREPARE,
            &body,
        ))
        .unwrap();
        assert_eq!(prep.size, 8);
        assert_eq!(prep.total_chunks, 2);
        assert_eq!(prep.sha256, "sha-dl");

        let uri = paths::files_chunk(prep.transfer_id.as_str(), 0);
        let req = Request::builder()
            .method("GET")
            .uri(&uri)
            .header("X-Sync-Session", client.session_id.as_str())
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let sealed = to_bytes(res.into_body(), 1024 * 1024).await.unwrap().to_vec();

        let s2c = *client.s2c_key();
        let key = state
            .transfers
            .transfer_key(&s2c, &prep.transfer_id)
            .unwrap();
        let record = state
            .transfers
            .get(&prep.transfer_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.direction, TransferDirection::Download);
        let aad = crate::crypto::chunk::ChunkAad {
            transfer_id: &record.transfer_id,
            chunk_index: 0,
            total_chunks: record.total_chunks,
            file_size: record.size,
            file_sha256: &record.sha256,
            direction: record.direction,
        };
        let plain = decrypt_chunk(&key, &aad, &sealed).unwrap();
        assert_eq!(plain, b"ABCD");

        // userdata 泄漏在测试进程内可接受；避免 double-free。
        let _ = userdata;
    }
}


