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
use crate::runtime::mdns::{register_server, MdnsRegistration};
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
use std::sync::Arc;
use tokio::sync::oneshot;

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
    _mdns: Option<MdnsRegistration>,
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
            _mdns: None,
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
        // mDNS 失败不应阻断 HTTPS（仍可用手动 IP 加入）。
        let mdns = match register_server(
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
        self._mdns = mdns;
        self.runtime = Some(rt);
        // 给 bind 一点时间；失败时 smoke / 日志能尽快暴露
        std::thread::sleep(std::time::Duration::from_millis(200));
        eprintln!(
            "[lan-sync] server start returned (mdns={}, port={})",
            self._mdns.is_some(),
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
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            if let Some(rt) = self.runtime.as_ref() {
                let _ = rt.block_on(join);
            }
        }
        self._mdns = None;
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

