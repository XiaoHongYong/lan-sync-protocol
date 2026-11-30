//! Sync client runtime: discovery, pairing, auth, sync cycle.

use crate::api::{
    paths, DeviceAuthConfirmRequest, DeviceAuthRequest, DeviceAuthResponse, FileCancelResponse,
    FileCompleteRequest, FileCompleteResponse, FilePrepareDownloadResponse, FilePrepareRequest,
    PairingConfirmRequest, PairingIdRequest, PairingJoinRequest, PairingJoinResponse,
    SyncPullRequest, SyncPushRequest, SyncSnapshotRequest, SyncStatusRequest, API_V,
};
use crate::auth::{ClientAuth, Session};
use crate::constants::KEY_LEN;
use crate::crypto::chunk::{decrypt_chunk, derive_transfer_key, ChunkAad};
use crate::crypto::envelope::Envelope;
use crate::crypto::identity::DeviceIdentity;
use crate::discovery::{filter_paired, filter_unpaired, CandidateFilter, ServerCandidate, ServerInfo};
use crate::error::{Error, ErrorCode, Result};
use crate::ids::ServerId;
use crate::node::{ContentProvider, FileReceiver, RecvBegin};
use crate::pairing::ClientPairing;
use crate::runtime::config::ProductConfig;
use crate::runtime::identity_store::load_or_create_device_identity;
use crate::runtime::mdns::browse_servers;
use crate::runtime::node_bridge::{HostNodeCallbacks, HostTx, JsonHostNode};
use crate::runtime::persist::{data_path, read_json, write_json};
use crate::store::memory::{MemoryCursorStore, MemoryOutboxStore, MemoryPairingStore};
use crate::store::{OutboxStore, PairingStore};
use crate::sync::{ClientSyncEngine, PushOutcome, SnapshotPageResponse, SyncStatus};
use crate::types::change::LocalChange;
use crate::types::device::PairingRecord;
use crate::types::file::{FileStat, TransferDirection, TransferState};
use crate::types::sync::{OutboxEntry, OutboxStatus, PullResponse};
use crate::util::now_ms;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

/// Running sync client.
pub struct SyncClient {
    config: ProductConfig,
    identity: Mutex<DeviceIdentity>,
    node: Arc<JsonHostNode>,
    pairing_store: Arc<MemoryPairingStore>,
    outbox: Arc<MemoryOutboxStore>,
    cursor: Arc<MemoryCursorStore>,
    session: Mutex<Option<ClientSession>>,
    runtime: tokio::runtime::Runtime,
    discovered: Mutex<Vec<ServerCandidate>>,
}

struct ClientSession {
    http: reqwest::Client,
    base_url: String,
    session: Session,
}

impl SyncClient {
    /// Create a client bound to `config.data_dir`.
    pub fn create(config: ProductConfig, callbacks: HostNodeCallbacks) -> Result<Self> {
        crate::runtime::ensure_rustls_crypto_provider();
        let identity = load_or_create_device_identity(&config.data_dir)?;
        let pairing_store = Arc::new(MemoryPairingStore::default());
        if let Some(mut rec) =
            read_json::<PairingRecord>(&data_path(&config.data_dir, "pairing.json"))?
        {
            // 历史文件可能含 last_host；加载即清除，后续连接只靠发现。
            if rec.last_host.is_some() || rec.last_port.is_some() {
                rec.last_host = None;
                rec.last_port = None;
                let _ = write_json(&data_path(&config.data_dir, "pairing.json"), &rec);
            }
            let store = pairing_store.clone();
            futures::executor::block_on(async move { store.save_pairing(&rec).await })?;
        }
        let node = Arc::new(JsonHostNode::new(callbacks));
        let outbox = Arc::new(MemoryOutboxStore::default());
        let cursor = Arc::new(MemoryCursorStore::default());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("lan-sync-client")
            .build()
            .map_err(|e| Error::Storage(format!("tokio: {e}")))?;

        Ok(Self {
            config,
            identity: Mutex::new(identity),
            node,
            pairing_store,
            outbox,
            cursor,
            session: Mutex::new(None),
            runtime,
            discovered: Mutex::new(Vec::new()),
        })
    }

    fn engine(&self) -> ClientSyncEngine<MemoryOutboxStore, MemoryCursorStore, JsonHostNode> {
        ClientSyncEngine::new(
            self.identity.lock().device_id().clone(),
            self.outbox.clone(),
            self.cursor.clone(),
            self.node.clone(),
        )
    }

    /// Browse mDNS and cache candidates; returns JSON array.
    pub fn discover(&self, timeout_ms: u64) -> Result<String> {
        crate::runtime::ensure_rustls_crypto_provider();
        let caps: Vec<&str> = self
            .config
            .capabilities
            .iter()
            .map(|s| s.as_str())
            .collect();
        eprintln!(
            "[lan-sync] discover begin timeout_ms={} product={}",
            timeout_ms, self.config.product
        );
        let all = browse_servers(Duration::from_millis(timeout_ms))?;
        let raw_count = all.len();
        let pairing = self
            .runtime
            .block_on(async { self.pairing_store.load_pairing().await })?;

        let filtered = if let Some(ref p) = pairing {
            all.into_iter()
                .filter(|c| filter_paired(c, p) == CandidateFilter::Accept)
                .collect::<Vec<_>>()
        } else {
            filter_unpaired(&all, &self.config.product, &caps)
        };

        eprintln!(
            "[lan-sync] discover filter product={} caps={:?} raw={} filtered={} paired={}",
            self.config.product,
            caps,
            raw_count,
            filtered.len(),
            pairing.is_some()
        );
        tracing::info!(
            target: "lan_sync_mdns",
            product = %self.config.product,
            raw = raw_count,
            filtered = filtered.len(),
            paired = pairing.is_some(),
            "discover filter result"
        );

        let mut discovered = self.discovered.lock();
        // 强制用本次 browse 结果覆盖同 sid（含地址），避免粘住换网前的旧 IP。
        for c in filtered {
            if let Some(existing) = discovered.iter_mut().find(|x| x.txt.sid == c.txt.sid) {
                *existing = c;
            } else {
                discovered.push(c);
            }
        }
        Ok(serde_json::to_string(&*discovered)?)
    }

    /// Manual candidate from host:port (fetches `/server/info`).
    pub fn add_manual_server(&self, host: &str, port: u16) -> Result<String> {
        let info: ServerInfo = self.runtime.block_on(async {
            let client = bootstrap_http()?;
            let url = https_url(host, port, paths::SERVER_INFO)?;
            let resp = client
                .get(&url)
                .send()
                .await
                .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
            if !resp.status().is_success() {
                return Err(Error::protocol(
                    ErrorCode::Internal,
                    format!("server info HTTP {}", resp.status()),
                ));
            }
            resp.json()
                .await
                .map_err(|e| Error::Storage(format!("json: {e}")))
        })?;

        let (norm_host, norm_port) = normalize_endpoint(host, port)?;
        let caps: Vec<&str> = info.capabilities.iter().map(|s| s.as_str()).collect();
        let candidate = ServerCandidate {
            instance_name: info.server_name.clone(),
            addresses: vec![norm_host.clone()],
            port: norm_port,
            txt: crate::discovery::MdnsTxt::for_server(
                &info.server_id,
                &info.product,
                &info.public_key_fingerprint,
                &info.tls_certificate_sha256,
                &caps,
            ),
        };
        {
            let mut discovered = self.discovered.lock();
            discovered.retain(|c| c.txt.sid != candidate.txt.sid);
            discovered.push(candidate.clone());
        }
        Ok(serde_json::to_string(&candidate)?)
    }

    /// Pair with a discovered/manual server using the passcode shown on the server UI.
    pub fn pair(&self, server_id: &str, passcode: &str) -> Result<()> {
        let sid = ServerId::parse(server_id)?;
        let candidate = self
            .discovered
            .lock()
            .iter()
            .find(|c| c.txt.sid == sid)
            .cloned()
            .ok_or_else(|| Error::protocol(ErrorCode::NotFound, "server not in discovery cache"))?;

        let host = candidate
            .addresses
            .first()
            .ok_or_else(|| Error::protocol(ErrorCode::NotFound, "no address"))?
            .clone();
        let (host, port) = normalize_endpoint(&host, candidate.port)?;
        let base = https_url(&host, port, "")?;

        self.runtime.block_on(async {
            let http = bootstrap_http()?;
            let (mut client_pair, client_share) = ClientPairing::start(
                passcode,
                sid.clone(),
                candidate.txt.fp.clone(),
                candidate.txt.tfp.clone(),
                self.config.display_name.clone(),
                self.config.device_type.clone(),
            )?;

            let join_req = PairingJoinRequest {
                v: API_V,
                client_share,
            };
            let join_resp: PairingJoinResponse = json_response(
                http.post(format!("{}{}", base, paths::PAIRING_JOIN))
                    .json(&join_req)
                    .send()
                    .await
                    .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?,
            )
            .await?;

            let (metadata_b64, mac_b64) =
                client_pair.on_join_response(join_resp.pairing_id.clone(), &join_resp.server_share)?;
            let confirm = PairingConfirmRequest {
                v: API_V,
                pairing_id: join_resp.pairing_id.clone(),
                metadata: metadata_b64,
                mac: mac_b64,
            };
            empty_response(
                http.post(format!("{}{}", base, paths::PAIRING_CONFIRM))
                    .json(&confirm)
                    .send()
                    .await
                    .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?,
            )
            .await?;

            let mut approved_meta = None;
            let mut approved_mac = None;
            for _ in 0..120 {
                let st_req = PairingIdRequest {
                    v: API_V,
                    pairing_id: join_resp.pairing_id.clone(),
                };
                let st: serde_json::Value = json_response(
                    http.post(format!("{}{}", base, paths::PAIRING_STATUS))
                        .json(&st_req)
                        .send()
                        .await
                        .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?,
                )
                .await?;
                let state = st.get("state").and_then(|v| v.as_str()).unwrap_or("");
                if state == "approved" {
                    approved_meta = st
                        .get("metadata")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    approved_mac = st
                        .get("mac")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    break;
                }
                if matches!(state, "rejected" | "expired" | "cancelled") {
                    return Err(Error::protocol(
                        ErrorCode::PairingFailed,
                        format!("pairing {state}"),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let metadata_b64 = approved_meta.ok_or_else(|| {
                Error::protocol(ErrorCode::PairingFailed, "pairing approval timeout")
            })?;
            let mac_b64 = approved_mac.ok_or_else(|| {
                Error::protocol(ErrorCode::PairingFailed, "pairing approval timeout")
            })?;

            let (mut record, new_identity) =
                client_pair.on_approved(&metadata_b64, &mac_b64, &candidate.txt.tfp)?;
            // 不持久化地址：换 WiFi/VPN 后旧 IP 会误导连接；每次靠发现或手动加入。
            record.last_host = None;
            record.last_port = None;

            let complete = PairingIdRequest {
                v: API_V,
                pairing_id: join_resp.pairing_id.clone(),
            };
            empty_response(
                http.post(format!("{}{}", base, paths::PAIRING_COMPLETE))
                    .json(&complete)
                    .send()
                    .await
                    .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?,
            )
            .await?;

            self.pairing_store.save_pairing(&record).await?;
            write_json(&data_path(&self.config.data_dir, "pairing.json"), &record)?;
            persist_device_identity(&self.config.data_dir, &new_identity)?;
            *self.identity.lock() = new_identity;
            Ok(())
        })
    }

    fn paired_candidate(&self, server_id: &ServerId) -> Option<ServerCandidate> {
        self.discovered
            .lock()
            .iter()
            .find(|c| c.txt.sid == *server_id)
            .cloned()
    }

    fn connect_error_should_unpair(err: &Error) -> bool {
        let msg = err.to_string().to_ascii_lowercase();
        matches!(err.code(), Some(ErrorCode::DeviceRevoked))
            || msg.contains("unknown device")
            || msg.contains("device revoked")
            || msg.contains("连接被拒绝")
    }

    /// Establish an encrypted session with the paired server.
    ///
    /// 不使用 / 不写入持久化地址。缓存里没有候选或全部地址失败时，强制重新 browse。
    pub fn connect(&self) -> Result<()> {
        let pairing = self
            .runtime
            .block_on(async { self.pairing_store.load_pairing().await })?
            .ok_or_else(|| Error::InvalidState("not paired".into()))?;

        // 旧 pairing.json 可能带 last_host；读入后清掉，避免再次落盘误导。
        if pairing.last_host.is_some() || pairing.last_port.is_some() {
            let mut cleaned = pairing.clone();
            cleaned.last_host = None;
            cleaned.last_port = None;
            let _ = self
                .runtime
                .block_on(async { self.pairing_store.save_pairing(&cleaned).await });
            let _ = write_json(
                &data_path(&self.config.data_dir, "pairing.json"),
                &cleaned,
            );
        }

        // 鸿蒙：第三方进程绑 5353 基本无效，必须靠 ArkTS NetworkKit browse + addManual。
        // 这里再跑 mdns-sd browse 只会空耗/卡住，拖过上层 UI 超时。
        let candidate = {
            let mut c = self.paired_candidate(&pairing.server_id);
            #[cfg(not(target_env = "ohos"))]
            if c.is_none() {
                eprintln!("[lan-sync] connect: no cached candidate, browse");
                let _ = self.discover(3500);
                c = self.paired_candidate(&pairing.server_id);
            }
            #[cfg(target_env = "ohos")]
            if c.is_none() {
                eprintln!(
                    "[lan-sync] connect: no cached candidate on ohos (skip mdns-sd; need addManual)"
                );
            }
            c
        };

        let mut last_err = None;
        if let Some(c) = candidate {
            match self.connect_via_candidate(&pairing, &c) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if Self::connect_error_should_unpair(&e) {
                        eprintln!("[lan-sync] connect failed: {e}");
                        let _ = self.unpair();
                        return Err(e);
                    }
                    last_err = Some(e);
                }
            }
        }

        // 发现失败或地址全挂：桌面端再 browse；鸿蒙跳过 mdns-sd。
        #[cfg(not(target_env = "ohos"))]
        {
            eprintln!("[lan-sync] connect: force re-browse after miss/failure");
            let _ = self.discover(4500);
            if let Some(c) = self.paired_candidate(&pairing.server_id) {
                match self.connect_via_candidate(&pairing, &c) {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        eprintln!("[lan-sync] connect failed: {e}");
                        if Self::connect_error_should_unpair(&e) {
                            let _ = self.unpair();
                        }
                        return Err(e);
                    }
                }
            }
        }

        let err = last_err.unwrap_or_else(|| {
            Error::InvalidState(
                "paired server not discovered; call discover() or add_manual_server()".into(),
            )
        });
        eprintln!("[lan-sync] connect failed: {err}");
        Err(err)
    }

    fn connect_via_candidate(&self, pairing: &PairingRecord, candidate: &ServerCandidate) -> Result<()> {
        if candidate.addresses.is_empty() {
            return Err(Error::protocol(ErrorCode::NotFound, "no address"));
        }
        let mut last_err = None;
        for addr in &candidate.addresses {
            eprintln!(
                "[lan-sync] connect try host={} port={}",
                addr, candidate.port
            );
            match self.connect_to_endpoint(pairing, addr, candidate.port) {
                Ok(()) => {
                    eprintln!("[lan-sync] connect ok host={addr}");
                    return Ok(());
                }
                Err(e) => {
                    if Self::connect_error_should_unpair(&e) {
                        return Err(e);
                    }
                    eprintln!("[lan-sync] connect host={addr} failed: {e}");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            Error::protocol(ErrorCode::NotFound, "no reachable address")
        }))
    }

    fn connect_to_endpoint(&self, pairing: &PairingRecord, host: &str, port: u16) -> Result<()> {
        let (host, port) = normalize_endpoint(host, port)?;
        let base = https_url(&host, port, "")?;
        let auth_url = format!("{}{}", base, paths::DEVICE_AUTH);
        let confirm_url = format!("{}{}", base, paths::DEVICE_AUTH_CONFIRM);
        eprintln!("[lan-sync] connect begin url={auth_url}");
        self.runtime.block_on(async {
            // 鸿蒙上 reqwest 全局 timeout 偶发不生效；外层再加 tokio timeout 保底。
            match tokio::time::timeout(Duration::from_secs(8), async {
                let http = bootstrap_http()?;
                let device_id = self.identity.lock().device_id().clone();
                // 鸿蒙上 POST /device/auth 可能一直不返回；先用 GET 预检（与 addManual 同路径）。
                let probe_url = format!(
                    "{}{}?device_id={}",
                    base,
                    paths::DEVICE_INFO,
                    device_id.as_str()
                );
                eprintln!("[lan-sync] connect GET device/info probe");
                match http
                    .get(&probe_url)
                    .timeout(Duration::from_secs(5))
                    .header("Connection", "close")
                    .send()
                    .await
                {
                    Ok(probe) => {
                        let status = probe.status();
                        eprintln!("[lan-sync] connect probe status={status}");
                        if status.as_u16() == 401 {
                            let bytes = probe.bytes().await.map_err(|e| {
                                Error::Storage(format!("http: {}", error_chain(&e)))
                            })?;
                            return Err(map_http_error_body(&bytes, status));
                        }
                        // 204/200：设备仍在；404：旧服务端无此接口，继续走 POST。
                    }
                    Err(e) => {
                        eprintln!(
                            "[lan-sync] connect probe failed, fallback to auth: {}",
                            error_chain(&e)
                        );
                    }
                }

                let identity = {
                    let guard = self.identity.lock();
                    DeviceIdentity::from_parts(
                        guard.device_id().clone(),
                        guard.secret_key_bytes(),
                    )
                };
                let mut auth = ClientAuth::new(
                    identity,
                    pairing.server_id.clone(),
                    &pairing.server_public_key,
                )?;
                let (_did, _kid, client_ephemeral, client_nonce) = auth.begin()?;
                let auth_req = DeviceAuthRequest {
                    v: API_V,
                    device_id,
                    key_id: self.identity.lock().key_id(),
                    client_ephemeral,
                    client_nonce,
                };
                eprintln!("[lan-sync] connect POST device/auth");
                let auth_http = http
                    .post(&auth_url)
                    .timeout(Duration::from_secs(5))
                    .header("Connection", "close")
                    .header("Expect", "")
                    .json(&auth_req)
                    .send()
                    .await
                    .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
                eprintln!(
                    "[lan-sync] connect auth status={}",
                    auth_http.status()
                );
                let auth_resp: DeviceAuthResponse = json_response(auth_http).await?;

                let (client_signature, mac) = auth.on_auth_response(
                    auth_resp.session_id.clone(),
                    &auth_resp.server_ephemeral,
                    &auth_resp.server_nonce,
                    &auth_resp.server_signature,
                )?;
                let confirm = DeviceAuthConfirmRequest {
                    v: API_V,
                    session_id: auth_resp.session_id,
                    client_signature,
                    mac,
                };
                let confirm_http = http
                    .post(&confirm_url)
                    .timeout(Duration::from_secs(5))
                    .json(&confirm)
                    .send()
                    .await
                    .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
                let confirm_resp: crate::api::DeviceAuthConfirmResponse =
                    json_response(confirm_http).await?;
                let session = auth.finish(&confirm_resp.mac, confirm_resp.session_expires_at)?;

                *self.session.lock() = Some(ClientSession {
                    http,
                    base_url: base.clone(),
                    session,
                });
                Ok(())
            })
            .await
            {
                Ok(inner) => inner,
                Err(_) => Err(Error::Storage(
                    "连接超时：无法完成身份验证（请确认与电脑在同一局域网）".into(),
                )),
            }
        })
    }

    /// JSON of persisted pairing (`{}` if none). Used by the HarmonyOS UI after restart.
    pub fn pairing_status_json(&self) -> Result<String> {
        let rec = self
            .runtime
            .block_on(async { self.pairing_store.load_pairing().await })?;
        match rec {
            Some(r) => Ok(serde_json::to_string(&serde_json::json!({
                "server_id": r.server_id,
                "server_name": r.server_name,
            }))?),
            None => Ok("{}".into()),
        }
    }

    /// Enqueue local changes into the in-memory outbox (JSON array of LocalChange).
    /// Host should persist durable outbox separately and flush here before `sync_once`.
    pub fn enqueue_changes(&self, changes_json: &str) -> Result<usize> {
        let changes: Vec<LocalChange> = serde_json::from_str(changes_json)
            .map_err(|e| Error::protocol(ErrorCode::BadRequest, e.to_string()))?;
        if changes.is_empty() {
            return Ok(0);
        }
        let outbox = self.outbox.clone();
        self.runtime.block_on(async {
            for change in &changes {
                let entry = OutboxEntry {
                    change: change.clone(),
                    status: OutboxStatus::Pending,
                };
                outbox.put(&entry).await?;
            }
            Ok(changes.len())
        })
    }

    /// Run one sync cycle: status → optional snapshot → push → pull → ack.
    pub fn sync_once(&self) -> Result<String> {
        let mut cs = self
            .session
            .lock()
            .take()
            .ok_or_else(|| Error::InvalidState("not connected".into()))?;
        let result = self.runtime.block_on(async {
            let engine = self.engine();

            let cursor = engine.last_applied().await?;
            let status_req = SyncStatusRequest { cursor };
            let status: SyncStatus =
                sealed_roundtrip(&mut cs, "POST", paths::SYNC_STATUS, &status_req).await?;

            if status.reset_required || cursor == 0 {
                let collections: Vec<String> = self
                    .node
                    .collections()
                    .await?
                    .into_iter()
                    .map(|c| c.name)
                    .collect();
                let mut snapshot_id = None;
                let mut page_cursor = None;
                loop {
                    let req = SyncSnapshotRequest {
                        snapshot_id: snapshot_id.clone(),
                        collections: if snapshot_id.is_none() {
                            Some(collections.clone())
                        } else {
                            None
                        },
                        cursor: page_cursor.clone(),
                        limit: 500,
                    };
                    let page: SnapshotPageResponse =
                        sealed_roundtrip(&mut cs, "POST", paths::SYNC_SNAPSHOT, &req).await?;
                    snapshot_id = Some(page.snapshot_id.clone());
                    let mut tx = HostTx::default();
                    engine
                        .apply_snapshot_page(
                            &mut tx,
                            &page.items,
                            page.snapshot_sequence,
                            page.done,
                        )
                        .await?;
                    if page.done {
                        break;
                    }
                    page_cursor = page.next_cursor;
                }
            }

            let pending = engine.pending_push(500).await?;
            let pending_count = pending.len();
            let mut pushed_accepted = 0usize;
            let mut pushed_rejected = 0usize;
            if !pending.is_empty() {
                let push_req = SyncPushRequest { changes: pending };
                let outcome: PushOutcome =
                    sealed_roundtrip(&mut cs, "POST", paths::SYNC_PUSH, &push_req).await?;
                pushed_accepted = outcome.accepted.len();
                pushed_rejected = outcome.rejected.len() + outcome.conflicts.len();
                engine.apply_push_outcome(&outcome).await?;
            }

            let pull_req = SyncPullRequest {
                after_sequence: engine.last_applied().await?,
                limit: 500,
                collections: None,
            };
            let pull: PullResponse =
                sealed_roundtrip(&mut cs, "POST", paths::SYNC_PULL, &pull_req).await?;
            if !pull.changes.is_empty() {
                let mut tx = HostTx::default();
                let last = engine.apply_pull(&mut tx, &pull.changes).await?;
                let ack = crate::api::SyncAckRequest { sequence: last };
                let _: crate::api::SyncAckResponse =
                    sealed_roundtrip(&mut cs, "POST", paths::SYNC_ACK, &ack).await?;
            }

            Ok(serde_json::json!({
                "latest_sequence": status.latest_sequence,
                "last_applied": engine.last_applied().await?,
                "pulled": pull.changes.len(),
                "pushed": pending_count,
                "pushed_accepted": pushed_accepted,
                "pushed_rejected": pushed_rejected,
                "server_time": now_ms(),
            })
            .to_string())
        });
        *self.session.lock() = Some(cs);
        result
    }

    /// Download one file by `file_id` into the host [`FileReceiver`].
    ///
    /// Returns JSON: `{file_id,size,sha256,total_chunks}`. Requires an active session.
    pub fn download_file(&self, file_id: &str) -> Result<String> {
        if file_id.is_empty() {
            return Err(Error::InvalidState("empty file_id".into()));
        }
        let mut cs = self
            .session
            .lock()
            .take()
            .ok_or_else(|| Error::InvalidState("not connected".into()))?;
        let result = self.runtime.block_on(async {
            let prep_req = FilePrepareRequest {
                direction: TransferDirection::Download,
                file_id: file_id.to_string(),
                size: None,
                sha256: None,
                chunk_size: None,
                total_chunks: None,
            };
            // prepare 会在服务端算整文件 SHA256，可能远超 bootstrap_http 的 12s。
            let prep_http = file_http()?;
            let prep: FilePrepareDownloadResponse = sealed_roundtrip_with_http(
                &mut cs,
                &prep_http,
                "POST",
                paths::FILES_PREPARE,
                &prep_req,
            )
            .await?;

            let meta = FileStat {
                file_id: file_id.to_string(),
                size: prep.size,
                sha256: prep.sha256.clone(),
                chunk_size: prep.chunk_size,
                total_chunks: prep.total_chunks,
            };
            // prepare 已在服务端算出 sha256；若本地已有相同内容则取消传输，避免重复拉块。
            match self.node.begin(&meta).await? {
                RecvBegin::Skipped => {
                    let cancel_path = paths::files_cancel(prep.transfer_id.as_str());
                    let _cancelled: Result<FileCancelResponse> =
                        sealed_roundtrip(&mut cs, "POST", &cancel_path, &serde_json::json!({}))
                            .await;
                    return Ok(serde_json::json!({
                        "file_id": file_id,
                        "size": prep.size,
                        "sha256": prep.sha256,
                        "total_chunks": prep.total_chunks,
                        "chunk_size": prep.chunk_size,
                        "reused": true,
                    })
                    .to_string());
                }
                RecvBegin::Continue => {}
            }

            let s2c = *cs.session.s2c_key();
            let key = derive_transfer_key(&s2c, &prep.transfer_id)?;
            let http = file_http()?;
            let mut hasher = Sha256::new();

            for index in 0..prep.total_chunks {
                let path = paths::files_chunk(prep.transfer_id.as_str(), index);
                let url = format!("{}{}", cs.base_url, path);
                let resp = http
                    .get(&url)
                    .header("X-Sync-Session", cs.session.session_id.as_str())
                    .send()
                    .await
                    .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
                let status = resp.status();
                let sealed = resp
                    .bytes()
                    .await
                    .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
                if !status.is_success() {
                    let _ = self.node.abort(file_id).await;
                    return Err(map_http_error_body(&sealed, status));
                }
                let aad = ChunkAad {
                    transfer_id: &prep.transfer_id,
                    chunk_index: index,
                    total_chunks: prep.total_chunks,
                    file_size: prep.size,
                    file_sha256: &prep.sha256,
                    direction: TransferDirection::Download,
                };
                let plain = match decrypt_chunk(&key, &aad, &sealed) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = self.node.abort(file_id).await;
                        return Err(e);
                    }
                };
                hasher.update(&plain);
                if let Err(e) = self.node.write_chunk(file_id, index, &plain).await {
                    let _ = self.node.abort(file_id).await;
                    return Err(e);
                }
            }

            let digest = hex::encode(hasher.finalize());
            if digest != prep.sha256 {
                let _ = self.node.abort(file_id).await;
                return Err(Error::protocol(
                    ErrorCode::Conflict,
                    "downloaded sha256 mismatch",
                ));
            }

            if let Err(e) = self.node.complete(file_id, &prep.sha256).await {
                let _ = self.node.abort(file_id).await;
                return Err(e);
            }

            let complete_path = paths::files_complete(prep.transfer_id.as_str());
            let complete_req = FileCompleteRequest {
                sha256: prep.sha256.clone(),
            };
            let done: FileCompleteResponse =
                sealed_roundtrip(&mut cs, "POST", &complete_path, &complete_req).await?;
            if done.state != TransferState::Complete {
                return Err(Error::protocol(
                    ErrorCode::Conflict,
                    "server did not mark transfer complete",
                ));
            }

            Ok(serde_json::json!({
                "file_id": file_id,
                "size": prep.size,
                "sha256": prep.sha256,
                "total_chunks": prep.total_chunks,
                "chunk_size": prep.chunk_size,
            })
            .to_string())
        });
        *self.session.lock() = Some(cs);
        result
    }

    /// Clear pairing record.
    pub fn unpair(&self) -> Result<()> {
        self.runtime
            .block_on(async { self.pairing_store.clear_pairing().await })?;
        let path = data_path(&self.config.data_dir, "pairing.json");
        let _ = std::fs::remove_file(path);
        *self.session.lock() = None;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct DeviceIdentityFile {
    device_id: String,
    secret_key_hex: String,
}

fn persist_device_identity(data_dir: &str, identity: &DeviceIdentity) -> Result<()> {
    let file = DeviceIdentityFile {
        device_id: identity.device_id().as_str().to_string(),
        secret_key_hex: hex::encode(identity.secret_key_bytes()),
    };
    write_json(&data_path(data_dir, "device_identity.json"), &file)
}

async fn sealed_roundtrip<T: serde::Serialize, R: serde::de::DeserializeOwned>(
    cs: &mut ClientSession,
    method: &str,
    path: &str,
    body: &T,
) -> Result<R> {
    let http = cs.http.clone();
    sealed_roundtrip_with_http(cs, &http, method, path, body).await
}

async fn sealed_roundtrip_with_http<T: serde::Serialize, R: serde::de::DeserializeOwned>(
    cs: &mut ClientSession,
    http: &reqwest::Client,
    method: &str,
    path: &str,
    body: &T,
) -> Result<R> {
    let plain = serde_json::to_vec(body)?;
    let key: [u8; KEY_LEN] = *cs.session.c2s_key();
    let env = cs.session.seal(&key, method, path, &plain)?;
    let url = format!("{}{}", cs.base_url, path);
    let resp = http
        .request(method.parse().unwrap_or(reqwest::Method::POST), &url)
        .json(&env)
        .send()
        .await
        .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
    if !status.is_success() {
        return Err(map_http_error_body(&bytes, status));
    }
    let resp: Envelope = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Storage(format!("http: {e}")))?;
    let s2c: [u8; KEY_LEN] = *cs.session.s2c_key();
    let plain = cs.session.open(&s2c, method, path, &resp)?;
    Ok(serde_json::from_slice(&plain)?)
}

fn map_http_error_body(bytes: &[u8], status: reqwest::StatusCode) -> Error {
    if let Ok(body) = serde_json::from_slice::<crate::error::ErrorBody>(bytes) {
        let message = match body.error.message.as_str() {
            "no active pairing session" => {
                "电脑尚未生成验证码，请先在电脑网页点击「生成验证码」后再配对"
            }
            "pairing expired" => "验证码已过期，请在电脑上重新生成后再配对",
            "pairing already joined with different share" => {
                "这次验证码正在被使用。请在电脑上重新点「生成验证码」，再用新码配对"
            }
            "pairing session not joinable" => "当前配对无法加入，请在电脑上重新生成验证码",
            "pairing not awaiting confirm" => "配对步骤乱序，请在电脑上重新生成验证码后再试",
            "pairing not approved" => "电脑尚未批准该设备，请在网页点击「批准设备」",
            "unknown device" => "连接被拒绝：电脑已移除此设备，请重新加入",
            "device revoked" => "连接被拒绝：电脑已移除此设备，请重新加入",
            other => other,
        };
        let code = match body.error.code.as_str() {
            "conflict" => ErrorCode::Conflict,
            "pairing_failed" => ErrorCode::PairingFailed,
            "not_found" => ErrorCode::NotFound,
            "bad_request" => ErrorCode::BadRequest,
            "unauthenticated" => ErrorCode::Unauthenticated,
            "device_revoked" => ErrorCode::DeviceRevoked,
            "session_expired" => ErrorCode::SessionExpired,
            "forbidden" => ErrorCode::Forbidden,
            _ => ErrorCode::Internal,
        };
        return Error::protocol(code, message);
    }
    let text = String::from_utf8_lossy(bytes);
    Error::Storage(format!("http {status}: {text}"))
}

async fn json_response<T: serde::de::DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
    if !status.is_success() {
        return Err(map_http_error_body(&bytes, status));
    }
    serde_json::from_slice(&bytes).map_err(|e| Error::Storage(format!("json: {e}")))
}

async fn empty_response(resp: reqwest::Response) -> Result<()> {
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| Error::Storage(format!("http: {}", error_chain(&e))))?;
    Err(map_http_error_body(&bytes, status))
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut parts = vec![e.to_string()];
    let mut src = e.source();
    while let Some(inner) = src {
        let text = inner.to_string();
        if parts.last().map(|p| p != &text).unwrap_or(true) {
            parts.push(text);
        }
        src = inner.source();
    }
    parts.join(" -> ")
}

/// Split `host:port` leftovers and bracket IPv6 so reqwest does not report `invalid port number`.
fn normalize_endpoint(host: &str, port: u16) -> Result<(String, u16)> {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() {
        return Err(Error::Storage("invalid host".into()));
    }
    let (host_part, parsed_port) = if let Some((left, right)) = trimmed.rsplit_once(':') {
        if !left.contains(':') && right.chars().all(|c| c.is_ascii_digit()) && !right.is_empty() {
            let p: u16 = right
                .parse()
                .map_err(|_| Error::Storage("invalid port number".into()))?;
            (left.to_string(), Some(p))
        } else {
            (trimmed.to_string(), None)
        }
    } else {
        (trimmed.to_string(), None)
    };
    let p = if port > 0 {
        port
    } else {
        parsed_port.unwrap_or(crate::constants::DEFAULT_PORT)
    };
    if p == 0 {
        return Err(Error::Storage("invalid port number".into()));
    }
    Ok((host_part, p))
}

fn https_url(host: &str, port: u16, path: &str) -> Result<String> {
    let (h, p) = normalize_endpoint(host, port)?;
    let host_part = if h.contains(':') {
        format!("[{h}]")
    } else {
        h
    };
    Ok(format!("https://{host_part}:{p}{path}"))
}

fn bootstrap_http() -> Result<reqwest::Client> {
    // Pre-pairing and first connect accept the self-signed cert; fingerprint is
    // checked during pairing (`on_approved`) and against mDNS TXT thereafter.
    // 连接超时单独收紧，避免局域网不可达时 UI 长时间卡在「建立会话」。
    crate::runtime::ensure_rustls_crypto_provider();
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .http1_only()
        .tcp_nodelay(true)
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| Error::Storage(format!("http client: {}", error_chain(&e))))
}

/// Longer timeout for file prepare (server-side SHA256) and encrypted chunks.
fn file_http() -> Result<reqwest::Client> {
    crate::runtime::ensure_rustls_crypto_provider();
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .http1_only()
        .tcp_nodelay(true)
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(10))
        // prepare_download 可能在服务端整文件哈希；分块传输也可能较慢。
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| Error::Storage(format!("http client: {}", error_chain(&e))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_strips_duplicate_port() {
        assert_eq!(
            https_url("192.168.3.88:18443", 18443, "/api/v1/server/info").unwrap(),
            "https://192.168.3.88:18443/api/v1/server/info"
        );
        assert_eq!(
            https_url("192.168.3.88", 0, "").unwrap(),
            "https://192.168.3.88:18443"
        );
        assert_eq!(
            https_url("::1", 18443, "/x").unwrap(),
            "https://[::1]:18443/x"
        );
    }

    #[test]
    fn normalize_endpoint_cases() {
        assert_eq!(
            normalize_endpoint("192.168.3.88:18443", 0).unwrap(),
            ("192.168.3.88".into(), 18443)
        );
        assert_eq!(
            normalize_endpoint("192.168.3.88", 18443).unwrap(),
            ("192.168.3.88".into(), 18443)
        );
        assert_eq!(
            normalize_endpoint("[::1]", 18443).unwrap(),
            ("::1".into(), 18443)
        );
        assert!(normalize_endpoint("", 18443).is_err());
        // 右侧不是纯数字端口 → 整段当作 host，端口回落到默认
        assert_eq!(
            normalize_endpoint("host:notport", 0).unwrap(),
            ("host:notport".into(), crate::constants::DEFAULT_PORT)
        );
    }

    #[test]
    fn map_http_error_body_localizes_known_messages() {
        let cases = [
            (
                r#"{"error":{"code":"unauthenticated","message":"unknown device"}}"#,
                ErrorCode::Unauthenticated,
                "连接被拒绝：电脑已移除此设备，请重新加入",
            ),
            (
                r#"{"error":{"code":"device_revoked","message":"device revoked"}}"#,
                ErrorCode::DeviceRevoked,
                "连接被拒绝：电脑已移除此设备，请重新加入",
            ),
            (
                r#"{"error":{"code":"pairing_failed","message":"pairing expired"}}"#,
                ErrorCode::PairingFailed,
                "验证码已过期，请在电脑上重新生成后再配对",
            ),
            (
                r#"{"error":{"code":"conflict","message":"no active pairing session"}}"#,
                ErrorCode::Conflict,
                "电脑尚未生成验证码，请先在电脑网页点击「生成验证码」后再配对",
            ),
        ];
        for (json, code, msg) in cases {
            let err = map_http_error_body(json.as_bytes(), reqwest::StatusCode::UNAUTHORIZED);
            assert_eq!(err.code(), Some(code), "json={json}");
            assert_eq!(err.to_string(), format!("{code}: {msg}"));
        }
    }

    #[test]
    fn map_http_error_body_falls_back_for_non_json() {
        let err = map_http_error_body(b"plain boom", reqwest::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(matches!(err, Error::Storage(_)));
        assert!(err.to_string().contains("500"));
        assert!(err.to_string().contains("plain boom"));
    }

    /// 端到端：服务端 FileProvider + 客户端 download_file → FileReceiver 落盘校验。
    #[test]
    fn download_file_e2e_pair_connect_and_fetch() {
        use crate::runtime::alloc::{alloc_bytes, alloc_cstring};
        use crate::runtime::server::SyncServer;
        use sha2::{Digest, Sha256};
        use std::ffi::{c_void, CStr};
        use std::os::raw::c_char;
        use std::sync::{Arc, Mutex as StdMutex};

        const FILE_ID: &str = "e2e-song";
        let payload: Vec<u8> = (0u8..200).cycle().take(2500).collect();
        let sha = hex::encode(Sha256::digest(&payload));
        let chunk_size = 1024u64;

        struct ProviderBlob {
            data: Vec<u8>,
            sha256: String,
            chunk_size: u64,
        }
        struct ReceiverState {
            begun: bool,
            chunks: Vec<(u32, Vec<u8>)>,
            completed_sha: Option<String>,
        }

        unsafe extern "C" fn file_stat(
            userdata: *mut c_void,
            file_id: *const c_char,
            out_json: *mut *mut c_char,
        ) -> i32 {
            let blob = &*(userdata as *const StdMutex<ProviderBlob>);
            let b = blob.lock().unwrap();
            let id = CStr::from_ptr(file_id).to_str().unwrap_or("");
            if id != FILE_ID {
                return -1;
            }
            let total = b.data.len().div_ceil(b.chunk_size as usize).max(1) as u32;
            let json = serde_json::json!({
                "file_id": FILE_ID,
                "size": b.data.len(),
                "sha256": b.sha256,
                "chunk_size": b.chunk_size,
                "total_chunks": total,
            })
            .to_string();
            *out_json = alloc_cstring(&json);
            0
        }
        unsafe extern "C" fn file_read_chunk(
            userdata: *mut c_void,
            file_id: *const c_char,
            chunk_index: u32,
            out_buf: *mut *mut u8,
            out_len: *mut usize,
        ) -> i32 {
            let blob = &*(userdata as *const StdMutex<ProviderBlob>);
            let b = blob.lock().unwrap();
            let id = CStr::from_ptr(file_id).to_str().unwrap_or("");
            if id != FILE_ID {
                return -1;
            }
            let start = chunk_index as usize * b.chunk_size as usize;
            if start >= b.data.len() && !(b.data.is_empty() && chunk_index == 0) {
                return -1;
            }
            let end = (start + b.chunk_size as usize).min(b.data.len());
            let (ptr, len) = alloc_bytes(&b.data[start..end]);
            *out_buf = ptr;
            *out_len = len;
            0
        }
        unsafe extern "C" fn file_begin(userdata: *mut c_void, _meta: *const c_char) -> i32 {
            let st = &*(userdata as *const StdMutex<ReceiverState>);
            let mut g = st.lock().unwrap();
            g.begun = true;
            g.chunks.clear();
            g.completed_sha = None;
            0
        }
        unsafe extern "C" fn file_write_chunk(
            userdata: *mut c_void,
            _file_id: *const c_char,
            chunk_index: u32,
            data: *const u8,
            len: usize,
        ) -> i32 {
            let st = &*(userdata as *const StdMutex<ReceiverState>);
            let slice = if len == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(data, len)
            };
            st.lock().unwrap().chunks.push((chunk_index, slice.to_vec()));
            0
        }
        unsafe extern "C" fn file_complete(
            userdata: *mut c_void,
            _file_id: *const c_char,
            sha256_hex: *const c_char,
        ) -> i32 {
            let st = &*(userdata as *const StdMutex<ReceiverState>);
            let sha = CStr::from_ptr(sha256_hex)
                .to_str()
                .unwrap_or("")
                .to_string();
            st.lock().unwrap().completed_sha = Some(sha);
            0
        }
        unsafe extern "C" fn file_abort(_userdata: *mut c_void, _file_id: *const c_char) -> i32 {
            0
        }

        let provider = Box::into_raw(Box::new(StdMutex::new(ProviderBlob {
            data: payload.clone(),
            sha256: sha.clone(),
            chunk_size,
        })));
        let receiver = Arc::new(StdMutex::new(ReceiverState {
            begun: false,
            chunks: vec![],
            completed_sha: None,
        }));
        let receiver_ptr = Arc::into_raw(receiver.clone()) as *mut c_void;

        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let server_dir = std::env::temp_dir().join(format!(
            "lan-sync-dl-srv-{}-{}",
            std::process::id(),
            port
        ));
        let client_dir = std::env::temp_dir().join(format!(
            "lan-sync-dl-cli-{}-{}",
            std::process::id(),
            port
        ));
        let _ = std::fs::create_dir_all(&server_dir);
        let _ = std::fs::create_dir_all(&client_dir);

        let mut srv_cfg = ProductConfig::music_player("E2E-Server", server_dir.to_string_lossy());
        srv_cfg.port = port;
        let server_cb = HostNodeCallbacks {
            userdata: provider as *mut c_void,
            file_stat: Some(file_stat),
            file_read_chunk: Some(file_read_chunk),
            ..HostNodeCallbacks::default()
        };
        let mut server = SyncServer::create(srv_cfg, server_cb).expect("server create");
        server.start().expect("server start");
        let server_id = server.state().identity.server_id().as_str().to_string();

        let client_cb = HostNodeCallbacks {
            userdata: receiver_ptr,
            file_begin: Some(file_begin),
            file_write_chunk: Some(file_write_chunk),
            file_complete: Some(file_complete),
            file_abort: Some(file_abort),
            ..HostNodeCallbacks::default()
        };
        let mut cli_cfg = ProductConfig::harmony_client("E2E-Phone", client_dir.to_string_lossy());
        cli_cfg.port = port;
        let client = SyncClient::create(cli_cfg, client_cb).expect("client create");

        let cand = client
            .add_manual_server("127.0.0.1", port)
            .expect("add_manual_server");
        assert!(!cand.is_empty());

        let (passcode, _) = server.create_pairing().expect("create_pairing");
        let approve_server = server.state();
        let approve_handle = std::thread::spawn(move || {
            // 等客户端 join/confirm 进入 verified
            for _ in 0..80 {
                std::thread::sleep(Duration::from_millis(100));
                let mut pm = approve_server.pairing.lock();
                if pm.approve(&approve_server.identity).is_ok() {
                    return;
                }
            }
            panic!("approve timeout");
        });
        client
            .pair(&server_id, &passcode)
            .expect("pair");
        approve_handle.join().expect("approve thread");

        client.connect().expect("connect");
        let summary = client.download_file(FILE_ID).expect("download_file");
        let v: serde_json::Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(v["file_id"], FILE_ID);
        assert_eq!(v["size"], payload.len() as u64);
        assert_eq!(v["sha256"], sha);

        let got = {
            let g = receiver.lock().unwrap();
            assert!(g.begun);
            assert_eq!(g.completed_sha.as_deref(), Some(sha.as_str()));
            let mut chunks = g.chunks.clone();
            chunks.sort_by_key(|(i, _)| *i);
            chunks.into_iter().flat_map(|(_, d)| d).collect::<Vec<_>>()
        };
        assert_eq!(got, payload);

        server.stop();
        // leak provider/receiver boxes intentionally for test process simplicity
        let _ = provider;
        let _ = receiver_ptr;
    }

    /// 对接本机已启动的 MusicPlayer（127.0.0.1:18443 + LocalServer:12120）。
    /// 手动跑：`LAN_SYNC_LIVE=1 cargo test --features ffi download_file_live_desktop -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn download_file_live_desktop() {
        use crate::runtime::alloc::alloc_cstring;
        use sha2::{Digest, Sha256};
        use std::ffi::{c_void, CStr};
        use std::os::raw::c_char;
        use std::sync::{Arc, Mutex as StdMutex};

        if std::env::var("LAN_SYNC_LIVE").ok().as_deref() != Some("1") {
            eprintln!("skip: set LAN_SYNC_LIVE=1");
            return;
        }

        let file_path = std::env::var("LAN_SYNC_LIVE_FILE").unwrap_or_else(|_| {
            "/Users/henry_xiao/Mp3/M2M/M2M _ Pretty Boy.mp3".into()
        });
        let expected = std::fs::read(&file_path).expect("read local mp3");
        let expected_sha = hex::encode(Sha256::digest(&expected));
        let file_id = format!("path:{file_path}");

        struct ReceiverState {
            chunks: Vec<(u32, Vec<u8>)>,
            completed_sha: Option<String>,
        }
        unsafe extern "C" fn file_begin(userdata: *mut c_void, _meta: *const c_char) -> i32 {
            let st = &*(userdata as *const StdMutex<ReceiverState>);
            let mut g = st.lock().unwrap();
            g.chunks.clear();
            g.completed_sha = None;
            0
        }
        unsafe extern "C" fn file_write_chunk(
            userdata: *mut c_void,
            _file_id: *const c_char,
            chunk_index: u32,
            data: *const u8,
            len: usize,
        ) -> i32 {
            let st = &*(userdata as *const StdMutex<ReceiverState>);
            let slice = if len == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(data, len)
            };
            st.lock().unwrap().chunks.push((chunk_index, slice.to_vec()));
            0
        }
        unsafe extern "C" fn file_complete(
            userdata: *mut c_void,
            _file_id: *const c_char,
            sha256_hex: *const c_char,
        ) -> i32 {
            let st = &*(userdata as *const StdMutex<ReceiverState>);
            let sha = CStr::from_ptr(sha256_hex)
                .to_str()
                .unwrap_or("")
                .to_string();
            st.lock().unwrap().completed_sha = Some(sha);
            0
        }
        unsafe extern "C" fn file_abort(_userdata: *mut c_void, _file_id: *const c_char) -> i32 {
            0
        }

        let receiver = Arc::new(StdMutex::new(ReceiverState {
            chunks: vec![],
            completed_sha: None,
        }));
        let receiver_ptr = Arc::into_raw(receiver.clone()) as *mut c_void;
        let client_dir = std::env::temp_dir().join(format!(
            "lan-sync-live-cli-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&client_dir);
        let client_cb = HostNodeCallbacks {
            userdata: receiver_ptr,
            file_begin: Some(file_begin),
            file_write_chunk: Some(file_write_chunk),
            file_complete: Some(file_complete),
            file_abort: Some(file_abort),
            ..HostNodeCallbacks::default()
        };
        let client = SyncClient::create(
            ProductConfig::harmony_client("LiveVerify", client_dir.to_string_lossy()),
            client_cb,
        )
        .expect("client");

        fn curl_json(method: &str, url: &str) -> serde_json::Value {
            let out = std::process::Command::new("curl")
                .args(["-s", "-m", "5", "-X", method, url])
                .output()
                .expect("curl");
            assert!(out.status.success(), "curl {url} failed");
            serde_json::from_slice(&out.stdout).unwrap_or(serde_json::json!({}))
        }

        let _ = curl_json("POST", "http://127.0.0.1:12120/api/v1/sync/server/cancel");
        let created = curl_json("POST", "http://127.0.0.1:12120/api/v1/sync/server/pairing");
        let passcode = created["passcode"].as_str().expect("passcode").to_string();
        eprintln!("live pairing passcode={passcode}");

        let info: serde_json::Value = serde_json::from_str(
            &client
                .add_manual_server("127.0.0.1", 18443)
                .expect("add_manual"),
        )
        .expect("candidate json");
        let server_id = info["txt"]["sid"]
            .as_str()
            .or_else(|| info["server_id"].as_str())
            .expect("sid")
            .to_string();

        let approve = std::thread::spawn(|| {
            for _ in 0..60 {
                std::thread::sleep(Duration::from_millis(250));
                let st = curl_json("GET", "http://127.0.0.1:12120/api/v1/sync/server/pairing");
                let state = st.get("state").and_then(|v| v.as_str()).unwrap_or("");
                if state == "pending_approval" {
                    let _ = curl_json("POST", "http://127.0.0.1:12120/api/v1/sync/server/approve");
                    return;
                }
            }
            panic!("live approve timeout");
        });
        client.pair(&server_id, &passcode).expect("pair");
        approve.join().expect("approve");
        client.connect().expect("connect");

        let summary = client.download_file(&file_id).expect("download_file");
        eprintln!("download summary={summary}");
        let v: serde_json::Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(v["sha256"], expected_sha);
        assert_eq!(v["size"], expected.len() as u64);

        let got = {
            let g = receiver.lock().unwrap();
            assert_eq!(g.completed_sha.as_deref(), Some(expected_sha.as_str()));
            let mut chunks = g.chunks.clone();
            chunks.sort_by_key(|(i, _)| *i);
            chunks.into_iter().flat_map(|(_, d)| d).collect::<Vec<_>>()
        };
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
        let _ = alloc_cstring; // silence if unused in some cfgs
        let _ = receiver_ptr;
    }
}
