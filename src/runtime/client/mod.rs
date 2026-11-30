//! Sync client runtime: discovery, pairing, auth, sync cycle.

use crate::api::{
    paths, DeviceAuthConfirmRequest, DeviceAuthRequest, DeviceAuthResponse, PairingConfirmRequest,
    PairingIdRequest, PairingJoinRequest, PairingJoinResponse, SyncPullRequest, SyncPushRequest,
    SyncSnapshotRequest, SyncStatusRequest, API_V,
};
use crate::auth::{ClientAuth, Session};
use crate::constants::KEY_LEN;
use crate::crypto::envelope::Envelope;
use crate::crypto::identity::DeviceIdentity;
use crate::discovery::{filter_paired, filter_unpaired, CandidateFilter, ServerCandidate, ServerInfo};
use crate::error::{Error, ErrorCode, Result};
use crate::ids::ServerId;
use crate::node::ContentProvider;
use crate::pairing::ClientPairing;
use crate::runtime::config::ProductConfig;
use crate::runtime::identity_store::load_or_create_device_identity;
use crate::runtime::mdns::browse_servers;
use crate::runtime::node_bridge::{HostNodeCallbacks, HostTx, JsonHostNode};
use crate::runtime::persist::{data_path, read_json, write_json};
use crate::store::memory::{MemoryCursorStore, MemoryOutboxStore, MemoryPairingStore};
use crate::store::PairingStore;
use crate::sync::{ClientSyncEngine, PushOutcome, SnapshotPageResponse, SyncStatus};
use crate::types::device::PairingRecord;
use crate::types::sync::PullResponse;
use crate::util::now_ms;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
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
        if let Some(rec) =
            read_json::<PairingRecord>(&data_path(&config.data_dir, "pairing.json"))?
        {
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
        for c in filtered {
            if let Some(existing) = discovered.iter_mut().find(|x| x.txt.sid == c.txt.sid) {
                if existing.port == 0 && c.port > 0 {
                    *existing = c;
                }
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
            record.last_host = Some(host.clone());
            record.last_port = Some(port);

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

    /// Establish an encrypted session with the paired server.
    pub fn connect(&self) -> Result<()> {
        let pairing = self
            .runtime
            .block_on(async { self.pairing_store.load_pairing().await })?
            .ok_or_else(|| Error::InvalidState("not paired".into()))?;

        let candidate = self
            .discovered
            .lock()
            .iter()
            .find(|c| c.txt.sid == pairing.server_id)
            .cloned();

        let (host, port) = if let Some(c) = candidate {
            (
                c.addresses
                    .first()
                    .cloned()
                    .ok_or_else(|| Error::protocol(ErrorCode::NotFound, "no address"))?,
                c.port,
            )
        } else if let (Some(h), Some(p)) = (pairing.last_host.clone(), pairing.last_port) {
            (h, p)
        } else {
            return Err(Error::InvalidState(
                "paired server not discovered; call discover() or add_manual_server()".into(),
            ));
        };
        let (host, port) = normalize_endpoint(&host, port)?;
        let base = https_url(&host, port, "")?;
        if pairing.last_host.as_deref() != Some(host.as_str()) || pairing.last_port != Some(port)
        {
            let mut rec = pairing.clone();
            rec.last_host = Some(host.clone());
            rec.last_port = Some(port);
            self.runtime
                .block_on(async { self.pairing_store.save_pairing(&rec).await })?;
            write_json(&data_path(&self.config.data_dir, "pairing.json"), &rec)?;
        }
        let auth_url = format!("{}{}", base, paths::DEVICE_AUTH);
        let confirm_url = format!("{}{}", base, paths::DEVICE_AUTH_CONFIRM);
        eprintln!("[lan-sync] connect begin url={auth_url}");
        let result: Result<()> = self.runtime.block_on(async {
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
        });
        if let Err(ref e) = result {
            eprintln!("[lan-sync] connect failed: {e}");
            if matches!(
                e.code(),
                Some(ErrorCode::Unauthenticated) | Some(ErrorCode::DeviceRevoked)
            ) {
                let _ = self.unpair();
            }
        } else {
            eprintln!("[lan-sync] connect ok");
        }
        result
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
                "last_host": r.last_host,
                "last_port": r.last_port,
            }))?),
            None => Ok("{}".into()),
        }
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
            if !pending.is_empty() {
                let push_req = SyncPushRequest { changes: pending };
                let outcome: PushOutcome =
                    sealed_roundtrip(&mut cs, "POST", paths::SYNC_PUSH, &push_req).await?;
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
                "server_time": now_ms(),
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
    let plain = serde_json::to_vec(body)?;
    let key: [u8; KEY_LEN] = *cs.session.c2s_key();
    let env = cs.session.seal(&key, method, path, &plain)?;
    let url = format!("{}{}", cs.base_url, path);
    let resp = cs
        .http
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
}
