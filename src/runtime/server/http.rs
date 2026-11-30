//! Axum HTTPS routes for the sync server.

use super::ServerState;
use crate::api::{
    paths, DeviceAuthConfirmRequest, DeviceAuthConfirmResponse, DeviceAuthRequest,
    DeviceAuthResponse, FileCancelResponse, FileCompleteRequest, FileCompleteResponse,
    FilePrepareDownloadResponse, FilePrepareRequest, FilePrepareUploadResponse,
    FileStatusResponse, PairingConfirmRequest, PairingIdRequest, PairingJoinRequest,
    PairingJoinResponse, SyncAckRequest, SyncAckResponse, SyncPullRequest, SyncPushRequest,
    SyncSnapshotRequest, SyncStatusRequest, API_V,
};
use crate::constants::{DEFAULT_CAPABILITIES, KEY_LEN};
use crate::discovery::{HealthInfo, ServerInfo};
use crate::error::{Error, ErrorCode};
use crate::ids::{SessionId, TransferId};
use crate::node::ContentProvider;
use crate::pairing::PairingStatusView;
use crate::runtime::node_bridge::HostTx;
use crate::runtime::persist::{data_path, write_json};
use crate::store::DeviceStore;
use crate::types::file::{TransferDirection, TransferState};
use crate::util::now_ms;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use serde::Deserialize;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::oneshot;

type AppState = Arc<ServerState>;

/// Build the Axum router (shared by TLS serve and unit tests).
pub(crate) fn app_router(state: AppState) -> Router {
    Router::new()
        .route(paths::SERVER_INFO, get(server_info))
        .route(paths::SERVER_HEALTH, get(server_health))
        .route(paths::PAIRING_JOIN, post(pairing_join))
        .route(paths::PAIRING_CONFIRM, post(pairing_confirm))
        .route(paths::PAIRING_STATUS, post(pairing_status))
        .route(paths::PAIRING_COMPLETE, post(pairing_complete))
        .route(paths::PAIRING_CANCEL, post(pairing_cancel))
        .route(paths::DEVICE_AUTH, post(device_auth))
        .route(paths::DEVICE_AUTH_CONFIRM, post(device_auth_confirm))
        // 鸿蒙客户端上 POST /device/auth 偶发挂死；用 GET 预检「设备是否仍在库中」。
        .route(paths::DEVICE_INFO, get(device_info))
        .route(paths::DEVICE_HEARTBEAT, post(device_heartbeat))
        .route(paths::SYNC_STATUS, post(sync_status))
        .route(paths::SYNC_SNAPSHOT, post(sync_snapshot))
        .route(paths::SYNC_PULL, post(sync_pull))
        .route(paths::SYNC_PUSH, post(sync_push))
        .route(paths::SYNC_ACK, post(sync_ack))
        .route(paths::FILES_PREPARE, post(files_prepare))
        .route(
            "/api/v1/files/{transfer_id}/chunks/{index}",
            put(file_chunk_put).get(file_chunk_get),
        )
        .route(
            "/api/v1/files/{transfer_id}/complete",
            post(files_complete),
        )
        .route("/api/v1/files/{transfer_id}/status", post(files_status))
        .route("/api/v1/files/{transfer_id}/cancel", post(files_cancel))
        .with_state(state)
}

pub async fn serve(
    state: AppState,
    addr: SocketAddr,
    cert_pem: String,
    key_pem: String,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), Error> {
    let tls = RustlsConfig::from_pem(cert_pem.into_bytes(), key_pem.into_bytes())
        .await
        .map_err(|e| Error::Storage(format!("tls config: {e}")))?;

    let app = app_router(state);

    let handle = axum_server::Handle::new();
    let handle2 = handle.clone();
    tokio::spawn(async move {
        let _ = shutdown.await;
        handle2.graceful_shutdown(Some(std::time::Duration::from_secs(2)));
    });

    eprintln!("[lan-sync] HTTPS bind_rustls {addr}");
    axum_server::bind_rustls(addr, tls)
        .handle(handle)
        .serve(app.into_make_service())
        .await
        .map_err(|e| Error::Storage(format!("https serve: {e}")))
}

async fn server_info(State(state): State<AppState>) -> impl IntoResponse {
    let info = ServerInfo {
        protocol_version: crate::constants::PROTOCOL_VERSION,
        server_id: state.identity.server_id().clone(),
        server_name: state.identity.server_name().to_string(),
        product: state.config.product.clone(),
        public_key: state.identity.public_key_b64(),
        public_key_fingerprint: state.identity.key_fingerprint(),
        tls_certificate_sha256: state.identity.tls_fingerprint(),
        capabilities: if state.config.capabilities.is_empty() {
            DEFAULT_CAPABILITIES
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            state.config.capabilities.clone()
        },
    };
    Json(info)
}

async fn server_health() -> impl IntoResponse {
    Json(HealthInfo {
        status: "ok".into(),
        protocol_version: crate::constants::PROTOCOL_VERSION,
        server_time: now_ms(),
    })
}

async fn pairing_join(
    State(state): State<AppState>,
    Json(req): Json<PairingJoinRequest>,
) -> Result<Json<PairingJoinResponse>, ApiError> {
    let mut pm = state.pairing.lock();
    let (pairing_id, server_share) = pm.join(&req.client_share)?;
    Ok(Json(PairingJoinResponse {
        v: API_V,
        pairing_id,
        server_share,
    }))
}

async fn pairing_confirm(
    State(state): State<AppState>,
    Json(req): Json<PairingConfirmRequest>,
) -> Result<StatusCode, ApiError> {
    let mut pm = state.pairing.lock();
    pm.confirm(&req.pairing_id, &req.metadata, &req.mac)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn pairing_status(
    State(state): State<AppState>,
    Json(req): Json<PairingIdRequest>,
) -> Result<Json<Value>, ApiError> {
    let mut pm = state.pairing.lock();
    let view = pm.status(&req.pairing_id)?;
    let body = match view {
        PairingStatusView::Approved {
            metadata_b64,
            mac_b64,
        } => serde_json::json!({
            "state": "approved",
            "metadata": metadata_b64,
            "mac": mac_b64,
        }),
        PairingStatusView::State { state } => serde_json::json!({ "state": state }),
    };
    Ok(Json(body))
}

async fn pairing_complete(
    State(state): State<AppState>,
    Json(req): Json<PairingIdRequest>,
) -> Result<StatusCode, ApiError> {
    let record = {
        let mut pm = state.pairing.lock();
        pm.complete(&req.pairing_id)?
    };
    state.devices.put_device(&record).await?;
    let list = state.devices.list_devices().await?;
    write_json(&data_path(&state.config.data_dir, "devices.json"), &list)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn pairing_cancel(
    State(state): State<AppState>,
    Json(req): Json<PairingIdRequest>,
) -> Result<StatusCode, ApiError> {
    let mut pm = state.pairing.lock();
    pm.cancel(Some(&req.pairing_id))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct DeviceInfoQuery {
    device_id: String,
}

/// 未认证的设备存在性检查：存在 → 204；已删除 → 401 `unknown device`。
async fn device_info(
    State(state): State<AppState>,
    Query(q): Query<DeviceInfoQuery>,
) -> Result<StatusCode, ApiError> {
    let id = crate::ids::DeviceId::parse(&q.device_id)
        .map_err(|_| Error::protocol(ErrorCode::BadRequest, "invalid device_id"))?;
    match state.devices.get_device(&id).await? {
        Some(_) => Ok(StatusCode::NO_CONTENT),
        None => Err(ApiError(Error::protocol(
            ErrorCode::Unauthenticated,
            "unknown device",
        ))),
    }
}

async fn device_auth(
    State(state): State<AppState>,
    Json(req): Json<DeviceAuthRequest>,
) -> Result<Json<DeviceAuthResponse>, ApiError> {
    let device = state
        .devices
        .get_device(&req.device_id)
        .await?
        .ok_or_else(|| Error::protocol(ErrorCode::Unauthenticated, "unknown device"))?;
    let mut sessions = state.sessions.lock();
    let identity = &state.identity;
    let result = sessions.start_auth(
        &device,
        |msg| identity.sign(msg),
        &req.device_id,
        &req.key_id,
        &req.client_ephemeral,
        &req.client_nonce,
    )?;
    Ok(Json(DeviceAuthResponse {
        v: API_V,
        session_id: result.session_id,
        server_ephemeral: result.server_ephemeral,
        server_nonce: result.server_nonce,
        server_signature: result.server_signature,
        expires_in: result.expires_in,
    }))
}

async fn device_auth_confirm(
    State(state): State<AppState>,
    Json(req): Json<DeviceAuthConfirmRequest>,
) -> Result<Json<DeviceAuthConfirmResponse>, ApiError> {
    let devices = state.devices.list_devices().await?;
    let mut last_err = Error::protocol(ErrorCode::Unauthenticated, "unknown session");
    for device in devices {
        let mut sessions = state.sessions.lock();
        match sessions.confirm_auth(
            &device,
            &req.session_id,
            &req.client_signature,
            &req.mac,
        ) {
            Ok(result) => {
                return Ok(Json(DeviceAuthConfirmResponse {
                    v: API_V,
                    mac: result.mac,
                    session_expires_at: result.session_expires_at,
                }));
            }
            Err(e) => last_err = e,
        }
    }
    Err(ApiError(last_err))
}

async fn device_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let (sid, _plain) = open_envelope(&state, "POST", paths::DEVICE_HEARTBEAT, &headers, &body)?;
    let expires = {
        let mut sessions = state.sessions.lock();
        sessions.heartbeat(&sid)?
    };
    let resp = serde_json::json!({ "session_expires_at": expires });
    seal_json(&state, &sid, "POST", paths::DEVICE_HEARTBEAT, &resp)
}

async fn sync_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let (sid, plain) = open_envelope(&state, "POST", paths::SYNC_STATUS, &headers, &body)?;
    let req: SyncStatusRequest = serde_json::from_slice(&plain)?;
    let device_id = {
        let mut sessions = state.sessions.lock();
        sessions.get_mut(&sid)?.device_id.clone()
    };
    let mut tx = HostTx::default();
    let status = state.sync.status(&device_id, req.cursor, &mut tx).await?;
    seal_json(&state, &sid, "POST", paths::SYNC_STATUS, &status)
}

async fn sync_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let (sid, plain) = open_envelope(&state, "POST", paths::SYNC_SNAPSHOT, &headers, &body)?;
    let req: SyncSnapshotRequest = serde_json::from_slice(&plain).map_err(|e| {
        eprintln!("[lan-sync] sync/snapshot bad request json: {e}");
        ApiError(Error::Serde(e))
    })?;
    eprintln!(
        "[lan-sync] sync/snapshot begin id={:?} cols={:?} cursor={:?} limit={}",
        req.snapshot_id,
        req.collections,
        req.cursor,
        req.limit
    );
    let mut tx = HostTx::default();
    let page = state
        .sync
        .snapshot_page(
            req.snapshot_id.as_ref(),
            req.collections.as_deref(),
            req.cursor.as_deref(),
            req.limit,
            &mut tx,
        )
        .await
        .map_err(|e| {
            eprintln!("[lan-sync] sync/snapshot failed: {e}");
            ApiError(e)
        })?;
    eprintln!(
        "[lan-sync] sync/snapshot ok items={} done={} next={:?}",
        page.items.len(),
        page.done,
        page.next_cursor
    );
    seal_json(&state, &sid, "POST", paths::SYNC_SNAPSHOT, &page).map_err(|e| {
        eprintln!("[lan-sync] sync/snapshot seal failed: {}", e.0);
        e
    })
}

async fn sync_pull(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let (sid, plain) = open_envelope(&state, "POST", paths::SYNC_PULL, &headers, &body)?;
    let req: SyncPullRequest = serde_json::from_slice(&plain)?;
    let resp = state
        .sync
        .pull(req.after_sequence, req.limit, req.collections.as_deref())
        .await?;
    seal_json(&state, &sid, "POST", paths::SYNC_PULL, &resp)
}

async fn sync_push(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let (sid, plain) = open_envelope(&state, "POST", paths::SYNC_PUSH, &headers, &body)?;
    let req: SyncPushRequest = serde_json::from_slice(&plain)?;
    let device_id = {
        let mut sessions = state.sessions.lock();
        sessions.get_mut(&sid)?.device_id.clone()
    };
    let specs = state.node.collections().await?;
    let mut tx = HostTx::default();
    let outcome = state
        .sync
        .push(state.node.as_ref(), &mut tx, &device_id, &req.changes, &specs)
        .await?;
    seal_json(&state, &sid, "POST", paths::SYNC_PUSH, &outcome)
}

async fn sync_ack(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let (sid, plain) = open_envelope(&state, "POST", paths::SYNC_ACK, &headers, &body)?;
    let req: SyncAckRequest = serde_json::from_slice(&plain)?;
    let device_id = {
        let mut sessions = state.sessions.lock();
        sessions.get_mut(&sid)?.device_id.clone()
    };
    state.sync.ack(&device_id, req.sequence).await?;
    let resp = SyncAckResponse {
        acked: req.sequence,
    };
    seal_json(&state, &sid, "POST", paths::SYNC_ACK, &resp)
}

async fn files_prepare(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let (sid, plain) = open_envelope(&state, "POST", paths::FILES_PREPARE, &headers, &body)?;
    let req: FilePrepareRequest = serde_json::from_slice(&plain)?;
    let device_id = {
        let mut sessions = state.sessions.lock();
        sessions.get_mut(&sid)?.device_id.clone()
    };
    match req.direction {
        TransferDirection::Upload => {
            let size = req.size.ok_or_else(|| {
                Error::protocol(ErrorCode::BadRequest, "size required for upload")
            })?;
            let sha256 = req.sha256.ok_or_else(|| {
                Error::protocol(ErrorCode::BadRequest, "sha256 required for upload")
            })?;
            let chunk_size = req.chunk_size.ok_or_else(|| {
                Error::protocol(ErrorCode::BadRequest, "chunk_size required for upload")
            })?;
            let total_chunks = req.total_chunks.ok_or_else(|| {
                Error::protocol(ErrorCode::BadRequest, "total_chunks required for upload")
            })?;
            let record = state
                .transfers
                .prepare_upload(
                    state.node.as_ref(),
                    &device_id,
                    &req.file_id,
                    size,
                    &sha256,
                    chunk_size,
                    total_chunks,
                )
                .await?;
            let resp = FilePrepareUploadResponse {
                transfer_id: record.transfer_id,
                received_chunks: record.received_chunks,
                expires_at: record.expires_at,
            };
            seal_json(&state, &sid, "POST", paths::FILES_PREPARE, &resp)
        }
        TransferDirection::Download => {
            let record = state
                .transfers
                .prepare_download(state.node.as_ref(), &device_id, &req.file_id)
                .await?;
            let resp = FilePrepareDownloadResponse {
                transfer_id: record.transfer_id,
                size: record.size,
                sha256: record.sha256,
                chunk_size: record.chunk_size,
                total_chunks: record.total_chunks,
                expires_at: record.expires_at,
            };
            seal_json(&state, &sid, "POST", paths::FILES_PREPARE, &resp)
        }
    }
}

async fn file_chunk_put(
    State(state): State<AppState>,
    Path((transfer_id, index)): Path<(String, u32)>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    let sid = session_id_from_header(&headers)?;
    let transfer_id = TransferId::parse(&transfer_id)?;
    let (device_id, c2s) = {
        let mut sessions = state.sessions.lock();
        let session = sessions.get_mut(&sid)?;
        (session.device_id.clone(), *session.c2s_key())
    };
    let record = state
        .transfers
        .get_for_device(&transfer_id, &device_id)
        .await?;
    if record.direction != TransferDirection::Upload {
        return Err(ApiError(Error::protocol(
            ErrorCode::Conflict,
            "transfer is not an upload",
        )));
    }
    if index >= record.total_chunks {
        return Err(ApiError(Error::protocol(
            ErrorCode::BadRequest,
            "chunk index out of range",
        )));
    }
    let key = state.transfers.transfer_key(&c2s, &transfer_id)?;
    state
        .transfers
        .open_chunk(&key, state.node.as_ref(), &record, index, &body)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn file_chunk_get(
    State(state): State<AppState>,
    Path((transfer_id, index)): Path<(String, u32)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let sid = session_id_from_header(&headers)?;
    let transfer_id = TransferId::parse(&transfer_id)?;
    let (device_id, s2c) = {
        let mut sessions = state.sessions.lock();
        let session = sessions.get_mut(&sid)?;
        (session.device_id.clone(), *session.s2c_key())
    };
    let record = state
        .transfers
        .get_for_device(&transfer_id, &device_id)
        .await?;
    if record.direction != TransferDirection::Download {
        return Err(ApiError(Error::protocol(
            ErrorCode::Conflict,
            "transfer is not a download",
        )));
    }
    if index >= record.total_chunks {
        return Err(ApiError(Error::protocol(
            ErrorCode::BadRequest,
            "chunk index out of range",
        )));
    }
    let key = state.transfers.transfer_key(&s2c, &transfer_id)?;
    let sealed = state
        .transfers
        .read_sealed_chunk(&key, state.node.as_ref(), &record, index)
        .await?;
    Ok((
        StatusCode::OK,
        [("content-type", "application/octet-stream")],
        sealed,
    )
        .into_response())
}

async fn files_complete(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let path = paths::files_complete(&transfer_id);
    let (sid, plain) = open_envelope(&state, "POST", &path, &headers, &body)?;
    let req: FileCompleteRequest = serde_json::from_slice(&plain)?;
    let transfer_id = TransferId::parse(&transfer_id)?;
    let device_id = {
        let mut sessions = state.sessions.lock();
        sessions.get_mut(&sid)?.device_id.clone()
    };
    // Upload：服务端校验分块并落盘；Download：客户端已收齐后告知服务端标记完成。
    let _record = state
        .transfers
        .get_for_device(&transfer_id, &device_id)
        .await?;
    state
        .transfers
        .complete(state.node.as_ref(), &device_id, &transfer_id, &req.sha256)
        .await?;
    let resp = FileCompleteResponse {
        state: TransferState::Complete,
    };
    seal_json(&state, &sid, "POST", &path, &resp)
}

async fn files_status(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let path = paths::files_status(&transfer_id);
    let (sid, _plain) = open_envelope(&state, "POST", &path, &headers, &body)?;
    let transfer_id = TransferId::parse(&transfer_id)?;
    let device_id = {
        let mut sessions = state.sessions.lock();
        sessions.get_mut(&sid)?.device_id.clone()
    };
    let record = state
        .transfers
        .get_for_device(&transfer_id, &device_id)
        .await?;
    let resp = FileStatusResponse {
        state: record.state,
        received_chunks: record.received_chunks,
        total_chunks: record.total_chunks,
    };
    seal_json(&state, &sid, "POST", &path, &resp)
}

async fn files_cancel(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let path = paths::files_cancel(&transfer_id);
    let (sid, _plain) = open_envelope(&state, "POST", &path, &headers, &body)?;
    let transfer_id = TransferId::parse(&transfer_id)?;
    let device_id = {
        let mut sessions = state.sessions.lock();
        sessions.get_mut(&sid)?.device_id.clone()
    };
    state
        .transfers
        .cancel(state.node.as_ref(), &device_id, &transfer_id)
        .await?;
    let resp = FileCancelResponse {
        state: TransferState::Cancelled,
    };
    seal_json(&state, &sid, "POST", &path, &resp)
}

fn session_id_from_header(headers: &HeaderMap) -> Result<SessionId, ApiError> {
    let value = headers
        .get("X-Sync-Session")
        .or_else(|| headers.get("x-sync-session"))
        .ok_or_else(|| {
            Error::protocol(ErrorCode::Unauthenticated, "missing X-Sync-Session header")
        })?;
    let s = value
        .to_str()
        .map_err(|_| Error::protocol(ErrorCode::BadRequest, "invalid X-Sync-Session header"))?;
    Ok(SessionId::parse(s)?)
}

fn open_envelope(
    state: &ServerState,
    method: &str,
    path: &str,
    _headers: &HeaderMap,
    body: &[u8],
) -> Result<(crate::ids::SessionId, Vec<u8>), ApiError> {
    let envelope: crate::crypto::envelope::Envelope = serde_json::from_slice(body)?;
    let mut sessions = state.sessions.lock();
    let session = sessions.get_mut(&envelope.sid)?;
    let key: [u8; KEY_LEN] = *session.c2s_key();
    let plain = session.open(&key, method, path, &envelope)?;
    Ok((envelope.sid.clone(), plain))
}

fn seal_json<T: serde::Serialize>(
    state: &ServerState,
    sid: &crate::ids::SessionId,
    method: &str,
    path: &str,
    value: &T,
) -> Result<Json<Value>, ApiError> {
    let plain = serde_json::to_vec(value)?;
    let mut sessions = state.sessions.lock();
    let session = sessions.get_mut(sid)?;
    let key: [u8; KEY_LEN] = *session.s2c_key();
    let env = session.seal(&key, method, path, &plain)?;
    Ok(Json(serde_json::to_value(env)?))
}

struct ApiError(Error);

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        Self(e)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        Self(Error::Serde(e))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self
            .0
            .code()
            .map(|c| {
                StatusCode::from_u16(c.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            })
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = Json(self.0.to_body());
        (status, body).into_response()
    }
}
