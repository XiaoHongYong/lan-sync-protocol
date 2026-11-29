//! Load / create long-term identities on disk.

use crate::crypto::identity::{DeviceIdentity, ServerIdentity};
use crate::error::{Error, Result};
use crate::ids::{DeviceId, ServerId};
use crate::runtime::persist::{data_path, ensure_dir, read_json, write_json};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize)]
struct ServerIdentityFile {
    server_id: String,
    server_name: String,
    secret_key_hex: String,
    tls_cert_pem: String,
    tls_key_pem: String,
    tls_cert_der_hex: String,
}

#[derive(Serialize, Deserialize)]
struct DeviceIdentityFile {
    device_id: String,
    secret_key_hex: String,
}

/// Load server identity from `data_dir/server_identity.json`, or create one.
pub fn load_or_create_server_identity(
    data_dir: &str,
    server_name: &str,
) -> Result<ServerIdentity> {
    ensure_dir(Path::new(data_dir))?;
    let path = data_path(data_dir, "server_identity.json");
    if let Some(file) = read_json::<ServerIdentityFile>(&path)? {
        let server_id = ServerId::parse(&file.server_id)?;
        let secret = hex_to_32(&file.secret_key_hex)?;
        let der = hex::decode(&file.tls_cert_der_hex)
            .map_err(|e| Error::Encoding(format!("tls der hex: {e}")))?;
        return Ok(ServerIdentity::from_parts(
            server_id,
            file.server_name,
            secret,
            file.tls_cert_pem,
            file.tls_key_pem,
            der,
        ));
    }

    let identity = ServerIdentity::generate(server_name)?;
    let file = ServerIdentityFile {
        server_id: identity.server_id().as_str().to_string(),
        server_name: identity.server_name().to_string(),
        secret_key_hex: hex::encode(identity.secret_key_bytes()),
        tls_cert_pem: identity.tls_cert_pem().to_string(),
        tls_key_pem: identity.tls_key_pem().to_string(),
        tls_cert_der_hex: hex::encode(identity.tls_cert_der()),
    };
    write_json(&path, &file)?;
    Ok(identity)
}

/// Load device identity from `data_dir/device_identity.json`, or create one.
pub fn load_or_create_device_identity(data_dir: &str) -> Result<DeviceIdentity> {
    ensure_dir(Path::new(data_dir))?;
    let path = data_path(data_dir, "device_identity.json");
    if let Some(file) = read_json::<DeviceIdentityFile>(&path)? {
        let device_id = DeviceId::parse(&file.device_id)?;
        let secret = hex_to_32(&file.secret_key_hex)?;
        return Ok(DeviceIdentity::from_parts(device_id, secret));
    }

    let identity = DeviceIdentity::generate();
    let file = DeviceIdentityFile {
        device_id: identity.device_id().as_str().to_string(),
        secret_key_hex: hex::encode(identity.secret_key_bytes()),
    };
    write_json(&path, &file)?;
    Ok(identity)
}

fn hex_to_32(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s).map_err(|e| Error::Encoding(format!("key hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(Error::Encoding("key must be 32 bytes".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}
