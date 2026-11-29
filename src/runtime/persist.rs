//! Lightweight JSON persistence helpers for runtime state.

use crate::error::{Error, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Ensure `dir` exists.
pub fn ensure_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).map_err(|e| Error::Storage(e.to_string()))?;
    Ok(())
}

/// Read JSON file if present.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read(path).map_err(|e| Error::Storage(e.to_string()))?;
    let value = serde_json::from_slice(&data)?;
    Ok(Some(value))
}

/// Atomically write JSON (temp + rename).
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let data = serde_json::to_vec_pretty(value)?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &data).map_err(|e| Error::Storage(e.to_string()))?;
    fs::rename(&tmp, path).map_err(|e| Error::Storage(e.to_string()))?;
    Ok(())
}

/// Path under data dir.
pub fn data_path(data_dir: &str, name: &str) -> PathBuf {
    PathBuf::from(data_dir).join(name)
}
