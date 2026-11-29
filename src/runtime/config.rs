//! Product / runtime configuration.

use crate::constants::{DEFAULT_CAPABILITIES, DEFAULT_PORT};

/// Product id used in mDNS TXT and `/server/info`.
pub const MUSIC_PLAYER_PRODUCT: &str = "MusicPlayer";

/// Shared product settings for MusicPlayer embeddings.
#[derive(Debug, Clone)]
pub struct ProductConfig {
    /// Product identifier (`MusicPlayer`).
    pub product: String,
    /// Human-readable server/client display name.
    pub display_name: String,
    /// Device type string (`desktop` / `phone` / …).
    pub device_type: String,
    /// HTTPS listen / connect port.
    pub port: u16,
    /// Capability tokens.
    pub capabilities: Vec<String>,
    /// Persistent data directory (identity, pairing, sync state).
    pub data_dir: String,
}

impl ProductConfig {
    /// MusicPlayer defaults.
    pub fn music_player(display_name: impl Into<String>, data_dir: impl Into<String>) -> Self {
        Self {
            product: MUSIC_PLAYER_PRODUCT.to_string(),
            display_name: display_name.into(),
            device_type: "desktop".into(),
            port: DEFAULT_PORT,
            capabilities: DEFAULT_CAPABILITIES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            data_dir: data_dir.into(),
        }
    }

    /// HarmonyOS phone client defaults.
    pub fn harmony_client(display_name: impl Into<String>, data_dir: impl Into<String>) -> Self {
        let mut c = Self::music_player(display_name, data_dir);
        c.device_type = "phone".into();
        c
    }
}
