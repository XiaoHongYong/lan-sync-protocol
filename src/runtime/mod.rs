//! HTTPS + mDNS runtime for LAN Sync server and client roles.
//!
//! Enable with Cargo feature `runtime`. Host applications still implement
//! [`crate::node`] traits (or pass FFI callbacks that bridge to them).

pub mod alloc;
mod config;
mod identity_store;
mod mdns;
mod node_bridge;
mod persist;

pub mod client;
pub mod server;

pub use client::SyncClient;
pub use config::{ProductConfig, MUSIC_PLAYER_PRODUCT};
pub use identity_store::{load_or_create_device_identity, load_or_create_server_identity};
pub use mdns::{browse_servers, lan_iface_fingerprint, register_server, MdnsRegistration};
pub use node_bridge::{HostNodeCallbacks, JsonHostNode};
pub use server::SyncServer;

/// Install rustls `ring` CryptoProvider once.
///
/// axum-server / hyper-rustls 可能同时拉入 aws-lc-rs 与 ring；未显式 install 时
/// HTTPS bind 会在运行时 panic，表现为「服务器已启动」但 :18443 无人监听。
pub fn ensure_rustls_crypto_provider() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        match rustls::crypto::ring::default_provider().install_default() {
            Ok(()) => eprintln!("[lan-sync] rustls CryptoProvider=ring installed"),
            Err(_) => eprintln!("[lan-sync] rustls CryptoProvider already set"),
        }
    });
}

/// MusicPlayer collection names used by both desktop and HarmonyOS adapters.
pub mod collections {
    /// Track metadata (primarily server → client).
    pub const TRACKS: &str = "music_tracks";
    /// Playlist metadata (bidirectional).
    pub const PLAYLISTS: &str = "music_playlists";
    /// Playlist membership (bidirectional).
    pub const PLAYLIST_TRACKS: &str = "music_playlist_tracks";
    /// Favorites (bidirectional).
    pub const FAVORITES: &str = "music_favorites";
    /// Ratings (bidirectional).
    pub const RATINGS: &str = "music_ratings";
    /// Play history (bidirectional).
    pub const PLAY_HISTORY: &str = "music_play_history";
    /// Lyrics text / matching (bidirectional).
    pub const LYRICS: &str = "music_lyrics";

    /// Default schema version for v1 payloads.
    pub const SCHEMA_V1: u32 = 1;

    /// All collections advertised by MusicPlayer.
    pub fn all_specs() -> Vec<crate::types::sync::CollectionSpec> {
        [
            TRACKS,
            PLAYLISTS,
            PLAYLIST_TRACKS,
            FAVORITES,
            RATINGS,
            PLAY_HISTORY,
            LYRICS,
        ]
        .into_iter()
        .map(|name| crate::types::sync::CollectionSpec {
            name: name.to_string(),
            schema_version: SCHEMA_V1,
        })
        .collect()
    }
}
