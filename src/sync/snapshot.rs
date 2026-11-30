//! Snapshot creation and paging.

use crate::constants::{MAX_SNAPSHOTS, MAX_SNAPSHOT_PAGE, SNAPSHOT_TTL_MS};
use crate::error::{Error, ErrorCode, Result};
use crate::ids::SnapshotId;
use crate::node::{ContentProvider, Tx};
use crate::store::SnapshotStore;
use crate::types::sync::SnapshotMeta;
use crate::util::now_ms;
use std::sync::Arc;

/// Snapshot manager backed by ContentProvider + SnapshotStore.
pub struct SnapshotManager<S: SnapshotStore> {
    store: Arc<S>,
}

impl<S: SnapshotStore> SnapshotManager<S> {
    /// Create a manager.
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Create a new snapshot for the given collections.
    pub async fn create<P, T>(
        &self,
        provider: &P,
        tx: &mut T,
        collections: &[String],
        snapshot_sequence: u64,
    ) -> Result<SnapshotMeta>
    where
        P: ContentProvider<Tx = T>,
        T: Tx,
    {
        self.gc_expired().await?;
        let snapshot_id = SnapshotId::generate();
        let mut all = Vec::new();
        for collection in collections {
            let mut cursor: Option<String> = None;
            loop {
                let page = provider
                    .read_snapshot(tx, collection, cursor.as_deref(), MAX_SNAPSHOT_PAGE)
                    .await?;
                all.extend(page.items);
                if page.done {
                    break;
                }
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
        }
        if all.len() > crate::constants::MAX_SNAPSHOT_ENTITIES {
            return Err(Error::protocol(
                ErrorCode::PayloadTooLarge,
                "snapshot exceeds entity limit",
            ));
        }
        let now = now_ms();
        let meta = SnapshotMeta {
            snapshot_id: snapshot_id.clone(),
            snapshot_sequence,
            collections: collections.to_vec(),
            expires_at: now + SNAPSHOT_TTL_MS,
            created_at: now,
        };
        self.store.put_entities(&snapshot_id, &all).await?;
        self.store.put_meta(&meta).await?;

        // Enforce max retained snapshots.
        let metas = self.store.list_metas().await?;
        if metas.len() > MAX_SNAPSHOTS {
            let overflow = metas.len() - MAX_SNAPSHOTS;
            for old in metas.into_iter().take(overflow) {
                self.store.delete(&old.snapshot_id).await?;
            }
        }
        Ok(meta)
    }

    /// Read a snapshot page.
    pub async fn read_page(
        &self,
        snapshot_id: &SnapshotId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<(SnapshotMeta, Vec<crate::types::change::Entity>, Option<String>, bool)> {
        let meta = self
            .store
            .get_meta(snapshot_id)
            .await?
            .ok_or_else(|| Error::protocol(ErrorCode::NotFound, "snapshot not found"))?;
        if now_ms() >= meta.expires_at {
            return Err(Error::protocol(
                ErrorCode::ResetRequired,
                "snapshot expired",
            ));
        }
        let limit = limit.min(MAX_SNAPSHOT_PAGE);
        let (items, next, done) = self.store.read_page(snapshot_id, cursor, limit).await?;
        Ok((meta, items, next, done))
    }

    async fn gc_expired(&self) -> Result<()> {
        let now = now_ms();
        for meta in self.store.list_metas().await? {
            if now >= meta.expires_at {
                self.store.delete(&meta.snapshot_id).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::memory::MemorySnapshotStore;
    use crate::types::change::Entity;
    use crate::types::sync::{CollectionSpec, SnapshotPage};
    use async_trait::async_trait;
    use std::sync::Arc;

    struct MemTx;
    struct StaticProvider {
        items: Vec<Entity>,
    }

    #[async_trait]
    impl ContentProvider for StaticProvider {
        type Tx = MemTx;
        async fn collections(&self) -> Result<Vec<CollectionSpec>> {
            Ok(vec![CollectionSpec {
                name: "notes".into(),
                schema_version: 1,
            }])
        }
        async fn read_snapshot(
            &self,
            _tx: &mut MemTx,
            collection: &str,
            _cursor: Option<&str>,
            _limit: usize,
        ) -> Result<SnapshotPage> {
            Ok(SnapshotPage {
                items: self
                    .items
                    .iter()
                    .filter(|e| e.collection == collection)
                    .cloned()
                    .collect(),
                next_cursor: None,
                done: true,
            })
        }
    }

    #[tokio::test]
    async fn read_page_expired_returns_reset_required() {
        let store = Arc::new(MemorySnapshotStore::default());
        let mgr = SnapshotManager::new(store.clone());
        let snapshot_id = SnapshotId::generate();
        let meta = SnapshotMeta {
            snapshot_id: snapshot_id.clone(),
            snapshot_sequence: 1,
            collections: vec!["notes".into()],
            expires_at: now_ms() - 1,
            created_at: now_ms() - 10_000,
        };
        store.put_entities(&snapshot_id, &[]).await.unwrap();
        store.put_meta(&meta).await.unwrap();
        let err = mgr.read_page(&snapshot_id, None, 10).await.unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::ResetRequired));
    }

    #[tokio::test]
    async fn create_then_read_roundtrip() {
        let store = Arc::new(MemorySnapshotStore::default());
        let mgr = SnapshotManager::new(store);
        let provider = StaticProvider {
            items: vec![Entity {
                collection: "notes".into(),
                entity_id: "a".into(),
                payload: serde_json::json!({"t": 1}),
                updated_at: now_ms(),
            }],
        };
        let mut tx = MemTx;
        let meta = mgr
            .create(&provider, &mut tx, &["notes".to_string()], 3)
            .await
            .unwrap();
        assert_eq!(meta.snapshot_sequence, 3);
        let (m, items, next, done) = mgr.read_page(&meta.snapshot_id, None, 10).await.unwrap();
        assert_eq!(m.snapshot_id, meta.snapshot_id);
        assert_eq!(items.len(), 1);
        assert!(done);
        assert!(next.is_none());
    }

    #[tokio::test]
    async fn read_unknown_snapshot_not_found() {
        let store = Arc::new(MemorySnapshotStore::default());
        let mgr = SnapshotManager::new(store);
        let err = mgr
            .read_page(&SnapshotId::generate(), None, 10)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some(ErrorCode::NotFound));
    }
}
