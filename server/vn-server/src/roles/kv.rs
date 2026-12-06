// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-resource key-value store hosting (`vn-kv`) inside the `store` role (contracts §5.3 P9; ADR-0008 §D7).
//!
//! Opens a dedicated persistent redb database at `<data_dir>/store/kv.redb` keyed with the world's store
//! record-tag key so resource KV entries are integrity-verified on every read and survive restarts.

use std::path::Path;
use std::sync::Arc;

use vn_kv::{KvLimits, KvService, NoLeaseAuthority, SystemClock};
use vn_storage::{EngineOptions, RedbEngine, TagKey};

/// File name of the persistent KV database inside `<data_dir>/store/`.
pub const KV_FILE: &str = "kv.redb";

/// Opens the persistent [`KvService`] under `<data_dir>/store/kv.redb` using `tag_key` and `limits`.
pub fn open(
    data_dir: &Path,
    tag_key: [u8; 32],
    limits: KvLimits,
) -> anyhow::Result<Arc<KvService>> {
    let dir = data_dir.join("store");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(KV_FILE);
    let engine = RedbEngine::open(&path, EngineOptions::default())
        .map_err(|e| anyhow::anyhow!("kv engine open ({}): {e}", path.display()))?;
    let svc = KvService::open(
        Arc::new(engine),
        TagKey::from_bytes(tag_key),
        limits,
        Arc::new(SystemClock::default()),
        Arc::new(NoLeaseAuthority),
    )
    .map_err(|e| anyhow::anyhow!("kv service open: {e}"))?;
    tracing::info!(path = %path.display(), "store: persistent vn-kv service open (P9)");
    Ok(Arc::new(svc))
}
