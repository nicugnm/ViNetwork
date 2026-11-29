// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `store` role: the framework store in `data/store/` (one redb file per partition plus the shared log, one
//! group-commit writer; ADR-0008 §D1-§D2) and its bus service (checkpoints with C6 validation and fence floors,
//! session records). Its record-tag key lives in `secrets/store/tag.key`.

use std::sync::Arc;

use tokio::sync::watch;
use vn_bus::{Bus, MapMirror};
use vn_cell_worker::driver::TickClock;
use vn_storage::{DataLayout, TagKey};
use vn_store::partition::{Store, StoreOptions};
use vn_store::{CertLinks, StoreService};
use vn_types::NodeId;

/// Opens the store and runs its service on `bus` until `stop`.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    data_dir: &std::path::Path,
    tag_key: [u8; 32],
    node: NodeId,
    partitions: u16,
    cm: NodeId,
    bus: Bus,
    mirror: Arc<MapMirror>,
    clock: TickClock,
    stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut opts = StoreOptions::new(node);
    opts.partitions = partitions;
    let store = Arc::new(
        Store::open(
            &DataLayout::new(data_dir),
            TagKey::from_bytes(tag_key),
            opts,
        )
        .await
        .map_err(|e| anyhow::anyhow!("store open: {e}"))?,
    );
    let svc = StoreService::new(
        store,
        bus.clone(),
        mirror,
        Arc::new(CertLinks::new(bus.peer_keys().clone(), cm)),
        cm,
        Arc::new(move || clock.now()),
    );
    let inbox = bus
        .take_inbox()
        .ok_or_else(|| anyhow::anyhow!("store: bus inbox already taken"))?;
    tokio::spawn(svc.run(inbox, stop));
    Ok(())
}
