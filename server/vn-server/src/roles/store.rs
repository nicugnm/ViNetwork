// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `store` role: the framework store in `data/store/` (one redb file per partition plus the shared log, one
//! group-commit writer; ADR-0008 §D1-§D2) and its bus service (checkpoints with C6 validation and fence floors,
//! session records). Its record-tag key lives in `secrets/store/tag.key`.
//!
//! **Replica id.** Each partition's Raft voter id is persisted at its first initialisation. The bus NodeId is
//! fresh on every spawn (B11), so the store runs its partitions under a *replica id* kept in
//! `data/store/replica.id` (the bus NodeId of its first start): a restarted store, or a restarted world, leads its
//! own one-voter partitions again instead of joining them as a learner (T4code-2).

use std::sync::Arc;

use tokio::sync::watch;
use vn_bus::{Bus, MapMirror};
use vn_cell_worker::driver::TickClock;
use vn_storage::{DataLayout, TagKey};
use vn_store::partition::{Store, StoreOptions};
use vn_store::{CertLinks, StoreService};
use vn_types::NodeId;

/// The replica file (`[INVENTED]` name; decimal, one line).
pub const REPLICA_FILE: &str = "replica.id";

/// The store's stable Raft replica id: read from `data/store/replica.id`, or `first` written there on the first
/// start (created exclusively, 0600, synced).
pub fn replica_id(data_dir: &std::path::Path, first: NodeId) -> std::io::Result<NodeId> {
    let dir = data_dir.join("store");
    std::fs::create_dir_all(&dir)?;
    let p = dir.join(REPLICA_FILE);
    match std::fs::read_to_string(&p) {
        Ok(s) => {
            let v: u32 = s.trim().parse().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "data/store/replica.id is not a number",
                )
            })?;
            if v == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "data/store/replica.id is 0",
                ));
            }
            Ok(NodeId::new(v))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::io::Write;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&p)?;
            writeln!(f, "{}", first.get())?;
            f.sync_all()?;
            if let Ok(d) = std::fs::File::open(&dir) {
                let _ = d.sync_all();
            }
            Ok(first)
        }
        Err(e) => Err(e),
    }
}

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
) -> anyhow::Result<std::sync::Weak<Store>> {
    let replica =
        replica_id(data_dir, node).map_err(|e| anyhow::anyhow!("store replica id: {e}"))?;
    tracing::info!(%node, %replica, "store: bus node and stable Raft replica id");
    let mut opts = StoreOptions::new(replica);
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
        store.clone(),
        bus.clone(),
        mirror,
        Arc::new(CertLinks::new(bus.peer_keys().clone(), cm)),
        cm,
        Arc::new(move || clock.now()),
    );
    let inbox = bus
        .take_inbox()
        .ok_or_else(|| anyhow::anyhow!("store: bus inbox already taken"))?;
    // A weak handle for backups (`crate::backup`): the store still closes its files at a graceful stop.
    let handle = Arc::downgrade(&store);
    tokio::spawn(async move {
        svc.run(inbox, stop).await;
        // Release the partitions' files on a graceful stop (a restarted world, or the dev profile reopening the
        // same directory in this process).
        match Arc::try_unwrap(store) {
            Ok(s) => {
                if let Err(e) = s.shutdown().await {
                    tracing::warn!(error = %e, "store shutdown");
                }
            }
            Err(_) => {
                tracing::debug!("store still shared at stop; its files close with the process")
            }
        }
    });
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_replica_id_is_the_first_nodes_and_stays_across_restarts() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            replica_id(d.path(), NodeId::new(7)).unwrap(),
            NodeId::new(7)
        );
        // A later spawn has a fresh bus NodeId; the replica id does not change.
        assert_eq!(
            replica_id(d.path(), NodeId::new(19)).unwrap(),
            NodeId::new(7)
        );
        std::fs::write(d.path().join("store").join(REPLICA_FILE), "x\n").unwrap();
        assert!(
            replica_id(d.path(), NodeId::new(19)).is_err(),
            "a corrupt file is an error, not a reset"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_store_reopened_under_a_new_bus_node_leads_its_partitions_again() {
        // T4code-2 regression: the second open used to time out as a Learner of its own one-voter membership.
        let d = tempfile::tempdir().unwrap();
        let tag = [7u8; 32];
        for node in [3u32, 11u32] {
            let replica = replica_id(d.path(), NodeId::new(node)).unwrap();
            let mut opts = StoreOptions::new(replica);
            opts.partitions = 4;
            let store = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                Store::open(&DataLayout::new(d.path()), TagKey::from_bytes(tag), opts),
            )
            .await
            .expect("open within 30 s")
            .expect("the store opens and leads its partitions");
            store.shutdown().await.unwrap();
        }
    }
}
