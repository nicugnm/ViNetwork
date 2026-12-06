// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `cell-manager` role: the consensus log in `data/raft/` (openraft, one voter in a cluster of one; contracts
//! §3.2 "Consensus from M1"), the world's Cells defined from the shared map, and the `CmBus` endpoint (leases,
//! partition map, id blocks, fetches, the A4 sweep).
//!
//! Its record-tag key lives in `secrets/cm/tag.key` (created on first start, 0600); its decision-signing key is its
//! node key (the bus certificate key, so receivers verify Resolves and AuthorityRecords with the key they
//! authenticated).

use std::sync::Arc;

use tokio::sync::watch;
use vn_bus::Bus;
use vn_cell_manager::manager::{CellManager, CellManagerOptions};
use vn_cell_manager::partition_map::Bounds;
use vn_cell_manager::resolve::DecisionSigner;
use vn_cell_manager::session::SystemClock;
use vn_cell_manager::state::{CellDef, CellKey, Refusal};
use vn_cell_manager::storage::{DataLayout, TagKey};
use vn_cell_manager::{CmBus, CmBusConfig, CmError};
use vn_types::{NodeId, Vec3, WorldId};

use crate::world::World;

/// Opens the cell manager in `data_dir` (`data/raft/`).
pub async fn open(
    world_id: WorldId,
    data_dir: &std::path::Path,
    tag_key: [u8; 32],
    signing_seed: &[u8; 32],
    service_partitions: u16,
) -> Result<Arc<CellManager>, CmError> {
    let mut opts = CellManagerOptions::new(world_id);
    opts.service_partitions = service_partitions;
    let cm = CellManager::open(
        &DataLayout::new(data_dir),
        TagKey::from_bytes(tag_key),
        DecisionSigner::from_secret(signing_seed, world_id),
        opts,
        Arc::new(SystemClock),
    )
    .await?;
    Ok(Arc::new(cm))
}

/// Defines every Cell of `world` (idempotent across restarts: already-defined Cells are kept).
pub async fn define_world(cm: &CellManager, world: &World) -> Result<usize, CmError> {
    let map = world.map();
    let mut defined = 0usize;
    for c in map.cells() {
        let Some(auth_space) = map.base_auth_space(c.region) else {
            continue;
        };
        #[allow(clippy::cast_possible_truncation)]
        let bounds = Bounds::new(
            Vec3::new(c.bounds.min.x as f32, c.bounds.min.y as f32, -1000.0),
            Vec3::new(c.bounds.max.x as f32, c.bounds.max.y as f32, 10_000.0),
        );
        let Some(bounds) = bounds else {
            continue;
        };
        match cm
            .define_cell(CellDef {
                key: CellKey {
                    region: c.region,
                    layer: c.layer,
                    cell: c.id,
                },
                auth_space,
                bounds,
                dilation_m: 32.0,
            })
            .await
        {
            Ok(()) => defined += 1,
            Err(CmError::Refused(Refusal::CellExists)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(defined)
}

/// Runs the cm's bus endpoint until `stop` (placement on: Cells go to the least-loaded live worker; M4 live
/// `AutoSplitController` & `LayerManager` enabled with optional env tuning for lab tests).
pub async fn run(
    cm: Arc<CellManager>,
    bus: Bus,
    store: NodeId,
    stop: watch::Receiver<bool>,
) -> Arc<CmBus> {
    let mut split_policy = vn_cell_manager::SplitMergePolicy::default();
    let baseline_edge = cm
        .partition_map()
        .cells
        .iter()
        .map(|c| (c.bounds.max.x - c.bounds.min.x).max(c.bounds.max.y - c.bounds.min.y))
        .fold(0.0_f32, f32::max);
    if baseline_edge.is_finite() && baseline_edge > 0.0 {
        split_policy.max_cell_extent_m = Some(baseline_edge);
    }
    if let Some(v) = std::env::var("VN_AUTOSPLIT_ENTITIES")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n >= 4)
    {
        split_policy.split_entities = v;
        split_policy.merge_entities = (v / 3).max(2);
    }
    if let Some(v) = std::env::var("VN_AUTOSPLIT_SUSTAIN_S")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n >= 1)
    {
        split_policy.split_sustain_s = v;
        split_policy.merge_sustain_s = v.saturating_mul(2);
    }
    let mut layering_policy = vn_cell_manager::LayeringPolicy::default();
    if let Some(v) = std::env::var("VN_LAYER_OPEN_PRESSURE")
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|&p| p.is_finite() && p > 0.05)
    {
        layering_policy.open_pressure = v;
    }
    if let Some(v) = std::env::var("VN_LAYER_OPEN_SUSTAIN_S")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n >= 1)
    {
        layering_policy.open_sustain_s = v;
        layering_policy.group_change_gap_s = v;
    }
    let cfg = CmBusConfig {
        store: Some(store),
        auto_place: true,
        dynamic_topology: true,
        split_policy,
        layering_policy,
        ..CmBusConfig::default()
    };
    let cmbus = CmBus::new(cm.clone(), bus.clone(), cfg);
    // P4: the fenced-lease authority lives in the cell manager's process (contracts §5.4 "the single authority");
    // the cm grants it every `vn.leases/authority` partition and journals through its log.
    cmbus.install_fence(Box::new(crate::fence::CmFence::new(
        vn_services::fence::AuthorityConfig::default(),
    )));
    match bus.take_inbox() {
        Some(inbox) => {
            tokio::spawn(cmbus.clone().run(inbox, stop.clone()));
        }
        None => tracing::error!("cell manager: bus inbox already taken"),
    }
    tokio::spawn(serve_partitions(cm, bus, stop));
    cmbus
}

/// Keyed-service partitions P of a world (fixed at first deploy; contracts §5.4 default 1024 `[INVENTED]` there,
/// 16 for a cluster of one here, as the dev and child layouts have always opened the cell manager with).
pub const SERVICE_PARTITIONS: u16 = 16;

/// How often the cell manager looks for services nodes without their keyed-service partitions `[INVENTED]`.
const PARTITION_SCAN: std::time::Duration = std::time::Duration::from_secs(1);
/// Partition grants proposed per scan (each is one log entry) `[INVENTED]`.
const GRANTS_PER_SCAN: usize = 256;

/// Keyed-service partitions for the services nodes of a cluster of one (contracts §5.4): every partition `0..P` goes
/// to the live services node (the newest one), and the grant is sent to it as `PartitionLeaseGrant` (the
/// cell-manager library grants on request but sends no grant). A partition still held by a dead node is granted
/// once the cell manager lets it be reassigned (its node session expired or the node exited). TODO(M3): several
/// services nodes share the partitions (placement), and the grant travels in the partition map.
pub async fn serve_partitions(cm: Arc<CellManager>, bus: Bus, mut stop: watch::Receiver<bool>) {
    let mut sent: std::collections::HashMap<(NodeId, u16), vn_types::LeaseEpoch> =
        std::collections::HashMap::new();
    let mut iv = tokio::time::interval(PARTITION_SCAN);
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = iv.tick() => {}
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            return;
        }
        let parts = cm.world().map_or(0, |w| w.service_partitions);
        let Some(node) = bus
            .links()
            .iter()
            .filter(|l| l.peer().has_role(vn_types::Role::Services))
            .map(|l| l.peer().node())
            .max_by_key(|n| n.get())
        else {
            continue;
        };
        if !cm.is_live(node) {
            continue;
        }
        sent.retain(|(n, _), _| *n == node);
        let mut proposed = 0usize;
        for p in 0..parts {
            if sent.contains_key(&(node, p)) {
                continue;
            }
            if proposed >= GRANTS_PER_SCAN {
                break;
            }
            proposed += 1;
            let epoch = match cm.grant_partition(p, node).await {
                Ok(e) => e,
                Err(CmError::Refused(Refusal::LeaseHeld)) => {
                    // Already held: by this node (a lost grant message: re-send it) or by another one.
                    match cm.read(|s| s.partition(p).copied()) {
                        Some(l) if l.holder == Some(node) => l.lease_epoch,
                        _ => continue,
                    }
                }
                Err(e) => {
                    tracing::debug!(partition = p, %node, error = %e, "keyed-service partition not granted yet");
                    continue;
                }
            };
            let Some(link) = bus.link_to(node) else { break };
            let g = vn_bus::msg::PartitionLeaseGrant {
                partition: p,
                holder: node,
                lease_epoch: epoch,
                map_version: 0,
            };
            if link
                .try_send(&g, vn_bus::SendMeta::at(cm.now_tick()))
                .is_ok()
            {
                sent.insert((node, p), epoch);
            }
        }
        if proposed > 0 {
            tracing::info!(%node, granted = sent.len(), of = parts, "keyed-service partitions granted to the services node");
        }
    }
}
