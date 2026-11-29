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

/// Runs the cm's bus endpoint until `stop` (placement on: Cells go to the least-loaded live worker).
pub async fn run(
    cm: Arc<CellManager>,
    bus: Bus,
    store: NodeId,
    stop: watch::Receiver<bool>,
) -> Arc<CmBus> {
    let cfg = CmBusConfig {
        store: Some(store),
        auto_place: true,
        ..CmBusConfig::default()
    };
    let cmbus = CmBus::new(cm, bus.clone(), cfg);
    match bus.take_inbox() {
        Some(inbox) => {
            tokio::spawn(cmbus.clone().run(inbox, stop));
        }
        None => tracing::error!("cell manager: bus inbox already taken"),
    }
    cmbus
}
