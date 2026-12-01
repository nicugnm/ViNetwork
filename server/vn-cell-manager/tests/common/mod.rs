// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared test harness: a one-voter cell manager over in-memory engines and a manual clock.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use vn_cell_manager::manager::{CellManager, CellManagerOptions};
use vn_cell_manager::partition_map::Bounds;
use vn_cell_manager::resolve::DecisionSigner;
use vn_cell_manager::session::ManualClock;
use vn_cell_manager::state::{CellDef, CellKey};
use vn_cell_manager::storage::{Engine, MemEngine, TagKey};
use vn_types::{
    AuthSpaceId, CellId, LayerIndex, NodeId, RegionId, Role, RoleSet, UnixMillis, Vec3, WorldId,
};

pub const WORLD: WorldId = WorldId::new(0x00c0_ffee);
pub const SECRET: [u8; 32] = [7; 32];

pub fn signer() -> DecisionSigner {
    DecisionSigner::from_secret(&SECRET, WORLD)
}

pub fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(UnixMillis::new(1_800_000_000_000)))
}

pub fn options() -> CellManagerOptions {
    let mut o = CellManagerOptions::new(WORLD);
    o.service_partitions = 16;
    o
}

pub struct Engines {
    pub log: Arc<MemEngine>,
    pub sm: Arc<MemEngine>,
}

impl Engines {
    pub fn new() -> Self {
        Self {
            log: Arc::new(MemEngine::new()),
            sm: Arc::new(MemEngine::new()),
        }
    }
    /// What a process kill leaves behind.
    pub fn crash(&self) -> Self {
        Self {
            log: Arc::new(self.log.crash()),
            sm: Arc::new(self.sm.crash()),
        }
    }
    pub async fn open(&self, clock: Arc<ManualClock>) -> CellManager {
        self.open_with(clock, options()).await
    }
    pub async fn open_with(
        &self,
        clock: Arc<ManualClock>,
        opts: CellManagerOptions,
    ) -> CellManager {
        let log: Arc<dyn Engine> = self.log.clone();
        let sm: Arc<dyn Engine> = self.sm.clone();
        CellManager::open_engines(log, sm, TagKey::insecure_test_key(), signer(), opts, clock)
            .await
            .unwrap()
    }
}

pub fn cell_def(cell: u32) -> CellDef {
    CellDef {
        key: CellKey {
            region: RegionId::new(1),
            layer: LayerIndex::BASE,
            cell: CellId::new(cell),
        },
        auth_space: AuthSpaceId::new(100),
        bounds: Bounds::new(Vec3::new(0.0, 0.0, -100.0), Vec3::new(256.0, 256.0, 500.0)).unwrap(),
        dilation_m: 10.0,
    }
}

pub fn worker() -> RoleSet {
    RoleSet::single(Role::CellWorker)
}

pub fn services() -> RoleSet {
    RoleSet::single(Role::Services)
}

pub fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

pub fn ms(v: u64) -> Duration {
    Duration::from_millis(v)
}

/// A heartbeat sequence source per test.
pub struct Seq(pub u64);
impl Seq {
    pub fn next(&mut self) -> u64 {
        self.0 += 1;
        self.0
    }
}

pub fn node(n: u32) -> NodeId {
    NodeId::new(n)
}
