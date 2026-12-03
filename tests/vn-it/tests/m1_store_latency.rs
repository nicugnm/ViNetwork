// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6): "store latency measured" (contracts C1-C2, S4-S5; ADR-0008 §D2 group commit, §D10 N0).
//!
//! The checkpoint-ack path a cell worker waits for (C3: Offer copies are released only after it): `CheckpointWrite`
//! over the real bus (in-process, serialize-always) → the real `StoreService` → C6 validation → the partition's
//! one-voter openraft group → the shared group-commit log writer (2 ms / 4 MiB) → the engine → apply → the
//! `CheckpointWriteResult` answer. Engines: **redb on disk** (a temporary directory on this host's disk, real fsync)
//! and in-memory (no fsync), to separate the disk from the rest.
//!
//! A stand-in cell-manager node gives the store the leases (`PartitionMapDelta`) and the probe's EntityId block
//! (`EntityIdBlockNotice`) over the bus, exactly as `CmBus` does; the probe is a `cell-worker` identity writing
//! batches of fresh entities inside its leased bounds. Every write must be `Applied`.
//!
//! This measures, it does not gate (no store-latency bound is decided): the numbers go to the report. Bounds below
//! are only sanity limits so a broken path fails. Knobs: `VN_IT_STORE_WRITES` (sequential writes, default 200).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vn_bus::authz::DenyAll;
use vn_bus::msg::{
    Aabb, CheckpointWrite, EntityIdBlockNotice, MapChange, PartitionMapDelta, WriteOutcome,
};
use vn_bus::testing::RecordingSink;
use vn_bus::{AuthzViews, Bus, BusConfig, MapMirror, PeerIdentity, SendMeta, inproc};
use vn_cell_worker::driver::TickClock;
use vn_it::env_u64;
use vn_it::stats::{Histogram, histogram, line, us};
use vn_repl::{CheckpointBatch, CheckpointEntity, EntityRecord, InboundLink, Kinematics};
use vn_store::partition::{Store, StoreOptions};
use vn_store::storage::{Engine, MemEngine, TagKey};
use vn_store::{CertLinks, DataLayout, StoreService};
use vn_types::{
    AuthSpaceId, BoundedVec, CellId, CellLeaseToken, EntityId, EntityIdBlock, EntityIdBlockIndex,
    LeaseEpoch, NodeId, Role, RoleSet, Tick, Vec3, WorldId,
};

const WORLD: WorldId = WorldId::new(0x0000_5eed_0077);
const CM: NodeId = NodeId::new(1);
const STORE: NodeId = NodeId::new(2);
const PROBE: NodeId = NodeId::new(3);
const CELL_EDGE: f32 = 128.0;

fn bus(node: NodeId, role: Role, leases: Arc<MapMirror>) -> Bus {
    let id = PeerIdentity::for_roles(WORLD, node, RoleSet::single(role)).unwrap();
    Bus::new(
        id,
        BusConfig::default(),
        AuthzViews {
            leases,
            sessions: Arc::new(DenyAll),
            assignment: Arc::new(DenyAll),
        },
        Arc::new(RecordingSink::new()),
    )
}

fn cell(i: u32) -> CellId {
    CellId::new(i + 1)
}

fn bounds(i: u32) -> (Vec3, Vec3) {
    let x0 = i as f32 * CELL_EDGE;
    (
        Vec3::new(x0, 0.0, -100.0),
        Vec3::new(x0 + CELL_EDGE, CELL_EDGE, 1000.0),
    )
}

struct Rig {
    probe: Bus,
    clock: TickClock,
    block_tick: Tick,
    /// Last stamp tick written per Cell: stamps must increase per Cell, and the store refuses ticks more than 1 s
    /// ahead of its clock.
    last: std::sync::Mutex<Vec<Tick>>,
    label: &'static str,
}

/// Keeps the store service and the data directory alive.
struct Guard {
    _stop: watch::Sender<bool>,
    _dir: Option<tempfile::TempDir>,
    _cm: Bus,
}

impl Rig {
    /// The next stamp tick of Cell `i`: after its last one, at or after now, at most 25 ticks ahead.
    async fn next_tick(&self, i: u32) -> Tick {
        loop {
            let now = self.clock.now();
            {
                let mut last = self.last.lock().unwrap();
                let t = last[i as usize]
                    .saturating_add(vn_types::TickSpan::from_ticks(1))
                    .max(now);
                if t <= now.saturating_add(vn_types::TickSpan::from_ticks(25)) {
                    last[i as usize] = t;
                    return t;
                }
            }
            tokio::time::sleep(Duration::from_millis(34)).await;
        }
    }
}

async fn rig(disk: bool, cells: u32) -> (Arc<Rig>, Guard) {
    let t0 = Instant::now();
    let clock = TickClock::new(t0.checked_sub(Duration::from_secs(1)).unwrap());
    let mut opts = StoreOptions::new(STORE);
    opts.partitions = 16;
    let (store, dir) = if disk {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(
            &DataLayout::new(dir.path()),
            TagKey::insecure_test_key(),
            opts,
        )
        .await
        .unwrap();
        (s, Some(dir))
    } else {
        let sms: Vec<Arc<dyn Engine>> = (0..16)
            .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
            .collect();
        let s = Store::open_engines(
            Arc::new(MemEngine::new()),
            sms,
            TagKey::insecure_test_key(),
            opts,
        )
        .await
        .unwrap();
        (s, None)
    };
    let store = Arc::new(store);
    let cm_bus = bus(CM, Role::CellManager, Arc::new(MapMirror::new()));
    let store_mirror = Arc::new(MapMirror::new());
    let store_bus = bus(STORE, Role::Store, store_mirror.clone());
    let probe = bus(PROBE, Role::CellWorker, Arc::new(MapMirror::new()));
    inproc::connect(&cm_bus, &store_bus).unwrap();
    inproc::connect(&probe, &store_bus).unwrap();
    let (stop, stop_rx) = watch::channel(false);
    let c2 = clock;
    let svc = StoreService::new(
        store.clone(),
        store_bus.clone(),
        store_mirror.clone(),
        Arc::new(CertLinks::new(store_bus.peer_keys().clone(), CM)),
        CM,
        Arc::new(move || c2.now()),
    );
    tokio::spawn(svc.run(store_bus.take_inbox().unwrap(), stop_rx));

    // The stand-in cell manager: leases of `cells` Cells to the probe, then the probe's id block.
    let link = cm_bus.link_to(STORE).unwrap();
    let now = clock.now();
    let changes: Vec<MapChange> = (0..cells)
        .map(|i| {
            let (min, max) = bounds(i);
            MapChange::CellLease {
                cell: cell(i),
                auth_space: AuthSpaceId::new(1),
                interior: None,
                bounds: Aabb::new(min, max).unwrap(),
                holder: PROBE,
                lease_epoch: LeaseEpoch::new(1),
                continuity_epoch: LeaseEpoch::new(1),
            }
        })
        .collect();
    link.try_send(
        &PartitionMapDelta {
            version: 1,
            base_version: 0,
            changes: BoundedVec::new(changes).unwrap(),
        },
        SendMeta::at(now),
    )
    .unwrap();
    let block_tick = now;
    link.try_send(
        &EntityIdBlockNotice {
            block: EntityIdBlock {
                index: EntityIdBlockIndex::new(1).unwrap(),
                node: PROBE,
                grant_tick: block_tick,
            },
        },
        SendMeta::at(now),
    )
    .unwrap();
    // Wait until the store's mirror knows every lease.
    let start = Instant::now();
    while (0..cells).any(|i| store_mirror.cell(cell(i)).is_none()) {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "map never applied"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    (
        Arc::new(Rig {
            probe,
            clock,
            block_tick,
            last: std::sync::Mutex::new(vec![Tick::ZERO; cells as usize]),
            label: if disk { "redb (disk, fsync)" } else { "memory" },
        }),
        Guard {
            _stop: stop,
            _dir: dir,
            _cm: cm_bus,
        },
    )
}

/// A batch of `n` entities in Cell `i` at tick `tick` (fresh ids from the probe's block, positions inside bounds).
fn batch(i: u32, n: u32, tick: Tick, block_tick: Tick) -> CheckpointBatch {
    let (min, _) = bounds(i);
    let first = 1u64 << vn_types::ENTITY_ID_BLOCK_BITS; // block 1
    let entities: Vec<CheckpointEntity> = (0..n)
        .map(|k| {
            let id = EntityId::new(first + u64::from(i) * 1024 + u64::from(k)).unwrap();
            let pos = Vec3::new(
                min.x + 4.0 + (k % 30) as f32 * 4.0,
                4.0 + (k / 30) as f32 * 4.0,
                0.0,
            );
            CheckpointEntity {
                record: EntityRecord::new(
                    id,
                    1,
                    Kinematics {
                        pos,
                        ..Kinematics::default()
                    },
                    block_tick,
                ),
                inbound: InboundLink::Fresh,
                lineage: BoundedVec::empty(),
            }
        })
        .collect();
    CheckpointBatch {
        cell: cell(i),
        auth_space: AuthSpaceId::new(1),
        lease_epoch: LeaseEpoch::new(1),
        tick,
        writer: PROBE,
        entities: BoundedVec::new(entities).unwrap(),
        offer_copies: BoundedVec::empty(),
        tombstones: BoundedVec::empty(),
    }
}

async fn write(r: &Rig, i: u32, n: u32) -> Duration {
    let tick = r.next_tick(i).await;
    let link = r.probe.link_to(STORE).unwrap();
    let token = CellLeaseToken {
        cell: cell(i),
        lease_epoch: LeaseEpoch::new(1),
    };
    let msg = CheckpointWrite {
        batch: batch(i, n, tick, r.block_tick),
    };
    let t = Instant::now();
    let res = link
        .request(
            &msg,
            SendMeta::at(r.clock.now()).with_lease(token),
            Duration::from_secs(10),
        )
        .await
        .expect("checkpoint request answered");
    let d = t.elapsed();
    assert_eq!(
        res.outcome,
        WriteOutcome::applied(),
        "cell {i} tick {tick:?}: {:?}",
        res.outcome
    );
    d
}

/// Sequential writes, one at a time, cycling over the Cells: the per-write ack latency without queueing.
async fn sequential(r: &Rig, cells: u32, n_entities: u32, writes: u64) -> Histogram {
    let mut h = histogram();
    for k in 0..writes {
        h.record(us(write(r, (k % u64::from(cells)) as u32, n_entities).await));
    }
    h
}

/// `cells` Cells writing at once each round (the C1 burst of a cluster of one), `rounds` rounds.
async fn concurrent(
    r: &Arc<Rig>,
    cells: u32,
    n_entities: u32,
    rounds: u32,
) -> (Histogram, Histogram) {
    let mut per_write = histogram();
    let mut per_round = histogram();
    for _ in 0..rounds {
        let t = Instant::now();
        let mut hs = Vec::new();
        for i in 0..cells {
            let rr = Arc::clone(r);
            hs.push(tokio::spawn(async move { write(&rr, i, n_entities).await }));
        }
        for h in hs {
            per_write.record(us(h.await.unwrap()));
        }
        per_round.record(us(t.elapsed()));
    }
    (per_write, per_round)
}

async fn measure(disk: bool) {
    let writes = env_u64("VN_IT_STORE_WRITES").unwrap_or(200);
    let (r, _guard) = rig(disk, 16).await;
    let label = r.label;
    // Warm-up (first commits create tables and files).
    let _ = sequential(&r, 16, 1, 16).await;
    let small = sequential(&r, 16, 1, writes).await;
    eprintln!(
        "store {label}: {}",
        line("checkpoint ack, 1 entity, sequential", &small, "µs")
    );
    let big = sequential(&r, 16, 128, writes).await;
    eprintln!(
        "store {label}: {}",
        line("checkpoint ack, 128 entities, sequential", &big, "µs")
    );
    let (w, round) = concurrent(&r, 16, 64, 50).await;
    eprintln!(
        "store {label}: {}",
        line(
            "checkpoint ack, 16 Cells × 64 entities at once (per write)",
            &w,
            "µs"
        )
    );
    eprintln!(
        "store {label}: {}",
        line(
            "checkpoint ack, 16 Cells × 64 entities at once (per round)",
            &round,
            "µs"
        )
    );
    // Sanity only (not a gate): a broken path takes seconds.
    assert!(small.quantile(0.99).unwrap() < 2_000_000, "p99 above 2 s");
    assert!(w.quantile(0.99).unwrap() < 5_000_000, "p99 above 5 s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_checkpoint_ack_latency_redb_on_disk() {
    measure(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_checkpoint_ack_latency_in_memory() {
    measure(false).await;
}
