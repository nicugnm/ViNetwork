// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `cell-worker` role: one `vn_cell_worker::CellWorker` on its bus binding, ticking at 30 Hz on its own thread
//! (contracts §3.1 "one sim executor"; ADR-0002 §D7), plus the framework's default avatar placement.
//!
//! **Placement** (`[INVENTED]` until scripts, M2): when `auth`'s `SessionRecord{Active}` arrives, the worker that
//! holds the Cell containing the session's spawn point ([`crate::world::World::placement`]) spawns the avatar from
//! its EntityId block and grants simulation ownership to the session at its gateway (A5). The avatar's record names
//! the session as controller, so the gateway marks it as the client's own. A `Closed` record despawns the
//! session's avatars on this worker (`TODO(M1-edge)`: no message carries session ends yet).
//!
//! **Tick time** is measured from the start of the bus poll to the end of the send (poll + simulation + output),
//! the number the M1 gate (tick p99 < 15 ms) refers to.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vn_bus::msg::{SessionRecord, SessionState};
use vn_bus::{Bus, MapMirror};
use vn_cell_worker::driver::TickClock;
use vn_cell_worker::{
    BindingConfig, CellPhase, CellWorker, CertKeyRing, SessionTable, SpawnError, WorkerBinding,
};
use vn_repl::Kinematics;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_types::{CellId, EntityId, NodeId, Tick};

use crate::stats::TickHistogram;
use crate::world::World;

/// How long a placement waits for its Cell's lease or an EntityId block (`[INVENTED]`).
const PLACEMENT_TTL: Duration = Duration::from_secs(15);
/// Pending placements per worker (`[INVENTED]`).
const MAX_PENDING_PLACEMENTS: usize = 65_536;

/// What a worker needs.
#[derive(Clone)]
pub struct WorkerSpec {
    /// This node.
    pub node: NodeId,
    /// The cell manager.
    pub cm: NodeId,
    /// The store.
    pub store: NodeId,
    /// The world map (shared by every process).
    pub world: Arc<World>,
    /// The Offer-signing seed (the certificate key).
    pub seed: [u8; 32],
    /// The world tick clock.
    pub clock: TickClock,
}

impl core::fmt::Debug for WorkerSpec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WorkerSpec")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

/// Live counters of one worker.
#[derive(Debug, Default)]
pub struct WorkerStats {
    /// Tick durations.
    pub ticks: TickHistogram,
    /// Ticks run.
    pub tick_count: AtomicU64,
    /// Ticks that ended after the next tick was due.
    pub overruns: AtomicU64,
    /// Hosted ACTIVE Cells.
    pub cells: AtomicU64,
    /// Hosted entities.
    pub entities: AtomicU64,
    /// Avatars spawned.
    pub avatars: AtomicU64,
    /// Placements that gave up.
    pub placements_failed: AtomicU64,
    /// Entities seen in another Cell than in the previous tick (a handoff inside this worker), or newly hosted
    /// without being spawned here (a handoff from another worker).
    pub cell_changes: AtomicU64,
}

struct Pending {
    record: SessionRecord,
    since: Instant,
}

/// Runs the worker on the current thread until `stop` (call inside the runtime: `handle.enter()`).
pub fn run_blocking(
    spec: WorkerSpec,
    bus: Bus,
    mirror: Arc<MapMirror>,
    sessions: Arc<SessionTable>,
    stats: Arc<WorkerStats>,
    stop: watch::Receiver<bool>,
) {
    let world = spec.world.clone();
    let keys = Arc::new(CertKeyRing::new(bus.peer_keys().clone(), spec.cm));
    let mut w = CellWorker::new(
        spec.node,
        world.worker_config().clone(),
        world.map().clone(),
        keys,
        Arc::new(Ed25519Signer::from_secret(spec.node, spec.seed)),
    );
    let mut b = match WorkerBinding::new(bus, mirror, BindingConfig::new(spec.cm, spec.store)) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(node = %spec.node, error = %e, "cell worker: cannot bind the bus");
            return;
        }
    };
    b.set_clock(spec.clock);
    b.set_sessions(sessions);
    let mut pending: VecDeque<Pending> = VecDeque::new();
    let mut where_: HashMap<EntityId, CellId> = HashMap::new();
    let mut spawned_here: HashSet<EntityId> = HashSet::new();
    tracing::info!(node = %spec.node, "cell worker running (30 Hz)");
    let mut last_report = Instant::now();
    let mut window = stats.ticks.snapshot();
    while !*stop.borrow() {
        let now = spec.clock.now();
        let started = Instant::now();
        b.poll(&mut w, now);
        for r in b.take_session_records() {
            match r.state {
                SessionState::Active => {
                    if pending.len() < MAX_PENDING_PLACEMENTS {
                        pending.push_back(Pending {
                            record: r,
                            since: started,
                        });
                    }
                }
                SessionState::Closed => {
                    for (cell, e) in w.avatars_of(r.session) {
                        w.despawn(cell, e, now);
                    }
                }
                SessionState::Linger => {}
            }
        }
        place(
            &spec,
            &world,
            &mut w,
            &b,
            &mut pending,
            &stats,
            now,
            started,
            &mut spawned_here,
        );
        let out = w.tick(now);
        b.send_all(out, now);
        let took = started.elapsed();
        stats
            .ticks
            .record(u64::try_from(took.as_micros()).unwrap_or(u64::MAX));
        stats.tick_count.fetch_add(1, Ordering::Relaxed);
        // Gauges.
        let mut cells = 0u64;
        let mut entities = 0u64;
        let mut now_where: HashMap<EntityId, CellId> = HashMap::with_capacity(where_.len());
        for c in w.cells() {
            if c.phase() == CellPhase::Active {
                cells += 1;
                for (e, h) in c.entities() {
                    if !h.is_active() {
                        continue;
                    }
                    entities += 1;
                    let moved = match where_.get(e) {
                        Some(prev) => *prev != c.id(),
                        None => !spawned_here.remove(e),
                    };
                    if moved {
                        stats.cell_changes.fetch_add(1, Ordering::Relaxed);
                    }
                    now_where.insert(*e, c.id());
                }
            }
        }
        where_ = now_where;
        stats.cells.store(cells, Ordering::Relaxed);
        stats.entities.store(entities, Ordering::Relaxed);
        if last_report.elapsed() >= Duration::from_secs(10) {
            let snap = stats.ticks.snapshot();
            let win = snap.since(&window);
            tracing::info!(
                node = %spec.node,
                cells,
                entities,
                ticks = win.count(),
                p50_us = win.quantile_us(0.5),
                p99_us = win.quantile_us(0.99),
                max_us = win.window_max_us(),
                binding = ?b.stats(),
                "cell worker: 10 s window"
            );
            window = snap;
            last_report = Instant::now();
        }
        // Sleep to the next tick boundary (a late tick runs at once and counts as an overrun).
        let next = Tick::new(now.get().saturating_add(1));
        let due = spec.clock.start_of(next);
        let now_i = Instant::now();
        if due > now_i {
            std::thread::sleep(due - now_i);
        } else {
            stats.overruns.fetch_add(1, Ordering::Relaxed);
        }
    }
    tracing::info!(node = %spec.node, binding = ?b.stats(), "cell worker stopped");
}

#[allow(clippy::too_many_arguments)]
fn place(
    spec: &WorkerSpec,
    world: &World,
    w: &mut CellWorker,
    b: &WorkerBinding,
    pending: &mut VecDeque<Pending>,
    stats: &WorkerStats,
    now: Tick,
    at: Instant,
    spawned_here: &mut HashSet<EntityId>,
) {
    let n = pending.len();
    for _ in 0..n {
        let Some(p) = pending.pop_front() else {
            break;
        };
        let s = p.record.session;
        if !w.avatars_of(s).is_empty() {
            continue;
        }
        let pos = world.placement(s);
        let Some(cell) = world.cell_at(pos) else {
            stats.placements_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let holder = b.mirror().cell(cell).map(|c| c.holder);
        if holder.is_some_and(|h| h != spec.node) {
            continue; // another worker places it
        }
        let active = w.cell(cell).is_some_and(|c| c.phase() == CellPhase::Active);
        let retry = if active {
            let kin = Kinematics {
                pos,
                ..Kinematics::default()
            };
            match w.spawn_avatar(
                cell,
                world.spec().avatar_archetype,
                kin,
                s,
                p.record.gateway,
                now,
            ) {
                Ok((e, epoch)) => {
                    stats.avatars.fetch_add(1, Ordering::Relaxed);
                    if spawned_here.len() < MAX_PENDING_PLACEMENTS {
                        spawned_here.insert(e);
                    }
                    tracing::debug!(session = %s, entity = %e, ?epoch, %cell, "avatar placed");
                    false
                }
                Err(SpawnError::NoId) | Err(SpawnError::NoCell) => true,
                Err(e) => {
                    tracing::warn!(session = %s, error = ?e, "avatar placement refused");
                    stats.placements_failed.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
        } else {
            true
        };
        if retry {
            if at.saturating_duration_since(p.since) < PLACEMENT_TTL {
                pending.push_back(p);
            } else {
                stats.placements_failed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(session = %s, %cell, "avatar placement timed out (no lease or id block)");
            }
        }
    }
}
