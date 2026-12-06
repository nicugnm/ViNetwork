// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `cell-worker` role: one `vn_cell_worker::CellWorker` on its bus binding, ticking at 30 Hz on its own thread
//! (contracts §3.1 "one sim executor"; ADR-0002 §D7), plus the framework's default avatar placement.
//!
//! **Placement** (`[INVENTED]` until scripts, M2): when `auth`'s `SessionRecord{Active}` of a *fresh* bind arrives
//! ([`crate::roles::auth::wants_placement`]), the worker that holds the Cell containing the session's spawn point
//! ([`crate::world::World::placement`]) spawns the avatar from its EntityId block and grants simulation ownership to
//! the session at its gateway (A5). The avatar's record names the session as controller, so the gateway marks it as
//! the client's own. Replays of the record to a restarted worker and rebinds never place again: the avatar is
//! restored from its checkpoint wherever it walked to (T4code-14). A fresh bind of a SessionId that some worker
//! still hosts an avatar for (only after an `auth` restart, which loses `auth`'s table) despawns that stale avatar
//! first, so a session never has two. A `Closed` record (linger over, quarantine) despawns the session's avatars on
//! every worker; for a quarantine (Q2) the Cell hosting the avatar first sends `Kick{reason = "quarantine"}` to the
//! session's gateway, which disconnects the client (the rejoin delay is `auth`'s).
//!
//! **Crash ring** (ADR-0001 I3, [`crate::ring`]): a record is written before every owner update is applied, and at
//! the start of every tick; `cm` reads it after an abort. `--seed-abort` arms [`RingHook`] to abort the process
//! inside the next owner update (the M1 exit test "child abort recovered with ring attribution").
//!
//! **Orphan avatars**: an avatar whose session has no live gateway (its gateway's child exited, or no `auth` knows
//! the session any more, as after an `auth` or world restart) is despawned [`ORPHAN_AFTER`] later, unless the
//! session binds again meanwhile. `auth`'s `Closed` after the linger normally comes first; this is the safety net
//! for state `auth` lost (`[INVENTED]`).
//!
//! **Census**: every tick the worker hashes its hosted EntityIds (XOR and sum of a 64-bit mix), so a supervisor or
//! test can check 0 lost and 0 duplicated entities across a recovery without listing them.
//!
//! **Tick time** is measured from the start of the bus poll to the end of the send (poll + simulation + output),
//! the number the M1 gate (tick p99 < 15 ms) refers to.
//!
//! **Scripts** (M2, [`crate::scripts::sim`]): with a [`crate::scripts::ResourceHub`] the worker runs a sim executor
//! between placement and the Cell step: `player.joined` when this worker places a session's avatar (or, when another
//! worker holds the placement Cell, when `auth`'s record arrives), `player.left` before a closed session's avatars
//! go, client events from the binding, timers and async completions; script writes are published by the same tick's
//! step. The worker is shared with the executor's hosts (`Rc<RefCell<_>>`, one thread), never borrowed across a
//! script call.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use std::sync::atomic::AtomicBool;

use tokio::sync::watch;
use vn_bus::msg::{SessionRecord, SessionState};
use vn_bus::{Bus, MapMirror};
use vn_cell_worker::driver::TickClock;
use vn_cell_worker::hook::SimHook;
use vn_cell_worker::msg::OwnerUpdate;
use vn_cell_worker::{
    BindingConfig, CellPhase, CellWorker, CertKeyRing, SessionTable, SpawnError, WorkerBinding,
};
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_repl::{EntityRecord, Kinematics};
use vn_types::{CellId, EntityId, NodeId, SessionId, Tick};

use crate::stats::TickHistogram;
use crate::world::World;

/// How long a placement waits for its Cell's lease or an EntityId block (`[INVENTED]`).
const PLACEMENT_TTL: Duration = Duration::from_secs(15);
/// Pending placements per worker (`[INVENTED]`).
const MAX_PENDING_PLACEMENTS: usize = 65_536;
/// How long an avatar may lack a live session before it is despawned (the linger plus a margin, `[INVENTED]`).
pub const ORPHAN_AFTER: Duration = Duration::from_secs(crate::roles::auth::LINGER.as_secs() + 5);
/// Orphan candidates remembered (`[INVENTED]`).
const MAX_ORPHANS: usize = 65_536;
/// How long a restored avatar of a quarantined session stays after its Cell's first `Kick`, so the gateway can
/// verify the new holder first (`[INVENTED]`); then the Cell kicks again and the avatar goes.
const KICK_GRACE: Duration = Duration::from_secs(1);

/// Invariant I1 (ADR-0012 D5): a worker runs each tick at most once. A HELD clock reads `horizon − 1` until the cell
/// manager commits a higher horizon, and a clock read can repeat a tick; a pass whose tick has not moved past the
/// last tick run only polls the bus (the binding asks the cell manager for a higher horizon) and sleeps.
#[derive(Debug, Default, Clone, Copy)]
pub struct TickGate {
    last: Option<Tick>,
}

impl TickGate {
    /// True (and records `now`) if `now` is past the last tick run.
    pub fn admit(&mut self, now: Tick) -> bool {
        if self.last.is_some_and(|l| now <= l) {
            return false;
        }
        self.last = Some(now);
        true
    }
    /// The last tick run.
    pub fn last(&self) -> Option<Tick> {
        self.last
    }
}

/// A session `auth` closed, remembered for avatars restored after the close.
#[derive(Debug, Clone, Copy)]
struct Closed {
    at: Instant,
    gateway: NodeId,
    quarantine: bool,
    kicked: Option<Instant>,
}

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
    /// The world's resources: the worker runs a sim executor when set (M2).
    pub scripts: Option<Arc<crate::scripts::ResourceHub>>,
    /// The worker's name (`sim-N`; logs and reload acknowledgements).
    pub name: String,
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
    /// Entity census: XOR of [`census_hash`] over hosted entities.
    pub census_xor: AtomicU64,
    /// Entity census: wrapping sum of the same hashes.
    pub census_sum: AtomicU64,
    /// Entities this worker holds OFFERING (a handoff waiting for its Accept): they are in no census (the census
    /// counts ACTIVE and ARRIVING holdings), so a census short by n while `offering` is n is a handoff in flight,
    /// not a loss (A2-authority; QA's census-over-time reads both).
    pub offering: AtomicU64,
    /// Avatars despawned because their session closed.
    pub despawned: AtomicU64,
    /// Passes skipped because the clock had not moved past the last tick run (HELD at the horizon, I1).
    pub held_skips: AtomicU64,
}

/// The census hash of one entity (splitmix64; order-independent sums detect loss and duplication).
pub const fn census_hash(e: u64) -> u64 {
    let mut z = e.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The sim hook of a supervised worker: the crash ring and the seeded abort (ADR-0001 I3).
pub struct RingHook {
    #[cfg(unix)]
    ring: Option<crate::ring::RingWriter>,
    abort: Arc<AtomicBool>,
    tick: u64,
    in_inputs: bool,
}

impl core::fmt::Debug for RingHook {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RingHook")
            .field("tick", &self.tick)
            .finish_non_exhaustive()
    }
}

impl RingHook {
    /// A hook writing into `ring` (if any); `abort` arms the seeded abort.
    #[cfg(unix)]
    pub fn new(ring: Option<crate::ring::RingWriter>, abort: Arc<AtomicBool>) -> Self {
        Self {
            ring,
            abort,
            tick: 0,
            in_inputs: false,
        }
    }

    #[cfg(unix)]
    fn write(
        &mut self,
        kind: crate::ring::Kind,
        session: u64,
        entity: u64,
        cell: u32,
        player: u64,
    ) {
        if let Some(r) = &mut self.ring {
            r.record(kind, self.tick, session, entity, cell, player);
        }
    }

    /// A worker tick starts (nothing is attributed until the next input).
    pub fn begin_tick(&mut self, now: Tick) {
        self.tick = now.get();
        self.in_inputs = false;
        #[cfg(unix)]
        self.write(crate::ring::Kind::Tick, 0, 0, 0, 0);
    }
}

/// Shares one [`RingHook`] between the worker (which owns its hook) and the tick loop.
#[derive(Debug, Clone)]
pub struct SharedHook(pub Arc<std::sync::Mutex<RingHook>>);

impl SimHook for SharedHook {
    fn on_owner_update(&mut self, cell: CellId, record: &EntityRecord, update: &OwnerUpdate) {
        let mut h = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        h.in_inputs = true;
        #[cfg(unix)]
        h.write(
            crate::ring::Kind::Input,
            update.session.get(),
            record.id.get(),
            cell.get(),
            update.player.get(),
        );
        if h.abort.load(Ordering::Relaxed) {
            // The seeded uncatchable fault (test hook): no unwinding, no cleanup; the ring already names this input.
            tracing::error!(session = %update.session, entity = %record.id, %cell, "seeded abort (--seed-abort): aborting inside an owner update");
            std::process::abort();
        }
    }

    fn on_entity_tick(&mut self, cell: CellId, _record: &mut EntityRecord, _now: Tick) {
        let mut h = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if h.in_inputs {
            h.in_inputs = false;
            #[cfg(unix)]
            h.write(crate::ring::Kind::InputsDone, 0, 0, cell.get(), 0);
        }
    }
}

struct Pending {
    record: SessionRecord,
    since: Instant,
}

/// Runs the worker on the current thread until `stop` (call inside the runtime: `handle.enter()`). `hook`
/// (supervised workers) writes the crash ring.
pub fn run_blocking(
    spec: WorkerSpec,
    bus: Bus,
    mirror: Arc<MapMirror>,
    sessions: Arc<SessionTable>,
    stats: Arc<WorkerStats>,
    stop: watch::Receiver<bool>,
    hook: Option<SharedHook>,
) {
    let world = spec.world.clone();
    let keys = Arc::new(CertKeyRing::new(bus.peer_keys().clone(), spec.cm));
    let wc = Rc::new(RefCell::new(CellWorker::new(
        spec.node,
        world.worker_config().clone(),
        world.map().clone(),
        keys,
        Arc::new(Ed25519Signer::from_secret(spec.node, spec.seed)),
    )));
    if let Some(h) = &hook {
        wc.borrow_mut().set_hook(Box::new(h.clone()));
    }
    let mut scripts = spec.scripts.clone().map(|hub| {
        // P4 (the cell manager's lease authority) and §5.2 (service calls) over this worker's bus.
        let authority: Arc<dyn vn_services::fence_host::AuthorityClient> =
            crate::fence::bus_client(bus.clone(), spec.cm);
        crate::scripts::sim::SimScripts::new(
            &spec.name,
            spec.node,
            world.clone(),
            spec.clock,
            wc.clone(),
            hub,
            crate::scripts::sim::SimLinks {
                bus: Some(bus.clone()),
                authority: Some(authority),
            },
        )
    });
    let mut b = match WorkerBinding::new(bus, mirror, BindingConfig::new(spec.cm, spec.store)) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(node = %spec.node, error = %e, "cell worker: cannot bind the bus");
            return;
        }
    };
    b.set_clock(spec.clock);
    // The host, not the binding, applies `auth`'s records to the T12 table (the same table is the bus's session view
    // and the binding's player directory): the binding would drop a `Closed` record for a session this worker never
    // knew, which is exactly the tombstone `auth` replays to a restarted worker that then restores the closed
    // session's avatar from a checkpoint (a quarantined session must still be kicked and its avatar removed).
    b.set_players(sessions.clone());
    let mut orphans: HashMap<SessionId, Instant> = HashMap::new();
    let mut closed: HashMap<SessionId, Closed> = HashMap::new();
    let mut last_orphan_sweep = Instant::now();
    let mut pending: VecDeque<Pending> = VecDeque::new();
    let mut where_: HashMap<EntityId, CellId> = HashMap::new();
    let mut spawned_here: HashSet<EntityId> = HashSet::new();
    let mut awaiting_join: HashMap<SessionId, (vn_types::PlayerId, Instant)> = HashMap::new();
    tracing::info!(node = %spec.node, "cell worker running (30 Hz)");
    let mut last_report = Instant::now();
    let mut window = stats.ticks.snapshot();
    let mut gate = TickGate::default();
    while !*stop.borrow() {
        let now = spec.clock.now();
        if !gate.admit(now) {
            // I1: this tick already ran (HELD at the horizon). Poll only (the binding probes the cell manager for a
            // higher horizon; inbound waits in the worker's bounded inbox) and sleep to the next tick's start, which a
            // HELD clock answers with its re-check interval.
            stats.held_skips.fetch_add(1, Ordering::Relaxed);
            {
                let mut w = wc.borrow_mut();
                b.poll(&mut w, now);
            }
            let next = Tick::new(now.get().saturating_add(1));
            let due = spec.clock.start_of(next);
            let wait = due
                .saturating_duration_since(Instant::now())
                .clamp(Duration::from_millis(1), Duration::from_millis(100));
            std::thread::sleep(wait);
            continue;
        }
        let started = Instant::now();
        if let Some(h) = &hook {
            h.0.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .begin_tick(now);
        }
        let mut w = wc.borrow_mut();
        b.poll(&mut w, now);
        let mut joined_now: Vec<(SessionId, vn_types::PlayerId)> = Vec::new();
        for r in b.take_session_records() {
            let known = {
                use vn_cell_worker::PlayerDirectory;
                sessions.player_of(r.session).is_some()
            };
            let changed = sessions.apply(&r);
            // A re-sent record is not news; a close of a session never seen here is (a replayed tombstone).
            if !changed && !(r.state == SessionState::Closed && !known) {
                continue;
            }
            if let Some(sc) = scripts.as_mut() {
                match r.state {
                    SessionState::Active => {
                        sc.on_session_active(r.session, r.player, r.gateway);
                        if crate::roles::auth::wants_placement(&r)
                            && awaiting_join.len() < MAX_PENDING_PLACEMENTS
                        {
                            awaiting_join.insert(r.session, (r.player, started));
                        }
                    }
                    SessionState::Closed => {
                        awaiting_join.remove(&r.session);
                        // Before the session's avatars go: handlers still find the ped.
                        drop(w);
                        sc.left(r.session, r.player, crate::roles::auth::is_quarantine(&r));
                        w = wc.borrow_mut();
                    }
                    SessionState::Linger => {}
                }
            }
            match r.state {
                SessionState::Closed
                    if closed.len() < MAX_ORPHANS || closed.contains_key(&r.session) =>
                {
                    closed.insert(
                        r.session,
                        Closed {
                            at: started,
                            gateway: r.gateway,
                            quarantine: crate::roles::auth::is_quarantine(&r),
                            kicked: None,
                        },
                    );
                }
                SessionState::Active => {
                    closed.remove(&r.session);
                }
                _ => {}
            }
            on_record(&mut w, b.bus(), &mut pending, &stats, r, now, started);
        }
        let placed = place(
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
        if scripts.is_some() {
            // `player.joined` once per session: here when this worker placed the avatar; on the others once the
            // placement Cell's holder is known to be another worker (their handlers find no hosted ped), or when the
            // placement timed out.
            for (session, _) in &placed {
                awaiting_join.remove(session);
            }
            joined_now.extend(placed);
            awaiting_join.retain(|session, (player, since)| {
                let holder = world
                    .live_cell_at(b.mirror(), world.placement(*session))
                    .and_then(|c| b.mirror().cell(c))
                    .map(|c| c.holder);
                let elsewhere = holder.is_some_and(|h| h != spec.node);
                if elsewhere || started.saturating_duration_since(*since) >= PLACEMENT_TTL {
                    joined_now.push((*session, *player));
                    false
                } else {
                    true
                }
            });
        }
        if let Some(sc) = scripts.as_mut() {
            drop(w);
            for (session, player) in joined_now {
                sc.joined(session, player);
            }
            sc.tick(now, b.take_client_events(), b.bus());
            w = wc.borrow_mut();
        }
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
        let mut offering = 0u64;
        let (mut cx, mut cs) = (0u64, 0u64);
        let mut now_where: HashMap<EntityId, CellId> = HashMap::with_capacity(where_.len());
        for c in w.cells() {
            if c.phase() == CellPhase::Active {
                cells += 1;
                for (e, h) in c.entities() {
                    if !h.is_held() {
                        offering += 1;
                        continue;
                    }
                    entities += 1;
                    let ch = census_hash(e.get());
                    cx ^= ch;
                    cs = cs.wrapping_add(ch);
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
        stats.offering.store(offering, Ordering::Relaxed);
        stats.census_xor.store(cx, Ordering::Relaxed);
        stats.census_sum.store(cs, Ordering::Relaxed);
        if scripts.is_none() {
            // Nobody consumes client events without an executor: keep the binding's queue empty.
            let _ = b.take_client_events();
        }
        if last_orphan_sweep.elapsed() >= Duration::from_secs(1) {
            last_orphan_sweep = Instant::now();
            // M4 live load telemetry: report each active Cell's entity count & tick p99 µs to `cm` so
            // `AutoSplitController` and `LayerManager` act on real live worker load.
            if let Some(cm_link) = b.bus().link_to(spec.cm) {
                let tick_p99_us =
                    u32::try_from(stats.ticks.snapshot().quantile_us(0.99)).unwrap_or(u32::MAX);
                let mut load_entries = Vec::new();
                for c in w.cells() {
                    if c.phase() == CellPhase::Active {
                        // Include Active, Arriving, AND in-flight Offering entities (`entities().len()`) so a
                        // retiring M4 split/merge parent never reports 0 entities and gets revoked mid-handoff.
                        let count = c.entities().len();
                        load_entries.push(vn_bus::msg::CellLoadEntry {
                            cell: c.id(),
                            entities: u32::try_from(count).unwrap_or(u32::MAX),
                            tick_p99_us,
                        });
                    }
                }
                if !load_entries.is_empty()
                    && let Ok(entries) = vn_types::BoundedVec::try_from(load_entries)
                {
                    let _ = cm_link.try_send(
                        &vn_bus::msg::CellLoadReport { entries },
                        vn_bus::SendMeta::at(now),
                    );
                }
            }
            closed.retain(|_, c| {
                last_orphan_sweep.saturating_duration_since(c.at) < ORPHAN_AFTER * 2
            });
            sweep_orphans(
                &mut w,
                b.bus(),
                &sessions,
                &mut orphans,
                &mut closed,
                &stats,
                now,
                last_orphan_sweep,
            );
        }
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
        drop(w);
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
    drop(scripts);
    tracing::info!(node = %spec.node, binding = ?b.stats(), "cell worker stopped");
}

/// One `SessionRecord` from `auth` (already applied to the T12 session table by the binding).
fn on_record(
    w: &mut CellWorker,
    bus: &Bus,
    pending: &mut VecDeque<Pending>,
    stats: &WorkerStats,
    r: SessionRecord,
    now: Tick,
    at: Instant,
) {
    match r.state {
        SessionState::Active => {
            if !crate::roles::auth::wants_placement(&r) {
                return;
            }
            // A fresh bind starts the session from nothing. An avatar this worker still hosts for the same SessionId
            // belongs to an earlier incarnation `auth` no longer knows (an `auth` restart loses its table): it goes,
            // so the session ends up with exactly the one avatar placed now, never two (T4code-14).
            let stale = w.avatars_of(r.session).len();
            if stale > 0 {
                tracing::info!(session = %r.session, avatars = stale, "fresh bind of a session that still has an avatar here (auth restarted): the stale avatar is despawned");
                despawn_avatars(w, stats, r.session, now);
            }
            // Only a fresh bind places an avatar, exactly once (T4code-14).
            if pending.len() < MAX_PENDING_PLACEMENTS
                && !pending.iter().any(|p| p.record.session == r.session)
            {
                pending.push_back(Pending {
                    record: r,
                    since: at,
                });
            }
        }
        SessionState::Closed => {
            pending.retain(|p| p.record.session != r.session);
            if crate::roles::auth::is_quarantine(&r) {
                // Q2: the Cell hosting the avatar disconnects the session first; the Kick and the despawn leave on
                // the same link to the gateway, so the gateway still sees this Cell as the holder when it checks.
                kick(w, bus, r.session, r.gateway, now);
            }
            despawn_avatars(w, stats, r.session, now);
        }
        SessionState::Linger => {}
    }
}

/// Despawns avatars whose session has had no live gateway for [`ORPHAN_AFTER`] (see the module docs), and at once
/// those of sessions `auth` closed (an avatar restored from a checkpoint after its session's `Closed` arrived).
#[allow(clippy::too_many_arguments)]
fn sweep_orphans(
    w: &mut CellWorker,
    bus: &Bus,
    sessions: &SessionTable,
    orphans: &mut HashMap<SessionId, Instant>,
    closed: &mut HashMap<SessionId, Closed>,
    stats: &WorkerStats,
    now: Tick,
    at: Instant,
) {
    use vn_bus::SessionView;
    use vn_cell_worker::PlayerDirectory;
    let mut controllers: HashSet<SessionId> = HashSet::new();
    for c in w.cells() {
        if c.phase() != CellPhase::Active {
            continue;
        }
        for h in c.entities().values() {
            if h.is_held()
                && let Some(s) = vn_cell_worker::meta::controller_of(&h.record)
            {
                controllers.insert(s);
            }
        }
    }
    orphans.retain(|s, _| controllers.contains(s));
    for s in &controllers {
        let Some(c) = closed.get_mut(s) else {
            continue;
        };
        if c.quarantine {
            // A quarantined session's avatar restored after the close (its worker aborted): kick the session from
            // the new holder, give the gateway a moment to verify that holder, kick again, then despawn.
            match c.kicked {
                None => {
                    kick(w, bus, *s, c.gateway, now);
                    c.kicked = Some(at);
                    continue;
                }
                Some(k) if at.saturating_duration_since(k) < KICK_GRACE => continue,
                Some(_) => {
                    kick(w, bus, *s, c.gateway, now);
                }
            }
        }
        tracing::info!(session = %s, "avatar of a closed session (restored after the close): despawned");
        despawn_avatars(w, stats, *s, now);
        orphans.remove(s);
    }
    for s in &controllers {
        if closed.contains_key(s) {
            continue;
        }
        let live = sessions
            .bound_gateway(*s)
            .is_some_and(|g| !bus.deny_list().contains(g));
        if live {
            orphans.remove(s);
        } else if orphans.len() < MAX_ORPHANS {
            orphans.entry(*s).or_insert(at);
        }
    }
    let due: Vec<SessionId> = orphans
        .iter()
        .filter(|(_, t)| at.saturating_duration_since(**t) >= ORPHAN_AFTER)
        .map(|(s, _)| *s)
        .collect();
    for s in due {
        orphans.remove(&s);
        tracing::info!(session = %s, "avatar without a live session for the linger: despawned");
        despawn_avatars(w, stats, s, now);
        if let (Some(g), Some(player)) = (sessions.bound_gateway(s), sessions.player_of(s)) {
            // Drop it from the T12 view too; a later bind (any version) applies again because the entry is gone.
            sessions.apply(&SessionRecord {
                session: s,
                player,
                gateway: g,
                state: SessionState::Closed,
                version: u64::MAX,
            });
        }
    }
}

/// Q2 enforcement: every Cell hosting an avatar of `session` sends `Kick{session, "quarantine"}` to its gateway with
/// the Cell's lease (the gateway accepts it only from the verified holder of one of the session's entities and then
/// disconnects the session). Returns the kicks sent.
fn kick(w: &CellWorker, bus: &Bus, session: SessionId, gateway: NodeId, now: Tick) -> usize {
    let mut cells: Vec<CellId> = w.avatars_of(session).into_iter().map(|(c, _)| c).collect();
    if cells.is_empty() {
        return 0;
    }
    let Some(link) = bus.link_to(gateway) else {
        tracing::warn!(session = %session, %gateway, "quarantine: no link to the session's gateway; not kicked");
        return 0;
    };
    cells.sort_unstable();
    cells.dedup();
    let mut sent = 0;
    for cell in cells {
        let Some(c) = w.cell(cell) else {
            continue;
        };
        let k = vn_bus::msg::Kick {
            session,
            reason: vn_types::BoundedString::new("quarantine".to_owned()).unwrap_or_default(),
        };
        match link.try_send(&k, vn_bus::SendMeta::at(now).with_lease(c.token())) {
            Ok(()) => sent += 1,
            Err(e) => {
                tracing::warn!(session = %session, %cell, error = %e, "quarantine: Kick not sent")
            }
        }
    }
    if sent > 0 {
        tracing::warn!(target: "security", r#type = "flt.quarantine_kick", action = "kick", session = %session, %gateway, cells = sent, "quarantined session kicked at its gateway (Q2)");
    }
    sent
}

fn despawn_avatars(w: &mut CellWorker, stats: &WorkerStats, session: SessionId, now: Tick) {
    for (cell, e) in w.avatars_of(session) {
        if w.despawn(cell, e, now) {
            stats.despawned.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(session = %session, entity = %e, %cell, "avatar despawned (session closed)");
        }
    }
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
) -> Vec<(SessionId, vn_types::PlayerId)> {
    let mut placed = Vec::new();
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
        let Some(cell) = world.live_cell_at(b.mirror(), pos) else {
            stats.placements_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let holder = b.mirror().cell(cell).map(|c| c.holder);
        if let Some(h) = holder.filter(|h| *h != spec.node) {
            // Another live worker places it. A dead holder's Cell is being swept and may come here: keep waiting.
            let live = b.bus().link_to(h).is_some() && !b.bus().deny_list().contains(h);
            if live {
                continue;
            }
            if at.saturating_duration_since(p.since) < PLACEMENT_TTL {
                pending.push_back(p);
            }
            continue;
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
                    placed.push((s, p.record.player));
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
    placed
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_types::time::{ClusterClock, Timeline};

    /// I1 regression (H1a follow-up): a HELD clock keeps answering `horizon − 1`, and the worker loop ran that tick
    /// again on every 100 ms re-check. The gate admits each tick once; reads that do not move are refused until a
    /// higher horizon releases the clock.
    #[test]
    fn a_held_clock_never_runs_the_same_tick_twice() {
        let clock = TickClock::cluster(ClusterClock::new(Timeline::new(
            Instant::now(),
            Duration::from_secs(40),
        )));
        let at = clock.now();
        assert!(clock.observe_horizon(Tick::new(at.get() + 2)));
        std::thread::sleep(Duration::from_millis(150));
        assert!(clock.held(), "the timeline is past the horizon");
        let mut gate = TickGate::default();
        let held_at = clock.now();
        assert_eq!(
            held_at,
            Tick::new(at.get() + 1),
            "reads stay at horizon − 1"
        );
        assert!(gate.admit(held_at), "the first read of a tick runs");
        for _ in 0..5 {
            assert!(
                !gate.admit(clock.now()),
                "a HELD re-read never runs the tick again"
            );
        }
        // A higher horizon releases the clock: the next tick runs, once.
        assert!(clock.observe_horizon(Tick::new(at.get() + 1_000_000)));
        let next = clock.now();
        assert!(next > held_at);
        assert!(gate.admit(next));
        assert!(!gate.admit(next));
        assert_eq!(gate.last(), Some(next));
        // A read below the last tick run (never happens with ClusterClock, which never goes back) is refused too.
        assert!(!gate.admit(held_at));
    }
}
