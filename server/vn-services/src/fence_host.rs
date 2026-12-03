// SPDX-License-Identifier: MIT OR Apache-2.0
//! The script-facing side of P4: `vn:leases/leases` for sim and service executors, on top of an
//! [`AuthorityClient`] the server implements (in-process with [`LocalAuthority`], or over the bus to the process
//! that runs the [`crate::fence::LeaseAuthority`]).
//!
//! Host traits the server implements:
//!
//! | Trait | What | Implemented by |
//! |---|---|---|
//! | [`AuthorityClient`] | mutations, views, admissions and holder checks at the authority | vn-server: [`LocalAuthority`] in one process; bus requests to the authority's process otherwise (NEEDS bus types) |
//! | [`ActorBinding`] | the TD5-bound actor of a call (acting entity and its Space) and the holder component a script names (attachment group; scene members present in the caller's Space) | the sim host (cell worker: it knows its entities, Spaces and attachments); the service host binds players through their receipts |
//! | [`JournalSink`] | conditional, durable appends of the authority's journal | the cell manager's ConsensusLog (NEEDS); [`MemJournal`] for tests and the dev layout |
//! | [`AuthorityClock`] | monotonic time and world time (tick-derived ms) for the authority | the authority's process |
//!
//! Adapters this module provides on top of an [`AuthorityClient`]:
//!
//! | Adapter | For |
//! |---|---|
//! | [`LeasesHost`] | the generated `vn:leases/leases` host of sim and service executors |
//! | [`AuthorityRecheck`] | the runtime's P4 re-check of recovered entity copies (`Executor::set_lease_recheck`, `Executor::arrive_recovered`) |
//! | [`admit_fenced`] | the admission request of receiving hosts: `vn-kv`, `vn-egress`, the plugin host (their `FenceAdmission` traits take a `Send` future) |
//!
//! `Denied{until}` and `lease-view.expires` are UTC (WIT): the host converts the authority's "from now" durations
//! with one fresh wall-clock reading when the answer arrives, never with a reading kept from earlier.

use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use vn_runtime_core::calls::ready;
use vn_runtime_core::host::{CallerContext, LeaseRecheck, RecheckVerdict};
use vn_runtime_core::vn_api::leases::leases as vleases;
use vn_runtime_core::vn_api::support::HostFuture;
use vn_runtime_core::vn_api::types::core as vcore;
use vn_runtime_core::vn_api::types::server as vserver;
use vn_types::{EntityId, FenceEpoch, FencedLease, LeaseEpoch, LeaseKey, SpaceRef};

use crate::fence::{
    Actor, Admission, Answer, Holder, HolderCheck, JournalRecord, JournalWrite, LeaseAuthority,
    Mutation, Now, Op, ScopedKey, View,
};
use crate::partition::PartitionId;

/// The authority as seen from a host (async: the authority usually runs in another process).
pub trait AuthorityClient: Send + Sync + 'static {
    /// A mutation (acquire, renew, release).
    fn mutate(&self, m: Mutation) -> HostFuture<Answer>;
    /// `leases.view`.
    fn view(&self, key: ScopedKey) -> HostFuture<Result<Option<View>, Answer>>;
    /// The admission check of a fenced operation for a TD5-bound actor (receiving hosts).
    fn admit(&self, lease: FencedLease, actor: Actor) -> HostFuture<Admission>;
    /// The re-check of a recovered entity copy.
    fn holder_check(&self, entity: EntityId, space: SpaceRef) -> HostFuture<HolderCheck>;
}

/// Binds calls to actors and resolves holders (implemented by the host that knows the entities: the sim host).
pub trait ActorBinding {
    /// The TD5-bound actor of `ctx`: the acting entity (a player's avatar when the call acts for a player) and its
    /// Space now. `None` if the call has no actor this host can vouch for.
    fn actor(&self, ctx: &CallerContext) -> Option<Actor>;
    /// The holder component the script asks for, resolved by this host: an entity with its attachment group, or
    /// the scene members **present in `space`** (members elsewhere are dropped). `None` if it cannot be resolved
    /// (unknown entity, both or neither field set).
    fn holder(&self, ctx: &CallerContext, req: &vleases::Holder, space: SpaceRef)
    -> Option<Holder>;
}

/// Durable, conditional appends of the authority's journal (the ConsensusLog in production).
pub trait JournalSink: Send + Sync + 'static {
    /// Appends `w.record` if partition `w.partition` is still held at `w.partition_epoch`; true if committed.
    fn append(&self, w: &JournalWrite) -> bool;
    /// The records of a partition, in log order (for [`LeaseAuthority::on_partition_grant`]).
    fn records(&self, p: PartitionId) -> Vec<JournalRecord>;
}

/// The authority's clock: monotonic time and the world time (tick-derived ms), read fresh per call.
pub trait AuthorityClock: Send + Sync + 'static {
    /// Now.
    fn now(&self) -> Now;
}

/// A monotonic clock with world time = milliseconds since the clock's creation plus an offset (tests and the dev
/// layout; a cluster passes its tick-derived world time instead).
#[derive(Debug, Clone)]
pub struct MonotonicClock {
    origin: Instant,
    world_at_origin_ms: u64,
}

impl MonotonicClock {
    /// A clock whose world time is `world_ms` now.
    pub fn new(world_ms: u64) -> Self {
        Self {
            origin: Instant::now(),
            world_at_origin_ms: world_ms,
        }
    }
}

impl AuthorityClock for MonotonicClock {
    fn now(&self) -> Now {
        let mono = Instant::now();
        let elapsed = u64::try_from(mono.saturating_duration_since(self.origin).as_millis())
            .unwrap_or(u64::MAX);
        Now {
            mono,
            world_ms: self.world_at_origin_ms.saturating_add(elapsed),
        }
    }
}

/// An in-memory journal with the conditional-append rule (tests, the one-process dev layout).
#[derive(Debug, Default)]
pub struct MemJournal {
    inner: Mutex<MemInner>,
}

#[derive(Debug, Default)]
struct MemInner {
    holder: std::collections::HashMap<PartitionId, LeaseEpoch>,
    records: Vec<(PartitionId, JournalRecord)>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl MemJournal {
    /// An empty journal.
    pub fn new() -> Self {
        Self::default()
    }
    /// Records that `p` is now held at `epoch` (what the cell manager's grant does to the log).
    pub fn set_holder(&self, p: PartitionId, epoch: LeaseEpoch) {
        lock(&self.inner).holder.insert(p, epoch);
    }
    /// Records committed so far.
    pub fn len(&self) -> usize {
        lock(&self.inner).records.len()
    }
    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl JournalSink for MemJournal {
    fn append(&self, w: &JournalWrite) -> bool {
        let mut g = lock(&self.inner);
        if g.holder.get(&w.partition) != Some(&w.partition_epoch) {
            return false;
        }
        g.records.push((w.partition, w.record.clone()));
        true
    }
    fn records(&self, p: PartitionId) -> Vec<JournalRecord> {
        lock(&self.inner)
            .records
            .iter()
            .filter(|(pp, _)| *pp == p)
            .map(|(_, r)| r.clone())
            .collect()
    }
}

/// An in-process client: the authority, its journal and its clock behind one mutex (the linearization point).
pub struct LocalAuthority {
    auth: Mutex<LeaseAuthority>,
    journal: Arc<dyn JournalSink>,
    clock: Arc<dyn AuthorityClock>,
}

impl core::fmt::Debug for LocalAuthority {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalAuthority").finish_non_exhaustive()
    }
}

impl LocalAuthority {
    /// Wraps an authority.
    pub fn new(
        auth: LeaseAuthority,
        journal: Arc<dyn JournalSink>,
        clock: Arc<dyn AuthorityClock>,
    ) -> Self {
        Self {
            auth: Mutex::new(auth),
            journal,
            clock,
        }
    }

    /// Serves partition `p` at `epoch` (rebuilt from the journal); false if the grant is older than the journal
    /// (see [`LeaseAuthority::on_partition_grant`]).
    pub fn grant_partition(&self, p: PartitionId, epoch: LeaseEpoch) -> bool {
        let recs = self.journal.records(p);
        let now = self.clock.now();
        lock(&self.auth).on_partition_grant(p, epoch, &recs, now)
    }

    /// Runs `f` on the authority (tests, upkeep, the placer's moves).
    pub fn with<R>(&self, f: impl FnOnce(&mut LeaseAuthority, Now) -> R) -> R {
        let now = self.clock.now();
        let mut g = lock(&self.auth);
        let r = f(&mut g, now);
        self.flush(&mut g, now);
        r
    }

    /// Makes every queued journal write durable (or refused) and acknowledges it; true if there was any.
    fn flush(&self, auth: &mut LeaseAuthority, now: Now) -> bool {
        let mut any = false;
        loop {
            let writes = auth.take_journal();
            if writes.is_empty() {
                return any;
            }
            any = true;
            for w in writes {
                let ok = self.journal.append(&w);
                auth.journaled(w.ticket, ok, now);
            }
        }
    }

    /// A mutation, answered synchronously.
    pub fn mutate_now(&self, m: Mutation) -> Answer {
        let call = m.call;
        let now = self.clock.now();
        let mut g = lock(&self.auth);
        if let Some(a) = g.submit(m, now) {
            return a;
        }
        self.flush(&mut g, now);
        g.take_answers()
            .into_iter()
            .find(|(c, _)| *c == call)
            .map_or(Answer::Unavailable, |(_, a)| a)
    }
}

impl AuthorityClient for LocalAuthority {
    fn mutate(&self, m: Mutation) -> HostFuture<Answer> {
        ready(self.mutate_now(m))
    }
    // Reads after a lease's deadline: its expiry is journaled first (W6code-12), synchronously here, so the read sees
    // the committed end rather than `Unavailable`.
    fn view(&self, key: ScopedKey) -> HostFuture<Result<Option<View>, Answer>> {
        let now = self.clock.now();
        let mut g = lock(&self.auth);
        g.expire_now(&key, now);
        self.flush(&mut g, now);
        ready(g.view(&key, now))
    }
    fn admit(&self, lease: FencedLease, actor: Actor) -> HostFuture<Admission> {
        let now = self.clock.now();
        let mut g = lock(&self.auth);
        g.expire_now(&ScopedKey::of(&lease), now);
        self.flush(&mut g, now);
        ready(g.admit(&lease, &actor, now))
    }
    fn holder_check(&self, entity: EntityId, space: SpaceRef) -> HostFuture<HolderCheck> {
        let now = self.clock.now();
        let mut g = lock(&self.auth);
        let check = g.holder_check(entity, space, now);
        // An anchored lease past its deadline queued its expiry: commit it and check again.
        if check == HolderCheck::Unavailable && self.flush(&mut g, now) {
            return ready(g.holder_check(entity, space, now));
        }
        ready(check)
    }
}

/// The current UTC wall clock in ms (read when an answer arrives; never kept).
pub type WallClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The system wall clock.
pub fn system_wall() -> WallClock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    })
}

fn utc_after(wall: &WallClock, d: Duration) -> vcore::TimeMs {
    let ms = wall().saturating_add(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    vcore::TimeMs(i64::try_from(ms).unwrap_or(i64::MAX))
}

/// `vn:leases/leases` for an executor (sim or service), over an [`AuthorityClient`].
pub struct LeasesHost {
    client: Arc<dyn AuthorityClient>,
    binding: Rc<dyn ActorBinding>,
    wall: WallClock,
}

impl core::fmt::Debug for LeasesHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LeasesHost").finish_non_exhaustive()
    }
}

impl LeasesHost {
    /// A host for one executor.
    pub fn new(
        client: Arc<dyn AuthorityClient>,
        binding: Rc<dyn ActorBinding>,
        wall: WallClock,
    ) -> Self {
        Self {
            client,
            binding,
            wall,
        }
    }
}

fn call_of(ctx: &CallerContext) -> [u8; 16] {
    ctx.call_id().as_u128().to_be_bytes()
}

fn scoped(ctx: &CallerContext, key: &str) -> Option<ScopedKey> {
    Some(ScopedKey {
        resource: ctx.resource().clone(),
        key: LeaseKey::new(key).ok()?,
    })
}

fn map_err(a: Answer, wall: &WallClock) -> vleases::LeaseError {
    match a {
        Answer::Denied { retry_after } => vleases::LeaseError::Denied(utc_after(wall, retry_after)),
        Answer::Stale => vleases::LeaseError::StaleLease,
        Answer::Quota => vleases::LeaseError::Quota,
        _ => vleases::LeaseError::Other,
    }
}

/// The generated `space-ref` of a Space.
pub fn space_ref_out(s: SpaceRef) -> vserver::SpaceRef {
    vserver::SpaceRef {
        id: vserver::SpaceId(s.id().get()),
        kind: match s.kind() {
            vn_types::SpaceKind::Base => vserver::SpaceKind::Base,
            vn_types::SpaceKind::Layer => vserver::SpaceKind::Layer,
            vn_types::SpaceKind::Interior => vserver::SpaceKind::Interior,
            vn_types::SpaceKind::Instance => vserver::SpaceKind::Instance,
        },
    }
}

impl vleases::Host<CallerContext> for LeasesHost {
    fn acquire(
        &self,
        ctx: &CallerContext,
        key: vcore::LeaseKey,
        opts: vleases::AcquireOpts,
    ) -> HostFuture<Result<vcore::Lease, vleases::LeaseError>> {
        let (Some(k), Some(actor)) = (scoped(ctx, &key), self.binding.actor(ctx)) else {
            return ready(Err(vleases::LeaseError::Other));
        };
        let Some(holder) = self.binding.holder(ctx, &opts.holder, actor.space) else {
            return ready(Err(vleases::LeaseError::Other));
        };
        let m = Mutation {
            call: call_of(ctx),
            key: k,
            actor,
            op: Op::Acquire {
                holder,
                ttl: Duration::from_secs(u64::from(opts.ttl_s)),
                cooldown: Duration::from_secs(u64::from(opts.cooldown_s.unwrap_or(0))),
            },
        };
        let fut = self.client.mutate(m);
        let wall = self.wall.clone();
        Box::pin(async move {
            match fut.await {
                Answer::Granted(l) => Ok(vcore::Lease {
                    key: l.key.as_str().to_owned(),
                    epoch: vcore::Epoch(l.epoch.get()),
                }),
                other => Err(map_err(other, &wall)),
            }
        })
    }

    fn renew(
        &self,
        ctx: &CallerContext,
        l: vcore::Lease,
    ) -> HostFuture<Result<(), vleases::LeaseError>> {
        self.fenced(ctx, l, |epoch| Op::Renew { epoch }, Answer::Renewed)
    }

    fn release(
        &self,
        ctx: &CallerContext,
        l: vcore::Lease,
    ) -> HostFuture<Result<(), vleases::LeaseError>> {
        self.fenced(ctx, l, |epoch| Op::Release { epoch }, Answer::Released)
    }

    fn view(
        &self,
        ctx: &CallerContext,
        key: vcore::LeaseKey,
    ) -> HostFuture<Option<vleases::LeaseView>> {
        let Some(k) = scoped(ctx, &key) else {
            return ready(None);
        };
        let fut = self.client.view(k);
        let wall = self.wall.clone();
        Box::pin(async move {
            let v = fut.await.ok().flatten()?;
            Some(vleases::LeaseView {
                lease: vcore::Lease {
                    key: v.lease.key.as_str().to_owned(),
                    epoch: vcore::Epoch(v.lease.epoch.get()),
                },
                active_space: space_ref_out(v.active_space),
                expires: utc_after(&wall, v.expires_in),
            })
        })
    }
}

impl LeasesHost {
    fn fenced(
        &self,
        ctx: &CallerContext,
        l: vcore::Lease,
        op: impl FnOnce(FenceEpoch) -> Op,
        ok: Answer,
    ) -> HostFuture<Result<(), vleases::LeaseError>> {
        let (Some(k), Some(actor)) = (scoped(ctx, &l.key), self.binding.actor(ctx)) else {
            return ready(Err(vleases::LeaseError::StaleLease));
        };
        let m = Mutation {
            call: call_of(ctx),
            key: k,
            actor,
            op: op(FenceEpoch::new(l.epoch.0)),
        };
        let fut = self.client.mutate(m);
        let wall = self.wall.clone();
        Box::pin(async move {
            let a = fut.await;
            if a == ok {
                Ok(())
            } else {
                Err(map_err(a, &wall))
            }
        })
    }
}

/// The runtime's verdict on a holder check (contracts P4 "a stale entity copy never acts"): `Stale` → despawn;
/// `Unavailable` (the authority cannot see every lease, e.g. during a failover) → keep the copy recovering and ask
/// again (fail closed, never run scripts on a partial view); otherwise the copy may run.
pub fn recheck_verdict(check: &HolderCheck) -> RecheckVerdict {
    match check {
        HolderCheck::Stale(_) => RecheckVerdict::Stale,
        HolderCheck::Unavailable => RecheckVerdict::Unavailable,
        HolderCheck::Live(_) | HolderCheck::NoLease => RecheckVerdict::MayRun,
    }
}

/// The runtime's P4 re-check host over an authority client: set it on every sim executor of a world that grants
/// `leases` (`Executor::set_lease_recheck`), then restore entities with `Executor::arrive_recovered`, which runs
/// no handler on a stale copy and tells the embedder to despawn it, and runs none while the authority cannot answer
/// (`RecoveredArrival::Unavailable`: keep the copy recovering, re-check later).
///
/// A client over a sharded authority (several processes holding the authority's partitions) must ask every
/// partition holder and answer `HolderCheck::Unavailable` unless all of them answered.
pub struct AuthorityRecheck(
    /// The lease authority.
    pub Arc<dyn AuthorityClient>,
);

impl core::fmt::Debug for AuthorityRecheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthorityRecheck").finish_non_exhaustive()
    }
}

impl LeaseRecheck for AuthorityRecheck {
    fn recheck(&self, entity: EntityId, space: SpaceRef) -> HostFuture<RecheckVerdict> {
        let check = self.0.holder_check(entity, space);
        Box::pin(async move { recheck_verdict(&check.await) })
    }
}

/// The admission a receiving host (`store` for KV, `egress` for HTTP, the plugin host) requests for a fenced
/// operation of its TD5-bound actor: `true` only if the authority admits (key, epoch) for `entity` in `space` at its
/// linearization point. The future is `Send`, so it fits `vn_kv::FenceAdmission` and `vn_egress::FenceAdmission`
/// (the embedder maps the bus caller context's acting entity and Space to `entity` and `space`; a call without
/// both is refused before asking).
pub fn admit_fenced(
    client: &dyn AuthorityClient,
    lease: FencedLease,
    entity: EntityId,
    space: SpaceRef,
) -> HostFuture<bool> {
    let verdict = client.admit(lease, Actor { entity, space });
    Box::pin(async move { verdict.await.admitted() })
}
