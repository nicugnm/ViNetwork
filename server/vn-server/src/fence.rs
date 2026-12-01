// SPDX-License-Identifier: MIT OR Apache-2.0
//! P4 fenced leases in the live world: adapters between `vn_services::fence` (the sans-I/O lease authority and its
//! host traits) and the bus wire types of `vn_bus::msg` (contracts §5.3 P4, §5.4).
//!
//! Copied from A1-authority's tested reference (`server/vn-cell-manager/tests/common/fence_bridge.rs`, wave 5): B2 and
//! the trust-domain lint keep `vn-cell-manager` (core) and `vn-services` (script) apart, so these adapters live in
//! `vn-server`, the one crate that combines roles. Changes against the reference: [`BusAuthorityClient`] follows the
//! cell manager by role (a restarted cm has a new NodeId) and runs every request as a task on the process's tokio
//! runtime, so an executor polling the answer on a plain thread never polls a tokio timer itself.
//!
//! - cell manager: `cm_bus.install_fence(Box::new(CmFence::new(AuthorityConfig::default())))` before `CmBus::run`;
//! - sim and services executors: a [`BusAuthorityClient`], then `LeasesHost`, `Executor::set_lease_recheck(
//!   AuthorityRecheck(client))` and `arrive_recovered` for restored entities;
//! - receiving hosts (vn-kv, egress, plugin host): `admit_fenced(&*client, lease, entity, space)`.
//!
//! Every failure to reach the authority reads as `Unavailable` (fail closed): never admitted, never "no lease".

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use vn_bus::msg::{
    CallId, FenceCheck, FenceVerdict, HolderComponent, HolderVerdict, LeaseAnswer,
    LeaseHolderCheck, LeaseLookup, LeaseLookupOutcome, LeaseMutate, LeaseOp, LeaseOutcome,
    ScopedLeaseKey,
};
use vn_bus::{Bus, SendMeta};
use vn_cell_manager::fence::{FenceAuthority, FenceNow, FenceWrite};
use vn_services::fence::{
    self as f, Actor, Admission, Answer, AuthorityConfig, Holder, HolderCheck, JournalRecord,
    LeaseAuthority, Mutation, Op, ScopedKey, View,
};
use vn_services::fence_host::AuthorityClient;
use vn_services::partition::PartitionId;
use vn_types::{BoundedVec, EntityId, FencedLease, LeaseEpoch, NodeId, SpaceRef};

/// `vn_runtime_core::vn_api::support::HostFuture` (spelled out so this file needs no vn-runtime-core import).
type HostFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

fn ready<T: Send + 'static>(v: T) -> HostFuture<T> {
    Box::pin(std::future::ready(v))
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------------------------------------------
// Conversions (one-to-one; the wire carries what the authority's types carry)
// ---------------------------------------------------------------------------------------------------------------

/// A holder on the wire (`None` above 64 members: such a holder is refused anyway).
pub fn holder_to_wire(h: &Holder) -> Option<HolderComponent> {
    Some(match h {
        Holder::Entity { anchor, group } => HolderComponent::Entity {
            anchor: *anchor,
            group: BoundedVec::new(group.clone()).ok()?,
        },
        Holder::Scene { members } => HolderComponent::Scene {
            members: BoundedVec::new(members.clone()).ok()?,
        },
    })
}

/// A holder from the wire (the authority validates it).
pub fn holder_from_wire(h: &HolderComponent) -> Holder {
    match h {
        HolderComponent::Entity { anchor, group } => Holder::Entity {
            anchor: *anchor,
            group: group.iter().copied().collect(),
        },
        HolderComponent::Scene { members } => Holder::Scene {
            members: members.iter().copied().collect(),
        },
    }
}

fn key_to_wire(k: &ScopedKey) -> ScopedLeaseKey {
    ScopedLeaseKey {
        resource: k.resource.clone(),
        key: k.key.clone(),
    }
}

fn key_from_wire(k: &ScopedLeaseKey) -> ScopedKey {
    ScopedKey {
        resource: k.resource.clone(),
        key: k.key.clone(),
    }
}

/// A mutation on the wire (`None` if its CallId is not a UUIDv7 or its holder is too large).
pub fn mutation_to_wire(m: &Mutation) -> Option<LeaseMutate> {
    let op = match &m.op {
        Op::Acquire {
            holder,
            ttl,
            cooldown,
        } => LeaseOp::Acquire {
            holder: holder_to_wire(holder)?,
            ttl_ms: ms(*ttl),
            cooldown_ms: ms(*cooldown),
        },
        Op::Renew { epoch } => LeaseOp::Renew { epoch: *epoch },
        Op::Release { epoch } => LeaseOp::Release { epoch: *epoch },
    };
    Some(LeaseMutate {
        call: CallId::new(m.call)?,
        key: key_to_wire(&m.key),
        actor: m.actor.entity,
        space: m.actor.space,
        op,
    })
}

/// A mutation from the wire.
pub fn mutation_from_wire(m: &LeaseMutate) -> Mutation {
    Mutation {
        call: *m.call.as_bytes(),
        key: key_from_wire(&m.key),
        actor: Actor {
            entity: m.actor,
            space: m.space,
        },
        op: match &m.op {
            LeaseOp::Acquire {
                holder,
                ttl_ms,
                cooldown_ms,
            } => Op::Acquire {
                holder: holder_from_wire(holder),
                ttl: Duration::from_millis(*ttl_ms),
                cooldown: Duration::from_millis(*cooldown_ms),
            },
            LeaseOp::Renew { epoch } => Op::Renew { epoch: *epoch },
            LeaseOp::Release { epoch } => Op::Release { epoch: *epoch },
        },
    }
}

/// An answer on the wire.
pub fn answer_to_wire(a: Answer) -> LeaseOutcome {
    match a {
        Answer::Granted(lease) => LeaseOutcome::Granted { lease },
        Answer::Renewed => LeaseOutcome::Renewed,
        Answer::Released => LeaseOutcome::Released,
        Answer::Denied { retry_after } => LeaseOutcome::Denied {
            retry_after_ms: ms(retry_after),
        },
        Answer::Stale => LeaseOutcome::Stale,
        Answer::Refused => LeaseOutcome::Refused,
        Answer::Quota => LeaseOutcome::Quota,
        Answer::Unavailable => LeaseOutcome::Unavailable,
        Answer::Busy => LeaseOutcome::Busy,
    }
}

/// An answer from the wire.
pub fn answer_from_wire(o: LeaseOutcome) -> Answer {
    match o {
        LeaseOutcome::Granted { lease } => Answer::Granted(lease),
        LeaseOutcome::Renewed => Answer::Renewed,
        LeaseOutcome::Released => Answer::Released,
        LeaseOutcome::Denied { retry_after_ms } => Answer::Denied {
            retry_after: Duration::from_millis(retry_after_ms),
        },
        LeaseOutcome::Stale => Answer::Stale,
        LeaseOutcome::Refused => Answer::Refused,
        LeaseOutcome::Quota => Answer::Quota,
        LeaseOutcome::Unavailable => Answer::Unavailable,
        LeaseOutcome::Busy => Answer::Busy,
    }
}

/// An admission on the wire.
pub fn admission_to_wire(a: Admission) -> FenceVerdict {
    match a {
        Admission::Admitted => FenceVerdict::Admitted,
        Admission::Stale => FenceVerdict::Stale,
        Admission::NotMember => FenceVerdict::NotMember,
        Admission::WrongSpace => FenceVerdict::WrongSpace,
        Admission::Unavailable => FenceVerdict::Unavailable,
    }
}

/// An admission from the wire.
pub fn admission_from_wire(v: FenceVerdict) -> Admission {
    match v {
        FenceVerdict::Admitted => Admission::Admitted,
        FenceVerdict::Stale => Admission::Stale,
        FenceVerdict::NotMember => Admission::NotMember,
        FenceVerdict::WrongSpace => Admission::WrongSpace,
        FenceVerdict::Unavailable => Admission::Unavailable,
    }
}

/// A holder check on the wire (the verdict only: the leases may belong to other resources).
pub fn holder_check_to_wire(c: &HolderCheck) -> HolderVerdict {
    match c {
        HolderCheck::NoLease => HolderVerdict::NoLease,
        HolderCheck::Live(_) => HolderVerdict::Live,
        HolderCheck::Stale(_) => HolderVerdict::Stale,
        HolderCheck::Unavailable => HolderVerdict::Unavailable,
    }
}

/// A holder check from the wire (`recheck_verdict` reads only the variant).
pub fn holder_check_from_wire(v: HolderVerdict) -> HolderCheck {
    match v {
        HolderVerdict::NoLease => HolderCheck::NoLease,
        HolderVerdict::Live => HolderCheck::Live(Vec::new()),
        HolderVerdict::Stale => HolderCheck::Stale(Vec::new()),
        HolderVerdict::Unavailable => HolderCheck::Unavailable,
    }
}

/// A view on the wire.
pub fn view_to_wire(v: Result<Option<View>, Answer>) -> LeaseLookupOutcome {
    match v {
        Ok(None) => LeaseLookupOutcome::Vacant,
        Ok(Some(v)) => match holder_to_wire(&v.holder) {
            Some(holder) => LeaseLookupOutcome::Held {
                lease: v.lease,
                active_space: v.active_space,
                expires_in_ms: ms(v.expires_in),
                holder,
            },
            None => LeaseLookupOutcome::Unavailable,
        },
        Err(_) => LeaseLookupOutcome::Unavailable,
    }
}

/// A view from the wire.
pub fn view_from_wire(o: LeaseLookupOutcome) -> Result<Option<View>, Answer> {
    match o {
        LeaseLookupOutcome::Vacant => Ok(None),
        LeaseLookupOutcome::Held {
            lease,
            active_space,
            expires_in_ms,
            holder,
        } => Ok(Some(View {
            lease,
            active_space,
            expires_in: Duration::from_millis(expires_in_ms),
            holder: holder_from_wire(&holder),
        })),
        LeaseLookupOutcome::Unavailable => Err(Answer::Unavailable),
    }
}

fn now_of(n: FenceNow) -> f::Now {
    f::Now {
        mono: n.mono,
        world_ms: n.world_ms,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Cell-manager side: the authority the cell manager hosts
// ---------------------------------------------------------------------------------------------------------------

/// `vn_services::fence::LeaseAuthority` as the cell manager's [`FenceAuthority`].
pub struct CmFence {
    auth: LeaseAuthority,
    partitions: u16,
    /// Writes whose record could not be encoded: reported to the authority as not committed at the next call.
    unwritable: Vec<u64>,
    last_now: Option<FenceNow>,
}

impl CmFence {
    /// An authority with `cfg` (P = `cfg.partitions`, default 1024).
    pub fn new(cfg: AuthorityConfig) -> Self {
        Self {
            partitions: cfg.partitions,
            auth: LeaseAuthority::new(cfg),
            unwritable: Vec::new(),
            last_now: None,
        }
    }

    /// The wrapped authority (stats, tests).
    pub fn authority(&self) -> &LeaseAuthority {
        &self.auth
    }

    fn settle_unwritable(&mut self, now: FenceNow) {
        for t in std::mem::take(&mut self.unwritable) {
            self.auth.journaled(t, false, now_of(now));
        }
    }
}

fn decode_records(records: &[Vec<u8>]) -> Vec<Option<JournalRecord>> {
    records
        .iter()
        .map(|b| JournalRecord::decode_from(b).ok())
        .collect()
}

impl FenceAuthority for CmFence {
    fn partition_count(&self) -> u16 {
        self.partitions
    }

    fn on_partition_grant(
        &mut self,
        partition: u16,
        lease_epoch: LeaseEpoch,
        records: &[Vec<u8>],
        now: FenceNow,
    ) -> bool {
        let decoded = decode_records(records);
        let bad = decoded.iter().filter(|r| r.is_none()).count();
        if bad > 0 {
            // A record that does not decode is skipped: a lost grant only frees its key early, and every epoch minted
            // from now on exceeds it, so its holder's fenced operations fail as stale (safe, never a second holder at
            // the same epoch).
            tracing::error!(
                partition,
                bad,
                "fenced-lease journal records that do not decode are skipped"
            );
        }
        let records: Vec<JournalRecord> = decoded.into_iter().flatten().collect();
        self.auth
            .on_partition_grant(PartitionId(partition), lease_epoch, &records, now_of(now))
    }

    fn served(&self) -> Vec<(u16, LeaseEpoch)> {
        self.auth
            .partitions()
            .into_iter()
            .map(|(p, e)| (p.0, e))
            .collect()
    }

    fn submit(&mut self, m: &LeaseMutate, now: FenceNow) -> Option<LeaseOutcome> {
        self.last_now = Some(now);
        self.settle_unwritable(now);
        self.auth
            .submit(mutation_from_wire(m), now_of(now))
            .map(answer_to_wire)
    }

    fn take_journal(&mut self) -> Vec<FenceWrite> {
        let mut out = Vec::new();
        for w in self.auth.take_journal() {
            match w.record.encode_to_vec() {
                Ok(record) => out.push(FenceWrite {
                    ticket: w.ticket,
                    partition: w.partition.0,
                    partition_epoch: w.partition_epoch,
                    record,
                }),
                Err(e) => {
                    tracing::error!(error = %e, "fenced-lease journal record not encodable; not committed");
                    self.unwritable.push(w.ticket);
                }
            }
        }
        out
    }

    fn journaled(&mut self, ticket: u64, committed: bool, now: FenceNow) {
        self.last_now = Some(now);
        self.auth.journaled(ticket, committed, now_of(now));
        self.settle_unwritable(now);
    }

    fn take_answers(&mut self) -> Vec<([u8; 16], LeaseOutcome)> {
        if let Some(now) = self.last_now {
            self.settle_unwritable(now);
        }
        self.auth
            .take_answers()
            .into_iter()
            .map(|(c, a)| (c, answer_to_wire(a)))
            .collect()
    }

    fn admit(&mut self, check: &FenceCheck, now: FenceNow) -> FenceVerdict {
        let actor = Actor {
            entity: check.actor,
            space: check.space,
        };
        admission_to_wire(self.auth.admit(&check.lease, &actor, now_of(now)))
    }

    fn lookup(&self, key: &ScopedLeaseKey, now: FenceNow) -> LeaseLookupOutcome {
        view_to_wire(self.auth.view(&key_from_wire(key), now_of(now)))
    }

    fn holder_check(&mut self, entity: EntityId, space: SpaceRef, now: FenceNow) -> HolderVerdict {
        holder_check_to_wire(&self.auth.holder_check(entity, space, now_of(now)))
    }

    fn placer_moved(&mut self, entities: &[EntityId], to: SpaceRef, now: FenceNow) {
        self.auth.placer_moved(entities, to, now_of(now));
    }

    fn tick(&mut self, now: FenceNow) {
        self.last_now = Some(now);
        self.settle_unwritable(now);
        self.auth.tick(now_of(now));
    }

    fn compact(&self, records: &[Vec<u8>], now_world_ms: u64) -> Vec<bool> {
        let decoded = decode_records(records);
        if decoded.iter().any(Option::is_none) {
            return vec![true; records.len()]; // never drop what cannot be read
        }
        let decoded: Vec<JournalRecord> = decoded.into_iter().flatten().collect();
        let kept = f::compact(&decoded, now_world_ms);
        // `compact` keeps a subsequence in order: match it greedily.
        let mut mask = Vec::with_capacity(decoded.len());
        let mut next = kept.iter().peekable();
        for r in &decoded {
            if next.peek().is_some_and(|k| *k == r) {
                next.next();
                mask.push(true);
            } else {
                mask.push(false);
            }
        }
        if next.peek().is_some() {
            return vec![true; records.len()]; // not a subsequence: keep everything
        }
        mask
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Client side: the authority over the bus (sim and service executors, store, egress, plugin host)
// ---------------------------------------------------------------------------------------------------------------

/// An [`AuthorityClient`] that asks the lease authority in the cell manager over the bus.
#[derive(Clone)]
pub struct BusAuthorityClient {
    bus: Bus,
    cm: NodeId,
    rt: Option<tokio::runtime::Handle>,
    /// Deadline of an at-least-once mutation (contracts §5.2: 20 s).
    pub call_deadline: Duration,
    /// One attempt of a mutation before it is re-sent under the same CallId.
    pub attempt: Duration,
    /// Deadline of a read (view, admission, holder check).
    pub read_timeout: Duration,
}

impl core::fmt::Debug for BusAuthorityClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BusAuthorityClient")
            .field("cm", &self.cm)
            .finish_non_exhaustive()
    }
}

/// The cell manager by role (the newest bus peer holding it: a restarted cm has a new NodeId), else `fallback`.
pub fn cm_peer(bus: &Bus, fallback: NodeId) -> NodeId {
    bus.links()
        .iter()
        .filter(|l| l.peer().has_role(vn_types::Role::CellManager))
        .map(|l| l.peer().node())
        .max_by_key(|n| n.get())
        .unwrap_or(fallback)
}

impl BusAuthorityClient {
    /// A client of the cell manager (`cm` until a peer with the role shows up) on `bus`: 20 s mutations re-sent
    /// every 2 s, 2 s reads. Create it on a thread that entered the tokio runtime (its requests run there).
    pub fn new(bus: Bus, cm: NodeId) -> Self {
        Self {
            bus,
            cm,
            rt: tokio::runtime::Handle::try_current().ok(),
            call_deadline: Duration::from_secs(20),
            attempt: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
        }
    }

    /// Runs `fut` on the runtime and answers through a oneshot (`fallback` if it cannot run or is dropped).
    fn spawned<T: Send + 'static>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
        fallback: T,
    ) -> HostFuture<T> {
        let Some(rt) = &self.rt else {
            return ready(fallback);
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let _ = tx.send(fut.await);
        });
        Box::pin(async move { rx.await.unwrap_or(fallback) })
    }

    fn read<R: vn_bus::Request>(&self, req: R) -> HostFuture<Option<R::Response>>
    where
        R::Response: Send,
    {
        let link = self.bus.link_to(cm_peer(&self.bus, self.cm));
        let timeout = self.read_timeout;
        self.spawned(
            async move {
                let link = link?;
                match link.request(&req, SendMeta::default(), timeout).await {
                    Ok(r) => Some(r),
                    Err(e) => {
                        tracing::debug!(error = %e, "lease authority unreachable: read as unavailable");
                        None
                    }
                }
            },
            None,
        )
    }
}

impl AuthorityClient for BusAuthorityClient {
    fn mutate(&self, m: Mutation) -> HostFuture<Answer> {
        let Some(wire) = mutation_to_wire(&m) else {
            return ready(Answer::Refused);
        };
        let (bus, cm, deadline, attempt) = (
            self.bus.clone(),
            cm_peer(&self.bus, self.cm),
            self.call_deadline,
            self.attempt,
        );
        self.spawned(
            async move {
                match bus
                    .call_at_least_once(cm, &wire, SendMeta::default(), deadline, attempt)
                    .await
                {
                    Ok(LeaseAnswer { call, outcome }) if call == wire.call => {
                        answer_from_wire(outcome)
                    }
                    Ok(_) => Answer::Unavailable, // an answer to another call is never taken as ours
                    Err(e) => {
                        tracing::debug!(error = %e, "lease mutation not answered: unavailable");
                        Answer::Unavailable
                    }
                }
            },
            Answer::Unavailable,
        )
    }

    fn view(&self, key: ScopedKey) -> HostFuture<Result<Option<View>, Answer>> {
        let fut = self.read(LeaseLookup {
            key: key_to_wire(&key),
        });
        Box::pin(async move {
            match fut.await {
                Some(r) => view_from_wire(r.outcome),
                None => Err(Answer::Unavailable),
            }
        })
    }

    fn admit(&self, lease: FencedLease, actor: Actor) -> HostFuture<Admission> {
        let fut = self.read(FenceCheck {
            lease,
            actor: actor.entity,
            space: actor.space,
        });
        Box::pin(async move {
            fut.await
                .map_or(Admission::Unavailable, |r| admission_from_wire(r.verdict))
        })
    }

    fn holder_check(&self, entity: EntityId, space: SpaceRef) -> HostFuture<HolderCheck> {
        let fut = self.read(LeaseHolderCheck { entity, space });
        Box::pin(async move {
            fut.await.map_or(HolderCheck::Unavailable, |r| {
                holder_check_from_wire(r.verdict)
            })
        })
    }
}

/// Convenience: an `Arc`'d client (the shape `LeasesHost` and `AuthorityRecheck` take).
pub fn bus_client(bus: Bus, cm: NodeId) -> Arc<BusAuthorityClient> {
    Arc::new(BusAuthorityClient::new(bus, cm))
}
