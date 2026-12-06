// SPDX-License-Identifier: MIT OR Apache-2.0
//! One hosted Cell: entities, the transfer machine, ghosts, the stream, checkpoints and recovery.
//!
//! Per (entity, Cell) state (ADR-0003 §D7): `ABSENT | GHOST | ACTIVE | OFFERING | RECOVERING`. Here ABSENT is "not in
//! any map", GHOST is [`Cell::ghost`], ACTIVE/OFFERING are [`EntityState`], and RECOVERING is the Cell-wide
//! [`CellPhase::Recovering`] of a replacement that waits for the sweep (A4) before it writes or publishes anything.
//!
//! ```text
//!  A (ACTIVE @k) crosses past H ──► OFFERING, RTJ_out(copy) ──Offer{sig_A, state}──► B
//!        later owner updates ──Forwarded──►                       B: pair check (verified view: A @k, sig, target),
//!                                                                   admissible → ACTIVE @k+1, RTJ_in(sig_A),
//!                                                                   AuthorityChanged{k+1, B, prev A, link sig_A}
//!  A ◄──Accept{k+1}── (only k+1 counts; Have(k+1) too) → A: OFFERING → ABSENT/GHOST, forwarding entry 60 s
//!  500 ms without answer → Query{k}; 1 s → Escalate to the cm (stay OFFERING, buffer ≤2 s); Refused → ACTIVE @k
//! ```

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use vn_repl::checkpoint::{Lineage, extend_lineage};
use vn_repl::kinematics::length;
use vn_repl::{
    AuthorityChanged, AuthorityLink, AuthorityView, CellDelta, CheckpointBatch, CheckpointEntity,
    ComponentValue, EntityRecord, EntityUpdate, InboundLink, Keyframe, KeyframeEntry, LadderAction,
    LiveReport, LiveState, MovementValidator, OfferCopy, OfferHeader, OfferRefusal, OfferSigner,
    Outcome, Outgoing, QuantKin, ReplEvent, Signature64, SignedOffer, StreamOutbox, Tombstone,
    Verdict, VerifiedRecord,
};
use vn_spatial::{Vec2, ghost_targets, handoff_target};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedVec, CellId, CellLeaseToken, CheckpointStamp, EntityId,
    LeaseEpoch, NodeId, SessionId, SpaceId, Tick, Vec3,
};

use crate::config::WorkerConfig;
use crate::ctx::ClusterView;
use crate::events::{SecurityEvent, emit};
use crate::hook::SimHook;
use crate::meta::{EntityMeta, META_COMPONENT};
use crate::msg::{
    Endpoint, Envelope, EscalateSide, GhostMsg, Message, OfferMsg, OwnerUpdate, RelayVerdict,
    StoreRefusal, SweepAction,
};
use crate::quarantine::{AttributionSlot, QuarantineBook, input_digest};
use crate::rtj::Rtj;
use vn_repl::{ReportedKind, ReportedState};

/// Most stream subscribers per Cell. `[INVENTED]`.
const MAX_SUBSCRIBERS: usize = 256;
/// Most ghosts per Cell. `[INVENTED]`.
const MAX_GHOSTS: usize = 1 << 15;
/// Movement failures are counted at most once per this window (one Correction round trip). `[INVENTED]` 500 ms.
const FAILURE_EPISODE: vn_types::TickSpan = vn_types::TickSpan::from_ticks(15);
/// How long ownership revoked by the movement ladder is held server-side before it is re-granted at the next
/// ownership epoch with a Correction (T4secu-2: revocation is temporary). `[INVENTED]` 2 s.
pub const REGRANT_AFTER: vn_types::TickSpan = vn_types::TickSpan::from_secs(2);

/// Everything a Cell step needs from its worker.
pub(crate) struct TickCtx<'a> {
    pub now: Tick,
    pub node: NodeId,
    pub cfg: &'a WorkerConfig,
    pub view: &'a ClusterView,
    pub signer: &'a dyn OfferSigner,
    pub hook: &'a mut dyn SimHook,
    pub slot: &'a mut AttributionSlot,
    pub book: &'a QuarantineBook,
    pub out: &'a mut Vec<Envelope>,
    pub events: &'a mut Vec<SecurityEvent>,
}

/// The Cell-wide phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellPhase {
    /// Normal authority.
    Active,
    /// A replacement waiting for `CheckpointRecovered` and the sweep (A4: no writes, no publishing).
    Recovering,
}

/// An entity's transfer state in its authority Cell.
#[derive(Debug, Clone, PartialEq)]
pub enum EntityState {
    /// Authority.
    Active,
    /// Offered to another Cell, waiting for Accept.
    Offering(Offering),
    /// Accepted from a source, waiting for its Commit (ADR-0003 rev 4.2, H6-2). Provisional: applies forwarded
    /// owner updates and is checkpointed, but is not ticked, published, ghosted, handed on or announced.
    Arriving(Arriving),
}

/// An accepted Offer whose Commit has not arrived.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Arriving {
    /// The source's signed Offer.
    pub offer: SignedOffer,
    /// When it was accepted.
    pub since: Tick,
    /// When the `Accept` was last (re)sent.
    pub last_accept: Tick,
    /// `CellFenced` named the Offer's source lease: nobody can answer any more, so the Accept is no longer repeated and
    /// nothing is escalated; the arrival waits for the sweep's `Activate` or `Discard` (rev 4.3 §9.3 item 1).
    pub source_dead: bool,
    /// `AuthorityEscalate{side: Target}` was sent (rev 4.2 §3.2 item 5).
    pub escalated: bool,
}

/// An Offer in flight.
#[derive(Debug, Clone, PartialEq)]
pub struct Offering {
    /// The signed Offer.
    pub offer: SignedOffer,
    /// When it was made.
    pub since: Tick,
    /// When the last `Query` was sent (they repeat every `offer_query_after`, H6-1).
    pub last_query: Option<Tick>,
    /// Escalated to the cell manager.
    pub escalated: bool,
    /// Owner updates buffered (also forwarded to the target).
    pub buffer: VecDeque<(Tick, OwnerUpdate)>,
}

/// A hosted entity.
#[derive(Debug, Clone)]
pub struct Hosted {
    /// The record.
    pub record: EntityRecord,
    /// ACTIVE or OFFERING.
    pub state: EntityState,
    /// The evidence of its current epoch here.
    pub inbound: InboundLink,
    /// The signed Offers that brought it here (≤16, ends with `inbound` if that is an Offer).
    pub lineage: Lineage,
    /// The source's Commit of the inbound Offer, once received (H6-2; `None` while ARRIVING and for other proofs).
    pub commit: Option<Signature64>,
    mover: MovementValidator,
    ladder: vn_repl::FailureLadder,
    published: Option<QuantKin>,
    /// The metadata last published on the stream and its change version (`crate::meta`).
    published_meta: Option<(EntityMeta, u32)>,
    /// Per neighbour **lease** (not Cell: a new lease starts with an empty view, so it is told again), the epoch
    /// whose `AuthorityChanged` rode in a ghost to it.
    ghost_told: BTreeMap<(CellId, LeaseEpoch), AuthorityEpoch>,
    ghosted_to: BTreeSet<CellId>,
    retry_after: Option<Tick>,
    last_failure: Option<Tick>,
    /// The last owner sequence the validator accepted (a Correction names it: the client rebases what it sent
    /// after it).
    applied_seq: u16,
    /// Ownership the movement ladder revoked, held until [`REGRANT_AFTER`] has passed.
    revoked: Option<RevokedHold>,
}

/// Ownership revoked by the movement ladder (T4secu-2): held server-side, then re-granted to the same session at the
/// next ownership epoch with a Correction, unless the ladder kicked the session or the entity was quarantined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokedHold {
    /// The session that lost ownership.
    pub session: SessionId,
    /// Its gateway, if known (an entity that arrived revoked by handoff learns it from the next update).
    pub gateway: Option<NodeId>,
    /// When ownership was revoked (or the revoked entity arrived here).
    pub since: Tick,
}

impl Hosted {
    fn new(
        record: EntityRecord,
        inbound: InboundLink,
        lineage: Lineage,
        mover: MovementValidator,
    ) -> Self {
        Self {
            record,
            state: EntityState::Active,
            inbound,
            commit: None,
            lineage,
            mover,
            ladder: vn_repl::FailureLadder::default(),
            published: None,
            published_meta: None,
            ghost_told: BTreeMap::new(),
            ghosted_to: BTreeSet::new(),
            retry_after: None,
            last_failure: None,
            applied_seq: 0,
            revoked: None,
        }
    }
    /// Ownership held after a ladder revocation, if any.
    pub fn revoked(&self) -> Option<RevokedHold> {
        self.revoked
    }
    /// The server-derived speed.
    pub fn speed(&self) -> f32 {
        self.mover.derived().speed()
    }
    /// Diagnostics: server-derived velocity and its sample window.
    pub fn mover_debug(&self) -> (Vec3, Vec<(Vec3, Tick)>) {
        (
            self.mover.derived().velocity(),
            self.mover.derived().history(),
        )
    }
    /// True if ACTIVE.
    pub fn is_active(&self) -> bool {
        matches!(self.state, EntityState::Active)
    }
    /// True while ARRIVING (accepted, no Commit yet; H6-2).
    pub fn is_arriving(&self) -> bool {
        matches!(self.state, EntityState::Arriving(_))
    }
    /// True if this Cell holds the entity as its live copy: ACTIVE, or ARRIVING (the source removes it on the Accept).
    /// A census over `is_held` counts a transferring entity at its target from the target's acceptance on, exactly as
    /// an ACTIVE-only census did before ADR-0003 rev 4.2 added the ARRIVING hop (only the Offer in flight is
    /// uncounted).
    pub fn is_held(&self) -> bool {
        self.is_active() || self.is_arriving()
    }
    /// The `(previous holder, link)` this Cell announces the entity with (ADR-0003 rev 4.2 §3.2 item 6): the committed
    /// link of its inbound Offer, once the Commit is held, or its Resolve. `None` for a spawn, an arrival without the
    /// Commit, an Offer-proven entity whose Commit this Cell never saw (restored by a planned migration: its
    /// subscribers follow it by continuity; new ones fetch), and a bare decision (H6-3: no such link any more).
    pub fn authority_link(&self) -> Option<(Option<CellId>, AuthorityLink)> {
        match &self.inbound {
            InboundLink::Committed(l) => {
                if !self.is_active() && !matches!(self.state, EntityState::Offering(_)) {
                    return None;
                }
                Some((Some(l.header.source.cell), AuthorityLink::Committed(*l)))
            }
            InboundLink::Resolve(r) => Some((None, AuthorityLink::Resolve(*r))),
            InboundLink::Offer(_) | InboundLink::Fresh | InboundLink::Decision(_) => None,
        }
    }
    /// The state a sweep action's `was` is compared with (rev 4.2 §3.9 item 7).
    pub fn reported(&self) -> ReportedState {
        match &self.state {
            EntityState::Active => ReportedState {
                kind: ReportedKind::Active,
                epoch: self.record.authority_epoch,
                attempt: 0,
            },
            EntityState::Arriving(a) => ReportedState {
                kind: ReportedKind::Arriving,
                epoch: self.record.authority_epoch,
                attempt: a.offer.header.attempt,
            },
            EntityState::Offering(of) => ReportedState {
                kind: ReportedKind::Offering,
                epoch: of.offer.header.epoch,
                attempt: of.offer.header.attempt,
            },
        }
    }
}

/// A read-only ghost.
#[derive(Debug, Clone, PartialEq)]
pub struct Ghost {
    /// The holder Cell.
    pub holder: CellId,
    /// Its epoch.
    pub epoch: AuthorityEpoch,
    /// Kinematic state.
    pub kin: vn_repl::Kinematics,
    /// Last refresh.
    pub updated: Tick,
}

#[derive(Debug, Clone)]
struct Subscriber {
    outbox: StreamOutbox,
    blocked: bool,
}

#[derive(Debug, Clone)]
struct Inflight {
    stamp: CheckpointStamp,
    sent: Tick,
    entities: BTreeMap<EntityId, AuthorityEpoch>,
    tombstones: BTreeSet<EntityId>,
    /// Entities in the batch as this Cell's own Offer copies (passed on before this checkpoint).
    copies: BTreeMap<EntityId, AuthorityEpoch>,
    /// Entities in the batch as ARRIVING records (no Commit yet, W6code-19): never acknowledged to a source.
    arriving: BTreeSet<EntityId>,
    /// Despawned entities written as their last record (deferred tombstone, rev 4.3 §9.2 item 11): their tombstone is
    /// pushed once this batch committed.
    deferred: BTreeSet<EntityId>,
}

#[derive(Debug, Clone, Default)]
struct Committed {
    entities: BTreeMap<EntityId, AuthorityEpoch>,
    tombstones: BTreeSet<EntityId>,
}

/// One hosted Cell.
#[derive(Debug, Clone)]
pub struct Cell {
    id: CellId,
    lease: LeaseEpoch,
    auth_space: AuthSpaceId,
    space: SpaceId,
    phase: CellPhase,
    entities: BTreeMap<EntityId, Hosted>,
    ghosts: BTreeMap<EntityId, Ghost>,
    view: AuthorityView,
    rtj: Rtj,
    tombstones: Vec<Tombstone>,
    subscribers: BTreeMap<Endpoint, Subscriber>,
    last_published: Tick,
    removed: Vec<EntityId>,
    /// Entities handed off by a committed transfer, with the tick of the Commit: published as removed after
    /// `departure_grace` (the target announces them first).
    departed: Vec<(EntityId, Tick)>,
    changes: Vec<AuthorityChanged>,
    last_checkpoint: Option<Tick>,
    inflight: Option<Inflight>,
    committed: Committed,
    /// Restored entities whose Offer-copy sources must be acknowledged after our first checkpoint holding them.
    pending_acks: BTreeMap<EntityId, Vec<CellId>>,
    /// Set when the store says this Cell is fenced (a zombie): the worker drops it.
    pub(crate) self_fenced: bool,
    /// A planned migration (`CellLeaseRevoke{Migration|Drain}`): no new writes or transfers; a final checkpoint,
    /// then the lease is surrendered and the cell manager re-grants the Cell elsewhere (T4code-12 rebalancing).
    draining: bool,
    /// The final checkpoint of a drain, once sent.
    drain_stamp: Option<CheckpointStamp>,
    /// The final checkpoint is durable: the worker surrenders the lease and drops the Cell.
    pub(crate) drained: bool,
    /// When the drain began (the settle phase waits for transfers in flight up to `drain_settle_max`).
    drain_started: Option<Tick>,
    /// The final checkpoint was written with every transfer settled (no OFFERING, no ARRIVING entity): the successor
    /// restores it at the same continuity (`ReleaseReason::Migrated`, ADR-0003 §D3 rev 4.2).
    pub(crate) drain_settled: bool,
    /// A planned-migration successor (`GrantMode::Migrate`) waiting for its predecessor's final checkpoint: when the
    /// `CheckpointRecover` was (re)sent.
    migrating_in: Option<Tick>,
    /// The next Offer attempt id of this lease (H6-1: from 1, +1 per signed Offer, reset with the lease).
    next_attempt: u32,
    /// Per source lease, the highest attempt id seen in an Offer or a Query (H6-1: an attempt not above it is
    /// refused and never accepted, so a refusal is final).
    seen_attempts: std::collections::HashMap<CellLeaseToken, u32>,
    /// Counters of the transfer machine (frames addressed to another lease, stale answers).
    pub(crate) counters: TransferCounters,
    /// The last sweep result applied and its acknowledgement (rev 4.3 §9.5: a repeated `seq` is acknowledged again,
    /// applied once).
    last_sweep: Option<(u32, Vec<LiveReport>)>,
    /// Despawned entities the committed checkpoint does not list yet: their last record rides in the next batch and
    /// the tombstone follows once it committed (deferred tombstone, rev 4.3 §9.2 item 11).
    deferred: BTreeMap<EntityId, CheckpointEntity>,
    /// A drain's final checkpoint skipped records (rev 4.3 §9.1 item 7): it is written again after the sweep result
    /// (or once `drain_settle_max` passed, then released as `Released`).
    drain_skipped: bool,
}

/// Transfer-machine counters of one Cell (ADR-0003 rev 4.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransferCounters {
    /// Frames addressed to another lease epoch of this Cell, dropped (H6-6, `bus.stale_addressed`).
    pub stale_addressed: u64,
    /// Answers for an attempt this Cell is not offering, dropped (H6-1, `repl.stale_answer`).
    pub stale_answers: u64,
    /// Commits verified (H6-2).
    pub commits: u64,
    /// Arrivals discarded after `Cancelled` (H6-2).
    pub cancelled: u64,
    /// Arrivals discarded by a sweep or the relay (rev 4.3 §9.3).
    pub discarded: u64,
    /// Sweep actions not applied because the state differed from `was` (nacked, rev 4.2 §3.9 item 7).
    pub sweep_nacks: u64,
    /// Records and copies the store skipped for a dead proof (rev 4.3 §9.1).
    pub skipped: u64,
    /// Target-side escalations (rev 4.2 §3.2 item 5).
    pub target_escalations: u64,
    /// Checkpoint writes the store refused because the lease was not open yet (rev 4.2 §2.3, H6-12b).
    pub store_recovering: u64,
}

fn v2(p: Vec3) -> Vec2 {
    Vec2::from_vec3(p)
}

/// Truncates to the bound (callers keep inputs below it: `max_entities_per_cell` ≤ the frame bounds).
fn bounded<T, const N: usize>(mut v: Vec<T>) -> BoundedVec<T, N> {
    v.truncate(N);
    BoundedVec::new(v).unwrap_or_default()
}

impl Cell {
    /// A new Cell.
    pub(crate) fn new(
        id: CellId,
        lease: LeaseEpoch,
        auth_space: AuthSpaceId,
        phase: CellPhase,
        cfg: &WorkerConfig,
        now: Tick,
    ) -> Self {
        let space = if (auth_space.get() >> 32) == 0 {
            SpaceId::BASE
        } else {
            SpaceId::new(auth_space.get()).unwrap_or(SpaceId::BASE)
        };
        Self {
            id,
            lease,
            auth_space,
            space,
            phase,
            entities: BTreeMap::new(),
            ghosts: BTreeMap::new(),
            view: AuthorityView::new(cfg.view),
            rtj: Rtj::new(),
            tombstones: Vec::new(),
            subscribers: BTreeMap::new(),
            last_published: now,
            removed: Vec::new(),
            departed: Vec::new(),
            changes: Vec::new(),
            last_checkpoint: None,
            inflight: None,
            committed: Committed::default(),
            pending_acks: BTreeMap::new(),
            self_fenced: false,
            draining: false,
            drain_stamp: None,
            drained: false,
            drain_started: None,
            drain_settled: false,
            migrating_in: None,
            next_attempt: 1,
            seen_attempts: std::collections::HashMap::new(),
            counters: TransferCounters::default(),
            last_sweep: None,
            deferred: BTreeMap::new(),
            drain_skipped: false,
        }
    }

    /// Starts a planned drain: the Cell stops applying owner updates, accepting Offers and starting handoffs,
    /// writes a final checkpoint and, once it is durable, is surrendered ([`Cell::drained`]).
    pub(crate) fn begin_drain(&mut self, now: Tick) {
        if !self.draining {
            tracing::info!(cell = %self.id, lease = %self.lease, "draining for migration");
            self.drain_started = Some(now);
        }
        self.draining = true;
    }

    /// A drain's final checkpoint no longer matches the Cell (its entity set changed): the next step writes another one
    /// and the surrender waits for that one (an acknowledgement of the old stamp no longer completes the drain).
    fn reopen_drain(&mut self) {
        if self.draining {
            self.drain_stamp = None;
            self.drained = false;
        }
    }

    /// True if no transfer of this Cell is in flight: no entity OFFERING (its source side) or ARRIVING (its target
    /// side). A drain writes its final checkpoint once settled, so the successor can restore it at the same
    /// continuity (ADR-0003 §D3 rev 4.2).
    fn transfers_settled(&self) -> bool {
        self.entities
            .values()
            .all(|h| matches!(h.state, EntityState::Active))
    }

    /// A planned-migration successor (`GrantMode::Migrate`): RECOVERING until the predecessor's final checkpoint
    /// arrives, then ACTIVE with that state as it is (no sweep).
    pub(crate) fn begin_migrating_in(&mut self, now: Tick) {
        self.migrating_in = Some(now);
    }

    /// True while a `GrantMode::Migrate` successor waits for its predecessor's final checkpoint.
    pub fn is_migrating_in(&self) -> bool {
        self.migrating_in.is_some()
    }

    /// Transfer-machine counters (ADR-0003 rev 4.2).
    pub fn transfer_counters(&self) -> TransferCounters {
        self.counters
    }

    /// True while a planned drain runs.
    pub fn is_draining(&self) -> bool {
        self.draining
    }

    /// The Cell id.
    pub fn id(&self) -> CellId {
        self.id
    }
    /// The lease token.
    pub fn token(&self) -> CellLeaseToken {
        CellLeaseToken {
            cell: self.id,
            lease_epoch: self.lease,
        }
    }
    /// The phase.
    pub fn phase(&self) -> CellPhase {
        self.phase
    }
    /// Hosted entities.
    pub fn entities(&self) -> &BTreeMap<EntityId, Hosted> {
        &self.entities
    }
    /// Ghosts.
    pub fn ghosts(&self) -> &BTreeMap<EntityId, Ghost> {
        &self.ghosts
    }
    /// The Cell's A3 view.
    pub fn view(&self) -> &AuthorityView {
        &self.view
    }
    /// The RTJ.
    pub fn rtj(&self) -> &Rtj {
        &self.rtj
    }

    fn send(&self, ctx: &mut TickCtx<'_>, to: Endpoint, body: Message) {
        ctx.out.push(Envelope {
            from: Endpoint::Cell(self.id),
            to,
            lease: Some(self.token()),
            body,
        });
    }

    fn repl_event(&self, ctx: &mut TickCtx<'_>, ev: ReplEvent) {
        emit(
            ctx.events,
            SecurityEvent {
                ty: ev.kind.as_type(),
                rule: ev.rule,
                tick: ctx.now,
                cell: Some(self.id),
                entity: Some(ev.entity),
                session: None,
                sender: ev.sender,
            },
        );
    }

    fn handle_verdict(&self, ctx: &mut TickCtx<'_>, v: Verdict) {
        if let Some(ev) = v.event {
            self.repl_event(ctx, ev);
        }
        if let Some(f) = v.fetch {
            self.send(ctx, Endpoint::CellManager, Message::Fetch(f));
        }
    }

    fn sender(&self, ctx: &mut TickCtx<'_>, env: &Envelope) -> Option<CellLeaseToken> {
        let tok = match (env.from, env.lease) {
            (Endpoint::Cell(c), Some(t)) if t.cell == c => t,
            _ => return None,
        };
        let current = vn_repl::AuthorityContext::current_lease(ctx.view, tok.cell);
        if current == Some(tok.lease_epoch) {
            Some(tok)
        } else {
            // W3code-8: only a lease the receiver's map has definitely superseded is a security event (the same rule
            // as `vn_repl::AuthorityView`'s `A3.lease`). The bus checked the token when the frame arrived; a Cell
            // released while the frame waited (planned migration: the map drops a released lease), or a lease this map
            // has not learned yet, is a race with a map delta: the frame is dropped, never reported.
            if current.is_some_and(|c| c > tok.lease_epoch)
                && let Some(e) = entity_of(&env.body)
            {
                self.repl_event(
                    ctx,
                    ReplEvent {
                        kind: vn_repl::ReplEventKind::StaleLease,
                        entity: e,
                        sender: Some(tok),
                        rule: "A3.lease",
                    },
                );
            }
            None
        }
    }

    /// A4 resume: the same holder is re-granted at a higher lease epoch with its state intact. Subscribers get a
    /// keyframe under the new lease; the next checkpoint is written under it (`CheckpointRecover` raised the floor).
    pub(crate) fn rebind_lease(&mut self, lease: LeaseEpoch) {
        if lease > self.lease {
            self.lease = lease;
            self.next_attempt = 1;
            self.inflight = None;
            self.last_sweep = None;
            for s in self.subscribers.values_mut() {
                s.outbox.request_resync();
            }
        }
    }

    // -----------------------------------------------------------------------------------------------------
    // Spawning and ownership (worker API)
    // -----------------------------------------------------------------------------------------------------

    pub(crate) fn spawn(&mut self, record: EntityRecord, cfg: &WorkerConfig, now: Tick) -> bool {
        if self.phase != CellPhase::Active
            || self.draining
            || self.entities.len() >= cfg.max_entities_per_cell
            || self.entities.contains_key(&record.id)
        {
            return false;
        }
        let id = record.id;
        let pos = record.kin.pos;
        self.view.record_local(
            id,
            VerifiedRecord {
                epoch: record.authority_epoch,
                holder: self.token(),
                position: Some(pos),
                position_tick: now,
                speed: 0.0,
                updated: now,
            },
        );
        let mover = MovementValidator::new(&cfg.movement, pos, now);
        self.entities.insert(
            id,
            Hosted::new(record, InboundLink::Fresh, Lineage::empty(), mover),
        );
        true
    }

    pub(crate) fn hosted_mut(&mut self, e: EntityId) -> Option<&mut Hosted> {
        self.entities.get_mut(&e)
    }

    pub(crate) fn despawn(&mut self, e: EntityId, now: Tick) -> bool {
        // An ARRIVING entity is never despawned: no script runs on it (rev 4.3 §9.2 item 11).
        if self.entities.get(&e).is_none_or(Hosted::is_arriving) {
            return false;
        }
        let Some(h) = self.entities.remove(&e) else {
            return false;
        };
        self.rtj.cancel(e);
        self.view.forget(e);
        self.removed.push(e);
        // W6code-1: the entity set changed after (or while) a drain's final checkpoint was written: write it again,
        // so the surrender never hands the successor an entity that was despawned here.
        self.reopen_drain();
        if self.committed.entities.contains_key(&e) || self.committed.tombstones.contains(&e) {
            self.tombstones.push(Tombstone {
                entity: e,
                authority_epoch: h.record.authority_epoch,
                tick: now,
            });
        } else {
            // Deferred tombstone (contracts C3, ADR-0008 §D4; rev 4.3 §9.2 item 11): the committed checkpoint does not
            // list e yet, so a tombstone would be refused; its last record rides in the next batch (an unsettled sweep
            // decision is settled by it) and the tombstone follows once that batch committed.
            self.deferred.insert(
                e,
                CheckpointEntity {
                    record: h.record,
                    inbound: h.inbound,
                    lineage: h.lineage,
                },
            );
        }
        true
    }

    // -----------------------------------------------------------------------------------------------------
    // Inbound
    // -----------------------------------------------------------------------------------------------------

    pub(crate) fn handle(&mut self, env: Envelope, ctx: &mut TickCtx<'_>) {
        match env.body {
            Message::Owner(u) => {
                if matches!(env.from, Endpoint::Gateway(_)) {
                    self.on_owner(u, ctx);
                }
            }
            Message::Subscribe => {
                if self.subscribers.len() < MAX_SUBSCRIBERS {
                    self.subscribers.entry(env.from).or_insert(Subscriber {
                        outbox: StreamOutbox::new(),
                        blocked: false,
                    });
                }
            }
            Message::Unsubscribe => {
                self.subscribers.remove(&env.from);
            }
            Message::ResyncRequest => {
                if let Some(s) = self.subscribers.get_mut(&env.from) {
                    s.outbox.request_resync();
                }
            }
            Message::LinkBlocked => {
                if let Some(s) = self.subscribers.get_mut(&env.from) {
                    s.blocked = true;
                }
            }
            Message::LinkWritable => {
                if let Some(s) = self.subscribers.get_mut(&env.from) {
                    s.blocked = false;
                }
            }
            Message::Offer(ref m) => {
                let Some(src) = self.sender(ctx, &env) else {
                    return;
                };
                let m = m.clone();
                self.on_offer(src, *m, ctx);
            }
            // H6-6: a transfer frame addressed to another lease of this Cell (a predecessor, or a successor this
            // Cell is not yet) is dropped silently and counted; a replacement never answers for its predecessor.
            Message::Accept { to, .. }
            | Message::Have { to, .. }
            | Message::Refused { to, .. }
            | Message::Query { to, .. }
            | Message::Commit { to, .. }
            | Message::Cancelled { to, .. }
                if !vn_repl::same_continuity(ctx.view.continuity(self.id), to, self.token()) =>
            {
                self.counters.stale_addressed = self.counters.stale_addressed.saturating_add(1);
                tracing::debug!(cell = %self.id, lease = %self.lease, to = ?to, entity = ?entity_of(&env.body), from = ?env.lease, "transfer frame addressed to another lease: dropped");
            }
            Message::Accept {
                entity,
                epoch,
                attempt,
                ..
            }
            | Message::Have {
                entity,
                epoch,
                attempt,
                ..
            } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.on_accept(src, entity, epoch, attempt, ctx);
                }
            }
            Message::Refused {
                entity,
                epoch,
                attempt,
                ..
            } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.on_refused(src, entity, epoch, attempt, ctx);
                }
            }
            Message::Query {
                entity,
                epoch,
                attempt,
                ..
            } => {
                if self.phase != CellPhase::Recovering
                    && let Some(src) = self.sender(ctx, &env)
                {
                    self.on_query(src, entity, epoch, attempt, ctx);
                }
            }
            Message::Commit {
                entity,
                epoch,
                attempt,
                commit,
                ..
            } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.on_commit(src, entity, epoch, attempt, commit, ctx);
                }
            }
            Message::Cancelled {
                entity,
                epoch,
                attempt,
                ..
            } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.on_cancelled(src, entity, epoch, attempt, ctx);
                }
            }
            Message::Forwarded { update, received } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.on_forwarded(src, update, received, ctx);
                }
            }
            Message::Ghost(ref g) => {
                if let Some(src) = self.sender(ctx, &env) {
                    let g = (**g).clone();
                    self.on_ghost(src, g, ctx);
                }
            }
            // TODO(M2): DamageIntent / AreaDamageIntent / ClaimQuery and CLAIMS validation count only from the
            // entity's current authority in the verified view (contracts A3, V5; ADR-0003 §D6, §D8 shots).
            Message::GhostDrop { entity } => {
                if let Some(src) = self.sender(ctx, &env)
                    && self
                        .ghosts
                        .get(&entity)
                        .is_some_and(|g| g.holder == src.cell)
                {
                    self.ghosts.remove(&entity);
                }
            }
            Message::ArrivalCheckpointed { entity, epoch } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.rtj
                        .target_checkpointed(entity, src.cell, epoch, ctx.now);
                }
            }
            Message::Record(rec) => {
                if env.from == Endpoint::CellManager {
                    let v = self.view.on_record(ctx.view, &rec, ctx.now);
                    tracing::debug!(cell = %self.id, lease = %self.lease, record = ?rec, outcome = ?v.outcome, "cm record");
                    if let Some(ev) = v.event {
                        self.repl_event(ctx, ev);
                    }
                }
            }
            Message::CheckpointWritten { stamp, skipped, .. } if env.from == Endpoint::Store => {
                self.on_checkpoint_written(stamp, &skipped, ctx);
            }
            Message::CheckpointRefused { stamp, reason, .. } if env.from == Endpoint::Store => {
                self.on_checkpoint_refused(stamp, reason, ctx);
            }
            Message::CheckpointRecovered {
                lease_epoch, batch, ..
            } if env.from == Endpoint::Store => {
                if lease_epoch == self.lease && self.migrating_in.is_some() {
                    self.restore_migrated(batch.map(|b| *b), ctx);
                } else if lease_epoch == self.lease
                    && let Some(b) = batch
                {
                    self.committed = Committed {
                        entities: b
                            .entities
                            .iter()
                            .map(|e| (e.record.id, e.record.authority_epoch))
                            .collect(),
                        tombstones: b.tombstones.iter().map(|t| t.entity).collect(),
                    };
                }
            }
            Message::Sweep { seq, actions, .. } if env.from == Endpoint::CellManager => {
                self.on_sweep(seq, actions, ctx);
            }
            Message::Relay {
                entity,
                epoch,
                attempt,
                verdict,
                ..
            } if env.from == Endpoint::CellManager => {
                self.on_relay(entity, epoch, attempt, verdict, ctx);
            }
            _ => {}
        }
    }

    fn on_owner(&mut self, u: OwnerUpdate, ctx: &mut TickCtx<'_>) {
        if self.phase != CellPhase::Active || self.draining || ctx.book.is_poisoned(u.entity) {
            return;
        }
        let state = self.entities.get(&u.entity).map(|h| h.state.clone());
        match state {
            Some(EntityState::Active) => self.apply_owner(u, ctx.now, ctx),
            Some(EntityState::Offering(of)) => {
                let target = of.offer.header.target.cell;
                let fwd = Message::Forwarded {
                    update: u,
                    received: ctx.now,
                };
                self.send(ctx, Endpoint::Cell(target), fwd);
                if let Some(h) = self.entities.get_mut(&u.entity)
                    && let EntityState::Offering(of) = &mut h.state
                    && of.buffer.len() < ctx.cfg.max_offer_buffer
                {
                    of.buffer.push_back((ctx.now, u));
                }
            }
            None => {
                // Stragglers after a handoff go to the new holder on the same ordered link.
                if let Some(f) = self.rtj.forward(u.entity).copied() {
                    let fwd = Message::Forwarded {
                        update: u,
                        received: ctx.now,
                    };
                    self.send(ctx, Endpoint::Cell(f.target), fwd);
                }
            }
            // An ARRIVING entity's owner updates still reach its source (the gateway follows the announcement, which
            // comes with the Commit); a direct one here is dropped.
            Some(EntityState::Arriving(_)) => {}
        }
    }

    fn on_forwarded(
        &mut self,
        src: CellLeaseToken,
        u: OwnerUpdate,
        received: Tick,
        ctx: &mut TickCtx<'_>,
    ) {
        let from_source = self.entities.get(&u.entity).is_some_and(|h| {
            (h.is_active() || h.is_arriving())
                && h.inbound
                    .offer_header()
                    .is_some_and(|o| vn_repl::serves(ctx.view, o.source, src))
        });
        if from_source && !self.draining && !ctx.book.is_poisoned(u.entity) {
            // Validate on the source's receive tick: the extra hop must not look like a slower client.
            self.apply_owner(u, received.min(ctx.now), ctx);
        }
    }

    /// Owner-update validation (ADR-0003 §D8; ADR-0002 §D9 "owner updates only for entities the session owns").
    fn apply_owner(&mut self, u: OwnerUpdate, recv: Tick, ctx: &mut TickCtx<'_>) {
        let cell = self.id;
        let Some(h) = self.entities.get_mut(&u.entity) else {
            return;
        };
        ctx.slot.begin_input(
            u.session,
            u.player,
            u.entity,
            input_digest(u.entity, &u.kin),
        );
        ctx.hook.on_owner_update(cell, &h.record, &u);
        let owned =
            h.record.owner == Some(u.session) && h.record.ownership_epoch == u.ownership_epoch;
        let newer = (u.owner_seq.wrapping_sub(h.record.owner_seq) as i16) > 0;
        if !owned || !newer {
            ctx.slot.end_step();
            return;
        }
        h.record.owner_seq = u.owner_seq;
        let gateway = Endpoint::Gateway(u.gateway);
        let token = CellLeaseToken {
            cell,
            lease_epoch: self.lease,
        };
        // Δt from the owner's send clock (owner_seq), bounded by server time: server lateness and batching are never
        // charged to the client (T4code-10, T4secu-2).
        match h
            .mover
            .validate_owner(&ctx.cfg.movement, u.kin.pos, u.kin.vel, recv, u.owner_seq)
        {
            Ok(_) => {
                h.record.kin = u.kin;
                h.record.kin_writer = Some(u.session);
                h.applied_seq = u.owner_seq;
            }
            Err(rule) => {
                h.mover.reanchor(ctx.now);
                // [INVENTED] reading of "failures": updates the client sent before it could see our Correction are
                // rejected but counted (and corrected) once per correction round trip (500 ms), so one glitch is not
                // five failures.
                let counted = h.last_failure.is_none_or(|t| {
                    ctx.now
                        .checked_since(t)
                        .is_some_and(|d| d >= FAILURE_EPISODE)
                });
                let action = if counted {
                    h.last_failure = Some(ctx.now);
                    h.ladder.record(ctx.now)
                } else {
                    LadderAction::Correct
                };
                emit(
                    ctx.events,
                    SecurityEvent {
                        ty: "val.move_reject",
                        rule: rule.as_rule(),
                        tick: ctx.now,
                        cell: Some(cell),
                        entity: Some(u.entity),
                        session: Some(u.session),
                        sender: None,
                    },
                );
                // The authoritative state: last accepted position, server-derived velocity (V8: v_d is the
                // server's truth; the client adopts it, so a drifted estimate re-converges instead of locking out).
                let mut kin = h.record.kin;
                kin.vel = h.mover.derived().velocity();
                let correction = Message::Correction {
                    session: u.session,
                    entity: u.entity,
                    ownership_epoch: h.record.ownership_epoch,
                    owner_seq: h.applied_seq,
                    kin,
                };
                // One Correction per episode: the client snaps back once (CONTROL is reliable); repeated snaps
                // would feed the server's velocity estimate duplicate positions.
                let mut msgs = if counted {
                    vec![correction]
                } else {
                    Vec::new()
                };
                match action {
                    LadderAction::Correct => {}
                    LadderAction::RevokeOwnership => {
                        h.record.ownership_epoch = h.record.ownership_epoch.wrapping_next();
                        h.record.owner = None;
                        h.revoked = Some(RevokedHold {
                            session: u.session,
                            gateway: Some(u.gateway),
                            since: ctx.now,
                        });
                        msgs.push(Message::OwnershipRevoke {
                            session: u.session,
                            entity: u.entity,
                            epoch: h.record.ownership_epoch,
                        });
                        emit(
                            ctx.events,
                            SecurityEvent {
                                ty: "val.ownership_revoked",
                                rule: rule.as_rule(),
                                tick: ctx.now,
                                cell: Some(cell),
                                entity: Some(u.entity),
                                session: Some(u.session),
                                sender: None,
                            },
                        );
                    }
                    LadderAction::Kick => {
                        // A kicked session is never re-granted here.
                        h.revoked = None;
                        h.record.ownership_epoch = h.record.ownership_epoch.wrapping_next();
                        h.record.owner = None;
                        msgs.push(Message::Kick {
                            session: u.session,
                            reason: rule.as_rule(),
                        });
                    }
                }
                for m in msgs {
                    ctx.out.push(Envelope {
                        from: Endpoint::Cell(cell),
                        to: gateway,
                        lease: Some(token),
                        body: m,
                    });
                }
            }
        }
        ctx.slot.end_step();
    }

    // --- transfer machine: target side (ADR-0003 rev 4.2: H6-1 attempts, H6-2 Commit/ARRIVING, H6-6 addressing) --

    /// Raises the highest attempt seen from source lease `src` (H6-1); returns the previous value.
    fn see_attempt(&mut self, src: CellLeaseToken, attempt: u32) -> u32 {
        const MAX_SOURCES: usize = 4096;
        if !self.seen_attempts.contains_key(&src) && self.seen_attempts.len() >= MAX_SOURCES {
            // Bounded: forget the leases the map no longer lists as current (their Offers fail the lease check), and
            // if every one is current, the oldest lease epoch.
            if let Some(old) = self
                .seen_attempts
                .keys()
                .min_by_key(|t| t.lease_epoch)
                .copied()
            {
                self.seen_attempts.remove(&old);
            }
        }
        let seen = self.seen_attempts.entry(src).or_insert(0);
        let before = *seen;
        *seen = (*seen).max(attempt);
        before
    }

    fn on_offer(&mut self, src: CellLeaseToken, m: OfferMsg, ctx: &mut TickCtx<'_>) {
        let e = m.offer.header.entity;
        let k = m.offer.header.epoch;
        let attempt = m.offer.header.attempt;
        let refuse = |cell: &Cell, ctx: &mut TickCtx<'_>, why: &'static str| {
            tracing::debug!(cell = %cell.id, entity = %e, attempt, from = %src.cell, why, phase = ?cell.phase, "offer refused");
            cell.send(
                ctx,
                Endpoint::Cell(src.cell),
                Message::Refused {
                    entity: e,
                    epoch: k,
                    attempt,
                    to: src,
                },
            );
        };
        // A duplicate of an Offer we already accepted (the same attempt): repeat the Accept.
        if let Some(h) = self.entities.get(&e)
            && h.inbound.names(&m.offer)
        {
            self.send(
                ctx,
                Endpoint::Cell(src.cell),
                Message::Accept {
                    entity: e,
                    epoch: h.record.authority_epoch,
                    attempt,
                    to: src,
                },
            );
            return;
        }
        // H6-1: an attempt not above the highest seen from this source lease is refused and never accepted, so a
        // `Refused` (also one sent as the answer to a Query) is final for that attempt.
        let seen = self.see_attempt(src, attempt);
        if attempt == 0 || attempt <= seen {
            refuse(self, ctx, "attempt");
            return;
        }
        if self.draining {
            // Nothing new arrives in a Cell that is being migrated (its final checkpoint is the sweep's input).
            refuse(self, ctx, "draining");
            return;
        }
        if m.record.id != e
            || m.record.authority_epoch != k
            || !m.record.kin.is_finite()
            || !m.v_d.is_finite()
        {
            self.repl_event(
                ctx,
                ReplEvent {
                    kind: vn_repl::ReplEventKind::PairViolation,
                    entity: e,
                    sender: Some(src),
                    rule: "A3.offer_state",
                },
            );
            refuse(self, ctx, "state");
            return;
        }
        if self.entities.contains_key(&e)
            || self.phase != CellPhase::Active
            || self.entities.len() >= ctx.cfg.max_entities_per_cell
        {
            refuse(self, ctx, "held_or_phase_or_full");
            return;
        }
        // H6-6: `check_offer` compares the Offer's target with this Cell's whole token (cell and lease epoch).
        match self
            .view
            .check_offer(ctx.view, src, &m.offer, self.token(), ctx.now)
        {
            Ok(()) => {}
            Err(OfferRefusal::NotVerified(fetch)) => {
                if let Some(f) = fetch {
                    self.send(ctx, Endpoint::CellManager, Message::Fetch(f));
                }
                refuse(self, ctx, "not_verified");
                return;
            }
            Err(OfferRefusal::Invalid(ev)) => {
                self.repl_event(ctx, ev);
                refuse(self, ctx, "invalid");
                return;
            }
            Err(OfferRefusal::Lease(_, ev)) => {
                if let Some(ev) = ev {
                    self.repl_event(ctx, ev);
                }
                refuse(self, ctx, "lease");
                return;
            }
        }
        // Admissibility: the entity crossed past H into this Cell's effective area.
        let speed = length(m.v_d);
        let h_m = ctx.cfg.ghost.hysteresis(f64::from(speed));
        let inside = ctx
            .view
            .map()
            .distance_to_cell(self.id, v2(m.record.kin.pos))
            .is_some_and(|d| d <= h_m);
        // TODO(M4): deferred admission at group edges (contracts L7, V4; ADR-0003 §D5).
        let Ok(next) = k.pair_successor() else {
            refuse(self, ctx, "epoch");
            return;
        };
        if !inside {
            refuse(self, ctx, "not_inside");
            return;
        }
        let window = m.window_points();
        let mut record = m.record;
        record.authority_epoch = next;
        let pos = record.kin.pos;
        let mut mover = MovementValidator::new_moving(
            &ctx.cfg.movement,
            pos,
            m.state_tick.min(ctx.now),
            m.v_d,
            &window,
        );
        if record.owner.is_some() {
            // The owner's send clock continues from the source's last accepted sequence (no re-anchor at handoff).
            mover.continue_clock(&ctx.cfg.movement, record.owner_seq);
        }
        let arrived_revoked = record
            .owner
            .is_none()
            .then(|| crate::meta::controller_of(&record))
            .flatten();
        let lineage = extend_lineage(&m.lineage, m.offer);
        self.rtj.arrived(m.offer, lineage.clone(), ctx.now);
        self.ghosts.remove(&e);
        let mut hosted = Hosted::new(record, InboundLink::Offer(m.offer), lineage, mover);
        // H6-2: provisional until the source's Commit. No announcement, no stream, no ghosts, no ticks, no onward
        // Offer; the verified view keeps naming the source until the Commit arrives.
        hosted.state = EntityState::Arriving(Arriving {
            offer: m.offer,
            since: ctx.now,
            last_accept: ctx.now,
            source_dead: false,
            escalated: false,
        });
        hosted.applied_seq = hosted.record.owner_seq;
        if let Some(session) = arrived_revoked {
            // An avatar whose ownership the source's ladder revoked: the hold continues here (its gateway is learnt
            // from the session's next update or from the stream).
            hosted.revoked = Some(RevokedHold {
                session,
                gateway: None,
                since: ctx.now,
            });
        }
        // The source already knows the new epoch.
        hosted.ghost_told.insert((src.cell, src.lease_epoch), next);
        self.entities.insert(e, hosted);
        self.send(
            ctx,
            Endpoint::Cell(src.cell),
            Message::Accept {
                entity: e,
                epoch: next,
                attempt,
                to: src,
            },
        );
        tracing::debug!(cell = %self.id, entity = %e, epoch = %next, from = %src.cell, attempt, "accepted handoff (arriving)");
    }

    /// The source's Commit for an ARRIVING attempt: verify it, go ACTIVE, announce (H6-2).
    fn on_commit(
        &mut self,
        src: CellLeaseToken,
        e: EntityId,
        k: AuthorityEpoch,
        attempt: u32,
        commit: Signature64,
        ctx: &mut TickCtx<'_>,
    ) {
        let Some(EntityState::Arriving(arr)) = self.entities.get(&e).map(|h| h.state.clone())
        else {
            // ACTIVE already (a repeated Commit), or not ours: nothing to do.
            return;
        };
        let header = arr.offer.header;
        if !vn_repl::serves(ctx.view, header.source, src)
            || header.epoch != k
            || header.attempt != attempt
        {
            self.counters.stale_answers = self.counters.stale_answers.saturating_add(1);
            return;
        }
        self.apply_commit(e, arr.offer, commit, Some(src), ctx);
    }

    /// Verifies the Commit of the ARRIVING attempt `offer` and makes the arrival ACTIVE with the committed link as
    /// its proof (H6-2), from the source's `Commit` frame or the cell manager's relay (rev 4.2 §3.9 item 3).
    fn apply_commit(
        &mut self,
        e: EntityId,
        offer: SignedOffer,
        commit: Signature64,
        sender: Option<CellLeaseToken>,
        ctx: &mut TickCtx<'_>,
    ) {
        let header = offer.header;
        let link = vn_repl::CommittedLink {
            header,
            signer: offer.signer,
            commit,
        };
        if !vn_repl::AuthorityContext::verify_commit(ctx.view, &link) {
            self.repl_event(
                ctx,
                ReplEvent {
                    kind: vn_repl::ReplEventKind::PairViolation,
                    entity: e,
                    sender,
                    rule: "A3.commit",
                },
            );
            return;
        }
        let token = self.token();
        let now = ctx.now;
        let src = header.source;
        let Some(h) = self.entities.get_mut(&e) else {
            return;
        };
        h.state = EntityState::Active;
        h.commit = Some(commit);
        // The per-entity Commit (rev 4.2 §2.3): the proof becomes the committed link, in checkpoints and reports.
        h.inbound = InboundLink::Committed(link);
        self.rtj.incoming_committed(e, commit);
        let epoch = h.record.authority_epoch;
        let pos = h.record.kin.pos;
        let speed = h.speed();
        self.counters.commits = self.counters.commits.saturating_add(1);
        self.view.record_local(
            e,
            VerifiedRecord {
                epoch,
                holder: token,
                position: Some(pos),
                position_tick: now,
                speed,
                updated: now,
            },
        );
        // ADR-0003 rev 4.2 §3.2 item 3: announce with the committed link (third parties accept nothing else).
        self.changes.push(AuthorityChanged {
            entity: e,
            epoch,
            holder: token,
            previous: Some(src.cell),
            position: pos,
            tick: now,
            link: AuthorityLink::Committed(link),
        });
        tracing::debug!(cell = %self.id, entity = %e, %epoch, attempt = header.attempt, "commit received: active");
    }

    /// `CellFenced` named the source lease of ARRIVING entities (ADR-0003 rev 4.3 §9.3 "no promotion"): that source can
    /// neither commit nor cancel any more, so each such arrival stops repeating its Accept and stops escalating, stays
    /// ARRIVING (unpublished, unticked) and is reported as `LiveState::Arriving` in this Cell's C4 answer. The sweep
    /// answers it with `Activate` (a Resolve) or `Discard`; nothing here makes it ACTIVE.
    pub(crate) fn source_fenced(&mut self, fenced: CellLeaseToken) {
        for (e, h) in &mut self.entities {
            if let EntityState::Arriving(a) = &mut h.state
                && a.offer.header.source.cell == fenced.cell
                && a.offer.header.source.lease_epoch <= fenced.lease_epoch
                && !a.source_dead
            {
                a.source_dead = true;
                tracing::info!(cell = %self.id, entity = %e, source = %fenced.cell, "arrival whose source was fenced: left ARRIVING for the sweep");
            }
        }
    }

    /// `Cancelled` for an ARRIVING attempt: the source kept the entity; discard it without a tombstone (H6-2).
    fn on_cancelled(
        &mut self,
        src: CellLeaseToken,
        e: EntityId,
        k: AuthorityEpoch,
        attempt: u32,
        ctx: &TickCtx<'_>,
    ) {
        let cancel = self.entities.get(&e).is_some_and(|h| {
            matches!(h.state, EntityState::Arriving(a)
                if vn_repl::serves(ctx.view, a.offer.header.source, src)
                    && a.offer.header.epoch == k
                    && a.offer.header.attempt == attempt)
        });
        if cancel {
            self.entities.remove(&e);
            self.rtj.forget_incoming(e);
            self.counters.cancelled = self.counters.cancelled.saturating_add(1);
            tracing::debug!(cell = %self.id, entity = %e, attempt, "arrival cancelled by its source");
        }
    }

    fn on_query(
        &mut self,
        src: CellLeaseToken,
        e: EntityId,
        k: AuthorityEpoch,
        attempt: u32,
        ctx: &mut TickCtx<'_>,
    ) {
        let view = ctx.view;
        let is_it = |o: &SignedOffer| {
            vn_repl::serves(view, o.header.source, src)
                && o.header.epoch == k
                && o.header.attempt == attempt
        };
        let accepted = self.rtj.incoming(e).is_some_and(|i| is_it(&i.offer))
            || self.entities.get(&e).is_some_and(|h| {
                h.inbound.offer_header().is_some_and(|o| {
                    vn_repl::serves(view, o.source, src) && o.epoch == k && o.attempt == attempt
                })
            });
        if !accepted {
            // H6-1: a Query for an attempt we never accepted raises the highest seen, so a delayed copy of that Offer
            // is refused too: the `Refused` sent now is final.
            self.see_attempt(src, attempt);
        }
        tracing::debug!(cell = %self.id, entity = %e, attempt, from = %src.cell, accepted, "query answered");
        match (accepted, k.pair_successor()) {
            (true, Ok(next)) => self.send(
                ctx,
                Endpoint::Cell(src.cell),
                Message::Have {
                    entity: e,
                    epoch: next,
                    attempt,
                    to: src,
                },
            ),
            _ => self.send(
                ctx,
                Endpoint::Cell(src.cell),
                Message::Refused {
                    entity: e,
                    epoch: k,
                    attempt,
                    to: src,
                },
            ),
        }
    }

    // --- transfer machine: source side ---------------------------------------------------------------------

    fn start_offer(&mut self, e: EntityId, target: CellId, ctx: &mut TickCtx<'_>) {
        let token = self.token();
        // H6-6: the Offer names the target's current lease from the map (no lease known, no Offer).
        let Some(target_lease) = vn_repl::AuthorityContext::current_lease(ctx.view, target) else {
            return;
        };
        let target = CellLeaseToken {
            cell: target,
            lease_epoch: target_lease,
        };
        let attempt = self.next_attempt;
        let Some(h) = self.entities.get_mut(&e) else {
            return;
        };
        // Rev 4.3 §9.1 item 5: no Offer for an entity whose proof has no Commit or is dead (every target would refuse
        // it); the entity waits for its Resolve.
        if h.inbound.is_uncommitted()
            || h.inbound
                .offer_header()
                .is_some_and(|o| vn_repl::is_dead(ctx.view, o.source))
        {
            return;
        }
        let header = OfferHeader {
            entity: e,
            epoch: h.record.authority_epoch,
            source: token,
            target,
            decision: None,
            attempt,
        };
        self.next_attempt = self.next_attempt.saturating_add(1);
        let offer = header.sign(ctx.signer);
        let msg = OfferMsg::new(
            offer,
            h.record.clone(),
            h.mover.derived().velocity(),
            h.mover.last_tick(),
            &h.mover.derived().history(),
            h.lineage.clone(),
        );
        h.state = EntityState::Offering(Offering {
            offer,
            since: ctx.now,
            last_query: None,
            escalated: false,
            buffer: VecDeque::new(),
        });
        let copy = h.record.clone();
        let inbound = h.inbound;
        let lineage = h.lineage.clone();
        self.rtj.offer(offer, copy, inbound, lineage, ctx.now);
        self.send(
            ctx,
            Endpoint::Cell(target.cell),
            Message::Offer(Box::new(msg)),
        );
        tracing::debug!(cell = %self.id, entity = %e, target = %target.cell, attempt, "offer");
    }

    fn on_accept(
        &mut self,
        src: CellLeaseToken,
        e: EntityId,
        epoch: AuthorityEpoch,
        attempt: u32,
        ctx: &mut TickCtx<'_>,
    ) {
        let offering = self.entities.get(&e).and_then(|h| match &h.state {
            EntityState::Offering(of) => Some(of.offer),
            _ => None,
        });
        match offering {
            // The outstanding attempt, from its target: commit (H6-2).
            Some(offer)
                if offer.header.attempt == attempt
                    && vn_repl::serves(ctx.view, offer.header.target, src) =>
            {
                if !epoch.is_pair_successor_of(offer.header.epoch) {
                    // A3: the source accepts only an acknowledgement for k + 1 (the right attempt, wrong epoch).
                    self.repl_event(
                        ctx,
                        ReplEvent {
                            kind: vn_repl::ReplEventKind::PairViolation,
                            entity: e,
                            sender: Some(src),
                            rule: "A3.accept",
                        },
                    );
                    return;
                }
                self.commit_offer(e, offer, epoch, src, ctx);
            }
            _ => {
                if let Some((offer, commit)) = self.rtj.commit_of(e, attempt)
                    && vn_repl::serves(ctx.view, offer.header.target, src)
                {
                    // A repeated Accept for an attempt we committed (the Commit was lost): send it again.
                    self.send_commit(ctx, &offer, commit);
                } else if self.entities.contains_key(&e) {
                    // We hold the entity and will never commit this attempt: the target discards its arrival.
                    tracing::debug!(cell = %self.id, entity = %e, attempt, target = %src.cell, "accept for an attempt not outstanding: cancelled");
                    self.send(
                        ctx,
                        Endpoint::Cell(src.cell),
                        Message::Cancelled {
                            entity: e,
                            epoch: AuthorityEpoch::new(epoch.get().saturating_sub(1)),
                            attempt,
                            to: src,
                        },
                    );
                } else {
                    self.counters.stale_answers = self.counters.stale_answers.saturating_add(1);
                }
            }
        }
    }

    /// The outstanding attempt `offer` was accepted (by its target's `Accept`/`Have`, or by the cell manager's relay):
    /// sign the Commit, hand the entity off, send the Commit (H6-2).
    fn commit_offer(
        &mut self,
        e: EntityId,
        offer: SignedOffer,
        epoch: AuthorityEpoch,
        target: CellLeaseToken,
        ctx: &mut TickCtx<'_>,
    ) {
        let src = target;
        let attempt = offer.header.attempt;
        let Some(h) = self.entities.get(&e) else {
            return;
        };
        let pos = h.record.kin.pos;
        let speed = h.speed();
        let link = offer.header.commit(ctx.signer);
        self.entities.remove(&e);
        // The target announces e only once it holds the Commit (H6-2), one hop after this: publishing the
        // removal now would make subscribers (the gateway mirror) drop e, and refuse its owner's input as
        // `D9.owner_only`, before the new holder's `AuthorityChanged` arrives. The removal is published after
        // `departure_grace`; meanwhile owner input still reaches this Cell, which forwards it to the target.
        self.departed.push((e, ctx.now));
        self.rtj.accepted(e, ctx.now, ctx.cfg.forwarding_ttl);
        self.rtj.committed(e, link.commit);
        self.view.record_local(
            e,
            VerifiedRecord {
                epoch,
                holder: src,
                position: Some(pos),
                position_tick: ctx.now,
                speed,
                updated: ctx.now,
            },
        );
        self.send_commit(ctx, &offer, link.commit);
        tracing::debug!(cell = %self.id, entity = %e, %epoch, attempt, target = %src.cell, "accept: committed, entity handed off");
    }

    fn send_commit(&self, ctx: &mut TickCtx<'_>, offer: &SignedOffer, commit: Signature64) {
        let h = offer.header;
        self.send(
            ctx,
            Endpoint::Cell(h.target.cell),
            Message::Commit {
                entity: h.entity,
                epoch: h.epoch,
                attempt: h.attempt,
                commit,
                to: h.target,
            },
        );
    }

    fn on_refused(
        &mut self,
        src: CellLeaseToken,
        e: EntityId,
        k: AuthorityEpoch,
        attempt: u32,
        ctx: &mut TickCtx<'_>,
    ) {
        let now = ctx.now;
        let window = ctx.cfg.offer_refuse_window;
        let Some(h) = self.entities.get_mut(&e) else {
            self.counters.stale_answers = self.counters.stale_answers.saturating_add(1);
            return;
        };
        let EntityState::Offering(of) = &h.state else {
            self.counters.stale_answers = self.counters.stale_answers.saturating_add(1);
            return;
        };
        // H6-1: only a refusal of exactly the outstanding attempt, from its target, within the refuse window.
        let fresh = now.checked_since(of.since).is_some_and(|d| d <= window);
        if !vn_repl::serves(ctx.view, of.offer.header.target, src)
            || of.offer.header.epoch != k
            || of.offer.header.attempt != attempt
            || !fresh
        {
            self.counters.stale_answers = self.counters.stale_answers.saturating_add(1);
            return;
        }
        tracing::debug!(cell = %self.id, entity = %e, attempt, target = %src.cell, "offer refused: active again");
        self.offer_ended(e, ctx);
    }

    /// The outstanding Offer of `e` ended without a Commit (Refused, or the relay's "the target does not know that
    /// attempt"): ACTIVE again at *k*, the buffered owner updates applied, the next attempt after `offer_retry_after`.
    fn offer_ended(&mut self, e: EntityId, ctx: &mut TickCtx<'_>) {
        let Some(h) = self.entities.get_mut(&e) else {
            return;
        };
        let EntityState::Offering(of) = &h.state else {
            return;
        };
        let buffered: Vec<(Tick, OwnerUpdate)> = of.buffer.iter().copied().collect();
        h.state = EntityState::Active;
        h.retry_after = Some(ctx.now.saturating_add(ctx.cfg.offer_retry_after));
        self.rtj.cancel(e);
        for (t, u) in buffered {
            self.apply_owner(u, t, ctx);
        }
    }

    /// The cell manager's relay answer for an escalated transfer (ADR-0003 rev 4.2 §3.9 item 3, rev 4.3 §9.4). Each
    /// verdict acts only on exactly that attempt in exactly the state it is about; anything else is dropped.
    fn on_relay(
        &mut self,
        e: EntityId,
        k: AuthorityEpoch,
        attempt: u32,
        verdict: RelayVerdict,
        ctx: &mut TickCtx<'_>,
    ) {
        let state = self.entities.get(&e).map(|h| h.state.clone());
        match (verdict, state) {
            // To the source: the target holds an arrival of this attempt: commit as on its Accept.
            (RelayVerdict::Have, Some(EntityState::Offering(of)))
                if of.offer.header.attempt == attempt && of.offer.header.epoch == k =>
            {
                if let Ok(next) = k.pair_successor() {
                    tracing::info!(cell = %self.id, entity = %e, attempt, "relay: the target holds the arrival; committing");
                    self.commit_offer(e, of.offer, next, of.offer.header.target, ctx);
                }
            }
            // To the source: the target does not know this attempt. N1-4: valid however old the Offer is (the 8 s
            // window is for the target's own frames only).
            (RelayVerdict::Refused, Some(EntityState::Offering(of)))
                if of.offer.header.attempt == attempt && of.offer.header.epoch == k =>
            {
                tracing::info!(cell = %self.id, entity = %e, attempt, "relay: the target does not know the attempt; active again");
                self.offer_ended(e, ctx);
            }
            // To the target: the source's Commit of this attempt.
            (RelayVerdict::Commit(commit), Some(EntityState::Arriving(a)))
                if a.offer.header.attempt == attempt && a.offer.header.epoch == k =>
            {
                tracing::info!(cell = %self.id, entity = %e, attempt, "relay: the source's Commit");
                self.apply_commit(e, a.offer, commit, None, ctx);
            }
            // To the target: the source never committed this attempt.
            (RelayVerdict::Discard, Some(EntityState::Arriving(a)))
                if a.offer.header.attempt == attempt && a.offer.header.epoch == k =>
            {
                tracing::info!(cell = %self.id, entity = %e, attempt, "relay: arrival discarded");
                self.discard_arrival(e);
            }
            _ => {
                self.counters.stale_answers = self.counters.stale_answers.saturating_add(1);
            }
        }
    }

    /// Removes an ARRIVING entity without a tombstone and forgets its incoming entry (relay or sweep `Discard`).
    fn discard_arrival(&mut self, e: EntityId) {
        if self.entities.get(&e).is_some_and(Hosted::is_arriving) {
            self.entities.remove(&e);
            self.rtj.forget_incoming(e);
            self.counters.discarded = self.counters.discarded.saturating_add(1);
        }
    }

    // --- ghosts ----------------------------------------------------------------------------------------------

    fn on_ghost(&mut self, src: CellLeaseToken, g: GhostMsg, ctx: &mut TickCtx<'_>) {
        if self.entities.contains_key(&g.entity) {
            // We hold it: a ghost from elsewhere is a stale or hostile message; the view decides on events.
            return;
        }
        if let Some(changed) = g.changed {
            let before = self.view.verified(g.entity).copied();
            let v = self
                .view
                .on_authority_changed(ctx.view, src, &changed, ctx.now);
            if let Some(ev) = &v.event {
                let decision = match &changed.link {
                    AuthorityLink::Resolve(r) => Some(r.body.decision),
                    AuthorityLink::Committed(_) => None,
                };
                tracing::debug!(cell = %self.id, lease = %self.lease, entity = %g.entity, from = ?src, rule = ev.rule, epoch = %changed.epoch, ?decision, ?before, "ghost announcement refused");
            }
            self.handle_verdict(ctx, v);
        }
        let v = self.view.on_ghost(
            ctx.view, src, g.entity, g.epoch, g.kin.pos, g.speed, g.tick, ctx.now,
        );
        let accepted = matches!(v.outcome, Outcome::Accepted | Outcome::Unchanged);
        self.handle_verdict(ctx, v);
        if accepted
            && self
                .view
                .verified(g.entity)
                .is_some_and(|r| r.holder == src)
            && (self.ghosts.contains_key(&g.entity) || self.ghosts.len() < MAX_GHOSTS)
        {
            self.ghosts.insert(
                g.entity,
                Ghost {
                    holder: src.cell,
                    epoch: g.epoch,
                    kin: g.kin,
                    updated: ctx.now,
                },
            );
        }
    }

    fn change_for(&self, e: EntityId, h: &Hosted, now: Tick) -> Option<AuthorityChanged> {
        let (previous, link) = h.authority_link()?;
        Some(AuthorityChanged {
            entity: e,
            epoch: h.record.authority_epoch,
            holder: self.token(),
            previous,
            position: h.record.kin.pos,
            tick: now,
            link,
        })
    }

    // --- sweep (A4) ------------------------------------------------------------------------------------------

    fn on_sweep(&mut self, seq: u32, actions: Vec<SweepAction>, ctx: &mut TickCtx<'_>) {
        let token = self.token();
        // Rev 4.3 §9.5 (N1-5): the cell manager re-sends a result until its acknowledgement arrives; a repeated `seq`
        // is acknowledged again with the same nacks and applies nothing twice; an older one is ignored.
        if let Some((last, nacks)) = &self.last_sweep {
            if seq == *last {
                let nacks = nacks.clone();
                self.send(
                    ctx,
                    Endpoint::CellManager,
                    Message::SweepAck {
                        cell: token,
                        seq,
                        nacks,
                    },
                );
                return;
            }
            if seq < *last {
                return;
            }
        }
        let mut nacks: Vec<LiveReport> = Vec::new();
        for a in actions {
            let e = a.entity();
            // Compare-and-set (rev 4.2 §3.9 item 7): applied only if the state is still the one reported.
            let now_state = self
                .entities
                .get(&e)
                .map_or(ReportedState::ABSENT, Hosted::reported);
            if now_state != a.was() {
                self.counters.sweep_nacks = self.counters.sweep_nacks.saturating_add(1);
                tracing::info!(cell = %self.id, lease = %self.lease, entity = %e, was = ?a.was(), now = ?now_state, "sweep action not applied (state changed): nack");
                nacks.extend(self.reports_of(e, None));
                continue;
            }
            match a {
                SweepAction::Activate {
                    record,
                    resolve,
                    ack_to,
                    was,
                } => {
                    let b = resolve.body;
                    let ok = b.entity == record.id
                        && b.winner == self.token()
                        && record.kin.is_finite()
                        && vn_repl::AuthorityContext::verify_cm(
                            ctx.view,
                            &b.digest(),
                            &resolve.signature,
                        );
                    if !ok {
                        self.repl_event(
                            ctx,
                            ReplEvent {
                                kind: vn_repl::ReplEventKind::ResolveFail,
                                entity: record.id,
                                sender: None,
                                rule: "A4.sweep",
                            },
                        );
                        continue;
                    }
                    self.activate(*record, resolve, was, ctx);
                    if !ack_to.is_empty() {
                        self.pending_acks.insert(e, ack_to.into_vec());
                    }
                }
                SweepAction::Drop {
                    entity,
                    upto,
                    cancel,
                    ..
                } => {
                    if self
                        .entities
                        .get(&entity)
                        .is_some_and(|h| h.record.authority_epoch <= upto)
                    {
                        // `cancel`: this Cell was OFFERING; its target may hold an arrival of that attempt.
                        if let Some(EntityState::Offering(of)) =
                            self.entities.get(&entity).map(|h| &h.state)
                            && cancel
                        {
                            let hd = of.offer.header;
                            self.send_cancelled(ctx, &hd);
                            self.rtj.cancel(entity);
                        }
                        self.entities.remove(&entity);
                        self.removed.push(entity);
                        tracing::info!(cell = %self.id, entity = %entity, %upto, "sweep: dropped (another Cell won)");
                    }
                    // Rev 4.3 §9.2 item 9: a Drop forgets the incoming entry (no `Passed` report from it later).
                    self.rtj.forget_incoming(entity);
                }
                SweepAction::Discard {
                    entity, attempt, ..
                } => {
                    if self.entities.get(&entity).is_some_and(|h| {
                        matches!(h.state, EntityState::Arriving(a) if a.offer.header.attempt == attempt)
                    }) {
                        tracing::info!(cell = %self.id, entity = %entity, attempt, "sweep: arrival discarded");
                        self.discard_arrival(entity);
                    }
                    self.rtj.forget_incoming(entity);
                }
                SweepAction::ReleaseCopy { entity, upto, .. } => {
                    let hosted_offering =
                        self.entities.get(&entity).is_some_and(|h| !h.is_active());
                    if !hosted_offering
                        && self
                            .rtj
                            .outgoing(entity)
                            .is_some_and(|o| o.offer.header.epoch <= upto)
                    {
                        self.rtj.cancel(entity);
                    }
                }
            }
        }
        self.last_sweep = Some((seq, nacks.clone()));
        self.send(
            ctx,
            Endpoint::CellManager,
            Message::SweepAck {
                cell: token,
                seq,
                nacks,
            },
        );
        // The entity set changed after (or while) the final checkpoint was written: write it again, so the surrender
        // never drops state the store does not have (a final batch that skipped records is written again now).
        self.reopen_drain();
        self.drain_skipped = false;
        self.phase = CellPhase::Active;
    }

    /// `Activate` under a verified Resolve (A4; rev 4.2 §3.9 item 7, rev 4.3 §9.3 item 2). With `was` = `Absent` (a
    /// fenced Cell's replacement) the Cell restores `record`; a live winner (ACTIVE on a dead proof, ARRIVING, or
    /// OFFERING) keeps the newer state it holds and only takes the Resolve as its proof, ending an outstanding Offer
    /// with `Cancelled`.
    fn activate(
        &mut self,
        record: EntityRecord,
        resolve: vn_repl::Resolve,
        was: ReportedState,
        ctx: &mut TickCtx<'_>,
    ) {
        let b = resolve.body;
        let e = record.id;
        let token = self.token();
        let mut cancel = None;
        let mut buffered = Vec::new();
        let pos = if let Some(h) = self
            .entities
            .get_mut(&e)
            .filter(|_| was.kind != ReportedKind::Absent)
        {
            match &h.state {
                EntityState::Offering(of) => {
                    cancel = Some(of.offer.header);
                    buffered = of.buffer.iter().copied().collect();
                }
                // The arrival never held its Commit: its incoming entry is no "passed on" evidence later.
                EntityState::Arriving(_) => self.rtj.forget_incoming(e),
                EntityState::Active => {}
            }
            h.state = EntityState::Active;
            h.record.authority_epoch = b.epoch;
            h.inbound = InboundLink::Resolve(resolve);
            h.lineage = Lineage::empty();
            h.commit = None;
            h.record.kin.pos
        } else {
            let mut record = record;
            record.authority_epoch = b.epoch;
            let pos = record.kin.pos;
            self.rtj.cancel(e);
            let mover = MovementValidator::new(&ctx.cfg.movement, pos, ctx.now);
            let mut hosted = Hosted::new(
                record,
                InboundLink::Resolve(resolve),
                Lineage::empty(),
                mover,
            );
            hosted.applied_seq = hosted.record.owner_seq;
            self.entities.insert(e, hosted);
            pos
        };
        if let Some(hd) = cancel {
            // An Activate that ends an outstanding Offer: its target discards an arrival of that attempt.
            self.send_cancelled(ctx, &hd);
            self.rtj.cancel(e);
        }
        self.view.record_local(
            e,
            VerifiedRecord {
                epoch: b.epoch,
                holder: token,
                position: Some(pos),
                position_tick: ctx.now,
                speed: 0.0,
                updated: ctx.now,
            },
        );
        self.changes.push(AuthorityChanged {
            entity: e,
            epoch: b.epoch,
            holder: token,
            previous: None,
            position: pos,
            tick: ctx.now,
            link: AuthorityLink::Resolve(resolve),
        });
        for (t, u) in buffered {
            self.apply_owner(u, t, ctx);
        }
        tracing::info!(cell = %self.id, lease = %self.lease, entity = %e, epoch = %b.epoch, decision = b.decision.0, was = ?was.kind, "recovered by Resolve");
    }

    /// `Cancelled` to the target of this Cell's Offer `hd` (the attempt will never be committed).
    fn send_cancelled(&self, ctx: &mut TickCtx<'_>, hd: &OfferHeader) {
        self.send(
            ctx,
            Endpoint::Cell(hd.target.cell),
            Message::Cancelled {
                entity: hd.entity,
                epoch: hd.epoch,
                attempt: hd.attempt,
                to: hd.target,
            },
        );
    }

    /// `GrantMode::Migrate` (ADR-0003 §D3 rev 4.2): the predecessor's final checkpoint, written with every transfer
    /// settled, is restored **as it is** at this lease of the same continuity: entities ACTIVE with their proofs and
    /// lineages, the Offer copies as accepted outgoing RTJ entries (with their Commits, so a repeated Accept addressed
    /// to the predecessor still gets the Commit again), incoming entries for Offer-proven arrivals (so their sources
    /// are acknowledged after our first checkpoint), tombstones. No sweep and no Resolve: links naming the
    /// predecessor's lease serve this one.
    fn restore_migrated(&mut self, batch: Option<CheckpointBatch>, ctx: &mut TickCtx<'_>) {
        let now = ctx.now;
        let token = self.token();
        if let Some(b) = batch {
            self.committed = Committed {
                entities: b
                    .entities
                    .iter()
                    .map(|e| (e.record.id, e.record.authority_epoch))
                    .collect(),
                tombstones: b.tombstones.iter().map(|t| t.entity).collect(),
            };
            self.tombstones = b.tombstones.iter().copied().collect();
            for e in b.entities.iter() {
                let id = e.record.id;
                if self.entities.len() >= ctx.cfg.max_entities_per_cell {
                    break;
                }
                let pos = e.record.kin.pos;
                let mover = MovementValidator::new(&ctx.cfg.movement, pos, now);
                let mut hosted = Hosted::new(e.record.clone(), e.inbound, e.lineage.clone(), mover);
                hosted.applied_seq = hosted.record.owner_seq;
                // The incoming entry (so the source is acknowledged after our first checkpoint): the inbound Offer is
                // the lineage's last element (a committed proof keeps no Offer signature of its own).
                if let Some(o) = e.lineage.last().filter(|o| e.inbound.names(o)) {
                    self.rtj.arrived(*o, e.lineage.clone(), now);
                    if let Some(l) = e.inbound.committed() {
                        self.rtj.incoming_committed(id, l.commit);
                    }
                }
                self.view.record_local(
                    id,
                    VerifiedRecord {
                        epoch: e.record.authority_epoch,
                        holder: token,
                        position: Some(pos),
                        position_tick: now,
                        speed: 0.0,
                        updated: now,
                    },
                );
                self.entities.insert(id, hosted);
            }
            for c in b.offer_copies.iter() {
                let e = c.offer.header.entity;
                if self.entities.contains_key(&e) {
                    continue;
                }
                self.rtj
                    .offer(c.offer, c.record.clone(), c.inbound, c.lineage.clone(), now);
                self.rtj.accepted(e, now, ctx.cfg.forwarding_ttl);
                // Only a Commit that verifies is kept (C6 does not check it yet: brief step 5).
                if let Some(commit) = c.commit {
                    let link = vn_repl::CommittedLink {
                        header: c.offer.header,
                        signer: c.offer.signer,
                        commit,
                    };
                    if vn_repl::AuthorityContext::verify_commit(ctx.view, &link) {
                        self.rtj.committed(e, commit);
                    }
                }
            }
        }
        self.migrating_in = None;
        self.phase = CellPhase::Active;
        // Our stream starts at this lease: subscribers resubscribe on the map change and get a keyframe.
        for s in self.subscribers.values_mut() {
            s.outbox.request_resync();
        }
        tracing::info!(cell = %self.id, lease = %self.lease, entities = self.entities.len(), "migrated in at the same continuity: final checkpoint restored as it is");
    }

    // --- checkpoints ---------------------------------------------------------------------------------------

    fn on_checkpoint_written(
        &mut self,
        stamp: CheckpointStamp,
        skipped: &[EntityId],
        ctx: &mut TickCtx<'_>,
    ) {
        let Some(mut f) = self.inflight.take_if(|f| f.stamp == stamp) else {
            return;
        };
        // Rev 4.3 §9.1 item 3: a record or copy the store skipped for a dead proof is not in the committed batch:
        // removed before anything else (no `ArrivalCheckpointed` to its source, not in `committed`, so a despawn
        // writes no tombstone the store would refuse); the next batch carries it again (under its Resolve by then).
        for e in skipped {
            f.entities.remove(e);
            f.copies.remove(e);
            f.arriving.remove(e);
            // A despawned entity whose last record was skipped: no tombstone (nothing of it is committed).
            if f.deferred.remove(e) {
                self.deferred.remove(e);
            }
        }
        if !skipped.is_empty() {
            self.counters.skipped = self
                .counters
                .skipped
                .saturating_add(u64::try_from(skipped.len()).unwrap_or(u64::MAX));
            tracing::info!(cell = %self.id, lease = %self.lease, skipped = ?skipped, "checkpoint committed without records whose proof is dead (C6 skip)");
        }
        if self.draining && self.drain_stamp == Some(stamp) {
            if skipped.is_empty() {
                self.drained = true;
            } else {
                // Rev 4.3 §9.1 item 7: a final batch with skips is not the final one: written again after the sweep
                // result, or released as `Released` (sweep path, never `Migrated`) once `drain_settle_max` passed.
                self.drain_settled = false;
                self.drain_skipped = true;
                self.drain_stamp = None;
            }
        }
        // Deferred tombstones: the despawned entity's last record is committed now; its tombstone follows.
        for e in std::mem::take(&mut f.deferred) {
            if let Some(d) = self.deferred.remove(&e) {
                self.tombstones.push(Tombstone {
                    entity: e,
                    authority_epoch: d.record.authority_epoch,
                    tick: ctx.now,
                });
            }
        }
        // The checkpoint "has e" as a record, or as our own Offer copy when e passed through before this checkpoint
        // (otherwise the upstream copy and our incoming entry would never be released).
        // W6code-19 (ADR-0003 rev 4.2 §3.2 items 1, 3): an entity written as ARRIVING (no Commit yet) is acknowledged
        // to nobody; the first committed checkpoint after its Commit does that.
        for (e, epoch) in f.entities.iter().filter(|(e, _)| !f.arriving.contains(e)) {
            if let Some(cells) = self.pending_acks.remove(e) {
                for c in cells {
                    self.send(
                        ctx,
                        Endpoint::Cell(c),
                        Message::ArrivalCheckpointed {
                            entity: *e,
                            epoch: *epoch,
                        },
                    );
                }
            }
        }
        for (e, epoch) in f
            .entities
            .iter()
            .filter(|(e, _)| !f.arriving.contains(e))
            .chain(f.copies.iter())
        {
            if let Some(src) = self.rtj.arrival_checkpointed(*e, *epoch) {
                self.send(
                    ctx,
                    Endpoint::Cell(src),
                    Message::ArrivalCheckpointed {
                        entity: *e,
                        epoch: *epoch,
                    },
                );
            }
        }
        self.committed = Committed {
            entities: f.entities,
            tombstones: f.tombstones,
        };
    }

    fn on_checkpoint_refused(
        &mut self,
        stamp: CheckpointStamp,
        reason: StoreRefusal,
        ctx: &mut TickCtx<'_>,
    ) {
        if self.inflight.as_ref().is_none_or(|f| f.stamp != stamp) {
            return;
        }
        self.inflight = None;
        if self.drain_stamp == Some(stamp) {
            // The final checkpoint was refused: write another one.
            self.drain_stamp = None;
        }
        match reason {
            StoreRefusal::Fenced => {
                // We are a zombie: a newer lease exists. Self-fence (ADR-0003 §D13 split-brain row).
                tracing::warn!(cell = %self.id, lease = %self.lease, "store fenced this Cell; self-fencing");
                self.self_fenced = true;
            }
            StoreRefusal::Stale => {}
            // H6-12b: the store opens this lease with the sweep result (`CheckpointOpen`); retried next interval.
            StoreRefusal::Recovering => {
                self.counters.store_recovering = self.counters.store_recovering.saturating_add(1);
            }
            StoreRefusal::Invalid(kind) => {
                emit(
                    ctx.events,
                    SecurityEvent {
                        ty: kind.as_type(),
                        rule: "C6",
                        tick: ctx.now,
                        cell: Some(self.id),
                        entity: None,
                        session: None,
                        sender: Some(self.token()),
                    },
                );
            }
        }
    }

    fn checkpoint(&mut self, ctx: &mut TickCtx<'_>) {
        let c = ctx.cfg.checkpoint_interval;
        let due = self
            .last_checkpoint
            .is_none_or(|t| ctx.now.checked_since(t).is_some_and(|d| d >= c));
        let retry_ok = self.inflight.as_ref().is_none_or(|f| {
            ctx.now
                .checked_since(f.sent)
                .is_some_and(|d| d >= ctx.cfg.checkpoint_retry)
        });
        // A drain writes its final checkpoint once every transfer in flight settled (the successor then continues at
        // the same continuity, ADR-0003 §D3 rev 4.2), or once `drain_settle_max` passed (then the release is an
        // ordinary one and the cell manager sweeps it); always after any checkpoint in flight was answered.
        let settled = self.transfers_settled();
        let settle_over = self.drain_started.is_none_or(|t| {
            ctx.now
                .checked_since(t)
                .is_some_and(|d| d >= ctx.cfg.drain_settle_max)
        });
        // A reopened drain (W6code-1) whose earlier batch is still unanswered writes once that batch is answered or
        // `checkpoint_retry` passed, never waiting on a lost answer for ever.
        let drain_due = self.draining
            && self.drain_stamp.is_none()
            && (self.inflight.is_none() || retry_ok)
            && (settled || settle_over)
            && (!self.drain_skipped || settle_over);
        // While draining, only the final checkpoint is written (a regular one would become the final one unsettled).
        let write = if self.draining {
            // ... or a retry of an unanswered final checkpoint.
            drain_due || (self.drain_stamp.is_some() && self.inflight.is_some() && retry_ok)
        } else {
            due && retry_ok
        };
        if self.phase != CellPhase::Active || !write {
            return;
        }
        let tomb_ttl = ctx.cfg.tombstone_ttl;
        let now = ctx.now;
        self.tombstones
            .retain(|t| now.checked_since(t.tick).is_none_or(|d| d < tomb_ttl));
        let committed = &self.committed;
        let tombstones: Vec<Tombstone> = self
            .tombstones
            .iter()
            .filter(|t| {
                committed.entities.contains_key(&t.entity)
                    || committed.tombstones.contains(&t.entity)
            })
            .copied()
            .collect();
        let entities: Vec<CheckpointEntity> = self
            .entities
            .values()
            .filter(|h| h.is_active() || h.is_arriving())
            .map(|h| CheckpointEntity {
                record: h.record.clone(),
                inbound: h.inbound,
                lineage: h.lineage.clone(),
            })
            // Deferred tombstones: a despawned entity's last record rides once more (rev 4.3 §9.2 item 11).
            .chain(
                self.deferred
                    .values()
                    .filter(|d| !self.entities.contains_key(&d.record.id))
                    .cloned(),
            )
            .collect();
        let copies: Vec<OfferCopy> = self.rtj.copies_for_batch(now, c);
        let batch = CheckpointBatch {
            cell: self.id,
            auth_space: self.auth_space,
            lease_epoch: self.lease,
            tick: now,
            writer: ctx.node,
            entities: bounded(entities),
            offer_copies: bounded(copies),
            tombstones: bounded(tombstones),
        };
        let inflight = Inflight {
            stamp: batch.stamp(),
            sent: now,
            entities: batch
                .entities
                .iter()
                .map(|e| (e.record.id, e.record.authority_epoch))
                .collect(),
            tombstones: batch.tombstones.iter().map(|t| t.entity).collect(),
            copies: batch
                .offer_copies
                .iter()
                .map(|c| (c.record.id, c.record.authority_epoch))
                .collect(),
            arriving: self
                .entities
                .iter()
                .filter(|(_, h)| h.is_arriving())
                .map(|(e, _)| *e)
                .collect(),
            deferred: self
                .deferred
                .keys()
                .filter(|e| batch.entities.iter().any(|x| x.record.id == **e))
                .copied()
                .collect(),
        };
        if self.draining {
            // The newest checkpoint of a drain is its final one (a retry replaces the stamp). A drain whose earlier
            // final batch skipped records is never `Migrated` (rev 4.3 §9.1 item 7).
            self.drain_stamp = Some(inflight.stamp);
            self.drain_settled = settled && !self.drain_skipped;
        }
        self.inflight = Some(inflight);
        self.last_checkpoint = Some(now);
        self.send(
            ctx,
            Endpoint::Store,
            Message::CheckpointWrite(Box::new(batch)),
        );
    }

    // -----------------------------------------------------------------------------------------------------
    // The tick
    // -----------------------------------------------------------------------------------------------------

    /// One 30 Hz step after the inbox was applied.
    pub(crate) fn step(&mut self, ctx: &mut TickCtx<'_>) {
        if let Some(sent) = self.migrating_in
            && ctx.now.checked_since(sent).is_some_and(|d| {
                d >= ctx
                    .cfg
                    .checkpoint_retry
                    .min(vn_types::TickSpan::from_secs(1))
            })
        {
            // A migrating-in successor keeps asking for its predecessor's final checkpoint until the store answers.
            self.migrating_in = Some(ctx.now);
            let (cell, lease_epoch) = (self.id, self.lease);
            ctx.out.push(Envelope {
                from: Endpoint::Cell(cell),
                to: Endpoint::Store,
                lease: None,
                body: Message::CheckpointRecover { cell, lease_epoch },
            });
        }
        if self.phase == CellPhase::Recovering {
            // RECOVERING: no writes, no publishing, no transfers (A4).
            return;
        }
        let now = ctx.now;
        // Entity processing (hooks; scripts from M2), with attribution. A draining Cell writes nothing.
        let cell = self.id;
        for (id, h) in self.entities.iter_mut() {
            if !h.is_active() || ctx.book.is_poisoned(*id) || self.draining {
                continue;
            }
            let writers = h.record.last_writers();
            ctx.slot
                .begin_entity(*id, &writers, input_digest(*id, &h.record.kin));
            ctx.hook.on_entity_tick(cell, &mut h.record, now);
            ctx.slot.end_step();
        }
        if !self.draining {
            self.regrant(ctx);
        }
        // Offer timeouts: Queries repeat every `offer_query_after` while OFFERING (H6-1), escalation after 1 s.
        let mut queries = Vec::new();
        let mut escalations = Vec::new();
        let mut target_escalations = Vec::new();
        let mut accepts = Vec::new();
        for h in self.entities.values_mut() {
            match &mut h.state {
                EntityState::Offering(of) => {
                    let age = now.checked_since(of.since).unwrap_or_default();
                    let due = of.last_query.map_or(age >= ctx.cfg.offer_query_after, |t| {
                        now.checked_since(t)
                            .is_some_and(|d| d >= ctx.cfg.offer_query_after)
                    });
                    if due {
                        of.last_query = Some(now);
                        queries.push(of.offer.header);
                    }
                    if age >= ctx.cfg.offer_escalate_after && !of.escalated {
                        of.escalated = true;
                        escalations.push(of.offer);
                    }
                    let keep = ctx.cfg.offer_buffer_max;
                    of.buffer
                        .retain(|(t, _)| now.checked_since(*t).is_none_or(|d| d < keep));
                }
                // H6-2: an ARRIVING target repeats its Accept until the Commit (or a Cancelled) arrives, and escalates
                // after `offer_escalate_after` (rev 4.2 §3.2 item 5; the cell manager relays, §3.9 item 3). Once its
                // source is fenced it does neither: the sweep answers it (rev 4.3 §9.3 item 1).
                EntityState::Arriving(arr) if !arr.source_dead => {
                    if now
                        .checked_since(arr.last_accept)
                        .is_some_and(|d| d >= ctx.cfg.accept_repeat)
                    {
                        arr.last_accept = now;
                        accepts.push((arr.offer.header, h.record.authority_epoch));
                    }
                    if !arr.escalated
                        && now
                            .checked_since(arr.since)
                            .is_some_and(|d| d >= ctx.cfg.offer_escalate_after)
                    {
                        arr.escalated = true;
                        target_escalations.push(arr.offer);
                    }
                }
                EntityState::Arriving(_) => {}
                EntityState::Active => {}
            }
        }
        for hd in queries {
            self.send(
                ctx,
                Endpoint::Cell(hd.target.cell),
                Message::Query {
                    entity: hd.entity,
                    epoch: hd.epoch,
                    attempt: hd.attempt,
                    to: hd.target,
                },
            );
        }
        for (hd, next) in accepts {
            self.send(
                ctx,
                Endpoint::Cell(hd.source.cell),
                Message::Accept {
                    entity: hd.entity,
                    epoch: next,
                    attempt: hd.attempt,
                    to: hd.source,
                },
            );
        }
        for offer in escalations {
            tracing::warn!(cell = %self.id, entity = %offer.header.entity, "offer unanswered for 1 s; escalating");
            self.send(
                ctx,
                Endpoint::CellManager,
                Message::Escalate {
                    offer,
                    side: EscalateSide::Source,
                },
            );
        }
        for offer in target_escalations {
            self.counters.target_escalations = self.counters.target_escalations.saturating_add(1);
            tracing::warn!(cell = %self.id, entity = %offer.header.entity, attempt = offer.header.attempt, "arrival without its Commit for 1 s; escalating");
            self.send(
                ctx,
                Endpoint::CellManager,
                Message::Escalate {
                    offer,
                    side: EscalateSide::Target,
                },
            );
        }
        // Handoffs.
        let map = ctx.view.map();
        let mut offers = Vec::new();
        for (id, h) in &self.entities {
            if !h.is_active() || self.draining || h.retry_after.is_some_and(|t| now < t) {
                continue;
            }
            let h_m = ctx.cfg.ghost.hysteresis(f64::from(h.speed()));
            if let Some(t) = handoff_target(map, self.space, self.id, v2(h.record.kin.pos), h_m)
                && map.lease(t).is_some()
            {
                offers.push((*id, t));
            }
        }
        for (e, t) in offers {
            self.start_offer(e, t, ctx);
        }
        // W3code-8: a draining Cell publishes nothing (its entities are frozen and its final checkpoint is what the
        // successor restores). Every frame it published precedes the final checkpoint write, so none can overtake
        // the surrender on its way to a neighbour that already applied the release.
        if !self.draining {
            self.publish_ghosts(ctx);
        }
        let ttl = ctx.cfg.ghost_ttl;
        self.ghosts
            .retain(|_, g| now.checked_since(g.updated).is_none_or(|d| d < ttl));
        let mut fetches = Vec::new();
        self.view.due_fetches(now, &mut fetches);
        for f in fetches {
            self.send(ctx, Endpoint::CellManager, Message::Fetch(f));
        }
        if !self.draining {
            self.publish_stream(ctx);
        }
        self.rtj.expire(now, ctx.cfg.rtj_retention);
        self.checkpoint(ctx);
    }

    /// Revocation is temporary (T4secu-2): ownership the movement ladder revoked is re-granted to the same session
    /// after [`REGRANT_AFTER`], at the next ownership epoch, with a Correction carrying the authoritative state the
    /// client resumes from (velocity zero: the entity stood still while held). Quarantined entities and entities
    /// another owner was given meanwhile are not re-granted.
    fn regrant(&mut self, ctx: &mut TickCtx<'_>) {
        let now = ctx.now;
        let token = self.token();
        let cell = self.id;
        let mut out = Vec::new();
        for (id, h) in self.entities.iter_mut() {
            let Some(r) = h.revoked else { continue };
            if h.record.owner.is_some() || ctx.book.is_poisoned(*id) {
                h.revoked = None;
                continue;
            }
            if !h.is_active() || now.checked_since(r.since).is_none_or(|d| d < REGRANT_AFTER) {
                continue;
            }
            h.revoked = None;
            h.record.kin.vel = Vec3::ZERO;
            h.record.ownership_epoch = h.record.ownership_epoch.wrapping_next();
            h.record.owner = Some(r.session);
            // The client resumes from the corrected state: the next update starts a fresh estimate there.
            h.mover.reanchor(now);
            h.last_failure = None;
            let epoch = h.record.ownership_epoch;
            tracing::info!(cell = %cell, entity = %id, session = %r.session, epoch = epoch.get(), "ownership re-granted after the ladder's hold");
            let Some(gw) = r.gateway else { continue };
            // The grant first: a client applies a Correction only for the epoch it holds.
            out.push((
                gw,
                Message::OwnershipGrant {
                    session: r.session,
                    entity: *id,
                    epoch,
                },
            ));
            out.push((
                gw,
                Message::Correction {
                    session: r.session,
                    entity: *id,
                    ownership_epoch: epoch,
                    owner_seq: h.applied_seq,
                    kin: h.record.kin,
                },
            ));
        }
        for (gw, body) in out {
            ctx.out.push(Envelope {
                from: Endpoint::Cell(cell),
                to: Endpoint::Gateway(gw),
                lease: Some(token),
                body,
            });
        }
    }

    fn publish_ghosts(&mut self, ctx: &mut TickCtx<'_>) {
        let now = ctx.now;
        let map = ctx.view.map();
        let mut targets = Vec::new();
        let mut sends: Vec<(CellId, GhostMsg)> = Vec::new();
        let mut drops: Vec<(CellId, EntityId)> = Vec::new();
        let ids: Vec<EntityId> = self.entities.keys().copied().collect();
        for id in ids {
            let Some(h) = self.entities.get(&id) else {
                continue;
            };
            if !h.is_active() {
                continue;
            }
            let speed = h.speed();
            let width = ctx.cfg.ghost.ghost_width(f64::from(speed));
            ghost_targets(
                map,
                self.space,
                self.id,
                v2(h.record.kin.pos),
                width,
                &mut targets,
            );
            targets.retain(|t| map.lease(*t).is_some());
            let change = self.change_for(id, h, now);
            let epoch = h.record.authority_epoch;
            let mut told = Vec::new();
            for t in &targets {
                let tok = map.lease(*t).map(|l| (*t, l.lease_epoch));
                let changed = if tok.is_some_and(|k| h.ghost_told.get(&k) == Some(&epoch)) {
                    None
                } else {
                    change
                };
                told.extend(tok);
                sends.push((
                    *t,
                    GhostMsg {
                        entity: id,
                        epoch,
                        kin: h.record.kin,
                        speed,
                        tick: now,
                        changed,
                    },
                ));
            }
            let new_set: BTreeSet<CellId> = targets.iter().copied().collect();
            for old in h.ghosted_to.difference(&new_set) {
                drops.push((*old, id));
            }
            if let Some(h) = self.entities.get_mut(&id) {
                for t in told {
                    h.ghost_told.insert(t, epoch);
                }
                // Bounded: an entry is forgotten once its neighbour's lease is no longer current (that lease's view is
                // gone; its successor is told again). A neighbour that leaves and re-enters the ghost set under the
                // same lease is not told twice: its view accepted the announcement already (a replayed Resolve
                // would be refused there).
                h.ghost_told
                    .retain(|(c, l), _| map.lease(*c).is_some_and(|x| x.lease_epoch == *l));
                h.ghosted_to = new_set;
            }
        }
        for (t, g) in sends {
            self.send(ctx, Endpoint::Cell(t), Message::Ghost(Box::new(g)));
        }
        for (t, e) in drops {
            self.send(ctx, Endpoint::Cell(t), Message::GhostDrop { entity: e });
        }
    }

    fn publish_stream(&mut self, ctx: &mut TickCtx<'_>) {
        let mut upserts = Vec::new();
        for (id, h) in self.entities.iter_mut() {
            if !h.is_active() {
                // OFFERING: observers extrapolate, then hold (ADR-0003 §D7).
                continue;
            }
            let Ok(q) = ctx.cfg.quant.quantize(&h.record.kin) else {
                continue;
            };
            let mask = h.published.map_or(u8::MAX, |p| q.diff_mask(&p));
            // The metadata rides along whenever the entity is new to the stream or a field changed (crate::meta).
            let meta = EntityMeta::of(&h.record);
            let meta_changed = mask == u8::MAX || h.published_meta.is_none_or(|(m, _)| m != meta);
            if mask == 0 && !meta_changed {
                continue;
            }
            h.published = Some(q);
            let components = if meta_changed {
                let version = h.published_meta.map_or(1, |(_, v)| v.wrapping_add(1));
                h.published_meta = Some((meta, version));
                bounded(vec![meta.to_component(version)])
            } else {
                BoundedVec::empty()
            };
            upserts.push(EntityUpdate {
                entity: *id,
                mask,
                kin: q,
                components,
            });
        }
        let grace = ctx.cfg.departure_grace;
        let now = ctx.now;
        let (due, wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.departed)
            .into_iter()
            .partition(|(_, t)| now.checked_since(*t).is_some_and(|d| d >= grace));
        self.departed = wait;
        self.removed.extend(
            due.into_iter()
                .map(|(e, _)| e)
                .filter(|e| !self.entities.contains_key(e)),
        );
        let delta = Arc::new(CellDelta {
            cell: self.id,
            lease_epoch: self.lease,
            tick: ctx.now,
            prev_tick: self.last_published,
            upserts: bounded(upserts),
            removed: bounded(std::mem::take(&mut self.removed)),
            authority: bounded(std::mem::take(&mut self.changes)),
        });
        self.last_published = ctx.now;
        let mut keyframe: Option<Arc<Keyframe>> = None;
        let mut out = Vec::new();
        for (ep, sub) in self.subscribers.iter_mut() {
            sub.outbox.push(delta.clone());
            if sub.blocked {
                continue;
            }
            while let Some(o) = sub.outbox.pop() {
                match o {
                    Outgoing::Delta(d) => out.push((*ep, Message::Delta(d))),
                    Outgoing::Resync => {
                        let k = keyframe.get_or_insert_with(|| {
                            Arc::new(Cell::keyframe_of(
                                self_parts(&self.entities, self.id, self.lease),
                                ctx,
                            ))
                        });
                        out.push((*ep, Message::Keyframe(k.clone())));
                    }
                }
            }
        }
        for (ep, m) in out {
            self.send(ctx, ep, m);
        }
    }

    /// Live reports for a fenced Cell (C4; ADR-0003 rev 4.2 §3.9 item 5): RTJ entries naming it, and every held entity
    /// (ARRIVING, ACTIVE, OFFERING) that its last batch names (`named`) or whose proof or lineage has a link with the
    /// fenced Cell (at the fenced lease or below) as source or target.
    pub(crate) fn live_reports(
        &self,
        fenced: CellId,
        fenced_lease: LeaseEpoch,
        named: &BTreeSet<EntityId>,
    ) -> Vec<LiveReport> {
        let names_fenced =
            |cell: CellId, lease: LeaseEpoch| cell == fenced && lease <= fenced_lease;
        let mut entities: BTreeSet<EntityId> = BTreeSet::new();
        // RTJ entries naming the fenced Cell, and RTJ entries of named entities (C4 plus the stale-batch case).
        for o in self.rtj.outgoing_all() {
            let e = o.offer.header.entity;
            if o.offer.header.target.cell == fenced || named.contains(&e) {
                entities.insert(e);
            }
        }
        // Incoming entries naming the fenced Cell: proof the entity left X, if it was committed (rev 4.3 §9.2 item 10).
        for i in self.rtj.incoming_all() {
            if i.offer.header.source.cell == fenced {
                entities.insert(i.offer.header.entity);
            }
        }
        for (e, h) in &self.entities {
            let proof_names = h
                .inbound
                .offer_header()
                .is_some_and(|o| names_fenced(o.source.cell, o.source.lease_epoch));
            let lineage_names = h.lineage.iter().any(|l| {
                names_fenced(l.header.source.cell, l.header.source.lease_epoch)
                    || names_fenced(l.header.target.cell, l.header.target.lease_epoch)
            });
            let offer_names = match &h.state {
                EntityState::Offering(of) => of.offer.header.target.cell == fenced,
                EntityState::Arriving(a) => a.offer.header.source.cell == fenced,
                EntityState::Active => false,
            };
            if named.contains(e) || proof_names || lineage_names || offer_names {
                entities.insert(*e);
            }
        }
        entities
            .into_iter()
            .flat_map(|e| self.reports_of(e, Some(fenced)))
            .collect()
    }

    /// Everything this Cell can report about `e` (C4 report and sweep nack): its held state, else its outgoing RTJ
    /// entry (an accepted copy), and — in a C4 answer for `passed_from` — an incoming entry from that fenced Cell whose
    /// Commit it held, as "passed on" once the entity left (C4; the cell manager refuses a `Passed` naming a live
    /// source).
    pub(crate) fn reports_of(&self, e: EntityId, passed_from: Option<CellId>) -> Vec<LiveReport> {
        let mut out = Vec::new();
        let report = |state| LiveReport {
            cell: self.id,
            entity: e,
            state,
        };
        let held = self.entities.get(&e);
        match held.map(|h| &h.state) {
            Some(EntityState::Active) => {
                if let Some(h) = held {
                    out.push(report(LiveState::Active {
                        epoch: h.record.authority_epoch,
                        inbound: h.inbound,
                        record: h.record.clone(),
                        lineage: h.lineage.clone(),
                    }));
                }
            }
            Some(EntityState::Arriving(a)) => {
                if let Some(h) = held {
                    out.push(report(LiveState::Arriving {
                        offer: a.offer,
                        record: h.record.clone(),
                        lineage: h.lineage.clone(),
                    }));
                }
            }
            Some(EntityState::Offering(of)) => {
                if let Some(h) = held {
                    out.push(report(LiveState::Offering {
                        offer: of.offer,
                        record: h.record.clone(),
                        inbound: h.inbound,
                        lineage: h.lineage.clone(),
                    }));
                }
            }
            None => {}
        }
        if let Some(o) = self.rtj.outgoing(e)
            && o.accepted.is_some()
            && !held.is_some_and(
                |h| matches!(&h.state, EntityState::Offering(of) if of.offer == o.offer),
            )
        {
            out.push(report(LiveState::AcceptedCopy(OfferCopy {
                offer: o.offer,
                record: o.copy.clone(),
                inbound: o.inbound,
                lineage: o.lineage.clone(),
                commit: o.commit,
            })));
        }
        if held.is_none()
            && let Some(i) = self.rtj.incoming(e)
            && passed_from == Some(i.offer.header.source.cell)
            && let Some(commit) = i.commit
        {
            out.push(report(LiveState::Passed {
                link: vn_repl::CommittedLink {
                    header: i.offer.header,
                    signer: i.offer.signer,
                    commit,
                },
                lineage: i.lineage.clone(),
            }));
        }
        out
    }
}
/// The parts of a Cell a keyframe needs (lets `publish_stream` build one while iterating subscribers).
struct Parts<'a> {
    entities: &'a BTreeMap<EntityId, Hosted>,
    id: CellId,
    lease: LeaseEpoch,
}

fn self_parts(entities: &BTreeMap<EntityId, Hosted>, id: CellId, lease: LeaseEpoch) -> Parts<'_> {
    Parts {
        entities,
        id,
        lease,
    }
}

impl Cell {
    fn keyframe_of(p: Parts<'_>, ctx: &TickCtx<'_>) -> Keyframe {
        let entries: Vec<KeyframeEntry> = p
            .entities
            .iter()
            // H6-2: an ARRIVING entity is not published (it is announced with its Commit).
            .filter(|(_, h)| !h.is_arriving())
            .filter_map(|(id, h)| {
                let kin = ctx.cfg.quant.quantize(&h.record.kin).ok()?;
                let (previous, link) = match h.authority_link() {
                    Some((p, l)) => (p, Some(l)),
                    None => (None, None),
                };
                let mut components: Vec<ComponentValue> = h
                    .record
                    .components
                    .iter()
                    .filter(|c| c.id != META_COMPONENT)
                    .cloned()
                    .collect();
                let version = h.published_meta.map_or(1, |(_, v)| v);
                components.push(EntityMeta::of(&h.record).to_component(version));
                Some(KeyframeEntry {
                    entity: *id,
                    epoch: h.record.authority_epoch,
                    previous,
                    link,
                    kin,
                    components: bounded(components),
                })
            })
            .collect();
        Keyframe {
            cell: p.id,
            lease_epoch: p.lease,
            tick: ctx.now,
            entries: bounded(entries),
        }
    }
}

fn entity_of(m: &Message) -> Option<EntityId> {
    match m {
        Message::Offer(o) => Some(o.offer.header.entity),
        Message::Accept { entity, .. }
        | Message::Have { entity, .. }
        | Message::Refused { entity, .. }
        | Message::Query { entity, .. }
        | Message::GhostDrop { entity }
        | Message::ArrivalCheckpointed { entity, .. } => Some(*entity),
        Message::Ghost(g) => Some(g.entity),
        Message::Forwarded { update, .. } => Some(update.entity),
        _ => None,
    }
}
