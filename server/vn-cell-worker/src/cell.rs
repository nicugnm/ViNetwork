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
    Outcome, Outgoing, QuantKin, ReplEvent, SignedOffer, StreamOutbox, Tombstone, Verdict,
    VerifiedRecord,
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
    Endpoint, Envelope, GhostMsg, Message, OfferMsg, OwnerUpdate, StoreRefusal, SweepAction,
};
use crate::quarantine::{AttributionSlot, QuarantineBook, input_digest};
use crate::rtj::Rtj;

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
}

/// An Offer in flight.
#[derive(Debug, Clone, PartialEq)]
pub struct Offering {
    /// The signed Offer.
    pub offer: SignedOffer,
    /// When it was made.
    pub since: Tick,
    /// `Query` sent.
    pub queried: bool,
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
    mover: MovementValidator,
    ladder: vn_repl::FailureLadder,
    published: Option<QuantKin>,
    /// The metadata last published on the stream and its change version (`crate::meta`).
    published_meta: Option<(EntityMeta, u32)>,
    ghost_told: BTreeMap<CellId, AuthorityEpoch>,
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
        Self {
            id,
            lease,
            auth_space,
            space: SpaceId::BASE,
            phase,
            entities: BTreeMap::new(),
            ghosts: BTreeMap::new(),
            view: AuthorityView::new(cfg.view),
            rtj: Rtj::new(),
            tombstones: Vec::new(),
            subscribers: BTreeMap::new(),
            last_published: now,
            removed: Vec::new(),
            changes: Vec::new(),
            last_checkpoint: None,
            inflight: None,
            committed: Committed::default(),
            pending_acks: BTreeMap::new(),
            self_fenced: false,
            draining: false,
            drain_stamp: None,
            drained: false,
        }
    }

    /// Starts a planned drain: the Cell stops applying owner updates, accepting Offers and starting handoffs,
    /// writes a final checkpoint and, once it is durable, is surrendered ([`Cell::drained`]).
    pub(crate) fn begin_drain(&mut self) {
        if !self.draining {
            tracing::info!(cell = %self.id, lease = %self.lease, "draining for migration");
        }
        self.draining = true;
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

    fn lease_current(&self, ctx: &TickCtx<'_>, tok: CellLeaseToken) -> bool {
        vn_repl::AuthorityContext::current_lease(ctx.view, tok.cell) == Some(tok.lease_epoch)
    }

    fn sender(&self, ctx: &mut TickCtx<'_>, env: &Envelope) -> Option<CellLeaseToken> {
        let tok = match (env.from, env.lease) {
            (Endpoint::Cell(c), Some(t)) if t.cell == c => t,
            _ => return None,
        };
        if self.lease_current(ctx, tok) {
            Some(tok)
        } else {
            if let Some(e) = entity_of(&env.body) {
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
            self.inflight = None;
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
        let Some(h) = self.entities.remove(&e) else {
            return false;
        };
        self.rtj.cancel(e);
        self.view.forget(e);
        self.removed.push(e);
        if self.committed.entities.contains_key(&e) || self.committed.tombstones.contains(&e) {
            self.tombstones.push(Tombstone {
                entity: e,
                authority_epoch: h.record.authority_epoch,
                tick: now,
            });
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
            Message::Accept { entity, epoch } | Message::Have { entity, epoch } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.on_accept(src, entity, epoch, ctx);
                }
            }
            Message::Refused { entity, epoch } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.on_refused(src, entity, epoch, ctx);
                }
            }
            Message::Query { entity, epoch } => {
                if let Some(src) = self.sender(ctx, &env) {
                    self.on_query(src, entity, epoch, ctx);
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
                    if let Some(ev) = v.event {
                        self.repl_event(ctx, ev);
                    }
                }
            }
            Message::CheckpointWritten { stamp, .. } if env.from == Endpoint::Store => {
                self.on_checkpoint_written(stamp, ctx);
            }
            Message::CheckpointRefused { stamp, reason, .. } if env.from == Endpoint::Store => {
                self.on_checkpoint_refused(stamp, reason, ctx);
            }
            Message::CheckpointRecovered {
                lease_epoch, batch, ..
            } if env.from == Endpoint::Store => {
                if lease_epoch == self.lease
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
            Message::Sweep { actions, .. } if env.from == Endpoint::CellManager => {
                self.on_sweep(actions, ctx);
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
                let target = of.offer.header.target;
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
            h.is_active() && matches!(&h.inbound, InboundLink::Offer(o) if o.header.source == src)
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

    // --- transfer machine: target side ---------------------------------------------------------------------

    fn on_offer(&mut self, src: CellLeaseToken, m: OfferMsg, ctx: &mut TickCtx<'_>) {
        let e = m.offer.header.entity;
        let k = m.offer.header.epoch;
        let refuse = |cell: &Cell, ctx: &mut TickCtx<'_>| {
            cell.send(
                ctx,
                Endpoint::Cell(src.cell),
                Message::Refused {
                    entity: e,
                    epoch: k,
                },
            );
        };
        if self.draining {
            // Nothing new arrives in a Cell that is being migrated (its final checkpoint is the sweep's input).
            refuse(self, ctx);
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
            refuse(self, ctx);
            return;
        }
        if let Some(h) = self.entities.get(&e) {
            // A duplicate of an Offer we already accepted: repeat the Accept.
            if matches!(&h.inbound, InboundLink::Offer(o) if *o == m.offer) {
                self.send(
                    ctx,
                    Endpoint::Cell(src.cell),
                    Message::Accept {
                        entity: e,
                        epoch: h.record.authority_epoch,
                    },
                );
            } else {
                refuse(self, ctx);
            }
            return;
        }
        if self.phase != CellPhase::Active || self.entities.len() >= ctx.cfg.max_entities_per_cell {
            refuse(self, ctx);
            return;
        }
        match self
            .view
            .check_offer(ctx.view, src, &m.offer, self.id, ctx.now)
        {
            Ok(()) => {}
            Err(OfferRefusal::NotVerified(fetch)) => {
                if let Some(f) = fetch {
                    self.send(ctx, Endpoint::CellManager, Message::Fetch(f));
                }
                refuse(self, ctx);
                return;
            }
            Err(OfferRefusal::Invalid(ev)) => {
                self.repl_event(ctx, ev);
                refuse(self, ctx);
                return;
            }
            Err(OfferRefusal::Lease(_, ev)) => {
                if let Some(ev) = ev {
                    self.repl_event(ctx, ev);
                }
                refuse(self, ctx);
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
            refuse(self, ctx);
            return;
        };
        if !inside {
            refuse(self, ctx);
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
        self.view.record_local(
            e,
            VerifiedRecord {
                epoch: next,
                holder: self.token(),
                position: Some(pos),
                position_tick: ctx.now,
                speed,
                updated: ctx.now,
            },
        );
        self.changes.push(AuthorityChanged {
            entity: e,
            epoch: next,
            holder: self.token(),
            previous: Some(src.cell),
            position: pos,
            tick: ctx.now,
            link: AuthorityLink::Offer(m.offer),
        });
        let lineage = extend_lineage(&m.lineage, m.offer);
        self.rtj.arrived(m.offer, lineage.clone(), ctx.now);
        self.ghosts.remove(&e);
        let mut hosted = Hosted::new(record, InboundLink::Offer(m.offer), lineage, mover);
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
        hosted.ghost_told.insert(src.cell, next);
        self.entities.insert(e, hosted);
        self.send(
            ctx,
            Endpoint::Cell(src.cell),
            Message::Accept {
                entity: e,
                epoch: next,
            },
        );
        tracing::debug!(cell = %self.id, entity = %e, epoch = %next, from = %src.cell, "accepted handoff");
    }

    fn on_query(
        &mut self,
        src: CellLeaseToken,
        e: EntityId,
        k: AuthorityEpoch,
        ctx: &mut TickCtx<'_>,
    ) {
        let accepted = self
            .rtj
            .incoming(e)
            .is_some_and(|i| i.offer.header.source.cell == src.cell && i.offer.header.epoch == k)
            || self.entities.get(&e).is_some_and(|h| {
                matches!(&h.inbound, InboundLink::Offer(o) if o.header.source.cell == src.cell && o.header.epoch == k)
            });
        match (accepted, k.pair_successor()) {
            (true, Ok(next)) => self.send(
                ctx,
                Endpoint::Cell(src.cell),
                Message::Have {
                    entity: e,
                    epoch: next,
                },
            ),
            _ => self.send(
                ctx,
                Endpoint::Cell(src.cell),
                Message::Refused {
                    entity: e,
                    epoch: k,
                },
            ),
        }
    }

    // --- transfer machine: source side ---------------------------------------------------------------------

    fn start_offer(&mut self, e: EntityId, target: CellId, ctx: &mut TickCtx<'_>) {
        let token = self.token();
        let Some(h) = self.entities.get_mut(&e) else {
            return;
        };
        let header = OfferHeader {
            entity: e,
            epoch: h.record.authority_epoch,
            source: token,
            target,
            decision: None,
        };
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
            queried: false,
            escalated: false,
            buffer: VecDeque::new(),
        });
        let copy = h.record.clone();
        let inbound = h.inbound;
        let lineage = h.lineage.clone();
        self.rtj.offer(offer, copy, inbound, lineage, ctx.now);
        self.send(ctx, Endpoint::Cell(target), Message::Offer(Box::new(msg)));
        tracing::debug!(cell = %self.id, entity = %e, %target, "offer");
    }

    fn on_accept(
        &mut self,
        src: CellLeaseToken,
        e: EntityId,
        epoch: AuthorityEpoch,
        ctx: &mut TickCtx<'_>,
    ) {
        let Some(h) = self.entities.get(&e) else {
            return;
        };
        let EntityState::Offering(of) = &h.state else {
            return;
        };
        if of.offer.header.target != src.cell || !epoch.is_pair_successor_of(of.offer.header.epoch)
        {
            // A3: the source accepts only an acknowledgement for k + 1 from its target.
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
        let pos = h.record.kin.pos;
        let speed = h.speed();
        self.entities.remove(&e);
        self.removed.push(e);
        self.rtj.accepted(e, ctx.now, ctx.cfg.forwarding_ttl);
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
    }

    fn on_refused(
        &mut self,
        src: CellLeaseToken,
        e: EntityId,
        k: AuthorityEpoch,
        ctx: &mut TickCtx<'_>,
    ) {
        let Some(h) = self.entities.get_mut(&e) else {
            return;
        };
        let EntityState::Offering(of) = &h.state else {
            return;
        };
        if of.offer.header.target != src.cell || of.offer.header.epoch != k {
            return;
        }
        let buffered: Vec<(Tick, OwnerUpdate)> = of.buffer.iter().copied().collect();
        h.state = EntityState::Active;
        h.retry_after = Some(ctx.now.saturating_add(ctx.cfg.offer_retry_after));
        self.rtj.cancel(e);
        for (t, u) in buffered {
            self.apply_owner(u, t, ctx);
        }
    }

    // --- ghosts ----------------------------------------------------------------------------------------------

    fn on_ghost(&mut self, src: CellLeaseToken, g: GhostMsg, ctx: &mut TickCtx<'_>) {
        if self.entities.contains_key(&g.entity) {
            // We hold it: a ghost from elsewhere is a stale or hostile message; the view decides on events.
            return;
        }
        if let Some(changed) = g.changed {
            let v = self
                .view
                .on_authority_changed(ctx.view, src, &changed, ctx.now);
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
        let (previous, link) = match &h.inbound {
            InboundLink::Fresh => return None,
            InboundLink::Offer(o) => (Some(o.header.source.cell), AuthorityLink::Offer(*o)),
            InboundLink::Decision(d) => (None, AuthorityLink::Decision(*d)),
            InboundLink::Resolve(r) => (None, AuthorityLink::Resolve(*r)),
        };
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

    fn on_sweep(&mut self, actions: Vec<SweepAction>, ctx: &mut TickCtx<'_>) {
        for a in actions {
            match a {
                SweepAction::Activate {
                    record,
                    resolve,
                    ack_to,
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
                    let e = record.id;
                    let mut record = *record;
                    record.authority_epoch = b.epoch;
                    let pos = record.kin.pos;
                    self.rtj.cancel(e);
                    let mover = MovementValidator::new(&ctx.cfg.movement, pos, ctx.now);
                    let hosted = Hosted::new(
                        record,
                        InboundLink::Resolve(resolve),
                        Lineage::empty(),
                        mover,
                    );
                    self.view.record_local(
                        e,
                        VerifiedRecord {
                            epoch: b.epoch,
                            holder: self.token(),
                            position: Some(pos),
                            position_tick: ctx.now,
                            speed: 0.0,
                            updated: ctx.now,
                        },
                    );
                    self.changes.push(AuthorityChanged {
                        entity: e,
                        epoch: b.epoch,
                        holder: self.token(),
                        previous: None,
                        position: pos,
                        tick: ctx.now,
                        link: AuthorityLink::Resolve(resolve),
                    });
                    self.entities.insert(e, hosted);
                    if !ack_to.is_empty() {
                        self.pending_acks.insert(e, ack_to.into_vec());
                    }
                    tracing::info!(cell = %self.id, entity = %e, epoch = %b.epoch, "recovered by Resolve");
                }
                SweepAction::Drop { entity, upto } => {
                    if self
                        .entities
                        .get(&entity)
                        .is_some_and(|h| h.record.authority_epoch <= upto)
                    {
                        self.entities.remove(&entity);
                        self.removed.push(entity);
                    }
                }
                SweepAction::ReleaseCopy { entity, upto } => {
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
        self.phase = CellPhase::Active;
    }

    // --- checkpoints ---------------------------------------------------------------------------------------

    fn on_checkpoint_written(&mut self, stamp: CheckpointStamp, ctx: &mut TickCtx<'_>) {
        let Some(f) = self.inflight.take_if(|f| f.stamp == stamp) else {
            return;
        };
        if self.draining && self.drain_stamp == Some(stamp) {
            self.drained = true;
        }
        // The checkpoint "has e" as a record, or as our own Offer copy when e passed through before this checkpoint
        // (otherwise the upstream copy and our incoming entry would never be released).
        for (e, epoch) in &f.entities {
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
        for (e, epoch) in f.entities.iter().chain(f.copies.iter()) {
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
        // A drain writes its final checkpoint at once (after any checkpoint in flight was answered).
        let drain_due = self.draining && self.drain_stamp.is_none() && self.inflight.is_none();
        if self.phase != CellPhase::Active || !((due && retry_ok) || drain_due) {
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
            .filter(|h| h.is_active())
            .map(|h| CheckpointEntity {
                record: h.record.clone(),
                inbound: h.inbound,
                lineage: h.lineage.clone(),
            })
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
        };
        if self.draining {
            // The newest checkpoint of a drain is its final one (a retry replaces the stamp).
            self.drain_stamp = Some(inflight.stamp);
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
        // Offer timeouts.
        let mut queries = Vec::new();
        let mut escalations = Vec::new();
        for (id, h) in self.entities.iter_mut() {
            if let EntityState::Offering(of) = &mut h.state {
                let age = now.checked_since(of.since).unwrap_or_default();
                if age >= ctx.cfg.offer_query_after && !of.queried {
                    of.queried = true;
                    queries.push((*id, of.offer.header.target, of.offer.header.epoch));
                }
                if age >= ctx.cfg.offer_escalate_after && !of.escalated {
                    of.escalated = true;
                    escalations.push(of.offer);
                }
                let keep = ctx.cfg.offer_buffer_max;
                of.buffer
                    .retain(|(t, _)| now.checked_since(*t).is_none_or(|d| d < keep));
            }
        }
        for (e, target, k) in queries {
            self.send(
                ctx,
                Endpoint::Cell(target),
                Message::Query {
                    entity: e,
                    epoch: k,
                },
            );
        }
        for offer in escalations {
            tracing::warn!(cell = %self.id, entity = %offer.header.entity, "offer unanswered for 1 s; escalating");
            self.send(ctx, Endpoint::CellManager, Message::Escalate { offer });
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
        self.publish_ghosts(ctx);
        let ttl = ctx.cfg.ghost_ttl;
        self.ghosts
            .retain(|_, g| now.checked_since(g.updated).is_none_or(|d| d < ttl));
        let mut fetches = Vec::new();
        self.view.due_fetches(now, &mut fetches);
        for f in fetches {
            self.send(ctx, Endpoint::CellManager, Message::Fetch(f));
        }
        self.publish_stream(ctx);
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
                let changed = if h.ghost_told.get(t) == Some(&epoch) {
                    None
                } else {
                    change
                };
                told.push(*t);
                sends.push((
                    *t,
                    GhostMsg {
                        entity: id,
                        epoch,
                        kin: h.record.kin,
                        speed,
                        tick: now,
                        changed,
                        to: *t,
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

    /// Live reports for a fenced Cell (C4): RTJ entries naming it, and live holdings of `named` entities.
    pub(crate) fn live_reports(
        &self,
        fenced: CellId,
        named: &BTreeSet<EntityId>,
    ) -> Vec<LiveReport> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        // RTJ entries naming the fenced Cell, and RTJ entries of named entities (C4 plus the stale-batch case).
        for o in self.rtj.outgoing_all() {
            let e = o.offer.header.entity;
            if o.offer.header.target != fenced && !named.contains(&e) {
                continue;
            }
            let offering = self.entities.get(&e).is_some_and(
                |h| matches!(&h.state, EntityState::Offering(of) if of.offer == o.offer),
            );
            let state = if offering {
                LiveState::Offering {
                    offer: o.offer,
                    record: o.copy.clone(),
                    inbound: o.inbound,
                    lineage: o.lineage.clone(),
                }
            } else if o.accepted.is_some() {
                LiveState::AcceptedCopy(OfferCopy {
                    offer: o.offer,
                    record: o.copy.clone(),
                    inbound: o.inbound,
                    lineage: o.lineage.clone(),
                })
            } else {
                continue;
            };
            if offering {
                seen.insert(e);
            }
            out.push(LiveReport {
                cell: self.id,
                entity: e,
                state,
            });
        }
        // Incoming entries naming the fenced Cell for entities passed on since: proof the entity left X (C4).
        for i in self.rtj.incoming_all() {
            let e = i.offer.header.entity;
            if i.offer.header.source.cell == fenced && !self.entities.contains_key(&e) {
                out.push(LiveReport {
                    cell: self.id,
                    entity: e,
                    state: LiveState::Passed {
                        offer: i.offer,
                        lineage: i.lineage.clone(),
                    },
                });
            }
        }
        for (e, h) in &self.entities {
            if seen.contains(e) {
                continue;
            }
            let from_fenced =
                matches!(&h.inbound, InboundLink::Offer(o) if o.header.source.cell == fenced);
            if !(from_fenced || named.contains(e)) {
                continue;
            }
            let state = match &h.state {
                EntityState::Active => LiveState::Active {
                    epoch: h.record.authority_epoch,
                    inbound: h.inbound,
                    record: h.record.clone(),
                    lineage: h.lineage.clone(),
                },
                EntityState::Offering(of) => LiveState::Offering {
                    offer: of.offer,
                    record: h.record.clone(),
                    inbound: h.inbound,
                    lineage: h.lineage.clone(),
                },
            };
            out.push(LiveReport {
                cell: self.id,
                entity: *e,
                state,
            });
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
            .filter_map(|(id, h)| {
                let kin = ctx.cfg.quant.quantize(&h.record.kin).ok()?;
                let (previous, link) = match &h.inbound {
                    InboundLink::Fresh => (None, None),
                    InboundLink::Offer(o) => {
                        (Some(o.header.source.cell), Some(AuthorityLink::Offer(*o)))
                    }
                    InboundLink::Decision(d) => (None, Some(AuthorityLink::Decision(*d))),
                    InboundLink::Resolve(r) => (None, Some(AuthorityLink::Resolve(*r))),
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
