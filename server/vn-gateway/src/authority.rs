// SPDX-License-Identifier: MIT OR Apache-2.0
//! The gateway's verified authority view: where to route each entity's inputs (contracts rev 3 §3.4 A2, A3 as
//! revised in r4.1; ADR-0002 rev 4 §D9 receiver table and gap rule; ADR-0003 rev 4 §D7).
//!
//! A gateway is a **third party** in A3. It accepts `AuthorityChanged{entity, epoch, holder, previous, link}` without
//! a fetch only if the sender's `(cell, lease_epoch)` is current, `holder` = sender, `epoch` = last_known + 1,
//! `previous` = the last known holder, **and both** (i) the claimed position is inside the sender's lease bounds
//! dilated by H and reachable from the last verified position (≤ v_max × elapsed × 1.1 + H), **and** (ii) the
//! decision link verifies: the previous holder's signed Offer digest naming the sender, or — for discontinuous
//! moves, where (i) checks bounds only — a cell-manager decision id from its signed decision stream. A carried
//! `Resolve` is accepted per its own rule. Everything else is a **gap**: the view keeps the last verified record,
//! treats the entity as unknown and fetches a signed `AuthorityRecord` from the cell manager, accepted only as the
//! answer to its own fetch with the holder's lease epoch current. "Highest epoch wins" is never a rule.
//!
//! Security events only for invalid links, failed Resolves and claims a record refutes; gaps and fetches never
//! raise one (A3).
//!
//! Local shim: the message types mirror `vn-bus::msg::authority` (in progress on 2026-11-29) field for field, and
//! [`Ed25519Verifier`] mirrors its signing inputs, so the edge child can map one onto the other. NEEDS: `vn-repl`
//! (FZ-7 owner) to export the receiver-side A3 view so gateways and Cells share one implementation.
//!
//! Gateway-specific choices (`[INVENTED]`, for network-architect to confirm):
//! - gaps are fetched **eagerly only for routing-relevant entities** (session player entities, entities owned by a
//!   session here); other entities stay unknown until they become relevant, so a newly subscribed Cell's keyframe
//!   costs no fetch storm. Display mirroring is bounded separately (`mirror`).
//! - a sender lease newer than the map is treated as a gap instead of waiting ≤1 s for the map delta.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, EntityId, EntityIdBlock, EpochRelation, LeaseEpoch,
    NodeId, Tick, Vec3,
};

use crate::bucket::{Rate, TokenBucket};
use crate::partition::{LeaseCheck, PartitionView};
use crate::types::dist_xy;

/// A cell-manager decision id (signed decision stream: PlaceDecision, teleport epochs, Resolves).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DecisionId(pub u64);

/// The previous holder's signed Offer as a decision link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferLink {
    /// The source's lease epoch when it offered.
    pub source_lease_epoch: LeaseEpoch,
    /// The decision the Offer executed, if any.
    pub decision: Option<DecisionId>,
    /// The source's Ed25519 signature over the Offer digest.
    pub sig: [u8; 64],
}

/// A cell-manager `Resolve` carried with the winner's next `AuthorityChanged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolveClaim {
    /// Entity.
    pub entity: EntityId,
    /// Resolved epoch (max verified + 2).
    pub epoch: AuthorityEpoch,
    /// Winning Cell.
    pub winner: CellId,
    /// Its lease epoch.
    pub winner_lease_epoch: LeaseEpoch,
    /// Decision id (unseen before).
    pub decision: DecisionId,
    /// Cell-manager signature.
    pub sig: [u8; 64],
}

/// The decision link of an `AuthorityChanged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityLink {
    /// Previous holder's signed Offer naming the sender.
    Offer(OfferLink),
    /// A cell-manager decision id (discontinuous moves).
    Decision(DecisionId),
    /// A cell-manager Resolve naming the sender.
    Resolve(ResolveClaim),
}

/// `AuthorityChanged{entity, epoch, holder, previous, link}` (with the claimed position and tick).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AuthorityChanged {
    /// Entity.
    pub entity: EntityId,
    /// New epoch.
    pub epoch: AuthorityEpoch,
    /// New holder (must be the sender).
    pub holder: CellId,
    /// Previous holder.
    pub previous: CellId,
    /// Claimed position.
    pub position: Vec3,
    /// Tick of the change.
    pub tick: Tick,
    /// Decision link.
    pub link: AuthorityLink,
}

/// A signed `AuthorityRecord`, the cell manager's answer to a fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityRecord {
    /// Entity.
    pub entity: EntityId,
    /// Epoch.
    pub epoch: AuthorityEpoch,
    /// Holder.
    pub holder: CellId,
    /// Holder lease epoch (must be current here).
    pub holder_lease_epoch: LeaseEpoch,
    /// Decision id, if any.
    pub decision: Option<DecisionId>,
    /// Cell-manager signature.
    pub sig: [u8; 64],
}

/// `AuthorityFetch{e, anchor}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchRequest {
    /// Entity.
    pub entity: EntityId,
    /// The last verified `(epoch, holder)`, if any.
    pub anchor: Option<(AuthorityEpoch, CellId)>,
}

/// Signature and decision-stream checks, injected so the edge child can back them with `vn-bus`/`vn-ca` keys.
pub trait AuthorityVerifier {
    /// The previous holder's signature over the Offer digest (entity, k = epoch − 1, previous + its lease epoch,
    /// holder, decision).
    fn offer_link_valid(&self, change: &AuthorityChanged, link: &OfferLink) -> bool;
    /// The decision id is in the cell manager's signed decision stream.
    fn decision_valid(&self, decision: DecisionId) -> bool;
    /// The Resolve's cell-manager signature.
    fn resolve_valid(&self, resolve: &ResolveClaim) -> bool;
    /// The AuthorityRecord's cell-manager signature.
    fn record_valid(&self, record: &AuthorityRecord) -> bool;
    /// A Spawn of an unseen entity: the id comes from a block granted to `sender_node` and `tick` is inside that
    /// block's issue window + 2 s (A3 unseen-id rule).
    fn fresh_id_valid(&self, entity: EntityId, sender_node: NodeId, tick: Tick) -> bool;
}

/// The Offer digest (mirror of `vn_bus::msg::common::offer_digest`).
pub fn offer_digest(
    entity: EntityId,
    offered_epoch: AuthorityEpoch,
    source: CellLeaseToken,
    target: CellId,
    decision: Option<DecisionId>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vn-bus/offer-digest/v1\0");
    h.update(entity.get().to_le_bytes());
    h.update(offered_epoch.get().to_le_bytes());
    h.update(source.cell.get().to_le_bytes());
    h.update(source.lease_epoch.get().to_le_bytes());
    h.update(target.get().to_le_bytes());
    match decision {
        None => h.update([0u8]),
        Some(d) => {
            h.update([1u8]);
            h.update(d.0.to_le_bytes());
        }
    }
    h.finalize().into()
}

/// Signing input of a Resolve (mirror of `vn-bus` `ResolveBody::signing_input`).
pub fn resolve_signing_input(r: &ResolveClaim) -> Vec<u8> {
    let mut v = b"vn-bus/resolve/v1\0".to_vec();
    v.extend_from_slice(&r.entity.get().to_le_bytes());
    v.extend_from_slice(&r.epoch.get().to_le_bytes());
    v.extend_from_slice(&r.winner.get().to_le_bytes());
    v.extend_from_slice(&r.winner_lease_epoch.get().to_le_bytes());
    v.extend_from_slice(&r.decision.0.to_le_bytes());
    v
}

/// Signing input of an AuthorityRecord (mirror of `vn-bus` `AuthorityRecordBody::signing_input`).
pub fn record_signing_input(r: &AuthorityRecord) -> Vec<u8> {
    let mut v = b"vn-bus/authority-record/v1\0".to_vec();
    v.extend_from_slice(&r.entity.get().to_le_bytes());
    v.extend_from_slice(&r.epoch.get().to_le_bytes());
    v.extend_from_slice(&r.holder.get().to_le_bytes());
    v.extend_from_slice(&r.holder_lease_epoch.get().to_le_bytes());
    match r.decision {
        None => v.push(0),
        Some(d) => {
            v.push(1);
            v.extend_from_slice(&d.0.to_le_bytes());
        }
    }
    v
}

/// Ed25519-backed verifier: the cell-manager key, the key of each Cell's current holder (from the signed
/// membership), the decision ids seen on the signed decision stream and the granted id blocks.
#[derive(Debug, Default)]
pub struct Ed25519Verifier {
    /// Cell-manager key.
    pub cm_key: Option<VerifyingKey>,
    /// Holder key per Cell.
    pub cell_keys: HashMap<CellId, VerifyingKey>,
    /// Decision ids from the signed decision stream.
    pub decisions: HashSet<DecisionId>,
    /// Granted EntityId blocks.
    pub id_blocks: Vec<EntityIdBlock>,
}

impl AuthorityVerifier for Ed25519Verifier {
    fn offer_link_valid(&self, change: &AuthorityChanged, link: &OfferLink) -> bool {
        let Some(key) = self.cell_keys.get(&change.previous) else {
            return false;
        };
        let Some(k) = change.epoch.get().checked_sub(1) else {
            return false;
        };
        let digest = offer_digest(
            change.entity,
            AuthorityEpoch::new(k),
            CellLeaseToken {
                cell: change.previous,
                lease_epoch: link.source_lease_epoch,
            },
            change.holder,
            link.decision,
        );
        key.verify_strict(&digest, &Signature::from_bytes(&link.sig))
            .is_ok()
    }

    fn decision_valid(&self, decision: DecisionId) -> bool {
        self.decisions.contains(&decision)
    }

    fn resolve_valid(&self, r: &ResolveClaim) -> bool {
        self.cm_key.is_some_and(|k| {
            k.verify_strict(&resolve_signing_input(r), &Signature::from_bytes(&r.sig))
                .is_ok()
        })
    }

    fn record_valid(&self, r: &AuthorityRecord) -> bool {
        self.cm_key.is_some_and(|k| {
            k.verify_strict(&record_signing_input(r), &Signature::from_bytes(&r.sig))
                .is_ok()
        })
    }

    fn fresh_id_valid(&self, entity: EntityId, sender_node: NodeId, tick: Tick) -> bool {
        self.id_blocks
            .iter()
            .any(|b| b.admits_unseen(entity, sender_node, tick))
    }
}

/// The last verified authority of an entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Verified {
    /// Epoch.
    pub epoch: AuthorityEpoch,
    /// Holder Cell.
    pub holder: CellId,
    /// The holder's lease epoch when it was verified (an Offer from it must be signed under this lease: T4code-4).
    pub holder_lease: LeaseEpoch,
    /// Last verified position.
    pub position: Vec3,
    /// Tick of that position.
    pub tick: Tick,
}

/// Records older than the pending claim treated as stale (refetched without an event) before such a record counts as
/// refuting the claim `[INVENTED]`: a fetch can race an honest handoff (the cell manager walked the chain before the
/// source saw the Accept), so the first stale answer is retried; a Byzantine claimant is still refuted after that
/// (the same rule as `vn_repl::AuthorityView::on_record`, T4code-9).
pub const STALE_RECORD_RETRIES: u8 = 1;

#[derive(Debug, Clone)]
struct Entry {
    last: Option<Verified>,
    verified: bool,
    interested: bool,
    claim: Option<(CellId, AuthorityEpoch)>,
    /// Position and tick of the newest unverified claim (used as the starting point once a record confirms it).
    claim_pos: Option<(Vec3, Tick)>,
    fetch_sent: Option<Instant>,
    fetch_backoff: Duration,
    last_update: Instant,
    /// Records older than the claim answered since it (refetched, no event).
    stale_records: u8,
    /// The pending claim came with an invalid link or Resolve (already a security event): a record is accepted at
    /// once, never treated as a raced handoff.
    claim_violated: bool,
}

/// Outcome of an `AuthorityChanged` or Spawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeOutcome {
    /// Accepted on the +1 path, by a valid Resolve or as a fresh id.
    Accepted,
    /// Older or duplicate: nothing changes.
    Ignored,
    /// A gap: the entity is unknown until the cell manager answers (no security event).
    Gap,
    /// A violation (invalid link, failed Resolve, holder ≠ sender): security event, and a gap.
    Violation(&'static str),
}

/// Outcome of an `AuthorityRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Accepted.
    Accepted,
    /// Accepted, and it refutes the claim `claimant` made (security event).
    AcceptedRefuting {
        /// The Cell whose claim was refuted.
        claimant: CellId,
    },
    /// Refused (not an answer to our fetch, bad signature, stale holder lease).
    Refused(&'static str),
    /// Older than the pending claim and possibly raced with an honest handoff: refetched, no event (T4code-9).
    Stale,
}

/// Tunables (`[INVENTED]` defaults from ADR-0003 §D6 and ADR-0002 §D9).
#[derive(Debug, Clone, Copy)]
pub struct AuthorityConfig {
    /// Minimum hysteresis H (32 m).
    pub h_min: f32,
    /// H grows with speed: H = max(h_min, h_per_speed × v_d) (0.5 s).
    pub h_per_speed: f32,
    /// v_max for reachability (250 m/s, aircraft; per-class limits arrive with the adapter's model classes).
    pub v_max: f32,
    /// Reachability slack factor (1.1).
    pub reach_factor: f32,
    /// "No update for > 2 s" is a gap for routing-relevant entities.
    pub gap_timeout: Duration,
    /// Fetch budget of this gateway.
    pub fetch_rate: Rate,
    /// First fetch retry interval (doubles to 8 s).
    pub fetch_retry: Duration,
    /// Decision ids remembered for the "unseen" Resolve check.
    pub decision_memory: usize,
}

impl Default for AuthorityConfig {
    fn default() -> Self {
        Self {
            h_min: 32.0,
            h_per_speed: 0.5,
            v_max: 250.0,
            reach_factor: 1.1,
            gap_timeout: Duration::from_secs(2),
            fetch_rate: Rate::new(200.0, 200.0),
            fetch_retry: Duration::from_secs(1),
            decision_memory: 65_536,
        }
    }
}

/// The verified authority view.
#[derive(Debug)]
pub struct AuthorityView {
    cfg: AuthorityConfig,
    entries: HashMap<EntityId, Entry>,
    seen_decisions: HashSet<DecisionId>,
    seen_order: VecDeque<DecisionId>,
    fetch_bucket: TokenBucket,
    fetches: Vec<FetchRequest>,
    /// When each Cell (under which lease) last delivered an accepted stream frame. A Cell's delta leaves out
    /// unchanged entities, so for an idle entity "an update" (the gap rule's "> 2 s without an update", ADR-0002
    /// §D9) is any frame of its verified holder under the verified lease (W3code-4).
    cells_heard: HashMap<CellId, (LeaseEpoch, Instant)>,
}

impl AuthorityView {
    /// An empty view.
    pub fn new(cfg: AuthorityConfig) -> Self {
        Self {
            fetch_bucket: TokenBucket::full(cfg.fetch_rate),
            cells_heard: HashMap::new(),
            cfg,
            entries: HashMap::new(),
            seen_decisions: HashSet::new(),
            seen_order: VecDeque::new(),
            fetches: Vec::new(),
        }
    }

    /// The verified holder of `entity` (None while unknown).
    pub fn holder(&self, entity: EntityId) -> Option<Verified> {
        self.entries
            .get(&entity)
            .filter(|e| e.verified)
            .and_then(|e| e.last)
    }

    /// True if a fetch for `entity` is outstanding.
    pub fn fetch_pending(&self, entity: EntityId) -> bool {
        self.entries
            .get(&entity)
            .is_some_and(|e| e.fetch_sent.is_some())
    }

    /// Fetches to send to the cell manager.
    pub fn take_fetches(&mut self) -> Vec<FetchRequest> {
        std::mem::take(&mut self.fetches)
    }

    /// Number of tracked entities.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if no entity is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn entry(&mut self, entity: EntityId, now: Instant) -> &mut Entry {
        self.entries.entry(entity).or_insert(Entry {
            last: None,
            verified: false,
            interested: false,
            claim: None,
            claim_pos: None,
            fetch_sent: None,
            fetch_backoff: self.cfg.fetch_retry,
            last_update: now,
            stale_records: 0,
            claim_violated: false,
        })
    }

    fn try_fetch(&mut self, entity: EntityId, now: Instant) {
        let rate = self.cfg.fetch_rate;
        let Some(e) = self.entries.get(&entity) else {
            return;
        };
        if e.verified || !e.interested || e.fetch_sent.is_some() {
            return;
        }
        if !self.fetch_bucket.try_take(rate, 1.0, now) {
            return; // retried by sweep
        }
        let anchor = e.last.map(|l| (l.epoch, l.holder));
        if let Some(e) = self.entries.get_mut(&entity) {
            e.fetch_sent = Some(now);
        }
        self.fetches.push(FetchRequest { entity, anchor });
    }

    fn gap(&mut self, entity: EntityId, claim: Option<(CellId, AuthorityEpoch)>, now: Instant) {
        self.gap_at(entity, claim, None, now);
    }

    fn gap_at(
        &mut self,
        entity: EntityId,
        claim: Option<(CellId, AuthorityEpoch)>,
        pos: Option<(Vec3, Tick)>,
        now: Instant,
    ) {
        let e = self.entry(entity, now);
        e.verified = false;
        if claim.is_some() {
            e.claim = claim;
            e.claim_violated = false;
        }
        if pos.is_some() {
            e.claim_pos = pos;
        }
        self.try_fetch(entity, now);
    }

    /// Marks `entity` routing-relevant (or not). A relevant unknown entity is fetched at once.
    pub fn set_interested(&mut self, entity: EntityId, interested: bool, now: Instant) {
        let e = self.entry(entity, now);
        e.interested = interested;
        if interested {
            self.try_fetch(entity, now);
        }
    }

    fn remember_decision(&mut self, d: DecisionId) {
        if self.seen_decisions.insert(d) {
            self.seen_order.push_back(d);
            while self.seen_order.len() > self.cfg.decision_memory {
                if let Some(old) = self.seen_order.pop_front() {
                    self.seen_decisions.remove(&old);
                }
            }
        }
    }

    fn hysteresis(&self, speed: f32) -> f32 {
        let s = if speed.is_finite() {
            speed.max(0.0)
        } else {
            0.0
        };
        self.cfg.h_min.max(self.cfg.h_per_speed * s)
    }

    /// Handles an `AuthorityChanged` sent by `sender`. `speed` is the mirror's server-derived speed of the entity
    /// (for H).
    pub fn on_change(
        &mut self,
        sender: CellLeaseToken,
        msg: &AuthorityChanged,
        speed: f32,
        partition: &PartitionView,
        verifier: &dyn AuthorityVerifier,
        now: Instant,
    ) -> ChangeOutcome {
        let claim = Some((msg.holder, msg.epoch));
        let claim_pos = Some((msg.position, msg.tick));
        if msg.holder != sender.cell {
            self.gap(msg.entity, None, now);
            return ChangeOutcome::Violation("A3.holder_is_sender");
        }
        match partition.lease(sender.cell, sender.lease_epoch) {
            LeaseCheck::Current => {}
            // A fenced sender: dropped (B7), not a gap.
            LeaseCheck::Stale => return ChangeOutcome::Ignored,
            LeaseCheck::Newer | LeaseCheck::Unknown => {
                self.gap_at(msg.entity, claim, claim_pos, now);
                return ChangeOutcome::Gap;
            }
        }
        let last = self.entries.get(&msg.entity).and_then(|e| e.last);
        // Resolve carried with the winner's AuthorityChanged.
        if let AuthorityLink::Resolve(r) = msg.link {
            let genuine = r.entity == msg.entity
                && r.winner == sender.cell
                && r.winner_lease_epoch == sender.lease_epoch
                && r.epoch == msg.epoch
                && !self.seen_decisions.contains(&r.decision)
                && verifier.resolve_valid(&r);
            // QA5 P2 (wave 7), the rule of `vn_repl::AuthorityView`: a genuine Resolve at or below the verified epoch
            // is a restatement (the fetch's record raced the announcement) or stale, never a failed Resolve. It is
            // still accepted only above the last known epoch.
            if genuine && let Some(l) = last.filter(|l| r.epoch <= l.epoch) {
                self.remember_decision(r.decision);
                if r.epoch == l.epoch && l.holder != sender.cell {
                    self.gap(msg.entity, claim, now);
                    return ChangeOutcome::Gap;
                }
                return ChangeOutcome::Ignored;
            }
            if !genuine {
                self.gap(msg.entity, claim, now);
                self.mark_violated(msg.entity);
                return ChangeOutcome::Violation("A3.resolve");
            }
            self.remember_decision(r.decision);
            self.accept(msg, sender.lease_epoch, now);
            return ChangeOutcome::Accepted;
        }
        let Some(last) = last else {
            // Unseen entity: a gap (fetched when it matters).
            self.gap_at(msg.entity, claim, claim_pos, now);
            return ChangeOutcome::Gap;
        };
        match msg.epoch.relation_to(last.epoch) {
            EpochRelation::Older | EpochRelation::Duplicate => return ChangeOutcome::Ignored,
            EpochRelation::Ahead { .. } => {
                self.gap_at(msg.entity, claim, claim_pos, now);
                return ChangeOutcome::Gap;
            }
            EpochRelation::Successor => {}
        }
        if msg.previous != last.holder {
            self.gap_at(msg.entity, claim, claim_pos, now);
            return ChangeOutcome::Gap;
        }
        let h = self.hysteresis(speed);
        let in_bounds = partition
            .get(sender.cell)
            .is_some_and(|c| c.bounds.dilate(h).contains(msg.position));
        if let AuthorityLink::Offer(l) = msg.link
            && l.source_lease_epoch != last.holder_lease
        {
            // T4code-4: the Offer must be signed under the lease of the holder we verified. Another lease epoch of
            // the same Cell is a re-grant we have not seen (not an attack, just unknown to us): a gap.
            self.gap_at(msg.entity, claim, claim_pos, now);
            return ChangeOutcome::Gap;
        }
        let (link_ok, continuous) = match msg.link {
            AuthorityLink::Offer(l) => (verifier.offer_link_valid(msg, &l), true),
            AuthorityLink::Decision(d) => (verifier.decision_valid(d), false),
            AuthorityLink::Resolve(_) => (false, true),
        };
        if !link_ok {
            self.gap(msg.entity, claim, now);
            self.mark_violated(msg.entity);
            return ChangeOutcome::Violation("A3.link");
        }
        let reachable = if continuous {
            let ticks = msg.tick.checked_since(last.tick).map_or(0, |s| s.get());
            #[allow(clippy::cast_precision_loss)]
            let elapsed = ticks as f32 / 30.0;
            dist_xy(last.position, msg.position)
                <= self.cfg.v_max * elapsed * self.cfg.reach_factor + h
        } else {
            true // discontinuous moves: bounds only
        };
        if !(in_bounds && reachable) {
            self.gap_at(msg.entity, claim, claim_pos, now);
            return ChangeOutcome::Gap;
        }
        self.accept(msg, sender.lease_epoch, now);
        ChangeOutcome::Accepted
    }

    fn mark_violated(&mut self, entity: EntityId) {
        if let Some(e) = self.entries.get_mut(&entity) {
            e.claim_violated = true;
        }
    }

    fn accept(&mut self, msg: &AuthorityChanged, holder_lease: LeaseEpoch, now: Instant) {
        let retry = self.cfg.fetch_retry;
        let e = self.entry(msg.entity, now);
        e.last = Some(Verified {
            epoch: msg.epoch,
            holder: msg.holder,
            holder_lease,
            position: msg.position,
            tick: msg.tick,
        });
        e.verified = true;
        e.claim = None;
        e.claim_pos = None;
        e.fetch_sent = None;
        e.fetch_backoff = retry;
        e.last_update = now;
        e.stale_records = 0;
        e.claim_violated = false;
    }

    /// A Spawn (or keyframe entry) from `sender` for `entity` at `epoch`. Known entities follow the
    /// `AuthorityChanged` rules elsewhere; an unseen entity is accepted only as a fresh id (A3 unseen rule: id from a
    /// block granted to the sender's node within its window + 2 s, position inside the sender's bounds), else it is
    /// a gap.
    #[allow(clippy::too_many_arguments)]
    pub fn on_spawn(
        &mut self,
        sender: CellLeaseToken,
        sender_node: NodeId,
        entity: EntityId,
        epoch: AuthorityEpoch,
        position: Vec3,
        tick: Tick,
        partition: &PartitionView,
        verifier: &dyn AuthorityVerifier,
        now: Instant,
    ) -> ChangeOutcome {
        if partition.lease(sender.cell, sender.lease_epoch) == LeaseCheck::Stale {
            return ChangeOutcome::Ignored;
        }
        if let Some(e) = self.entries.get(&entity)
            && let Some(last) = e.last
        {
            return if e.verified && last.holder == sender.cell && last.epoch == epoch {
                ChangeOutcome::Ignored
            } else {
                self.gap_at(
                    entity,
                    Some((sender.cell, epoch)),
                    Some((position, tick)),
                    now,
                );
                ChangeOutcome::Gap
            };
        }
        let in_bounds = partition
            .get(sender.cell)
            .is_some_and(|c| c.bounds.contains(position));
        if partition.lease(sender.cell, sender.lease_epoch) == LeaseCheck::Current
            && in_bounds
            && verifier.fresh_id_valid(entity, sender_node, tick)
        {
            let msg = AuthorityChanged {
                entity,
                epoch,
                holder: sender.cell,
                previous: sender.cell,
                position,
                tick,
                link: AuthorityLink::Decision(DecisionId(0)),
            };
            self.accept(&msg, sender.lease_epoch, now);
            return ChangeOutcome::Accepted;
        }
        self.gap_at(
            entity,
            Some((sender.cell, epoch)),
            Some((position, tick)),
            now,
        );
        ChangeOutcome::Gap
    }

    /// The cell manager's answer to our fetch.
    pub fn on_record(
        &mut self,
        rec: &AuthorityRecord,
        partition: &PartitionView,
        verifier: &dyn AuthorityVerifier,
        now: Instant,
    ) -> RecordOutcome {
        let Some(e) = self.entries.get(&rec.entity) else {
            return RecordOutcome::Refused("A3.record_unsolicited");
        };
        if e.fetch_sent.is_none() {
            return RecordOutcome::Refused("A3.record_unsolicited");
        }
        if !verifier.record_valid(rec) {
            return RecordOutcome::Refused("A3.record_signature");
        }
        if partition.lease(rec.holder, rec.holder_lease_epoch) != LeaseCheck::Current {
            // Clear the pending fetch so sweep retries once the map catches up.
            if let Some(e) = self.entries.get_mut(&rec.entity) {
                e.fetch_sent = None;
            }
            return RecordOutcome::Refused("A3.record_stale_lease");
        }
        let claim = e.claim;
        // T4code-9: a record older than the claim may have raced an honest handoff (the chain walk reached the source
        // before its Accept): stale, so refetch without an event, a bounded number of times.
        if let Some((claimant, epoch)) = claim
            && claimant != rec.holder
            && epoch > rec.epoch
            && !e.claim_violated
            && e.stale_records < STALE_RECORD_RETRIES
        {
            if let Some(e) = self.entries.get_mut(&rec.entity) {
                e.fetch_sent = None;
                e.stale_records = e.stale_records.saturating_add(1);
            }
            self.try_fetch(rec.entity, now);
            return RecordOutcome::Stale;
        }
        let confirmed_claim = claim.is_some_and(|(c, _)| c == rec.holder);
        let (position, tick) = match (confirmed_claim, e.claim_pos, e.last) {
            (true, Some(p), _) => p,
            (_, _, Some(l)) => (l.position, l.tick),
            (_, Some(p), None) => p,
            _ => (Vec3::ZERO, Tick::new(0)),
        };
        let position = partition.get(rec.holder).map_or(position, |c| {
            if c.bounds.contains(position) {
                position
            } else {
                Vec3::new(
                    (c.bounds.min_x + c.bounds.max_x) / 2.0,
                    (c.bounds.min_y + c.bounds.max_y) / 2.0,
                    position.z,
                )
            }
        });
        let msg = AuthorityChanged {
            entity: rec.entity,
            epoch: rec.epoch,
            holder: rec.holder,
            previous: rec.holder,
            position,
            tick,
            link: AuthorityLink::Decision(DecisionId(0)),
        };
        self.accept(&msg, rec.holder_lease_epoch, now);
        match claim {
            Some((claimant, epoch)) if claimant != rec.holder && epoch >= rec.epoch => {
                RecordOutcome::AcceptedRefuting { claimant }
            }
            _ => RecordOutcome::Accepted,
        }
    }

    /// A kinematic update from `sender_cell`: accepted (refreshes position and liveness) only from the verified
    /// holder.
    pub fn note_update(
        &mut self,
        entity: EntityId,
        sender_cell: CellId,
        position: Vec3,
        tick: Tick,
        now: Instant,
    ) -> bool {
        let Some(e) = self.entries.get_mut(&entity) else {
            return false;
        };
        match (e.verified, e.last.as_mut()) {
            (true, Some(last)) if last.holder == sender_cell => {
                last.position = position;
                last.tick = tick;
                e.last_update = now;
                true
            }
            _ => false,
        }
    }

    /// `cell` delivered an accepted stream frame under `lease` now (its lease is current in the partition map): every
    /// entity it holds under that lease and did not report as changed is unchanged, so not a gap (W3code-4).
    pub fn heard_from(&mut self, cell: CellId, lease: LeaseEpoch, now: Instant) {
        self.cells_heard.insert(cell, (lease, now));
    }

    /// The newest sign of life of `e`: its own last update, or a frame of its verified holder under the verified
    /// lease.
    fn last_heard(cells: &HashMap<CellId, (LeaseEpoch, Instant)>, e: &Entry) -> Instant {
        e.last
            .and_then(|l| {
                cells
                    .get(&l.holder)
                    .filter(|(lease, _)| *lease == l.holder_lease)
                    .map(|(_, t)| *t)
            })
            .map_or(e.last_update, |t| t.max(e.last_update))
    }

    /// Forgets an entity (despawned by its verified holder).
    pub fn forget(&mut self, entity: EntityId) {
        self.entries.remove(&entity);
    }

    /// Gap timeouts, fetch retries with backoff, and pruning of irrelevant unknown entries.
    pub fn sweep(&mut self, now: Instant) {
        let gap_timeout = self.cfg.gap_timeout;
        let mut refetch = Vec::new();
        let cells = &self.cells_heard;
        self.entries.retain(|id, e| {
            if e.interested
                && e.verified
                && now.saturating_duration_since(Self::last_heard(cells, e)) > gap_timeout
            {
                e.verified = false;
                refetch.push(*id);
            }
            if let Some(sent) = e.fetch_sent
                && now.saturating_duration_since(sent) >= e.fetch_backoff
            {
                e.fetch_sent = None;
                e.fetch_backoff = e
                    .fetch_backoff
                    .saturating_mul(2)
                    .min(Duration::from_secs(8));
                refetch.push(*id);
            }
            if !e.verified && e.fetch_sent.is_none() && e.interested {
                refetch.push(*id);
            }
            // Irrelevant entries not updated for 30 s are dropped.
            e.interested || now.saturating_duration_since(e.last_update) < Duration::from_secs(30)
        });
        refetch.sort_unstable();
        refetch.dedup();
        for id in refetch {
            self.try_fetch(id, now);
        }
        // Cells silent for 30 s are forgotten (bounded by the partition's Cells in any case).
        self.cells_heard
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < Duration::from_secs(30));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::partition::tests::grid;
    use ed25519_dalek::{Signer, SigningKey};

    /// Keys for cells 1..=16 and a cell manager.
    pub(crate) struct World {
        pub(crate) cm: SigningKey,
        pub(crate) cells: HashMap<CellId, SigningKey>,
        pub(crate) verifier: Ed25519Verifier,
    }

    pub(crate) fn world() -> World {
        let cm = SigningKey::from_bytes(&[200u8; 32]);
        let mut cells = HashMap::new();
        let mut verifier = Ed25519Verifier {
            cm_key: Some(cm.verifying_key()),
            ..Ed25519Verifier::default()
        };
        for i in 1..=16u32 {
            let k = SigningKey::from_bytes(&[u8::try_from(i).unwrap(); 32]);
            verifier.cell_keys.insert(CellId::new(i), k.verifying_key());
            cells.insert(CellId::new(i), k);
        }
        World {
            cm,
            cells,
            verifier,
        }
    }

    pub(crate) fn token(cell: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(cell),
            lease_epoch: LeaseEpoch::new(1),
        }
    }

    pub(crate) fn signed_change(
        w: &World,
        e: EntityId,
        epoch: u32,
        from: u32,
        to: u32,
        pos: Vec3,
        tick: u64,
    ) -> AuthorityChanged {
        let digest = offer_digest(
            e,
            AuthorityEpoch::new(epoch - 1),
            token(from),
            CellId::new(to),
            None,
        );
        let sig = w.cells[&CellId::new(from)].sign(&digest).to_bytes();
        AuthorityChanged {
            entity: e,
            epoch: AuthorityEpoch::new(epoch),
            holder: CellId::new(to),
            previous: CellId::new(from),
            position: pos,
            tick: Tick::new(tick),
            link: AuthorityLink::Offer(OfferLink {
                source_lease_epoch: LeaseEpoch::new(1),
                decision: None,
                sig,
            }),
        }
    }

    pub(crate) fn record(w: &World, e: EntityId, epoch: u32, holder: u32) -> AuthorityRecord {
        let mut r = AuthorityRecord {
            entity: e,
            epoch: AuthorityEpoch::new(epoch),
            holder: CellId::new(holder),
            holder_lease_epoch: LeaseEpoch::new(1),
            decision: None,
            sig: [0; 64],
        };
        r.sig = w.cm.sign(&record_signing_input(&r)).to_bytes();
        r
    }

    fn eid(i: u64) -> EntityId {
        EntityId::new(i).unwrap()
    }

    /// Cells are 256 m squares on a 4 × 4 grid; cell id = i·4 + j + 1 for column i, row j.
    fn seeded(
        view: &mut AuthorityView,
        w: &World,
        e: EntityId,
        cell: u32,
        pos: Vec3,
        now: Instant,
    ) {
        let p = grid(4, 256.0);
        view.set_interested(e, true, now);
        let f = view.take_fetches();
        assert_eq!(f.len(), 1);
        assert_eq!(
            view.on_record(&record(w, e, 1, cell), &p, &w.verifier, now),
            RecordOutcome::Accepted
        );
        assert!(view.note_update(e, CellId::new(cell), pos, Tick::new(0), now));
    }

    #[test]
    fn plus_one_with_valid_link_bounds_and_reachability() {
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(1);
        seeded(&mut v, &w, e, 1, Vec3::new(250.0, 100.0, 0.0), t);
        // Cell 1 (x 0..256) → cell 5 (x 256..512), 2 ticks later, 10 m east.
        let c = signed_change(&w, e, 2, 1, 5, Vec3::new(260.0, 100.0, 0.0), 2);
        assert_eq!(
            v.on_change(token(5), &c, 5.0, &p, &w.verifier, t),
            ChangeOutcome::Accepted
        );
        assert_eq!(v.holder(e).unwrap().holder, CellId::new(5));
        // Replayed: duplicate, ignored.
        assert_eq!(
            v.on_change(token(5), &c, 5.0, &p, &w.verifier, t),
            ChangeOutcome::Ignored
        );
    }

    #[test]
    fn plus_one_with_correct_previous_but_no_valid_link_captures_nothing() {
        // M1 exit: a "+1 with correct previous" claim without a link captures nothing.
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(2);
        seeded(&mut v, &w, e, 1, Vec3::new(250.0, 100.0, 0.0), t);
        // Byzantine cell 5 signs its own "Offer" (not the previous holder's key).
        let mut c = signed_change(&w, e, 2, 5, 5, Vec3::new(260.0, 100.0, 0.0), 2);
        c.previous = CellId::new(1);
        assert_eq!(
            v.on_change(token(5), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Violation("A3.link")
        );
        assert!(v.holder(e).is_none(), "unknown, not captured");
        assert_eq!(v.take_fetches().len(), 1, "gap fetched");
        // The cell manager answers with the true holder; the claim is refuted (a claim with an invalid link is
        // never mistaken for a raced handoff: the record is accepted at once).
        assert_eq!(
            v.on_record(&record(&w, e, 1, 1), &p, &w.verifier, t),
            RecordOutcome::AcceptedRefuting {
                claimant: CellId::new(5)
            }
        );
        assert_eq!(v.holder(e).unwrap().holder, CellId::new(1));
    }

    /// T4code-4: an Offer link signed under another lease epoch of the previous holder's Cell than the one we
    /// verified is not continuous: a gap (fetched), never accepted on the +1 path.
    #[test]
    fn an_offer_under_another_source_lease_is_a_gap() {
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(9);
        seeded(&mut v, &w, e, 1, Vec3::new(250.0, 100.0, 0.0), t);
        assert_eq!(v.holder(e).unwrap().holder_lease, LeaseEpoch::new(1));
        let mut c = signed_change(&w, e, 2, 1, 5, Vec3::new(260.0, 100.0, 0.0), 2);
        if let AuthorityLink::Offer(l) = &mut c.link {
            l.source_lease_epoch = LeaseEpoch::new(2);
        }
        assert_eq!(
            v.on_change(token(5), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Gap
        );
        assert!(v.holder(e).is_none(), "not captured");
    }

    /// T4code-9 at the gateway: a fetch that races an honest handoff answers with the source at *k*; that is not a
    /// refutation of the target's claim at *k* + 1. The refetch's answer (the target) is accepted without an event.
    #[test]
    fn a_record_racing_an_honest_handoff_raises_nothing() {
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(10);
        v.set_interested(e, true, t);
        let _ = v.take_fetches();
        // The target's claim at epoch 2 arrives before we know the entity: a gap.
        let c = signed_change(&w, e, 2, 1, 5, Vec3::new(260.0, 100.0, 0.0), 2);
        assert_eq!(
            v.on_change(token(5), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Gap
        );
        // The raced record names the source at epoch 1.
        assert_eq!(
            v.on_record(&record(&w, e, 1, 1), &p, &w.verifier, t),
            RecordOutcome::Stale
        );
        assert_eq!(v.take_fetches().len(), 1, "refetched");
        // After the Accept the cm answers with the target at epoch 2: accepted, no refutation.
        assert_eq!(
            v.on_record(&record(&w, e, 2, 5), &p, &w.verifier, t),
            RecordOutcome::Accepted
        );
        assert_eq!(v.holder(e).unwrap().holder, CellId::new(5));
    }

    #[test]
    fn bounds_and_reachability_failures_are_gaps_without_events() {
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(3);
        seeded(&mut v, &w, e, 1, Vec3::new(250.0, 100.0, 0.0), t);
        // Position outside cell 5's dilated bounds.
        let c = signed_change(&w, e, 2, 1, 5, Vec3::new(900.0, 100.0, 0.0), 2);
        assert_eq!(
            v.on_change(token(5), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Gap
        );
        let mut v = AuthorityView::new(AuthorityConfig::default());
        seeded(&mut v, &w, e, 1, Vec3::new(10.0, 10.0, 0.0), t);
        // Inside cell 5 but 300 m away after 1 tick (needs ≤ 250 × 1/30 × 1.1 + 32 ≈ 41 m).
        let c = signed_change(&w, e, 2, 1, 5, Vec3::new(310.0, 10.0, 0.0), 1);
        assert_eq!(
            v.on_change(token(5), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Gap
        );
        // Wrong previous: gap.
        let mut v = AuthorityView::new(AuthorityConfig::default());
        seeded(&mut v, &w, e, 1, Vec3::new(250.0, 100.0, 0.0), t);
        let c = signed_change(&w, e, 2, 2, 5, Vec3::new(260.0, 100.0, 0.0), 2);
        assert_eq!(
            v.on_change(token(5), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Gap
        );
    }

    #[test]
    fn three_transfers_outside_the_subscription_route_correctly_on_return() {
        // M1 exit: an entity with ≥3 transfers outside a gateway's subscription routes correctly on return
        // without a security event.
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(4);
        seeded(&mut v, &w, e, 1, Vec3::new(250.0, 100.0, 0.0), t);
        // Unseen: 1 → 5 (k2) → 9 (k3) → 13 (k4); seen: 13 → 14 (k5).
        let c = signed_change(&w, e, 5, 13, 14, Vec3::new(800.0, 300.0, 0.0), 300);
        assert_eq!(
            v.on_change(token(14), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Gap
        );
        let f = v.take_fetches();
        assert_eq!(
            f,
            vec![FetchRequest {
                entity: e,
                anchor: Some((AuthorityEpoch::new(1), CellId::new(1)))
            }]
        );
        assert_eq!(
            v.on_record(&record(&w, e, 5, 14), &p, &w.verifier, t),
            RecordOutcome::Accepted
        );
        assert_eq!(v.holder(e).unwrap().holder, CellId::new(14));
        // The next ordinary transfer is +1 again.
        let c = signed_change(&w, e, 6, 14, 15, Vec3::new(780.0, 520.0, 0.0), 400);
        assert_eq!(
            v.on_change(token(15), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Accepted
        );
    }

    #[test]
    fn records_only_answer_our_own_fetch_and_need_valid_signatures() {
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(5);
        assert_eq!(
            v.on_record(&record(&w, e, 9, 3), &p, &w.verifier, t),
            RecordOutcome::Refused("A3.record_unsolicited")
        );
        v.set_interested(e, true, t);
        let mut forged = record(&w, e, 9, 3);
        forged.holder = CellId::new(4);
        assert_eq!(
            v.on_record(&forged, &p, &w.verifier, t),
            RecordOutcome::Refused("A3.record_signature")
        );
        let mut stale = record(&w, e, 9, 3);
        stale.holder_lease_epoch = LeaseEpoch::new(0);
        stale.sig = w.cm.sign(&record_signing_input(&stale)).to_bytes();
        assert_eq!(
            v.on_record(&stale, &p, &w.verifier, t),
            RecordOutcome::Refused("A3.record_stale_lease")
        );
    }

    /// QA5 P2 at the gateway: the fetch's record (epoch 4, Cell 2) arrives before Cell 2's announcement carrying its
    /// Resolve at 4. The genuine restatement is ignored without a violation; a stale genuine Resolve too; the same
    /// epoch for another holder is a gap; a replayed decision is still a violation.
    #[test]
    fn a_resolve_restating_the_fetched_record_is_no_violation() {
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(8);
        v.set_interested(e, true, t);
        assert_eq!(v.take_fetches().len(), 1);
        assert_eq!(
            v.on_record(&record(&w, e, 4, 2), &p, &w.verifier, t),
            RecordOutcome::Accepted
        );
        let resolve = |epoch: u32, winner: u32, decision: u64| {
            let mut r = ResolveClaim {
                entity: e,
                epoch: AuthorityEpoch::new(epoch),
                winner: CellId::new(winner),
                winner_lease_epoch: LeaseEpoch::new(1),
                decision: DecisionId(decision),
                sig: [0; 64],
            };
            r.sig = w.cm.sign(&resolve_signing_input(&r)).to_bytes();
            AuthorityChanged {
                entity: e,
                epoch: r.epoch,
                holder: CellId::new(winner),
                previous: CellId::new(1),
                position: Vec3::new(100.0, 300.0, 0.0),
                tick: Tick::new(10),
                link: AuthorityLink::Resolve(r),
            }
        };
        assert_eq!(
            v.on_change(token(2), &resolve(4, 2, 90), 0.0, &p, &w.verifier, t),
            ChangeOutcome::Ignored
        );
        assert_eq!(v.holder(e).unwrap().epoch, AuthorityEpoch::new(4));
        assert_eq!(
            v.on_change(token(2), &resolve(3, 2, 91), 0.0, &p, &w.verifier, t),
            ChangeOutcome::Ignored
        );
        assert_eq!(
            v.on_change(token(3), &resolve(4, 3, 92), 0.0, &p, &w.verifier, t),
            ChangeOutcome::Gap
        );
        assert_eq!(
            v.on_change(token(2), &resolve(4, 2, 90), 0.0, &p, &w.verifier, t),
            ChangeOutcome::Violation("A3.resolve")
        );
    }

    #[test]
    fn resolve_rules() {
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(6);
        seeded(&mut v, &w, e, 1, Vec3::new(100.0, 100.0, 0.0), t);
        let mut r = ResolveClaim {
            entity: e,
            epoch: AuthorityEpoch::new(4),
            winner: CellId::new(2),
            winner_lease_epoch: LeaseEpoch::new(1),
            decision: DecisionId(77),
            sig: [0; 64],
        };
        r.sig = w.cm.sign(&resolve_signing_input(&r)).to_bytes();
        let msg = AuthorityChanged {
            entity: e,
            epoch: AuthorityEpoch::new(4),
            holder: CellId::new(2),
            previous: CellId::new(1),
            position: Vec3::new(100.0, 300.0, 0.0),
            tick: Tick::new(10),
            link: AuthorityLink::Resolve(r),
        };
        // From a sender other than the winner: violation.
        let mut wrong = msg;
        wrong.holder = CellId::new(3);
        assert_eq!(
            v.on_change(token(3), &wrong, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Violation("A3.resolve")
        );
        assert_eq!(
            v.on_change(token(2), &msg, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Accepted
        );
        assert_eq!(v.holder(e).unwrap().epoch, AuthorityEpoch::new(4));
        // The same decision id again (even with a higher epoch): refused as seen.
        let mut again = r;
        again.epoch = AuthorityEpoch::new(6);
        again.sig = w.cm.sign(&resolve_signing_input(&again)).to_bytes();
        let msg2 = AuthorityChanged {
            epoch: again.epoch,
            link: AuthorityLink::Resolve(again),
            ..msg
        };
        assert_eq!(
            v.on_change(token(2), &msg2, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Violation("A3.resolve")
        );
    }

    #[test]
    fn gap_timeout_and_fetch_retry_with_backoff() {
        let w = world();
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(7);
        seeded(&mut v, &w, e, 1, Vec3::new(1.0, 1.0, 0.0), t);
        v.sweep(t + Duration::from_millis(2100));
        assert!(v.holder(e).is_none(), "no update for > 2 s: unknown");
        assert_eq!(v.take_fetches().len(), 1);
        v.sweep(t + Duration::from_millis(2500));
        assert!(v.take_fetches().is_empty(), "coalesced");
        v.sweep(t + Duration::from_millis(3200));
        assert_eq!(v.take_fetches().len(), 1, "retried after 1 s");
        v.sweep(t + Duration::from_millis(4300));
        assert!(v.take_fetches().is_empty(), "backoff doubled to 2 s");
    }

    #[test]
    fn an_idle_entity_of_a_streaming_holder_is_no_gap_but_a_silent_or_relet_holder_is() {
        // W3code-4: a Cell's delta omits unchanged entities, so an idle entity's "update" is its holder's frame.
        let w = world();
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let (idle, other) = (eid(70), eid(71));
        seeded(&mut v, &w, idle, 1, Vec3::new(1.0, 1.0, 0.0), t);
        seeded(&mut v, &w, other, 2, Vec3::new(300.0, 1.0, 0.0), t);
        // Cell 1 streams (empty frames) under the verified lease for 10 s; Cell 2 is silent.
        let mut now = t;
        for _ in 0..100 {
            now += Duration::from_millis(100);
            v.heard_from(CellId::new(1), LeaseEpoch::new(1), now);
            v.sweep(now);
        }
        assert!(
            v.holder(idle).is_some(),
            "an idle entity of a live holder is not a gap"
        );
        assert!(
            v.holder(other).is_none(),
            "an entity of a silent holder is a gap"
        );
        let fetched: Vec<EntityId> = v.take_fetches().iter().map(|f| f.entity).collect();
        assert!(
            fetched.contains(&other) && !fetched.contains(&idle),
            "{fetched:?}"
        );
        // The same Cell under another lease (re-let after a crash) does not vouch for the old holder's entities.
        for _ in 0..30 {
            now += Duration::from_millis(100);
            v.heard_from(CellId::new(1), LeaseEpoch::new(2), now);
            v.sweep(now);
        }
        assert!(
            v.holder(idle).is_none(),
            "a re-let Cell's frames are no update"
        );
    }

    #[test]
    fn stale_or_unknown_senders() {
        let w = world();
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut v = AuthorityView::new(AuthorityConfig::default());
        let e = eid(8);
        seeded(&mut v, &w, e, 1, Vec3::new(250.0, 100.0, 0.0), t);
        let c = signed_change(&w, e, 2, 1, 5, Vec3::new(260.0, 100.0, 0.0), 2);
        let stale = CellLeaseToken {
            cell: CellId::new(5),
            lease_epoch: LeaseEpoch::new(0),
        };
        assert_eq!(
            v.on_change(stale, &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Ignored
        );
        let newer = CellLeaseToken {
            cell: CellId::new(5),
            lease_epoch: LeaseEpoch::new(2),
        };
        assert_eq!(
            v.on_change(newer, &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Gap
        );
        // Holder ≠ sender.
        assert_eq!(
            v.on_change(token(6), &c, 0.0, &p, &w.verifier, t),
            ChangeOutcome::Violation("A3.holder_is_sender")
        );
    }
}
