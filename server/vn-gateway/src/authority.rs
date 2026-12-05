// SPDX-License-Identifier: MIT OR Apache-2.0
//! The gateway's verified authority view, backed by the shared [`vn_repl::AuthorityView`] (A7-authority; contracts
//! rev 4.5 §3.4 A2/A3; ADR-0002 rev 4.3 §D9 receiver table and gap rule; ADR-0003 rev 4.4 §D7).
//!
//! All A3, H6-2 (`CommittedLink`), H6-3 (`decision_binds`), H6-5 (`AuthorityFetch.claim`), H6-11 (dead source
//! leases), continuity (`serves`) and QA7 Resolve-restatement rules live in one place: [`vn_repl::AuthorityView`].
//! This module adds only the gateway-specific layer on top of it:
//! - **eager-fetch interest filtering** (`[INVENTED]`): gaps are fetched eagerly only for routing-relevant entities
//!   (session player entities and entities owned by a session here), so a newly subscribed Cell's keyframe costs no
//!   fetch storm;
//! - **wall-clock / monotonic liveness tracking** (`gap_timeout` = 2 s, W3code-4 `heard_from` per Cell lease) and
//!   token-bucket fetch pacing (`fetch_rate`, `fetch_retry` doubling to 8 s);
//! - **position fallback** for entities verified by a cm `AuthorityRecord` (which carries no position) until the
//!   holder's next kinematic update arrives.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
pub use vn_repl::authority::{
    AuthorityChanged, AuthorityClaim, AuthorityFetch, AuthorityLink, AuthorityRecord,
    AuthorityRecordBody, CommittedLink, DecisionId, Digest32, FetchId, OfferHeader, OfferSigner,
    Outcome, ReplEventKind, Resolve, ResolveBody, Signature64, SignedOffer,
};
use vn_repl::{AuthorityContext, AuthorityView as ReplView, ViewConfig};
use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, EntityId, EntityIdBlock, LeaseEpoch, NodeId, Tick,
    TickSpan, Vec3,
};

use crate::bucket::{Rate, TokenBucket};
use crate::partition::{LeaseCheck, PartitionView};

/// An `AuthorityFetch` the gateway wants the edge to send to the cell manager (carries the exact `FetchId` from
/// [`vn_repl::AuthorityView`] and the H6-5 [`AuthorityClaim`], when a claim caused the gap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchRequest {
    /// Entity.
    pub entity: EntityId,
    /// Receiver-chosen request id (matched by `AuthorityRecordBody.request`).
    pub request: FetchId,
    /// The last verified `(epoch, holder)`, if any.
    pub anchor: Option<(AuthorityEpoch, CellId)>,
    /// H6-5: the claim that caused the gap, so the cell manager can refute a stale holder during its walk.
    pub claim: Option<AuthorityClaim>,
}

impl FetchRequest {
    /// Converts into the wire `AuthorityFetch` message.
    pub const fn into_bus(self) -> AuthorityFetch {
        AuthorityFetch {
            entity: self.entity,
            anchor: self.anchor,
            request: self.request,
            claim: self.claim,
        }
    }
}

impl From<AuthorityFetch> for FetchRequest {
    fn from(f: AuthorityFetch) -> Self {
        Self {
            entity: f.entity,
            request: f.request,
            anchor: f.anchor,
            claim: f.claim,
        }
    }
}

/// Signature, decision-binding and id-block checks, injected so the edge child backs them with `vn-bus` certificate
/// keys and the cell manager's key under `vn-repl`'s single signing scheme.
pub trait AuthorityVerifier {
    /// H6-2: verifies a source's Commit signature over [`OfferHeader::commit_digest`] and checks that `link.signer`
    /// held `link.header.source` at that lease epoch.
    fn verify_commit(&self, link: &CommittedLink) -> bool;
    /// H6-3: true only if the cm decision record `decision` binds `header` (`entity`, `epoch`, `source`, `target`).
    fn decision_binds(&self, decision: DecisionId, header: &OfferHeader) -> bool {
        let _ = (decision, header);
        false
    }
    /// Verifies a cell-manager signature over `digest` (`ResolveBody::digest` or `AuthorityRecordBody::digest`).
    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool;
    /// A Spawn of an unseen entity: the id comes from a block granted to `sender_node` within its issue window + 2 s.
    fn fresh_id_valid(&self, entity: EntityId, sender_node: NodeId, tick: Tick) -> bool;
    /// Optional `continuity_epoch` override for `cell` (from the edge's `LeaseHistory` / `PartitionMapDelta`).
    fn continuity(&self, _cell: CellId) -> Option<LeaseEpoch> {
        None
    }
}

/// Ed25519-backed verifier using `vn-repl`'s single signing scheme: the cell-manager key, the key of each Cell's
/// holder (or node), bound cm decisions and granted id blocks.
#[derive(Debug, Default)]
pub struct Ed25519Verifier {
    /// Cell-manager key.
    pub cm_key: Option<VerifyingKey>,
    /// Holder key per Cell (for tests where one key stands for a Cell's holder).
    pub cell_keys: HashMap<CellId, VerifyingKey>,
    /// Key per NodeId (takes precedence over `cell_keys` when present).
    pub node_keys: HashMap<NodeId, VerifyingKey>,
    /// Bound H6-3 decisions: `(decision, entity, epoch, source, target_cell)`.
    pub bound_decisions: HashSet<(DecisionId, EntityId, AuthorityEpoch, CellLeaseToken, CellId)>,
    /// Granted EntityId blocks.
    pub id_blocks: Vec<EntityIdBlock>,
}

impl AuthorityVerifier for Ed25519Verifier {
    fn verify_commit(&self, link: &CommittedLink) -> bool {
        let key = self
            .node_keys
            .get(&link.signer)
            .or_else(|| self.cell_keys.get(&link.header.source.cell));
        let Some(key) = key else {
            return false;
        };
        vn_repl::authority::ed25519::verify(
            &key.to_bytes(),
            &link.header.commit_digest(),
            &link.commit,
        )
    }

    fn decision_binds(&self, decision: DecisionId, header: &OfferHeader) -> bool {
        self.bound_decisions.contains(&(
            decision,
            header.entity,
            header.epoch,
            header.source,
            header.target.cell,
        ))
    }

    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool {
        self.cm_key
            .is_some_and(|k| vn_repl::authority::ed25519::verify(&k.to_bytes(), digest, signature))
    }

    fn fresh_id_valid(&self, entity: EntityId, sender_node: NodeId, tick: Tick) -> bool {
        self.id_blocks
            .iter()
            .any(|b| b.admits_unseen(entity, sender_node, tick))
    }
}

/// Adapter implementing [`vn_repl::AuthorityContext`] over the gateway's [`PartitionView`] and [`AuthorityVerifier`].
struct GwCtx<'a> {
    partition: &'a PartitionView,
    verifier: &'a dyn AuthorityVerifier,
    sender_node: Option<(CellId, NodeId)>,
}

impl AuthorityContext for GwCtx<'_> {
    fn current_lease(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.partition.get(cell).map(|c| c.lease_epoch)
    }

    fn lease_holder(&self, cell: CellId) -> Option<NodeId> {
        self.partition
            .get(cell)
            .map(|c| c.holder)
            .or_else(|| self.sender_node.filter(|(c, _)| *c == cell).map(|(_, n)| n))
    }

    fn in_bounds(&self, cell: CellId, pos: Vec3, margin: f32) -> bool {
        self.partition
            .get(cell)
            .is_some_and(|c| c.bounds.dilate(margin).contains(pos))
    }

    fn verify_offer(&self, _offer: &SignedOffer) -> bool {
        // Gateways are third parties (A3 / H6-2): bare Offers never verify links.
        false
    }

    fn decision_binds(&self, decision: DecisionId, header: &OfferHeader) -> bool {
        self.verifier.decision_binds(decision, header)
    }

    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool {
        self.verifier.verify_cm(digest, signature)
    }

    fn verify_commit(&self, link: &CommittedLink) -> bool {
        self.verifier.verify_commit(link)
    }

    fn id_block_admits(&self, entity: EntityId, node: NodeId, now: Tick) -> bool {
        self.verifier.fresh_id_valid(entity, node, now)
    }

    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.verifier
            .continuity(cell)
            .or_else(|| self.partition.continuity(cell))
    }
}

/// The last verified authority of an entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Verified {
    /// Epoch.
    pub epoch: AuthorityEpoch,
    /// Holder Cell.
    pub holder: CellId,
    /// The holder's lease epoch when verified.
    pub holder_lease: LeaseEpoch,
    /// Last verified position.
    pub position: Vec3,
    /// Tick of that position.
    pub tick: Tick,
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
    /// Decision ids remembered for Resolve replay protection.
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

/// The gateway's verified authority view: a thin interest/liveness wrapper over [`vn_repl::AuthorityView`].
#[derive(Debug)]
pub struct AuthorityView {
    cfg: AuthorityConfig,
    inner: ReplView,
    interested: HashSet<EntityId>,
    /// Last known position & tick per entity (fallback when an `AuthorityRecord` verifies without a position).
    positions: HashMap<EntityId, (Vec3, Tick)>,
    /// Claimed position & tick of the newest gap (used if a record confirms that claimant).
    claim_pos: HashMap<EntityId, (CellId, Vec3, Tick)>,
    /// Last monotonic time an entity's verified holder updated it.
    last_update: HashMap<EntityId, Instant>,
    /// Monotonic fetch send time and exponential retry backoff per entity.
    fetch_sent: HashMap<EntityId, (Instant, Duration)>,
    /// Latest tick observed on incoming Cell frames (used when driving `inner`).
    last_tick: Tick,
    fetch_bucket: TokenBucket,
    fetches: Vec<FetchRequest>,
    /// When each Cell (under which lease) last delivered an accepted stream frame (W3code-4).
    cells_heard: HashMap<CellId, (LeaseEpoch, Instant)>,
}

impl AuthorityView {
    /// An empty view.
    pub fn new(cfg: AuthorityConfig) -> Self {
        let stale_ticks = u64::try_from(cfg.gap_timeout.as_millis())
            .unwrap_or(2000)
            .saturating_mul(30)
            / 1000;
        let retry_ticks = u64::try_from(cfg.fetch_retry.as_millis())
            .unwrap_or(1000)
            .saturating_mul(30)
            / 1000;
        let repl_cfg = ViewConfig {
            v_max: cfg.v_max,
            reach_factor: cfg.reach_factor,
            h_min: cfg.h_min,
            h_lead_s: cfg.h_per_speed,
            stale_after: TickSpan::from_ticks(stale_ticks.max(1)),
            fetch_retry: TickSpan::from_ticks(retry_ticks.max(1)),
            // Rate limiting is enforced by `fetch_bucket` (monotonic time) in this wrapper; give `inner` ample
            // headroom so `interested` entities are never dropped by a second independent counter.
            fetch_budget_per_s: u32::MAX / 2,
            max_entities: 1 << 17,
            max_decisions: cfg.decision_memory,
        };
        Self {
            fetch_bucket: TokenBucket::full(cfg.fetch_rate),
            inner: ReplView::new(repl_cfg),
            interested: HashSet::new(),
            positions: HashMap::new(),
            claim_pos: HashMap::new(),
            last_update: HashMap::new(),
            fetch_sent: HashMap::new(),
            last_tick: Tick::ZERO,
            cells_heard: HashMap::new(),
            cfg,
            fetches: Vec::new(),
        }
    }

    /// The verified holder of `entity` (`None` while unknown).
    pub fn holder(&self, entity: EntityId) -> Option<Verified> {
        let r = self.inner.verified(entity)?;
        let (position, tick) = r
            .position
            .map(|p| (p, r.position_tick))
            .or_else(|| self.positions.get(&entity).copied())
            .unwrap_or((Vec3::ZERO, r.position_tick));
        Some(Verified {
            epoch: r.epoch,
            holder: r.holder.cell,
            holder_lease: r.holder.lease_epoch,
            position,
            tick,
        })
    }

    /// True if a fetch for `entity` is outstanding.
    pub fn fetch_pending(&self, entity: EntityId) -> bool {
        self.inner.fetch_pending(entity)
    }

    /// The outstanding fetch request id for `entity`, if any.
    pub fn pending_request(&self, entity: EntityId) -> Option<FetchId> {
        self.inner.pending_request(entity)
    }

    /// Fetches to send to the cell manager.
    pub fn take_fetches(&mut self) -> Vec<FetchRequest> {
        std::mem::take(&mut self.fetches)
    }

    /// Number of tracked entities.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// True if no entity is tracked.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn note_tick(&mut self, tick: Tick) {
        if tick > self.last_tick {
            self.last_tick = tick;
        }
    }

    /// Emits `fetch` if `entity` is routing-relevant and the rate bucket admits it; otherwise clears `inner`'s
    /// pending-fetch marker so `set_interested` or `sweep` will fetch it as soon as it matters.
    fn queue_or_defer(&mut self, fetch: Option<AuthorityFetch>, now: Instant) {
        let Some(f) = fetch else {
            return;
        };
        if !self.interested.contains(&f.entity)
            || !self.fetch_bucket.try_take(self.cfg.fetch_rate, 1.0, now)
        {
            self.inner.clear_pending_fetch(f.entity);
            return;
        }
        let retry = self.cfg.fetch_retry;
        self.fetch_sent
            .entry(f.entity)
            .and_modify(|(sent, _)| *sent = now)
            .or_insert((now, retry));
        self.fetches.push(FetchRequest::from(f));
    }

    fn try_fetch(&mut self, entity: EntityId, now: Instant) {
        if !self.interested.contains(&entity) || !self.inner.is_unknown(entity) {
            return;
        }
        if self.inner.fetch_pending(entity) {
            return;
        }
        if !self.fetch_bucket.try_take(self.cfg.fetch_rate, 1.0, now) {
            return;
        }
        let Some(f) = self.inner.request_fetch(entity, self.last_tick) else {
            return;
        };
        let retry = self.cfg.fetch_retry;
        self.fetch_sent
            .entry(entity)
            .and_modify(|(sent, _)| *sent = now)
            .or_insert((now, retry));
        self.fetches.push(FetchRequest::from(f));
    }

    /// Marks `entity` routing-relevant (or not). A relevant unknown entity is fetched at once.
    pub fn set_interested(&mut self, entity: EntityId, interested: bool, now: Instant) {
        if interested {
            self.interested.insert(entity);
            self.try_fetch(entity, now);
        } else {
            self.interested.remove(&entity);
        }
    }

    /// Handles an `AuthorityChanged` sent by `sender`, delegating all A3 / H6-2 / H6-3 / H6-5 / H6-11 / QA7 rules
    /// to [`vn_repl::AuthorityView::on_authority_changed`].
    pub fn on_change(
        &mut self,
        sender: CellLeaseToken,
        msg: &AuthorityChanged,
        _speed: f32,
        partition: &PartitionView,
        verifier: &dyn AuthorityVerifier,
        now: Instant,
    ) -> ChangeOutcome {
        self.note_tick(msg.tick);
        let ctx = GwCtx {
            partition,
            verifier,
            sender_node: None,
        };
        let verdict = self.inner.on_authority_changed(&ctx, sender, msg, msg.tick);
        match verdict.outcome {
            Outcome::Accepted => {
                self.positions.insert(msg.entity, (msg.position, msg.tick));
                self.claim_pos.remove(&msg.entity);
                self.last_update.insert(msg.entity, now);
                self.fetch_sent.remove(&msg.entity);
                ChangeOutcome::Accepted
            }
            Outcome::Unchanged | Outcome::Ignored => {
                if let Some(ev) = verdict.event {
                    return ChangeOutcome::Violation(ev.rule);
                }
                ChangeOutcome::Ignored
            }
            Outcome::Gap | Outcome::WaitForMap => {
                self.claim_pos
                    .insert(msg.entity, (msg.holder.cell, msg.position, msg.tick));
                self.queue_or_defer(verdict.fetch, now);
                if let Some(ev) = verdict.event {
                    ChangeOutcome::Violation(ev.rule)
                } else {
                    ChangeOutcome::Gap
                }
            }
        }
    }

    /// A Spawn (or keyframe entry) from `sender` for `entity` at `epoch`, delegated to
    /// [`vn_repl::AuthorityView::on_ghost`] (fresh unseen id accepted; older/seen-elsewhere entities enter gap
    /// without raising an event).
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
        self.note_tick(tick);
        let ctx = GwCtx {
            partition,
            verifier,
            sender_node: Some((sender.cell, sender_node)),
        };
        let verdict = self
            .inner
            .on_ghost(&ctx, sender, entity, epoch, position, 0.0, tick, tick);
        match verdict.outcome {
            Outcome::Accepted => {
                self.positions.insert(entity, (position, tick));
                self.claim_pos.remove(&entity);
                self.last_update.insert(entity, now);
                self.fetch_sent.remove(&entity);
                ChangeOutcome::Accepted
            }
            Outcome::Unchanged | Outcome::Ignored => ChangeOutcome::Ignored,
            Outcome::Gap | Outcome::WaitForMap => {
                self.claim_pos.insert(entity, (sender.cell, position, tick));
                self.queue_or_defer(verdict.fetch, now);
                ChangeOutcome::Gap
            }
        }
    }

    /// The cell manager's `AuthorityRecord` answering our fetch, delegated to [`vn_repl::AuthorityView::on_record`].
    pub fn on_record(
        &mut self,
        rec: &AuthorityRecord,
        partition: &PartitionView,
        verifier: &dyn AuthorityVerifier,
        now: Instant,
    ) -> RecordOutcome {
        let entity = rec.body.entity;
        let claimant = self.claim_pos.get(&entity).map(|(c, _, _)| *c);
        let ctx = GwCtx {
            partition,
            verifier,
            sender_node: None,
        };
        let verdict = self.inner.on_record(&ctx, rec, self.last_tick);
        match verdict.outcome {
            Outcome::Accepted => {
                let confirmed = claimant == Some(rec.body.holder.cell);
                let prev = self.positions.get(&entity).copied();
                let (mut pos, tick) = match (confirmed, self.claim_pos.get(&entity).copied(), prev)
                {
                    (true, Some((_, p, t)), _) => (p, t),
                    (_, _, Some((p, t))) => (p, t),
                    (_, Some((_, p, t)), None) => (p, t),
                    _ => (Vec3::ZERO, self.last_tick),
                };
                if let Some(c) = partition.get(rec.body.holder.cell)
                    && !c.bounds.contains(pos)
                {
                    pos = Vec3::new(
                        (c.bounds.min_x + c.bounds.max_x) / 2.0,
                        (c.bounds.min_y + c.bounds.max_y) / 2.0,
                        pos.z,
                    );
                }
                self.positions.insert(entity, (pos, tick));
                self.claim_pos.remove(&entity);
                self.last_update.insert(entity, now);
                self.fetch_sent.remove(&entity);
                if verdict.event.is_some() {
                    RecordOutcome::AcceptedRefuting {
                        claimant: claimant.unwrap_or(rec.body.holder.cell),
                    }
                } else {
                    RecordOutcome::Accepted
                }
            }
            Outcome::Gap => {
                self.fetch_sent.remove(&entity);
                if verdict.fetch.is_some() {
                    self.queue_or_defer(verdict.fetch, now);
                    RecordOutcome::Stale
                } else {
                    RecordOutcome::Refused("A3.record_stale_lease")
                }
            }
            Outcome::WaitForMap => {
                self.inner.clear_pending_fetch(entity);
                self.fetch_sent.remove(&entity);
                RecordOutcome::Refused("A3.record_stale_lease")
            }
            Outcome::Ignored | Outcome::Unchanged => {
                if let Some(ev) = verdict.event {
                    RecordOutcome::Refused(ev.rule)
                } else {
                    RecordOutcome::Refused("A3.record_unsolicited")
                }
            }
        }
    }

    /// A kinematic update from `sender_cell`: refreshes position and liveness only from the verified holder.
    pub fn note_update(
        &mut self,
        entity: EntityId,
        sender_cell: CellId,
        position: Vec3,
        tick: Tick,
        now: Instant,
    ) -> bool {
        self.note_tick(tick);
        let Some(cur) = self.inner.verified(entity).copied() else {
            return false;
        };
        if cur.holder.cell != sender_cell {
            return false;
        }
        let v = self
            .inner
            .observe(entity, cur.holder, None, position, cur.speed, tick, tick);
        if matches!(v.outcome, Outcome::Accepted | Outcome::Unchanged) {
            self.positions.insert(entity, (position, tick));
            self.last_update.insert(entity, now);
            true
        } else {
            false
        }
    }

    /// Records that a verified stream frame arrived from `(cell, lease)` (W3code-4: keeps idle entities alive).
    pub fn heard_from(&mut self, cell: CellId, lease: LeaseEpoch, now: Instant) {
        self.cells_heard.insert(cell, (lease, now));
        self.inner.heard_from(
            CellLeaseToken {
                cell,
                lease_epoch: lease,
            },
            self.last_tick,
        );
    }

    /// Drops tracking of a despawned entity.
    pub fn forget(&mut self, entity: EntityId) {
        self.inner.forget(entity);
        self.interested.remove(&entity);
        self.positions.remove(&entity);
        self.claim_pos.remove(&entity);
        self.last_update.remove(&entity);
        self.fetch_sent.remove(&entity);
    }

    /// Checks for "> 2 s without an update" gaps on routing-relevant entities and retries unanswered fetches
    /// (exponential backoff capped at 8 s). Call at 30 Hz.
    pub fn sweep(&mut self, now: Instant) {
        let gap_timeout = self.cfg.gap_timeout;
        let max_backoff = Duration::from_secs(8);
        let interested: Vec<EntityId> = self.interested.iter().copied().collect();
        for entity in interested {
            if let Some(cur) = self.inner.verified(entity).copied() {
                let entity_at = self.last_update.get(&entity).copied().unwrap_or(now);
                let cell_at = self
                    .cells_heard
                    .get(&cur.holder.cell)
                    .filter(|(l, _)| *l == cur.holder.lease_epoch)
                    .map(|(_, t)| *t);
                let heard = cell_at.map_or(entity_at, |c| c.max(entity_at));
                if now.saturating_duration_since(heard) > gap_timeout {
                    self.inner.mark_gap(entity);
                    self.fetch_sent.remove(&entity);
                }
            }
            if self.inner.is_unknown(entity) {
                let due = match self.fetch_sent.get(&entity).copied() {
                    None => true,
                    Some((sent, backoff)) => {
                        if now.saturating_duration_since(sent) >= backoff {
                            let next = backoff.saturating_mul(2).min(max_backoff);
                            self.fetch_sent.insert(entity, (sent, next));
                            self.inner.clear_pending_fetch(entity);
                            true
                        } else {
                            false
                        }
                    }
                };
                if due {
                    self.try_fetch(entity, now);
                }
            }
        }
    }

    /// Compatibility helper: marks `partition.lease(cell, lease)` check.
    #[allow(dead_code)]
    fn _lease_check(partition: &PartitionView, sender: CellLeaseToken) -> LeaseCheck {
        partition.lease(sender.cell, sender.lease_epoch)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::partition::tests::grid;
    use ed25519_dalek::SigningKey;
    use vn_repl::authority::ed25519::Ed25519Signer;

    pub(crate) struct World {
        pub partition: PartitionView,
        pub cm_key: SigningKey,
        pub cell_keys: HashMap<CellId, SigningKey>,
        pub verifier: Ed25519Verifier,
    }

    pub(crate) fn world() -> World {
        let partition = grid(4, 256.0);
        let cm_key = SigningKey::from_bytes(&[7u8; 32]);
        let mut cell_keys = HashMap::new();
        let mut pub_cells = HashMap::new();
        let mut pub_nodes = HashMap::new();
        for i in 1..=16u32 {
            let k = SigningKey::from_bytes(&[u8::try_from(i).unwrap(); 32]);
            let cell = CellId::new(i);
            let node = NodeId::new(i);
            pub_cells.insert(cell, k.verifying_key());
            pub_nodes.insert(node, k.verifying_key());
            cell_keys.insert(cell, k);
        }
        let verifier = Ed25519Verifier {
            cm_key: Some(cm_key.verifying_key()),
            cell_keys: pub_cells,
            node_keys: pub_nodes,
            bound_decisions: HashSet::new(),
            id_blocks: Vec::new(),
        };
        World {
            partition,
            cm_key,
            cell_keys,
            verifier,
        }
    }

    pub(crate) fn token(cell: u32) -> CellLeaseToken {
        token_at(cell, 1)
    }

    pub(crate) fn token_at(cell: u32, lease: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(cell),
            lease_epoch: LeaseEpoch::new(lease),
        }
    }

    pub(crate) fn signed_change(
        w: &World,
        entity: EntityId,
        epoch: u32,
        prev: u32,
        holder: u32,
        position: Vec3,
        tick: u64,
    ) -> AuthorityChanged {
        let prev_cell = CellId::new(prev);
        let holder_tok = token(holder);
        let source_tok = token(prev);
        let signer =
            Ed25519Signer::from_secret(NodeId::new(prev), w.cell_keys[&prev_cell].to_bytes());
        let header = OfferHeader {
            entity,
            epoch: AuthorityEpoch::new(epoch.saturating_sub(1)),
            source: source_tok,
            target: holder_tok,
            decision: None,
            attempt: 1,
        };
        let committed = header.commit(&signer);
        AuthorityChanged {
            entity,
            epoch: AuthorityEpoch::new(epoch),
            holder: holder_tok,
            previous: Some(prev_cell),
            position,
            tick: Tick::new(tick),
            link: AuthorityLink::Committed(committed),
        }
    }

    pub(crate) fn record_for(
        w: &World,
        request: FetchId,
        entity: EntityId,
        epoch: u32,
        holder: u32,
    ) -> AuthorityRecord {
        let body = AuthorityRecordBody {
            entity,
            epoch: AuthorityEpoch::new(epoch),
            holder: token(holder),
            decision: DecisionId::new(0),
            request,
        };
        let signer = Ed25519Signer::from_secret(NodeId::new(0), w.cm_key.to_bytes());
        let signature = signer.sign(&body.digest());
        AuthorityRecord { body, signature }
    }

    fn signed_resolve(
        w: &World,
        entity: EntityId,
        epoch: u32,
        winner: CellLeaseToken,
        decision: u64,
    ) -> Resolve {
        let body = ResolveBody {
            entity,
            epoch: AuthorityEpoch::new(epoch),
            winner,
            decision: DecisionId::new(decision),
        };
        let signer = Ed25519Signer::from_secret(NodeId::new(0), w.cm_key.to_bytes());
        let signature = signer.sign(&body.digest());
        Resolve { body, signature }
    }

    fn eid(n: u64) -> EntityId {
        EntityId::new(n).unwrap()
    }

    #[test]
    fn valid_committed_plus_one_handoff_is_accepted_and_forged_link_rejected() {
        let w = world();
        let t0 = Instant::now();
        let mut view = AuthorityView::new(AuthorityConfig::default());
        let e = eid(10);
        // Seed e at Cell 1 via gap + AuthorityRecord.
        view.set_interested(e, true, t0);
        let init = signed_change(&w, e, 1, 1, 1, Vec3::new(250.0, 100.0, 0.0), 1);
        assert_eq!(
            view.on_change(token(1), &init, 0.0, &w.partition, &w.verifier, t0),
            ChangeOutcome::Gap
        );
        let reqs = view.take_fetches();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].claim.is_some(), "H6-5: fetch carries the claim");
        let rec = record_for(&w, reqs[0].request, e, 1, 1);
        assert_eq!(
            view.on_record(&rec, &w.partition, &w.verifier, t0),
            RecordOutcome::Accepted
        );
        assert_eq!(view.holder(e).map(|h| h.holder), Some(CellId::new(1)));
        // Cell 1 delivers a kinematic update so reachability has a verified anchor position.
        assert!(view.note_update(
            e,
            CellId::new(1),
            Vec3::new(250.0, 100.0, 0.0),
            Tick::new(1),
            t0
        ));

        // Valid +1 committed handoff from Cell 1 -> Cell 5 (adjacent at x = 256).
        let ok = signed_change(&w, e, 2, 1, 5, Vec3::new(260.0, 100.0, 0.0), 2);
        assert_eq!(
            view.on_change(token(5), &ok, 0.0, &w.partition, &w.verifier, t0),
            ChangeOutcome::Accepted
        );
        assert_eq!(view.holder(e).map(|h| h.holder), Some(CellId::new(5)));

        // Forged +1 from Cell 6 claiming previous = 5 with Cell 6's own signature (not Cell 5's).
        let mut forged = signed_change(&w, e, 3, 6, 6, Vec3::new(260.0, 260.0, 0.0), 3);
        forged.previous = Some(CellId::new(5));
        assert!(matches!(
            view.on_change(token(6), &forged, 0.0, &w.partition, &w.verifier, t0),
            ChangeOutcome::Violation(_)
        ));
        assert!(
            view.holder(e).is_none(),
            "forged claim never captures entity"
        );
    }

    /// QA7 + A7.1 regression on gateway: an applied Resolve restated by its winner's continuity after a planned
    /// migration is `Ignored` (no `repl.resolve_fail` violation!), and a Resolve under an earlier continuous lease
    /// serves a migrated lease.
    #[test]
    fn qa7_resolve_restated_after_planned_migration_is_no_violation() {
        let mut w = world();
        let t0 = Instant::now();
        let mut view = AuthorityView::new(AuthorityConfig::default());
        let e = eid(77);
        // Apply a valid Resolve for Cell 4 at lease 2, epoch 2, decision 9.
        let mut info4 = *w.partition.get(CellId::new(4)).unwrap();
        info4.lease_epoch = LeaseEpoch::new(2);
        w.partition.apply(&crate::partition::PartitionUpdate {
            version: 2,
            upsert: vec![info4],
            remove: vec![],
        });
        w.partition
            .set_continuity(CellId::new(4), LeaseEpoch::new(2));

        let res = signed_resolve(&w, e, 2, token_at(4, 2), 9);
        let ch = AuthorityChanged {
            entity: e,
            epoch: AuthorityEpoch::new(2),
            holder: token_at(4, 2),
            previous: None,
            position: Vec3::new(100.0, 800.0, 0.0),
            tick: Tick::new(10),
            link: AuthorityLink::Resolve(res),
        };
        assert_eq!(
            view.on_change(token_at(4, 2), &ch, 0.0, &w.partition, &w.verifier, t0),
            ChangeOutcome::Accepted
        );

        // Planned migration moves Cell 4 from lease 2 -> lease 3 keeping continuity = 2.
        info4.lease_epoch = LeaseEpoch::new(3);
        w.partition.apply(&crate::partition::PartitionUpdate {
            version: 3,
            upsert: vec![info4],
            remove: vec![],
        });
        w.partition
            .set_continuity(CellId::new(4), LeaseEpoch::new(2));

        // Cell 4 (lease 3) restates the same Resolve (decision 9, winner (4, 2)): must NOT raise Violation!
        let restated = AuthorityChanged {
            holder: token_at(4, 3),
            tick: Tick::new(15),
            ..ch
        };
        assert_eq!(
            view.on_change(
                token_at(4, 3),
                &restated,
                0.0,
                &w.partition,
                &w.verifier,
                t0
            ),
            ChangeOutcome::Ignored,
            "QA7 regression: restated Resolve after planned migration must not raise Violation"
        );
    }

    #[test]
    fn idle_entity_stays_verified_while_holder_delivers_frames_and_gaps_after_2s_silence() {
        let w = world();
        let t0 = Instant::now();
        let mut view = AuthorityView::new(AuthorityConfig::default());
        let e = eid(55);
        view.set_interested(e, true, t0);
        let init = signed_change(&w, e, 1, 1, 1, Vec3::new(10.0, 10.0, 0.0), 1);
        let _ = view.on_change(token(1), &init, 0.0, &w.partition, &w.verifier, t0);
        let req = view.take_fetches().pop().unwrap();
        assert_eq!(
            view.on_record(
                &record_for(&w, req.request, e, 1, 1),
                &w.partition,
                &w.verifier,
                t0
            ),
            RecordOutcome::Accepted
        );
        // Cell 1 keeps delivering frames every 1 s (W3code-4): idle entity stays verified past 2 s.
        view.heard_from(
            CellId::new(1),
            LeaseEpoch::new(1),
            t0 + Duration::from_secs(1),
        );
        view.sweep(t0 + Duration::from_millis(2500));
        assert!(
            view.holder(e).is_some(),
            "heard_from keeps idle entity alive"
        );
        // Silence > 2 s from Cell 1: entity gaps and triggers a fetch.
        view.sweep(t0 + Duration::from_secs(4));
        assert!(view.holder(e).is_none());
        assert_eq!(view.take_fetches().len(), 1);
    }
}
