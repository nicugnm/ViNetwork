// SPDX-License-Identifier: MIT OR Apache-2.0
//! The cell worker: hosts one or more Cells, ticks them at 30 Hz, contains faults per Cell tick.
//!
//! Sans-IO: [`CellWorker::deliver`] queues inbound envelopes (bounded, B3); [`CellWorker::tick`] applies them and runs
//! every Cell's step, each inside `catch_unwind` (ADR-0001 §4 I1). A panicking Cell is **FAULTED**: its state and the
//! messages of the faulted tick are discarded, its lease is surrendered at once, the attribution slot decides who is
//! quarantined (Q1-Q4), and the cell manager rehydrates it elsewhere through the sweep. Other Cells keep ticking.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use vn_repl::{EntityRecord, Kinematics, OfferSigner};
use vn_spatial::PartitionMap;
use vn_types::{
    CellId, CellLeaseToken, EntityId, NodeId, OwnershipEpoch, SessionId, Tick, TickSpan,
};

use crate::cell::{Cell, CellPhase, TickCtx};
use crate::config::WorkerConfig;
use crate::ctx::{ClusterView, KeyRing};
use crate::events::{MAX_PENDING_EVENTS, SecurityEvent, emit};
use crate::hook::{NoHook, SimHook};
use crate::ids::IdPool;
use crate::msg::{Endpoint, Envelope, GrantMode, Message};
use crate::quarantine::{AttributionSlot, QuarantineAction, QuarantineBook};

/// Self-fence after this long without a heartbeat acknowledgement (contracts §5.4: 4 s).
const SELF_FENCE_AFTER: TickSpan = TickSpan::from_secs(4);

/// The inbox is full (B3: bounded queues; the bus applies backpressure or RESYNC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("cell-worker inbox full")]
pub struct Backpressure;

/// A spawn failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpawnError {
    /// The Cell is not hosted here or not ACTIVE.
    #[error("cell not hosted or not active")]
    NoCell,
    /// No EntityId block is available (one was requested).
    #[error("no EntityId available")]
    NoId,
    /// The Cell is full or the state is invalid.
    #[error("cell full or invalid state")]
    Rejected,
}

/// One cell-worker node.
pub struct CellWorker {
    node: NodeId,
    cfg: WorkerConfig,
    view: ClusterView,
    signer: Arc<dyn OfferSigner + Send + Sync>,
    cells: BTreeMap<CellId, Cell>,
    ids: IdPool,
    book: QuarantineBook,
    slot: AttributionSlot,
    hook: Box<dyn SimHook>,
    inbox: VecDeque<Envelope>,
    pending: Vec<Envelope>,
    events: Vec<SecurityEvent>,
    last_heartbeat: Option<Tick>,
    last_ack: Option<Tick>,
    /// ADR-0003 §D3 rev 4.4: first tick an unrecovered partition-map delta gap was seen (`None` while synced); a
    /// mirror gap older than [`SELF_FENCE_AFTER`] (4 s) counts as no heartbeat answer and self-fences every Cell.
    map_gap_since: Option<Tick>,
    faults: u64,
}

impl core::fmt::Debug for CellWorker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CellWorker")
            .field("node", &self.node)
            .field("cells", &self.cells.keys().collect::<Vec<_>>())
            .field("faults", &self.faults)
            .finish_non_exhaustive()
    }
}

impl CellWorker {
    /// A worker for `node` over `map` (the replicated partition map at startup).
    pub fn new(
        node: NodeId,
        cfg: WorkerConfig,
        map: PartitionMap,
        keys: Arc<dyn KeyRing>,
        signer: Arc<dyn OfferSigner + Send + Sync>,
    ) -> Self {
        Self {
            node,
            cfg,
            view: ClusterView::new(map, keys),
            signer,
            cells: BTreeMap::new(),
            ids: IdPool::new(node),
            book: QuarantineBook::new(),
            slot: AttributionSlot::new(),
            hook: Box::new(NoHook),
            inbox: VecDeque::new(),
            pending: Vec::new(),
            events: Vec::new(),
            last_heartbeat: None,
            last_ack: None,
            map_gap_since: None,
            faults: 0,
        }
    }

    /// Records an unapplied partition-map delta gap (ADR-0003 §D3 rev 4.4: a gap open > 4 s counts as no heartbeat
    /// answer and triggers self-fencing).
    pub fn note_map_gap(&mut self, now: Tick) {
        self.map_gap_since.get_or_insert(now);
    }

    /// Clears any open partition-map delta gap once a delta applies cleanly.
    pub fn note_map_synced(&mut self) {
        self.map_gap_since = None;
    }

    /// Installs the sim hook (M2 script host; tests).
    pub fn set_hook(&mut self, hook: Box<dyn SimHook>) {
        self.hook = hook;
    }

    /// The node.
    pub fn node(&self) -> NodeId {
        self.node
    }
    /// The configuration.
    pub fn config(&self) -> &WorkerConfig {
        &self.cfg
    }
    /// The cluster view.
    pub fn view(&self) -> &ClusterView {
        &self.view
    }
    /// Hosted Cells.
    pub fn cells(&self) -> impl Iterator<Item = &Cell> {
        self.cells.values()
    }
    /// One hosted Cell.
    pub fn cell(&self, id: CellId) -> Option<&Cell> {
        self.cells.get(&id)
    }
    /// The quarantine book.
    pub fn quarantine(&self) -> &QuarantineBook {
        &self.book
    }
    /// Cell faults contained so far.
    pub fn faults(&self) -> u64 {
        self.faults
    }
    /// Drains recorded security events.
    pub fn take_events(&mut self) -> Vec<SecurityEvent> {
        std::mem::take(&mut self.events)
    }

    /// Queues an inbound envelope.
    pub fn deliver(&mut self, env: Envelope) -> Result<(), Backpressure> {
        if self.inbox.len() >= self.cfg.max_inbox {
            return Err(Backpressure);
        }
        self.inbox.push_back(env);
        Ok(())
    }

    /// Creates an entity in a hosted ACTIVE Cell from this node's EntityId block.
    pub fn spawn(
        &mut self,
        cell: CellId,
        archetype: u32,
        kin: Kinematics,
        now: Tick,
    ) -> Result<EntityId, SpawnError> {
        if !kin.is_finite() {
            return Err(SpawnError::Rejected);
        }
        let Some(c) = self.cells.get_mut(&cell) else {
            return Err(SpawnError::NoCell);
        };
        // W6code-1: a draining Cell is leaving this worker; its final checkpoint is what the successor restores, so
        // an entity spawned after it would vanish. Refused like a Cell that is not here (placement retries at the
        // successor; a script gets `NotAuthority`).
        if c.phase() != CellPhase::Active || c.is_draining() {
            return Err(SpawnError::NoCell);
        }
        let id = self.ids.issue(now).map_err(|_| SpawnError::NoId)?;
        let record = EntityRecord::new(id, archetype, kin, now);
        if c.spawn(record, &self.cfg, now) {
            Ok(id)
        } else {
            Err(SpawnError::Rejected)
        }
    }

    /// Grants simulation ownership of `entity` to `session` (A5: only the authority Cell does this).
    pub fn grant_ownership(
        &mut self,
        cell: CellId,
        entity: EntityId,
        session: SessionId,
        gateway: NodeId,
    ) -> Option<OwnershipEpoch> {
        let c = self.cells.get_mut(&cell)?;
        // W6code-1: a grant made after a drain's final checkpoint would be rolled back by the successor (the gateway
        // would hold an ownership epoch the restored record does not have).
        if c.is_draining() {
            return None;
        }
        let token = c.token();
        let h = c.hosted_mut(entity)?;
        if !h.is_active() {
            return None;
        }
        h.record.ownership_epoch = h.record.ownership_epoch.wrapping_next();
        h.record.owner = Some(session);
        let epoch = h.record.ownership_epoch;
        self.pending.push(Envelope {
            from: Endpoint::Cell(cell),
            to: Endpoint::Gateway(gateway),
            lease: Some(token),
            body: Message::OwnershipGrant {
                session,
                entity,
                epoch,
            },
        });
        Some(epoch)
    }

    /// Spawns a player's avatar in a hosted ACTIVE Cell: a fresh entity whose record names `session` as its
    /// controller ([`crate::meta::CONTROLLER_COMPONENT`], so it travels with the entity), with simulation ownership
    /// granted to `session` at `gateway` (A5). Returns the entity and the ownership epoch.
    pub fn spawn_avatar(
        &mut self,
        cell: CellId,
        archetype: u32,
        kin: Kinematics,
        session: SessionId,
        gateway: NodeId,
        now: Tick,
    ) -> Result<(EntityId, OwnershipEpoch), SpawnError> {
        let e = self.spawn(cell, archetype, kin, now)?;
        let c = self.cells.get_mut(&cell).ok_or(SpawnError::NoCell)?;
        let h = c.hosted_mut(e).ok_or(SpawnError::Rejected)?;
        let mut comps: Vec<vn_repl::ComponentValue> = h
            .record
            .components
            .iter()
            .filter(|c| c.id != crate::meta::CONTROLLER_COMPONENT)
            .cloned()
            .collect();
        comps.push(crate::meta::controller_component(session));
        comps.sort_by_key(|c| c.id);
        h.record.components = vn_types::BoundedVec::new(comps).map_err(|_| SpawnError::Rejected)?;
        let epoch = self
            .grant_ownership(cell, e, session, gateway)
            .ok_or(SpawnError::Rejected)?;
        Ok((e, epoch))
    }

    /// Entities in hosted Cells whose controller is `session` (its avatars), with their Cell.
    pub fn avatars_of(&self, session: SessionId) -> Vec<(CellId, EntityId)> {
        let mut v = Vec::new();
        for c in self.cells.values() {
            for (e, h) in c.entities() {
                if h.is_active() && crate::meta::controller_of(&h.record) == Some(session) {
                    v.push((c.id(), *e));
                }
            }
        }
        v
    }

    /// Despawns an entity (tombstoned if it was checkpointed). In a draining Cell this reopens the final checkpoint
    /// (W6code-1): the surrender waits for a final batch written after the despawn, so the successor does not
    /// restore the entity.
    pub fn despawn(&mut self, cell: CellId, entity: EntityId, now: Tick) -> bool {
        self.cells
            .get_mut(&cell)
            .is_some_and(|c| c.despawn(entity, now))
    }

    /// Edits the record of an entity this worker has authority over (the sim executor's synchronous writes: position,
    /// heading, script components; contracts §5.1 `sim`, SR4). Only an ACTIVE entity of an ACTIVE, non-draining Cell
    /// whose record is not poisoned can be written; OFFERING entities, ghosts and RECOVERING Cells refuse (`None`),
    /// as do non-finite kinematics left by `f` (the edit is rolled back). The next Cell step publishes the change on
    /// the stream and the next checkpoint carries it.
    pub fn edit_record<R>(
        &mut self,
        entity: EntityId,
        f: impl FnOnce(&mut vn_repl::EntityRecord) -> R,
    ) -> Option<R> {
        let poisoned = self.book.is_poisoned(entity);
        let c = self
            .cells
            .values_mut()
            .find(|c| c.phase() == CellPhase::Active && c.entities().contains_key(&entity))?;
        if c.is_draining() || poisoned {
            return None;
        }
        let h = c.hosted_mut(entity)?;
        if !matches!(h.state, crate::cell::EntityState::Active) {
            return None;
        }
        let before = h.record.clone();
        let r = f(&mut h.record);
        if !h.record.kin.is_finite() || h.record.id != before.id {
            h.record = before;
            return None;
        }
        Some(r)
    }

    /// The hosted ACTIVE Cell holding `entity` (ACTIVE or OFFERING), for routing owner updates from a gateway's
    /// `ClientBatch` (which names the entity, not the Cell).
    pub fn cell_hosting(&self, entity: EntityId) -> Option<CellId> {
        self.cells
            .values()
            .find(|c| c.phase() == CellPhase::Active && c.entities().contains_key(&entity))
            .map(Cell::id)
    }

    /// Answers the cell manager's `AuthorityQuery{e}` (ADR-0003 §D7 forwarding chain; rev 4.2 §3.4, H6-4):
    /// `Holder{k, proof}` from the Cell holding it (ACTIVE, or ARRIVING with its uncommitted Offer as the proof),
    /// `Offering{k, offer, proof}` from a Cell that offered it and has no Accept yet (the target may already hold it at
    /// *k* + 1: T4code-9), else `Moved{link}` (the committed link) from a forwarding or accepted outgoing RTJ entry,
    /// with the answering Cell's fencing token. `None`: no Cell here knows it.
    pub fn answer_query(
        &self,
        entity: EntityId,
    ) -> Option<(CellLeaseToken, vn_bus::msg::AnswerKind)> {
        use vn_bus::msg::AnswerKind;
        for c in self
            .cells
            .values()
            .filter(|c| c.phase() == CellPhase::Active)
        {
            if let Some(h) = c.entities().get(&entity) {
                // H6-4 (ADR-0003 rev 4.2 §3.4): every holder answer carries the proof of its epoch (`Fresh`, the committed
                // link it arrived by, a Resolve). An ARRIVING entity answers with its uncommitted Offer as the proof (rev
                // 4.2 §3.2 item 1): the cell manager counts it only with that Offer's Commit.
                let answer = match &h.state {
                    crate::cell::EntityState::Offering(of) => AnswerKind::Offering {
                        epoch: h.record.authority_epoch,
                        offer: of.offer,
                        proof: h.inbound,
                    },
                    crate::cell::EntityState::Active | crate::cell::EntityState::Arriving(_) => {
                        AnswerKind::Holder {
                            epoch: h.record.authority_epoch,
                            proof: h.inbound,
                        }
                    }
                };
                return Some((c.token(), answer));
            }
        }
        for c in self.cells.values() {
            let rtj = c.rtj();
            // `Moved` is the full committed link (rev 4.2 §2.2): the forwarding entry's, else the accepted outgoing
            // entry's. An Offer this Cell never committed is no evidence that the entity left (no answer from here).
            let link = rtj.forward(entity).and_then(|f| f.link()).or_else(|| {
                rtj.outgoing(entity)
                    .filter(|o| o.accepted.is_some())
                    .and_then(|o| {
                        o.commit.map(|commit| vn_repl::CommittedLink {
                            header: o.offer.header,
                            signer: o.offer.signer,
                            commit,
                        })
                    })
            });
            if let Some(link) = link {
                return Some((c.token(), AnswerKind::Moved { link }));
            }
        }
        None
    }

    fn handle_worker_msg(
        &mut self,
        env: Envelope,
        now: Tick,
        out: &mut Vec<Envelope>,
    ) -> Option<Envelope> {
        if env.from != Endpoint::CellManager {
            return Some(env);
        }
        match env.body {
            Message::CellDefined {
                cell,
                auth_space,
                bounds,
            } => {
                self.view.upsert_dynamic_cell(cell, auth_space, bounds);
                None
            }
            Message::LeaseInfo {
                cell,
                lease,
                continuity,
            } => {
                self.view.set_lease(cell, lease);
                self.view.set_continuity(cell, continuity);
                // ADR-0003 §D3 rev 4.4 ("A fence of a live holder"): if the map mirror shows our lease ended
                // (removed, re-granted to another holder, or superseded by a newer lease epoch), drop the Cell
                // immediately even if `CellLeaseRevoke` and `CellFenced` were lost.
                let ended = self.cells.get(&cell).is_some_and(|c| {
                    let tok = c.token();
                    match lease {
                        None => true,
                        Some(l) => l.holder != self.node || l.lease_epoch > tok.lease_epoch,
                    }
                });
                if ended && let Some(c) = self.cells.remove(&cell) {
                    tracing::warn!(
                        node = %self.node,
                        cell = %cell,
                        lease = %c.token().lease_epoch,
                        entities = c.entities().len(),
                        "map mirror shows lease ended: Cell dropped (ADR-0003 rev 4.4)"
                    );
                }
                None
            }
            Message::HeartbeatAck { node } if node == self.node => {
                // ADR-0003 §D3 rev 4.4: a map-mirror gap older than 4 s counts as no heartbeat answer.
                let gap_expired = self
                    .map_gap_since
                    .is_some_and(|g| now.checked_since(g).is_some_and(|d| d > SELF_FENCE_AFTER));
                if !gap_expired {
                    self.last_ack = Some(now);
                }
                None
            }
            Message::MapMirrorGap { open } => {
                if open {
                    self.note_map_gap(now);
                } else {
                    self.note_map_synced();
                }
                None
            }
            Message::IdBlock(b) => {
                self.view.add_block(b, now);
                self.ids.add_block(b);
                None
            }
            Message::LeaseGrant(g) if g.holder == self.node => {
                self.view.set_lease(
                    g.cell,
                    Some(vn_spatial::CellLease {
                        holder: g.holder,
                        lease_epoch: g.lease_epoch,
                    }),
                );
                self.view.set_continuity(g.cell, Some(g.continuity_epoch));
                let auth = self.view.map().cell(g.cell).map(|c| c.key.space);
                let auth = auth?;
                match g.mode {
                    GrantMode::Resume if self.cells.contains_key(&g.cell) => {
                        // A4: intact fenced state resumes at lease_epoch + 1 without rehydration.
                        if let Some(c) = self.cells.get_mut(&g.cell) {
                            c.rebind_lease(g.lease_epoch);
                        }
                        out.push(recover(g.cell, g.lease_epoch));
                    }
                    GrantMode::Fresh => {
                        // A repeated Fresh grant never wipes a hosted Cell's state.
                        if let std::collections::btree_map::Entry::Vacant(slot) =
                            self.cells.entry(g.cell)
                        {
                            slot.insert(Cell::new(
                                g.cell,
                                g.lease_epoch,
                                auth,
                                CellPhase::Active,
                                &self.cfg,
                                now,
                            ));
                        }
                    }
                    GrantMode::Recover | GrantMode::Resume => {
                        let c = Cell::new(
                            g.cell,
                            g.lease_epoch,
                            auth,
                            CellPhase::Recovering,
                            &self.cfg,
                            now,
                        );
                        self.cells.insert(g.cell, c);
                        out.push(recover(g.cell, g.lease_epoch));
                    }
                    GrantMode::Migrate => {
                        // ADR-0003 §D3 rev 4.2: a settled planned migration. The predecessor's final checkpoint is
                        // restored as it is (no sweep); until it arrives the Cell is RECOVERING (writes nothing).
                        let mut c = Cell::new(
                            g.cell,
                            g.lease_epoch,
                            auth,
                            CellPhase::Recovering,
                            &self.cfg,
                            now,
                        );
                        c.begin_migrating_in(now);
                        self.cells.insert(g.cell, c);
                        out.push(recover(g.cell, g.lease_epoch));
                    }
                }
                tracing::info!(node = %self.node, cell = %g.cell, lease = %g.lease_epoch, mode = ?g.mode, "lease granted");
                None
            }
            Message::LeaseRevoke {
                cell,
                lease_epoch,
                drain,
            } => {
                let current = self
                    .cells
                    .get(&cell)
                    .is_some_and(|c| c.token().lease_epoch <= lease_epoch);
                if current && drain {
                    // Planned migration (T4code-12): a final checkpoint, then the lease is surrendered and the cell
                    // manager re-grants the Cell (Recover) to the target. TODO(M3): ship a snapshot and queued input
                    // directly to the target (ADR-0003 §D3) instead of through the store.
                    if let Some(c) = self.cells.get_mut(&cell) {
                        c.begin_drain(now);
                    }
                } else if current && let Some(c) = self.cells.remove(&cell) {
                    tracing::info!(cell = %cell, lease = %lease_epoch, entities = c.entities().len(), "lease revoked: Cell dropped");
                }
                None
            }
            Message::CellFenced {
                cell,
                lease_epoch,
                named,
            } => {
                if self
                    .cells
                    .get(&cell)
                    .is_some_and(|c| c.token().lease_epoch <= lease_epoch)
                    && let Some(c) = self.cells.remove(&cell)
                {
                    tracing::info!(cell = %cell, lease = %lease_epoch, entities = c.entities().len(), "own Cell fenced: dropped");
                }
                // H6-11: the fenced lease's signatures are dead from now on (continuity above it), at once.
                self.view.fence(cell, lease_epoch);
                // Rev 4.3 §9.3: arrivals from the fenced lease stay ARRIVING (no promotion) and are reported.
                let fenced = vn_types::CellLeaseToken { cell, lease_epoch };
                for c in self.cells.values_mut() {
                    c.source_fenced(fenced);
                }
                let named: BTreeSet<EntityId> = named.into_iter().collect();
                let reports = self
                    .cells
                    .values()
                    .flat_map(|c| c.live_reports(cell, lease_epoch, &named))
                    .collect();
                out.push(Envelope {
                    from: Endpoint::Worker(self.node),
                    to: Endpoint::CellManager,
                    lease: None,
                    body: Message::RtjReport {
                        fenced: cell,
                        lease_epoch,
                        reports,
                    },
                });
                None
            }
            body => Some(Envelope { body, ..env }),
        }
    }

    fn cell_of(env: &Envelope) -> Option<CellId> {
        match (&env.to, &env.body) {
            (Endpoint::Cell(c), _) => Some(*c),
            (_, Message::Sweep { cell, .. })
            | (_, Message::Relay { cell, .. })
            | (_, Message::CheckpointWritten { cell, .. })
            | (_, Message::CheckpointRefused { cell, .. })
            | (_, Message::CheckpointRecovered { cell, .. }) => Some(*cell),
            _ => None,
        }
    }

    /// Applies the inbox and runs one tick of every hosted Cell at `now`. Returns the envelopes to send.
    pub fn tick(&mut self, now: Tick) -> Vec<Envelope> {
        let mut out = std::mem::take(&mut self.pending);
        let last_ack = *self.last_ack.get_or_insert(now);
        let ack_expired = now
            .checked_since(last_ack)
            .is_some_and(|d| d > SELF_FENCE_AFTER);
        let mirror_gap_expired = self
            .map_gap_since
            .is_some_and(|g| now.checked_since(g).is_some_and(|d| d > SELF_FENCE_AFTER));
        if (ack_expired || mirror_gap_expired) && !self.cells.is_empty() {
            tracing::warn!(
                node = %self.node,
                ack_expired,
                mirror_gap_expired,
                "no heartbeat acknowledgement or mirror sync for 4 s; self-fencing every Cell"
            );
            self.cells.clear();
        }
        if self.last_heartbeat.is_none_or(|t| {
            now.checked_since(t)
                .is_some_and(|d| d >= self.cfg.heartbeat)
        }) {
            self.last_heartbeat = Some(now);
            let cells: Vec<CellLeaseToken> = self.cells.values().map(Cell::token).collect();
            out.push(Envelope {
                from: Endpoint::Worker(self.node),
                to: Endpoint::CellManager,
                lease: None,
                body: Message::Heartbeat {
                    node: self.node,
                    cells,
                },
            });
        }
        if self.ids.request_due(now) {
            out.push(Envelope {
                from: Endpoint::Worker(self.node),
                to: Endpoint::CellManager,
                lease: None,
                body: Message::IdBlockRequest { node: self.node },
            });
        }
        let inbox: Vec<Envelope> = self.inbox.drain(..).collect();
        let mut per_cell: BTreeMap<CellId, Vec<Envelope>> = BTreeMap::new();
        for env in inbox {
            let Some(env) = self.handle_worker_msg(env, now, &mut out) else {
                continue;
            };
            if let Some(c) = Self::cell_of(&env) {
                per_cell.entry(c).or_default().push(env);
            }
        }
        let ids: Vec<CellId> = self.cells.keys().copied().collect();
        for id in ids {
            let Some(mut cell) = self.cells.remove(&id) else {
                continue;
            };
            let msgs = per_cell.remove(&id).unwrap_or_default();
            let token = cell.token();
            self.slot.begin_tick();
            let mut cell_out = Vec::new();
            let mut cell_events = Vec::new();
            let result = {
                let mut ctx = TickCtx {
                    now,
                    node: self.node,
                    cfg: &self.cfg,
                    view: &self.view,
                    signer: &*self.signer,
                    hook: &mut *self.hook,
                    slot: &mut self.slot,
                    book: &self.book,
                    out: &mut cell_out,
                    events: &mut cell_events,
                };
                catch_unwind(AssertUnwindSafe(|| {
                    for m in msgs {
                        cell.handle(m, &mut ctx);
                    }
                    cell.step(&mut ctx);
                }))
            };
            for ev in cell_events {
                if self.events.len() < MAX_PENDING_EVENTS {
                    self.events.push(ev);
                }
            }
            match result {
                Ok(()) => {
                    out.extend(cell_out);
                    if cell.self_fenced {
                        tracing::warn!(cell = %id, "dropping self-fenced Cell");
                    } else if cell.drained {
                        tracing::info!(cell = %id, lease = %token.lease_epoch, "drained: final checkpoint durable, lease surrendered");
                        out.push(Envelope {
                            from: Endpoint::Worker(self.node),
                            to: Endpoint::CellManager,
                            lease: Some(token),
                            body: Message::LeaseSurrender {
                                cell: id,
                                lease_epoch: token.lease_epoch,
                                planned: true,
                                settled: cell.drain_settled,
                            },
                        });
                    } else {
                        self.cells.insert(id, cell);
                    }
                }
                Err(_) => {
                    // FAULTED: discard the Cell's state and its tick's output (I1); quarantine per Q1-Q4.
                    self.faults = self.faults.saturating_add(1);
                    let fc = self.slot.snapshot();
                    tracing::error!(cell = %id, attributed = ?fc.attributed, entity = ?fc.entity, "cell tick panicked; FAULTED");
                    for a in self.book.on_fault(id, &fc, now) {
                        let (ty, session, entity) = match &a {
                            QuarantineAction::Quarantine { session, .. } => {
                                ("flt.quarantine", Some(*session), fc.entity)
                            }
                            QuarantineAction::Lift { session, .. } => {
                                ("flt.quarantine", Some(*session), fc.entity)
                            }
                            QuarantineAction::Poison { entity, .. } => {
                                ("flt.poison", None, Some(*entity))
                            }
                            QuarantineAction::NeedsOperator { .. } => {
                                ("flt.quarantine", None, fc.entity)
                            }
                        };
                        emit(
                            &mut self.events,
                            SecurityEvent {
                                ty,
                                rule: "Q1-Q4",
                                tick: now,
                                cell: Some(id),
                                entity,
                                session,
                                sender: None,
                            },
                        );
                        out.push(Envelope {
                            from: Endpoint::Worker(self.node),
                            to: Endpoint::CellManager,
                            lease: None,
                            body: Message::Quarantine(a),
                        });
                    }
                    out.push(Envelope {
                        from: Endpoint::Worker(self.node),
                        to: Endpoint::CellManager,
                        lease: Some(token),
                        body: Message::LeaseSurrender {
                            cell: id,
                            lease_epoch: token.lease_epoch,
                            planned: false,
                            settled: false,
                        },
                    });
                }
            }
        }
        out
    }
}

fn recover(cell: CellId, lease_epoch: vn_types::LeaseEpoch) -> Envelope {
    Envelope {
        from: Endpoint::Cell(cell),
        to: Endpoint::Store,
        lease: None,
        body: Message::CheckpointRecover { cell, lease_epoch },
    }
}
