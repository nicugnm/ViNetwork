// SPDX-License-Identifier: MIT OR Apache-2.0
//! A bus-side test gateway: a node with role `gateway` on the real bus (contracts §3.3, A2, A3; ADR-0002 §D9).
//!
//! | Piece | Real or stand-in |
//! |---|---|
//! | bus link, mTLS identity, receiver-side authorization of every frame it receives | real (`vn-bus`) |
//! | partition-map mirror and lease view (from the cell manager's `PartitionMapDelta`) | real (`vn_bus::MapMirror`) |
//! | Cell stream mirrors (`CellSubscribe` → RESYNC keyframe → per-tick `CellDelta`) | real (`vn_repl::StreamMirror`) |
//! | A3 receiver view: +1 with link, gaps, unseen-spawn rule, `AuthorityRecord` acceptance | real (`vn_repl::AuthorityView` over `vn_cell_worker::ClusterView`, the context Cells use) |
//! | gap answers (`AuthorityFetch` → cm chain walk → cm-signed `AuthorityRecord`) | real (`CmBus`) |
//! | routing owner updates (`ClientBatch` to the holder of the verified authority Cell; buffered ≤2 s during a gap) | test logic, written to the rules of A3 and §5.2 (at-most-once) |
//! | client sessions (netcode, channels, interest, wire ids) | not here: that is `vn_gateway::Edge`, whose bus side still uses local shims |
//!
//! Routing rule: an owner update goes to the node holding the entity's **verified** authority Cell, and only while
//! the entity is on a stream this gateway subscribes to. While the view has the entity unknown (a gap with a fetch
//! outstanding) updates wait up to 2 s and then expire. Anything else is counted as unroutable and dropped.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use vn_bus::msg::{CellSubscribe, CellUnsubscribe, MapChange};
use vn_bus::receiver::{AuthorityChanged, AuthorityRecord, ClientBatch, ClientItem};
use vn_bus::{Bus, BusMessage, Inbox, MapMirror, SendMeta};
use vn_cell_worker::{CertKeyRing, ClusterView};
use vn_repl::{
    AuthorityFetch, AuthorityView, KinematicQuant, Kinematics, Outcome, ReplEvent, StreamMirror,
    Verdict, ViewConfig,
};
use vn_spatial::{CellLease, PartitionMap};
use vn_types::{
    BoundedBytes, BoundedVec, CellId, EntityId, LeaseEpoch, NodeId, OwnershipEpoch, SessionId,
    Tick, TickSpan,
};

/// How long an owner update waits for a gap's answer (ADR-0003 §D7 "≤2 s"; contracts §5.2 at-most-once).
pub const BUFFER_FOR: TickSpan = TickSpan::from_secs(2);
/// Most updates buffered per entity. `[INVENTED]`.
const MAX_BUFFER: usize = 64;
/// Fetch request deadline. `[INVENTED]`.
const FETCH_TIMEOUT: Duration = Duration::from_secs(3);
/// Ticks between re-subscriptions of a Cell whose stream broke. `[INVENTED]`.
const RESUBSCRIBE_EVERY: u64 = 10;

/// One owner update as the gateway receives it from its client session.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OwnerInput {
    /// The session.
    pub session: SessionId,
    /// The owned entity.
    pub entity: EntityId,
    /// Ownership epoch the client holds.
    pub ownership: OwnershipEpoch,
    /// Owner sequence.
    pub seq: u16,
    /// Kinematics.
    pub kin: Kinematics,
}

/// What [`TestGateway::route`] did with one update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Routed {
    /// Sent to this node.
    To(NodeId),
    /// Waiting for a gap's answer.
    Buffered,
    /// Not on a subscribed stream and not being fetched.
    Unroutable,
}

/// Gateway counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GatewayStats {
    /// `ClientBatch` frames sent.
    pub routed: u64,
    /// Of those, flushed from the gap buffer after a fetch answer.
    pub routed_after_gap: u64,
    /// Updates buffered during a gap.
    pub buffered: u64,
    /// Buffered updates that expired.
    pub expired: u64,
    /// Updates for entities on no subscribed stream.
    pub unroutable: u64,
    /// Send errors (backpressure, closed link).
    pub send_errors: u64,
    /// `CellDelta` frames applied.
    pub deltas: u64,
    /// RESYNC keyframes applied.
    pub keyframes: u64,
    /// Stream discontinuities (re-subscribed).
    pub stream_breaks: u64,
    /// Verdicts that were gaps.
    pub gaps: u64,
    /// Verdicts that waited for the map.
    pub wait_for_map: u64,
    /// Fetches sent to the cell manager.
    pub fetches: u64,
    /// Fetches that failed (deadline, `Busy`, refused).
    pub fetch_failures: u64,
    /// `AuthorityRecord`s the view accepted.
    pub records_accepted: u64,
    /// `AuthorityRecord`s the view did not accept (late, not ours, restated).
    pub records_other: u64,
    /// `CellSubscribe` frames sent.
    pub subscribes: u64,
    /// Partition-map deltas applied.
    pub maps: u64,
    /// EntityId block notices recorded.
    pub id_blocks: u64,
}

type FetchResult = (EntityId, Result<AuthorityRecord, String>);

/// The test gateway.
pub struct TestGateway {
    /// This gateway's node.
    pub node: NodeId,
    bus: Bus,
    inbox: Inbox,
    cm: NodeId,
    mirror: Arc<MapMirror>,
    ctx: ClusterView,
    /// The A3 view.
    pub view: AuthorityView,
    quant: KinematicQuant,
    streams: BTreeMap<CellId, StreamMirror>,
    subscribed: BTreeSet<CellId>,
    sub_sent: BTreeMap<CellId, (NodeId, LeaseEpoch, Tick)>,
    in_stream: HashMap<EntityId, CellId>,
    pending: HashMap<EntityId, VecDeque<(Tick, OwnerInput)>>,
    fetch_tx: mpsc::UnboundedSender<FetchResult>,
    fetch_rx: mpsc::UnboundedReceiver<FetchResult>,
    /// Counters.
    pub stats: GatewayStats,
    /// Security events the A3 view raised (A3: only for pair violations, invalid links, refuted claims and failed
    /// Resolves; gaps and fetches never raise one).
    pub events: Vec<ReplEvent>,
    /// Entities whose gap was answered by an accepted `AuthorityRecord`, with the epoch it named.
    pub resolved_gaps: Vec<(EntityId, vn_types::AuthorityEpoch, CellId)>,
    /// Why the last stream broke (diagnostics).
    pub last_break: Option<String>,
}

impl core::fmt::Debug for TestGateway {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TestGateway")
            .field("node", &self.node)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl TestGateway {
    /// A gateway on `bus` (whose lease view must be `mirror`), fetching from the cell manager `cm`.
    pub fn new(
        bus: Bus,
        mirror: Arc<MapMirror>,
        cm: NodeId,
        map: PartitionMap,
        quant: KinematicQuant,
    ) -> Self {
        let inbox = bus.take_inbox().expect("fresh bus");
        let keys = Arc::new(CertKeyRing::new(bus.peer_keys().clone(), cm));
        let (fetch_tx, fetch_rx) = mpsc::unbounded_channel();
        Self {
            node: bus.local().node(),
            bus,
            inbox,
            cm,
            mirror,
            ctx: ClusterView::new(map, keys),
            view: AuthorityView::new(ViewConfig::default()),
            quant,
            streams: BTreeMap::new(),
            subscribed: BTreeSet::new(),
            sub_sent: BTreeMap::new(),
            in_stream: HashMap::new(),
            pending: HashMap::new(),
            fetch_tx,
            fetch_rx,
            stats: GatewayStats::default(),
            events: Vec::new(),
            resolved_gaps: Vec::new(),
            last_break: None,
        }
    }

    /// The bus.
    pub fn bus(&self) -> &Bus {
        &self.bus
    }

    /// Subscribes to `cells` (sent on the next [`step`](Self::step) to each Cell's current holder).
    pub fn subscribe(&mut self, cells: impl IntoIterator<Item = CellId>) {
        self.subscribed.extend(cells);
    }

    /// Stops following `cell`.
    pub fn unsubscribe(&mut self, cell: CellId, now: Tick) {
        self.subscribed.remove(&cell);
        if let Some((holder, _, _)) = self.sub_sent.remove(&cell)
            && let Some(link) = self.bus.link_to(holder)
        {
            let _ = link.try_send(
                &CellUnsubscribe {
                    cells: BoundedVec::new(vec![cell]).unwrap(),
                },
                SendMeta::at(now),
            );
        }
        self.streams.remove(&cell);
        self.in_stream.retain(|_, c| *c != cell);
    }

    /// The Cells this gateway follows.
    pub fn subscribed(&self) -> &BTreeSet<CellId> {
        &self.subscribed
    }

    /// The Cell whose stream currently carries `entity`, if any.
    pub fn stream_of(&self, entity: EntityId) -> Option<CellId> {
        self.in_stream.get(&entity).copied()
    }

    /// Entities mirrored on `cell`'s stream.
    pub fn mirrored(&self, cell: CellId) -> usize {
        self.streams.get(&cell).map_or(0, |m| m.entities().len())
    }

    /// One step: map, id blocks, streams, fetch answers, due fetch retries, subscriptions, buffer expiry.
    pub fn step(&mut self, now: Tick) {
        while let Some(inb) = self.inbox.try_recv() {
            let from_cm = inb.peer().node() == self.cm;
            let tok = inb.header.lease;
            match inb.message {
                BusMessage::PartitionMapDelta(d) if from_cm => {
                    if let Ok(changes) = self.mirror.apply(&d) {
                        self.stats.maps += 1;
                        self.bus.lease_view_changed();
                        for c in changes {
                            match c {
                                MapChange::CellLease {
                                    cell,
                                    holder,
                                    lease_epoch,
                                    ..
                                } => self.ctx.set_lease(
                                    cell,
                                    Some(CellLease {
                                        holder,
                                        lease_epoch,
                                    }),
                                ),
                                MapChange::CellRemoved { cell } => self.ctx.set_lease(cell, None),
                                MapChange::Partition { .. } => {}
                            }
                        }
                    }
                }
                BusMessage::CellFenced(f) if from_cm => {
                    self.mirror.remove(f.cell, f.lease_epoch);
                    self.bus.lease_view_changed();
                    self.ctx.set_lease(f.cell, None);
                }
                BusMessage::EntityIdBlockNotice(n) if from_cm => {
                    self.stats.id_blocks += 1;
                    self.ctx.add_block(n.block, now);
                }
                BusMessage::CellDelta(d) => self.on_delta(tok, &d, now),
                BusMessage::Resync(k) => self.on_keyframe(tok, &k, now),
                _ => {}
            }
        }
        while let Ok((entity, r)) = self.fetch_rx.try_recv() {
            match r {
                Ok(rec) => {
                    let v = self.view.on_record(&self.ctx, &rec, now);
                    if v.outcome == Outcome::Accepted {
                        self.stats.records_accepted += 1;
                        self.resolved_gaps
                            .push((entity, rec.body.epoch, rec.body.holder.cell));
                        self.flush(entity, now);
                    } else {
                        self.stats.records_other += 1;
                    }
                    self.verdict(v, now);
                }
                Err(_) => self.stats.fetch_failures += 1,
            }
        }
        let mut due = Vec::new();
        self.view.due_fetches(now, &mut due);
        for f in due {
            self.send_fetch(f, now);
        }
        self.resubscribe(now);
        self.expire(now);
    }

    /// Routes one owner update (see the module docs for the rule).
    pub fn route(&mut self, u: OwnerInput, now: Tick) -> Routed {
        if self.in_stream.contains_key(&u.entity)
            && let Some(rec) = self.view.verified(u.entity).copied()
            && let Some(node) = self
                .mirror
                .cell(rec.holder.cell)
                .filter(|m| m.lease_epoch == rec.holder.lease_epoch)
                .map(|m| m.holder)
        {
            self.send_batch(node, &u, now);
            return Routed::To(node);
        }
        if self.view.is_unknown(u.entity) {
            let q = self.pending.entry(u.entity).or_default();
            if q.len() >= MAX_BUFFER {
                q.pop_front();
                self.stats.expired += 1;
            }
            q.push_back((now, u));
            self.stats.buffered += 1;
            return Routed::Buffered;
        }
        self.stats.unroutable += 1;
        Routed::Unroutable
    }

    fn send_batch(&mut self, node: NodeId, u: &OwnerInput, now: Tick) {
        let Some(link) = self.bus.link_to(node) else {
            self.stats.send_errors += 1;
            return;
        };
        let record = vn_types::codec::encode_to_vec(&u.kin, 256).expect("kinematics encode");
        let item = ClientItem::OwnerUpdate {
            entity: u.entity,
            ownership_epoch: u.ownership,
            owner_seq: u.seq,
            record: BoundedBytes::new(record).expect("record fits"),
        };
        let batch = ClientBatch {
            session: u.session,
            tick: now,
            items: BoundedVec::new(vec![item]).expect("one item"),
        };
        match link.try_send(&batch, SendMeta::at(now)) {
            Ok(()) => self.stats.routed += 1,
            Err(_) => self.stats.send_errors += 1,
        }
    }

    fn flush(&mut self, entity: EntityId, now: Tick) {
        let Some(q) = self.pending.remove(&entity) else {
            return;
        };
        for (t, u) in q {
            if now.checked_since(t).is_some_and(|d| d > BUFFER_FOR) {
                self.stats.expired += 1;
                continue;
            }
            if let Routed::To(_) = self.route(u, now) {
                self.stats.routed_after_gap += 1;
            }
        }
    }

    fn expire(&mut self, now: Tick) {
        let mut expired = 0u64;
        self.pending.retain(|_, q| {
            while q
                .front()
                .is_some_and(|(t, _)| now.checked_since(*t).is_some_and(|d| d > BUFFER_FOR))
            {
                q.pop_front();
                expired += 1;
            }
            !q.is_empty()
        });
        self.stats.expired += expired;
    }

    fn resubscribe(&mut self, now: Tick) {
        let cells: Vec<CellId> = self.subscribed.iter().copied().collect();
        for cell in cells {
            let Some(m) = self.mirror.cell(cell) else {
                continue;
            };
            let same = matches!(self.sub_sent.get(&cell),
                Some((h, e, _)) if *h == m.holder && *e == m.lease_epoch);
            let due = if same {
                // Same lease: re-send only while no keyframe arrived (or the stream broke), every few ticks.
                !self.streams.contains_key(&cell)
                    && self.sub_sent.get(&cell).is_some_and(|(_, _, t)| {
                        now.checked_since(*t)
                            .is_none_or(|d| d.get() >= RESUBSCRIBE_EVERY)
                    })
            } else {
                true
            };
            if !due {
                continue;
            }
            let Some(link) = self.bus.link_to(m.holder) else {
                continue;
            };
            if !same {
                // A new lease or holder starts a new stream: the next frame is its keyframe.
                self.streams.remove(&cell);
                self.in_stream.retain(|_, c| *c != cell);
            } else {
                // A Cell ignores `Subscribe` from a current subscriber and gateways have no bus RESYNC request,
                // so a broken stream is restarted as unsubscribe + subscribe (same FIFO link, so in order).
                let _ = link.try_send(
                    &CellUnsubscribe {
                        cells: BoundedVec::new(vec![cell]).unwrap(),
                    },
                    SendMeta::at(now),
                );
            }
            let msg = CellSubscribe {
                cells: BoundedVec::new(vec![cell]).unwrap(),
                from_tick: now,
            };
            if link.try_send(&msg, SendMeta::at(now)).is_ok() {
                self.stats.subscribes += 1;
                self.sub_sent.insert(cell, (m.holder, m.lease_epoch, now));
            }
        }
    }

    fn send_fetch(&mut self, f: AuthorityFetch, now: Tick) {
        let Some(link) = self.bus.link_to(self.cm) else {
            self.stats.fetch_failures += 1;
            return;
        };
        self.stats.fetches += 1;
        let tx = self.fetch_tx.clone();
        let meta = SendMeta::at(now);
        tokio::spawn(async move {
            let r = link
                .request(&f, meta, FETCH_TIMEOUT)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send((f.entity, r));
        });
    }

    fn verdict(&mut self, v: Verdict, now: Tick) {
        if let Some(ev) = v.event {
            self.events.push(ev);
        }
        match v.outcome {
            Outcome::Gap => self.stats.gaps += 1,
            Outcome::WaitForMap => self.stats.wait_for_map += 1,
            _ => {}
        }
        if let Some(f) = v.fetch {
            self.send_fetch(f, now);
        }
    }

    fn on_delta(
        &mut self,
        tok: Option<vn_types::CellLeaseToken>,
        d: &vn_bus::receiver::CellDelta,
        now: Tick,
    ) {
        let Some(tok) = tok else { return };
        if !self.subscribed.contains(&d.cell) {
            return;
        }
        let Some(mirror) = self.streams.get_mut(&d.cell) else {
            // No keyframe yet on this lease: wait for the RESYNC the subscription asked for.
            return;
        };
        let auth: Vec<AuthorityChanged> = match mirror.apply_delta(d) {
            Ok(a) => a.to_vec(),
            Err(err) => {
                self.stats.stream_breaks += 1;
                self.last_break = Some(format!(
                    "{err} (cell {}, delta {}..{}, lease {:?}/{:?})",
                    d.cell,
                    d.prev_tick.get(),
                    d.tick.get(),
                    d.lease_epoch,
                    tok.lease_epoch
                ));
                self.streams.remove(&d.cell);
                if let Some(s) = self.sub_sent.get_mut(&d.cell) {
                    // Force a re-subscription on the next step.
                    s.2 = Tick::ZERO;
                }
                return;
            }
        };
        self.stats.deltas += 1;
        let mut with_auth: HashSet<EntityId> = HashSet::new();
        for ac in &auth {
            with_auth.insert(ac.entity);
            let v = self.view.on_authority_changed(&self.ctx, tok, ac, now);
            self.verdict(v, now);
        }
        for id in d.removed.iter() {
            if self.in_stream.get(id) == Some(&d.cell) {
                self.in_stream.remove(id);
            }
        }
        let kins: Vec<(EntityId, u8, Kinematics)> = {
            let m = &self.streams[&d.cell];
            d.upserts
                .iter()
                .filter_map(|u| {
                    m.entities()
                        .get(&u.entity)
                        .map(|e| (u.entity, u.mask, self.quant.dequantize(&e.kin)))
                })
                .collect()
        };
        for (e, mask, kin) in kins {
            self.in_stream.insert(e, d.cell);
            if with_auth.contains(&e) {
                continue;
            }
            let speed = (kin.vel.x * kin.vel.x + kin.vel.y * kin.vel.y).sqrt();
            let v = if mask == u8::MAX
                && self.view.last_verified(e).is_none()
                && !self.view.is_unknown(e)
            {
                self.view.on_spawn(&self.ctx, tok, e, kin.pos, now)
            } else {
                self.view.observe(e, tok, None, kin.pos, speed, d.tick, now)
            };
            self.verdict(v, now);
        }
    }

    fn on_keyframe(
        &mut self,
        tok: Option<vn_types::CellLeaseToken>,
        k: &vn_bus::receiver::Keyframe,
        now: Tick,
    ) {
        let Some(tok) = tok else { return };
        if !self.subscribed.contains(&k.cell) {
            return;
        }
        let mirror = self
            .streams
            .entry(k.cell)
            .or_insert_with(|| StreamMirror::new(k.cell, tok.lease_epoch, 1 << 14));
        mirror.rebind(k.lease_epoch);
        if mirror.apply_keyframe(k).is_err() {
            self.streams.remove(&k.cell);
            return;
        }
        self.stats.keyframes += 1;
        let cell = k.cell;
        self.in_stream.retain(|_, c| *c != cell);
        for e in k.entries.iter() {
            self.in_stream.insert(e.entity, cell);
            let pos = self.quant.dequantize(&e.kin).pos;
            let v = if let Some(link) = e.link {
                let ac = AuthorityChanged {
                    entity: e.entity,
                    epoch: e.epoch,
                    holder: tok,
                    previous: e.previous,
                    position: pos,
                    tick: k.tick,
                    link,
                };
                self.view.on_keyframe_entry(&self.ctx, tok, &ac, now)
            } else {
                self.view
                    .on_ghost(&self.ctx, tok, e.entity, e.epoch, pos, 0.0, k.tick, now)
            };
            self.verdict(v, now);
        }
    }
}
