// SPDX-License-Identifier: MIT OR Apache-2.0
//! The gateway role (contracts rev 3 §3.1 `gateway`: netcode sessions, channels, interest, encoding, wire ids, IDL
//! validation, receipts, routing; holds sessions and mirrors, **no authority**, A2).
//!
//! A sans-I/O state machine: the edge child feeds it transport events (from `vn-net`), Cell streams and
//! control-plane messages (from `vn-bus`) and the clock, and executes the [`Effect`]s it queues. Two clocks drive
//! it independently: [`Gateway::tick`] at the 30 Hz world tick (batches, fetches, sweeps, 4 Hz interest, 2 Hz
//! subscriptions) and [`Gateway::poll_frames`] at the 20 Hz per-client frame grid.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_types::{
    CellId, CellLeaseToken, ClientSlot, EntityId, LeaseEpoch, NodeId, OwnershipEpoch, PlayerId,
    SessionId, SpaceId, Tick, Vec3, WorldId,
};

use crate::attribution::{
    Attribution, DigestDropList, FaultReport, InputDigest, InputKind, InputSlots, contain,
    normalised_digest,
};
use crate::authority::{
    AuthorityConfig, AuthorityRecord, AuthorityVerifier, AuthorityView, ChangeOutcome,
    FetchRequest, RecordOutcome,
};
use crate::batch::{BatchBuilder, BatchItem, ClientBatch, ItemKind, ServiceEvent};
use crate::bucket::{Rate, TokenBucket};
use crate::caps::{CapConfig, CapKind, CapVerdict, InboundLimiter, ReassemblyBudget};
use crate::encode::{AbsoluteEncoder, ControlOut, RecordEncoder};
use crate::events::{EventRegistry, EventReject, EventTarget, SessionEventRates, decode_event};
use crate::frame::{
    DownBudget, Frame, OutQueues, Shares, build_frame, next_frame_after, pacing_offset,
};
use crate::interest::{Candidate, ClientView, InterestConfig, Viewer};
use crate::mirror::{CellDeltaIn, Mirror};
use crate::partition::{PartitionUpdate, PartitionView};
use crate::paths::{PathConfig, PathState, Promotion, RebindOutcome};
use crate::security::{AggregatedEvent, SecurityAction, SecurityEvent, SecurityLog, Severity};
use crate::session::{BindResult, CloseReason, Hello, PendingItem, Session, SessionState};
use crate::types::{Channel, ConnId, speed};
use crate::wireid::WireIdPermutation;

/// Issues route tickets (the route-ticket codec lives with `vn-net`/`vn-relay`; contracts B2 keeps it out of this
/// crate, so the edge child injects it).
pub trait RouteTicketIssuer {
    /// A sealed ticket for `(session, conn_tag, generation)`.
    fn issue(&self, session: SessionId, conn_tag: u64, generation: u16) -> Vec<u8>;
}

/// An issuer that issues nothing (tests, or a deployment without REBIND).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoTickets;

impl RouteTicketIssuer for NoTickets {
    fn issue(&self, _: SessionId, _: u64, _: u16) -> Vec<u8> {
        Vec::new()
    }
}

/// Gateway configuration (`[INVENTED]` defaults from the cited clauses).
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// This gateway's node id (also its route-ticket `gateway_id`).
    pub gateway: NodeId,
    /// The world.
    pub world: WorldId,
    /// Session capacity (ADR-0003 §D12: 5,000 planning, 10,000 target per 16-core gateway).
    pub max_sessions: usize,
    /// CONNECTED/binding timeout (ADR-0002 §D4: 10 s).
    pub bind_timeout: Duration,
    /// Inbound caps (§5.11).
    pub caps: CapConfig,
    /// Interest selection.
    pub interest: InterestConfig,
    /// Interest selection interval per client (4 Hz).
    pub interest_interval: Duration,
    /// Subscription recomputation interval (2 Hz).
    pub subscription_interval: Duration,
    /// Extra radius for Cell subscriptions beyond R + 25 m (ghost lead).
    pub subscription_margin: f32,
    /// Keep an unneeded subscription this long (avoids flapping).
    pub unsubscribe_linger: Duration,
    /// Frame channel shares.
    pub shares: Shares,
    /// Downstream cap (32 KB/s).
    pub down_cap: f64,
    /// Downstream floor (8 KB/s).
    pub down_floor: f64,
    /// Outbound reliable queue cap per channel per session.
    pub out_queue_bytes: usize,
    /// A3 view.
    pub authority: AuthorityConfig,
    /// Inputs buffered while the target's authority is unknown.
    pub pending_max: usize,
    /// How long they wait.
    pub pending_ttl: Duration,
    /// Owner updates per entity (`up_hz × 1.1` = 33/s at 30 Hz).
    pub owner_rate: Rate,
    /// Largest owner record.
    pub max_owner_record: usize,
    /// Largest INPUT body.
    pub max_input: usize,
    /// Mirror capacity.
    pub mirror_max: usize,
    /// Mirror entries not updated for this long are pruned.
    pub mirror_stale: Duration,
    /// F-7 digest drop list TTL (30 min) and capacity.
    pub digest_drop_ttl: Duration,
    /// F-7 capacity.
    pub digest_drop_capacity: usize,
    /// K for clients whose class is not known yet.
    pub default_class_k: usize,
}

impl GatewayConfig {
    /// Defaults for `gateway` in `world`.
    pub fn new(gateway: NodeId, world: WorldId) -> Self {
        Self {
            gateway,
            world,
            max_sessions: 10_000,
            bind_timeout: Duration::from_secs(10),
            caps: CapConfig::default(),
            interest: InterestConfig::default(),
            interest_interval: Duration::from_millis(250),
            subscription_interval: Duration::from_millis(500),
            subscription_margin: 100.0,
            unsubscribe_linger: Duration::from_secs(2),
            shares: Shares::default(),
            down_cap: 32.0 * 1024.0,
            down_floor: 8.0 * 1024.0,
            out_queue_bytes: 256 * 1024,
            authority: AuthorityConfig::default(),
            pending_max: 64,
            pending_ttl: Duration::from_secs(2),
            owner_rate: Rate::new(33.0, 33.0),
            max_owner_record: 256,
            max_input: 64,
            mirror_max: 200_000,
            mirror_stale: Duration::from_secs(5),
            digest_drop_ttl: Duration::from_secs(30 * 60),
            digest_drop_capacity: 1024,
            default_class_k: 128,
        }
    }
}

/// What the gateway asks its host to do.
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    /// Send a frame to a client (`vn-net` packs it into datagrams).
    Send {
        /// Connection.
        conn: ConnId,
        /// Frame.
        frame: Frame,
    },
    /// Close a connection (a `Kick` was queued on CONTROL first where the session was bound).
    Disconnect {
        /// Connection.
        conn: ConnId,
        /// Why.
        reason: CloseReason,
    },
    /// `SessionBind` to `auth`.
    SessionBind {
        /// Connection.
        conn: ConnId,
        /// Session.
        session: SessionId,
        /// The Hello to check against the `/join` record.
        hello: Hello,
    },
    /// A session ended (to `auth` and the cell manager: linger, lock records).
    SessionClosed {
        /// Session.
        session: SessionId,
        /// Player.
        player: Option<PlayerId>,
        /// Why.
        reason: CloseReason,
    },
    /// Subscribe to a Cell stream (`vn-bus`).
    Subscribe(CellId),
    /// Unsubscribe from a Cell stream.
    Unsubscribe(CellId),
    /// A client batch for a Cell.
    ToCell(ClientBatch),
    /// A `client->service` event.
    ToService(ServiceEvent),
    /// An authority fetch to the cell manager.
    AuthorityFetch(FetchRequest),
    /// A security event window.
    Security(AggregatedEvent),
    /// Send a PATH challenge (`kind 0, rebind_id, value`) to a REBIND candidate address only (T9).
    PathChallenge {
        /// Connection.
        conn: ConnId,
        /// Candidate address.
        addr: SocketAddr,
        /// Rebind id.
        rebind_id: u64,
        /// Challenge value.
        value: u64,
    },
    /// A candidate path was promoted: move downstream to `to` (and tell the relay with the `validated` flag).
    PathPromoted {
        /// Connection.
        conn: ConnId,
        /// Previous address.
        from: SocketAddr,
        /// New address.
        to: SocketAddr,
        /// New path generation (a fresh route ticket follows on CONTROL).
        generation: u16,
    },
}

/// Counters.
#[derive(Debug, Default, Clone)]
pub struct GatewayStats {
    /// Events routed to Cells.
    pub events_to_cells: u64,
    /// Events routed to services.
    pub events_to_services: u64,
    /// Owner updates routed.
    pub owner_updates: u64,
    /// Inputs dropped by caps, schemas or rates.
    pub inputs_rejected: u64,
    /// Inputs that waited for an authority fetch.
    pub inputs_buffered: u64,
    /// Buffered inputs that expired.
    pub inputs_expired: u64,
    /// Frames built.
    pub frames: u64,
    /// Panics contained.
    pub panics: u64,
}

#[derive(Debug, Clone, Copy)]
struct SubState {
    wanted: Instant,
}

/// The gateway.
pub struct Gateway {
    cfg: GatewayConfig,
    epoch: Instant,
    sessions: HashMap<ConnId, Session>,
    by_session: HashMap<SessionId, ConnId>,
    by_entity: HashMap<EntityId, ConnId>,
    slots: InputSlots,
    partition: PartitionView,
    authority: AuthorityView,
    mirror: Mirror,
    verifier: Box<dyn AuthorityVerifier + Send>,
    tickets: Box<dyn RouteTicketIssuer + Send>,
    encoder: Box<dyn RecordEncoder + Send>,
    registry: EventRegistry,
    wire: WireIdPermutation,
    subs: HashMap<CellId, SubState>,
    next_subs: Instant,
    next_slow: Instant,
    batches: BatchBuilder,
    drop_list: DigestDropList,
    security: SecurityLog,
    reassembly: ReassemblyBudget,
    effects: Vec<Effect>,
    latest_tick: Tick,
    stats: GatewayStats,
    /// Fault injection for the I1 containment test: events of this type panic inside the containment unit.
    #[cfg(test)]
    pub(crate) inject_panic_type: Option<u16>,
}

impl core::fmt::Debug for Gateway {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Gateway")
            .field("gateway", &self.cfg.gateway)
            .field("sessions", &self.sessions.len())
            .field("mirrored", &self.mirror.len())
            .field("subscriptions", &self.subs.len())
            .finish_non_exhaustive()
    }
}

fn kick_bytes(reason: CloseReason) -> Vec<u8> {
    ControlOut::Kick {
        reason: reason.code(),
    }
    .encode()
}

impl Gateway {
    /// A gateway with an event registry (from the IDL), an A3 verifier, a route-ticket issuer and the wire-id key.
    pub fn new(
        cfg: GatewayConfig,
        registry: EventRegistry,
        verifier: Box<dyn AuthorityVerifier + Send>,
        tickets: Box<dyn RouteTicketIssuer + Send>,
        wire_key: [u8; 32],
        now: Instant,
    ) -> Self {
        Self {
            slots: InputSlots::new(cfg.max_sessions),
            authority: AuthorityView::new(cfg.authority),
            mirror: Mirror::new(cfg.mirror_max),
            drop_list: DigestDropList::new(cfg.digest_drop_ttl, cfg.digest_drop_capacity),
            reassembly: ReassemblyBudget::new(cfg.caps),
            epoch: now,
            sessions: HashMap::new(),
            by_session: HashMap::new(),
            by_entity: HashMap::new(),
            partition: PartitionView::new(),
            verifier,
            tickets,
            encoder: Box::new(AbsoluteEncoder),
            registry,
            wire: WireIdPermutation::new(wire_key),
            subs: HashMap::new(),
            next_subs: now,
            next_slow: now,
            batches: BatchBuilder::default(),
            security: SecurityLog::default(),
            effects: Vec::new(),
            latest_tick: Tick::new(0),
            stats: GatewayStats::default(),
            #[cfg(test)]
            inject_panic_type: None,
            cfg,
        }
    }

    /// Replaces the snapshot record encoder (e.g. `vn-repl`'s delta encoder once exported).
    pub fn set_encoder(&mut self, enc: Box<dyn RecordEncoder + Send>) {
        self.encoder = enc;
    }

    /// Configuration.
    pub fn config(&self) -> &GatewayConfig {
        &self.cfg
    }

    /// Counters.
    pub fn stats(&self) -> &GatewayStats {
        &self.stats
    }

    /// The A3 view (inspection).
    pub fn authority(&self) -> &AuthorityView {
        &self.authority
    }

    /// The mirror (inspection).
    pub fn mirror(&self) -> &Mirror {
        &self.mirror
    }

    /// The partition map copy.
    pub fn partition(&self) -> &PartitionView {
        &self.partition
    }

    /// The A3 verifier, for the host to feed keys, decisions and id blocks.
    pub fn verifier_mut(&mut self) -> &mut (dyn AuthorityVerifier + Send) {
        self.verifier.as_mut()
    }

    /// Reassembly accounting for `vn-net` (§5.11 gateway-wide cap).
    pub fn reassembly_mut(&mut self) -> &mut ReassemblyBudget {
        &mut self.reassembly
    }

    /// A session by connection.
    pub fn session(&self, conn: ConnId) -> Option<&Session> {
        self.sessions.get(&conn)
    }

    /// Number of sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Current Cell subscriptions.
    pub fn subscriptions(&self) -> Vec<CellId> {
        let mut v: Vec<CellId> = self.subs.keys().copied().collect();
        v.sort_unstable();
        v
    }

    /// Takes the queued effects.
    pub fn drain_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.effects)
    }

    fn security(&mut self, ev: SecurityEvent, now: Instant) {
        self.security.emit(ev, now);
    }

    fn close(&mut self, conn: ConnId, reason: CloseReason, now: Instant) {
        let Some(s) = self.sessions.remove(&conn) else {
            return;
        };
        self.by_session.remove(&s.session);
        if let Some(e) = s.entity {
            self.by_entity.remove(&e);
            self.authority.set_interested(e, false, now);
        }
        self.slots.free(s.slot);
        self.reassembly.close(conn);
        if matches!(s.state, SessionState::Bound) && reason != CloseReason::ClientGone {
            // Best effort: a Kick on CONTROL ahead of the disconnect.
            let mut f = Frame::default();
            f.messages.push((Channel::Control, kick_bytes(reason)));
            self.effects.push(Effect::Send { conn, frame: f });
        }
        if reason != CloseReason::ClientGone {
            self.effects.push(Effect::Disconnect { conn, reason });
        }
        self.effects.push(Effect::SessionClosed {
            session: s.session,
            player: s.player,
            reason,
        });
        tracing::debug!(target: "vn::gateway", session = s.session.get(), ?reason, "session closed");
    }

    // ------------------------------------------------------------------------------------------------------------
    // Transport events (vn-net)
    // ------------------------------------------------------------------------------------------------------------

    /// netcode CONNECTED for `session` from `addr`.
    pub fn on_connected(
        &mut self,
        conn: ConnId,
        session: SessionId,
        addr: SocketAddr,
        now: Instant,
    ) {
        if self.by_session.contains_key(&session) || self.sessions.contains_key(&conn) {
            self.effects.push(Effect::Disconnect {
                conn,
                reason: CloseReason::Duplicate,
            });
            return;
        }
        if self.sessions.len() >= self.cfg.max_sessions {
            self.effects.push(Effect::Disconnect {
                conn,
                reason: CloseReason::Full,
            });
            return;
        }
        let Some(slot) = self.slots.alloc() else {
            self.effects.push(Effect::Disconnect {
                conn,
                reason: CloseReason::Full,
            });
            return;
        };
        let pacing = pacing_offset(session);
        self.sessions.insert(
            conn,
            Session {
                conn,
                session,
                addr,
                state: SessionState::Connected { since: now },
                player: None,
                slot,
                entity: None,
                space: SpaceId::BASE,
                k: self.cfg.default_class_k.min(self.cfg.interest.k_max),
                forward: None,
                limiter: InboundLimiter::new(self.cfg.caps),
                rates: SessionEventRates::default(),
                view: ClientView::new(),
                queues: OutQueues::new(self.cfg.out_queue_bytes),
                down: DownBudget::new(self.cfg.down_cap, self.cfg.down_floor),
                pacing,
                next_frame: next_frame_after(self.epoch, pacing, now),
                next_interest: now,
                pending: VecDeque::new(),
                owner_rates: HashMap::new(),
                paths: PathState::new(PathConfig::default(), addr, u64::from(slot.index)),
            },
        );
        self.by_session.insert(session, conn);
    }

    /// The client's `Hello`.
    pub fn on_hello(&mut self, conn: ConnId, hello: Hello, now: Instant) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        match s.state {
            SessionState::Connected { .. } => {
                s.state = SessionState::Binding { since: now };
                let session = s.session;
                self.effects.push(Effect::SessionBind {
                    conn,
                    session,
                    hello,
                });
            }
            _ => {
                let session = s.session;
                self.security(
                    SecurityEvent::new(
                        "net.decode_error",
                        Severity::Low,
                        SecurityAction::Kick,
                        "ADR-0002.D4.hello_twice",
                    )
                    .session(session),
                    now,
                );
                self.close(conn, CloseReason::Protocol, now);
            }
        }
    }

    /// `auth`'s answer to `SessionBind`.
    pub fn on_session_bind(&mut self, conn: ConnId, result: BindResult, now: Instant) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if !matches!(s.state, SessionState::Binding { .. }) {
            return;
        }
        match result {
            BindResult::Bound { player, class_k } => {
                s.state = SessionState::Bound;
                s.player = Some(player);
                s.k = usize::from(class_k).clamp(1, self.cfg.interest.k_max);
                let ticket = self.tickets.issue(s.session, u64::from(s.slot.index), 0);
                let welcome = ControlOut::Welcome {
                    features: 0,
                    tick: self.latest_tick.to_wire(),
                    down_bps_16: u16::try_from((self.cfg.down_cap / 16.0) as u64)
                        .unwrap_or(u16::MAX),
                    up_hz: 20,
                    profile: 0,
                    route_ticket: ticket,
                };
                let _ = s.queues.push(Channel::Control, welcome.encode());
            }
            BindResult::Refused => self.close(conn, CloseReason::BindRefused, now),
            BindResult::Invalid => {
                let session = s.session;
                self.security(
                    SecurityEvent::new(
                        "net.handshake_reject",
                        Severity::Medium,
                        SecurityAction::Reject,
                        "T4.hello_vs_join",
                    )
                    .session(session),
                    now,
                );
                self.close(conn, CloseReason::BindInvalid, now);
            }
        }
    }

    /// The layer placer placed the session's player entity (`PlayerPlaced` on the bus; NEEDS `vn-bus` message).
    pub fn on_player_entity(
        &mut self,
        session: SessionId,
        entity: EntityId,
        space: SpaceId,
        now: Instant,
    ) {
        let Some(conn) = self.by_session.get(&session).copied() else {
            return;
        };
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if let Some(old) = s.entity.replace(entity) {
            self.by_entity.remove(&old);
            self.authority.set_interested(old, false, now);
        }
        if s.space != space {
            // L10: a Space change is a despawn/spawn set on the client.
            for (_, slot) in s.view.clear() {
                let _ = s
                    .queues
                    .push(Channel::Control, ControlOut::Despawn { slot }.encode());
            }
            s.space = space;
        }
        s.next_interest = now;
        self.by_entity.insert(entity, conn);
        self.authority.set_interested(entity, true, now);
        self.next_subs = now;
    }

    /// One datagram of `len` bytes received for `conn` (packet-level caps).
    pub fn on_datagram(&mut self, conn: ConnId, len: usize, now: Instant) -> bool {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return false;
        };
        let v = s.limiter.on_datagram(len, now);
        self.cap_verdict(conn, v, now)
    }

    fn cap_verdict(&mut self, conn: ConnId, v: CapVerdict, now: Instant) -> bool {
        let Some(s) = self.sessions.get(&conn) else {
            return false;
        };
        let session = s.session;
        match v {
            CapVerdict::Accept => true,
            CapVerdict::Drop(kind) => {
                self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
                self.security(
                    SecurityEvent::new(
                        "net.cap_exceeded",
                        Severity::Low,
                        SecurityAction::Reject,
                        kind.rule(),
                    )
                    .session(session),
                    now,
                );
                false
            }
            CapVerdict::Kick(kind) => {
                self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
                let (ty, reason) = match kind {
                    CapKind::Direction | CapKind::MessageSize => {
                        ("net.decode_error", CloseReason::Protocol)
                    }
                    _ => ("net.cap_exceeded", CloseReason::CapExceeded),
                };
                self.security(
                    SecurityEvent::new(ty, Severity::Medium, SecurityAction::Kick, kind.rule())
                        .session(session),
                    now,
                );
                self.close(conn, reason, now);
                false
            }
        }
    }

    /// One complete message from the client on `channel`. Each message is one containment unit (I1).
    pub fn on_message(&mut self, conn: ConnId, channel: Channel, msg: &[u8], now: Instant) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if !matches!(s.state, SessionState::Bound) {
            // Before BOUND only Hello (CONTROL) is meaningful; it arrives through `on_hello`.
            self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
            return;
        }
        let v = s.limiter.on_message(channel, msg.len(), now);
        if !self.cap_verdict(conn, v, now) {
            return;
        }
        let r = contain(|| self.dispatch(conn, channel, msg, now));
        if let Err(p) = r {
            self.stats.panics = self.stats.panics.saturating_add(1);
            let session = self.sessions.get(&conn).map(|s| s.session);
            let mut ev = SecurityEvent::new(
                "flt.quarantine",
                Severity::High,
                SecurityAction::Kick,
                "I1.gateway_item",
            )
            .detail(&p.message);
            if let Some(s) = session {
                ev = ev.session(s);
            }
            self.security(ev, now);
            self.close(conn, CloseReason::Panic, now);
        }
    }

    /// `vn-net` lost the connection.
    pub fn on_disconnected(&mut self, conn: ConnId, now: Instant) {
        self.close(conn, CloseReason::ClientGone, now);
    }

    /// Transport statistics for the downstream budget (§D7).
    pub fn on_transport_stats(
        &mut self,
        conn: ConnId,
        loss: f64,
        srtt: Duration,
        min_rtt: Duration,
        now: Instant,
    ) {
        if let Some(s) = self.sessions.get_mut(&conn) {
            s.down.on_stats(loss, srtt, min_rtt, now);
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // REBIND path validation (T9; ADR-0002 §D2.5 steps 2-4)
    // ------------------------------------------------------------------------------------------------------------

    /// Step 2, before any AEAD work: the relay's authenticated rebind frame names `session` with the ticket's
    /// `conn_tag` and `generation` and the keep-alive's clear `seq`. Returns whether `vn-net` should now verify the
    /// ticket and keep-alive with the session keys.
    pub fn on_rebind_precheck(
        &mut self,
        session: SessionId,
        conn_tag: u64,
        generation: u16,
        seq: u64,
        now: Instant,
    ) -> RebindOutcome {
        let Some(conn) = self.by_session.get(&session).copied() else {
            return RebindOutcome::Dropped(crate::paths::RebindDrop::ConnTag);
        };
        let Some(s) = self.sessions.get_mut(&conn) else {
            return RebindOutcome::Dropped(crate::paths::RebindDrop::ConnTag);
        };
        if !matches!(s.state, SessionState::Bound) {
            return RebindOutcome::Dropped(crate::paths::RebindDrop::ConnTag);
        }
        let out = s.paths.precheck(conn_tag, generation, seq, now);
        if let RebindOutcome::Dropped(d) = out {
            let session = s.session;
            let rule = match d {
                crate::paths::RebindDrop::ConnTag => "T9.conn_tag",
                crate::paths::RebindDrop::Generation => "T9.gen",
                crate::paths::RebindDrop::OldSequence => "T9.sequence",
                crate::paths::RebindDrop::Rate => "T9.rate",
            };
            self.security(
                SecurityEvent::new(
                    "net.rebind_reject",
                    Severity::Low,
                    SecurityAction::Reject,
                    rule,
                )
                .session(session),
                now,
            );
        }
        out
    }

    /// Step 3, after `vn-net` verified ticket and keep-alive: open (or supersede) the candidate at `addr`.
    pub fn on_rebind_verified(
        &mut self,
        session: SessionId,
        addr: SocketAddr,
        rebind_id: u64,
        seq: u64,
        bytes_in: u64,
        now: Instant,
    ) {
        let Some(conn) = self.by_session.get(&session).copied() else {
            return;
        };
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        let before = s.paths.supersedes();
        let value = rand::random::<u64>();
        let ch = s
            .paths
            .open_candidate(addr, rebind_id, seq, value, bytes_in, now);
        if s.paths.supersedes() > before {
            let session = s.session;
            self.security(
                SecurityEvent::new(
                    "net.rebind_supersede",
                    Severity::Info,
                    SecurityAction::None,
                    "T9.supersede",
                )
                .session(session),
                now,
            );
        }
        if let Some(c) = ch {
            self.effects.push(Effect::PathChallenge {
                conn,
                addr: c.addr,
                rebind_id: c.rebind_id,
                value: c.value,
            });
        }
    }

    /// Bytes received from a candidate address (raises its 3× budget).
    pub fn on_candidate_bytes(&mut self, conn: ConnId, addr: SocketAddr, n: u64) {
        if let Some(s) = self.sessions.get_mut(&conn) {
            s.paths.on_candidate_bytes(addr, n);
        }
    }

    /// Step 4: an AEAD-valid PATH response from `addr`.
    pub fn on_path_response(
        &mut self,
        conn: ConnId,
        addr: SocketAddr,
        rebind_id: u64,
        value: u64,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        match s.paths.on_response(addr, rebind_id, value, now) {
            Promotion::Promoted {
                from,
                to,
                generation,
            } => {
                s.addr = to;
                let ticket = self
                    .tickets
                    .issue(s.session, u64::from(s.slot.index), generation);
                if !ticket.is_empty() {
                    // TODO(M3): a dedicated RouteTicket CONTROL message once `vn-proto` defines it (ADR-0002 §D5).
                    let _ = s.queues.push(Channel::Control, ticket);
                }
                self.effects.push(Effect::PathPromoted {
                    conn,
                    from,
                    to,
                    generation,
                });
            }
            Promotion::Refused => {
                let session = s.session;
                self.security(
                    SecurityEvent::new(
                        "net.path_promote_fail",
                        Severity::Low,
                        SecurityAction::Reject,
                        "T9.echo",
                    )
                    .session(session),
                    now,
                );
            }
        }
    }

    fn poll_paths(&mut self, now: Instant) {
        for s in self.sessions.values_mut() {
            if let Some(c) = s.paths.poll(now) {
                self.effects.push(Effect::PathChallenge {
                    conn: s.conn,
                    addr: c.addr,
                    rebind_id: c.rebind_id,
                    value: c.value,
                });
            }
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // Inbound dispatch
    // ------------------------------------------------------------------------------------------------------------

    fn reject(&mut self, conn: ConnId, r: EventReject, now: Instant) {
        self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        let session = s.session;
        let (ty, rule) = r.event();
        // Rate rejections count toward the sustained-excess kick (§5.11).
        let verdict = match r {
            EventReject::Rate | EventReject::AttestCap => {
                Some(s.limiter.note_excess(CapKind::EventRate, now))
            }
            _ => None,
        };
        self.security(
            SecurityEvent::new(ty, Severity::Low, SecurityAction::Reject, rule).session(session),
            now,
        );
        if let Some(CapVerdict::Kick(_)) = verdict {
            self.security(
                SecurityEvent::new(
                    "net.cap_exceeded",
                    Severity::Medium,
                    SecurityAction::Kick,
                    "§5.11.sustained",
                )
                .session(session),
                now,
            );
            self.close(conn, CloseReason::CapExceeded, now);
        }
    }

    fn dispatch(&mut self, conn: ConnId, channel: Channel, msg: &[u8], now: Instant) {
        match channel {
            Channel::Events | Channel::ChatUi => self.on_event(conn, msg, now),
            Channel::OwnerInput => self.on_owner_input(conn, msg, now),
            Channel::Claims => {
                let digest = normalised_digest(InputKind::Claim, msg);
                self.route_to_player_cell(
                    conn,
                    digest,
                    ItemKind::Claim { body: msg.to_vec() },
                    now,
                );
            }
            // CONTROL after Hello carries nothing at M1 (TODO(M2): resource-switch acks, §5.6).
            Channel::Control => {}
            // Excluded by the limiter (direction check); unreachable for well-behaved callers.
            Channel::State | Channel::Snapshot | Channel::Bulk => {}
        }
    }

    fn on_event(&mut self, conn: ConnId, msg: &[u8], now: Instant) {
        let (type_id, payload) = match decode_event(msg) {
            Ok(x) => x,
            Err(r) => return self.reject(conn, r, now),
        };
        #[cfg(test)]
        if self.inject_panic_type == Some(type_id) {
            panic!("injected fault in event {type_id}");
        }
        let Some(schema) = self.registry.get(type_id).cloned() else {
            return self.reject(conn, EventReject::UnknownType, now);
        };
        if payload.len() > schema.max_bytes {
            return self.reject(conn, EventReject::TooLarge, now);
        }
        let digest = normalised_digest(InputKind::Event(type_id), payload);
        if self.drop_list.blocks(&digest, now) {
            return self.reject(conn, EventReject::Poisoned, now);
        }
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if !s.rates.admit(&schema, now) {
            return self.reject(conn, EventReject::Rate, now);
        }
        if schema.attest && s.limiter.on_attest(now) != CapVerdict::Accept {
            return self.reject(conn, EventReject::AttestCap, now);
        }
        // TODO(M2): generated IDL validators (range, max-len, finite floats, entity-id → EntityId) and gateway
        // receipts for `@vn attest` and every `client->service` event (P6, ADR-0002 §D3).
        match schema.target {
            EventTarget::Sim => {
                self.route_to_player_cell(
                    conn,
                    digest,
                    ItemKind::Event {
                        type_id,
                        payload: payload.to_vec(),
                    },
                    now,
                );
            }
            EventTarget::Service { service } => {
                let attribution = Attribution {
                    session: s.session,
                    slot: s.slot,
                    digest,
                };
                let key = s
                    .player
                    .map(|p| p.get().to_le_bytes().to_vec())
                    .unwrap_or_default();
                let player = s.player;
                self.stats.events_to_services = self.stats.events_to_services.saturating_add(1);
                self.effects.push(Effect::ToService(ServiceEvent {
                    service,
                    key,
                    type_id,
                    payload: payload.to_vec(),
                    attribution,
                    player,
                }));
            }
        }
    }

    /// OWNER/INPUT envelope (local `[INVENTED]` until `vn-proto`): `kind u8` (0 = OWNER, 1 = INPUT) then
    /// OWNER `slot_gen u16 ‖ ownership_epoch u16 ‖ owner_seq u16 ‖ record`, INPUT `body`.
    fn on_owner_input(&mut self, conn: ConnId, msg: &[u8], now: Instant) {
        let Some((&kind, rest)) = msg.split_first() else {
            return self.reject(conn, EventReject::Truncated, now);
        };
        match kind {
            0 => {
                let mut r = vn_types::Reader::new(rest);
                let (Ok(slot_gen), Ok(epoch), Ok(seq)) = (r.read_u16(), r.read_u16(), r.read_u16())
                else {
                    return self.reject(conn, EventReject::Truncated, now);
                };
                let record = rest.get(6..).unwrap_or(&[]);
                if record.len() > self.cfg.max_owner_record {
                    return self.reject(conn, EventReject::TooLarge, now);
                }
                let Ok(slot) = ClientSlot::from_pack12(slot_gen) else {
                    return self.reject(conn, EventReject::Truncated, now);
                };
                let Some(s) = self.sessions.get(&conn) else {
                    return;
                };
                let session = s.session;
                let Some(entity) = s.view.entity_at(slot) else {
                    // Stale slot (entity left the view): dropped silently, as a late datagram.
                    return;
                };
                let owns = self
                    .mirror
                    .get(entity)
                    .is_some_and(|m| m.owner == Some(session) || m.controller == Some(session));
                if !owns {
                    self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
                    self.security(
                        SecurityEvent::new(
                            "val.ownership_revoked",
                            Severity::Low,
                            SecurityAction::Reject,
                            "D9.owner_only",
                        )
                        .session(session)
                        .entity(entity),
                        now,
                    );
                    return;
                }
                let rate = self.cfg.owner_rate;
                let Some(s) = self.sessions.get_mut(&conn) else {
                    return;
                };
                let bucket = s
                    .owner_rates
                    .entry(entity)
                    .or_insert_with(|| TokenBucket::full(rate));
                if !bucket.try_take(rate, 1.0, now) {
                    self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
                    return; // above up_hz × 1.1: dropped (ADR-0002 §D7), not a security event per packet
                }
                let digest = normalised_digest(InputKind::Owner, record);
                if self.drop_list.blocks(&digest, now) {
                    return self.reject(conn, EventReject::Poisoned, now);
                }
                self.stats.owner_updates = self.stats.owner_updates.saturating_add(1);
                self.route_to_entity_cell(
                    conn,
                    entity,
                    digest,
                    ItemKind::Owner {
                        entity,
                        ownership_epoch: OwnershipEpoch::new(epoch),
                        owner_seq: seq,
                        record: record.to_vec(),
                    },
                    now,
                );
            }
            1 => {
                if rest.len() > self.cfg.max_input {
                    return self.reject(conn, EventReject::TooLarge, now);
                }
                let digest = normalised_digest(InputKind::Input, rest);
                self.route_to_player_cell(
                    conn,
                    digest,
                    ItemKind::Input {
                        body: rest.to_vec(),
                    },
                    now,
                );
            }
            _ => self.reject(conn, EventReject::Truncated, now),
        }
    }

    fn route_to_player_cell(
        &mut self,
        conn: ConnId,
        digest: InputDigest,
        kind: ItemKind,
        now: Instant,
    ) {
        let Some(entity) = self.sessions.get(&conn).and_then(|s| s.entity) else {
            // Not placed yet: nothing in the world can receive it (at-most-once, §5.2).
            self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
            return;
        };
        self.route_to_entity_cell(conn, entity, digest, kind, now);
    }

    fn target_cell(&self, entity: EntityId) -> Option<(CellId, LeaseEpoch)> {
        let h = self.authority.holder(entity)?;
        let c = self.partition.get(h.holder)?;
        Some((c.cell, c.lease_epoch))
    }

    fn route_to_entity_cell(
        &mut self,
        conn: ConnId,
        entity: EntityId,
        digest: InputDigest,
        kind: ItemKind,
        now: Instant,
    ) {
        let target = self.target_cell(entity);
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        let attribution = Attribution {
            session: s.session,
            slot: s.slot,
            digest,
        };
        let player = s.player;
        match target {
            Some((cell, lease)) => {
                if matches!(kind, ItemKind::Event { .. }) {
                    self.stats.events_to_cells = self.stats.events_to_cells.saturating_add(1);
                }
                let _ = self.batches.push(
                    self.cfg.gateway,
                    cell,
                    lease,
                    self.latest_tick,
                    BatchItem {
                        attribution,
                        player,
                        received: self.latest_tick,
                        kind,
                    },
                );
            }
            None => {
                // Authority unknown (gap): buffer ≤2 s while the fetch resolves it.
                self.stats.inputs_buffered = self.stats.inputs_buffered.saturating_add(1);
                if s.pending.len() >= self.cfg.pending_max {
                    let _ = s.pending.pop_front();
                    self.stats.inputs_expired = self.stats.inputs_expired.saturating_add(1);
                }
                s.pending.push_back(PendingItem {
                    at: now,
                    target: entity,
                    attribution,
                    kind,
                });
                self.authority.set_interested(entity, true, now);
            }
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // Bus input (vn-bus)
    // ------------------------------------------------------------------------------------------------------------

    /// A partition-map delta from the cell manager.
    pub fn on_partition(&mut self, u: &PartitionUpdate, now: Instant) {
        if self.partition.apply(u) {
            for c in &u.remove {
                if self.subs.remove(c).is_some() {
                    self.effects.push(Effect::Unsubscribe(*c));
                }
            }
            self.next_subs = now;
        }
    }

    /// One Cell stream message.
    pub fn on_cell_delta(&mut self, d: &CellDeltaIn, now: Instant) {
        if d.tick > self.latest_tick {
            self.latest_tick = d.tick;
        }
        for ch in &d.authority {
            let speed_hint = self
                .mirror
                .get(ch.entity)
                .map_or(0.0, |m| speed(m.velocity));
            let outcome = self.authority.on_change(
                d.sender,
                ch,
                speed_hint,
                &self.partition,
                self.verifier.as_ref(),
                now,
            );
            if let ChangeOutcome::Violation(rule) = outcome {
                let ty = if rule == "A3.resolve" {
                    "repl.resolve_fail"
                } else {
                    "repl.pair_violation"
                };
                self.security(
                    SecurityEvent::new(ty, Severity::High, SecurityAction::Reject, rule)
                        .entity(ch.entity),
                    now,
                );
            }
        }
        for sp in &d.spawns {
            let _ = self.authority.on_spawn(
                d.sender,
                d.sender_node,
                sp.entity,
                sp.epoch,
                sp.position,
                d.tick,
                &self.partition,
                self.verifier.as_ref(),
                now,
            );
            let holder = self.authority.holder(sp.entity).map(|h| h.holder);
            if self
                .mirror
                .spawn(&self.partition, d.sender, d.tick, sp, holder, now)
                && let Some(controller) = sp.controller
                && sp.flags.player
                && self.by_session.contains_key(&controller)
                && self
                    .by_session
                    .get(&controller)
                    .and_then(|c| self.sessions.get(c))
                    .is_some_and(|s| s.entity.is_none())
            {
                let space = self
                    .mirror
                    .get(sp.entity)
                    .map_or(SpaceId::BASE, |m| m.space);
                self.on_player_entity(controller, sp.entity, space, now);
            }
        }
        for u in &d.updates {
            let holder = self.authority.holder(u.entity).map(|h| h.holder);
            let h = self
                .cfg
                .authority
                .h_min
                .max(self.cfg.authority.h_per_speed * speed(u.velocity));
            if self
                .mirror
                .update(&self.partition, d.sender, d.tick, u, holder, h, now)
            {
                let _ =
                    self.authority
                        .note_update(u.entity, d.sender.cell, u.position, d.tick, now);
            }
        }
        for e in &d.despawns {
            let holder = self.authority.holder(*e).map(|h| h.holder);
            if self.mirror.despawn(d.sender.cell, *e, holder) && holder == Some(d.sender.cell) {
                self.authority.forget(*e);
            }
        }
    }

    /// The cell manager's `AuthorityRecord` answering our fetch.
    pub fn on_authority_record(&mut self, rec: &AuthorityRecord, now: Instant) {
        match self
            .authority
            .on_record(rec, &self.partition, self.verifier.as_ref(), now)
        {
            RecordOutcome::Accepted => {}
            RecordOutcome::AcceptedRefuting { claimant } => {
                self.security(
                    SecurityEvent::new(
                        "repl.pair_violation",
                        Severity::High,
                        SecurityAction::Reject,
                        "A3.refuted",
                    )
                    .entity(rec.entity)
                    .detail(&format!("claimant cell {}", claimant.get())),
                    now,
                );
            }
            RecordOutcome::Refused(_) => {}
        }
        // Start reachability from the freshest mirrored state if the holder is the reporting Cell.
        if let Some(m) = self.mirror.get(rec.entity)
            && m.cell == rec.holder
        {
            let _ = self
                .authority
                .note_update(rec.entity, m.cell, m.position, m.tick, now);
        }
        self.flush_pending(now);
    }

    /// A fault report naming sessions (Q1-Q5): quarantine the ones hosted here and drop the digest (F-7).
    pub fn on_fault_report(&mut self, r: &FaultReport, now: Instant) {
        if let Some(d) = r.digest {
            self.drop_list.add(d, now);
        }
        for s in &r.sessions {
            if let Some(conn) = self.by_session.get(s).copied() {
                let player = self.sessions.get(&conn).and_then(|x| x.player);
                self.security(
                    SecurityEvent::new(
                        "flt.quarantine",
                        Severity::High,
                        SecurityAction::Quarantine,
                        "Q2",
                    )
                    .session(*s)
                    .player(player)
                    .detail(&format!("cell {}", r.cell.get())),
                    now,
                );
                self.close(conn, CloseReason::Quarantine, now);
            }
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // Clocks
    // ------------------------------------------------------------------------------------------------------------

    fn flush_pending(&mut self, now: Instant) {
        let ttl = self.cfg.pending_ttl;
        let conns: Vec<ConnId> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.pending.is_empty())
            .map(|(c, _)| *c)
            .collect();
        for conn in conns {
            let Some(s) = self.sessions.get_mut(&conn) else {
                continue;
            };
            let mut keep = VecDeque::new();
            let items: Vec<PendingItem> = s.pending.drain(..).collect();
            let player = s.player;
            for item in items {
                if now.saturating_duration_since(item.at) > ttl {
                    self.stats.inputs_expired = self.stats.inputs_expired.saturating_add(1);
                    continue;
                }
                match self.target_cell(item.target) {
                    Some((cell, lease)) => {
                        if matches!(item.kind, ItemKind::Event { .. }) {
                            self.stats.events_to_cells =
                                self.stats.events_to_cells.saturating_add(1);
                        }
                        let _ = self.batches.push(
                            self.cfg.gateway,
                            cell,
                            lease,
                            self.latest_tick,
                            BatchItem {
                                attribution: item.attribution,
                                player,
                                received: self.latest_tick,
                                kind: item.kind,
                            },
                        );
                    }
                    None => keep.push_back(item),
                }
            }
            if let Some(s) = self.sessions.get_mut(&conn) {
                s.pending = keep;
            }
        }
    }

    /// World-tick housekeeping (call at 30 Hz).
    pub fn tick(&mut self, now: Instant) {
        self.authority.sweep(now);
        for f in self.authority.take_fetches() {
            self.effects.push(Effect::AuthorityFetch(f));
        }
        self.flush_pending(now);
        for b in self.batches.flush() {
            self.effects.push(Effect::ToCell(b));
        }
        self.update_interest(now);
        self.poll_paths(now);
        if now >= self.next_subs {
            self.update_subscriptions(now);
            self.next_subs = now
                .checked_add(self.cfg.subscription_interval)
                .unwrap_or(now);
        }
        if now >= self.next_slow {
            self.slow_housekeeping(now);
            self.next_slow = now.checked_add(Duration::from_secs(1)).unwrap_or(now);
        }
        self.security.flush(now);
        for e in self.security.drain() {
            self.effects.push(Effect::Security(e));
        }
    }

    fn slow_housekeeping(&mut self, now: Instant) {
        let timeout = self.cfg.bind_timeout;
        let stale: Vec<ConnId> = self
            .sessions
            .iter()
            .filter(|(_, s)| match s.state {
                SessionState::Connected { since } | SessionState::Binding { since } => {
                    now.saturating_duration_since(since) >= timeout
                }
                SessionState::Bound => false,
            })
            .map(|(c, _)| *c)
            .collect();
        for c in stale {
            self.close(c, CloseReason::Timeout, now);
        }
        if let Some(cutoff) = now.checked_sub(self.cfg.mirror_stale) {
            // Entities whose stream went silent; views drop them at their next selection (no longer candidates).
            let _ = self.mirror.prune(cutoff);
        }
        self.drop_list.sweep(now);
        let _ = self.reassembly.sweep(now);
    }

    fn update_interest(&mut self, now: Instant) {
        let cfg = self.cfg.interest;
        let interval = self.cfg.interest_interval;
        let conns: Vec<ConnId> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                matches!(s.state, SessionState::Bound)
                    && s.entity.is_some()
                    && now >= s.next_interest
            })
            .map(|(c, _)| *c)
            .collect();
        for conn in conns {
            let Some(s) = self.sessions.get(&conn) else {
                continue;
            };
            let Some(entity) = s.entity else { continue };
            let Some(me) = self.mirror.get(entity).copied() else {
                continue;
            };
            let viewer = Viewer {
                entity: Some(entity),
                space: s.space,
                position: me.position,
                velocity: me.velocity,
                forward: s.forward,
                capsule: speed(me.velocity) > 1.0,
                k_class: s.k,
                interacting: HashSet::new(),
            };
            let radius = (cfg.radius + cfg.leave_margin)
                .max((speed(me.velocity) * cfg.capsule_secs).min(cfg.capsule_max));
            let cands: Vec<Candidate> = self
                .mirror
                .near(s.space, me.position, radius)
                .map(|m| Candidate {
                    entity: m.entity,
                    space: m.space,
                    position: m.position,
                    velocity: m.velocity,
                    flags: m.flags,
                })
                .collect();
            let session = s.session;
            let Some(s) = self.sessions.get_mut(&conn) else {
                continue;
            };
            let diff = s.view.update(&viewer, cands.into_iter(), &cfg, now);
            s.next_interest = now.checked_add(interval).unwrap_or(now);
            let mut backlog = false;
            for (e, slot) in diff.despawns {
                let _ = e;
                backlog |= !s
                    .queues
                    .push(Channel::Control, ControlOut::Despawn { slot }.encode());
            }
            for (e, slot) in diff.spawns {
                let Some(m) = self.mirror.get(e) else {
                    continue;
                };
                let Some(wire) = self.wire.to_wire(e) else {
                    continue;
                };
                let mut flags = 0u8;
                if Some(e) == s.entity {
                    flags |= 1;
                }
                if m.owner == Some(session) {
                    flags |= 2;
                }
                if m.flags.proxy {
                    flags |= 4;
                }
                backlog |= !s.queues.push(
                    Channel::Control,
                    ControlOut::Spawn {
                        slot,
                        wire_id: wire.get(),
                        archetype: m.archetype,
                        flags,
                    }
                    .encode(),
                );
            }
            if backlog {
                self.close(conn, CloseReason::Backlog, now);
            }
        }
    }

    fn update_subscriptions(&mut self, now: Instant) {
        let radius = self.cfg.interest.radius
            + self.cfg.interest.leave_margin
            + self.cfg.subscription_margin;
        let mut wanted: HashSet<CellId> = HashSet::new();
        for s in self.sessions.values() {
            let Some(e) = s.entity else { continue };
            if let Some(h) = self.authority.holder(e) {
                wanted.insert(h.holder);
            }
            let pos = self
                .mirror
                .get(e)
                .map(|m| m.position)
                .or_else(|| self.authority.holder(e).map(|h| h.position));
            if let Some(pos) = pos {
                for c in self.partition.cells_near(s.space, pos, radius) {
                    wanted.insert(c.cell);
                }
            }
        }
        for c in &wanted {
            if self.partition.get(*c).is_none() {
                continue;
            }
            match self.subs.get_mut(c) {
                Some(st) => st.wanted = now,
                None => {
                    self.subs.insert(*c, SubState { wanted: now });
                    self.effects.push(Effect::Subscribe(*c));
                }
            }
        }
        let linger = self.cfg.unsubscribe_linger;
        let drop: Vec<CellId> = self
            .subs
            .iter()
            .filter(|(c, st)| {
                !wanted.contains(c) && now.saturating_duration_since(st.wanted) >= linger
            })
            .map(|(c, _)| *c)
            .collect();
        for c in drop {
            self.subs.remove(&c);
            self.effects.push(Effect::Unsubscribe(c));
        }
    }

    /// Builds the frames that are due (call at ≥20 Hz; each client is served on its own 50 ms grid).
    pub fn poll_frames(&mut self, now: Instant) {
        let tick = self.latest_tick.to_wire();
        let epoch = self.epoch;
        let shares = self.cfg.shares;
        for s in self.sessions.values_mut() {
            if !matches!(s.state, SessionState::Bound) || now < s.next_frame {
                continue;
            }
            let budget = s.down.frame_bytes();
            let frame = build_frame(
                &mut s.view,
                &self.mirror,
                &mut s.queues,
                budget,
                &shares,
                tick,
                self.encoder.as_ref(),
                now,
            );
            s.next_frame = next_frame_after(epoch, s.pacing, now);
            self.stats.frames = self.stats.frames.saturating_add(1);
            if frame.total() > 0 {
                self.effects.push(Effect::Send {
                    conn: s.conn,
                    frame,
                });
            }
        }
    }

    /// Queues a server → client event for a session (`sim->client` / `service->client`; reliable within a
    /// session, §5.2). False if the client's EVENTS queue is full.
    pub fn send_event(&mut self, session: SessionId, type_id: u16, payload: &[u8]) -> bool {
        let Some(conn) = self.by_session.get(&session).copied() else {
            return false;
        };
        let Some(s) = self.sessions.get_mut(&conn) else {
            return false;
        };
        s.queues.push(
            Channel::Events,
            crate::events::encode_event(type_id, payload),
        )
    }

    /// Closes everything (shutdown, drain).
    pub fn shutdown(&mut self, now: Instant) {
        let conns: Vec<ConnId> = self.sessions.keys().copied().collect();
        for c in conns {
            self.close(c, CloseReason::Timeout, now);
        }
        self.security.flush_all();
        for e in self.security.drain() {
            self.effects.push(Effect::Security(e));
        }
    }

    /// The entity a session's player controls.
    pub fn player_entity(&self, session: SessionId) -> Option<EntityId> {
        self.by_session
            .get(&session)
            .and_then(|c| self.sessions.get(c))
            .and_then(|s| s.entity)
    }

    /// Records the client's camera forward (from INPUT, ≤5 Hz) for frustum priority.
    pub fn set_forward(&mut self, conn: ConnId, forward: Vec3) {
        if let Some(s) = self.sessions.get_mut(&conn)
            && forward.is_finite()
        {
            s.forward = Some(forward);
        }
    }

    /// The Cell token a sender would need (tests and the edge child's bus adapter).
    pub fn lease_of(&self, cell: CellId) -> Option<CellLeaseToken> {
        self.partition.get(cell).map(|c| CellLeaseToken {
            cell,
            lease_epoch: c.lease_epoch,
        })
    }
}

#[cfg(test)]
mod tests;
