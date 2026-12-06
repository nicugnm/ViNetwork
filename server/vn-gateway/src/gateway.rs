// SPDX-License-Identifier: MIT OR Apache-2.0
//! The gateway role (contracts rev 3 §3.1 `gateway`: netcode sessions, channels, interest, encoding, wire ids, IDL
//! validation, receipts, routing; holds sessions and mirrors, **no authority**, A2).
//!
//! A sans-I/O state machine: the edge child feeds it transport events (from `vn-net`, usually through
//! [`crate::edge::Edge`]), Cell streams and control-plane messages (from `vn-bus`) and the clock, and executes the
//! [`Effect`]s it queues. Two clocks drive it independently: [`Gateway::tick`] at the 30 Hz world tick (batches,
//! fetches, sweeps, 4 Hz interest, 2 Hz subscriptions, TIMESYNC) and [`Gateway::poll_frames`] at the 20 Hz
//! per-client frame grid.
//!
//! Transport division of labour (wave 2): `vn-net` owns the handshake, AEAD, packet-level caps, reassembly and the
//! whole REBIND path validation (§D2.5 steps 2-5, `vn_net::path`); the gateway sees CONNECTED, messages, chunks,
//! delivery reports, promotions and disconnects, and answers with frames, route tickets in CONTROL and kicks.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_types::{
    CellId, CellLeaseToken, EntityId, LeaseEpoch, NodeId, OwnershipEpoch, PlayerId, SessionId,
    SpaceId, Tick, Vec3, WorldId,
};

use crate::attribution::{
    Attribution, DigestDropList, FaultReport, InputDigest, InputKind, InputSlots, contain,
    normalised_digest,
};
use crate::authority::{
    AuthorityConfig, AuthorityRecord, AuthorityVerifier, AuthorityView, ChangeOutcome,
    FetchRequest, RecordOutcome,
};
use vn_net::SendToken;
use vn_proto::Direction;
use vn_proto::control::{Kick, Profile, RouteTicketMsg, Welcome};
use vn_proto::netcode::{USER_DATA_BYTES, VnUserData};
use vn_proto::replctl::{
    Correction as CorrectionMsg, Despawn, OwnershipGrant, OwnershipRevoke, SPAWN_FLAG_OWNED,
    SPAWN_FLAG_PROXY, SPAWN_FLAG_SELF, Spawn,
};
use vn_proto::vnp::{Budget, TimeSync, chunk_type};
use vn_proto::vnr::ROUTE_TICKET_BYTES;
use vn_repl::schema::KinematicQuant;
use vn_types::BoundedString;

use crate::batch::{BatchBuilder, BatchItem, ClientBatch, ItemKind, ServiceEvent};
use crate::bucket::{Rate, TokenBucket};
use crate::caps::{CapConfig, CapKind, CapVerdict, InboundLimiter};
use crate::encode::{
    DEFAULT_KEYFRAME_TICKS, SnapshotEncoder, canonical_record, control, decode_owner_chunk,
    default_quant,
};
use crate::events::{EventRegistry, EventReject, EventTarget, SessionEventRates, decode_event};
use crate::frame::{
    DownBudget, Frame, OutQueues, Shares, build_frame, next_frame_after, pacing_offset,
};
use crate::interest::{Candidate, ClientView, InterestConfig, Viewer};
use crate::mirror::{CellDeltaIn, Mirror};
use crate::partition::{PartitionUpdate, PartitionView};
use crate::scripts::{ScriptRegistry, routes_to_sim};
use crate::security::{AggregatedEvent, SecurityAction, SecurityEvent, SecurityLog, Severity};
use crate::session::{BindResult, CloseReason, Hello, PendingItem, Session, SessionState};
use crate::types::{ChannelId, ClientId, speed};
use crate::wireid::WireIdPermutation;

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
    /// Owner update rate announced in `Welcome` (20 or 30 Hz, ADR-0002 §D7).
    pub up_hz: u8,
    /// The world's kinematic quantization (snapshot and owner records, ADR-0003 §D12).
    pub kin_quant: KinematicQuant,
    /// Keyframe safety interval per entity, in ticks (encode.rs).
    pub keyframe_ticks: u64,
    /// TIMESYNC interval per bound client (path liveness needs an echo within 2 s, §D2.5 step 5) `[INVENTED]`.
    pub timesync_interval: Duration,
    /// Deployment profile announced in `Welcome`.
    pub profile: Profile,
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
            up_hz: 20,
            kin_quant: default_quant(),
            keyframe_ticks: DEFAULT_KEYFRAME_TICKS,
            timesync_interval: Duration::from_millis(500),
            profile: Profile::Release,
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
    /// Send a frame to a client (`vn-net` packs it into datagrams; report each SNAPSHOT chunk's tracking token with
    /// [`Gateway::on_snapshot_sent`]).
    Send {
        /// Connection.
        conn: ClientId,
        /// Frame.
        frame: Frame,
    },
    /// Close a connection (a `Kick` was queued on CONTROL first where the session was bound).
    Disconnect {
        /// Connection.
        conn: ClientId,
        /// Why.
        reason: CloseReason,
    },
    /// Send a TIMESYNC (`vn_net::Transport::send_timesync`; it carries the path-liveness token, §D2.5 step 5).
    TimeSync {
        /// Connection.
        conn: ClientId,
        /// Echo of the client's latest TIMESYNC clock (µs).
        client_time_us: u32,
        /// Current tick (wire form).
        server_tick: u32,
        /// Phase within the tick (1/65536 of a tick).
        tick_phase: u16,
    },
    /// `SessionBind` to `auth`.
    SessionBind {
        /// Connection.
        conn: ClientId,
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
    /// An inbound `0x0A VOICE` chunk from a bound player (ADR-0011 §D4, forwarded to co-located `vn-voice` SFU).
    Voice {
        /// Speaker `PlayerId`.
        player: PlayerId,
        /// Raw `0x0A VOICE` chunk body (`1..=MAX_VOICE_CHUNK_BYTES`).
        body: Vec<u8>,
    },
    /// An authority fetch to the cell manager.
    AuthorityFetch(FetchRequest),
    /// A security event window.
    Security(AggregatedEvent),
}

/// The outcome of the attest step of one `@vn attest` event.
enum Attest {
    /// A receipt was minted.
    Minted(Box<vn_bus::msg::Receipt>),
    /// Delivered without a receipt (over the cap, or none could be minted).
    Without,
    /// The session was refused and kicked (sustained excess).
    Kicked,
}

/// The system UTC wall clock in ms (read fresh for every receipt).
fn system_wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Counters.
#[derive(Debug, Default, Clone)]
pub struct GatewayStats {
    /// Events routed to Cells.
    pub events_to_cells: u64,
    /// Events routed to services.
    pub events_to_services: u64,
    /// Script events (`vn_runtime_core::wire` `ScriptEvent`) routed to Cells.
    pub script_events_in: u64,
    /// Script events refused (undeclared, invalid, too large, rate).
    pub script_events_refused: u64,
    /// Gateway receipts minted for `@vn attest` events (P6).
    pub receipts_minted: u64,
    /// `@vn attest` events over the attest cap, delivered without a receipt (runtime-architect ruling, P6).
    pub receipts_over_cap: u64,
    /// `@vn attest` events delivered without a receipt because none could be minted (no receipt key yet, record
    /// above 768 bytes, no player).
    pub receipts_unavailable: u64,
    /// Script events queued to clients.
    pub script_events_out: u64,
    /// Script events dropped (unknown session, full EVENTS queue).
    pub script_events_dropped: u64,
    /// Resource lists sent to clients.
    pub resource_lists: u64,
    /// Owner updates routed.
    pub owner_updates: u64,
    /// Inputs dropped by caps, schemas or rates.
    pub inputs_rejected: u64,
    /// Inputs that waited for an authority fetch.
    pub inputs_buffered: u64,
    /// Buffered inputs that expired.
    pub inputs_expired: u64,
    /// Buffered owner records superseded by a newer one of the same entity during a gap.
    pub owner_superseded: u64,
    /// Frames built.
    pub frames: u64,
    /// Panics contained.
    pub panics: u64,
    /// Snapshot chunks the client acknowledged (baselines).
    pub snapshots_acked: u64,
    /// Snapshot chunks reported lost.
    pub snapshots_lost: u64,
    /// Cell session-control messages applied (Correction, OwnershipGrant/Revoke, Kick).
    pub cell_controls: u64,
    /// Cell session-control messages refused (the sender is not the entity's verified holder, a stale lease, an
    /// unknown session, an entity not in view, another ownership epoch).
    pub cell_controls_refused: u64,
}

/// A session-control message from an authority Cell (bus `Correction`, `OwnershipGrant`, `OwnershipRevoke`,
/// `Kick`; ADR-0003 §D8). Applied only if the sending Cell's lease is current and it is the entity's verified holder.
#[derive(Debug, Clone, PartialEq)]
pub enum CellControl {
    /// The authority refused the client's movement and pins the entity to `kin` (CONTROL `Correction`).
    Correction {
        /// The owning session.
        session: SessionId,
        /// The entity.
        entity: EntityId,
        /// The ownership epoch it applies to (must be the one granted to the client).
        ownership_epoch: OwnershipEpoch,
        /// The last owner sequence the authority applied.
        owner_seq: u16,
        /// The authoritative state.
        kin: vn_repl::Kinematics,
    },
    /// Ownership granted at `epoch` (CONTROL `OwnershipGrant`).
    OwnershipGrant {
        /// The new owner.
        session: SessionId,
        /// The entity.
        entity: EntityId,
        /// The new epoch.
        epoch: OwnershipEpoch,
    },
    /// Ownership revoked (CONTROL `OwnershipRevoke` naming the epoch the client held).
    OwnershipRevoke {
        /// The previous owner.
        session: SessionId,
        /// The entity.
        entity: EntityId,
    },
    /// Disconnect the session (CONTROL `Kick` first).
    Kick {
        /// The session.
        session: SessionId,
        /// The rule that caused it (`quarantine` closes as a quarantine).
        reason: String,
    },
}

#[derive(Debug, Clone, Copy)]
struct SubState {
    wanted: Instant,
}

/// The gateway.
pub struct Gateway {
    cfg: GatewayConfig,
    epoch: Instant,
    sessions: HashMap<ClientId, Session>,
    by_session: HashMap<SessionId, ClientId>,
    by_entity: HashMap<EntityId, ClientId>,
    slots: InputSlots,
    partition: PartitionView,
    authority: AuthorityView,
    mirror: Mirror,
    verifier: Box<dyn AuthorityVerifier + Send>,
    registry: EventRegistry,
    scripts: ScriptRegistry,
    /// The sealed `ResourceList` every bound client gets after `Welcome` (and again when it changes).
    resource_list: Option<Vec<u8>>,
    wire: WireIdPermutation,
    subs: HashMap<CellId, SubState>,
    next_subs: Instant,
    next_slow: Instant,
    batches: BatchBuilder,
    drop_list: DigestDropList,
    security: SecurityLog,
    effects: Vec<Effect>,
    latest_tick: Tick,
    stats: GatewayStats,
    /// The gateway's receipt signer (P6); `None` until the edge installs one (no receipts are minted).
    minter: Option<vn_receipt::Minter>,
    /// The UTC wall clock read fresh for every receipt (`exp`).
    wall_ms: fn() -> u64,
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
    control(&Kick {
        reason: reason.kick_reason(),
        message: BoundedString::default(),
    })
}

impl Gateway {
    /// A gateway with an event registry (from the IDL), an A3 verifier and the wire-id key. Route tickets come from
    /// the transport (`vn_net::Server::route_ticket`) with the bind result and each promotion.
    pub fn new(
        cfg: GatewayConfig,
        registry: EventRegistry,
        verifier: Box<dyn AuthorityVerifier + Send>,
        wire_key: [u8; 32],
        now: Instant,
    ) -> Self {
        Self {
            slots: InputSlots::new(cfg.max_sessions),
            authority: AuthorityView::new(cfg.authority),
            mirror: Mirror::new(cfg.mirror_max),
            drop_list: DigestDropList::new(cfg.digest_drop_ttl, cfg.digest_drop_capacity),
            epoch: now,
            sessions: HashMap::new(),
            by_session: HashMap::new(),
            by_entity: HashMap::new(),
            partition: PartitionView::new(),
            verifier,
            registry,
            scripts: ScriptRegistry::new(),
            resource_list: None,
            wire: WireIdPermutation::new(wire_key),
            subs: HashMap::new(),
            next_subs: now,
            next_slow: now,
            batches: BatchBuilder::default(),
            security: SecurityLog::default(),
            effects: Vec::new(),
            latest_tick: Tick::new(0),
            stats: GatewayStats::default(),
            minter: None,
            wall_ms: system_wall_ms,
            #[cfg(test)]
            inject_panic_type: None,
            cfg,
        }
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

    /// A session by connection.
    pub fn session(&self, conn: ClientId) -> Option<&Session> {
        self.sessions.get(&conn)
    }

    /// Every connection with a session here.
    pub fn connections(&self) -> impl Iterator<Item = ClientId> + '_ {
        self.sessions.keys().copied()
    }

    /// The connection of a session hosted here.
    pub fn conn_of(&self, session: SessionId) -> Option<ClientId> {
        self.by_session.get(&session).copied()
    }

    /// The newest world tick seen on any Cell stream.
    pub fn latest_tick(&self) -> Tick {
        self.latest_tick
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

    fn close(&mut self, conn: ClientId, reason: CloseReason, now: Instant) {
        let Some(s) = self.sessions.remove(&conn) else {
            return;
        };
        self.by_session.remove(&s.session);
        if let Some(e) = s.entity {
            self.by_entity.remove(&e);
            self.authority.set_interested(e, false, now);
        }
        self.slots.free(s.slot);
        if matches!(s.state, SessionState::Bound) && reason != CloseReason::ClientGone {
            // Best effort: a Kick on CONTROL ahead of the disconnect.
            let mut f = Frame::default();
            f.messages.push((ChannelId::Control, kick_bytes(reason)));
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

    /// netcode CONNECTED for `session` from `addr`, with the token's user data (T4: it carries no privileges; the
    /// gateway only checks that it names this world and this session).
    pub fn on_connected(
        &mut self,
        conn: ClientId,
        session: SessionId,
        addr: SocketAddr,
        user_data: &[u8; USER_DATA_BYTES],
        now: Instant,
    ) {
        let ud_ok = VnUserData::decode(user_data)
            .is_ok_and(|u| u.world_id == self.cfg.world && u.session_id == session);
        if !ud_ok {
            self.security(
                SecurityEvent::new(
                    "net.handshake_reject",
                    Severity::Medium,
                    SecurityAction::Reject,
                    "T4.user_data",
                )
                .session(session),
                now,
            );
            self.effects.push(Effect::Disconnect {
                conn,
                reason: CloseReason::UserData,
            });
            return;
        }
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
                granted: HashMap::new(),
                proto_minor: 0,
                class_k: self.cfg.default_class_k,
                snap: SnapshotEncoder::new(self.cfg.kin_quant, self.cfg.keyframe_ticks),
                client_time_us: 0,
                interp_delay_ms: 100,
                next_timesync: now,
                last_snapshot_tick: None,
            },
        );
        self.by_session.insert(session, conn);
    }

    /// The client's `Hello` (also reached through [`Gateway::on_message`] on CONTROL).
    pub fn on_hello(&mut self, conn: ClientId, hello: Hello, now: Instant) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        match s.state {
            SessionState::Connected { .. } => {
                s.state = SessionState::Binding { since: now };
                s.proto_minor = hello.proto_minor;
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

    /// True if `conn` is waiting for `auth`'s SessionBind answer (the host then marks the transport session BOUND
    /// and fetches the generation-0 route ticket before calling [`Gateway::on_session_bind`]).
    pub fn is_binding(&self, conn: ClientId) -> bool {
        self.sessions
            .get(&conn)
            .is_some_and(|s| matches!(s.state, SessionState::Binding { .. }))
    }

    /// `auth`'s answer to `SessionBind`. `route_ticket` is the transport's generation-0 ticket for `Welcome`
    /// (`None` without REBIND: an all-zero ticket, `vn_proto::control::Welcome::ticket`).
    pub fn on_session_bind(
        &mut self,
        conn: ClientId,
        result: BindResult,
        route_ticket: Option<[u8; ROUTE_TICKET_BYTES]>,
        now: Instant,
    ) {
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
                s.class_k = usize::from(class_k).clamp(1, self.cfg.interest.k_max);
                s.k = s.class_k;
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let down = (self.cfg.down_cap / 16.0).clamp(0.0, f64::from(u16::MAX)) as u16;
                let welcome = Welcome {
                    proto_minor: vn_proto::version::negotiate_minor(
                        s.proto_minor,
                        vn_proto::PROTOCOL_MINOR,
                    ),
                    features: 0,
                    tick: self.latest_tick.to_wire().get(),
                    down_bps_div16: down,
                    up_hz: self.cfg.up_hz,
                    route_ticket: route_ticket.unwrap_or([0; ROUTE_TICKET_BYTES]),
                    profile: self.cfg.profile,
                };
                let _ = s.queues.push(ChannelId::Control, control(&welcome));
                if let Some(list) = &self.resource_list
                    && s.queues.push(ChannelId::Control, list.clone())
                {
                    self.stats.resource_lists = self.stats.resource_lists.saturating_add(1);
                }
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
            for (e, slot) in s.view.clear() {
                s.snap.forget(e);
                // Despawn ends the grant on the client; a re-spawn in the new Space re-grants.
                s.granted.remove(&e);
                let _ = s
                    .queues
                    .push(ChannelId::Control, control(&Despawn { slot }));
            }
            s.space = space;
        }
        s.next_interest = now;
        self.by_entity.insert(entity, conn);
        self.authority.set_interested(entity, true, now);
        self.next_subs = now;
    }

    fn cap_verdict(&mut self, conn: ClientId, v: CapVerdict, now: Instant) -> bool {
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

    /// One complete message from the client on `channel` (`vn_net::ServerEvent::Message`). Each message is one
    /// containment unit (I1). Before BOUND only the CONTROL `Hello` is meaningful.
    pub fn on_message(&mut self, conn: ClientId, channel: ChannelId, msg: &[u8], now: Instant) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if !matches!(s.state, SessionState::Bound) {
            if channel == ChannelId::Control
                && let Ok(env) = vn_proto::control::open_envelope(msg)
                && env.ty == vn_proto::control::types::HELLO
            {
                match vn_proto::control::decode_message::<Hello>(&env) {
                    Ok(h) => self.on_hello(conn, h, now),
                    Err(_) => self.protocol_violation(conn, "ADR-0002.D3.hello_decode", now),
                }
                return;
            }
            self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
            return;
        }
        let v = s.limiter.on_message(channel, msg.len(), now);
        if !self.cap_verdict(conn, v, now) {
            return;
        }
        let r = contain(|| self.dispatch(conn, channel, msg, now));
        if let Err(p) = r {
            self.contained_panic(conn, &p.message, now);
        }
    }

    fn protocol_violation(&mut self, conn: ClientId, rule: &'static str, now: Instant) {
        let session = self.sessions.get(&conn).map(|s| s.session);
        let mut ev = SecurityEvent::new(
            "net.decode_error",
            Severity::Low,
            SecurityAction::Kick,
            rule,
        );
        if let Some(s) = session {
            ev = ev.session(s);
        }
        self.security(ev, now);
        self.close(conn, CloseReason::Protocol, now);
    }

    /// A structured chunk from the client (`vn_net::ServerEvent::Chunk`: OWNER, INPUT, TIMESYNC, BUDGET; bodies
    /// already size-checked by `vn-proto` and charged against the §5.11 caps by `vn-net`).
    pub fn on_chunk(&mut self, conn: ClientId, ty: u8, body: &[u8], now: Instant) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if ty == chunk_type::TIMESYNC {
            // The `vn-proto` C→S layout (the path-token echo was already consumed by `vn-net`).
            if let Ok(t @ TimeSync::ClientToServer { client_time_us, .. }) =
                TimeSync::decode(Direction::ClientToServer, body)
            {
                s.client_time_us = client_time_us;
                if let Some(ms) = t.clamped_interp_delay_ms() {
                    s.interp_delay_ms = ms;
                }
            }
            return;
        }
        if !matches!(s.state, SessionState::Bound) {
            self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
            return;
        }
        match ty {
            chunk_type::BUDGET => {
                // C→S capacity hint K (L2: only ever lowers the adapter class's K).
                if let Ok(Budget::ClientToServer { capacity_k }) =
                    Budget::decode(Direction::ClientToServer, body)
                {
                    s.k = usize::from(capacity_k).clamp(1, s.class_k);
                }
            }
            chunk_type::OWNER | chunk_type::INPUT => {
                let r = contain(|| {
                    if ty == chunk_type::OWNER {
                        self.on_owner_chunk(conn, body, now);
                    } else {
                        self.on_input(conn, body, now);
                    }
                });
                if let Err(p) = r {
                    self.contained_panic(conn, &p.message, now);
                }
            }
            chunk_type::VOICE => {
                if let Some(player) = s.player {
                    self.effects.push(Effect::Voice {
                        player,
                        body: body.to_vec(),
                    });
                }
            }
            _ => {}
        }
    }

    /// A tracked SNAPSHOT chunk was acknowledged (`vn_net::ServerEvent::Delivered`): its states become baselines.
    pub fn on_delivered(&mut self, conn: ClientId, token: SendToken) {
        if let Some(s) = self.sessions.get_mut(&conn)
            && s.snap.on_delivered(token)
        {
            self.stats.snapshots_acked = self.stats.snapshots_acked.saturating_add(1);
        }
    }

    /// A tracked SNAPSHOT chunk was lost (`vn_net::ServerEvent::Lost`).
    pub fn on_lost(&mut self, conn: ClientId, token: SendToken) {
        if let Some(s) = self.sessions.get_mut(&conn)
            && s.snap.on_lost(token)
        {
            self.stats.snapshots_lost = self.stats.snapshots_lost.saturating_add(1);
        }
    }

    /// The transport's tracking token for SNAPSHOT chunk `id` of a sent frame (`None`: it was not queued).
    pub fn on_snapshot_sent(&mut self, conn: ClientId, id: u32, token: Option<SendToken>) {
        if let Some(s) = self.sessions.get_mut(&conn) {
            s.snap.on_sent(id, token);
        }
    }

    /// `vn-net` promoted a validated new path (§D2.5 step 4): move the session and send the fresh route ticket on
    /// CONTROL (`RouteTicket`).
    pub fn on_path_promoted(
        &mut self,
        conn: ClientId,
        to: SocketAddr,
        route_ticket: Option<[u8; ROUTE_TICKET_BYTES]>,
    ) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        s.addr = to;
        if let Some(ticket) = route_ticket {
            let _ = s
                .queues
                .push(ChannelId::Control, control(&RouteTicketMsg { ticket }));
        }
    }

    /// `vn-net` lost the connection.
    pub fn on_disconnected(&mut self, conn: ClientId, now: Instant) {
        self.close(conn, CloseReason::ClientGone, now);
    }

    /// `auth` evicted `session` (bus `Evict`; the edge checked that the sender is `auth`): its connection here closes
    /// with a CONTROL `Kick` first. False if the session is not connected here.
    pub fn evict(&mut self, session: SessionId, reason: CloseReason, now: Instant) -> bool {
        let Some(conn) = self.by_session.get(&session).copied() else {
            return false;
        };
        self.close(conn, reason, now);
        true
    }

    /// Every session bound here now (the gateway's live report to `auth`).
    pub fn bound_sessions(&self) -> Vec<SessionId> {
        self.sessions
            .values()
            .filter(|s| matches!(s.state, SessionState::Bound))
            .map(|s| s.session)
            .collect()
    }

    /// The connection id currently bound to `player`, if any.
    pub fn conn_for_player(&self, player: PlayerId) -> Option<ClientId> {
        self.sessions
            .values()
            .find(|s| matches!(s.state, SessionState::Bound) && s.player == Some(player))
            .map(|s| s.conn)
    }

    /// Authoritative `(player, space, position)` snapshots of bound, placed sessions (for the 5 Hz `vn-voice`
    /// spatial mirror; ADR-0011 §D5).
    pub fn player_positions(&self) -> Vec<(PlayerId, SpaceId, Vec3)> {
        let mut out = Vec::new();
        for s in self.sessions.values() {
            if !matches!(s.state, SessionState::Bound) {
                continue;
            }
            let (Some(player), Some(entity)) = (s.player, s.entity) else {
                continue;
            };
            if let Some(me) = self.mirror.get(entity) {
                out.push((player, s.space, me.position));
            }
        }
        out
    }

    fn contained_panic(&mut self, conn: ClientId, message: &str, now: Instant) {
        self.stats.panics = self.stats.panics.saturating_add(1);
        let session = self.sessions.get(&conn).map(|s| s.session);
        let mut ev = SecurityEvent::new(
            "flt.quarantine",
            Severity::High,
            SecurityAction::Kick,
            "I1.gateway_item",
        )
        .detail(message);
        if let Some(s) = session {
            ev = ev.session(s);
        }
        self.security(ev, now);
        self.close(conn, CloseReason::Panic, now);
    }

    /// Transport statistics for the downstream budget (§D7).
    pub fn on_transport_stats(
        &mut self,
        conn: ClientId,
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
    // Inbound dispatch
    // ------------------------------------------------------------------------------------------------------------

    fn reject(&mut self, conn: ClientId, r: EventReject, now: Instant) {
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

    fn dispatch(&mut self, conn: ClientId, channel: ChannelId, msg: &[u8], now: Instant) {
        match channel {
            ChannelId::Events | ChannelId::ChatUi
                if msg.get(..2)
                    == Some(
                        &vn_runtime_core::wire::types::SCRIPT_EVENT
                            .get()
                            .to_le_bytes()[..],
                    ) =>
            {
                self.on_script_event(conn, msg, now)
            }
            ChannelId::Events | ChannelId::ChatUi => self.on_event(conn, msg, now),
            // OWNER and INPUT arrive as chunks (`on_chunk`); an UNREL_SEQ message here has no meaning.
            ChannelId::OwnerInput => self.reject(conn, EventReject::Truncated, now),
            ChannelId::Claims => {
                let digest = normalised_digest(InputKind::Claim, msg);
                self.route_to_player_cell(
                    conn,
                    digest,
                    ItemKind::Claim { body: msg.to_vec() },
                    now,
                );
            }
            ChannelId::Control => match vn_proto::control::open_envelope(msg) {
                // A second Hello is a protocol violation; server-only or bus types from a client are too.
                Ok(env) if env.ty == vn_proto::control::types::HELLO => {
                    self.protocol_violation(conn, "ADR-0002.D4.hello_twice", now);
                }
                Ok(env) if !vn_proto::registry::client_may_send(env.ty.get()) => {
                    self.protocol_violation(conn, "registry.client_type", now);
                }
                // CONTROL after Hello carries nothing else at M1 (TODO(M2): resource-switch acks, §5.6).
                Ok(_) => {}
                Err(_) => self.reject(conn, EventReject::Truncated, now),
            },
            // Excluded by the limiter (direction check); unreachable for well-behaved callers.
            ChannelId::State | ChannelId::Snapshot | ChannelId::Bulk => {}
        }
    }

    fn on_event(&mut self, conn: ClientId, msg: &[u8], now: Instant) {
        let (type_id, version, payload) = match decode_event(msg) {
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
        if !schema.version.accepts(version) {
            return self.reject(conn, EventReject::Version, now);
        }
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

    /// A `ScriptEvent` (the provisional script wire, [`crate::scripts`]): declared, sized, validated and rate-limited
    /// here, then routed to the authority Cell of the session's player entity.
    fn on_script_event(&mut self, conn: ClientId, msg: &[u8], now: Instant) {
        let ev = match vn_runtime_core::wire::decode_script_event(
            msg,
            vn_proto::channel::MAX_CLIENT_RELIABLE_MESSAGE,
        ) {
            Ok(e) => e,
            Err(_) => return self.refuse_script(conn, EventReject::Truncated, now),
        };
        let Some(schema) = self.scripts.get(&ev.resource, &ev.event).cloned() else {
            return self.refuse_script(conn, EventReject::UnknownType, now);
        };
        if !routes_to_sim(&schema) {
            // `client->service` needs the services child (not started yet).
            return self.refuse_script(conn, EventReject::UnknownType, now);
        }
        // The declared `max-bytes` bounds the IDL encoding; the runtime's validator applies it to the value (its size
        // estimate) together with the shape, sizes and ranges. The re-encoding here is the bus payload (≤ 16 KB).
        if schema.validate(&ev.payload).is_err() {
            return self.refuse_script(conn, EventReject::Invalid, now);
        }
        let Ok(payload) = vn_runtime_core::wire::encode_value(
            &ev.payload,
            vn_proto::channel::MAX_CLIENT_RELIABLE_MESSAGE,
        ) else {
            return self.refuse_script(conn, EventReject::TooLarge, now);
        };
        let digest = normalised_digest(
            InputKind::Event(vn_runtime_core::wire::types::SCRIPT_EVENT.get()),
            msg,
        );
        if self.drop_list.blocks(&digest, now) {
            return self.refuse_script(conn, EventReject::Poisoned, now);
        }
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        let rate = Rate::new(f64::from(schema.rate_per_s), f64::from(schema.burst));
        if !s.rates.admit_script(&ev.resource, &ev.event, rate, now) {
            return self.refuse_script(conn, EventReject::Rate, now);
        }
        // P6: a receipt for `@vn attest` events, after the attest cap (contracts §5.11). Over the cap the event is still
        // delivered, without a receipt (runtime-architect ruling, wave 5); a sustained excess kicks.
        let receipt = match schema.attest.as_deref() {
            None => None,
            Some(audience) => {
                match self.attest(conn, &ev.resource, &ev.event, audience, &payload, now) {
                    Attest::Minted(r) => Some(r),
                    Attest::Without => None,
                    Attest::Kicked => return,
                }
            }
        };
        self.stats.script_events_in = self.stats.script_events_in.saturating_add(1);
        self.route_to_player_cell(
            conn,
            digest,
            ItemKind::Script {
                resource: ev.resource,
                event: ev.event,
                payload,
                receipt,
            },
            now,
        );
    }

    /// The attest cap and the receipt of one accepted `@vn attest` event of `conn` (P6).
    fn attest(
        &mut self,
        conn: ClientId,
        resource: &vn_types::ResourceId,
        event: &str,
        audience: &str,
        record: &[u8],
        now: Instant,
    ) -> Attest {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return Attest::Without;
        };
        let (session, player) = (s.session, s.player);
        match s.limiter.on_attest(now) {
            CapVerdict::Accept => {}
            CapVerdict::Drop(_) => {
                self.stats.receipts_over_cap = self.stats.receipts_over_cap.saturating_add(1);
                return Attest::Without;
            }
            CapVerdict::Kick(_) => {
                // A sustained excess over the attest cap: refused and kicked like any sustained rate excess.
                self.refuse_script(conn, EventReject::AttestCap, now);
                return Attest::Kicked;
            }
        }
        let (Some(player), Some(minter)) = (player, self.minter.as_mut()) else {
            self.stats.receipts_unavailable = self.stats.receipts_unavailable.saturating_add(1);
            return Attest::Without;
        };
        if record.len() > vn_receipt::MAX_RECORD {
            // The IDL lint keeps `@vn attest` events ≤512 B; a larger record cannot be attested.
            self.stats.receipts_unavailable = self.stats.receipts_unavailable.saturating_add(1);
            return Attest::Without;
        }
        let minted = minter.mint(&vn_receipt::MintRequest {
            session,
            player,
            // Receipt v2: the declaring resource is the registry key the event was found under (the registry holds
            // only events in their resource's own package), never derived from the id.
            resource,
            event_type: event,
            audience,
            record,
            tick: self.latest_tick,
            now_wall_ms: (self.wall_ms)(),
            lifetime_ms: vn_receipt::MAX_LIFETIME_MS,
        });
        match minted.map(|env| vn_receipt::ReceiptEnvelope::decode(&env)) {
            Ok(Ok(env)) => {
                self.stats.receipts_minted = self.stats.receipts_minted.saturating_add(1);
                Attest::Minted(Box::new(env.receipt))
            }
            Ok(Err(_)) | Err(_) => {
                self.stats.receipts_unavailable = self.stats.receipts_unavailable.saturating_add(1);
                Attest::Without
            }
        }
    }

    /// Installs the gateway's receipt signer (P6): `vn_receipt::Minter::resuming(world, this NodeId, receipt key,
    /// high-water)`. Until one is installed, attest events are delivered without receipts.
    pub fn set_receipt_minter(&mut self, minter: vn_receipt::Minter) {
        self.minter = Some(minter);
    }

    /// The public receipt key `auth` publishes in the key set, if a signer is installed.
    pub fn receipt_public_key(&self) -> Option<[u8; 32]> {
        self.minter.as_ref().map(vn_receipt::Minter::public_key)
    }

    /// The last `attest_seq` issued (0: none).
    pub fn attest_seq(&self) -> u64 {
        self.minter.as_ref().map_or(0, vn_receipt::Minter::last_seq)
    }

    /// Replaces the wall clock receipts read for `exp` (tests).
    pub fn set_wall_clock(&mut self, wall_ms: fn() -> u64) {
        self.wall_ms = wall_ms;
    }

    fn refuse_script(&mut self, conn: ClientId, r: EventReject, now: Instant) {
        self.stats.script_events_refused = self.stats.script_events_refused.saturating_add(1);
        self.reject(conn, r, now);
    }

    /// Replaces the declared client → server script events (world load and hot reload).
    pub fn set_script_events(&mut self, registry: ScriptRegistry) {
        self.scripts = registry;
    }

    /// Replaces the sealed `ResourceList` (`vn_runtime_core::wire::seal_resource_list`) and sends it to every bound
    /// client now; clients that bind later get it after `Welcome`. `None` stops sending one.
    pub fn set_resource_list(&mut self, list: Option<Vec<u8>>) {
        if let Some(l) = &list {
            for s in self.sessions.values_mut() {
                if matches!(s.state, SessionState::Bound)
                    && s.queues.push(ChannelId::Control, l.clone())
                {
                    self.stats.resource_lists = self.stats.resource_lists.saturating_add(1);
                }
            }
        }
        self.resource_list = list;
    }

    /// Queues a sealed server → client `ScriptEvent` (from an executor's `ClientDelivery`) on the session's EVENTS
    /// channel. False if the session is not bound here or its queue is full.
    pub fn send_script_event(&mut self, session: SessionId, sealed: &[u8]) -> bool {
        let ok = self
            .by_session
            .get(&session)
            .and_then(|c| self.sessions.get_mut(c))
            .filter(|s| matches!(s.state, SessionState::Bound))
            .is_some_and(|s| s.queues.push(ChannelId::Events, sealed.to_vec()));
        if ok {
            self.stats.script_events_out = self.stats.script_events_out.saturating_add(1);
        } else {
            self.stats.script_events_dropped = self.stats.script_events_dropped.saturating_add(1);
        }
        ok
    }

    /// An OWNER chunk: `n` records, each the `vn-proto` OWNER header and a `vn-repl` kinematic keyframe record
    /// (encode.rs). Every record is checked on its own: stale slots are dropped silently (late datagrams), records for
    /// entities the session does not own raise `val.ownership_revoked`, rates are per entity (`up_hz × 1.1`).
    fn on_owner_chunk(&mut self, conn: ClientId, body: &[u8], now: Instant) {
        let records = match decode_owner_chunk(body, &self.cfg.kin_quant) {
            Ok(r) => r,
            Err(_) => return self.reject(conn, EventReject::Truncated, now),
        };
        for rec in records {
            let Some(s) = self.sessions.get(&conn) else {
                return;
            };
            let session = s.session;
            let Some(entity) = s.view.entity_at(rec.slot) else {
                // Stale slot (entity left the view): dropped silently, as a late datagram.
                continue;
            };
            let owns = self
                .mirror
                .get(entity)
                .is_some_and(|m| m.owner == Some(session) || m.controller == Some(session));
            if !owns {
                self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
                if tracing::enabled!(tracing::Level::DEBUG) {
                    let m = self.mirror.get(entity);
                    tracing::debug!(
                        %session,
                        %entity,
                        slot = ?rec.slot,
                        mirrored = m.is_some(),
                        owner = ?m.and_then(|m| m.owner),
                        controller = ?m.and_then(|m| m.controller),
                        cell = ?m.map(|m| m.cell),
                        epoch = rec.ownership_epoch,
                        "gateway: owner record for an entity the session does not own"
                    );
                }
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
                continue;
            }
            let rate = self.cfg.owner_rate;
            let Some(s) = self.sessions.get_mut(&conn) else {
                return;
            };
            if s.granted
                .get(&entity)
                .is_some_and(|g| g.get() != rec.ownership_epoch)
            {
                // An epoch other than the one we granted: a record from before a re-grant or revoke, in flight.
                // Dropped silently like a late datagram (the Cell re-checks the epoch anyway).
                self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
                continue;
            }
            let bucket = s
                .owner_rates
                .entry(entity)
                .or_insert_with(|| TokenBucket::full(rate));
            if !bucket.try_take(rate, 1.0, now) {
                self.stats.inputs_rejected = self.stats.inputs_rejected.saturating_add(1);
                continue; // above up_hz × 1.1: dropped (ADR-0002 §D7), not a security event per packet
            }
            let record = canonical_record(&self.cfg.kin_quant, &rec.state);
            let digest = normalised_digest(InputKind::Owner, &record);
            if self.drop_list.blocks(&digest, now) {
                self.reject(conn, EventReject::Poisoned, now);
                continue;
            }
            self.stats.owner_updates = self.stats.owner_updates.saturating_add(1);
            self.route_to_entity_cell(
                conn,
                entity,
                digest,
                ItemKind::Owner {
                    entity,
                    ownership_epoch: OwnershipEpoch::new(rec.ownership_epoch),
                    owner_seq: rec.owner_seq,
                    record,
                },
                now,
            );
        }
    }

    /// An INPUT chunk (`vn-proto` `InputChunk`, 8 B), routed to the player's authority Cell.
    fn on_input(&mut self, conn: ClientId, body: &[u8], now: Instant) {
        if body.len() > self.cfg.max_input {
            return self.reject(conn, EventReject::TooLarge, now);
        }
        let digest = normalised_digest(InputKind::Input, body);
        self.route_to_player_cell(
            conn,
            digest,
            ItemKind::Input {
                body: body.to_vec(),
            },
            now,
        );
    }

    fn route_to_player_cell(
        &mut self,
        conn: ClientId,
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
        conn: ClientId,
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
                if matches!(kind, ItemKind::Event { .. } | ItemKind::Script { .. }) {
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
                // An owner record is the entity's whole state: a newer one supersedes a buffered older one. Only the
                // newest is kept, so the end of a gap (e.g. Cells recovered after a cell-manager or store restart)
                // delivers one record per entity, not a 2 s burst that the recovered entity's fresh send clock
                // counts as a flood (`D8.rate` against an honest client, W3code-3).
                if let ItemKind::Owner { entity: e, .. } = &kind {
                    let e = *e;
                    let before = s.pending.len();
                    s.pending.retain(
                        |p| !matches!(&p.kind, ItemKind::Owner { entity, .. } if *entity == e),
                    );
                    let superseded = before.saturating_sub(s.pending.len());
                    self.stats.owner_superseded = self
                        .stats
                        .owner_superseded
                        .saturating_add(u64::try_from(superseded).unwrap_or(u64::MAX));
                }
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
        // A frame from the current lease holder keeps every entity it reports alive, the unchanged ones included
        // (the Cell omits them from its upserts; W3code-4).
        if self.partition.lease(d.sender.cell, d.sender.lease_epoch)
            == crate::partition::LeaseCheck::Current
        {
            self.mirror.heard_from(d.sender.cell, now);
            self.authority
                .heard_from(d.sender.cell, d.sender.lease_epoch, now);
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
                let ty = if rule.starts_with("A3.resolve") {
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
            let before = self.ownership_of(sp.entity);
            let spawned = self
                .mirror
                .spawn(&self.partition, d.sender, d.tick, sp, holder, now);
            if !spawned {
                tracing::debug!(
                    entity = %sp.entity,
                    cell = %d.sender.cell,
                    lease = ?d.sender.lease_epoch,
                    holder = ?holder,
                    lease_check = ?self.partition.lease(d.sender.cell, d.sender.lease_epoch),
                    position = ?sp.position,
                    bounds = ?self.partition.get(d.sender.cell).map(|c| c.bounds),
                    "gateway: spawn not mirrored"
                );
            }
            if spawned && before.is_some() {
                // A re-spawn of a mirrored entity may move its ownership; fresh entities are granted at Spawn.
                self.sync_ownership(sp.entity, before, now);
            }
            if spawned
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
            let before = (u.owner.is_some() || u.ownership_epoch.is_some())
                .then(|| self.ownership_of(u.entity))
                .flatten();
            if self
                .mirror
                .update(&self.partition, d.sender, d.tick, u, holder, h, now)
            {
                let _ =
                    self.authority
                        .note_update(u.entity, d.sender.cell, u.position, d.tick, now);
                if before.is_some() {
                    self.sync_ownership(u.entity, before, now);
                }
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
        let entity = rec.body.entity;
        let holder = rec.body.holder.cell;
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
                    .entity(entity)
                    .detail(&format!("claimant cell {}", claimant.get())),
                    now,
                );
            }
            RecordOutcome::Refused(_) | RecordOutcome::Stale => {}
        }
        // Start reachability from the freshest mirrored state if the holder is the reporting Cell.
        if let Some(m) = self.mirror.get(entity)
            && m.cell == holder
        {
            let _ = self
                .authority
                .note_update(entity, m.cell, m.position, m.tick, now);
        }
        self.flush_pending(now);
    }

    /// Records `continuity_epoch` for `cell` (from `PartitionMapDelta` / `CellLeaseGrant`, ADR-0003 §D3 rev 4.2).
    pub fn set_cell_continuity(&mut self, cell: CellId, continuity_epoch: LeaseEpoch) {
        self.partition.set_continuity(cell, continuity_epoch);
    }

    /// A session-control message from the Cell `sender` (ADR-0003 §D8 ladder; bus `0x1203..=0x1206`). The gateway is
    /// a third party (A3): it applies the message only if the sender's lease is current and the sender is the verified
    /// holder of the entity it names (for `Kick`: of an entity granted to that session here), and the session is bound
    /// here. Returns true if applied; refusals are counted, never trusted.
    pub fn on_cell_control(
        &mut self,
        sender: CellLeaseToken,
        ctl: &CellControl,
        now: Instant,
    ) -> bool {
        let applied = self.cell_control(sender, ctl, now);
        if applied {
            self.stats.cell_controls = self.stats.cell_controls.saturating_add(1);
        } else {
            self.stats.cell_controls_refused = self.stats.cell_controls_refused.saturating_add(1);
        }
        applied
    }

    fn held_by(&self, entity: EntityId, sender: CellLeaseToken) -> bool {
        self.authority
            .holder(entity)
            .is_some_and(|h| h.holder == sender.cell && h.holder_lease == sender.lease_epoch)
    }

    fn cell_control(&mut self, sender: CellLeaseToken, ctl: &CellControl, now: Instant) -> bool {
        if self.partition.lease(sender.cell, sender.lease_epoch)
            != crate::partition::LeaseCheck::Current
        {
            return false;
        }
        match ctl {
            CellControl::OwnershipGrant {
                session,
                entity,
                epoch,
            } => {
                if !self.held_by(*entity, sender) || !self.bound_here(*session) {
                    return false;
                }
                self.send_ownership(*session, *entity, Some(*epoch), now);
                true
            }
            CellControl::OwnershipRevoke { session, entity } => {
                if !self.held_by(*entity, sender) || !self.bound_here(*session) {
                    return false;
                }
                self.send_ownership(*session, *entity, None, now);
                true
            }
            CellControl::Correction {
                session,
                entity,
                ownership_epoch,
                owner_seq,
                kin,
            } => {
                if !self.held_by(*entity, sender) {
                    return false;
                }
                let Ok(q) = self.cfg.kin_quant.quantize(kin) else {
                    return false;
                };
                let record = canonical_record(&self.cfg.kin_quant, &q);
                let Ok(record) = vn_types::BoundedBytes::from_slice(&record) else {
                    return false;
                };
                let Some(conn) = self.by_session.get(session).copied() else {
                    return false;
                };
                let Some(s) = self.sessions.get_mut(&conn) else {
                    return false;
                };
                if !matches!(s.state, SessionState::Bound)
                    || s.granted.get(entity) != Some(ownership_epoch)
                {
                    return false;
                }
                let Some(slot) = s.view.slot_of(*entity) else {
                    return false;
                };
                let msg = control(&CorrectionMsg {
                    slot,
                    ownership_epoch: ownership_epoch.get(),
                    owner_seq: *owner_seq,
                    record,
                });
                if !s.queues.push(ChannelId::Control, msg) {
                    self.close(conn, CloseReason::Backlog, now);
                }
                true
            }
            CellControl::Kick { session, reason } => {
                let Some(conn) = self.by_session.get(session).copied() else {
                    return false;
                };
                let Some(s) = self.sessions.get(&conn) else {
                    return false;
                };
                let mut entities: Vec<EntityId> = s.granted.keys().copied().collect();
                entities.extend(s.entity);
                if !entities.into_iter().any(|e| self.held_by(e, sender)) {
                    return false;
                }
                let player = s.player;
                let (why, action) = if reason == "quarantine" {
                    (CloseReason::Quarantine, SecurityAction::Quarantine)
                } else {
                    (CloseReason::Validation, SecurityAction::Kick)
                };
                self.security(
                    SecurityEvent::new("val.kick", Severity::High, action, "ADR-0003 §D8")
                        .session(*session)
                        .player(player)
                        .detail(&format!("cell {} rule {reason}", sender.cell.get())),
                    now,
                );
                self.close(conn, why, now);
                true
            }
        }
    }

    fn bound_here(&self, session: SessionId) -> bool {
        self.by_session
            .get(&session)
            .and_then(|c| self.sessions.get(c))
            .is_some_and(|s| matches!(s.state, SessionState::Bound))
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
        let conns: Vec<ClientId> = self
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
        self.poll_timesync(now);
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

    /// TIMESYNC to every bound client every `timesync_interval` (it carries the path-liveness token; the client
    /// echoes it, §D2.5 step 5).
    fn poll_timesync(&mut self, now: Instant) {
        let tick = self.latest_tick.to_wire().get();
        let interval = self.cfg.timesync_interval;
        for s in self.sessions.values_mut() {
            if !matches!(s.state, SessionState::Bound) || now < s.next_timesync {
                continue;
            }
            s.next_timesync = now.checked_add(interval).unwrap_or(now);
            self.effects.push(Effect::TimeSync {
                conn: s.conn,
                client_time_us: s.client_time_us,
                server_tick: tick,
                tick_phase: 0,
            });
        }
    }

    fn slow_housekeeping(&mut self, now: Instant) {
        let timeout = self.cfg.bind_timeout;
        let stale: Vec<ClientId> = self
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
    }

    /// `(owner, ownership epoch)` of a mirrored entity (`None` if not mirrored).
    fn ownership_of(&self, entity: EntityId) -> Option<(Option<SessionId>, OwnershipEpoch)> {
        self.mirror
            .get(entity)
            .map(|m| (m.owner, m.ownership_epoch))
    }

    /// The mirror's ownership of `entity` changed from `before`: `OwnershipRevoke` to the previous owner if it
    /// lost the entity, `OwnershipGrant` to the current owner if its epoch is new (a re-grant included). Only
    /// clients that have the entity in view are told; others get the grant with its Spawn. O(1) per change.
    fn sync_ownership(
        &mut self,
        entity: EntityId,
        before: Option<(Option<SessionId>, OwnershipEpoch)>,
        now: Instant,
    ) {
        let after = self.ownership_of(entity);
        if before == after {
            return;
        }
        let (owner, epoch) = after.unwrap_or((None, OwnershipEpoch::ZERO));
        if let Some((Some(prev), _)) = before
            && Some(prev) != owner
        {
            self.send_ownership(prev, entity, None, now);
        }
        if let Some(o) = owner {
            self.send_ownership(o, entity, Some(epoch), now);
        }
    }

    /// Sends `session` a grant at `epoch` (`Some`) or a revoke of its current grant (`None`) for `entity`, if the
    /// entity is in its view and the client's state differs.
    fn send_ownership(
        &mut self,
        session: SessionId,
        entity: EntityId,
        epoch: Option<OwnershipEpoch>,
        now: Instant,
    ) {
        let Some(conn) = self.by_session.get(&session).copied() else {
            return;
        };
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if !matches!(s.state, SessionState::Bound) {
            return;
        }
        let Some(slot) = s.view.slot_of(entity) else {
            // Not in view: the grant (if any) goes out with the Spawn; nothing to revoke on the client.
            s.granted.remove(&entity);
            return;
        };
        let msg = match epoch {
            Some(e) => {
                if s.granted.get(&entity) == Some(&e) {
                    return;
                }
                s.granted.insert(entity, e);
                control(&OwnershipGrant {
                    slot,
                    ownership_epoch: e.get(),
                })
            }
            None => {
                let Some(old) = s.granted.remove(&entity) else {
                    return;
                };
                control(&OwnershipRevoke {
                    slot,
                    ownership_epoch: old.get(),
                })
            }
        };
        if !s.queues.push(ChannelId::Control, msg) {
            self.close(conn, CloseReason::Backlog, now);
        }
    }

    fn update_interest(&mut self, now: Instant) {
        let cfg = self.cfg.interest;
        let interval = self.cfg.interest_interval;
        let conns: Vec<ClientId> = self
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
                s.snap.forget(e);
                s.granted.remove(&e);
                backlog |= !s
                    .queues
                    .push(ChannelId::Control, control(&Despawn { slot }));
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
                    flags |= SPAWN_FLAG_SELF;
                }
                if m.owner == Some(session) {
                    flags |= SPAWN_FLAG_OWNED;
                }
                if m.flags.proxy {
                    flags |= SPAWN_FLAG_PROXY;
                }
                s.snap.forget(e);
                backlog |= !s.queues.push(
                    ChannelId::Control,
                    control(&Spawn {
                        slot,
                        wire_id: wire.get(),
                        archetype: m.archetype,
                        flags,
                    }),
                );
                if m.owner == Some(session) {
                    // The grant follows its Spawn on the same ordered channel (the client simulates from here).
                    s.granted.insert(e, m.ownership_epoch);
                    backlog |= !s.queues.push(
                        ChannelId::Control,
                        control(&OwnershipGrant {
                            slot,
                            ownership_epoch: m.ownership_epoch.get(),
                        }),
                    );
                } else {
                    s.granted.remove(&e);
                }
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
        let latest = self.latest_tick;
        let epoch = self.epoch;
        let shares = self.cfg.shares;
        for s in self.sessions.values_mut() {
            if !matches!(s.state, SessionState::Bound) || now < s.next_frame {
                continue;
            }
            let budget = s.down.frame_bytes();
            // One snapshot per world tick per client: a frame with no newer tick carries reliable traffic only.
            let tick = s
                .last_snapshot_tick
                .is_none_or(|t| latest > t)
                .then_some(latest);
            let frame = build_frame(
                &mut s.view,
                &self.mirror,
                &mut s.queues,
                budget,
                &shares,
                tick,
                &mut s.snap,
                now,
            );
            if !frame.snapshots.is_empty() {
                s.last_snapshot_tick = tick;
            }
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
        let version = self
            .registry
            .get(type_id)
            .map_or(vn_types::codec::SchemaVersion::new(1), |sc| sc.version);
        s.queues.push(
            ChannelId::Events,
            crate::events::encode_event(type_id, version, payload),
        )
    }

    /// Closes everything (shutdown, drain).
    pub fn shutdown(&mut self, now: Instant) {
        let conns: Vec<ClientId> = self.sessions.keys().copied().collect();
        for c in conns {
            self.close(c, CloseReason::Shutdown, now);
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
    pub fn set_forward(&mut self, conn: ClientId, forward: Vec3) {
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
