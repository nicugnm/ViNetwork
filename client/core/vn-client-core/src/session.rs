// SPDX-License-Identifier: MIT OR Apache-2.0
//! The client session: connection state machine over `vn-net`, entity mirror, and the per-frame pump that drives the
//! adapter.
//!
//! State machine (subset of ADR-0002 rev 4.1 §D4 "Client" for M1):
//! ```text
//!  DISCONNECTED ─connect_token→ CONNECTING: netcode 1.03 handshake (vn-net) → CONNECTED → Hello on CONTROL
//!  CONNECTING ─Welcome→ IN_SESSION (route ticket armed: vn-net REBINDs by itself after 1 s of silence)
//!  CONNECTING ─10 s without Welcome, or handshake timeout→ DISCONNECTED(hello_timeout)
//!  CONNECTING ─token refused / denied / expired→ DISCONNECTED(denied)
//!  IN_SESSION ─timeout→ DISCONNECTED(timeout) ; ─Kick→ (kicked) ; ─Drain→ (drained) ; ─server disconnect→ (closed)
//!  any ─disconnect()→ DISCONNECTED(requested) ; ─panic caught at the FFI boundary→ FAULTED (terminal)
//! ```
//! TODO(M2): RESUMING through `auth` `/resume` (ADR-0002 §D3, contracts T5); TODO(M3, vn-net): relay failover.
//!
//! Each `pump` (inside the adapter's frame callback): despawn leftovers → receive datagrams into vn-net → apply
//! CONTROL messages and SNAPSHOT / TIMESYNC / BUDGET chunks → spawn or bind entities in the adapter → apply
//! corrections → for remote entities set the interpolated transform, for owned ones read the adapter transform, blend
//! corrections and queue OWNER records at `up_hz` → vn-net update (acks, retransmits, keep-alives, REBIND) → send.
//!
//! Time: vn-net runs on [`Instant`]s; the core maps the adapter's monotonic `time_us` onto one `Instant` captured at
//! the first pump, so a virtual adapter clock (mock adapter, bots) drives the whole stack deterministically.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use vn_net::{Client as NetClient, ClientConfig as NetConfig, ClientEvent, ClientState};
use vn_proto::channel::ChannelId;
use vn_proto::netcode::ConnectToken;
use vn_proto::replctl as rc;
use vn_proto::vnp::{Chunk, OwnerChunk, chunk_type};
use vn_proto::{PROTOCOL_ID, PROTOCOL_MINOR, control as pc};
use vn_repl::delta::ReceivedHistory;
use vn_repl::schema::{KinematicQuant, QuantKin};
use vn_types::{BoundedString, ClientSlot, Tick, Vec3, WireEntityId};

use crate::abi::*;
use crate::adapter::{EntityKind, GameAdapter, Handle};
use crate::interp::{InterpBuffer, InterpDelay, ServerClock, tick_time_us};
use crate::math::{Transform, scale, sub};
use crate::msgs::{self, OwnerRecord, ToClient};
use crate::net::{DatagramIo, RECV_BUF, UdpIo};
use crate::reconcile::{CorrectionAction, OwnedState};
use crate::scriptwire::{self, ResourceList, ScriptEvent};

/// Longest client build string (`vn_core_config.client_build`).
pub const MAX_BUILD_LEN: usize = 64;
/// Give up connecting (handshake + Welcome) after this (µs) [INVENTED].
pub const CONNECT_TIMEOUT_US: u64 = 10_000_000;
/// Session timeout on silence (ADR-0002 §D7: 10 s; vn-net also times out on the token's timeout).
pub const SESSION_TIMEOUT_US: u64 = 10_000_000;
/// Default owner-update rate (ADR-0002 §D7: 20 Hz, 30 Hz at speed).
pub const DEFAULT_UP_HZ: u32 = 20;
/// Most mirrored entities [INVENTED; K ≤ 128 plus margin].
pub const MAX_ENTITIES: usize = 2048;
/// Most datagrams handled per pump.
pub const MAX_DATAGRAMS_PER_PUMP: usize = 512;
/// Most vn-net events handled per pump (the rest wait for the next pump).
pub const MAX_NET_EVENTS_PER_PUMP: usize = 4096;
/// Event queue bound.
pub const MAX_EVENTS: usize = 1024;
/// Pending corrections bound.
const MAX_PENDING_CORRECTIONS: usize = 64;
/// Slots with a received-state history (512 slots × 8 generations).
const MAX_SLOT_HISTORIES: usize = 4096;
/// Server script events queued for the script host [INVENTED].
pub const MAX_SCRIPT_EVENTS_IN: usize = 1024;
/// How long the own avatar waits for its first server state before it is bound without one [INVENTED]. `Spawn`
/// carries no state (`vn_proto::replctl`), so the placement comes from the first SNAPSHOT record; binding (and
/// sending OWNER records) before it would report the game's local position and be corrected.
pub const OWN_PLACEMENT_WAIT_US: u64 = 1_000_000;
/// Interpolation delay bounds the server enforces (contracts V8: 66-200 ms).
const SERVER_INTERP_BOUNDS_MS: (u16, u16) = (66, 200);

/// Connection state (`VN_CORE_STATE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    /// Not connected.
    Disconnected,
    /// Handshake or Hello in flight, waiting for Welcome.
    Connecting,
    /// Session established.
    InSession,
    /// A panic was caught; terminal.
    Faulted,
}

impl ConnState {
    /// The ABI value.
    pub fn to_abi(self) -> u32 {
        match self {
            ConnState::Disconnected => 0,
            ConnState::Connecting => 1,
            ConnState::InSession => 2,
            ConnState::Faulted => 3,
        }
    }
}

/// Why a session ended (`VN_CORE_DISCONNECT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The host asked.
    Requested,
    /// The session went silent.
    Timeout,
    /// The server kicked the client.
    Kicked,
    /// Transport error.
    Io,
    /// The core faulted.
    Faulted,
    /// No Welcome (or no handshake progress) within the connect timeout.
    HelloTimeout,
    /// The connect token was refused: denied, invalid or expired.
    Denied,
    /// The server is draining; reconnect through `auth` later.
    Drained,
    /// The server closed the connection (netcode disconnect packet).
    ServerClosed,
}

impl DisconnectReason {
    /// The ABI value.
    pub fn to_abi(self) -> i64 {
        match self {
            DisconnectReason::Requested => 1,
            DisconnectReason::Timeout => 2,
            DisconnectReason::Kicked => 3,
            DisconnectReason::Io => 4,
            DisconnectReason::Faulted => 5,
            DisconnectReason::HelloTimeout => 6,
            DisconnectReason::Denied => 7,
            DisconnectReason::Drained => 8,
            DisconnectReason::ServerClosed => 9,
        }
    }

    fn of_net(state: ClientState) -> DisconnectReason {
        match state {
            ClientState::ConnectionTimedOut => DisconnectReason::Timeout,
            ClientState::RequestTimedOut | ClientState::ResponseTimedOut => {
                DisconnectReason::HelloTimeout
            }
            ClientState::Denied | ClientState::InvalidToken | ClientState::TokenExpired => {
                DisconnectReason::Denied
            }
            _ => DisconnectReason::ServerClosed,
        }
    }
}

/// Events for the host (`vn_core_event`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Welcome received.
    Connected {
        /// Session id (the token's client id).
        session: u64,
    },
    /// Session ended.
    Disconnected {
        /// Why.
        reason: DisconnectReason,
    },
    /// Entity entered the mirror.
    EntitySpawned {
        /// Wire id.
        id: WireEntityId,
    },
    /// Entity left the mirror.
    EntityDespawned {
        /// Wire id.
        id: WireEntityId,
    },
    /// This client now simulates the entity.
    OwnershipGranted {
        /// Wire id.
        id: WireEntityId,
        /// Ownership epoch.
        epoch: u16,
    },
    /// Ownership withdrawn.
    OwnershipRevoked {
        /// Wire id.
        id: WireEntityId,
    },
    /// A correction was applied.
    Corrected {
        /// Wire id.
        id: WireEntityId,
        /// Error size in millimetres.
        error_mm: i64,
        /// Snapped rather than blended.
        snapped: bool,
    },
    /// The adapter lost the entity's handle; it is respawned if still in the interest set.
    EntityLost {
        /// Wire id.
        id: WireEntityId,
    },
}

/// Counters (`vn_core_stats` holds the first fifteen; the rest are Rust-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Datagrams received.
    pub datagrams_in: u64,
    /// Datagrams sent.
    pub datagrams_out: u64,
    /// Bytes received (whole UDP payloads).
    pub bytes_in: u64,
    /// Bytes sent (whole UDP payloads).
    pub bytes_out: u64,
    /// Messages or records refused by the decoders or the session checks.
    pub decode_errors: u64,
    /// Corrections applied.
    pub corrections: u64,
    /// Corrections that snapped.
    pub snaps: u64,
    /// Adapter spawns.
    pub spawns: u64,
    /// Adapter despawns.
    pub despawns: u64,
    /// Failed adapter calls.
    pub adapter_errors: u64,
    /// Events dropped because the queue was full.
    pub events_dropped: u64,
    /// Handles the adapter lost.
    pub entities_lost: u64,
    /// Owner updates sent.
    pub owner_updates: u64,
    /// Smoothed RTT (µs) from vn-net's ack timing, 0 until measured.
    pub rtt_us: u64,
    /// [ASSUMED] capabilities the core has used (ADR-0005 §8).
    pub assumed_caps_used: u64,
    /// SNAPSHOT chunks received.
    pub snapshots_in: u64,
    /// Snapshot records decoded.
    pub records_in: u64,
    /// Records skipped because their baseline was unknown.
    pub records_skipped: u64,
    /// CONTROL messages received.
    pub control_in: u64,
    /// Messages of unknown types or on channels this core does not serve yet (ignored).
    pub ignored_in: u64,
    /// REBINDs vn-net sent (path changes, ADR-0002 §D2.5).
    pub rebinds: u64,
    /// Socket send failures.
    pub send_errors: u64,
    /// Payload packets vn-net sent on this connection.
    pub packets_sent: u64,
    /// Sent packets the server's acks declared lost (upstream loss, vn-net `ConnStats`).
    pub packets_lost: u64,
    /// Payload packets vn-net accepted from the server.
    pub packets_received: u64,
    /// Reliable units vn-net retransmitted.
    pub retransmits: u64,
    /// Script events received on EVENTS.
    pub script_events_in: u64,
    /// Script events sent on EVENTS.
    pub script_events_out: u64,
    /// Script events refused (decoding, size, queue full).
    pub script_events_bad: u64,
    /// Resource lists received.
    pub resource_lists: u64,
}

/// Host configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoreConfig {
    /// Fixed interpolation delay (ms); 0 = adaptive (100 ms until jitter is known).
    pub interp_delay_ms: u32,
    /// Owner-update rate (Hz); 0 = the server's `up_hz` (default 20). Never above the server's rate.
    pub owner_send_hz: u32,
    /// Client build string (≤ 64 B). `Hello.build` is a u32: a numeric build string is sent as its number, anything
    /// else as 0 [INVENTED mapping].
    pub client_build: String,
    /// Seed for vn-net's RNG (handshake salts, REBIND ids); `None` seeds from the OS. Tests and bots set it.
    pub rng_seed: Option<u64>,
}

/// Per-frame input from the host (`vn_core_pump_in`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PumpInput {
    /// Adapter frame index.
    pub frame_index: u64,
    /// Adapter monotonic time (µs).
    pub time_us: u64,
    /// Frame length (µs).
    pub dt_us: u32,
    /// `VN_FRAME_FLAG_WORLD_READY` was set: world calls are allowed.
    pub world_ready: bool,
}

/// Per-frame summary (`vn_core_pump_out`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PumpOutput {
    /// `VN_CORE_STATE_*`.
    pub state: u32,
    /// Newest server tick seen.
    pub server_tick: u32,
    /// Mirrored entities.
    pub entities: u32,
    /// Owned entities.
    pub owned: u32,
    /// Events waiting.
    pub events_pending: u32,
    /// Current interpolation delay (ms).
    pub interp_delay_ms: u32,
}

/// Errors of the Rust API (mapped to `vn_status` at the C boundary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Not allowed in the current state.
    State(&'static str),
    /// The core faulted.
    Faulted,
    /// Bad argument.
    Invalid(String),
    /// Not supported.
    Unsupported(String),
    /// I/O failure.
    Io(String),
}

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CoreError::State(s) => write!(f, "invalid state: {s}"),
            CoreError::Faulted => f.write_str("the core faulted"),
            CoreError::Invalid(s) => write!(f, "invalid argument: {s}"),
            CoreError::Unsupported(s) => write!(f, "unsupported: {s}"),
            CoreError::Io(s) => write!(f, "I/O: {s}"),
        }
    }
}

impl CoreError {
    /// The `vn_status` for this error.
    pub fn status(&self) -> vn_status {
        match self {
            CoreError::State(_) => VN_E_STATE,
            CoreError::Faulted => VN_E_FAULTED,
            CoreError::Invalid(_) => VN_E_INVALID_ARGUMENT,
            CoreError::Unsupported(_) => VN_E_UNSUPPORTED,
            CoreError::Io(_) => VN_E_IO,
        }
    }
}

/// One mirrored entity, as the host sees it (`vn_core_entity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityView {
    /// Wire id.
    pub id: WireEntityId,
    /// Adapter handle, if spawned or bound.
    pub handle: Option<Handle>,
    /// Kind.
    pub kind: EntityKind,
    /// This client simulates it.
    pub owned: bool,
    /// The client's own avatar (bound to the adapter's local player).
    pub own_avatar: bool,
}

#[derive(Debug, Clone)]
struct NetEntity {
    slot: ClientSlot,
    kind: EntityKind,
    model: u64,
    own_avatar: bool,
    handle: Option<Handle>,
    spawn_failed: bool,
    interp: InterpBuffer,
    owned: Option<OwnedState>,
    placement: Option<Transform>,
    spawned_us: u64,
    last_sent_us: Option<u64>,
    last_owned_pos: Option<(u64, Vec3)>,
}

#[derive(Debug, Clone, Copy)]
struct PendingCorrection {
    id: WireEntityId,
    epoch: u16,
    seq: u16,
    transform: Transform,
}

struct Identity {
    adapter_id: String,
    adapter_version: String,
    caps: u64,
}

/// The vn-net endpoint, its socket and the clock mapping.
struct Link {
    net: NetClient,
    io: Box<dyn DatagramIo>,
    token: Option<Vec<u8>>,
    session_id: u64,
    epoch: Option<(Instant, u64)>,
    last_instant: Option<Instant>,
}

impl Link {
    fn instant(&mut self, now_us: u64) -> Instant {
        let (base, base_us) = *self.epoch.get_or_insert_with(|| (Instant::now(), now_us));
        let t = base
            .checked_add(Duration::from_micros(now_us.saturating_sub(base_us)))
            .unwrap_or(base);
        self.last_instant = Some(t);
        t
    }

    fn flush(&mut self, stats: &mut Stats) {
        while let Some(t) = self.net.poll_transmit() {
            match self.io.send_to(t.to, &t.data) {
                Ok(()) => {
                    stats.datagrams_out = stats.datagrams_out.saturating_add(1);
                    stats.bytes_out = stats.bytes_out.saturating_add(t.data.len() as u64);
                }
                Err(_) => stats.send_errors = stats.send_errors.saturating_add(1),
            }
        }
    }
}

/// The client core (Rust API; the C ABI in `ffi.rs` wraps it). No global state: a thread may pump any number of cores.
pub struct ClientCore {
    cfg: CoreConfig,
    state: ConnState,
    link: Option<Link>,
    session: u64,
    connect_started_us: Option<u64>,
    last_recv_us: u64,
    clock: ServerClock,
    delay: InterpDelay,
    up_hz: u32,
    server_tick: u32,
    quant: Option<KinematicQuant>,
    profile: Option<pc::Profile>,
    entities: BTreeMap<WireEntityId, NetEntity>,
    slots: BTreeMap<ClientSlot, WireEntityId>,
    histories: BTreeMap<ClientSlot, (ReceivedHistory, u32, QuantKin)>,
    pending_despawn: Vec<Handle>,
    pending_corrections: Vec<PendingCorrection>,
    events: VecDeque<Event>,
    stats: Stats,
    identity: Identity,
    recv_buf: Vec<u8>,
    script_in: VecDeque<ScriptEvent>,
    resource_list: Option<ResourceList>,
}

fn push_event(events: &mut VecDeque<Event>, stats: &mut Stats, e: Event) {
    if events.len() >= MAX_EVENTS {
        stats.events_dropped = stats.events_dropped.saturating_add(1);
    } else {
        events.push_back(e);
    }
}

fn bump(c: &mut u64) {
    *c = c.saturating_add(1);
}

impl ClientCore {
    /// A disconnected core.
    pub fn new(cfg: CoreConfig) -> ClientCore {
        let delay = if cfg.interp_delay_ms == 0 {
            InterpDelay::adaptive()
        } else {
            InterpDelay::fixed(i64::from(cfg.interp_delay_ms) * 1000)
        };
        ClientCore {
            cfg,
            state: ConnState::Disconnected,
            link: None,
            session: 0,
            connect_started_us: None,
            last_recv_us: 0,
            clock: ServerClock::default(),
            delay,
            up_hz: DEFAULT_UP_HZ,
            server_tick: 0,
            quant: msgs::default_quant().ok(),
            profile: None,
            entities: BTreeMap::new(),
            slots: BTreeMap::new(),
            histories: BTreeMap::new(),
            pending_despawn: Vec::new(),
            pending_corrections: Vec::new(),
            events: VecDeque::new(),
            stats: Stats::default(),
            identity: Identity {
                adapter_id: String::new(),
                adapter_version: String::new(),
                caps: 0,
            },
            recv_buf: vec![0u8; RECV_BUF],
            script_in: VecDeque::new(),
            resource_list: None,
        }
    }

    /// Server script events received since the last call, oldest first (the script host consumes them).
    pub fn take_script_events(&mut self) -> Vec<ScriptEvent> {
        self.script_in.drain(..).collect()
    }

    /// The newest `ResourceList` the server sent, once.
    pub fn take_resource_list(&mut self) -> Option<ResourceList> {
        self.resource_list.take()
    }

    /// Send a client → server script event on EVENTS (≤ 16 KB, contracts §5.11). Only in session.
    pub fn send_script_event(&mut self, ev: &ScriptEvent) -> Result<(), CoreError> {
        if self.state != ConnState::InSession {
            return Err(CoreError::State("not in session"));
        }
        let bytes = ev.seal_c2s().map_err(|e| CoreError::Invalid(e.0))?;
        let link = self.link.as_mut().ok_or(CoreError::State("no link"))?;
        link.net
            .send(ChannelId::Events, &bytes)
            .map_err(|e| CoreError::Io(e.to_string()))?;
        bump(&mut self.stats.script_events_out);
        Ok(())
    }

    /// Set the adapter identity sent in Hello (the server keys its adapter-class table on it, contracts L2).
    pub fn set_adapter_identity(&mut self, id: &str, version: &str, caps: u64) {
        let clip = |s: &str| -> String {
            let mut end = s.len().min(32);
            while !s.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            s.get(..end).unwrap_or("").to_owned()
        };
        self.identity = Identity {
            adapter_id: clip(id),
            adapter_version: clip(version),
            caps,
        };
    }

    /// Current state.
    pub fn state(&self) -> ConnState {
        self.state
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Current interpolation delay (µs).
    pub fn interp_delay_us(&self) -> i64 {
        self.delay.delay_us()
    }

    /// Estimated server time (µs, server timeline) at local time `local_us`, once a tick-stamped packet arrived.
    pub fn server_time_estimate_us(&self, local_us: u64) -> Option<i64> {
        self.clock.server_time_us(local_us)
    }

    /// Render time used for remote entities at local time `local_us` (server estimate − interpolation delay).
    pub fn render_time_us(&self, local_us: u64) -> Option<i64> {
        self.server_time_estimate_us(local_us)
            .map(|s| s.saturating_sub(self.delay.delay_us()))
    }

    /// Session id (0 before Welcome).
    pub fn session(&self) -> u64 {
        self.session
    }

    /// The deployment profile `Welcome` announced (release clients warn on `dev`, ADR-0002 §D5).
    pub fn profile(&self) -> Option<pc::Profile> {
        self.profile
    }

    /// The local socket address, while connecting or in session.
    pub fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.link.as_ref().and_then(|l| l.io.local_addr())
    }

    /// The game server address of the current attempt (the connect token's address the handshake is talking to, the
    /// one datagrams are exchanged with once in session), while connecting or in session. The client's own view:
    /// nothing the server sends changes it (W3secu-2: [`crate::assets::private_origin_allowed`]).
    pub fn server_addr(&self) -> Option<std::net::SocketAddr> {
        self.link.as_ref().and_then(|l| l.net.server_addr())
    }

    /// Start a session with a 2,048-byte connect token (from `auth`'s `/join`; contracts §5.7) over `io`.
    /// `session_id` is the SessionId `/join` returned with the token (the token's client id is sealed inside its
    /// private part, so the client cannot read it); 0 if unknown. The handshake starts on the next pump. The token
    /// is checked for shape and protocol id here.
    pub fn connect_token(
        &mut self,
        token: &[u8],
        session_id: u64,
        io: Box<dyn DatagramIo>,
    ) -> Result<(), CoreError> {
        match self.state {
            ConnState::Faulted => return Err(CoreError::Faulted),
            ConnState::Disconnected => {}
            _ => return Err(CoreError::State("already connecting or connected")),
        }
        Self::check_token(token)?;
        let mut cfg = NetConfig::new(PROTOCOL_ID);
        cfg.rng_seed = self.cfg.rng_seed.map(|s| {
            let mut seed = [0u8; 32];
            for (i, chunk) in seed.chunks_mut(8).enumerate() {
                chunk.copy_from_slice(&s.wrapping_add(i as u64).to_le_bytes());
            }
            seed
        });
        self.link = Some(Link {
            net: NetClient::new(cfg),
            io,
            token: Some(token.to_vec()),
            session_id,
            epoch: None,
            last_instant: None,
        });
        self.state = ConnState::Connecting;
        self.session = 0;
        self.connect_started_us = None;
        self.clock.reset();
        self.server_tick = 0;
        self.profile = None;
        self.up_hz = DEFAULT_UP_HZ;
        Ok(())
    }

    /// [`ClientCore::connect_token`] over a fresh non-blocking UDP socket for the token's first server address.
    pub fn connect_token_udp(&mut self, token: &[u8], session_id: u64) -> Result<(), CoreError> {
        match self.state {
            ConnState::Faulted => return Err(CoreError::Faulted),
            ConnState::Disconnected => {}
            _ => return Err(CoreError::State("already connecting or connected")),
        }
        let t = Self::check_token(token)?;
        let Some(first) = t.server_addresses.as_slice().first().copied() else {
            return Err(CoreError::Invalid("connect token lists no server".into()));
        };
        let io = UdpIo::for_peer(first).map_err(|e| CoreError::Io(e.to_string()))?;
        self.connect_token(token, session_id, Box::new(io))
    }

    fn check_token(token: &[u8]) -> Result<ConnectToken, CoreError> {
        let t = ConnectToken::decode(token)
            .map_err(|e| CoreError::Invalid(format!("connect token: {e}")))?;
        if t.protocol_id != PROTOCOL_ID {
            return Err(CoreError::Invalid(
                "connect token is for another protocol".into(),
            ));
        }
        if t.server_addresses.as_slice().is_empty() {
            return Err(CoreError::Invalid("connect token lists no server".into()));
        }
        Ok(t)
    }

    /// End the session (redundant netcode disconnect packets, best effort). Remote entities are despawned from the
    /// adapter on the next pump.
    pub fn disconnect(&mut self, reason: DisconnectReason) {
        if let Some(mut link) = self.link.take()
            && matches!(self.state, ConnState::Connecting | ConnState::InSession)
            && let Some(now) = link.last_instant
        {
            link.net.disconnect(now);
            link.flush(&mut self.stats);
        }
        for e in self.entities.values() {
            if let (Some(h), false) = (e.handle, e.own_avatar) {
                self.pending_despawn.push(h);
            }
        }
        self.entities.clear();
        self.slots.clear();
        self.histories.clear();
        self.pending_corrections.clear();
        self.script_in.clear();
        self.resource_list = None;
        let was_active = !matches!(self.state, ConnState::Disconnected | ConnState::Faulted);
        if !matches!(self.state, ConnState::Faulted) {
            self.state = ConnState::Disconnected;
        }
        if was_active {
            push_event(
                &mut self.events,
                &mut self.stats,
                Event::Disconnected { reason },
            );
        }
    }

    /// Enter FAULTED (after a caught panic): drop the transport, stop everything. Terminal.
    pub fn fault(&mut self) {
        self.link = None;
        self.state = ConnState::Faulted;
    }

    /// Take up to `max` events, oldest first.
    pub fn take_events(&mut self, max: usize) -> Vec<Event> {
        let n = max.min(self.events.len());
        self.events.drain(..n).collect()
    }

    /// Events waiting.
    pub fn events_pending(&self) -> usize {
        self.events.len()
    }

    /// The mirrored entities, in wire-id order.
    pub fn entities(&self) -> impl Iterator<Item = EntityView> + '_ {
        self.entities.iter().map(|(id, e)| EntityView {
            id: *id,
            handle: e.handle,
            kind: e.kind,
            owned: e.owned.is_some(),
            own_avatar: e.own_avatar,
        })
    }

    fn owned_count(&self) -> usize {
        self.entities.values().filter(|e| e.owned.is_some()).count()
    }

    fn output(&self) -> PumpOutput {
        PumpOutput {
            state: self.state.to_abi(),
            server_tick: self.server_tick,
            entities: u32::try_from(self.entities.len()).unwrap_or(u32::MAX),
            owned: u32::try_from(self.owned_count()).unwrap_or(u32::MAX),
            events_pending: u32::try_from(self.events.len()).unwrap_or(u32::MAX),
            interp_delay_ms: u32::try_from(self.delay.delay_us() / 1000).unwrap_or(0),
        }
    }

    /// One frame. Call inside the adapter's frame callback (ADR-0005 §5).
    pub fn pump(
        &mut self,
        adapter: &mut dyn GameAdapter,
        input: &PumpInput,
    ) -> Result<PumpOutput, CoreError> {
        if self.state == ConnState::Faulted {
            return Err(CoreError::Faulted);
        }
        let now = input.time_us;
        // Datagrams are timestamped at pump time, so arrival times are quantised to one frame.
        self.delay.set_resolution_us(input.dt_us);
        if input.world_ready {
            for h in std::mem::take(&mut self.pending_despawn) {
                match adapter.despawn(h) {
                    Ok(()) => bump(&mut self.stats.despawns),
                    Err(e) if e.0 == VN_E_NOT_FOUND => {}
                    Err(_) => bump(&mut self.stats.adapter_errors),
                }
            }
        }
        if !matches!(self.state, ConnState::Connecting | ConnState::InSession) {
            return Ok(self.output());
        }
        let Some(inst) = self.link.as_mut().map(|l| l.instant(now)) else {
            self.disconnect(DisconnectReason::Io);
            return Ok(self.output());
        };
        if let Some(link) = self.link.as_mut()
            && let Some(token) = link.token.take()
            && link.net.connect_bytes(inst, &token).is_err()
        {
            self.disconnect(DisconnectReason::Denied);
            return Ok(self.output());
        }
        if self.state == ConnState::Connecting {
            let started = *self.connect_started_us.get_or_insert(now);
            if now.saturating_sub(started) > CONNECT_TIMEOUT_US {
                self.disconnect(DisconnectReason::HelloTimeout);
                return Ok(self.output());
            }
        }
        self.receive(inst);
        self.net_events(now);
        if self.state == ConnState::InSession && input.world_ready {
            self.sync_adapter(adapter, now, input.dt_us);
        }
        let interp_units =
            u8::try_from((self.delay.delay_us() / 2000).clamp(33, 100)).unwrap_or(50);
        if let Some(link) = self.link.as_mut() {
            link.net.set_interp_delay(interp_units);
            link.net.update(inst);
        }
        self.net_events(now);
        if let Some(link) = self.link.as_mut() {
            link.flush(&mut self.stats);
            if let Some(c) = link.net.connection() {
                if let Some(d) = c.srtt() {
                    self.stats.rtt_us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
                }
                // vn-net's per-connection counters start at zero with each connection; a core holds one.
                let cs = c.stats();
                self.stats.packets_sent = cs.packets_sent;
                self.stats.packets_lost = cs.packets_lost;
                self.stats.packets_received = cs.packets_received;
                self.stats.retransmits = cs.retransmits;
            }
        }
        if self.state == ConnState::InSession
            && now.saturating_sub(self.last_recv_us) > SESSION_TIMEOUT_US
        {
            self.disconnect(DisconnectReason::Timeout);
        }
        Ok(self.output())
    }

    fn receive(&mut self, inst: Instant) {
        let Some(link) = self.link.as_mut() else {
            return;
        };
        for _ in 0..MAX_DATAGRAMS_PER_PUMP {
            match link.io.recv_from(&mut self.recv_buf) {
                Ok(Some((n, from))) => {
                    bump(&mut self.stats.datagrams_in);
                    self.stats.bytes_in = self.stats.bytes_in.saturating_add(n as u64);
                    if let Some(bytes) = self.recv_buf.get(..n) {
                        link.net.handle_datagram(inst, from, bytes);
                    }
                }
                Ok(None) => return,
                Err(_) => {
                    self.disconnect(DisconnectReason::Io);
                    return;
                }
            }
        }
    }

    fn net_events(&mut self, now: u64) {
        for _ in 0..MAX_NET_EVENTS_PER_PUMP {
            let Some(ev) = self.link.as_mut().and_then(|l| l.net.poll_event()) else {
                return;
            };
            match ev {
                ClientEvent::Connected { .. } => self.send_hello(),
                ClientEvent::Message { channel, data } => {
                    self.last_recv_us = now;
                    if channel == ChannelId::Control {
                        bump(&mut self.stats.control_in);
                        if scriptwire::message_type(&data) == Some(scriptwire::types::RESOURCE_LIST)
                        {
                            self.on_resource_list(&data);
                        } else {
                            match msgs::decode_to_client(&data) {
                                Ok(m) => self.apply(m, now),
                                Err(_) => bump(&mut self.stats.decode_errors),
                            }
                        }
                    } else if channel == ChannelId::Events {
                        self.on_script_event(&data);
                    } else {
                        // STATE, CHAT/UI and BULK carry replicated records, UI and bulk traffic: not served yet.
                        bump(&mut self.stats.ignored_in);
                    }
                }
                ClientEvent::Chunk {
                    chunk_type: ty,
                    body,
                } => {
                    self.last_recv_us = now;
                    self.on_chunk(ty, &body, now);
                }
                ClientEvent::RebindSent { .. } => bump(&mut self.stats.rebinds),
                ClientEvent::Disconnected { state } => {
                    self.disconnect(DisconnectReason::of_net(state));
                }
                ClientEvent::Delivered(_)
                | ClientEvent::Lost(_)
                | ClientEvent::ChallengeAnswered { .. } => {}
            }
            if self.link.is_none() {
                return;
            }
        }
    }

    fn on_resource_list(&mut self, data: &[u8]) {
        if self.state != ConnState::InSession {
            // Script traffic before Welcome is a server bug: refuse it.
            bump(&mut self.stats.decode_errors);
            return;
        }
        match scriptwire::decode_resource_list(data) {
            Ok(l) => {
                bump(&mut self.stats.resource_lists);
                self.resource_list = Some(l);
            }
            Err(_) => bump(&mut self.stats.decode_errors),
        }
    }

    fn on_script_event(&mut self, data: &[u8]) {
        if self.state != ConnState::InSession {
            bump(&mut self.stats.script_events_bad);
            return;
        }
        match scriptwire::decode_script_event(data, vn_proto::channel::MAX_SERVER_RELIABLE_MESSAGE)
        {
            Ok(ev) if self.script_in.len() < MAX_SCRIPT_EVENTS_IN => {
                bump(&mut self.stats.script_events_in);
                self.script_in.push_back(ev);
            }
            _ => bump(&mut self.stats.script_events_bad),
        }
    }

    fn send_hello(&mut self) {
        let Some(link) = self.link.as_mut() else {
            return;
        };
        let hello = pc::Hello {
            proto_minor: PROTOCOL_MINOR,
            features: 0,
            build: self.cfg.client_build.parse().unwrap_or(0),
            adapter_id: BoundedString::try_from(self.identity.adapter_id.as_str())
                .unwrap_or_default(),
            adapter_version: msgs::pack_version(&self.identity.adapter_version),
            // TODO(M2): the component-schema hash (ADR-0002 §D3); no client schema exists in M1.
            schema_hash: [0; 32],
        };
        let _ = self.identity.caps; // informational: the server keys on adapter id and version (ADR-0005 §8)
        match msgs::seal(&hello) {
            Ok(b) if link.net.send(ChannelId::Control, &b).is_ok() => {}
            _ => {
                self.disconnect(DisconnectReason::Io);
            }
        }
    }

    fn apply(&mut self, msg: ToClient, now: u64) {
        if self.state == ConnState::Connecting {
            match msg {
                ToClient::Welcome(w) => {
                    let session = self.link.as_ref().map_or(0, |l| l.session_id);
                    self.session = session;
                    self.state = ConnState::InSession;
                    self.last_recv_us = now;
                    self.up_hz = u32::from(w.up_hz).clamp(1, 60);
                    self.delay
                        .set_bounds(SERVER_INTERP_BOUNDS_MS.0, SERVER_INTERP_BOUNDS_MS.1);
                    self.server_tick = w.tick;
                    self.clock.observe(now, w.tick);
                    self.profile = Some(w.profile);
                    if let (Some(link), Some(t)) = (self.link.as_mut(), w.ticket()) {
                        link.net.set_route_ticket(*t);
                    }
                    push_event(
                        &mut self.events,
                        &mut self.stats,
                        Event::Connected { session },
                    );
                }
                ToClient::Kick(_) => self.disconnect(DisconnectReason::Kicked),
                ToClient::Drain(_) => self.disconnect(DisconnectReason::Drained),
                // Replication before Welcome is a server bug: refuse it.
                _ => bump(&mut self.stats.decode_errors),
            }
            return;
        }
        match msg {
            ToClient::Welcome(_) => {} // a duplicate of the one that opened the session
            ToClient::RouteTicket(t) => {
                if let Some(link) = self.link.as_mut() {
                    link.net.set_route_ticket(t.ticket);
                }
            }
            ToClient::Kick(_) => self.disconnect(DisconnectReason::Kicked),
            ToClient::Drain(_) => self.disconnect(DisconnectReason::Drained),
            ToClient::Spawn(s) => self.on_spawn(s, now),
            ToClient::Despawn(d) => self.on_despawn(d.slot),
            ToClient::Grant(g) => self.on_grant(g.slot, g.ownership_epoch),
            ToClient::Revoke(r) => self.on_revoke(r.slot, r.ownership_epoch),
            ToClient::Correction(c) => self.on_correction(&c),
            ToClient::Unknown(_) => bump(&mut self.stats.ignored_in),
        }
    }

    fn on_spawn(&mut self, s: rc::Spawn, now: u64) {
        let (Ok(id), Some((kind, model))) = (
            WireEntityId::new(s.wire_id),
            msgs::split_archetype(s.archetype),
        ) else {
            bump(&mut self.stats.decode_errors);
            return;
        };
        let Some(kind) = EntityKind::from_abi(u32::from(kind)) else {
            bump(&mut self.stats.decode_errors);
            return;
        };
        if s.flags & rc::SPAWN_FLAG_PROXY != 0 {
            // TODO(M4): far-tier proxies (PROXY chunks) are not mirrored into the adapter yet.
            bump(&mut self.stats.ignored_in);
            return;
        }
        // The slot names another entity: that one left implicitly.
        if let Some(old) = self.slots.get(&s.slot).copied()
            && old != id
        {
            self.remove_entity(old);
        }
        if let Some(e) = self.entities.get_mut(&id) {
            // Already mirrored (re-sent, or moved to another slot).
            if e.slot != s.slot {
                let old_slot = e.slot;
                e.slot = s.slot;
                self.slots.remove(&old_slot);
            }
            self.slots.insert(s.slot, id);
            return;
        }
        if self.entities.len() >= MAX_ENTITIES {
            bump(&mut self.stats.decode_errors);
            return;
        }
        let own_avatar = s.flags & rc::SPAWN_FLAG_SELF != 0;
        let mut interp = InterpBuffer::new();
        let mut placement = None;
        // Records may arrive before the Spawn (vn_proto::snapshot): start from the newest one.
        if let (Some((_, tick, q)), Some(quant)) =
            (self.histories.get(&s.slot), self.quant.as_ref())
        {
            let t = msgs::dequantize(quant, q);
            interp.push(tick_time_us(*tick), t);
            if own_avatar {
                placement = Some(t);
            }
        }
        self.entities.insert(
            id,
            NetEntity {
                slot: s.slot,
                kind,
                model,
                own_avatar,
                handle: None,
                spawn_failed: false,
                interp,
                owned: None,
                placement,
                spawned_us: now,
                last_sent_us: None,
                last_owned_pos: None,
            },
        );
        self.slots.insert(s.slot, id);
        push_event(
            &mut self.events,
            &mut self.stats,
            Event::EntitySpawned { id },
        );
    }

    fn remove_entity(&mut self, id: WireEntityId) {
        if let Some(e) = self.entities.remove(&id) {
            self.slots.remove(&e.slot);
            if let (Some(h), false) = (e.handle, e.own_avatar) {
                self.pending_despawn.push(h);
            }
            push_event(
                &mut self.events,
                &mut self.stats,
                Event::EntityDespawned { id },
            );
        }
    }

    fn on_despawn(&mut self, slot: ClientSlot) {
        self.histories.remove(&slot);
        match self.slots.get(&slot).copied() {
            Some(id) => self.remove_entity(id),
            None => bump(&mut self.stats.decode_errors),
        }
    }

    fn on_grant(&mut self, slot: ClientSlot, epoch: u16) {
        let Some(e) = self
            .slots
            .get(&slot)
            .and_then(|id| self.entities.get_mut(id))
        else {
            bump(&mut self.stats.decode_errors);
            return;
        };
        let id = self.slots.get(&slot).copied();
        match e.owned.as_mut() {
            Some(o) if o.epoch() == epoch => return, // re-sent grant
            Some(o) => o.regrant(epoch),
            None => e.owned = Some(OwnedState::new(epoch)),
        }
        e.interp.clear();
        e.last_sent_us = None;
        if let Some(id) = id {
            push_event(
                &mut self.events,
                &mut self.stats,
                Event::OwnershipGranted { id, epoch },
            );
        }
    }

    fn on_revoke(&mut self, slot: ClientSlot, epoch: u16) {
        let Some(id) = self.slots.get(&slot).copied() else {
            bump(&mut self.stats.decode_errors);
            return;
        };
        if let Some(e) = self.entities.get_mut(&id)
            && e.owned.as_ref().is_some_and(|o| o.epoch() == epoch)
        {
            e.owned = None;
            e.last_owned_pos = None;
            push_event(
                &mut self.events,
                &mut self.stats,
                Event::OwnershipRevoked { id },
            );
        }
    }

    fn on_correction(&mut self, c: &rc::Correction) {
        let (Some(id), Some(quant)) = (self.slots.get(&c.slot).copied(), self.quant.as_ref())
        else {
            bump(&mut self.stats.decode_errors);
            return;
        };
        let Ok(q) = msgs::decode_state(quant, c.record.as_slice()) else {
            bump(&mut self.stats.decode_errors);
            return;
        };
        if self.pending_corrections.len() < MAX_PENDING_CORRECTIONS {
            self.pending_corrections.push(PendingCorrection {
                id,
                epoch: c.ownership_epoch,
                seq: c.owner_seq,
                transform: msgs::dequantize(quant, &q),
            });
        }
    }

    fn on_chunk(&mut self, ty: u8, body: &[u8], now: u64) {
        match ty {
            chunk_type::SNAPSHOT => self.on_snapshot(body, now),
            chunk_type::TIMESYNC => match msgs::parse_timesync_s2c(body) {
                Ok(ts) => {
                    self.clock.observe(now, ts.server_tick);
                    if wrapping_newer(ts.server_tick, self.server_tick) {
                        self.server_tick = ts.server_tick;
                    }
                }
                Err(_) => bump(&mut self.stats.decode_errors),
            },
            chunk_type::BUDGET => match msgs::parse_budget_s2c(body) {
                Ok((_, up_hz)) if up_hz > 0 => self.up_hz = u32::from(up_hz).clamp(1, 60),
                Ok(_) => {}
                Err(_) => bump(&mut self.stats.decode_errors),
            },
            // PROXY (far tier, M4) and optional extensions are not used by the M1 core.
            _ => bump(&mut self.stats.ignored_in),
        }
    }

    fn on_snapshot(&mut self, body: &[u8], now: u64) {
        bump(&mut self.stats.snapshots_in);
        let Some(quant) = self.quant.as_ref() else {
            bump(&mut self.stats.decode_errors);
            return;
        };
        let sb = match msgs::parse_snapshot_body(body) {
            Ok(sb) => sb,
            Err(_) => {
                bump(&mut self.stats.decode_errors);
                return;
            }
        };
        let tick = sb.tick;
        let wire_tick = Tick::new(u64::from(tick));
        let histories = &self.histories;
        let (records, err) = msgs::decode_snapshot_records(quant, &sb, |slot, age| {
            histories
                .get(&slot)
                .and_then(|(h, _, _)| h.baseline(wire_tick, age).ok().flatten())
        });
        if err.is_some() {
            bump(&mut self.stats.decode_errors);
        }
        self.clock.observe(now, tick);
        self.delay.on_arrival(now, tick);
        if wrapping_newer(tick, self.server_tick) {
            self.server_tick = tick;
        }
        let t_us = tick_time_us(tick);
        for r in records {
            let Some(q) = r.state else {
                bump(&mut self.stats.records_skipped);
                continue;
            };
            bump(&mut self.stats.records_in);
            // Keep every record, Spawned or not: an ack tells the server we hold it as a baseline.
            let room = self.histories.len() < MAX_SLOT_HISTORIES;
            match self.histories.get_mut(&r.slot) {
                Some((h, last_tick, last)) => {
                    h.insert(wire_tick, q);
                    if !wrapping_newer(*last_tick, tick) {
                        *last_tick = tick;
                        *last = q;
                    }
                }
                None if room => {
                    let mut h = ReceivedHistory::new();
                    h.insert(wire_tick, q);
                    self.histories.insert(r.slot, (h, tick, q));
                }
                None => {}
            }
            let Some(e) = self
                .slots
                .get(&r.slot)
                .and_then(|id| self.entities.get_mut(id))
            else {
                continue;
            };
            let t = msgs::dequantize(quant, &q);
            if e.own_avatar && e.handle.is_none() {
                // Owned already (the Grant follows the Spawn), but not bound yet: this is the placement.
                e.placement = Some(t);
            }
            if e.owned.is_some() {
                continue;
            }
            e.interp.push(t_us, t);
        }
    }

    fn sync_adapter(&mut self, adapter: &mut dyn GameAdapter, now: u64, dt_us: u32) {
        let caps = adapter.caps();
        let mut used = cap_bit(VN_CAP_TRANSFORM_READ) | cap_bit(VN_CAP_TRANSFORM_WRITE);
        let Self {
            entities,
            link,
            stats,
            events,
            pending_corrections,
            clock,
            delay,
            up_hz,
            cfg,
            quant,
            ..
        } = self;

        // 1. Spawn or bind.
        for e in entities.values_mut() {
            if e.handle.is_some() || e.spawn_failed {
                continue;
            }
            if e.own_avatar {
                if e.placement.is_none() && now.saturating_sub(e.spawned_us) < OWN_PLACEMENT_WAIT_US
                {
                    continue; // wait for the server's state of our avatar (see OWN_PLACEMENT_WAIT_US)
                }
                used |= cap_bit(VN_CAP_LOCAL_PLAYER);
                match adapter.local_player() {
                    Ok(h) => {
                        e.handle = Some(h);
                        if let Some(t) = e.placement.take()
                            && adapter.set_transform(h, &t).is_err()
                        {
                            bump(&mut stats.adapter_errors);
                        }
                    }
                    Err(_) => {
                        e.spawn_failed = true;
                        bump(&mut stats.adapter_errors);
                    }
                }
                continue;
            }
            if !caps.has(e.kind.capability()) {
                e.spawn_failed = true;
                continue;
            }
            used |= cap_bit(e.kind.capability());
            // No state yet (the Spawn carries none; its first SNAPSHOT record has not arrived): wait.
            let Some((_, t)) = e.interp.newest() else {
                continue;
            };
            match adapter.spawn(e.kind, e.model, &t, true) {
                Ok(h) => {
                    e.handle = Some(h);
                    bump(&mut stats.spawns);
                }
                Err(err) => {
                    bump(&mut stats.adapter_errors);
                    match err.0 {
                        VN_E_LIMIT => break, // adapter full: retry next frame
                        VN_E_NOT_FOUND | VN_E_UNSUPPORTED | VN_E_INVALID_ARGUMENT => {
                            e.spawn_failed = true
                        }
                        _ => {}
                    }
                }
            }
        }

        // 2. Corrections for owned entities.
        for c in pending_corrections.drain(..) {
            let Some(e) = entities.get_mut(&c.id) else {
                continue;
            };
            let (Some(h), Some(owned)) = (e.handle, e.owned.as_mut()) else {
                continue;
            };
            let Ok(current) = adapter.get_transform(h) else {
                bump(&mut stats.adapter_errors);
                continue;
            };
            let before = (owned.corrections, owned.snaps);
            let action = owned.on_correction(c.epoch, c.seq, c.transform, current);
            let error_mm =
                (crate::math::length(sub(c.transform.position, current.position)) * 1000.0) as i64;
            match action {
                CorrectionAction::Ignore => {}
                CorrectionAction::Snap(t) => {
                    if adapter.set_transform(h, &t).is_err() {
                        bump(&mut stats.adapter_errors);
                    }
                    push_event(
                        events,
                        stats,
                        Event::Corrected {
                            id: c.id,
                            error_mm,
                            snapped: true,
                        },
                    );
                }
                CorrectionAction::Blend => push_event(
                    events,
                    stats,
                    Event::Corrected {
                        id: c.id,
                        error_mm,
                        snapped: false,
                    },
                ),
            }
            stats.corrections = stats
                .corrections
                .saturating_add(owned.corrections.saturating_sub(before.0));
            stats.snaps = stats
                .snaps
                .saturating_add(owned.snaps.saturating_sub(before.1));
        }

        // 3. Per-entity transforms.
        let render_us = clock
            .server_time_us(now)
            .map(|s| s.saturating_sub(delay.delay_us()));
        let hz = if cfg.owner_send_hz == 0 {
            *up_hz
        } else {
            cfg.owner_send_hz.min(*up_hz)
        }
        .max(1);
        let send_interval_us = 1_000_000 / u64::from(hz);
        let derive_velocity = !caps.has(VN_CAP_VELOCITY);
        if !derive_velocity {
            used |= cap_bit(VN_CAP_VELOCITY);
        }
        for (id, e) in entities.iter_mut() {
            let Some(h) = e.handle else {
                continue;
            };
            let lost = if let Some(owned) = e.owned.as_mut() {
                match adapter.get_transform(h) {
                    Ok(mut cur) => {
                        if let Some(t) = owned.frame_adjust(dt_us, cur) {
                            if adapter.set_transform(h, &t).is_err() {
                                bump(&mut stats.adapter_errors);
                            }
                            cur = t;
                        }
                        if derive_velocity {
                            if let Some((t0, p0)) = e.last_owned_pos
                                && now > t0
                            {
                                let dt = now.saturating_sub(t0) as f32 * 1.0e-6;
                                cur.velocity = scale(sub(cur.position, p0), 1.0 / dt);
                            }
                            e.last_owned_pos = Some((now, cur.position));
                        }
                        // Half a frame of tolerance, so 20 Hz at 60 fps is every 3rd frame, not every 4th.
                        let due = |t: u64| {
                            now.saturating_sub(t).saturating_add(u64::from(dt_us / 2))
                                >= send_interval_us
                        };
                        if e.last_sent_us.is_none_or(due) {
                            let state = quant
                                .as_ref()
                                .and_then(|qz| msgs::quantize(qz, &cur).ok().map(|s| (qz, s)));
                            match state {
                                Some((qz, state)) => {
                                    let seq = owned.record_sent(cur);
                                    let rec = OwnerRecord {
                                        slot: e.slot,
                                        epoch: owned.epoch(),
                                        seq,
                                        state,
                                    };
                                    let sent = msgs::encode_owner(qz, &[rec]).ok().is_some_and(
                                        |(count, bytes)| {
                                            link.as_mut().is_some_and(|l| {
                                                l.net
                                                    .send_chunk(
                                                        &Chunk::Owner(OwnerChunk {
                                                            count,
                                                            records: &bytes,
                                                        }),
                                                        false,
                                                    )
                                                    .is_ok()
                                            })
                                        },
                                    );
                                    if sent {
                                        bump(&mut stats.owner_updates);
                                    } else {
                                        bump(&mut stats.send_errors);
                                    }
                                }
                                // Outside the quantisable world (or non-finite): nothing valid to send.
                                None => bump(&mut stats.decode_errors),
                            }
                            e.last_sent_us = Some(now);
                        }
                        false
                    }
                    Err(err) => err.0 == VN_E_NOT_FOUND,
                }
            } else if let Some(render) = render_us
                && let Some((t, _mode)) = e.interp.sample(render)
            {
                match adapter.set_transform(h, &t) {
                    Ok(()) => false,
                    Err(err) => {
                        bump(&mut stats.adapter_errors);
                        err.0 == VN_E_NOT_FOUND
                    }
                }
            } else {
                false
            };
            if lost {
                e.handle = None;
                if e.own_avatar {
                    e.placement = None;
                }
                bump(&mut stats.entities_lost);
                push_event(events, stats, Event::EntityLost { id: *id });
            }
        }
        stats.assumed_caps_used |= used & caps.supported & !caps.confirmed;
    }
}

/// `a` newer than `b` in wrapping u32 tick space.
fn wrapping_newer(a: u32, b: u32) -> bool {
    let d = a.wrapping_sub(b);
    d != 0 && d < 0x8000_0000
}
