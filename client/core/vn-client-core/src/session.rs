// SPDX-License-Identifier: MIT OR Apache-2.0
//! The client session: connection state machine, entity mirror, and the per-frame pump that drives the adapter.
//!
//! State machine (subset of ADR-0002 §D4 "Client" for M1):
//! ```text
//!  DISCONNECTED ─connect→ CONNECTING (Hello every 500 ms) ─Welcome→ IN_SESSION
//!  CONNECTING ─10 s without Welcome→ DISCONNECTED(hello_timeout)
//!  IN_SESSION ─10 s silence→ DISCONNECTED(timeout) ; ─Kick→ DISCONNECTED(kicked) ; ─disconnect()→ DISCONNECTED
//!  any ─panic caught at the FFI boundary→ FAULTED (terminal; transport dropped)
//! ```
//! TODO(M1-integration): REBINDING/RESUMING (ADR-0002 §D2.5, §D3) arrive with vn-net and `auth` (`/join`, `/resume`).
//!
//! Each `pump` (inside the adapter's frame callback): despawn leftovers → receive and apply datagrams → spawn or bind
//! entities in the adapter → apply corrections → for remote entities set the interpolated transform, for owned ones
//! read the adapter transform, blend corrections and send owner updates at `up_hz` → keep-alive and timeouts.

use std::collections::{BTreeMap, VecDeque};

use vn_types::{Vec3, WireEntityId};

use crate::abi::*;
use crate::adapter::{EntityKind, GameAdapter, Handle};
use crate::interp::{InterpBuffer, InterpDelay, ServerClock, tick_time_us};
use crate::math::{Transform, scale, sub};
use crate::reconcile::{CorrectionAction, OwnedState};
use crate::transport::{Transport, UdpTransport};
use crate::wire::{self, Direction, Msg};

/// Hello retry interval (µs) [INVENTED].
pub const HELLO_INTERVAL_US: u64 = 500_000;
/// Give up connecting after this (µs) [INVENTED].
pub const CONNECT_TIMEOUT_US: u64 = 10_000_000;
/// Session timeout on silence (ADR-0002 §D7: 10 s).
pub const SESSION_TIMEOUT_US: u64 = 10_000_000;
/// Timesync / keep-alive ping interval (µs) [INVENTED; ADR-0002 §D7 asks for keep-alive after 100 ms idle, owner
/// updates cover that while owning].
pub const PING_INTERVAL_US: u64 = 250_000;
/// Default owner-update rate (ADR-0002 §D7: 20 Hz, 30 Hz at speed).
pub const DEFAULT_UP_HZ: u32 = 20;
/// Most mirrored entities [INVENTED; K ≤ 128 plus margin].
pub const MAX_ENTITIES: usize = 2048;
/// Most datagrams handled per pump.
pub const MAX_DATAGRAMS_PER_PUMP: usize = 512;
/// Event queue bound.
pub const MAX_EVENTS: usize = 1024;
/// Pending corrections bound.
const MAX_PENDING_CORRECTIONS: usize = 64;
/// Dev wire protocol minor sent in Hello.
pub const PROTO_MINOR: u16 = 1;

/// Connection state (`VN_CORE_STATE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    /// Not connected.
    Disconnected,
    /// Hello sent, waiting for Welcome.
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
    /// No datagram for 10 s.
    Timeout,
    /// The server kicked the client.
    Kicked,
    /// Transport error.
    Io,
    /// The core faulted.
    Faulted,
    /// No Welcome within 10 s.
    HelloTimeout,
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
        }
    }
}

/// Events for the host (`vn_core_event`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Welcome received.
    Connected {
        /// Session id.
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

/// Counters (`vn_core_stats`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Datagrams received.
    pub datagrams_in: u64,
    /// Datagrams sent.
    pub datagrams_out: u64,
    /// Bytes received.
    pub bytes_in: u64,
    /// Bytes sent.
    pub bytes_out: u64,
    /// Datagrams refused by the decoder or the session check.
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
    /// Smoothed RTT (µs), 0 until measured.
    pub rtt_us: u64,
    /// [ASSUMED] capabilities the core has used (ADR-0005 §8).
    pub assumed_caps_used: u64,
}

/// Host configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoreConfig {
    /// Fixed interpolation delay (ms); 0 = adaptive (100 ms until jitter is known).
    pub interp_delay_ms: u32,
    /// Owner-update rate (Hz); 0 = the server's `up_hz` (default 20). Never above the server's rate.
    pub owner_send_hz: u32,
    /// Client build string sent in Hello (≤ 64 B).
    pub client_build: String,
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
    kind: EntityKind,
    model: u64,
    own_avatar: bool,
    handle: Option<Handle>,
    spawn_failed: bool,
    interp: InterpBuffer,
    owned: Option<OwnedState>,
    placement: Option<Transform>,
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

/// The client core (Rust API; the C ABI in `ffi.rs` wraps it).
pub struct ClientCore {
    cfg: CoreConfig,
    state: ConnState,
    transport: Option<Box<dyn Transport>>,
    session: u64,
    connect_started_us: Option<u64>,
    last_hello_us: Option<u64>,
    last_recv_us: u64,
    last_ping_us: Option<u64>,
    clock: ServerClock,
    delay: InterpDelay,
    up_hz: u32,
    server_tick: u32,
    entities: BTreeMap<WireEntityId, NetEntity>,
    pending_despawn: Vec<Handle>,
    pending_corrections: Vec<PendingCorrection>,
    events: VecDeque<Event>,
    stats: Stats,
    identity: Identity,
    recv_buf: Vec<u8>,
}

fn push_event(events: &mut VecDeque<Event>, stats: &mut Stats, e: Event) {
    if events.len() >= MAX_EVENTS {
        stats.events_dropped = stats.events_dropped.saturating_add(1);
    } else {
        events.push_back(e);
    }
}

fn send_msg(
    transport: &mut Option<Box<dyn Transport>>,
    stats: &mut Stats,
    session: u64,
    msg: &Msg,
) {
    let Some(t) = transport.as_mut() else {
        return;
    };
    let Ok(buf) = wire::encode(session, msg) else {
        return; // our own message exceeded a bound: drop it rather than panic
    };
    if t.send(&buf).is_ok() {
        stats.datagrams_out = stats.datagrams_out.saturating_add(1);
        stats.bytes_out = stats.bytes_out.saturating_add(buf.len() as u64);
    }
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
            transport: None,
            session: 0,
            connect_started_us: None,
            last_hello_us: None,
            last_recv_us: 0,
            last_ping_us: None,
            clock: ServerClock::default(),
            delay,
            up_hz: DEFAULT_UP_HZ,
            server_tick: 0,
            entities: BTreeMap::new(),
            pending_despawn: Vec::new(),
            pending_corrections: Vec::new(),
            events: VecDeque::new(),
            stats: Stats::default(),
            identity: Identity {
                adapter_id: String::new(),
                adapter_version: String::new(),
                caps: 0,
            },
            recv_buf: vec![0u8; wire::MAX_DATAGRAM],
        }
    }

    /// Set the adapter identity sent in Hello (the server keys its adapter-class table on it, contracts L2).
    pub fn set_adapter_identity(&mut self, id: &str, version: &str, caps: u64) {
        let clip = |s: &str| -> String {
            let mut end = s.len().min(wire::MAX_ADAPTER_STR);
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

    /// Start a session over `transport`. Hello goes out on the next pump.
    pub fn connect_transport(&mut self, transport: Box<dyn Transport>) -> Result<(), CoreError> {
        match self.state {
            ConnState::Faulted => return Err(CoreError::Faulted),
            ConnState::Disconnected => {}
            _ => return Err(CoreError::State("already connecting or connected")),
        }
        self.transport = Some(transport);
        self.state = ConnState::Connecting;
        self.session = 0;
        self.connect_started_us = None;
        self.last_hello_us = None;
        self.last_ping_us = None;
        self.clock.reset();
        self.server_tick = 0;
        Ok(())
    }

    /// Start a session to a loopback `host:port` over the dev transport.
    pub fn connect_udp(&mut self, address: &str) -> Result<(), CoreError> {
        if matches!(self.state, ConnState::Faulted) {
            return Err(CoreError::Faulted);
        }
        if !matches!(self.state, ConnState::Disconnected) {
            return Err(CoreError::State("already connecting or connected"));
        }
        let t = UdpTransport::connect(address).map_err(|e| match e.kind() {
            std::io::ErrorKind::Unsupported => CoreError::Unsupported(e.to_string()),
            _ => CoreError::Io(e.to_string()),
        })?;
        self.connect_transport(Box::new(t))
    }

    /// End the session (Bye is best effort). Remote entities are despawned from the adapter on the next pump.
    pub fn disconnect(&mut self, reason: DisconnectReason) {
        if self.transport.is_some() && self.state == ConnState::InSession {
            send_msg(
                &mut self.transport,
                &mut self.stats,
                self.session,
                &Msg::Bye,
            );
        }
        self.transport = None;
        for e in self.entities.values() {
            if let (Some(h), false) = (e.handle, e.own_avatar) {
                self.pending_despawn.push(h);
            }
        }
        self.entities.clear();
        self.pending_corrections.clear();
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
        self.transport = None;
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
                    Ok(()) => self.stats.despawns = self.stats.despawns.saturating_add(1),
                    Err(e) if e.0 == VN_E_NOT_FOUND => {}
                    Err(_) => {
                        self.stats.adapter_errors = self.stats.adapter_errors.saturating_add(1)
                    }
                }
            }
        }
        if self.state == ConnState::Connecting {
            let started = *self.connect_started_us.get_or_insert(now);
            if now.saturating_sub(started) > CONNECT_TIMEOUT_US {
                self.disconnect(DisconnectReason::HelloTimeout);
                return Ok(self.output());
            }
            if self
                .last_hello_us
                .is_none_or(|t| now.saturating_sub(t) >= HELLO_INTERVAL_US)
            {
                let hello = Msg::Hello {
                    proto: PROTO_MINOR,
                    build: self.cfg.client_build.clone(),
                    adapter_id: self.identity.adapter_id.clone(),
                    adapter_version: self.identity.adapter_version.clone(),
                    caps: self.identity.caps,
                };
                send_msg(&mut self.transport, &mut self.stats, 0, &hello);
                self.last_hello_us = Some(now);
            }
        }
        if matches!(self.state, ConnState::Connecting | ConnState::InSession) {
            self.receive(now);
        }
        if self.state == ConnState::InSession && input.world_ready {
            self.sync_adapter(adapter, now, input.dt_us);
        }
        if self.state == ConnState::InSession {
            if self
                .last_ping_us
                .is_none_or(|t| now.saturating_sub(t) >= PING_INTERVAL_US)
            {
                send_msg(
                    &mut self.transport,
                    &mut self.stats,
                    self.session,
                    &Msg::Ping {
                        client_time_us: now,
                    },
                );
                self.last_ping_us = Some(now);
            }
            if now.saturating_sub(self.last_recv_us) > SESSION_TIMEOUT_US {
                self.disconnect(DisconnectReason::Timeout);
            }
        }
        Ok(self.output())
    }

    fn receive(&mut self, now: u64) {
        for _ in 0..MAX_DATAGRAMS_PER_PUMP {
            let Some(t) = self.transport.as_mut() else {
                return;
            };
            let n = match t.recv(&mut self.recv_buf) {
                Ok(Some(n)) => n,
                Ok(None) => return,
                Err(e) => {
                    // ICMP port-unreachable surfaces as ConnectionRefused on connected UDP sockets; while connecting
                    // the server may simply not be up yet, so keep retrying until the connect timeout.
                    if e.kind() == std::io::ErrorKind::ConnectionRefused {
                        return;
                    }
                    self.disconnect(DisconnectReason::Io);
                    return;
                }
            };
            self.stats.datagrams_in = self.stats.datagrams_in.saturating_add(1);
            self.stats.bytes_in = self.stats.bytes_in.saturating_add(n as u64);
            let Some(bytes) = self.recv_buf.get(..n) else {
                continue;
            };
            match wire::decode(bytes, Direction::ToClient) {
                Ok((session, msg)) => self.apply(session, msg, now),
                Err(_) => self.stats.decode_errors = self.stats.decode_errors.saturating_add(1),
            }
            if self.state == ConnState::Disconnected {
                return;
            }
        }
    }

    fn apply(&mut self, header_session: u64, msg: Msg, now: u64) {
        if self.state == ConnState::Connecting {
            match msg {
                Msg::Welcome {
                    session,
                    tick,
                    up_hz,
                    interp_min_ms,
                    interp_max_ms,
                } if session != 0 => {
                    self.session = session;
                    self.state = ConnState::InSession;
                    self.last_recv_us = now;
                    self.up_hz = u32::from(up_hz).clamp(1, 60);
                    self.delay.set_bounds(interp_min_ms, interp_max_ms);
                    self.server_tick = tick;
                    self.clock.observe(now, tick);
                    push_event(
                        &mut self.events,
                        &mut self.stats,
                        Event::Connected { session },
                    );
                }
                Msg::Kick { .. } => self.disconnect(DisconnectReason::Kicked),
                _ => self.stats.decode_errors = self.stats.decode_errors.saturating_add(1),
            }
            return;
        }
        if header_session != self.session {
            self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
            return;
        }
        self.last_recv_us = now;
        match msg {
            Msg::Welcome { .. } => {} // duplicate of the one that opened the session
            Msg::Spawn {
                id,
                kind,
                model,
                flags,
                tick,
                transform,
            } => {
                let Some(kind) = EntityKind::from_abi(u32::from(kind)) else {
                    return;
                };
                let own_avatar = flags & wire::SPAWN_FLAG_OWN_AVATAR != 0;
                if let Some(e) = self.entities.get_mut(&id) {
                    if e.owned.is_none() {
                        e.interp.push(tick_time_us(tick), transform);
                    }
                    return;
                }
                if self.entities.len() >= MAX_ENTITIES {
                    self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
                    return;
                }
                let mut interp = InterpBuffer::new();
                interp.push(tick_time_us(tick), transform);
                self.entities.insert(
                    id,
                    NetEntity {
                        kind,
                        model,
                        own_avatar,
                        handle: None,
                        spawn_failed: false,
                        interp,
                        owned: None,
                        placement: own_avatar.then_some(transform),
                        last_sent_us: None,
                        last_owned_pos: None,
                    },
                );
                push_event(
                    &mut self.events,
                    &mut self.stats,
                    Event::EntitySpawned { id },
                );
            }
            Msg::Despawn { id } => {
                if let Some(e) = self.entities.remove(&id) {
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
            Msg::Snapshot { tick, entries } => {
                self.clock.observe(now, tick);
                self.delay.on_arrival(now, tick);
                if wrapping_newer(tick, self.server_tick) {
                    self.server_tick = tick;
                }
                let t_us = tick_time_us(tick);
                for (id, t) in entries {
                    if let Some(e) = self.entities.get_mut(&id)
                        && e.owned.is_none()
                    {
                        e.interp.push(t_us, t);
                    }
                }
            }
            Msg::Grant { id, epoch } => {
                if let Some(e) = self.entities.get_mut(&id) {
                    match e.owned.as_mut() {
                        Some(o) if o.epoch() == epoch => return, // keyframe resend
                        Some(o) => o.regrant(epoch),
                        None => e.owned = Some(OwnedState::new(epoch)),
                    }
                    e.interp.clear();
                    e.last_sent_us = None;
                    push_event(
                        &mut self.events,
                        &mut self.stats,
                        Event::OwnershipGranted { id, epoch },
                    );
                }
            }
            Msg::Revoke { id, epoch } => {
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
            Msg::Correction {
                id,
                epoch,
                seq,
                transform,
            } => {
                if self.pending_corrections.len() < MAX_PENDING_CORRECTIONS {
                    self.pending_corrections.push(PendingCorrection {
                        id,
                        epoch,
                        seq,
                        transform,
                    });
                }
            }
            Msg::Pong {
                client_time_us,
                tick,
            } => {
                if client_time_us <= now {
                    let rtt = now.saturating_sub(client_time_us);
                    self.stats.rtt_us = if self.stats.rtt_us == 0 {
                        rtt
                    } else {
                        // EMA α = 1/8.
                        self.stats.rtt_us.saturating_mul(7).saturating_add(rtt) / 8
                    };
                }
                self.clock.observe(now, tick);
            }
            Msg::Kick { .. } => self.disconnect(DisconnectReason::Kicked),
            // Client-to-server kinds never pass the decoder's direction check.
            Msg::Hello { .. } | Msg::Owner { .. } | Msg::Ping { .. } | Msg::Bye => {}
        }
    }

    fn sync_adapter(&mut self, adapter: &mut dyn GameAdapter, now: u64, dt_us: u32) {
        let caps = adapter.caps();
        let mut used = cap_bit(VN_CAP_TRANSFORM_READ) | cap_bit(VN_CAP_TRANSFORM_WRITE);
        let Self {
            entities,
            transport,
            stats,
            events,
            pending_corrections,
            clock,
            delay,
            session,
            up_hz,
            cfg,
            ..
        } = self;

        // 1. Spawn or bind.
        for (id, e) in entities.iter_mut() {
            if e.handle.is_some() || e.spawn_failed {
                continue;
            }
            if e.own_avatar {
                used |= cap_bit(VN_CAP_LOCAL_PLAYER);
                match adapter.local_player() {
                    Ok(h) => {
                        e.handle = Some(h);
                        if let Some(t) = e.placement.take()
                            && adapter.set_transform(h, &t).is_err()
                        {
                            stats.adapter_errors = stats.adapter_errors.saturating_add(1);
                        }
                    }
                    Err(_) => {
                        e.spawn_failed = true;
                        stats.adapter_errors = stats.adapter_errors.saturating_add(1);
                    }
                }
                continue;
            }
            if !caps.has(e.kind.capability()) {
                e.spawn_failed = true;
                continue;
            }
            used |= cap_bit(e.kind.capability());
            let Some((_, t)) = e.interp.newest() else {
                continue;
            };
            match adapter.spawn(e.kind, e.model, &t, true) {
                Ok(h) => {
                    e.handle = Some(h);
                    stats.spawns = stats.spawns.saturating_add(1);
                }
                Err(err) => {
                    stats.adapter_errors = stats.adapter_errors.saturating_add(1);
                    match err.0 {
                        VN_E_LIMIT => break, // adapter full: retry next frame
                        VN_E_NOT_FOUND | VN_E_UNSUPPORTED | VN_E_INVALID_ARGUMENT => {
                            e.spawn_failed = true
                        }
                        _ => {}
                    }
                }
            }
            let _ = id;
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
                stats.adapter_errors = stats.adapter_errors.saturating_add(1);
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
                        stats.adapter_errors = stats.adapter_errors.saturating_add(1);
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
                                stats.adapter_errors = stats.adapter_errors.saturating_add(1);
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
                            let seq = owned.record_sent(cur);
                            send_msg(
                                transport,
                                stats,
                                *session,
                                &Msg::Owner {
                                    id: *id,
                                    epoch: owned.epoch(),
                                    seq,
                                    transform: cur,
                                },
                            );
                            stats.owner_updates = stats.owner_updates.saturating_add(1);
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
                        stats.adapter_errors = stats.adapter_errors.saturating_add(1);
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
                stats.entities_lost = stats.entities_lost.saturating_add(1);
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
