// SPDX-License-Identifier: MIT OR Apache-2.0
//! The server endpoint: netcode 1.03 server + VN-E1 history + VN-E2 REBIND path validation + VNP connections
//! (ADR-0002 rev 4 §D1, §D2.3, §D2.5, §D4 "Gateway address", §D10; contracts §5.7, §5.11).
//!
//! Sans-IO: feed datagrams with [`Server::handle_datagram`], call [`Server::update`] every tick, send what
//! [`Server::poll_transmit`] yields, handle [`Server::poll_event`]. [`crate::udp`] drives it over tokio sockets
//! and [`crate::sim`] over a simulated link.
//!
//! # Admission, cheapest first (§D10 item 2)
//!
//! 1. First byte and size ([`vn_proto::vnr::classify`]).
//! 2. Requests: exactly 1,086 B, version, protocol id, expiry in `(now, now + max_lifetime + skew]` against the
//!    **current** wall clock, the restart rule (expiry − max lifetime after the server start, no skew; see
//!    [`crate::wallclock`], W3code-2), then a per-IP bucket (4/s, burst 16), **then** the private-token AEAD.
//!    Nothing allocates per source before the AEAD succeeds; the history is the only pre-connection state
//!    (bounded). A request from an address that is only another session's REBIND **candidate** is admitted like
//!    any other (T4secu-9): a candidate is unvalidated and anyone can create one with a spoofed source.
//! 3. Established tuples: the replay test, then AEAD. Caps (§5.11) are charged only on authenticated packets, so
//!    spoofed garbage can neither get a client kicked nor starve its flow; it costs one AEAD (≈0.5 µs, F11).
//!    `TODO(M3)`: a gateway-wide garbage budget for Attack B under attack mode (§D10 items 3, 6).
//! 4. REBIND: exactly 160 B, a per-IP bucket, the route ticket AEAD, session/tag/generation checks, sequence and
//!    attempt budget, **then** the keep-alive AEAD (T9).
//!
//! Responses are always smaller than the request that caused them (challenge 341 B < 1,086 B request;
//! PATH challenges ≤ 3 × the bytes received from the candidate).
//!
//! # Security events (threat model §9; T4secu-8)
//!
//! Aggregated per (kind, session) per 10 s by a [`SecurityAggregator`]: the first occurrence is emitted at once,
//! later ones in the window as one event with a count. Pre-authentication kinds (token- or ticket-authenticated,
//! source unproven) draw from their own budget, so a replay flood cannot suppress the events of other sessions. A
//! REBIND replaying a keep-alive sequence the session already used raises no event at all; it is counted in
//! [`ServerStats::rebind_replayed`].

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tracing::{debug, trace, warn};

use vn_proto::channel::ChannelId;
use vn_proto::netcode::{
    self, ChallengeBody, ChallengeToken, EncryptedPacket, KeepAliveBody, PacketType, Receiver,
    USER_DATA_BYTES,
};
use vn_proto::vnp::{self, Chunk, PacketWriter, PathKind, TimeSync, chunk_type};
use vn_proto::vnr::{self, DatagramClass, ROUTE_TICKET_BYTES, RouteTicket};
use vn_proto::{Direction, ProtoError};

use crate::conn::{ConnError, ConnEvent, Connection, ConnectionConfig, SendError, SendToken};
use crate::crypto::{self, Key};
use crate::event::{
    DisconnectReason, GlobalReassemblyBudget, SecurityAggregator, SecurityEvent,
    SecurityFloodConfig, SecurityKind, Transmit,
};
use crate::history::{HistoryRefusal, TokenHistory, TokenTag};
use crate::limit::{BucketConfig, CapVerdict, HashedBuckets, InboundCaps, InboundCapsConfig};
use crate::packet::{datagram_len, open_packet, seal_packet};
use crate::path::{Liveness, PathConfig, PathValidator, PromoteReject, RebindOutcome};
use crate::replay::ReplayWindow;
use crate::wallclock::{TokenClock, TokenTimeRefusal, WallClock, WallSource, check_token_time};

/// Route-ticket settings (VN-E2). Without them the server ignores REBIND.
#[derive(Debug, Clone)]
pub struct RouteConfig {
    /// Route-ticket key (`auth`, gateways, relays; contracts §5.7).
    pub key: Key,
    /// World id the tickets are for.
    pub world_id: u64,
    /// This gateway's id.
    pub gateway_id: u32,
    /// Ticket lifetime in seconds [INVENTED default 3,600].
    pub ticket_lifetime_secs: u32,
}

/// Most connect-token keys a server trial-opens with `[INVENTED]`: a fixed key (the gateway group's dev or local key)
/// plus `auth`'s rotating accept set (current, prepared, previous; T3).
pub const MAX_CONNECT_TOKEN_KEYS: usize = 4;

/// Server configuration. Every number is an `[INVENTED]` default from ADR-0002 / contracts §5.11 unless noted.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Protocol id ([`vn_proto::PROTOCOL_ID`]).
    pub protocol_id: u64,
    /// Connect-token keys, current first (T3), 1..=[`MAX_CONNECT_TOKEN_KEYS`]; replaced at run time with
    /// [`Server::set_connect_token_keys`] as `auth` rotates.
    pub connect_token_keys: Vec<Key>,
    /// Addresses this server answers for; a token must list one (its index is the VN-E1 address index).
    pub public_addresses: Vec<SocketAddr>,
    /// Client slots.
    pub max_clients: u32,
    /// Longest token lifetime the deployment issues (30 s): restart rule and expiry ceiling.
    pub max_token_lifetime_secs: u64,
    /// Clock skew tolerated between `auth` and this gateway (2 s) [INVENTED]: in the expiry ceiling only, never in the
    /// "expired" check or the restart rule ([`crate::wallclock`]).
    pub max_clock_skew_secs: u64,
    /// Token history capacity (≥ 2 × issuance × lifetime, T8).
    pub history_capacity: usize,
    /// VN-E1 entries per token (3; 1 = netcode exactly).
    pub history_entries_per_token: usize,
    /// Half-open encryption mappings.
    pub max_pending: usize,
    /// Accept tokens with a negative (disabled) timeout (dev only; default false).
    pub allow_no_timeout: bool,
    /// Keep-alive after this much send idleness (100 ms, §D7).
    pub keep_alive_interval: Duration,
    /// Redundant disconnect packets.
    pub disconnect_redundancy: u8,
    /// Per-IP connection-request bucket (4/s, burst 16, §D10).
    pub request_rate: BucketConfig,
    /// Slots of the per-IP request bucket table.
    pub request_bucket_slots: usize,
    /// Per-IP REBIND bucket.
    pub rebind_rate: BucketConfig,
    /// Inbound per-client caps (§5.11).
    pub caps: InboundCapsConfig,
    /// VNP connection settings.
    pub connection: ConnectionConfig,
    /// Route tickets (VN-E2); `None` disables REBIND.
    pub route: Option<RouteConfig>,
    /// Path validation.
    pub path: PathConfig,
    /// Accept REBIND only for sessions the gateway marked BOUND (§D2.5 step 2).
    pub require_bound_for_rebind: bool,
    /// Event queue bound.
    pub max_events: usize,
    /// Transmit queue bound.
    pub max_transmits: usize,
    /// Gateway-wide reassembly cap (64 MB, §D6).
    pub global_reassembly_cap: usize,
    /// Sustained shedding after which the largest reassembly consumer is kicked.
    pub reassembly_pressure_kick_after: Duration,
    /// Security events per second of kinds raised after session authentication (200, threat model §9; excess
    /// counted in [`ServerStats::security_suppressed`]).
    pub security_events_per_sec: u64,
    /// Security events per second of pre-authentication kinds ([`SecurityKind::is_pre_auth`]) (50) [INVENTED].
    pub security_pre_auth_events_per_sec: u64,
    /// Aggregation window per (kind, session) (10 s, threat model §9).
    pub security_aggregate_window: Duration,
    /// Open aggregation windows at most (4,096) [INVENTED].
    pub security_aggregate_keys: usize,
    /// Where token and route-ticket expiry read Unix time ([`WallClock`]; default
    /// [`WallClock::Detect`]). Real gateways should set [`WallClock::System`].
    pub wall_clock: WallClock,
    /// Deterministic RNG seed (tests); `None` seeds from the OS.
    pub rng_seed: Option<[u8; 32]>,
}

impl ServerConfig {
    /// Defaults for a gateway with `keys` answering on `public_addresses`.
    pub fn new(
        protocol_id: u64,
        connect_token_keys: Vec<Key>,
        public_addresses: Vec<SocketAddr>,
    ) -> Self {
        Self {
            protocol_id,
            connect_token_keys,
            public_addresses,
            max_clients: 256,
            max_token_lifetime_secs: 30,
            max_clock_skew_secs: 2,
            history_capacity: 65_536,
            history_entries_per_token: crate::history::MAX_ENTRIES_PER_TOKEN,
            max_pending: 1024,
            allow_no_timeout: false,
            keep_alive_interval: Duration::from_millis(100),
            disconnect_redundancy: 10,
            request_rate: BucketConfig::new(4, 16),
            request_bucket_slots: 65_536,
            rebind_rate: BucketConfig::new(4, 16),
            caps: InboundCapsConfig::default(),
            connection: ConnectionConfig::server(),
            route: None,
            path: PathConfig::default(),
            require_bound_for_rebind: true,
            max_events: 65_536,
            max_transmits: 65_536,
            global_reassembly_cap: 64 * 1024 * 1024,
            reassembly_pressure_kick_after: Duration::from_secs(2),
            security_events_per_sec: 200,
            security_pre_auth_events_per_sec: 50,
            security_aggregate_window: Duration::from_secs(10),
            security_aggregate_keys: 4096,
            wall_clock: WallClock::Detect,
            rng_seed: None,
        }
    }
}

/// A configuration the server refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// 1 to [`MAX_CONNECT_TOKEN_KEYS`] connect-token keys are required.
    #[error("1 to 4 connect-token keys are required")]
    Keys,
    /// At least one public address is required.
    #[error("at least one public address is required")]
    Addresses,
    /// `max_clients` must be ≥ 1.
    #[error("max_clients must be at least 1")]
    Slots,
}

/// Handle of a connected client (slot + generation, so a reused slot never aliases an old handle).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClientId {
    slot: u32,
    generation: u32,
}

impl ClientId {
    /// A handle from its parts. Hosts that wrap a [`Server`] (and tests of code driven by one) use this to name
    /// clients; the server checks the generation, so a fabricated or stale handle never reaches another client.
    pub const fn new(slot: u32, generation: u32) -> Self {
        Self { slot, generation }
    }

    /// Slot index (the netcode client index).
    pub const fn slot(self) -> u32 {
        self.slot
    }
    /// Occupant generation of the slot.
    pub const fn generation(self) -> u32 {
        self.generation
    }
}

/// Server events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// A client completed the handshake (netcode CONNECTED; the gateway does SessionBind next).
    Connected {
        /// Handle.
        client: ClientId,
        /// Netcode client id (= SessionId).
        session: u64,
        /// Source address.
        addr: SocketAddr,
        /// Token user data (no privileges, T4).
        user_data: Box<[u8; USER_DATA_BYTES]>,
    },
    /// A reliable or unreliable-sequenced message.
    Message {
        /// Client.
        client: ClientId,
        /// Channel.
        channel: ChannelId,
        /// Bytes.
        data: Vec<u8>,
    },
    /// A structured chunk (OWNER, INPUT, TIMESYNC, BUDGET) with its validated body.
    Chunk {
        /// Client.
        client: ClientId,
        /// Chunk type.
        chunk_type: u8,
        /// Body.
        body: Vec<u8>,
    },
    /// A tracked send was acknowledged.
    Delivered {
        /// Client.
        client: ClientId,
        /// Token.
        token: SendToken,
    },
    /// A tracked send was lost or not sent.
    Lost {
        /// Client.
        client: ClientId,
        /// Token.
        token: SendToken,
    },
    /// The session moved to a validated new path (§D2.5 step 4). Send a fresh route ticket on CONTROL.
    PathPromoted {
        /// Client.
        client: ClientId,
        /// Old address.
        from: SocketAddr,
        /// New address.
        to: SocketAddr,
        /// New generation.
        generation: u16,
    },
    /// The active path stopped echoing path tokens (keep-alives only until it recovers).
    PathStalled {
        /// Client.
        client: ClientId,
    },
    /// A connection ended.
    Disconnected {
        /// Client.
        client: ClientId,
        /// Session.
        session: u64,
        /// Why.
        reason: DisconnectReason,
    },
    /// A security event (rate-limited).
    Security(SecurityEvent),
}

/// Drop and event counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerStats {
    /// Datagrams received.
    pub datagrams_in: u64,
    /// Datagrams queued for sending.
    pub datagrams_out: u64,
    /// Bytes queued for sending.
    pub bytes_out: u64,
    /// Dropped at classification or header parsing.
    pub dropped_malformed: u64,
    /// Requests with an expired token.
    pub dropped_expired: u64,
    /// Requests refused by the restart rule or expiry ceiling (logged at most every 10 s with the clock readings).
    pub dropped_token_time: u64,
    /// Requests over the per-IP bucket.
    pub dropped_rate: u64,
    /// Requests whose private token did not authenticate.
    pub dropped_token_auth: u64,
    /// Requests whose token does not list this server.
    pub dropped_wrong_server: u64,
    /// Requests refused by the history.
    pub dropped_history: u64,
    /// Requests from an address or client id already connected.
    pub dropped_already_connected: u64,
    /// Packets failing AEAD.
    pub dropped_auth: u64,
    /// Packets refused by the replay window.
    pub dropped_replay: u64,
    /// Packets dropped before AEAD by an established tuple's budget (reserved; 0 in M1, see module docs).
    pub dropped_pre_auth: u64,
    /// Packets over the §5.11 caps.
    pub dropped_caps: u64,
    /// Datagrams from unknown addresses.
    pub dropped_unknown: u64,
    /// REBINDs refused.
    pub rebind_rejected: u64,
    /// REBINDs refused because their keep-alive sequence was already used (replays; counted, no event).
    pub rebind_replayed: u64,
    /// Candidates dropped because a new client completed a handshake from their address (T4secu-9).
    pub candidates_displaced: u64,
    /// Candidates created.
    pub candidates: u64,
    /// Promotions.
    pub promotions: u64,
    /// Challenges sent.
    pub challenges_sent: u64,
    /// Denied packets sent.
    pub denied_sent: u64,
    /// Security event occurrences lost to the per-class budgets or the key table cap.
    pub security_suppressed: u64,
    /// Security event occurrences folded into an aggregate event.
    pub security_aggregated: u64,
    /// Wall-clock steps against the monotonic clock larger than the skew tolerance.
    pub wall_clock_steps: u64,
    /// Events dropped (queue full).
    pub events_dropped: u64,
    /// Transmits dropped (queue full).
    pub transmits_dropped: u64,
}

/// A datagram to send plus what the server knows about its destination, for a relay in front of it (ADR-0002
/// §D2.5: a relay sends an unvalidated address at most 3× what it received, until the gateway vouches for it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedTransmit {
    /// The datagram.
    pub transmit: Transmit,
    /// The destination is the active (validated) path of a connected session: handshake completed there, or the
    /// path was promoted after a PATH round trip. False for challenges, denials and PATH challenges to candidates.
    pub validated: bool,
    /// The session on this path closed with this datagram (the last redundant disconnect packet).
    pub close: bool,
}

/// Link statistics of one connection, for the gateway's downstream budget (ADR-0002 §D7).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkStats {
    /// Smoothed round-trip time, once measured.
    pub srtt: Option<Duration>,
    /// Minimum round-trip time, once measured.
    pub min_rtt: Option<Duration>,
    /// Payload packets sent.
    pub packets_sent: u64,
    /// Sent packets declared lost.
    pub packets_lost: u64,
}

impl LinkStats {
    /// Lost ÷ sent since the connection started (0 before anything was sent).
    pub fn loss_ratio(&self) -> f64 {
        if self.packets_sent == 0 {
            return 0.0;
        }
        #[allow(clippy::cast_precision_loss)]
        let r = self.packets_lost as f64 / self.packets_sent as f64;
        r.clamp(0.0, 1.0)
    }
}

struct Mapping {
    tag: TokenTag,
    client_id: u64,
    salt: [u8; 8],
    server_nonce: [u8; 8],
    c2s: Key,
    s2c: Key,
    created: Instant,
    last_activity: Instant,
    timeout: Option<Duration>,
}

struct Session {
    id: ClientId,
    client_id: u64,
    c2s: Key,
    s2c: Key,
    send_seq: u64,
    replay: ReplayWindow,
    confirmed: bool,
    last_recv: Instant,
    last_send: Instant,
    timeout: Option<Duration>,
    conn: Connection,
    caps: InboundCaps,
    path: PathValidator,
    conn_tag: u64,
    bound: bool,
    closing: Option<DisconnectReason>,
    stalled_reported: bool,
}

/// The server endpoint.
pub struct Server {
    cfg: ServerConfig,
    rng: StdRng,
    clock: TokenClock,
    /// Rate limit of the token-time log line: when it was last written and `dropped_token_time` then.
    token_time_log: Option<(Instant, u64)>,
    challenge_key: Key,
    challenge_seq: u64,
    global_seq: u64,
    history: TokenHistory,
    mappings: HashMap<SocketAddr, Mapping>,
    slots: Vec<Option<Session>>,
    generations: Vec<u32>,
    free: Vec<u32>,
    by_addr: HashMap<SocketAddr, u32>,
    by_candidate: HashMap<SocketAddr, u32>,
    by_client_id: HashMap<u64, u32>,
    request_buckets: HashedBuckets,
    rebind_buckets: HashedBuckets,
    secagg: SecurityAggregator,
    reasm: GlobalReassemblyBudget,
    shed_seen: u64,
    shedding_since: Option<Instant>,
    events: VecDeque<ServerEvent>,
    transmits: VecDeque<RoutedTransmit>,
    stats: ServerStats,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Server")
            .field("connected", &self.by_client_id.len())
            .field("pending", &self.mappings.len())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// Interval of the token-time log line [INVENTED].
const TOKEN_TIME_LOG_EVERY: Duration = Duration::from_secs(10);

impl Server {
    /// A server started at `now`, whose wall clock reads `unix_now_secs` (the restart rule's anchor; token expiry is
    /// checked against `cfg.wall_clock` at every request, [`crate::wallclock`]).
    pub fn new(cfg: ServerConfig, now: Instant, unix_now_secs: u64) -> Result<Self, ConfigError> {
        if cfg.connect_token_keys.is_empty()
            || cfg.connect_token_keys.len() > MAX_CONNECT_TOKEN_KEYS
        {
            return Err(ConfigError::Keys);
        }
        if cfg.public_addresses.is_empty() {
            return Err(ConfigError::Addresses);
        }
        if cfg.max_clients == 0 {
            return Err(ConfigError::Slots);
        }
        let mut rng = match cfg.rng_seed {
            Some(seed) => StdRng::from_seed(seed),
            None => rand::make_rng::<StdRng>(),
        };
        let challenge_key = Key::generate(&mut rng);
        let n = usize::try_from(cfg.max_clients).unwrap_or(usize::MAX);
        let mut slots = Vec::with_capacity(n);
        slots.resize_with(n, || None);
        let free = (0..cfg.max_clients).rev().collect();
        Ok(Self {
            history: TokenHistory::new(cfg.history_capacity, cfg.history_entries_per_token),
            request_buckets: HashedBuckets::new(cfg.request_bucket_slots, cfg.request_rate),
            rebind_buckets: HashedBuckets::new(cfg.request_bucket_slots, cfg.rebind_rate),
            secagg: SecurityAggregator::new(SecurityFloodConfig {
                window: cfg.security_aggregate_window,
                max_keys: cfg.security_aggregate_keys,
                session_per_sec: cfg.security_events_per_sec,
                pre_auth_per_sec: cfg.security_pre_auth_events_per_sec,
            }),
            reasm: GlobalReassemblyBudget::new(cfg.global_reassembly_cap),
            shed_seen: 0,
            shedding_since: None,
            rng,
            clock: TokenClock::new(&cfg.wall_clock, now, unix_now_secs, cfg.max_clock_skew_secs),
            token_time_log: None,
            challenge_key,
            challenge_seq: 0,
            // netcode 1.03: the global sequence starts at 2^63 so global and per-client packets never share a nonce.
            global_seq: 1u64 << 63,
            mappings: HashMap::new(),
            slots,
            generations: vec![0; n],
            free,
            by_addr: HashMap::new(),
            by_candidate: HashMap::new(),
            by_client_id: HashMap::new(),
            events: VecDeque::new(),
            transmits: VecDeque::new(),
            stats: ServerStats::default(),
            cfg,
        })
    }

    /// Counters.
    pub fn stats(&self) -> ServerStats {
        let flood = self.secagg.stats();
        ServerStats {
            security_suppressed: flood.suppressed,
            security_aggregated: flood.aggregated,
            wall_clock_steps: self.clock.steps(),
            ..self.stats
        }
    }

    /// Replaces the connect-token keys new connection requests are opened with (T3 rotation at run time: the
    /// gateway takes `auth`'s accept set whenever it changes). Connected clients and handshakes already past the
    /// request are unaffected; a token sealed under a key no longer in the set is refused from now on. Refused
    /// (keys unchanged) unless 1..=[`MAX_CONNECT_TOKEN_KEYS`] keys are given.
    pub fn set_connect_token_keys(&mut self, keys: Vec<Key>) -> Result<(), ConfigError> {
        if keys.is_empty() || keys.len() > MAX_CONNECT_TOKEN_KEYS {
            return Err(ConfigError::Keys);
        }
        self.cfg.connect_token_keys = keys;
        Ok(())
    }

    /// The wall-clock source token expiry is checked against ([`ServerConfig::wall_clock`] resolved at start).
    pub fn wall_source(&self) -> WallSource {
        self.clock.source()
    }

    /// Connected clients.
    pub fn connected_clients(&self) -> usize {
        self.by_client_id.len()
    }

    /// Half-open handshakes.
    pub fn pending_handshakes(&self) -> usize {
        self.mappings.len()
    }

    /// Token history fill in percent (alert at 50%, T8).
    pub fn history_fill_percent(&self) -> u8 {
        self.history.fill_percent()
    }

    /// Bytes held by all reassemblers (gateway-wide cap's unit).
    pub fn reassembly_bytes(&self) -> usize {
        self.reasm.used()
    }

    /// The time token and route-ticket expiry is compared with (never below a history purge).
    fn unix_now(&mut self, now: Instant) -> u64 {
        self.clock.read(now).accept_now()
    }

    /// Takes the next event.
    pub fn poll_event(&mut self) -> Option<ServerEvent> {
        self.events.pop_front()
    }

    /// Takes the next datagram to send.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.transmits.pop_front().map(|r| r.transmit)
    }

    /// Takes the next datagram to send with its routing flags (relay-fronted gateways forward these).
    pub fn poll_routed(&mut self) -> Option<RoutedTransmit> {
        self.transmits.pop_front()
    }

    fn transmit(&mut self, to: SocketAddr, data: Vec<u8>) {
        self.transmit_flagged(to, data, false);
    }

    fn transmit_flagged(&mut self, to: SocketAddr, data: Vec<u8>, close: bool) {
        if self.transmits.len() >= self.cfg.max_transmits {
            self.stats.transmits_dropped = self.stats.transmits_dropped.saturating_add(1);
            return;
        }
        self.stats.datagrams_out = self.stats.datagrams_out.saturating_add(1);
        self.stats.bytes_out = self.stats.bytes_out.saturating_add(data.len() as u64);
        let validated = self.by_addr.contains_key(&to);
        self.transmits.push_back(RoutedTransmit {
            transmit: Transmit { to, data },
            validated,
            close,
        });
    }

    fn push_event(&mut self, e: ServerEvent) -> bool {
        if self.events.len() >= self.cfg.max_events {
            self.stats.events_dropped = self.stats.events_dropped.saturating_add(1);
            return false;
        }
        self.events.push_back(e);
        true
    }

    fn security(
        &mut self,
        now: Instant,
        kind: SecurityKind,
        session: Option<u64>,
        addr: SocketAddr,
        detail: &'static str,
    ) {
        self.secagg.record(now, kind, session, addr, detail);
        self.flush_security(now);
    }

    /// Emits the security events (first occurrences and aggregates) due at `now`.
    fn flush_security(&mut self, now: Instant) {
        while let Some(e) = self.secagg.poll(now) {
            warn!(
                event = e.kind.name(),
                session = ?e.session,
                addr = %e.addr,
                detail = e.detail,
                count = e.count,
                window_ms = e.window_ms,
                "security event"
            );
            self.push_event(ServerEvent::Security(e));
        }
    }

    /// Counts a connect token refused by the time rules and logs it at a low rate with the clock readings, so a
    /// clock disagreement between auth and this gateway is visible (W3code-2).
    fn token_time_refused(&mut self, now: Instant, why: TokenTimeRefusal, expiry: u64) {
        if why == TokenTimeRefusal::Expired {
            self.stats.dropped_expired = self.stats.dropped_expired.saturating_add(1);
        } else {
            self.stats.dropped_token_time = self.stats.dropped_token_time.saturating_add(1);
        }
        let total = self
            .stats
            .dropped_token_time
            .saturating_add(self.stats.dropped_expired);
        let due = self
            .token_time_log
            .is_none_or(|(at, _)| now.saturating_duration_since(at) >= TOKEN_TIME_LOG_EVERY);
        if due {
            let since = total.saturating_sub(self.token_time_log.map_or(0, |(_, n)| n));
            let r = self.clock.read(now);
            warn!(
                reason = ?why,
                refused_since_last = since,
                expiry,
                wall = r.wall,
                purge_floor = r.purged,
                start = self.clock.start_unix(),
                max_lifetime = self.cfg.max_token_lifetime_secs,
                skew = self.cfg.max_clock_skew_secs,
                wall_steps = self.clock.steps(),
                last_step_secs = self.clock.last_step_secs(),
                "connect tokens refused by the time rules (check the clocks of auth and this gateway)"
            );
            self.token_time_log = Some((now, total));
        }
    }

    fn session(&self, client: ClientId) -> Option<&Session> {
        self.slots
            .get(usize::try_from(client.slot).ok()?)?
            .as_ref()
            .filter(|s| s.id == client && s.closing.is_none())
    }

    fn session_mut(&mut self, client: ClientId) -> Option<&mut Session> {
        self.slots
            .get_mut(usize::try_from(client.slot).ok()?)?
            .as_mut()
            .filter(|s| s.id == client && s.closing.is_none())
    }

    fn slot_mut(&mut self, slot: u32) -> Option<&mut Session> {
        self.slots.get_mut(usize::try_from(slot).ok()?)?.as_mut()
    }

    // -----------------------------------------------------------------------------------------------------------
    // Application API
    // -----------------------------------------------------------------------------------------------------------

    /// Queues a reliable message (reliable channels) or an unreliable-sequenced one (unreliable channels).
    pub fn send(
        &mut self,
        client: ClientId,
        channel: ChannelId,
        data: &[u8],
    ) -> Result<(), SendError> {
        let s = self.session_mut(client).ok_or(SendError::NotConnected)?;
        if channel.spec().delivery.is_reliable() {
            s.conn.send_reliable(channel, data)
        } else {
            s.conn.send_unreliable(channel, data, false).map(|_| ())
        }
    }

    /// Queues a structured unreliable chunk (SNAPSHOT, PROXY, BUDGET, extension); `track` asks for
    /// Delivered/Lost.
    pub fn send_chunk(
        &mut self,
        client: ClientId,
        chunk: &Chunk<'_>,
        track: bool,
    ) -> Result<Option<SendToken>, SendError> {
        if matches!(chunk, Chunk::Path(_) | Chunk::TimeSync(_)) {
            return Err(SendError::Protocol(ProtoError::Invalid(
                "PATH and TIMESYNC are generated by vn-net",
            )));
        }
        self.session_mut(client)
            .ok_or(SendError::NotConnected)?
            .conn
            .send_chunk(chunk, track)
    }

    /// Queues a TIMESYNC carrying a fresh random `path_token` (arms path liveness, §D2.5 step 5).
    pub fn send_timesync(
        &mut self,
        now: Instant,
        client: ClientId,
        client_time_us: u32,
        server_tick: u32,
        tick_phase: u16,
    ) -> Result<(), SendError> {
        let token: u32 = self.rng.next_u32();
        let s = self.session_mut(client).ok_or(SendError::NotConnected)?;
        s.path.issue_path_token(now, token);
        s.conn
            .send_chunk(
                &Chunk::TimeSync(TimeSync::ServerToClient {
                    client_time_us,
                    server_tick,
                    tick_phase,
                    path_token: token,
                }),
                false,
            )
            .map(|_| ())
    }

    /// Disconnects a client (redundant disconnect packets are sent on the next update).
    pub fn disconnect(&mut self, client: ClientId) {
        if let Some(s) = self.session_mut(client) {
            s.closing = Some(DisconnectReason::Local);
        }
    }

    /// Marks the session BOUND (after `auth` accepted SessionBind, T12): REBIND becomes possible.
    pub fn mark_bound(&mut self, client: ClientId) -> bool {
        self.session_mut(client).map(|s| s.bound = true).is_some()
    }

    /// Seals a route ticket for the client's current path generation (Welcome and after each promotion).
    pub fn route_ticket(
        &mut self,
        now: Instant,
        client: ClientId,
    ) -> Option<[u8; ROUTE_TICKET_BYTES]> {
        let unix_now = self.unix_now(now);
        let slot = usize::try_from(client.slot).ok()?;
        let s = self
            .slots
            .get(slot)?
            .as_ref()
            .filter(|s| s.id == client && s.closing.is_none())?;
        let route = self.cfg.route.as_ref()?;
        let ticket = RouteTicket {
            world_id: route.world_id,
            gateway_id: route.gateway_id,
            session_id: s.client_id,
            conn_tag: s.conn_tag,
            generation: s.path.generation(),
            expiry: u32::try_from(unix_now.saturating_add(u64::from(route.ticket_lifetime_secs)))
                .unwrap_or(u32::MAX),
        };
        crypto::seal_route_ticket(&route.key, self.cfg.protocol_id, &ticket, &mut self.rng).ok()
    }

    /// The client's validated address.
    pub fn client_addr(&self, client: ClientId) -> Option<SocketAddr> {
        self.session(client).map(|s| s.path.active())
    }

    /// The netcode client id (SessionId) of a client.
    pub fn session_id(&self, client: ClientId) -> Option<u64> {
        self.session(client).map(|s| s.client_id)
    }

    /// The client's VNP connection (RTT, stats).
    pub fn connection(&self, client: ClientId) -> Option<&Connection> {
        self.session(client).map(|s| &s.conn)
    }

    /// Link statistics of a client (RTT and loss for the downstream budget, ADR-0002 §D7).
    pub fn link_stats(&self, client: ClientId) -> Option<LinkStats> {
        self.session(client).map(|s| {
            let st = s.conn.stats();
            LinkStats {
                srtt: s.conn.srtt(),
                min_rtt: s.conn.min_rtt(),
                packets_sent: st.packets_sent,
                packets_lost: st.packets_lost,
            }
        })
    }

    /// Bytes sent to / authenticated from the client's current candidate path.
    pub fn candidate_bytes(&self, client: ClientId) -> Option<(u64, u64)> {
        self.session(client).and_then(|s| s.path.candidate_bytes())
    }

    /// The address of the client's current (unvalidated) candidate path, if any.
    pub fn candidate_addr(&self, client: ClientId) -> Option<SocketAddr> {
        self.session(client).and_then(|s| s.path.candidate())
    }

    // -----------------------------------------------------------------------------------------------------------
    // Ingress
    // -----------------------------------------------------------------------------------------------------------

    /// Handles one received datagram.
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        self.stats.datagrams_in = self.stats.datagrams_in.saturating_add(1);
        match vnr::classify(data) {
            DatagramClass::Invalid => {
                self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
            }
            DatagramClass::ConnectionRequest => self.on_request(now, from, data),
            DatagramClass::Rebind => self.on_rebind(now, from, data),
            DatagramClass::Netcode(_) => self.on_encrypted(now, from, data),
        }
    }

    fn on_request(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        let protocol_id = self.cfg.protocol_id;
        let Ok(req) = netcode::parse_connection_request(data, protocol_id) else {
            self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
            return;
        };
        // §D10 and netcode 1.03 time rules against the current wall clock (W3code-2, crate::wallclock).
        let reading = self.clock.read(now);
        let unix_now = reading.accept_now();
        if let Err(why) = check_token_time(
            req.expire_timestamp,
            reading,
            self.clock.start_unix(),
            self.cfg.max_token_lifetime_secs,
            self.cfg.max_clock_skew_secs,
        ) {
            self.token_time_refused(now, why, req.expire_timestamp);
            return;
        }
        if !self.request_buckets.try_take_ip(now, &from.ip()) {
            self.stats.dropped_rate = self.stats.dropped_rate.saturating_add(1);
            return;
        }
        let Ok((private, tag)) = crypto::open_private_token(
            &self.cfg.connect_token_keys,
            protocol_id,
            req.expire_timestamp,
            req.token_nonce,
            req.encrypted_private,
        ) else {
            self.stats.dropped_token_auth = self.stats.dropped_token_auth.saturating_add(1);
            trace!(%from, "connect token does not authenticate");
            return;
        };
        if private.timeout_seconds < 0 && !self.cfg.allow_no_timeout {
            self.stats.dropped_token_auth = self.stats.dropped_token_auth.saturating_add(1);
            return;
        }
        let Some(address_index) = self
            .cfg
            .public_addresses
            .iter()
            .find_map(|a| private.server_addresses.position(a))
            .and_then(|i| u8::try_from(i).ok())
        else {
            self.stats.dropped_wrong_server = self.stats.dropped_wrong_server.saturating_add(1);
            return;
        };
        // Only a validated path counts as connected: a REBIND candidate is unvalidated and anyone can create one
        // with a spoofed source, so it never shadows a new client's handshake (T4secu-9).
        if self.by_addr.contains_key(&from) {
            self.stats.dropped_already_connected =
                self.stats.dropped_already_connected.saturating_add(1);
            return;
        }
        if self.by_client_id.contains_key(&private.client_id) {
            self.stats.dropped_already_connected =
                self.stats.dropped_already_connected.saturating_add(1);
            self.security(
                now,
                SecurityKind::HandshakeReject,
                Some(private.client_id),
                from,
                "client id already connected",
            );
            return;
        }
        let timeout = u64::try_from(private.timeout_seconds)
            .ok()
            .map(Duration::from_secs);
        let admitted = self.history.admit(
            &tag,
            req.expire_timestamp,
            address_index,
            from,
            &req.client_salt,
            now,
            unix_now,
            timeout,
        );
        // `admit` purges expired entries at `unix_now` when full: acceptance never goes below it again.
        self.clock.note_purged(unix_now);
        match admitted {
            Ok(_) => {}
            Err(refusal) => {
                self.stats.dropped_history = self.stats.dropped_history.saturating_add(1);
                if refusal == HistoryRefusal::Consumed {
                    self.security(
                        now,
                        SecurityKind::HandshakeReject,
                        Some(private.client_id),
                        from,
                        "connect token already consumed",
                    );
                }
                debug!(%from, ?refusal, "history refused connect token");
                return;
            }
        }
        if self.free.is_empty() {
            let mut nonce = [0u8; 8];
            self.rng.fill_bytes(&mut nonce);
            let s2c = crypto::derive_connection_key(
                &private.server_to_client_key,
                &req.client_salt,
                &nonce,
            );
            self.send_denied(from, &s2c, &nonce);
            return;
        }
        // Reuse a live mapping for retransmissions (same token and salt); otherwise a fresh server nonce.
        let reuse = self
            .mappings
            .get(&from)
            .is_some_and(|m| m.tag == tag && m.salt == req.client_salt);
        if reuse {
            if let Some(m) = self.mappings.get_mut(&from) {
                m.last_activity = now;
            }
        } else {
            if !self.mappings.contains_key(&from) && self.mappings.len() >= self.cfg.max_pending {
                debug!(%from, "half-open mapping table full");
                return;
            }
            let mut server_nonce = [0u8; 8];
            self.rng.fill_bytes(&mut server_nonce);
            let c2s = crypto::derive_connection_key(
                &private.client_to_server_key,
                &req.client_salt,
                &server_nonce,
            );
            let s2c = crypto::derive_connection_key(
                &private.server_to_client_key,
                &req.client_salt,
                &server_nonce,
            );
            self.mappings.insert(
                from,
                Mapping {
                    tag,
                    client_id: private.client_id,
                    salt: req.client_salt,
                    server_nonce,
                    c2s,
                    s2c,
                    created: now,
                    last_activity: now,
                    timeout,
                },
            );
        }
        let ct = ChallengeToken {
            client_id: private.client_id,
            user_data: private.user_data,
        };
        let Ok(encrypted_token) =
            crypto::seal_challenge_token(&self.challenge_key, self.challenge_seq, &ct)
        else {
            return;
        };
        let body = ChallengeBody {
            token_sequence: self.challenge_seq,
            encrypted_token,
        }
        .encode();
        self.challenge_seq = self.challenge_seq.wrapping_add(1);
        let seq = self.global_seq;
        self.global_seq = self.global_seq.wrapping_add(1);
        let Some(m) = self.mappings.get(&from) else {
            return;
        };
        if let Some(pkt) = seal_packet(
            &m.s2c,
            protocol_id,
            PacketType::ConnectionChallenge,
            seq,
            Some(&m.server_nonce),
            &body,
        ) {
            self.transmit(from, pkt);
        }
    }

    fn send_denied(&mut self, to: SocketAddr, s2c: &Key, server_nonce: &[u8; 8]) {
        let seq = self.global_seq;
        self.global_seq = self.global_seq.wrapping_add(1);
        if let Some(pkt) = seal_packet(
            s2c,
            self.cfg.protocol_id,
            PacketType::ConnectionDenied,
            seq,
            Some(server_nonce),
            &[],
        ) {
            self.stats.denied_sent = self.stats.denied_sent.saturating_add(1);
            self.transmit(to, pkt);
        }
    }

    fn on_encrypted(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        let Ok(pkt) = netcode::parse_encrypted(data, Receiver::Server) else {
            self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
            return;
        };
        if let Some(&slot) = self.by_addr.get(&from) {
            self.on_session_packet(now, slot, from, data.len(), &pkt, false);
        } else if pkt.packet_type == PacketType::ConnectionResponse
            && self.mappings.contains_key(&from)
        {
            // A pending handshake from an address that is also another session's REBIND candidate: the response
            // belongs to the handshake (candidates never carry responses), T4secu-9.
            self.on_response(now, from, &pkt);
        } else if let Some(&slot) = self.by_candidate.get(&from) {
            self.on_session_packet(now, slot, from, data.len(), &pkt, true);
        } else if self.mappings.contains_key(&from) {
            match pkt.packet_type {
                PacketType::ConnectionResponse => self.on_response(now, from, &pkt),
                PacketType::Disconnect => self.on_mapping_disconnect(from, &pkt),
                _ => {
                    self.stats.dropped_unknown = self.stats.dropped_unknown.saturating_add(1);
                }
            }
        } else {
            self.stats.dropped_unknown = self.stats.dropped_unknown.saturating_add(1);
        }
    }

    fn on_mapping_disconnect(&mut self, from: SocketAddr, pkt: &EncryptedPacket<'_>) {
        let protocol_id = self.cfg.protocol_id;
        let Some(m) = self.mappings.get(&from) else {
            return;
        };
        if open_packet(&m.c2s, protocol_id, pkt).is_none() {
            self.stats.dropped_auth = self.stats.dropped_auth.saturating_add(1);
            return;
        }
        let tag = m.tag;
        self.history.consume(&tag);
        self.mappings.remove(&from);
    }

    fn on_response(&mut self, now: Instant, from: SocketAddr, pkt: &EncryptedPacket<'_>) {
        let protocol_id = self.cfg.protocol_id;
        let Some(m) = self.mappings.get(&from) else {
            return;
        };
        let Some(body) = open_packet(&m.c2s, protocol_id, pkt) else {
            self.stats.dropped_auth = self.stats.dropped_auth.saturating_add(1);
            return;
        };
        let Ok(ch) = ChallengeBody::decode(body.as_slice()) else {
            return;
        };
        let Ok(token) = crypto::open_challenge_token(
            &self.challenge_key,
            ch.token_sequence,
            &ch.encrypted_token,
        ) else {
            self.stats.dropped_auth = self.stats.dropped_auth.saturating_add(1);
            return;
        };
        if token.client_id != m.client_id {
            return;
        }
        if self.by_addr.contains_key(&from) || self.by_client_id.contains_key(&token.client_id) {
            self.stats.dropped_already_connected =
                self.stats.dropped_already_connected.saturating_add(1);
            return;
        }
        let Some(slot) = self.free.pop() else {
            let (s2c, nonce) = (m.s2c.clone(), m.server_nonce);
            self.send_denied(from, &s2c, &nonce);
            return;
        };
        let Some(m) = self.mappings.remove(&from) else {
            return;
        };
        self.history.consume(&m.tag);
        let slot_idx = usize::try_from(slot).unwrap_or(usize::MAX);
        let generation = self
            .generations
            .get(slot_idx)
            .copied()
            .unwrap_or(0)
            .wrapping_add(1);
        if let Some(g) = self.generations.get_mut(slot_idx) {
            *g = generation;
        }
        let id = ClientId { slot, generation };
        let conn_tag = self.rng.next_u64();
        let session = Session {
            id,
            client_id: token.client_id,
            c2s: m.c2s,
            s2c: m.s2c,
            send_seq: 0,
            replay: ReplayWindow::default(),
            confirmed: false,
            last_recv: now,
            last_send: now,
            timeout: m.timeout,
            conn: Connection::new(self.cfg.connection),
            caps: InboundCaps::new(self.cfg.caps),
            path: PathValidator::new(self.cfg.path, from),
            conn_tag,
            bound: false,
            closing: None,
            stalled_reported: false,
        };
        if let Some(s) = self.slots.get_mut(slot_idx) {
            *s = Some(session);
        }
        // The address now belongs to a validated session: a candidate another session holds there (created by a
        // REBIND, possibly with a spoofed source) is dropped (T4secu-9).
        if let Some(other) = self.by_candidate.remove(&from) {
            if let Some(o) = self.slot_mut(other) {
                o.path.drop_candidate(from);
            }
            self.stats.candidates_displaced = self.stats.candidates_displaced.saturating_add(1);
        }
        self.by_addr.insert(from, slot);
        self.by_client_id.insert(token.client_id, slot);
        self.send_keep_alive(now, slot);
        debug!(%from, session = token.client_id, slot, "client connected");
        self.push_event(ServerEvent::Connected {
            client: id,
            session: token.client_id,
            addr: from,
            user_data: Box::new(token.user_data),
        });
    }

    fn send_keep_alive(&mut self, now: Instant, slot: u32) {
        let protocol_id = self.cfg.protocol_id;
        let max_clients = self.cfg.max_clients;
        let Some(s) = self.slot_mut(slot) else {
            return;
        };
        let body = KeepAliveBody {
            client_index: slot,
            max_clients,
        }
        .encode();
        let seq = s.send_seq;
        s.send_seq = s.send_seq.wrapping_add(1);
        s.conn.note_sent_sequence(seq);
        s.last_send = now;
        let to = s.path.active();
        if let Some(pkt) = seal_packet(&s.s2c, protocol_id, PacketType::KeepAlive, seq, None, &body)
        {
            self.transmit(to, pkt);
        }
    }

    fn on_session_packet(
        &mut self,
        now: Instant,
        slot: u32,
        from: SocketAddr,
        len: usize,
        pkt: &EncryptedPacket<'_>,
        via_candidate: bool,
    ) {
        let protocol_id = self.cfg.protocol_id;
        let slot_idx = usize::try_from(slot).unwrap_or(usize::MAX);
        let Some(Some(s)) = self.slots.get_mut(slot_idx) else {
            return;
        };
        if s.closing.is_some() {
            return;
        }
        // No per-tuple pre-AEAD drop: spoofed garbage would drain it and starve the live flow (cf. T10, "never
        // against a live flow"). Garbage costs one replay test and one AEAD (≈0.5 µs per 1,200 B, ADR-0002 F11).
        if !pkt.packet_type.is_replay_protected() {
            // A response from a connected address: a retransmission, ignored (netcode 1.03).
            return;
        }
        if s.replay.already_received(pkt.sequence) {
            self.stats.dropped_replay = self.stats.dropped_replay.saturating_add(1);
            return;
        }
        let Some(body) = open_packet(&s.c2s, protocol_id, pkt) else {
            self.stats.dropped_auth = self.stats.dropped_auth.saturating_add(1);
            return;
        };
        s.replay.advance(pkt.sequence);
        if via_candidate {
            s.path.on_candidate_rx(from, len);
        }
        match s.caps.on_packet(now, len) {
            CapVerdict::Accept => {}
            CapVerdict::Drop => {
                self.stats.dropped_caps = self.stats.dropped_caps.saturating_add(1);
                return;
            }
            CapVerdict::Kick => {
                s.closing = Some(DisconnectReason::CapExceeded);
                let session = s.client_id;
                self.security(
                    now,
                    SecurityKind::CapExceeded,
                    Some(session),
                    from,
                    "inbound caps exceeded for 10 s",
                );
                return;
            }
        }
        if !via_candidate {
            s.last_recv = now;
        }
        match pkt.packet_type {
            PacketType::KeepAlive => {
                s.confirmed = true;
            }
            PacketType::Disconnect => {
                s.closing = Some(DisconnectReason::PeerDisconnected);
            }
            PacketType::Payload => {
                s.confirmed = true;
                if let Err(e) =
                    s.conn
                        .on_packet(now, pkt.sequence, body.as_slice(), &mut self.reasm)
                {
                    s.closing = Some(DisconnectReason::ProtocolViolation);
                    let session = s.client_id;
                    debug!(%from, session, error = %e, "protocol violation");
                    self.security(
                        now,
                        SecurityKind::DecodeError,
                        Some(session),
                        from,
                        conn_error_label(&e),
                    );
                    return;
                }
                self.drain_conn_events(now, slot, Some(from));
            }
            _ => {}
        }
    }

    /// Moves connection events to the server queue, handling PATH, TIMESYNC echoes and OWNER/INPUT caps.
    fn drain_conn_events(&mut self, now: Instant, slot: u32, from: Option<SocketAddr>) {
        loop {
            let Some(s) = self.slot_mut(slot) else {
                return;
            };
            let id = s.id;
            let Some(e) = s.conn.poll_event() else {
                return;
            };
            let out = match e {
                ConnEvent::Message { channel, data } => Some(ServerEvent::Message {
                    client: id,
                    channel,
                    data,
                }),
                ConnEvent::Chunk {
                    chunk_type: ty,
                    body,
                } => {
                    if Connection::is_owner_input(ty) {
                        match s.caps.on_owner_input(now, body.len()) {
                            CapVerdict::Accept => {}
                            CapVerdict::Drop => {
                                self.stats.dropped_caps = self.stats.dropped_caps.saturating_add(1);
                                continue;
                            }
                            CapVerdict::Kick => {
                                s.closing = Some(DisconnectReason::CapExceeded);
                                let (session, addr) = (s.client_id, s.path.active());
                                self.security(
                                    now,
                                    SecurityKind::CapExceeded,
                                    Some(session),
                                    addr,
                                    "OWNER/INPUT cap exceeded for 10 s",
                                );
                                return;
                            }
                        }
                    }
                    if ty == chunk_type::TIMESYNC
                        && let Ok(TimeSync::ClientToServer { echo, .. }) =
                            TimeSync::decode(Direction::ClientToServer, &body)
                    {
                        s.path.on_echo(now, echo);
                    }
                    Some(ServerEvent::Chunk {
                        client: id,
                        chunk_type: ty,
                        body,
                    })
                }
                ConnEvent::Path(p) => {
                    if p.kind == PathKind::Response
                        && let Some(addr) = from
                    {
                        self.on_path_response(now, slot, addr, &p);
                    }
                    None
                }
                ConnEvent::Delivered(token) => Some(ServerEvent::Delivered { client: id, token }),
                ConnEvent::Lost(token) => Some(ServerEvent::Lost { client: id, token }),
            };
            if let Some(ev) = out
                && !self.push_event(ev)
            {
                if let Some(s) = self.slot_mut(slot) {
                    s.closing = Some(DisconnectReason::Overloaded);
                }
                return;
            }
        }
    }

    fn on_path_response(&mut self, now: Instant, slot: u32, from: SocketAddr, p: &vnp::PathChunk) {
        let Some(s) = self.slot_mut(slot) else {
            return;
        };
        let (id, session) = (s.id, s.client_id);
        match s.path.on_response(now, from, p) {
            Ok(pr) => {
                s.conn.reset_path_state();
                s.last_recv = now;
                self.by_addr.remove(&pr.from);
                self.by_candidate.remove(&pr.to);
                self.by_addr.insert(pr.to, slot);
                self.stats.promotions = self.stats.promotions.saturating_add(1);
                debug!(session, from = %pr.from, to = %pr.to, generation = pr.generation, "path promoted");
                self.push_event(ServerEvent::PathPromoted {
                    client: id,
                    from: pr.from,
                    to: pr.to,
                    generation: pr.generation,
                });
            }
            Err(PromoteReject::NoCandidate) => {}
            Err(PromoteReject::Mismatch) => {
                self.security(
                    now,
                    SecurityKind::PathPromoteFail,
                    Some(session),
                    from,
                    "path response mismatch",
                );
            }
            Err(PromoteReject::RateLimited) => {
                self.by_candidate.remove(&from);
                self.security(
                    now,
                    SecurityKind::PathPromoteFail,
                    Some(session),
                    from,
                    "promotion rate exceeded",
                );
            }
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // REBIND (VN-E2, §D2.5; cluster of one: the edge child does the relay's ticket step itself)
    // -----------------------------------------------------------------------------------------------------------

    fn on_rebind(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        let protocol_id = self.cfg.protocol_id;
        let reject =
            |s: &mut Self| s.stats.rebind_rejected = s.stats.rebind_rejected.saturating_add(1);
        let Some(route) = self.cfg.route.as_ref() else {
            reject(self);
            return;
        };
        let Ok(rb) = vnr::parse_rebind(data) else {
            reject(self);
            return;
        };
        if !self.rebind_buckets.try_take_ip(now, &from.ip()) {
            reject(self);
            return;
        }
        let Ok(ticket) = crypto::open_route_ticket(&route.key, protocol_id, rb.ticket) else {
            reject(self);
            return;
        };
        let (world_id, gateway_id) = (route.world_id, route.gateway_id);
        let unix_now = self.unix_now(now);
        if u64::from(ticket.expiry) <= unix_now {
            reject(self);
            return;
        }
        // The ticket is authentic from here on: refusals may raise (rate-limited) security events.
        let session = Some(ticket.session_id);
        if ticket.world_id != world_id || ticket.gateway_id != gateway_id {
            reject(self);
            self.security(
                now,
                SecurityKind::RebindReject,
                session,
                from,
                "ticket for another world or gateway",
            );
            return;
        }
        let Some(&slot) = self.by_client_id.get(&ticket.session_id) else {
            reject(self);
            self.security(
                now,
                SecurityKind::RebindReject,
                session,
                from,
                "unknown session",
            );
            return;
        };
        if self.by_addr.get(&from).is_some_and(|s| *s != slot) {
            reject(self);
            self.security(
                now,
                SecurityKind::RebindReject,
                session,
                from,
                "source is another session's path",
            );
            return;
        }
        let require_bound = self.cfg.require_bound_for_rebind;
        let Ok(ka) = netcode::parse_encrypted(rb.keep_alive, Receiver::Server) else {
            reject(self);
            return;
        };
        if ka.packet_type != PacketType::KeepAlive {
            reject(self);
            return;
        }
        let mut values = [0u64; 3];
        for v in &mut values {
            *v = self.rng.next_u64();
        }
        let Some(s) = self.slot_mut(slot) else {
            return;
        };
        // `Ok(None)`: a replay of a used keep-alive sequence (anyone who saw the REBIND can resend it from any
        // source): refused and counted, never an event (T4secu-8).
        let pre = if s.closing.is_some() || (require_bound && !s.bound) {
            Err(Some("session not bound"))
        } else if s.conn_tag != ticket.conn_tag || s.path.generation() != ticket.generation {
            Err(Some("stale ticket (conn tag or generation)"))
        } else if s.replay.already_received(ka.sequence) {
            Err(None)
        } else {
            s.path.pre_check(now, ka.sequence).map_err(|r| match r {
                crate::path::RebindReject::OldSequence => None,
                crate::path::RebindReject::RateLimited => Some("REBIND attempts over budget"),
            })
        };
        match pre {
            Ok(()) => {}
            Err(None) => {
                reject(self);
                self.stats.rebind_replayed = self.stats.rebind_replayed.saturating_add(1);
                return;
            }
            Err(Some(detail)) => {
                reject(self);
                self.security(now, SecurityKind::RebindReject, session, from, detail);
                return;
            }
        }
        let Some(s) = self.slot_mut(slot) else {
            return;
        };
        if open_packet(&s.c2s, protocol_id, &ka).is_none() {
            reject(self);
            self.security(
                now,
                SecurityKind::RebindReject,
                session,
                from,
                "keep-alive does not authenticate",
            );
            return;
        }
        s.replay.advance(ka.sequence);
        if s.caps.on_packet(now, data.len()) == CapVerdict::Kick {
            s.closing = Some(DisconnectReason::CapExceeded);
            return;
        }
        let outcome = s
            .path
            .on_rebind(now, from, rb.rebind_id, ka.sequence, data.len(), values);
        match outcome {
            RebindOutcome::FromActive => {
                s.last_recv = now;
            }
            RebindOutcome::NewCandidate => {
                self.by_candidate.insert(from, slot);
                self.stats.candidates = self.stats.candidates.saturating_add(1);
            }
            RebindOutcome::Superseded { previous } => {
                self.by_candidate.remove(&previous);
                self.by_candidate.insert(from, slot);
                self.stats.candidates = self.stats.candidates.saturating_add(1);
                self.security(
                    now,
                    SecurityKind::RebindSupersede,
                    session,
                    from,
                    "candidate superseded by a newer REBIND",
                );
            }
        }
        self.send_due_challenges(now, slot);
    }

    fn send_due_challenges(&mut self, now: Instant, slot: u32) {
        let protocol_id = self.cfg.protocol_id;
        loop {
            let Some(s) = self.slot_mut(slot) else {
                return;
            };
            let seq = s.send_seq;
            let payload_len = vnp::VNP_HEADER_BYTES
                .saturating_add(2)
                .saturating_add(vnp::PATH_BODY_BYTES);
            let size = datagram_len(PacketType::Payload, seq, payload_len);
            let Some((to, chunk)) = s.path.poll_challenge(now, size) else {
                return;
            };
            let header = s.conn.ack_header(now);
            let Ok(mut w) = PacketWriter::new(&header, Direction::ServerToClient) else {
                return;
            };
            if !w.push(&Chunk::Path(chunk)).unwrap_or(false) {
                return;
            }
            let payload = w.finish();
            s.send_seq = s.send_seq.wrapping_add(1);
            s.conn.note_sent_sequence(seq);
            if let Some(pkt) = seal_packet(
                &s.s2c,
                protocol_id,
                PacketType::Payload,
                seq,
                None,
                &payload,
            ) {
                debug_assert_eq!(pkt.len(), size);
                self.stats.challenges_sent = self.stats.challenges_sent.saturating_add(1);
                self.transmit(to, pkt);
            }
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // Tick
    // -----------------------------------------------------------------------------------------------------------

    /// Timeouts, keep-alives, retransmissions, path challenges and packet building. Call every tick (or more).
    pub fn update(&mut self, now: Instant) {
        let unix_now = self.unix_now(now);
        self.flush_security(now);
        self.mappings.retain(|_, m| {
            m.timeout.is_none_or(|t| {
                now.saturating_duration_since(m.last_activity) < t
                    && now.saturating_duration_since(m.created) < t
            })
        });
        self.history.purge_expired(unix_now);
        self.clock.note_purged(unix_now);
        for slot in 0..self.cfg.max_clients {
            self.update_session(now, slot);
        }
        self.reassembly_pressure(now);
    }

    fn update_session(&mut self, now: Instant, slot: u32) {
        let protocol_id = self.cfg.protocol_id;
        let keep_alive_interval = self.cfg.keep_alive_interval;
        let slot_idx = usize::try_from(slot).unwrap_or(usize::MAX);
        let Some(Some(s)) = self.slots.get_mut(slot_idx) else {
            return;
        };
        if let Some(reason) = s.closing {
            self.close(slot, reason);
            return;
        }
        if s.timeout
            .is_some_and(|t| now.saturating_duration_since(s.last_recv) >= t)
        {
            self.close(slot, DisconnectReason::TimedOut);
            return;
        }
        if let Err(e) = s.conn.update(now, &mut self.reasm) {
            let (session, addr) = (s.client_id, s.path.active());
            s.closing = Some(DisconnectReason::ProtocolViolation);
            self.security(
                now,
                SecurityKind::DecodeError,
                Some(session),
                addr,
                conn_error_label(&e),
            );
            self.close(slot, DisconnectReason::ProtocolViolation);
            return;
        }
        if let Some(dropped) = s.path.expire(now) {
            self.by_candidate.remove(&dropped);
        }
        self.send_due_challenges(now, slot);
        let Some(s) = self.slot_mut(slot) else {
            return;
        };
        let liveness = s.path.update_liveness(now);
        let id = s.id;
        if liveness == Liveness::Stalled {
            if !s.stalled_reported {
                s.stalled_reported = true;
                self.push_event(ServerEvent::PathStalled { client: id });
            }
        } else {
            s.stalled_reported = false;
            loop {
                let Some(s) = self.slot_mut(slot) else {
                    return;
                };
                if !s.confirmed && s.conn.wants_to_send(now) {
                    // netcode: until confirmed, every payload is preceded by a keep-alive (client index).
                    self.send_keep_alive(now, slot);
                }
                let Some(s) = self.slot_mut(slot) else {
                    return;
                };
                let seq = s.send_seq;
                let Some(payload) = s.conn.poll_packet(now, seq) else {
                    s.conn.end_flush();
                    break;
                };
                s.send_seq = seq.wrapping_add(1);
                s.last_send = now;
                let to = s.path.active();
                if let Some(pkt) = seal_packet(
                    &s.s2c,
                    protocol_id,
                    PacketType::Payload,
                    seq,
                    None,
                    &payload,
                ) {
                    self.transmit(to, pkt);
                }
            }
        }
        if let Some(s) = self.slot_mut(slot)
            && now.saturating_duration_since(s.last_send) >= keep_alive_interval
        {
            self.send_keep_alive(now, slot);
        }
        self.drain_conn_events(now, slot, None);
    }

    fn close(&mut self, slot: u32, reason: DisconnectReason) {
        let protocol_id = self.cfg.protocol_id;
        let redundancy = self.cfg.disconnect_redundancy;
        let slot_idx = usize::try_from(slot).unwrap_or(usize::MAX);
        let Some(mut s) = self.slots.get_mut(slot_idx).and_then(Option::take) else {
            return;
        };
        if reason != DisconnectReason::PeerDisconnected && reason != DisconnectReason::TimedOut {
            let to = s.path.active();
            for i in 0..redundancy {
                let seq = s.send_seq;
                s.send_seq = s.send_seq.wrapping_add(1);
                if let Some(pkt) =
                    seal_packet(&s.s2c, protocol_id, PacketType::Disconnect, seq, None, &[])
                {
                    // The last redundant copy tells a relay in front that the flow is finished.
                    self.transmit_flagged(to, pkt, i.saturating_add(1) == redundancy);
                }
            }
        }
        s.conn.release(&mut self.reasm);
        self.by_addr.retain(|_, v| *v != slot);
        self.by_candidate.retain(|_, v| *v != slot);
        self.by_client_id.remove(&s.client_id);
        self.free.push(slot);
        debug!(session = s.client_id, ?reason, "client disconnected");
        self.push_event(ServerEvent::Disconnected {
            client: s.id,
            session: s.client_id,
            reason,
        });
    }

    /// §D6: the gateway-wide cap sheds the newest fragments; if shedding persists, kick the largest consumer.
    fn reassembly_pressure(&mut self, now: Instant) {
        let shed = self.reasm.shed_count();
        if shed == self.shed_seen {
            self.shedding_since = None;
            return;
        }
        self.shed_seen = shed;
        let since = *self.shedding_since.get_or_insert(now);
        if now.saturating_duration_since(since) < self.cfg.reassembly_pressure_kick_after {
            return;
        }
        let largest = self
            .slots
            .iter()
            .flatten()
            .filter(|s| s.closing.is_none())
            .max_by_key(|s| s.conn.reassembly_buffered())
            .map(|s| (s.id.slot, s.client_id, s.path.active()));
        if let Some((slot, session, addr)) = largest {
            if let Some(s) = self.slot_mut(slot) {
                s.closing = Some(DisconnectReason::ReassemblyPressure);
            }
            self.security(
                now,
                SecurityKind::CapExceeded,
                Some(session),
                addr,
                "largest reassembly consumer under gateway-wide pressure",
            );
        }
        self.shedding_since = Some(now);
    }
}

fn conn_error_label(e: &ConnError) -> &'static str {
    match e {
        ConnError::Protocol(p) => p.label(),
        ConnError::Reassembly(_) => "reassembly",
        ConnError::Window(_) => "reliable window",
        ConnError::InFlight { .. } => "reliable in-flight cap",
        ConnError::ReassemblyTimeout(_) => "reassembly timeout",
        ConnError::Overloaded => "event overflow",
    }
}
