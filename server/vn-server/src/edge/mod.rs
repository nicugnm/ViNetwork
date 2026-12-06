// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `edge` child: the gateway over the real `vn-net` server on a UDP socket, wired to the bus (contracts §3.1
//! `relay`, `gateway`; ADR-0002 rev 4 §D2.7 cluster of one, §D9 receiver table).
//!
//! In a cluster of one the relay role is in-process and trivial (one gateway, no off-site relay), so the edge
//! terminates client UDP directly at the gateway's `vn_net::Server` (`TODO(M3)`: off-site relays and relay links,
//! `vn_relay::GatewayLinkEnd`).
//!
//! | Gateway effect / bus message | Here |
//! |---|---|
//! | `Effect::SessionBind` | `SessionBind` request to `auth`; its answer → `Edge::on_session_bind` |
//! | `Effect::Subscribe` / `Unsubscribe` | `CellSubscribe` / `CellUnsubscribe` to the Cell's holder (from the map mirror) |
//! | `Effect::ToCell` | one `ClientBatch` per session to the Cell's holder; OWNER records re-encoded as bus `Kinematics` |
//! | `Effect::AuthorityFetch` | `AuthorityFetch` request to the cell manager; the cm-signed record is verified here |
//! | `PartitionMapDelta` | the bus's lease view (`MapMirror`) and `Gateway::on_partition`; moved Cells are re-subscribed |
//! | `CellDelta`, `Resync` (keyframe) | [`stream::StreamDecoder`] → `Gateway::on_cell_delta` |
//! | `EntityIdBlockNotice` | the verifier's id blocks (A3 unseen-id rule) |
//!
//! | `Correction`, `OwnershipGrant`, `OwnershipRevoke`, `Kick` (from Cells) | `Gateway::on_cell_control` → CONTROL |
//! | `ClientDelivery` (EVENTS, from cell workers) | each sealed `ScriptEvent` → `Gateway::send_script_event` (EVENTS) |
//! | `ItemKind::Script` (client → sim script event) | `ClientItem::Event` in the session's `ClientBatch` |
//! | [`crate::scripts::EdgeScripts`] (world resources) | `Gateway::set_script_events`, `Gateway::set_resource_list` (CONTROL after `Welcome`, again on reload) |
//!
//! | `Effect::SessionClosed` (a bound session) | [`crate::lane::LaneMsg::Ended`] to `auth` on the auth lane |
//! | every [`crate::roles::auth::LIVE_REPORT_EVERY`] | [`crate::lane::LaneMsg::Live`]: every bound session (liveness, reconciliation) |
//! | `Evict` (from `auth`) | `Gateway::evict` (CONTROL `Kick`, then the disconnect) |
//! | [`crate::lane::LaneMsg::TokenKeys`] (from `auth`) | the `/join` connect-token keys the transport accepts |
//!
//! **Peers by role** (W3code-3): `auth` and the cell manager are whichever bus peers hold those roles now (the
//! newest NodeId), not the NodeIds at start, so the edge stays up when either restarts: binds and fetches follow
//! the new node, and the new `auth` gets a new lane.
//!
//! Not wired yet: service events (no services child).

pub mod stream;
pub mod verify;
pub mod voice;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use vn_bus::msg::{
    BindOutcome, CellSubscribe, CellUnsubscribe, ClientBatch, ClientItem, MapChange, SessionBind,
};
use vn_bus::{Bus, BusMessage, Inbound, MapMirror, SendMeta};
use vn_gateway::authority::FetchRequest;
use vn_gateway::batch::{ClientBatch as GwBatch, ItemKind};
use vn_gateway::events::EventRegistry;
use vn_gateway::partition::{CellInfo, PartitionUpdate};
use vn_gateway::types::Aabb2;
use vn_gateway::{
    BindResult, CellControl, Edge, EdgeConfig, EdgeOutput, Effect, Gateway, GatewayConfig,
};
use vn_net::crypto::Key;
use vn_net::{RouteConfig, Server, ServerConfig};
use vn_repl::KinematicQuant;
use vn_repl::authority::AuthorityRecord;
use vn_types::{
    BoundedBytes, BoundedString, BoundedVec, CellId, NodeId, PlayerId, SessionId, SpaceId, Tick,
    WorldId,
};

use self::stream::{LeaseHistory, LinkKeys, NeedResync, StreamDecoder, owner_record_to_bus};
use self::verify::{BusVerifier, SharedAccepted};

/// Interest class granted at bind until `auth` carries one (ADR-0003 §D9 K = 128).
pub const DEFAULT_CLASS_K: u16 = 128;
/// Datagrams handled per wake-up (`[INVENTED]`; the rest wait for the next one).
const MAX_DATAGRAMS_PER_WAKE: usize = 4096;
/// Bus messages handled per wake-up.
const MAX_INBOUND_PER_WAKE: usize = 4096;
/// The pump interval: transport timers, 20 Hz frames and the 30 Hz housekeeping run at least this often.
const PUMP: Duration = Duration::from_millis(2);
/// Smallest interval between two RESYNC re-subscriptions of one Cell.
const RESYNC_BACKOFF: Duration = Duration::from_millis(500);
/// Deadline of `SessionBind` and `AuthorityFetch` requests.
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a placement subscription is kept if the gateway does not want the Cell itself (`[INVENTED]`).
const PRESUBSCRIBE_TTL: Duration = Duration::from_secs(10);
/// Socket buffer sizes requested (`[INVENTED]`).
const SOCKET_BUFFER: usize = 8 << 20;

/// What the edge needs to start.
#[derive(Debug, Clone)]
pub struct EdgeSpec {
    /// World.
    pub world: WorldId,
    /// This node (the gateway id in route tickets, ADR-0002 [ASSUMED] gateway_id = NodeId).
    pub node: NodeId,
    /// The cell manager.
    pub cm: NodeId,
    /// `auth`.
    pub auth: NodeId,
    /// Connect-token keys the gateway accepts (dev key in M1; `auth`'s key set needs a catalogue message).
    pub token_keys: Vec<[u8; 32]>,
    /// Announce the dev profile in `Welcome` (contracts §3.2).
    pub dev: bool,
    /// Most concurrent clients.
    pub max_clients: u32,
    /// Workers' stream quantisation (from the shared world map).
    pub worker_quant: KinematicQuant,
    /// Loopback dev worlds relax the per-IP connection-request bucket (all bots share 127.0.0.1).
    pub relax_request_rate: bool,
    /// Owner-update rate announced in `Welcome` (20 or 30 Hz, ADR-0002 §D7). The cluster of one uses 30 Hz for every
    /// client (`[INVENTED]` deviation): at 20 Hz the Cell's receive-tick velocity derivation (V8) alternates 1- and
    /// 2-tick intervals and rejects honest clients above ~20 m/s, and `Welcome` cannot express the "30 Hz after 1 s
    /// above 25 m/s" rule yet (NEEDS network-architect).
    pub up_hz: u8,
    /// The shared world map: where a bound session's avatar will be placed (the edge subscribes that Cell so the
    /// gateway learns the avatar from the stream; `TODO(M2)`: a `PlayerPlaced` message from the placing Cell).
    pub map: Arc<crate::world::World>,
    /// The world's resources as the gateway needs them (declared client events, the resource list); `None` = no
    /// scripts (script events are refused, no list is sent).
    pub scripts: Option<Arc<crate::scripts::EdgeScripts>>,
    /// Recover each client's connect-token MAC for `SessionBind` (`/join` sessions, T4; see [`TokenMacs`]).
    pub recover_token_mac: bool,
    /// Wait (at most [`JOIN_KEYS_WAIT`]) for `auth`'s first connect-token keys on the lane before the transport
    /// starts (the production layout: `auth` holds `JoinService`); the one-process layout passes them in
    /// `token_keys`.
    pub wait_join_keys: bool,
}

/// How long the edge waits for `auth`'s connect-token keys before it serves dev tokens only `[INVENTED]`.
pub const JOIN_KEYS_WAIT: Duration = Duration::from_secs(10);

/// A bind finding no link to `auth` waits up to this many 100 ms steps for a restarting `auth` (its RTO is 2 s)
/// before it is refused `[INVENTED]` (W3code-3: an `auth` restart must not refuse the clients joining meanwhile).
const AUTH_WAIT_STEPS: u32 = 30;

/// Most connection requests remembered for MAC recovery `[INVENTED]` (≈ 4.4 MB).
const MAX_CONN_REQUESTS: usize = 4096;

/// The connect token's private MAC for `SessionBind{token_hmac}` (T4), recovered at the edge: vn-net does not
/// surface it yet (NEEDS), so the edge keeps the last connection request of each source address (bounded, oldest
/// out) and, when that client's Hello asks for a bind, opens the request's private token with the gateway's keys
/// and takes the AEAD tag if the token names the binding session. Only successful connections cost a decryption.
#[derive(Default)]
pub struct TokenMacs {
    by_addr: HashMap<SocketAddr, Box<[u8; vn_proto::netcode::CONNECTION_REQUEST_BYTES]>>,
    order: std::collections::VecDeque<SocketAddr>,
}

impl TokenMacs {
    /// Remembers `data` if it is a connection request (prefix byte 0, exact size).
    pub fn note(&mut self, from: SocketAddr, data: &[u8]) {
        let Ok(req) = <[u8; vn_proto::netcode::CONNECTION_REQUEST_BYTES]>::try_from(data) else {
            return;
        };
        if req.first() != Some(&0) {
            return;
        }
        if self.by_addr.insert(from, Box::new(req)).is_none() {
            self.order.push_back(from);
            while self.order.len() > MAX_CONN_REQUESTS {
                if let Some(old) = self.order.pop_front() {
                    self.by_addr.remove(&old);
                }
            }
        }
    }

    /// The MAC of the token `session` connected with from `from`, if its request is still known and opens.
    pub fn mac(&mut self, from: SocketAddr, session: SessionId, keys: &[Key]) -> Option<[u8; 16]> {
        let req = self.by_addr.remove(&from)?;
        self.order.retain(|a| *a != from);
        let r =
            vn_proto::netcode::parse_connection_request(&req[..], vn_proto::PROTOCOL_ID).ok()?;
        let (private, mac) = vn_net::crypto::open_private_token(
            keys,
            r.protocol_id,
            r.expire_timestamp,
            r.token_nonce,
            r.encrypted_private,
        )
        .ok()?;
        (private.client_id == session.get()).then_some(mac)
    }
}

/// Live counters for `vn admin` (relaxed atomics).
#[derive(Debug, Default)]
pub struct EdgeCounters {
    /// Bound sessions now.
    pub sessions: AtomicU64,
    /// Datagrams in.
    pub datagrams_in: AtomicU64,
    /// Datagrams out.
    pub datagrams_out: AtomicU64,
    /// Datagrams dropped on a full send buffer.
    pub send_drops: AtomicU64,
    /// Client batches sent to Cells.
    pub batches: AtomicU64,
    /// Owner records that did not re-encode.
    pub bad_records: AtomicU64,
    /// Cell frames applied.
    pub frames: AtomicU64,
    /// RESYNC re-subscriptions.
    pub resyncs: AtomicU64,
    /// Effects without a bus binding yet.
    pub unmapped: AtomicU64,
    /// Sends with no route (no holder, no link) or refused by the bus.
    pub unroutable: AtomicU64,
    /// Cell session-control messages (Correction, OwnershipGrant/Revoke, Kick) the gateway applied.
    pub cell_controls: AtomicU64,
    /// Client → sim script events relayed to Cells.
    pub script_events: AtomicU64,
    /// Server → client script events queued for clients.
    pub script_events_out: AtomicU64,
    /// `ClientDelivery` payloads refused (not a sealed script event of the named resource, or not EVENTS).
    pub deliveries_refused: AtomicU64,
    /// Bound sessions whose end was reported to `auth`.
    pub sessions_ended: AtomicU64,
    /// Sessions `auth` evicted here (`Evict`).
    pub evictions: AtomicU64,
    /// Live reports sent to `auth`.
    pub live_reports: AtomicU64,
    /// Lane messages to `auth` that could not be sent (no lane, full).
    pub lane_drops: AtomicU64,
    /// The transport's counters (vn-net drop reasons, wall-clock steps), refreshed every second.
    pub transport: std::sync::Mutex<vn_net::ServerStats>,
    /// Co-located `vn-voice` SFU counters (ADR-0011).
    pub voice: voice::VoiceCounters,
}

impl EdgeCounters {
    /// The transport's counters as of the last refresh.
    pub fn transport(&self) -> vn_net::ServerStats {
        *self
            .transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn bump(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

/// What the transport did on a `net` security event (`vn_net::SecurityKind` docs).
fn net_action(kind: vn_net::SecurityKind) -> &'static str {
    use vn_net::SecurityKind as K;
    match kind {
        K::HandshakeReject | K::RebindReject | K::RebindSupersede | K::PathPromoteFail => "reject",
        K::CapExceeded | K::DecodeError => "kick",
    }
}

/// The normative rule of each `net` security event (W8secu-5: no `"unspecified"` placeholder).
fn net_rule(kind: vn_net::SecurityKind) -> &'static str {
    use vn_net::SecurityKind as K;
    match kind {
        K::HandshakeReject => "T8",
        K::RebindReject => "T9",
        K::RebindSupersede => "T9.supersede",
        K::PathPromoteFail => "T9.echo",
        K::CapExceeded => "§5.11",
        K::DecodeError => "ADR-0002 §D5",
    }
}

/// Traces a vn-net transport security event on the security target with its catalogue type (threat model §9 rev
/// 4.2), so the seclog bridge records it. Before wave 7 these were traced as `event = ?ev` without a type, which the
/// bridge refuses (`log.dropped` `unknown_type`): every `net.*` event of the edge was lost (G5 finding).
fn trace_net_event(ev: &vn_net::SecurityEvent) {
    tracing::warn!(
        target: "security",
        r#type = ev.kind.name(),
        action = net_action(ev.kind),
        rule = net_rule(ev.kind),
        session = ev.session,
        addr = %ev.addr,
        detail = ev.detail,
        count = ev.count,
        window_ms = ev.window_ms,
        "edge transport security event"
    );
}

/// Traces a closed gateway aggregation window. The window's first occurrence was traced when it happened
/// (`vn_gateway::security::SecurityLog::emit`, typed), so a window of one adds nothing; a longer one is traced once
/// more with its type and the window's count (`count` occurrences in `window_ms`, the first included). Before wave 7
/// these were traced without a type and lost at the bridge (G5 finding).
fn trace_gateway_window(w: &vn_gateway::security::AggregatedEvent) {
    if w.count <= 1 {
        return;
    }
    let ev = &w.event;
    tracing::warn!(
        target: "security",
        r#type = ev.ty,
        rule = ev.rule,
        action = ?ev.action,
        session = ev.session.map(|s| s.get()),
        player = ev.player.map(|p| p.get()),
        entity = ev.entity.map(|e| e.get()),
        addr = ev.src.map(tracing::field::display),
        detail = %ev.detail,
        count = w.count,
        window_ms = u64::try_from(w.window.as_millis()).unwrap_or(u64::MAX),
        "gateway security window"
    );
}

/// Binds the edge's UDP socket (non-blocking, large buffers).
pub fn bind_udp(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let s = std::net::UdpSocket::bind(addr)?;
    s.set_nonblocking(true)?;
    tune_socket(&s);
    Ok(s)
}

#[cfg(unix)]
fn tune_socket(s: &std::net::UdpSocket) {
    use rustix::net::sockopt;
    let _ = sockopt::set_socket_recv_buffer_size(s, SOCKET_BUFFER);
    let _ = sockopt::set_socket_send_buffer_size(s, SOCKET_BUFFER);
}
#[cfg(not(unix))]
fn tune_socket(_s: &std::net::UdpSocket) {}

enum Done {
    Bind(SessionId, BindResult),
    Fetch(Box<FetchRequest>, Option<Box<AuthorityRecord>>),
}

/// How long one horizon probe waits for the cell manager's answer `[INVENTED]` (the store's value).
const HORIZON_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Raises the learned horizon (never lowers it; zero and `Tick::MAX` mean "none" and are ignored).
fn observe_horizon(h: &AtomicU64, horizon: Tick) {
    if horizon != Tick::ZERO && horizon != Tick::MAX {
        h.fetch_max(horizon.get().saturating_add(1), Ordering::Relaxed);
    }
}

/// `tick`, clamped below the horizon (`horizon_plus_one` 0: none known).
fn clamp_below_horizon(tick: Tick, horizon_plus_one: u64) -> Tick {
    match horizon_plus_one.checked_sub(1) {
        Some(h) if h > 0 && tick.get() >= h => Tick::new(h - 1),
        _ => tick,
    }
}

/// The running edge.
pub struct EdgeNode {
    spec: EdgeSpec,
    edge: Edge<Server>,
    bus: Bus,
    mirror: Arc<MapMirror>,
    decoder: StreamDecoder,
    /// Lease holders seen in the partition map (Offer signers must have held the source lease: T4code-4).
    leases: LeaseHistory,
    accepted: SharedAccepted,
    subs: HashMap<CellId, NodeId>,
    presubscribed: HashMap<CellId, Instant>,
    next_housekeeping: Instant,
    resynced: HashMap<CellId, Instant>,
    done_tx: mpsc::Sender<Done>,
    counters: Arc<EdgeCounters>,
    gateway_quant: KinematicQuant,
    /// The [`crate::scripts::EdgeScripts`] generation applied to the gateway.
    scripts_generation: u64,
    /// Connect-token MAC recovery (`spec.recover_token_mac`).
    macs: TokenMacs,
    token_keys: Vec<Key>,
    /// The cluster horizon learned from the cell manager (ADR-0012 D5), plus one (0: none known). The edge stamps
    /// no tick at or beyond it.
    horizon_plus_one: Arc<AtomicU64>,
    /// Horizon probe sequence.
    horizon_seq: u64,
    /// The gateway's receipt key (P6) and when it is next announced to `auth`.
    signer: crate::receipts::GatewaySigner,
    next_announce: Instant,
    /// The transport's accepted keys (raw), to compare with `auth`'s updates.
    accepted_keys: Vec<[u8; 32]>,
    /// The lane to the current `auth` ([`crate::lane`]).
    lane: Option<crate::lane::LaneTx>,
    live_seq: u64,
    next_live: Instant,
    /// The current `auth` and cell manager (by role, refreshed every second and on a changed link set).
    auth: NodeId,
    cm: NodeId,
    /// The edge's own connect-token key (dev tokens; the first of `spec.token_keys` at start): always accepted.
    own_key: Option<[u8; 32]>,
    /// Co-located `vn-voice` SFU (ADR-0011: zero audio codec in server binary, dual-side V6 audibility).
    voice: voice::VoiceEdge,
    /// Next 5 Hz authoritative position sync into `voice` (ADR-0011 §D5).
    next_voice_sync: Instant,
}

impl core::fmt::Debug for EdgeNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EdgeNode")
            .field("node", &self.spec.node)
            .finish_non_exhaustive()
    }
}

/// The edge could not start.
#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    /// The transport refused its configuration.
    #[error("vn-net server: {0}")]
    Net(String),
    /// I/O.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The bus inbox was already taken.
    #[error("bus inbox already taken")]
    Inbox,
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The newest bus peer holding `role` (`fallback` if none is linked).
fn peer_with(bus: &Bus, role: vn_types::Role, fallback: NodeId) -> NodeId {
    bus.links()
        .iter()
        .filter(|l| l.peer().has_role(role))
        .map(|l| l.peer().node())
        .max()
        .unwrap_or(fallback)
}

/// The transport's connect-token accept set (W6code-9): the edge's own key first (dev tokens), then `auth`'s
/// `/join` accept set in its order (current, prepared, previous; T3), without duplicates, at most
/// [`vn_net::MAX_CONNECT_TOKEN_KEYS`]. Every key `auth` lists is kept: the current key seals now, the prepared one
/// seals from the next activation (it is distributed ahead of it), the previous one still opens tokens sealed before
/// the activation (the overlap).
pub fn accept_set(own: Option<[u8; 32]>, join: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut v: Vec<[u8; 32]> = Vec::with_capacity(vn_net::MAX_CONNECT_TOKEN_KEYS);
    for k in own.iter().chain(join) {
        if v.len() < vn_net::MAX_CONNECT_TOKEN_KEYS && !v.contains(k) {
            v.push(*k);
        }
    }
    v
}

/// Waits for the first lane and its connect-token keys (bounded).
async fn first_keys(
    lanes: &mut mpsc::Receiver<crate::lane::Lane>,
) -> Option<(crate::lane::Lane, Vec<[u8; 32]>)> {
    let wait = async {
        let mut lane = lanes.recv().await?;
        while let Some(m) = lane.rx.recv().await {
            if let crate::lane::LaneMsg::TokenKeys { keys } = m {
                return Some((lane, keys));
            }
        }
        None
    };
    tokio::time::timeout(JOIN_KEYS_WAIT, wait)
        .await
        .ok()
        .flatten()
}

/// Runs the edge on `socket` until `stop`; lanes to `auth` arrive on `lanes` (a new one after an `auth` restart).
pub async fn run(
    spec: EdgeSpec,
    bus: Bus,
    mirror: Arc<MapMirror>,
    socket: std::net::UdpSocket,
    counters: Arc<EdgeCounters>,
    mut lanes: mpsc::Receiver<crate::lane::Lane>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), EdgeError> {
    let socket = UdpSocket::from_std(socket)?;
    let local = socket.local_addr()?;
    let mut inbox = bus.take_inbox().ok_or(EdgeError::Inbox)?;
    let mut spec = spec;
    let mut lane: Option<crate::lane::Lane> = None;
    let own_key = spec.token_keys.first().copied();
    if spec.wait_join_keys {
        match first_keys(&mut lanes).await {
            Some((l, keys)) => {
                // W6code-9: the edge's own key and `auth`'s whole accept set (current, prepared, previous); the set
                // is replaced at run time on every `TokenKeys` (`EdgeNode::replace_token_keys`).
                if !keys.is_empty() {
                    spec.token_keys = accept_set(own_key, &keys);
                    spec.recover_token_mac = true;
                }
                tracing::info!(
                    join_keys = keys.len(),
                    "edge: auth's connect-token keys received"
                );
                lane = Some(l);
            }
            None => {
                tracing::warn!(
                    "edge: no connect-token keys from auth in time; serving dev tokens only"
                );
            }
        }
    }
    let t0 = Instant::now();
    let accepted = SharedAccepted::default();
    let mut gcfg = GatewayConfig::new(spec.node, spec.world);
    if spec.dev {
        gcfg.profile = vn_proto::control::Profile::Dev;
    }
    gcfg.up_hz = spec.up_hz;
    let gateway_quant = gcfg.kin_quant;
    let wire_key: [u8; 32] = rand::random();
    let mut gw = Gateway::new(
        gcfg,
        EventRegistry::new(),
        Box::new(BusVerifier::new(accepted.clone())),
        wire_key,
        t0,
    );
    // P6: this process's receipt key (fresh, in memory only); `auth` learns the public half by announcement.
    let (signer, minter) = crate::receipts::GatewaySigner::new(spec.world, spec.node, 0);
    gw.set_receipt_minter(minter);
    let token_keys: Vec<Key> = spec
        .token_keys
        .iter()
        .map(|k| Key::from_bytes(*k))
        .collect();
    let mut scfg = ServerConfig::new(vn_proto::PROTOCOL_ID, token_keys.clone(), vec![local]);
    scfg.max_clients = spec.max_clients;
    scfg.rng_seed = Some(rand::random());
    // W3code-2: token expiry is a wall-clock contract with `auth`; the gateway reads the system clock at every check
    // (never a start reading advanced by monotonic time, which drifts from auth's on a host whose wall clock steps).
    scfg.wall_clock = vn_net::WallClock::System;
    scfg.route = Some(RouteConfig {
        key: Key::from_bytes(rand::random()),
        world_id: spec.world.get(),
        gateway_id: spec.node.get(),
        ticket_lifetime_secs: 3600,
    });
    if spec.relax_request_rate {
        // [INVENTED] loopback dev worlds: every bot shares one source address.
        scfg.request_rate = vn_net::limit::BucketConfig::new(10_000, 20_000);
    }
    let server = Server::new(scfg, t0, unix_secs().saturating_sub(1))
        .map_err(|e| EdgeError::Net(e.to_string()))?;
    let (done_tx, mut done_rx) = mpsc::channel::<Done>(4096);
    let mut leases = LeaseHistory::new();
    for (cell, c) in mirror.cells() {
        leases.note(cell, c.lease_epoch, c.holder, c.continuity_epoch);
        gw.set_cell_continuity(cell, c.continuity_epoch);
    }
    let accepted_keys = spec.token_keys.clone();
    let (auth0, cm0) = (spec.auth, spec.cm);
    let mut node = EdgeNode {
        accepted_keys,
        lane: lane.as_ref().map(|l| l.tx.clone()),
        live_seq: 0,
        next_live: t0,
        auth: peer_with(&bus, vn_types::Role::Auth, auth0),
        cm: peer_with(&bus, vn_types::Role::CellManager, cm0),
        own_key,
        leases,
        edge: Edge::new(gw, server, EdgeConfig::default(), t0),
        decoder: StreamDecoder::new(spec.worker_quant),
        spec,
        bus,
        mirror,
        accepted,
        subs: HashMap::new(),
        presubscribed: HashMap::new(),
        next_housekeeping: t0,
        resynced: HashMap::new(),
        done_tx,
        counters,
        gateway_quant,
        scripts_generation: 0,
        macs: TokenMacs::default(),
        token_keys,
        horizon_plus_one: Arc::new(AtomicU64::new(0)),
        horizon_seq: 0,
        signer,
        next_announce: t0,
        voice: voice::VoiceEdge::with_random_key(),
        next_voice_sync: t0,
    };
    tracing::info!(addr = %local, node = %node.spec.node, "edge: gateway listening (UDP, vn-net)");
    let mut buf = vec![0u8; 2048];
    let mut pump = tokio::time::interval(PUMP);
    pump.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut lanes_open = true;
    loop {
        tokio::select! {
            r = socket.recv_from(&mut buf) => {
                if let Ok((n, from)) = r {
                    node.datagram(from, buf.get(..n).unwrap_or_default());
                }
                for _ in 0..MAX_DATAGRAMS_PER_WAKE {
                    match socket.try_recv_from(&mut buf) {
                        Ok((n, from)) => node.datagram(from, buf.get(..n).unwrap_or_default()),
                        Err(_) => break,
                    }
                }
            }
            m = inbox.recv() => {
                match m {
                    Some(inb) => node.inbound(inb),
                    None => break,
                }
                for _ in 0..MAX_INBOUND_PER_WAKE {
                    match inbox.try_recv() {
                        Some(inb) => node.inbound(inb),
                        None => break,
                    }
                }
            }
            Some(d) = done_rx.recv() => node.done(d),
            m = async {
                match lane.as_mut() {
                    Some(l) => l.rx.recv().await,
                    None => core::future::pending().await,
                }
            } => match m {
                Some(m) => node.lane_message(m),
                None => {
                    tracing::info!("edge: auth lane closed");
                    lane = None;
                    node.lane = None;
                }
            },
            l = lanes.recv(), if lanes_open => match l {
                Some(l) => {
                    tracing::info!("edge: new auth lane");
                    node.lane = Some(l.tx.clone());
                    node.refresh_peers();
                    lane = Some(l);
                }
                None => lanes_open = false,
            },
            _ = pump.tick() => {}
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            break;
        }
        node.pump(&socket);
    }
    node.edge.gateway_mut().shutdown(Instant::now());
    node.pump(&socket);
    let transport = crate::summary::TransportSummary::of(&node.edge.transport().stats());
    tracing::info!(stats = ?node.edge.gateway().stats(), stream = ?node.decoder.stats(), ?transport, "edge stopped");
    Ok(())
}

impl EdgeNode {
    fn datagram(&mut self, from: SocketAddr, data: &[u8]) {
        bump(&self.counters.datagrams_in);
        if self.spec.recover_token_mac {
            self.macs.note(from, data);
        }
        self.edge.handle_datagram(Instant::now(), from, data);
    }

    fn pump(&mut self, socket: &UdpSocket) {
        let now = Instant::now();
        self.sync_scripts();
        self.edge.update(now);
        if now >= self.next_housekeeping {
            self.next_housekeeping = now + Duration::from_secs(1);
            self.expire_presubscriptions(now);
            self.refresh_peers();
            self.probe_horizon();
            self.receipt_key(now);
            *self
                .counters
                .transport
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = self.edge.transport().stats();
        }
        if now >= self.next_voice_sync {
            self.next_voice_sync = now + Duration::from_millis(200);
            for (player, space, pos) in self.edge.gateway().player_positions() {
                self.voice.update_position(player, space, pos);
            }
        }
        if now >= self.next_live {
            self.next_live = now + crate::roles::auth::LIVE_REPORT_EVERY;
            self.live_report();
        }
        while let Some(r) = self.edge.poll_routed() {
            match socket.try_send_to(&r.transmit.data, r.transmit.to) {
                Ok(_) => bump(&self.counters.datagrams_out),
                Err(_) => bump(&self.counters.send_drops),
            }
        }
        for o in self.edge.drain() {
            match o {
                EdgeOutput::Gateway(e) => self.effect(e, now),
                EdgeOutput::Net(ev) => trace_net_event(&ev),
            }
        }
        self.counters.sessions.store(
            u64::try_from(self.edge.gateway().session_count()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// The edge's tick: the newest Cell-stream tick, never at or beyond the cluster horizon (ADR-0012 D5).
    fn tick(&self) -> Tick {
        clamp_below_horizon(
            self.edge.gateway().latest_tick(),
            self.horizon_plus_one.load(Ordering::Relaxed),
        )
    }

    /// P6: rotates the receipt key when due and announces the current one to `auth` every
    /// [`crate::receipts::ANNOUNCE_EVERY`] (an `auth` restart re-learns it within that time).
    fn receipt_key(&mut self, now: Instant) {
        if self.signer.due() {
            let (world, node) = self.signer.ids();
            let last = self.edge.gateway().attest_seq();
            let (signer, minter) = crate::receipts::GatewaySigner::new(world, node, last);
            self.edge.gateway_mut().set_receipt_minter(minter);
            self.signer = signer;
            self.next_announce = now;
            tracing::info!(%node, "edge: receipt key rotated");
        }
        if now < self.next_announce {
            return;
        }
        self.next_announce = now + crate::receipts::ANNOUNCE_EVERY;
        let Some(link) = self.bus.link_to(self.auth) else {
            return;
        };
        if let Err(e) = link.try_send(&self.signer.announce(), SendMeta::at(self.tick())) {
            tracing::debug!(error = %e, "edge: receipt key announcement not sent");
        }
    }

    /// One horizon probe (ADR-0012 D5, like the store's until `TimeProbe` exists in M3): a `NodeHeartbeat` to the
    /// cell manager, whose answer carries the committed clock mark. The edge holds no lease; refusals (horizon near,
    /// a restarting cell manager) are normal and logged at debug level.
    fn probe_horizon(&mut self) {
        let Some(link) = self.bus.link_to(self.cm) else {
            return;
        };
        self.horizon_seq = self.horizon_seq.saturating_add(1);
        let now = self.tick();
        let hb = vn_bus::msg::NodeHeartbeat {
            seq: self.horizon_seq,
            tick: now,
            wall: vn_types::UnixMillis::now(),
            tick_offset_us: 0,
        };
        let horizon = self.horizon_plus_one.clone();
        tokio::spawn(async move {
            match link
                .request(&hb, SendMeta::at(now), HORIZON_PROBE_TIMEOUT)
                .await
            {
                Ok(ack) => observe_horizon(&horizon, ack.horizon),
                Err(e) => tracing::debug!(error = %e, "edge: horizon probe not answered"),
            }
        });
    }

    /// Follows `auth` and the cell manager to their current nodes (an `auth` or cm restart keeps the edge up).
    fn refresh_peers(&mut self) {
        let auth = peer_with(&self.bus, vn_types::Role::Auth, self.auth);
        let cm = peer_with(&self.bus, vn_types::Role::CellManager, self.cm);
        if auth != self.auth {
            tracing::info!(old = %self.auth, new = %auth, "edge: auth is a new node");
            self.auth = auth;
        }
        if cm != self.cm {
            tracing::info!(old = %self.cm, new = %cm, "edge: the cell manager is a new node");
            self.cm = cm;
        }
    }

    fn send_lane(&mut self, m: &crate::lane::LaneMsg) {
        let ok = self.lane.as_ref().is_some_and(|l| l.send(m).is_ok());
        if !ok {
            bump(&self.counters.lane_drops);
        }
    }

    /// Every bound session to `auth` (it lingers sessions it holds active here that are gone, and decides reported
    /// ends; `JoinService` sees the gateway alive).
    fn live_report(&mut self) {
        if self.lane.is_none() {
            return;
        }
        self.live_seq = self.live_seq.wrapping_add(1);
        let live: Vec<u64> = self
            .edge
            .gateway()
            .bound_sessions()
            .into_iter()
            .map(SessionId::get)
            .collect();
        for m in crate::lane::live_parts(self.live_seq, &live) {
            self.send_lane(&m);
        }
        bump(&self.counters.live_reports);
    }

    /// A message from `auth` on the lane.
    fn lane_message(&mut self, m: crate::lane::LaneMsg) {
        match m {
            crate::lane::LaneMsg::TokenKeys { keys } => self.replace_token_keys(&keys),
            other => tracing::debug!(msg = ?other, "edge: unexpected lane message"),
        }
    }

    /// `auth`'s connect-token accept set changed (a rotation step, a restarted `auth`): the transport and the MAC
    /// recovery take it now (W6code-9), with the edge's own key. An empty set keeps the current one (an `auth`
    /// without a front sends none).
    fn replace_token_keys(&mut self, keys: &[[u8; 32]]) {
        if keys.is_empty() {
            return;
        }
        let set = accept_set(self.own_key, keys);
        if set == self.accepted_keys {
            return;
        }
        let ks: Vec<Key> = set.iter().map(|k| Key::from_bytes(*k)).collect();
        match self.edge.transport_mut().set_connect_token_keys(ks.clone()) {
            Ok(()) => {
                self.token_keys = ks;
                self.accepted_keys = set;
                self.spec.recover_token_mac = true;
                tracing::info!(
                    join_keys = keys.len(),
                    accepted = self.accepted_keys.len(),
                    "edge: connect-token keys replaced"
                );
            }
            Err(e) => {
                tracing::error!(error = %e, keys = keys.len(), "edge: auth's connect-token keys refused by the transport");
            }
        }
    }

    /// `auth`'s `Evict` (W3secu-1): the session's connection here closes (kick, superseded, resumed, expired).
    fn evict(&mut self, e: &vn_bus::msg::Evict, now: Instant) {
        use vn_bus::msg::EvictReason;
        let reason = match e.reason {
            EvictReason::Quarantine => vn_gateway::CloseReason::Quarantine,
            EvictReason::Resumed => vn_gateway::CloseReason::Resumed,
            EvictReason::Kick | EvictReason::Expired => vn_gateway::CloseReason::Evicted,
        };
        if self.edge.gateway_mut().evict(e.session, reason, now) {
            bump(&self.counters.evictions);
            tracing::info!(session = %e.session, ?reason, "edge: session evicted by auth");
        }
    }

    /// Applies a new resources generation (declared client events, the resource list) to the gateway.
    fn sync_scripts(&mut self) {
        let Some(sc) = &self.spec.scripts else {
            return;
        };
        let g = sc.generation();
        if g == self.scripts_generation {
            return;
        }
        self.scripts_generation = g;
        let (registry, list) = sc.current();
        tracing::info!(
            generation = g,
            declared = registry.len(),
            list = list.is_some(),
            "edge: resources generation applied"
        );
        let gw = self.edge.gateway_mut();
        gw.set_script_events(registry);
        gw.set_resource_list(list);
    }

    /// `ClientDelivery` from a cell worker: sealed server → client script events for sessions bound here.
    fn delivery(&mut self, d: vn_bus::msg::ClientDelivery) {
        let ok = d.channel == vn_bus::msg::ClientChannel::Events
            && d.resource.as_ref().is_some_and(|r| {
                vn_runtime_core::wire::decode_script_event(
                    d.payload.as_slice(),
                    vn_proto::channel::MAX_SERVER_RELIABLE_MESSAGE,
                )
                .is_ok_and(|ev| ev.resource == *r)
            });
        if !ok {
            bump(&self.counters.deliveries_refused);
            return;
        }
        for s in d.sessions.iter() {
            if self
                .edge
                .gateway_mut()
                .send_script_event(*s, d.payload.as_slice())
            {
                bump(&self.counters.script_events_out);
            }
        }
    }

    fn link_to(&self, node: NodeId) -> Option<vn_bus::Link> {
        self.bus.link_to(node)
    }

    fn holder(&self, cell: CellId) -> Option<NodeId> {
        self.mirror.cell(cell).map(|c| c.holder)
    }

    fn send_to<M: vn_bus::Message>(&self, node: NodeId, msg: &M) -> bool {
        let ok = self
            .link_to(node)
            .is_some_and(|l| l.try_send(msg, SendMeta::at(self.tick())).is_ok());
        if !ok {
            bump(&self.counters.unroutable);
        }
        ok
    }

    fn subscribe(&mut self, cell: CellId) {
        let Some(holder) = self.holder(cell) else {
            // No lease yet: retried when the map changes.
            self.subs.remove(&cell);
            return;
        };
        let msg = CellSubscribe {
            cells: BoundedVec::new(vec![cell]).unwrap_or_default(),
            from_tick: self.tick(),
        };
        if self.send_to(holder, &msg) {
            self.subs.insert(cell, holder);
        }
    }

    /// Subscribes the Cell where `session`'s avatar is placed, so its Spawn reaches the gateway.
    fn presubscribe(&mut self, session: SessionId) {
        let pos = self.spec.map.placement(session);
        let Some(cell) = self.spec.map.live_cell_at(&self.mirror, pos) else {
            return;
        };
        self.presubscribed.insert(cell, Instant::now());
        if !self.subs.contains_key(&cell) {
            self.subscribe(cell);
        }
    }

    fn expire_presubscriptions(&mut self, now: Instant) {
        let wanted = self.edge.gateway().subscriptions();
        let expired: Vec<CellId> = self
            .presubscribed
            .iter()
            .filter(|(_, t)| now.saturating_duration_since(**t) >= PRESUBSCRIBE_TTL)
            .map(|(c, _)| *c)
            .collect();
        for c in expired {
            self.presubscribed.remove(&c);
            if !wanted.contains(&c) {
                self.unsubscribe(c);
            }
        }
    }

    fn unsubscribe(&mut self, cell: CellId) {
        if self.presubscribed.contains_key(&cell) {
            // Still needed for a recent placement; the TTL decides.
            return;
        }
        self.send_unsubscribe(cell);
    }

    fn send_unsubscribe(&mut self, cell: CellId) {
        if let Some(holder) = self.subs.remove(&cell) {
            let msg = CellUnsubscribe {
                cells: BoundedVec::new(vec![cell]).unwrap_or_default(),
            };
            self.send_to(holder, &msg);
        }
        self.decoder.forget(cell);
    }

    /// RESYNC: the Cell sends a keyframe to a fresh subscription (unsubscribe + subscribe on one FIFO link).
    fn resync(&mut self, NeedResync(cell): NeedResync) {
        let now = Instant::now();
        if self
            .resynced
            .get(&cell)
            .is_some_and(|t| now.saturating_duration_since(*t) < RESYNC_BACKOFF)
        {
            return;
        }
        self.resynced.insert(cell, now);
        bump(&self.counters.resyncs);
        self.decoder.forget(cell);
        if self.edge.gateway().subscriptions().contains(&cell)
            || self.subs.contains_key(&cell)
            || self.presubscribed.contains_key(&cell)
        {
            self.send_unsubscribe(cell);
            self.subscribe(cell);
        }
    }

    fn effect(&mut self, e: Effect, now: Instant) {
        match e {
            Effect::SessionBind {
                conn,
                session,
                hello,
            } => self.session_bind(conn, session, &hello),
            Effect::SessionClosed {
                session,
                reason,
                player,
            } => {
                tracing::debug!(session = %session, ?reason, "session closed at the gateway");
                // Only bound sessions are `auth`'s (a refused or unfinished bind never was).
                if let Some(p) = player {
                    self.voice.remove_player(p);
                    self.send_lane(&crate::lane::LaneMsg::Ended {
                        session: session.get(),
                    });
                    bump(&self.counters.sessions_ended);
                }
            }
            Effect::Subscribe(c) => self.subscribe(c),
            Effect::Unsubscribe(c) => self.unsubscribe(c),
            Effect::ToCell(b) => self.route_batch(b),
            Effect::AuthorityFetch(req) => self.fetch(req),
            Effect::ToService(_) => bump(&self.counters.unmapped),
            Effect::Voice { player, body } => {
                let now_ms = vn_types::UnixMillis::now().get();
                if let Ok(deliveries) =
                    self.voice
                        .route_client_chunk(player, &body, now_ms, &self.counters.voice)
                {
                    for (listener, encoded) in deliveries {
                        let _ = self.edge.send_voice(listener, &encoded);
                    }
                }
            }
            Effect::Security(ev) => trace_gateway_window(&ev),
            Effect::Send { .. } | Effect::Disconnect { .. } | Effect::TimeSync { .. } => {
                // Transport work: Edge carries these itself.
            }
        }
        let _ = now;
    }

    fn session_bind(
        &mut self,
        conn: vn_gateway::ClientId,
        session: SessionId,
        hello: &vn_gateway::Hello,
    ) {
        // T4: the connect token's private MAC (first 16 bytes; zero when unknown, which only dev tokens accept).
        let mut token_hmac = vn_bus::msg::Digest32::ZERO;
        if self.spec.recover_token_mac
            && let Some(addr) = self.edge.transport().client_addr(conn)
            && let Some(mac) = self.macs.mac(addr, session, &self.token_keys)
            && let Some(dst) = token_hmac.0.get_mut(..16)
        {
            dst.copy_from_slice(&mac);
        }
        // A restarted `auth` may be linked before the next periodic refresh noticed it: look again at once.
        if self.link_to(self.auth).is_none() {
            self.refresh_peers();
        }
        let link = self.link_to(self.auth);
        if link.is_none() {
            bump(&self.counters.unroutable);
        }
        let (bus, auth0) = (self.bus.clone(), self.auth);
        let req = SessionBind {
            session,
            token_hmac,
            proto_minor: hello.proto_minor,
            features: hello.features,
            build: BoundedString::new(hello.build.to_string()).unwrap_or_default(),
            adapter: BoundedString::new(hello.adapter_id.as_str().to_owned()).unwrap_or_default(),
            adapter_version: BoundedString::new(hello.adapter_version.to_string())
                .unwrap_or_default(),
            schema_hash: vn_bus::msg::Digest32(hello.schema_hash),
        };
        let tx = self.done_tx.clone();
        let meta = SendMeta::at(self.tick());
        tokio::spawn(async move {
            // No link to `auth` (it is restarting: RTO 2 s): wait for the new node, bounded, before refusing.
            let link = match link {
                Some(l) => Some(l),
                None => {
                    let mut found = None;
                    for _ in 0..AUTH_WAIT_STEPS {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        if let Some(l) = bus.link_to(peer_with(&bus, vn_types::Role::Auth, auth0)) {
                            found = Some(l);
                            break;
                        }
                    }
                    found
                }
            };
            let Some(link) = link else {
                let _ = tx.send(Done::Bind(session, BindResult::Refused)).await;
                return;
            };
            let r = match link.request(&req, meta, RPC_TIMEOUT).await {
                Ok(res) => match res.outcome {
                    BindOutcome::Bound { player } => BindResult::Bound {
                        player,
                        class_k: DEFAULT_CLASS_K,
                    },
                    BindOutcome::Refused | BindOutcome::UpdateRequired => BindResult::Refused,
                    BindOutcome::Invalid { .. } => BindResult::Invalid,
                },
                Err(e) => {
                    tracing::warn!(session = %session, error = %e, "SessionBind to auth failed");
                    BindResult::Refused
                }
            };
            let _ = tx.send(Done::Bind(session, r)).await;
        });
    }

    fn route_batch(&mut self, b: GwBatch) {
        let Some(holder) = self.holder(b.cell) else {
            bump(&self.counters.unroutable);
            return;
        };
        let mut per_session: HashMap<SessionId, Vec<ClientItem>> = HashMap::new();
        for item in b.items {
            let session = item.attribution.session;
            let ci = match item.kind {
                ItemKind::Owner {
                    entity,
                    ownership_epoch,
                    owner_seq,
                    record,
                } => match owner_record_to_bus(&self.gateway_quant, &record)
                    .and_then(|r| BoundedBytes::new(r).ok())
                {
                    Some(record) => ClientItem::OwnerUpdate {
                        entity,
                        ownership_epoch,
                        owner_seq,
                        record,
                    },
                    None => {
                        bump(&self.counters.bad_records);
                        continue;
                    }
                },
                ItemKind::Input { body } => match BoundedBytes::new(body) {
                    Ok(payload) => ClientItem::Input { payload },
                    Err(_) => continue,
                },
                ItemKind::Claim { body } => match BoundedBytes::new(body) {
                    Ok(payload) => ClientItem::Claim { kind: 0, payload },
                    Err(_) => continue,
                },
                ItemKind::Script {
                    resource,
                    event,
                    payload,
                    receipt,
                } => match (BoundedString::new(event), BoundedBytes::new(payload)) {
                    (Ok(event), Ok(payload)) => {
                        bump(&self.counters.script_events);
                        ClientItem::Event {
                            resource,
                            event,
                            payload,
                            receipt,
                        }
                    }
                    _ => {
                        bump(&self.counters.unmapped);
                        continue;
                    }
                },
                ItemKind::Event { .. } => {
                    // TODO(M2): typed 0x3000..0x6FFF events need the vn-idl lock ordinals; scripts use ItemKind::Script.
                    bump(&self.counters.unmapped);
                    continue;
                }
            };
            per_session.entry(session).or_default().push(ci);
        }
        for (session, items) in per_session {
            for chunk in items.chunks(vn_bus::msg::CLIENT_BATCH_MAX_ITEMS) {
                let msg = ClientBatch {
                    session,
                    tick: b.tick,
                    items: BoundedVec::new(chunk.to_vec()).unwrap_or_default(),
                };
                if self.send_to(holder, &msg) {
                    bump(&self.counters.batches);
                }
            }
        }
    }

    fn fetch(&mut self, req: FetchRequest) {
        if self.link_to(self.cm).is_none() {
            self.refresh_peers();
        }
        let Some(link) = self.link_to(self.cm) else {
            bump(&self.counters.unroutable);
            return;
        };
        let f = req.into_bus();
        let tx = self.done_tx.clone();
        let meta = SendMeta::at(self.tick());
        tokio::spawn(async move {
            let r = link.request(&f, meta, RPC_TIMEOUT).await.ok().map(Box::new);
            let _ = tx.send(Done::Fetch(Box::new(req), r)).await;
        });
    }

    fn done(&mut self, d: Done) {
        let now = Instant::now();
        match d {
            Done::Bind(session, r) => {
                let bound_player = match r {
                    BindResult::Bound { player, .. } => Some(player),
                    _ => None,
                };
                self.edge.on_session_bind(session, r, now);
                if let Some(player) = bound_player {
                    let pos = self.spec.map.placement(session);
                    self.voice.register_bound(player, SpaceId::BASE, pos);
                    self.presubscribe(session);
                }
            }
            Done::Fetch(req, Some(rec)) => {
                let ok = rec.body.entity == req.entity
                    && self.bus.peer_keys().get(self.cm).is_some_and(|k| {
                        vn_repl::authority::ed25519::verify(&k, &rec.body.digest(), &rec.signature)
                    });
                if !ok {
                    tracing::warn!(target: "security", r#type = "repl.resolve_fail", action = "drop", entity = req.entity.get(), "authority record failed verification");
                    return;
                }
                self.accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .cm(rec.body.digest(), rec.signature);
                self.edge.gateway_mut().on_authority_record(&rec, now);
                self.accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear_pending();
            }
            Done::Fetch(_, None) => {}
        }
    }

    fn inbound(&mut self, inb: Inbound) {
        let sender = inb.peer().node();
        // The bus checked the catalogue's sender roles (`Evict`: `auth` only); this is the role at our end too.
        let from_auth = inb.peer().has_role(vn_types::Role::Auth);
        let now = Instant::now();
        match inb.message {
            BusMessage::PartitionMapDelta(d) => self.on_map(&d, now),
            BusMessage::CellDelta(d) => {
                let keys = LinkKeys {
                    peers: self.bus.peer_keys(),
                    cm: self.cm,
                    leases: &self.leases,
                };
                let r = {
                    let mut acc = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
                    self.decoder.on_delta(&d, sender, &keys, &mut acc)
                };
                self.apply(r, now);
            }
            BusMessage::Resync(k) => {
                let keys = LinkKeys {
                    peers: self.bus.peer_keys(),
                    cm: self.cm,
                    leases: &self.leases,
                };
                let r = {
                    let mut acc = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
                    self.decoder.on_keyframe(&k, sender, &keys, &mut acc)
                };
                self.apply(r, now);
            }
            BusMessage::EntityIdBlockNotice(n) => {
                self.accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .block(n.block);
            }
            BusMessage::Correction(_)
            | BusMessage::OwnershipGrant(_)
            | BusMessage::OwnershipRevoke(_)
            | BusMessage::Kick(_) => self.cell_control(inb.header.lease, inb.message, now),
            BusMessage::ClientDelivery(d) => self.delivery(d),
            BusMessage::Evict(e) if from_auth => self.evict(&e, now),
            BusMessage::SessionRecord(_)
            | BusMessage::CertDenyList(_)
            | BusMessage::LayerTableDelta(_) => {}
            other => {
                bump(&self.counters.unmapped);
                tracing::trace!(ty = ?other.message_type(), "edge: inbound message not handled");
            }
        }
    }

    /// A Cell's session-control message for a client here (ADR-0003 §D8 ladder): the bus checked that the header's
    /// lease is the sender's current one (B7); the gateway checks the sender is the entity's verified holder.
    fn cell_control(
        &mut self,
        lease: Option<vn_types::CellLeaseToken>,
        m: BusMessage,
        now: Instant,
    ) {
        let Some(sender) = lease else {
            bump(&self.counters.unroutable);
            return;
        };
        let ctl = match m {
            BusMessage::Correction(c) => CellControl::Correction {
                session: c.session,
                entity: c.entity,
                ownership_epoch: c.ownership_epoch,
                owner_seq: c.owner_seq,
                kin: c.kin,
            },
            BusMessage::OwnershipGrant(g) => CellControl::OwnershipGrant {
                session: g.session,
                entity: g.entity,
                epoch: g.epoch,
            },
            BusMessage::OwnershipRevoke(r) => CellControl::OwnershipRevoke {
                session: r.session,
                entity: r.entity,
            },
            BusMessage::Kick(k) => CellControl::Kick {
                session: k.session,
                reason: k.reason.as_str().to_owned(),
            },
            _ => return,
        };
        if self.edge.gateway_mut().on_cell_control(sender, &ctl, now) {
            bump(&self.counters.cell_controls);
        }
    }

    fn apply(&mut self, r: Result<vn_gateway::mirror::CellDeltaIn, NeedResync>, now: Instant) {
        match r {
            Ok(d) => {
                bump(&self.counters.frames);
                self.edge.gateway_mut().on_cell_delta(&d, now);
                self.accepted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear_pending();
            }
            Err(need) => self.resync(need),
        }
    }

    fn on_map(&mut self, d: &vn_bus::msg::PartitionMapDelta, now: Instant) {
        let changes = match self.mirror.apply(d) {
            Ok(c) => c,
            Err(gap) => {
                tracing::warn!(?gap, "edge: partition-map gap");
                return;
            }
        };
        tracing::debug!(
            version = d.version,
            base = d.base_version,
            changes = changes.len(),
            "edge: partition map applied"
        );
        self.bus.lease_view_changed();
        let mut upsert = Vec::new();
        let mut remove = Vec::new();
        for c in changes {
            match c {
                MapChange::CellLease {
                    cell,
                    auth_space,
                    bounds,
                    holder,
                    lease_epoch,
                    continuity_epoch,
                    ..
                } => {
                    self.leases
                        .note(cell, lease_epoch, holder, continuity_epoch);
                    self.edge
                        .gateway_mut()
                        .set_cell_continuity(cell, continuity_epoch);
                    let (lo, hi) = (bounds.min(), bounds.max());
                    let space = if (auth_space.get() >> 32) == 0 {
                        SpaceId::BASE
                    } else {
                        SpaceId::new(auth_space.get()).unwrap_or(SpaceId::BASE)
                    };
                    if let Some(b) = Aabb2::new(lo.x, lo.y, hi.x, hi.y) {
                        upsert.push(CellInfo {
                            cell,
                            space,
                            auth_space,
                            bounds: b,
                            lease_epoch,
                            holder,
                        });
                    }
                }
                MapChange::CellRemoved { cell } => {
                    self.presubscribed.remove(&cell);
                    self.subs.remove(&cell);
                    self.decoder.forget(cell);
                    remove.push(cell);
                }
                MapChange::Partition { .. } => {}
            }
        }
        self.edge.gateway_mut().on_partition(
            &PartitionUpdate {
                version: d.version,
                upsert,
                remove,
            },
            now,
        );
        // Re-subscribe Cells whose holder changed or that had none.
        let mut wanted = self.edge.gateway().subscriptions();
        wanted.extend(self.presubscribed.keys().copied());
        for cell in wanted {
            let holder = self.holder(cell);
            if holder.is_some() && self.subs.get(&cell).copied() != holder {
                self.decoder.forget(cell);
                self.subscribe(cell);
            }
        }
    }
}

/// The player a dev-token session gets (`[INVENTED]`: dev worlds have no identity directory).
pub fn dev_player(session: SessionId) -> Option<PlayerId> {
    PlayerId::new(session.get()).ok()
}

#[cfg(test)]
mod token_mac_tests {
    use super::*;

    /// A client's connection request for a loopback dev token of `session` sealed with `key`, and the token's MAC.
    fn request(
        key: [u8; 32],
        session: u64,
    ) -> ([u8; vn_proto::netcode::CONNECTION_REQUEST_BYTES], [u8; 16]) {
        let mint = vn_net::DevTokenMint::new(Key::from_bytes(key), vn_types::WorldId::new(7));
        let addr: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let unix = unix_secs();
        let token = mint
            .mint(
                SessionId::new(session).unwrap(),
                &[addr],
                unix,
                &mut rand::rng(),
            )
            .unwrap();
        let t = vn_proto::netcode::ConnectToken::decode(&token).unwrap();
        let req = vn_proto::netcode::write_connection_request(
            t.protocol_id,
            t.expire_timestamp,
            &t.nonce,
            &t.encrypted_private,
            &[1; 8],
        );
        // The AEAD tag closes the sealed private part.
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&t.encrypted_private[t.encrypted_private.len() - 16..]);
        (req, mac)
    }

    #[test]
    fn the_mac_is_recovered_only_for_the_session_its_token_names() {
        let key: [u8; 32] = rand::random();
        let keys = vec![Key::from_bytes(key)];
        let (req, mac) = request(key, 9);
        let from: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let mut m = TokenMacs::default();
        m.note(from, &req);
        assert_eq!(m.mac(from, SessionId::new(9).unwrap(), &keys), Some(mac));
        // Taken once.
        assert_eq!(m.mac(from, SessionId::new(9).unwrap(), &keys), None);
        // Another session's bind never gets this token's MAC.
        m.note(from, &req);
        assert_eq!(m.mac(from, SessionId::new(10).unwrap(), &keys), None);
        // A key the gateway does not hold opens nothing; garbage and other packets are not kept.
        m.note(from, &req);
        assert_eq!(
            m.mac(
                from,
                SessionId::new(9).unwrap(),
                &[Key::from_bytes(rand::random())]
            ),
            None
        );
        m.note(from, &req[..100]);
        let mut wrong_prefix = req;
        wrong_prefix[0] = 1;
        m.note(from, &wrong_prefix);
        assert!(m.by_addr.is_empty());
    }

    /// True if a connection request sealed under `sealing` opens with the accept set `set` (the transport and the MAC
    /// recovery open with the same key list, `vn_net::crypto::open_private_token`).
    fn opens(set: &[[u8; 32]], sealing: [u8; 32], session: u64) -> bool {
        let keys: Vec<Key> = set.iter().map(|k| Key::from_bytes(*k)).collect();
        let (req, mac) = request(sealing, session);
        let from: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let mut m = TokenMacs::default();
        m.note(from, &req);
        m.mac(from, SessionId::new(session).unwrap(), &keys) == Some(mac)
    }

    /// W6code-9 regression: a whole connect-token rotation (prepare 60 s ahead, activation after 24 h, 5 min overlap,
    /// destruction) as `auth`'s ring runs it. At every step the accept set the edge takes from `auth` (at start or on
    /// a `TokenKeys` update) opens tokens under the key that seals now; during the overlap also tokens under the
    /// previous key; after it, never again. The edge used to take `keys.last()`: the prepared key during the lead and
    /// the previous key during the overlap, so new `/join` tokens were refused after 24 h.
    #[test]
    fn the_accept_set_follows_a_rotation_and_always_opens_the_sealing_key() {
        use vn_auth::keys::{ConnectToken, KeyRing, RotationPolicy};
        let p = RotationPolicy::CONNECT_TOKEN;
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap();
        let t0 = vn_types::UnixMillis::new(1_800_000_000_000);
        let mut ring = KeyRing::<ConnectToken>::new(p, t0).unwrap();
        let own = [3u8; 32];
        let from_auth = |ring: &KeyRing<ConnectToken>| -> Vec<[u8; 32]> {
            ring.export_accept_set()
                .into_iter()
                .map(|(_, k)| *k)
                .collect()
        };
        let sealing = |ring: &KeyRing<ConnectToken>| -> [u8; 32] { *ring.current().export() };
        let first = sealing(&ring);
        let set = accept_set(Some(own), &from_auth(&ring));
        assert!(opens(&set, first, 1) && opens(&set, own, 2));
        // The lead: the next key is prepared and distributed; the first key still seals.
        let lead = t0.saturating_add(p.period - p.lead + Duration::from_secs(1));
        assert!(!ring.rotate_if_due(lead).unwrap().is_empty());
        let set = accept_set(Some(own), &from_auth(&ring));
        assert_eq!(set.len(), 3, "own, current, prepared");
        assert!(
            opens(&set, sealing(&ring), 3),
            "the sealing key opens during the lead"
        );
        // Activation: the prepared key seals; the first key opens for the overlap.
        let active = t0.saturating_add(p.period + Duration::from_secs(1));
        assert!(!ring.rotate_if_due(active).unwrap().is_empty());
        let second = sealing(&ring);
        assert_ne!(second, first);
        let set = accept_set(Some(own), &from_auth(&ring));
        assert!(
            opens(&set, second, 4),
            "the new sealing key opens during the overlap"
        );
        assert!(
            opens(&set, first, 5),
            "tokens sealed before the activation open during the overlap"
        );
        assert!(opens(&set, own, 6));
        // After the overlap the first key is destroyed: its tokens no longer open, the second key's do.
        let after = active.saturating_add(p.overlap + Duration::from_secs(1));
        assert!(!ring.rotate_if_due(after).unwrap().is_empty());
        let set = accept_set(Some(own), &from_auth(&ring));
        assert!(opens(&set, second, 7));
        assert!(!opens(&set, first, 8), "a destroyed key opens nothing");
        // The next day's lead and activation again, with a full set (own + current + prepared + previous ≤ 4).
        let lead2 = active.saturating_add(p.period - p.lead + Duration::from_secs(1));
        ring.rotate_if_due(lead2).unwrap();
        let act2 = active.saturating_add(p.period + Duration::from_secs(1));
        ring.rotate_if_due(act2).unwrap();
        let set = accept_set(Some(own), &from_auth(&ring));
        assert!(set.len() <= vn_net::MAX_CONNECT_TOKEN_KEYS);
        assert!(opens(&set, sealing(&ring), 9) && opens(&set, second, 10));
        assert_eq!(ms(p.lead), 60_000, "the schedule this test walks");
    }

    #[test]
    fn remembered_requests_are_bounded_oldest_out() {
        let key: [u8; 32] = rand::random();
        let (req, mac) = request(key, 3);
        let mut m = TokenMacs::default();
        let first: SocketAddr = "127.0.0.1:1".parse().unwrap();
        m.note(first, &req);
        for p in 0..MAX_CONN_REQUESTS {
            let a = SocketAddr::from(([127, 0, 1, (p % 250) as u8], 2 + (p / 250) as u16));
            m.note(a, &req);
        }
        assert_eq!(m.by_addr.len(), MAX_CONN_REQUESTS);
        assert_eq!(m.order.len(), MAX_CONN_REQUESTS);
        assert_eq!(
            m.mac(first, SessionId::new(3).unwrap(), &[Key::from_bytes(key)]),
            None,
            "the oldest was evicted"
        );
        let last = SocketAddr::from((
            [127, 0, 1, ((MAX_CONN_REQUESTS - 1) % 250) as u8],
            2 + ((MAX_CONN_REQUESTS - 1) / 250) as u16,
        ));
        assert_eq!(
            m.mac(last, SessionId::new(3).unwrap(), &[Key::from_bytes(key)]),
            Some(mac)
        );
    }
}

#[cfg(test)]
mod horizon_tests {
    use super::*;

    /// ADR-0012 D5 (H1a follow-up): the edge learns the horizon by heartbeat and never stamps a tick at or beyond it;
    /// a lower or "none" answer never lowers what it learned.
    #[test]
    fn the_edge_never_stamps_a_tick_at_or_beyond_the_learned_horizon() {
        let h = AtomicU64::new(0);
        assert_eq!(
            clamp_below_horizon(Tick::new(500), h.load(Ordering::Relaxed)),
            Tick::new(500)
        );
        observe_horizon(&h, Tick::new(300));
        assert_eq!(
            clamp_below_horizon(Tick::new(500), h.load(Ordering::Relaxed)),
            Tick::new(299)
        );
        assert_eq!(
            clamp_below_horizon(Tick::new(298), h.load(Ordering::Relaxed)),
            Tick::new(298)
        );
        observe_horizon(&h, Tick::new(200));
        observe_horizon(&h, Tick::MAX);
        observe_horizon(&h, Tick::ZERO);
        assert_eq!(
            clamp_below_horizon(Tick::new(500), h.load(Ordering::Relaxed)),
            Tick::new(299)
        );
        observe_horizon(&h, Tick::new(1000));
        assert_eq!(
            clamp_below_horizon(Tick::new(500), h.load(Ordering::Relaxed)),
            Tick::new(500)
        );
    }
}

#[cfg(test)]
mod security_trace_tests {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt as _;
    use vn_gateway::security::{AggregatedEvent, SecurityAction, SecurityEvent, Severity};
    use vn_seclog::{SecLog, SecLogConfig, SecLogLayer, Sink, SystemClock};

    use super::*;

    /// The security records `f` produces through the seclog bridge (what the edge child's security log receives).
    fn records(f: impl FnOnce()) -> Vec<serde_json::Value> {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let (log, _t) = SecLog::open(
            SecLogConfig::new(5, "edge-0", "gateway"),
            Sink::Memory(lines.clone()),
            Arc::new(SystemClock),
        )
        .unwrap();
        let sub = tracing_subscriber::registry().with(SecLogLayer::new(log.clone()));
        tracing::subscriber::with_default(sub, f);
        log.flush();
        lines
            .lock()
            .unwrap()
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// G5 finding (wave 7): the edge traced vn-net transport events and closed gateway windows on target `security`
    /// without a type; the bridge refuses such events (`log.dropped` `unknown_type`), so every `net.*` event of the
    /// edge and every gateway aggregate was lost. Each now reaches the log with its catalogue type, action and rule.
    #[test]
    fn transport_events_and_gateway_windows_reach_the_security_log_with_their_type() {
        use vn_net::SecurityKind as K;
        let addr: SocketAddr = "192.0.2.7:4000".parse().unwrap();
        let kinds = [
            K::HandshakeReject,
            K::RebindReject,
            K::RebindSupersede,
            K::PathPromoteFail,
            K::CapExceeded,
            K::DecodeError,
        ];
        let window = AggregatedEvent {
            event: SecurityEvent::new(
                "val.idl_reject",
                Severity::Low,
                SecurityAction::Reject,
                "ADR-0006.8",
            )
            .session(SessionId::new(17).unwrap()),
            count: 5,
            window: Duration::from_secs(10),
        };
        let single = AggregatedEvent {
            count: 1,
            ..window.clone()
        };
        let recs = records(|| {
            for (i, k) in kinds.iter().enumerate() {
                trace_net_event(&vn_net::SecurityEvent {
                    kind: *k,
                    session: Some(40 + i as u64),
                    addr,
                    detail: "test",
                    count: 1,
                    window_ms: 0,
                });
            }
            trace_gateway_window(&window);
            trace_gateway_window(&single);
        });
        assert!(
            !recs
                .iter()
                .any(|r| r["type"] == "log.dropped" || r["type"].as_str().is_none_or(str::is_empty)),
            "an event was refused by the bridge: {recs:#?}"
        );
        for (i, k) in kinds.iter().enumerate() {
            let r = recs
                .iter()
                .find(|r| r["type"] == k.name())
                .unwrap_or_else(|| panic!("{} missing: {recs:#?}", k.name()));
            assert_eq!(r["subject"]["session"], 40 + i as u64, "{r}");
            assert_eq!(r["src"]["addr"], "192.0.2.7:4000", "{r}");
            assert_eq!(r["action"], net_action(*k), "{r}");
            assert_eq!(
                r["rule"].as_str(),
                Some(net_rule(*k)),
                "every net event carries its specific rule (W8secu-5): {r}"
            );
            assert_ne!(
                r["rule"].as_str(),
                Some("unspecified"),
                "W8secu-5: rule must not be unspecified: {r}"
            );
        }
        assert_eq!(
            recs.iter()
                .find(|r| r["type"] == "net.cap_exceeded")
                .unwrap()["rule"],
            "§5.11"
        );
        // The window of five is recorded once with its type; the window of one is not repeated (its first
        // occurrence was traced by the gateway when it happened).
        let w: Vec<_> = recs
            .iter()
            .filter(|r| r["type"] == "val.idl_reject")
            .collect();
        assert_eq!(w.len(), 1, "{recs:#?}");
        assert_eq!(w[0]["rule"], "ADR-0006.8");
        assert_eq!(w[0]["action"], "reject");
        assert_eq!(w[0]["subject"]["session"], 17);
    }
}
