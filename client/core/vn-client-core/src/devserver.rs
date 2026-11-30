// SPDX-License-Identifier: MIT OR Apache-2.0
//! **Test double** of the server side (feature `dev-server`), on the real `vn-net` server endpoint.
//!
//! Not a server crate and not the framework's server: it stands in for `vn-server`'s relay → gateway → cell path
//! only so the client core, `vn-mock-client`, `vn-bot` and tests can run end to end until `vn-server run` serves
//! clients (wave-2 hand-off; the vn-server integrator deletes it). The transport is real: netcode 1.03 handshake
//! with connect tokens, ChaCha20-Poly1305, VNP channels, route tickets ([`vn_net::Server`]). What runs above it is
//! the minimum the client contract needs:
//! - `Hello` → `Welcome{route ticket, profile dev}` → `Spawn` (own avatar flagged SELF|OWNED, then NPCs and other
//!   avatars) and `OwnershipGrant` on CONTROL, all from `vn_proto::{control, replctl}`;
//! - a few deterministic server-driven NPCs; 20 Hz SNAPSHOT chunks of absolute `vn-repl` kinematic records
//!   (no deltas: `baseline_age = 0`, like the gateway's M1 encoder);
//! - OWNER records validated with the ADR-0003 §D8 single-update bound (`≤ 2·v_max·Δt + 0.5 m`) and path budget
//!   (`v_max × 1.1 + 1 m` per second), else a `Correction`;
//! - TIMESYNC every 250 ms (vn-net arms path liveness with it); a fresh `RouteTicket` after each path promotion.
//!
//! No interest management: each client sees every NPC and at most [`DevServerConfig::max_visible_avatars`] other
//! avatars (the gateway's K = 128 selection is not reproduced) [INVENTED].
//! TODO(M1-integration): delete once `vn-server run` serves `vn-mock-client` and `vn-bot` over vn-net.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::SeedableRng;
use rand::rngs::StdRng;
use vn_net::limit::BucketConfig;
use vn_net::{
    ClientId, DevTokenMint, Key, RouteConfig, Server, ServerConfig, ServerEvent, Transmit,
};
use vn_proto::channel::ChannelId;
use vn_proto::control as pc;
use vn_proto::netcode::CONNECT_TOKEN_BYTES;
use vn_proto::replctl as rc;
use vn_proto::vnp::{Chunk, SnapshotChunk, chunk_type};
use vn_proto::{PROTOCOL_ID, PROTOCOL_MINOR};
use vn_repl::schema::KinematicQuant;
use vn_types::{BoundedBytes, ClientSlot, SessionId, Vec3, WireEntityId, WorldId};

use crate::interp::TICK_HZ;
use crate::math::{Quat, Transform, length, sub};
use crate::msgs::{self, SnapshotInput};
use crate::net::RECV_BUF;
use crate::reconcile::seq_newer;
use crate::scriptwire::{self, ResourceList, ScriptEvent};

/// Snapshot interval (20 Hz).
pub const SNAPSHOT_INTERVAL_US: u64 = 50_000;
/// TIMESYNC interval (vn-net stalls a path that echoes nothing for 2 s; §D5 asks for ≥ 2/s).
pub const TIMESYNC_INTERVAL_US: u64 = 250_000;
/// Archetype model id of avatars [INVENTED].
pub const AVATAR_MODEL: u64 = 1;
/// The double's world id [INVENTED].
pub const DEV_WORLD_ID: u64 = 0x5645_4445_5600; // "\0VEDEV"

/// Configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct DevServerConfig {
    /// Server-driven NPCs.
    pub npcs: u32,
    /// Movement bound for owner updates (m/s) [INVENTED dev value].
    pub v_max: f32,
    /// Base spawn point for avatars.
    pub spawn: Vec3,
    /// Owner-update rate announced in Welcome.
    pub up_hz: u8,
    /// Most sessions (vn-net slots).
    pub max_sessions: u32,
    /// Most other avatars in each client's view.
    pub max_visible_avatars: usize,
    /// Connect-token key (give the same key to the mint).
    pub token_key: [u8; 32],
    /// Route-ticket key.
    pub route_key: [u8; 32],
    /// Wall clock (unix seconds) at start; tokens must be minted after it (netcode restart rule).
    pub start_unix: u64,
    /// Seed of vn-net's RNG and of minted tokens; `None` seeds from the OS.
    pub rng_seed: Option<u64>,
    /// Avatar spawn points: session `k` starts at `spawn_points[(k − 1) mod len]` (bots pass their agents' start
    /// positions); empty = a 2 m grid around `spawn`.
    pub spawn_points: Vec<Vec3>,
    /// Client scripting the double serves (none by default).
    pub scripts: DevScripts,
}

/// Client scripting served by the double ([`crate::scriptwire`]'s provisional `[INVENTED]` messages).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DevScripts {
    /// Sent on CONTROL to every session right after its `Welcome` and initial spawns.
    pub list: Option<ResourceList>,
    /// Server script events sent on EVENTS to every session right after the list (the client holds them until
    /// their resource runs).
    pub greet: Vec<ScriptEvent>,
}

/// Most script events queued in either direction of a [`ScriptMailbox`] [INVENTED].
pub const MAILBOX_CAP: usize = 4096;

#[derive(Debug, Default)]
struct Mailbox {
    to_clients: VecDeque<(u64, ScriptEvent)>,
    from_clients: VecDeque<(u64, ScriptEvent)>,
}

/// Script events between test code and the double's sessions, shared with the serving thread
/// ([`DevServer::script_mailbox`], [`UdpDevServer::script_mailbox`]).
#[derive(Debug, Clone, Default)]
pub struct ScriptMailbox {
    inner: Arc<Mutex<Mailbox>>,
}

impl ScriptMailbox {
    /// Queue a server → client event for `session` (sent at the next advance); `false` when the queue is full.
    pub fn send(&self, session: u64, ev: ScriptEvent) -> bool {
        match self.inner.lock() {
            Ok(mut m) if m.to_clients.len() < MAILBOX_CAP => {
                m.to_clients.push_back((session, ev));
                true
            }
            _ => false,
        }
    }

    /// Client → server events received so far, `(session, event)`, oldest first.
    pub fn take_received(&self) -> Vec<(u64, ScriptEvent)> {
        self.inner
            .lock()
            .map(|mut m| m.from_clients.drain(..).collect())
            .unwrap_or_default()
    }

    fn take_outgoing(&self) -> Vec<(u64, ScriptEvent)> {
        self.inner
            .lock()
            .map(|mut m| m.to_clients.drain(..).collect())
            .unwrap_or_default()
    }

    fn received(&self, session: u64, ev: ScriptEvent) -> bool {
        match self.inner.lock() {
            Ok(mut m) if m.from_clients.len() < MAILBOX_CAP => {
                m.from_clients.push_back((session, ev));
                true
            }
            _ => false,
        }
    }
}

impl Default for DevServerConfig {
    fn default() -> Self {
        Self {
            npcs: 4,
            v_max: 12.0,
            spawn: Vec3::ZERO,
            up_hz: 20,
            max_sessions: 64,
            max_visible_avatars: 64,
            token_key: [0x11; 32],
            route_key: [0x22; 32],
            start_unix: 1_000_000,
            rng_seed: Some(7),
            spawn_points: Vec::new(),
            scripts: DevScripts::default(),
        }
    }
}

/// Counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevServerStats {
    /// Sessions that completed Hello → Welcome.
    pub sessions_opened: u64,
    /// Sessions closed.
    pub sessions_closed: u64,
    /// Owner updates accepted.
    pub owner_accepted: u64,
    /// Owner updates rejected (a Correction was sent).
    pub owner_rejected: u64,
    /// Messages, chunks or records refused.
    pub decode_errors: u64,
    /// SNAPSHOT chunks sent.
    pub snapshots: u64,
    /// Snapshot records sent.
    pub records: u64,
    /// Sends vn-net refused (budget, queue).
    pub send_refused: u64,
    /// Path promotions (REBIND) seen.
    pub promotions: u64,
    /// Datagrams the UDP socket refused ([`UdpDevServer`]: send buffer still full after the retries).
    pub udp_send_dropped: u64,
    /// UDP sends that hit a full send buffer and were retried ([`UdpDevServer`]).
    pub udp_send_retries: u64,
    /// Datagrams dropped because the receive queue was full ([`UdpDevServer`]).
    pub udp_rx_queue_dropped: u64,
    /// Resource lists sent.
    pub resource_lists: u64,
    /// Server → client script events sent.
    pub script_events_out: u64,
    /// Client → server script events received.
    pub script_events_in: u64,
}

#[derive(Debug, Clone)]
struct Session {
    session: u64,
    welcomed: bool,
    avatar: WireEntityId,
    epoch: u16,
    transform: Transform,
    owner_seen: bool,
    last_owner_us: u64,
    last_seq: Option<u16>,
    /// Accepted moves in the last second (time, metres): the ADR-0003 §D8 path budget.
    path: VecDeque<(u64, f32)>,
    /// This client's view: entity → slot.
    view: BTreeMap<WireEntityId, ClientSlot>,
    next_slot: u16,
    free: Vec<ClientSlot>,
    last_client_time: u32,
    last_timesync_us: Option<u64>,
}

impl Session {
    fn alloc_slot(&mut self, id: WireEntityId) -> Option<ClientSlot> {
        if let Some(s) = self.view.get(&id) {
            return Some(*s);
        }
        let slot = match self.free.pop() {
            Some(s) => s.next_generation(),
            None => {
                let s = ClientSlot::new(self.next_slot, 0).ok()?;
                self.next_slot = self.next_slot.saturating_add(1);
                s
            }
        };
        self.view.insert(id, slot);
        Some(slot)
    }

    fn release(&mut self, id: WireEntityId) -> Option<ClientSlot> {
        let s = self.view.remove(&id)?;
        self.free.push(s);
        Some(s)
    }
}

#[derive(Debug, Clone)]
struct Npc {
    id: WireEntityId,
    kind: u8,
    model: u64,
    centre: Vec3,
    radius: f32,
    omega: f32,
    phase: f32,
}

impl Npc {
    fn transform(&self, tick: u32) -> Transform {
        self.transform_at_secs(tick as f32 / TICK_HZ as f32)
    }

    fn transform_at_secs(&self, t: f32) -> Transform {
        let th = self.phase + self.omega * t;
        let (s, c) = th.sin_cos();
        Transform {
            position: Vec3::new(
                self.centre.x + self.radius * c,
                self.centre.y + self.radius * s,
                self.centre.z,
            ),
            rotation: if self.radius > 0.0 {
                msgs::quat_of_yaw(th + core::f32::consts::FRAC_PI_2)
            } else {
                Quat::IDENTITY
            },
            velocity: Vec3::new(
                -self.radius * self.omega * s,
                self.radius * self.omega * c,
                0.0,
            ),
        }
    }
}

/// The double: a sans-IO state machine over [`vn_net::Server`]. The caller feeds datagrams and a virtual clock
/// (µs) and sends what [`DevServer::poll_transmit`] returns.
pub struct DevServer {
    cfg: DevServerConfig,
    net: Server,
    addr: SocketAddr,
    mint: DevTokenMint,
    mint_rng: StdRng,
    quant: KinematicQuant,
    epoch: Option<(Instant, u64)>,
    start_us: Option<u64>,
    tick: u32,
    next_wire: u64,
    next_session: u64,
    sessions: BTreeMap<ClientId, Session>,
    by_session: BTreeMap<u64, ClientId>,
    npcs: Vec<Npc>,
    last_snapshot_us: Option<u64>,
    mailbox: ScriptMailbox,
    stats: DevServerStats,
}

impl core::fmt::Debug for DevServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevServer")
            .field("addr", &self.addr)
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

/// The double could not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevServerError(pub String);

impl core::fmt::Display for DevServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "dev server: {}", self.0)
    }
}

impl std::error::Error for DevServerError {}

fn seed32(s: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, chunk) in seed.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(
            &s.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(i as u64)
                .to_le_bytes(),
        );
    }
    seed
}

/// The vn-net server configuration the double uses (shared with [`UdpDevServer`]).
fn net_config(cfg: &DevServerConfig, addr: SocketAddr) -> ServerConfig {
    let mut n = ServerConfig::new(
        PROTOCOL_ID,
        vec![Key::from_bytes(cfg.token_key)],
        vec![addr],
    );
    n.max_clients = cfg.max_sessions.max(1);
    n.history_capacity = 65_536.max(
        usize::try_from(cfg.max_sessions)
            .unwrap_or(0)
            .saturating_mul(8),
    );
    // A load-test fixture: thousands of bots from a few loopback addresses must not trip the per-IP request
    // bucket (4/s, burst 16, §D10) the real gateway keeps [INVENTED dev value].
    n.request_rate = BucketConfig::new(1_000_000, 1_000_000);
    n.route = Some(RouteConfig {
        key: Key::from_bytes(cfg.route_key),
        world_id: DEV_WORLD_ID,
        gateway_id: 1,
        ticket_lifetime_secs: 3600,
    });
    n.rng_seed = cfg.rng_seed.map(seed32);
    n
}

impl DevServer {
    /// A server answering on `addr` (the address tokens list), started at virtual time `now_us`.
    pub fn new(
        cfg: DevServerConfig,
        addr: SocketAddr,
        now_us: u64,
    ) -> Result<DevServer, DevServerError> {
        let t0 = Instant::now();
        let net = Server::new(net_config(&cfg, addr), t0, cfg.start_unix)
            .map_err(|e| DevServerError(e.to_string()))?;
        let quant = msgs::default_quant().map_err(|e| DevServerError(e.to_string()))?;
        let mint = DevTokenMint::new(Key::from_bytes(cfg.token_key), WorldId::new(DEV_WORLD_ID));
        let mint_rng = match cfg.rng_seed {
            Some(s) => StdRng::seed_from_u64(s ^ 0x6D69_6E74),
            None => rand::make_rng::<StdRng>(),
        };
        let mut s = DevServer {
            net,
            addr,
            mint,
            mint_rng,
            quant,
            epoch: Some((t0, now_us)),
            start_us: None,
            tick: 0,
            next_wire: 1000,
            next_session: 1,
            sessions: BTreeMap::new(),
            by_session: BTreeMap::new(),
            npcs: Vec::new(),
            last_snapshot_us: None,
            mailbox: ScriptMailbox::default(),
            stats: DevServerStats::default(),
            cfg,
        };
        for i in 0..s.cfg.npcs.min(256) {
            let Some(id) = s.alloc_wire() else { break };
            let f = i as f32;
            let kind = (i % 3) as u8 + 1;
            let (radius, speed) = match kind {
                1 => (6.0 + f, 2.0),
                2 => (25.0 + 2.0 * f, 12.0),
                _ => (0.0, 0.0),
            };
            s.npcs.push(Npc {
                id,
                kind,
                model: 100 + u64::from(kind),
                centre: Vec3::new(
                    s.cfg.spawn.x + 20.0 * f - 30.0,
                    s.cfg.spawn.y + 40.0,
                    s.cfg.spawn.z,
                ),
                radius,
                omega: if radius > 0.0 { speed / radius } else { 0.0 },
                phase: f * 0.7,
            });
        }
        Ok(s)
    }

    fn alloc_wire(&mut self) -> Option<WireEntityId> {
        let id = WireEntityId::new(self.next_wire).ok()?;
        self.next_wire = self.next_wire.saturating_add(1);
        Some(id)
    }

    fn instant(&mut self, now_us: u64) -> Instant {
        let (base, base_us) = *self.epoch.get_or_insert_with(|| (Instant::now(), now_us));
        base.checked_add(Duration::from_micros(now_us.saturating_sub(base_us)))
            .unwrap_or(base)
    }

    fn unix_at(&self, now_us: u64) -> u64 {
        let base_us = self.epoch.map_or(now_us, |(_, b)| b);
        self.cfg
            .start_unix
            .saturating_add(now_us.saturating_sub(base_us) / 1_000_000)
    }

    /// The address tokens list.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Mints a connect token for a new session at virtual time `now_us`: `(token, session id)`. The token lists
    /// this server's address, which must be loopback (`vn_net::DevTokenMint`).
    pub fn mint_token(
        &mut self,
        now_us: u64,
    ) -> Result<([u8; CONNECT_TOKEN_BYTES], u64), DevServerError> {
        let session = self.next_session;
        let id = SessionId::new(session).map_err(|e| DevServerError(e.to_string()))?;
        self.next_session = self.next_session.saturating_add(1);
        // netcode 1.03 restart rule: expiry − lifetime must be after the start second.
        let create = self
            .unix_at(now_us)
            .max(self.cfg.start_unix.saturating_add(1));
        let t = self
            .mint
            .mint(id, &[self.addr], create, &mut self.mint_rng)
            .map_err(|e| DevServerError(e.to_string()))?;
        Ok((t, session))
    }

    /// Counters.
    pub fn stats(&self) -> DevServerStats {
        self.stats
    }

    /// vn-net's counters.
    pub fn net_stats(&self) -> vn_net::ServerStats {
        self.net.stats()
    }

    /// Sessions that completed Welcome.
    pub fn session_count(&self) -> usize {
        self.sessions.values().filter(|s| s.welcomed).count()
    }

    /// Current tick.
    pub fn tick(&self) -> u32 {
        self.tick
    }

    /// Last accepted avatar transform of `session`.
    pub fn avatar_transform(&self, session: u64) -> Option<Transform> {
        let c = self.by_session.get(&session)?;
        self.sessions.get(c).map(|s| s.transform)
    }

    /// Wire id of the avatar of `session`.
    pub fn avatar_id(&self, session: u64) -> Option<WireEntityId> {
        let c = self.by_session.get(&session)?;
        self.sessions.get(c).map(|s| s.avatar)
    }

    /// Wire ids of the server-driven NPCs.
    pub fn npc_ids(&self) -> Vec<WireEntityId> {
        self.npcs.iter().map(|n| n.id).collect()
    }

    /// Ground truth of NPC `id` at server time `t_us` (tests compare interpolation against it).
    pub fn npc_transform_at_us(&self, id: WireEntityId, t_us: i64) -> Option<Transform> {
        self.npcs
            .iter()
            .find(|n| n.id == id)
            .map(|n| n.transform_at_secs((t_us as f64 / 1.0e6) as f32))
    }

    /// Disconnects `session` (netcode disconnect packets).
    pub fn kick(&mut self, session: u64) -> bool {
        match self.by_session.get(&session).copied() {
            Some(c) => {
                self.net.disconnect(c);
                true
            }
            None => false,
        }
    }

    fn sync_tick(&mut self, now_us: u64) {
        let start = *self.start_us.get_or_insert(now_us);
        let ticks = now_us.saturating_sub(start).saturating_mul(TICK_HZ as u64) / 1_000_000;
        self.tick = u32::try_from(ticks.saturating_add(1)).unwrap_or(u32::MAX);
    }

    /// Next datagram to send.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.net.poll_transmit()
    }

    /// Handles one datagram from `from` at virtual time `now_us`.
    pub fn handle_datagram(&mut self, now_us: u64, from: SocketAddr, data: &[u8]) {
        let inst = self.instant(now_us);
        self.net.handle_datagram(inst, from, data);
    }

    /// The script mailbox: queue server → client events, read client → server events.
    pub fn script_mailbox(&self) -> ScriptMailbox {
        self.mailbox.clone()
    }

    fn send_script_event(&mut self, client: ClientId, ev: &ScriptEvent) {
        let ok = ev
            .seal_s2c()
            .ok()
            .is_some_and(|b| self.net.send(client, ChannelId::Events, &b).is_ok());
        if ok {
            self.stats.script_events_out = self.stats.script_events_out.saturating_add(1);
        } else {
            self.stats.send_refused = self.stats.send_refused.saturating_add(1);
        }
    }

    fn on_script_event(&mut self, client: ClientId, data: &[u8]) {
        let Some(session) = self
            .sessions
            .get(&client)
            .filter(|s| s.welcomed)
            .map(|s| s.session)
        else {
            self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
            return;
        };
        match scriptwire::decode_script_event(data, vn_proto::channel::MAX_CLIENT_RELIABLE_MESSAGE)
        {
            Ok(ev) => {
                self.stats.script_events_in = self.stats.script_events_in.saturating_add(1);
                let _ = self.mailbox.received(session, ev);
            }
            Err(_) => self.stats.decode_errors = self.stats.decode_errors.saturating_add(1),
        }
    }

    /// Advance to `now_us`: application events, snapshots at 20 Hz, TIMESYNC, then vn-net timers and packets.
    pub fn advance(&mut self, now_us: u64) {
        self.sync_tick(now_us);
        let inst = self.instant(now_us);
        self.events(now_us, inst);
        for (session, ev) in self.mailbox.take_outgoing() {
            match self.by_session.get(&session).copied() {
                Some(client) if self.sessions.get(&client).is_some_and(|s| s.welcomed) => {
                    self.send_script_event(client, &ev);
                }
                _ => self.stats.send_refused = self.stats.send_refused.saturating_add(1),
            }
        }
        self.timesync(now_us, inst);
        if self
            .last_snapshot_us
            .is_none_or(|t| now_us.saturating_sub(t) >= SNAPSHOT_INTERVAL_US)
        {
            self.last_snapshot_us = Some(now_us);
            self.snapshots();
        }
        self.net.update(inst);
        self.events(now_us, inst);
    }

    fn events(&mut self, now_us: u64, inst: Instant) {
        for _ in 0..65_536 {
            let Some(ev) = self.net.poll_event() else {
                return;
            };
            match ev {
                ServerEvent::Connected {
                    client, session, ..
                } => {
                    let Some(avatar) = self.alloc_wire() else {
                        self.net.disconnect(client);
                        continue;
                    };
                    let k = usize::try_from(session.saturating_sub(1)).unwrap_or(0);
                    let spawn = match self.cfg.spawn_points.len() {
                        0 => {
                            let idx = (k % 2500) as f32;
                            Transform::at(Vec3::new(
                                self.cfg.spawn.x + 2.0 * (idx % 50.0),
                                self.cfg.spawn.y + 2.0 * (idx / 50.0).floor(),
                                self.cfg.spawn.z,
                            ))
                        }
                        n => Transform::at(
                            self.cfg
                                .spawn_points
                                .get(k % n)
                                .copied()
                                .unwrap_or(self.cfg.spawn),
                        ),
                    };
                    self.by_session.insert(session, client);
                    self.sessions.insert(
                        client,
                        Session {
                            session,
                            welcomed: false,
                            avatar,
                            epoch: 1,
                            transform: spawn,
                            owner_seen: false,
                            last_owner_us: now_us,
                            last_seq: None,
                            path: VecDeque::new(),
                            view: BTreeMap::new(),
                            next_slot: 0,
                            free: Vec::new(),
                            last_client_time: 0,
                            last_timesync_us: None,
                        },
                    );
                }
                ServerEvent::Message {
                    client,
                    channel: ChannelId::Control,
                    data,
                } => self.on_control(client, &data, inst),
                ServerEvent::Message {
                    client,
                    channel: ChannelId::Events,
                    data,
                } => self.on_script_event(client, &data),
                ServerEvent::Message { .. } => {}
                ServerEvent::Chunk {
                    client,
                    chunk_type: chunk_type::OWNER,
                    body,
                } => self.on_owner(client, &body, now_us),
                ServerEvent::Chunk {
                    client,
                    chunk_type: chunk_type::TIMESYNC,
                    body,
                } => match msgs::parse_timesync_c2s(&body) {
                    Ok(ts) => {
                        if let Some(s) = self.sessions.get_mut(&client) {
                            s.last_client_time = ts.client_time_us;
                        }
                    }
                    Err(_) => self.stats.decode_errors = self.stats.decode_errors.saturating_add(1),
                },
                ServerEvent::Chunk { .. } => {}
                ServerEvent::PathPromoted { client, .. } => {
                    self.stats.promotions = self.stats.promotions.saturating_add(1);
                    if let Some(ticket) = self.net.route_ticket(inst, client) {
                        self.send_control(client, &pc::RouteTicketMsg { ticket });
                    }
                }
                ServerEvent::Disconnected { client, .. } => self.close(client),
                ServerEvent::Delivered { .. }
                | ServerEvent::Lost { .. }
                | ServerEvent::PathStalled { .. }
                | ServerEvent::Security(_) => {}
            }
        }
    }

    fn send_control<T: vn_types::codec::Versioned>(&mut self, client: ClientId, msg: &T) {
        let ok = msgs::seal(msg)
            .ok()
            .is_some_and(|b| self.net.send(client, ChannelId::Control, &b).is_ok());
        if !ok {
            self.stats.send_refused = self.stats.send_refused.saturating_add(1);
        }
    }

    fn on_control(&mut self, client: ClientId, data: &[u8], inst: Instant) {
        let welcomed = self.sessions.get(&client).is_some_and(|s| s.welcomed);
        if welcomed || msgs::decode_hello(data).is_err() {
            // Only Hello is expected from a client on CONTROL in M1.
            self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
            return;
        }
        self.net.mark_bound(client);
        let ticket = self.net.route_ticket(inst, client).unwrap_or([0; 74]);
        let welcome = pc::Welcome {
            proto_minor: PROTOCOL_MINOR,
            features: 0,
            tick: self.tick,
            down_bps_div16: 2048,
            up_hz: self.cfg.up_hz,
            route_ticket: ticket,
            profile: pc::Profile::Dev,
        };
        self.send_control(client, &welcome);
        let (avatar, epoch) = match self.sessions.get_mut(&client) {
            Some(s) => {
                s.welcomed = true;
                (s.avatar, s.epoch)
            }
            None => return,
        };
        self.stats.sessions_opened = self.stats.sessions_opened.saturating_add(1);
        // The newcomer's view: own avatar (SELF|OWNED + Grant), NPCs, other avatars.
        self.spawn_into(
            client,
            avatar,
            1,
            AVATAR_MODEL,
            rc::SPAWN_FLAG_SELF | rc::SPAWN_FLAG_OWNED,
        );
        if let Some(slot) = self
            .sessions
            .get(&client)
            .and_then(|s| s.view.get(&avatar))
            .copied()
        {
            self.send_control(
                client,
                &rc::OwnershipGrant {
                    slot,
                    ownership_epoch: epoch,
                },
            );
        }
        let npcs: Vec<(WireEntityId, u8, u64)> =
            self.npcs.iter().map(|n| (n.id, n.kind, n.model)).collect();
        for (id, kind, model) in npcs {
            self.spawn_into(client, id, kind, model, 0);
        }
        let cap = self.cfg.max_visible_avatars;
        let others: Vec<(ClientId, WireEntityId)> = self
            .sessions
            .iter()
            .filter(|(c, s)| **c != client && s.welcomed)
            .map(|(c, s)| (*c, s.avatar))
            .collect();
        for (other, other_avatar) in others {
            if self.visible_avatars(client) < cap {
                self.spawn_into(client, other_avatar, 1, AVATAR_MODEL, 0);
            }
            if self.visible_avatars(other) < cap {
                self.spawn_into(other, avatar, 1, AVATAR_MODEL, 0);
            }
        }
        // Client scripting: the resource list, then the greeting events.
        if let Some(list) = self.cfg.scripts.list.clone() {
            match scriptwire::seal_resource_list(&list) {
                Ok(b) if self.net.send(client, ChannelId::Control, &b).is_ok() => {
                    self.stats.resource_lists = self.stats.resource_lists.saturating_add(1);
                }
                _ => self.stats.send_refused = self.stats.send_refused.saturating_add(1),
            }
        }
        for ev in self.cfg.scripts.greet.clone() {
            self.send_script_event(client, &ev);
        }
    }

    fn visible_avatars(&self, client: ClientId) -> usize {
        self.sessions.get(&client).map_or(0, |s| {
            s.view
                .len()
                .saturating_sub(self.npcs.len())
                .saturating_sub(1)
        })
    }

    fn spawn_into(&mut self, client: ClientId, id: WireEntityId, kind: u8, model: u64, flags: u8) {
        let Some(archetype) = msgs::make_archetype(kind, model) else {
            return;
        };
        let Some(slot) = self
            .sessions
            .get_mut(&client)
            .and_then(|s| s.alloc_slot(id))
        else {
            return;
        };
        self.send_control(
            client,
            &rc::Spawn {
                slot,
                wire_id: id.get(),
                archetype,
                flags,
            },
        );
    }

    fn close(&mut self, client: ClientId) {
        let Some(gone) = self.sessions.remove(&client) else {
            return;
        };
        self.by_session.remove(&gone.session);
        if gone.welcomed {
            self.stats.sessions_closed = self.stats.sessions_closed.saturating_add(1);
        }
        let peers: Vec<ClientId> = self.sessions.keys().copied().collect();
        for p in peers {
            let slot = self
                .sessions
                .get_mut(&p)
                .and_then(|s| s.release(gone.avatar));
            if let Some(slot) = slot {
                self.send_control(p, &rc::Despawn { slot });
            }
        }
    }

    fn on_owner(&mut self, client: ClientId, body: &[u8], now_us: u64) {
        let Ok(records) = msgs::decode_owner(&self.quant, body) else {
            self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
            return;
        };
        let v_max = self.cfg.v_max;
        let quant = self.quant;
        let mut corrections = Vec::new();
        let Some(s) = self.sessions.get_mut(&client).filter(|s| s.welcomed) else {
            return;
        };
        let own_slot = s.view.get(&s.avatar).copied();
        for rec in records {
            if Some(rec.slot) != own_slot
                || rec.epoch != s.epoch
                || s.last_seq.is_some_and(|l| !seq_newer(rec.seq, l))
            {
                continue;
            }
            s.last_seq = Some(rec.seq);
            s.owner_seen = true;
            let transform = msgs::dequantize(&quant, &rec.state);
            // ADR-0003 §D8: single update ≤ 2·v_max·Δt + 0.5 m and path per 1 s ≤ v_max × 1.10 + 1 m.
            let dt = now_us.saturating_sub(s.last_owner_us) as f32 * 1.0e-6;
            let bound = 2.0 * v_max * dt.max(1.0 / 60.0) + 0.5;
            let moved = length(sub(transform.position, s.transform.position));
            while s
                .path
                .front()
                .is_some_and(|(t, _)| now_us.saturating_sub(*t) > 1_000_000)
            {
                s.path.pop_front();
            }
            let path_1s: f32 = s.path.iter().map(|(_, d)| d).sum();
            let budget = v_max * 1.10 + 1.0;
            if moved <= bound && path_1s + moved <= budget && transform.is_finite() {
                s.transform = transform;
                s.last_owner_us = now_us;
                s.path.push_back((now_us, moved));
                self.stats.owner_accepted = self.stats.owner_accepted.saturating_add(1);
            } else {
                self.stats.owner_rejected = self.stats.owner_rejected.saturating_add(1);
                let state = msgs::quantize(&quant, &s.transform)
                    .and_then(|q| msgs::encode_state(&quant, &q))
                    .ok()
                    .and_then(|b| BoundedBytes::from_slice(&b).ok());
                if let Some(record) = state {
                    corrections.push(rc::Correction {
                        slot: rec.slot,
                        ownership_epoch: rec.epoch,
                        owner_seq: rec.seq,
                        record,
                    });
                }
            }
        }
        for c in corrections {
            self.send_control(client, &c);
        }
    }

    fn timesync(&mut self, now_us: u64, inst: Instant) {
        let tick = self.tick;
        let due: Vec<(ClientId, u32)> = self
            .sessions
            .iter_mut()
            .filter(|(_, s)| s.welcomed)
            .filter(|(_, s)| {
                s.last_timesync_us
                    .is_none_or(|t| now_us.saturating_sub(t) >= TIMESYNC_INTERVAL_US)
            })
            .map(|(c, s)| {
                s.last_timesync_us = Some(now_us);
                (*c, s.last_client_time)
            })
            .collect();
        for (c, echo) in due {
            if self.net.send_timesync(inst, c, echo, tick, 0).is_err() {
                self.stats.send_refused = self.stats.send_refused.saturating_add(1);
            }
        }
    }

    fn snapshots(&mut self) {
        let tick = self.tick;
        let quant = self.quant;
        let npc_states: Vec<(WireEntityId, Transform)> = self
            .npcs
            .iter()
            .map(|n| (n.id, n.transform(tick)))
            .collect();
        let avatars: BTreeMap<WireEntityId, Transform> = self
            .sessions
            .values()
            .filter(|s| s.welcomed)
            .map(|s| (s.avatar, s.transform))
            .collect();
        let clients: Vec<ClientId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.welcomed)
            .map(|(c, _)| *c)
            .collect();
        for client in clients {
            let Some(s) = self.sessions.get(&client) else {
                continue;
            };
            let mut recs: Vec<SnapshotInput> = Vec::with_capacity(s.view.len());
            for (id, slot) in &s.view {
                // The owner's own avatar only until its first OWNER update (initial placement).
                if *id == s.avatar && s.owner_seen {
                    continue;
                }
                let t = npc_states
                    .iter()
                    .find(|(n, _)| n == id)
                    .map(|(_, t)| *t)
                    .or_else(|| avatars.get(id).copied());
                if let Some(q) = t.and_then(|t| msgs::quantize(&quant, &t).ok()) {
                    recs.push((*slot, None, q));
                }
            }
            let mut rest: &[SnapshotInput] = &recs;
            while !rest.is_empty() {
                let Ok((n, bytes)) = msgs::encode_snapshot(&quant, rest) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let chunk = Chunk::Snapshot(SnapshotChunk {
                    tick,
                    count: n,
                    records: &bytes,
                });
                if self.net.send_chunk(client, &chunk, false).is_ok() {
                    self.stats.snapshots = self.stats.snapshots.saturating_add(1);
                    self.stats.records = self.stats.records.saturating_add(u64::from(n));
                } else {
                    self.stats.send_refused = self.stats.send_refused.saturating_add(1);
                }
                rest = rest.get(usize::from(n)..).unwrap_or(&[]);
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The double on a UDP socket, in its own thread (wall clock). Tokens are minted on the caller's thread.
pub struct UdpDevServer {
    addr: SocketAddr,
    mailbox: ScriptMailbox,
    mint: DevTokenMint,
    start_unix: u64,
    next_session: AtomicU64,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<(DevServerStats, vn_net::ServerStats)>>,
}

impl UdpDevServer {
    /// Bind `127.0.0.1:0` and serve until [`UdpDevServer::stop`].
    pub fn spawn(cfg: DevServerConfig) -> io::Result<UdpDevServer> {
        UdpDevServer::spawn_on(UdpSocket::bind("127.0.0.1:0")?, cfg)
    }

    /// Serve on `sock` (a loopback address: dev tokens list loopback addresses only). The caller may size its
    /// receive buffer first. `cfg.start_unix` is replaced by the wall clock.
    pub fn spawn_on(sock: UdpSocket, mut cfg: DevServerConfig) -> io::Result<UdpDevServer> {
        sock.set_nonblocking(true)?;
        let addr = sock.local_addr()?;
        let start_unix = unix_now();
        cfg.start_unix = start_unix;
        let mint = DevTokenMint::new(Key::from_bytes(cfg.token_key), WorldId::new(DEV_WORLD_ID));
        let server = DevServer::new(cfg, addr, 0).map_err(|e| io::Error::other(e.0))?;
        let mailbox = server.script_mailbox();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::Builder::new()
            .name("vn-dev-server".into())
            .spawn(move || serve(&sock, server, &stop2))?;
        Ok(UdpDevServer {
            addr,
            mailbox,
            mint,
            start_unix,
            next_session: AtomicU64::new(1),
            stop,
            thread: Some(thread),
        })
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The script mailbox of the serving thread's double.
    pub fn script_mailbox(&self) -> ScriptMailbox {
        self.mailbox.clone()
    }

    /// Mints a connect token for a new session: `(token, session id)`.
    pub fn mint_token(&self) -> Result<([u8; CONNECT_TOKEN_BYTES], u64), DevServerError> {
        let session = self.next_session.fetch_add(1, Ordering::Relaxed);
        let id = SessionId::new(session).map_err(|e| DevServerError(e.to_string()))?;
        let create = unix_now().max(self.start_unix.saturating_add(1));
        let t = self
            .mint
            .mint(id, &[self.addr], create, &mut rand::make_rng::<StdRng>())
            .map_err(|e| DevServerError(e.to_string()))?;
        Ok((t, session))
    }

    /// Stop and return the counters.
    pub fn stop(mut self) -> (DevServerStats, vn_net::ServerStats) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    }
}

impl Drop for UdpDevServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Datagrams the receive thread may queue ahead of the serving loop [INVENTED].
pub const RX_QUEUE: usize = 32_768;

/// A thread draining the server socket into a bounded queue, so the kernel receive buffer never waits for the
/// snapshot and send phase of the loop (wave-1 hand-off: a single-threaded loop behind a default-sized buffer
/// dropped 9% of upstream at 2,000 bots). Datagrams dropped because the queue is full are counted.
struct RxQueue {
    rx: std::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    stop: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl RxQueue {
    /// Switches the socket to blocking reads with a short timeout (the descriptor is shared with the sender, whose
    /// sends then wait for buffer space instead of failing) and starts the thread.
    fn spawn(sock: &UdpSocket) -> io::Result<RxQueue> {
        let s = sock.try_clone()?;
        s.set_read_timeout(Some(Duration::from_millis(20)))?;
        s.set_nonblocking(false)?;
        let (tx, rx) = std::sync::mpsc::sync_channel(RX_QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicU64::new(0));
        let (stop2, dropped2) = (stop.clone(), dropped.clone());
        let spawned = std::thread::Builder::new()
            .name("vn-dev-server-rx".into())
            .spawn(move || {
                let mut buf = vec![0u8; RECV_BUF];
                while !stop2.load(Ordering::Relaxed) {
                    // Timeouts re-check the stop flag; other errors (ICMP reports) are transient.
                    if let Ok((n, from)) = s.recv_from(&mut buf) {
                        let data = buf.get(..n).unwrap_or(&[]).to_vec();
                        match tx.try_send((from, data)) {
                            Ok(()) => {}
                            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                                dropped2.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return,
                        }
                    }
                }
            });
        match spawned {
            Ok(t) => Ok(RxQueue {
                rx,
                stop,
                dropped,
                thread: Some(t),
            }),
            Err(e) => {
                sock.set_nonblocking(true)?;
                Err(e)
            }
        }
    }
}

impl Drop for RxQueue {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve(
    sock: &UdpSocket,
    mut server: DevServer,
    stop: &AtomicBool,
) -> (DevServerStats, vn_net::ServerStats) {
    let started = Instant::now();
    let mut buf = vec![0u8; RECV_BUF];
    let mut udp = UdpSendCounters::default();
    // Without a receive thread (spawn failed) the loop polls the non-blocking socket itself.
    let rxq = RxQueue::spawn(sock).ok();
    let now_us = || u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    while !stop.load(Ordering::Relaxed) {
        let now = now_us();
        let mut idle = true;
        for _ in 0..16_384 {
            let got = match &rxq {
                Some(q) => q.rx.try_recv().ok(),
                None => match sock.recv_from(&mut buf) {
                    Ok((n, from)) => Some((from, buf.get(..n).unwrap_or(&[]).to_vec())),
                    // WouldBlock: drained. Anything else (ICMP-reported errors on some platforms): retry next loop.
                    Err(_) => None,
                },
            };
            let Some((from, data)) = got else { break };
            idle = false;
            server.handle_datagram(now, from, &data);
        }
        server.advance(now);
        while let Some(t) = server.poll_transmit() {
            idle = false;
            send_with_retry(sock, &t.data, t.to, &mut udp);
        }
        if idle {
            match &rxq {
                // Wake on the next datagram, or after 1 ms for the timers.
                Some(q) => {
                    if let Ok((from, data)) = q.rx.recv_timeout(Duration::from_millis(1)) {
                        server.handle_datagram(now_us(), from, &data);
                    }
                }
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
    let mut stats = server.stats();
    stats.udp_send_dropped = udp.dropped;
    stats.udp_send_retries = udp.retries;
    stats.udp_rx_queue_dropped = rxq
        .as_ref()
        .map_or(0, |q| q.dropped.load(Ordering::Relaxed));
    (stats, server.net_stats())
}

/// UDP send counters of the serving loop.
#[derive(Debug, Default)]
struct UdpSendCounters {
    dropped: u64,
    retries: u64,
}

/// Most waits for send-buffer space per datagram before it is dropped [INVENTED].
const SEND_RETRIES: u32 = 200;

/// Sends one datagram; a full send buffer (`WouldBlock`, `ENOBUFS`) is waited out briefly instead of silently
/// dropping the datagram: a snapshot tick for thousands of sessions is a burst far larger than the default send
/// buffer. Other errors (ICMP reports for gone clients) drop it.
fn send_with_retry(sock: &UdpSocket, data: &[u8], to: SocketAddr, c: &mut UdpSendCounters) {
    for _ in 0..SEND_RETRIES {
        match sock.send_to(data, to) {
            Ok(_) => return,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(ENOBUFS) =>
            {
                c.retries = c.retries.saturating_add(1);
                std::thread::sleep(Duration::from_micros(50));
            }
            Err(_) => break,
        }
    }
    c.dropped = c.dropped.saturating_add(1);
}

/// `ENOBUFS` (Linux and the BSDs: 105 / 55); only used to classify a send error as "buffer full".
#[cfg(target_os = "linux")]
const ENOBUFS: i32 = 105;
#[cfg(not(target_os = "linux"))]
const ENOBUFS: i32 = 55;
