// SPDX-License-Identifier: MIT OR Apache-2.0
//! `--transport vn-net`: every bot is the real client — one [`ClientCore`] (vn-net: netcode 1.03 handshake from a
//! connect token, ChaCha20-Poly1305, VNP channels, REBIND) plus one [`HeadlessAdapter`] whose local player follows one
//! `vn-mockworld` agent (contracts §4.1 `vn-bot`, ADR-0003 rev 4 §D15, ADR-0001 rev 4 follow-up 8).
//!
//! | Target | Server | Clock | Tokens |
//! |---|---|---|---|
//! | in-process (no `--server`) | `vn-client-core`'s dev-server double on the vn-net server endpoint, in-memory datagrams | virtual (deterministic, as fast as the CPU allows) | minted by the double |
//! | `--server` + `--token-key-file` | any vn-net server whose connect-token key the bots hold (`vn-bot serve-dev`) | wall | minted per bot, loopback only (`vn_net::DevTokenMint`) |
//! | `--server` + `--tokens-file` | any vn-net server (e.g. `vn-server` with tokens from `auth`'s `/join`) | wall | given, one per bot |
//!
//! The "game": before each pump the bot moves the adapter's local player to its agent's pose plus an offset that
//! re-anchors the agent's path at the server's placement of the avatar (the core binds the avatar to the local player
//! and applies the server's placement first). Over UDP each bot has its own socket; on Linux bots bind distinct
//! loopback sources (`127.x.y.z`) so per-IP admission buckets see distinct clients. Bots are sharded over threads,
//! each thread with its own copy of the (deterministic) mock world.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::Serialize;
use vn_client_core::devserver::{DevServer, DevServerConfig, DevServerStats};
use vn_client_core::{
    ClientCore, ConnState, CoreConfig, DatagramIo, DisconnectReason, Event, HeadlessAdapter,
    MemNet, PumpInput, Transform, UdpIo,
};
use vn_mockworld::{CrossingTracker, MockWorld, ScenarioError};
use vn_net::{DevTokenMint, Key};
use vn_types::{SessionId, Vec3, WorldId};

use crate::fleet::FleetConfig;
use crate::metrics::{Histogram, Summary};
use crate::run::{MemorySamples, rss_kib};

/// Most bots per thread [INVENTED].
pub const MAX_BOTS_PER_THREAD: usize = 20_000;
/// v_max the in-process double validates owner updates with: above the mock world's fastest class (250 m/s fly,
/// ADR-0003), so honest bots are never corrected [INVENTED].
pub const BOT_V_MAX: f32 = 260.0;

/// Where the bots connect.
#[derive(Debug, Clone)]
pub enum Target {
    /// The dev-server double in this process over in-memory datagrams, on a virtual clock.
    InProcess {
        /// NPCs the double drives.
        npcs: u32,
        /// Most other avatars in each bot's view.
        max_visible: usize,
    },
    /// The real gateway (`vn_gateway::Edge` over `vn_net::Server`) in this process with a stand-in Cell and cell
    /// manager ([`crate::gwsim`]), over in-memory datagrams, on a virtual clock.
    Gateway {
        /// NPCs of the stand-in Cell.
        npcs: u32,
    },
    /// A vn-net server over UDP, on the wall clock.
    Udp {
        /// Server address (the tokens must list it).
        server: SocketAddr,
        /// Where tokens come from.
        tokens: Tokens,
        /// Bind each bot to its own loopback source address (Linux; loopback servers only).
        spread_sources: bool,
    },
}

/// Connect-token source for [`Target::Udp`].
#[derive(Clone)]
pub enum Tokens {
    /// Mint loopback tokens with this connect-token key (dev/lab only).
    DevKey {
        /// The server's connect-token key.
        key: [u8; 32],
        /// World id for the token user data.
        world: u64,
        /// Session id of bot 0 (bot i uses `first_session + i`).
        first_session: u64,
    },
    /// Tokens obtained elsewhere: `(session id, 2,048-byte token)` per bot, in bot order.
    Given(Arc<Vec<(u64, Vec<u8>)>>),
}

impl core::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Tokens::DevKey {
                world,
                first_session,
                ..
            } => f
                .debug_struct("DevKey")
                .field("world", world)
                .field("first_session", first_session)
                .finish_non_exhaustive(),
            Tokens::Given(v) => f.debug_tuple("Given").field(&v.len()).finish(),
        }
    }
}

/// A vn-net run.
#[derive(Debug, Clone)]
pub struct VnNetConfig {
    /// The fleet (bots, scenario, seed, map).
    pub fleet: FleetConfig,
    /// Run length (virtual for in-process, wall for UDP), seconds.
    pub duration_s: f64,
    /// Pump rate (frames per second; the mock world steps at 30 Hz inside it).
    pub fps: u32,
    /// Worker threads (UDP only; the in-process run is single-threaded and deterministic).
    pub threads: usize,
    /// Target.
    pub target: Target,
}

/// Runner errors.
#[derive(Debug, thiserror::Error)]
pub enum VnNetError {
    /// The scenario could not be built.
    #[error(transparent)]
    Scenario(#[from] ScenarioError),
    /// Bad parameters.
    #[error("{0}")]
    Config(String),
    /// Socket failure.
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
}

/// Why sessions ended, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EndReasons(pub BTreeMap<String, u64>);

/// What a vn-net run measured. RTT is vn-net's smoothed ack RTT per session; bytes are whole UDP payloads.
#[derive(Debug, Clone, Serialize)]
pub struct VnNetReport {
    /// `vn-bot`.
    pub tool: &'static str,
    /// Version.
    pub version: &'static str,
    /// `vn-net (in-process double)` or `vn-net udp`.
    pub transport: String,
    /// Server label.
    pub server: String,
    /// Scenario.
    pub scenario: String,
    /// Bots.
    pub bots: usize,
    /// Seed.
    pub seed: u64,
    /// Threads used.
    pub threads: usize,
    /// Run length (virtual or wall), s.
    pub duration_s: f64,
    /// Wall time, s.
    pub wall_s: f64,
    /// Bots that reached IN_SESSION.
    pub connected: usize,
    /// Bots still IN_SESSION at the end.
    pub in_session_at_end: usize,
    /// Sessions that ended, by reason.
    pub ended: EndReasons,
    /// Time from connect to Welcome (µs).
    pub connect_us: Summary,
    /// vn-net smoothed RTT per session at the end (µs).
    pub rtt_us: Summary,
    /// Time to pump all of one thread's bots for one frame (µs).
    pub frame_us: Summary,
    /// Frames that started late (UDP only).
    pub late_frames: u64,
    /// Upstream bytes per second per bot.
    pub up_bytes_per_s_per_bot: f64,
    /// Downstream bytes per second per bot.
    pub down_bytes_per_s_per_bot: f64,
    /// Downstream bytes per second, distribution over bots.
    pub down_bytes_per_s: Summary,
    /// Datagrams up / down.
    pub datagrams_up: u64,
    /// Datagrams down.
    pub datagrams_down: u64,
    /// OWNER records sent.
    pub owner_updates: u64,
    /// Corrections applied by the bots.
    pub corrections: u64,
    /// SNAPSHOT chunks received.
    pub snapshots_in: u64,
    /// Snapshot records decoded.
    pub records_in: u64,
    /// Messages or records the bots refused.
    pub decode_errors: u64,
    /// REBINDs sent.
    pub rebinds: u64,
    /// Payload packets the bots' vn-net connections sent.
    pub packets_up: u64,
    /// Of those, declared lost by the server's acks (upstream loss as vn-net measures it).
    pub packets_lost_up: u64,
    /// Reliable units the bots retransmitted.
    pub retransmits: u64,
    /// Socket send failures at the bots.
    pub send_errors: u64,
    /// System-wide kernel UDP drop counters over the run (Linux, UDP runs only; other processes count too).
    pub kernel_udp: Option<crate::sock::KernelUdp>,
    /// Remote entities mirrored, distribution over bots at the end.
    pub entities: Summary,
    /// The in-process double's counters.
    pub server_stats: Option<ServerView>,
    /// The in-process real gateway's counters (`--gateway`).
    pub gateway: Option<GatewayView>,
    /// Region changes of the agents (mock world).
    pub region_changes: u64,
    /// Group-edge crossings.
    pub group_edges: u64,
    /// Resident memory.
    pub memory: MemorySamples,
}

/// The real gateway's counters and its bus-side stand-ins', for the report.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct GatewayView {
    /// Stand-in counters (binds, authority fetches, owner items routed to the Cell).
    pub host: crate::gwsim::GatewayHostStats,
    /// Owner updates the gateway accepted.
    pub owner_updates: u64,
    /// Inputs dropped by caps, schemas or rates.
    pub inputs_rejected: u64,
    /// Inputs that waited for an authority fetch.
    pub inputs_buffered: u64,
    /// Buffered inputs that expired.
    pub inputs_expired: u64,
    /// Frames built.
    pub frames: u64,
    /// Snapshot chunks acknowledged by clients.
    pub snapshots_acked: u64,
    /// Snapshot chunks reported lost.
    pub snapshots_lost: u64,
    /// Panics contained.
    pub panics: u64,
    /// Packets failing AEAD at the server endpoint.
    pub dropped_auth: u64,
    /// Packets refused by the replay window.
    pub dropped_replay: u64,
    /// Handshake requests over the per-IP bucket.
    pub dropped_rate: u64,
}

impl GatewayView {
    fn of(h: &crate::gwsim::GatewayHost) -> Self {
        let g = h.gateway_stats();
        let n = h.net_stats();
        Self {
            host: h.stats(),
            owner_updates: g.owner_updates,
            inputs_rejected: g.inputs_rejected,
            inputs_buffered: g.inputs_buffered,
            inputs_expired: g.inputs_expired,
            frames: g.frames,
            snapshots_acked: g.snapshots_acked,
            snapshots_lost: g.snapshots_lost,
            panics: g.panics,
            dropped_auth: n.dropped_auth,
            dropped_replay: n.dropped_replay,
            dropped_rate: n.dropped_rate,
        }
    }
}

/// The double's counters, for the report.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ServerView {
    /// Sessions welcomed.
    pub sessions_opened: u64,
    /// Sessions closed.
    pub sessions_closed: u64,
    /// OWNER records accepted.
    pub owner_accepted: u64,
    /// OWNER records corrected.
    pub owner_rejected: u64,
    /// SNAPSHOT chunks sent.
    pub snapshots: u64,
    /// Records sent.
    pub records: u64,
    /// Sends vn-net refused (budget).
    pub send_refused: u64,
    /// Datagrams the double's UDP socket dropped (send buffer full after retries; UDP only).
    pub udp_send_dropped: u64,
    /// Packets failing AEAD at the server.
    pub dropped_auth: u64,
    /// Packets refused by the replay window.
    pub dropped_replay: u64,
    /// Handshake requests over the per-IP bucket.
    pub dropped_rate: u64,
}

impl ServerView {
    fn of(s: DevServerStats, n: vn_net::ServerStats) -> Self {
        Self {
            sessions_opened: s.sessions_opened,
            sessions_closed: s.sessions_closed,
            owner_accepted: s.owner_accepted,
            owner_rejected: s.owner_rejected,
            snapshots: s.snapshots,
            records: s.records,
            send_refused: s.send_refused,
            udp_send_dropped: s.udp_send_dropped,
            dropped_auth: n.dropped_auth,
            dropped_replay: n.dropped_replay,
            dropped_rate: n.dropped_rate,
        }
    }
}

fn reason_name(r: DisconnectReason) -> &'static str {
    match r {
        DisconnectReason::Requested => "requested",
        DisconnectReason::Timeout => "timeout",
        DisconnectReason::Kicked => "kicked",
        DisconnectReason::Io => "io",
        DisconnectReason::Faulted => "faulted",
        DisconnectReason::HelloTimeout => "hello_timeout",
        DisconnectReason::Denied => "denied",
        DisconnectReason::Drained => "drained",
        DisconnectReason::ServerClosed => "server_closed",
    }
}

/// Largest acceleration of a bot's body (m/s²) [INVENTED; the cluster seam's simulated clients use the same]. The
/// body follows its agent's velocity instead of copying its pose: a mock agent is already at cruise speed when the bot
/// binds its avatar, and a real vehicle does not jump from rest to 30 m/s between two owner updates (the Cell's V8
/// velocity check, ADR-0003 §D8, rejects that, correctly). The body never moves faster than its agent, so it stays
/// inside the D8 path budget; it trails the agent's path by about v²/(2a) after the start.
pub const BOT_ACCEL: f32 = 15.0;

/// The bot's simulated body: position and velocity, accelerating toward the agent's velocity.
#[derive(Debug, Clone, Copy)]
struct Body {
    pos: Vec3,
    vel: Vec3,
}

impl Body {
    /// One step of `dt` seconds toward `target` moving at `target_vel`.
    fn step(&mut self, target: Vec3, target_vel: Vec3, dt: f32) {
        if !(dt > 0.0 && dt.is_finite()) {
            return;
        }
        // Desired velocity: the agent's. The vertical follows the agent's height directly (terrain, no inertia).
        let want = target_vel;
        let dv = Vec3::new(
            want.x - self.vel.x,
            want.y - self.vel.y,
            want.z - self.vel.z,
        );
        let len = (dv.x * dv.x + dv.y * dv.y + dv.z * dv.z).sqrt();
        let max = BOT_ACCEL * dt;
        let k = if len > max && len > 0.0 {
            max / len
        } else {
            1.0
        };
        self.vel = Vec3::new(
            self.vel.x + dv.x * k,
            self.vel.y + dv.y * k,
            self.vel.z + dv.z * k,
        );
        self.pos = Vec3::new(
            self.pos.x + self.vel.x * dt,
            self.pos.y + self.vel.y * dt,
            target.z,
        );
    }
}

/// One bot: the client core, its headless "game" and bookkeeping.
struct Bot {
    index: usize,
    core: ClientCore,
    adapter: HeadlessAdapter,
    offset: Option<Vec3>,
    body: Option<Body>,
    started_us: u64,
    connected_us: Option<u64>,
    ended: Option<DisconnectReason>,
}

impl Bot {
    fn new(index: usize, seed: u64) -> Self {
        Self {
            index,
            core: ClientCore::new(CoreConfig {
                client_build: "0".into(),
                rng_seed: Some(seed ^ (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                ..CoreConfig::default()
            }),
            adapter: HeadlessAdapter::default(),
            offset: None,
            body: None,
            started_us: 0,
            connected_us: None,
            ended: None,
        }
    }

    fn frame(&mut self, world: &MockWorld, frame: u64, now_us: u64, dt_us: u32) {
        let Some(agent) = world.agents().get(self.index) else {
            return;
        };
        let pos = agent.pos().to_vec3();
        let vel = agent.vel().to_vec3();
        if let Some(off) = self.offset {
            let target = Vec3::new(pos.x + off.x, pos.y + off.y, pos.z + off.z);
            let body = self.body.get_or_insert(Body {
                pos: target,
                vel: Vec3::new(0.0, 0.0, 0.0),
            });
            #[allow(clippy::cast_precision_loss)]
            body.step(target, vel, dt_us as f32 / 1_000_000.0);
            let v = body.vel;
            let yaw = if v.x != 0.0 || v.y != 0.0 {
                v.y.atan2(v.x)
            } else {
                0.0
            };
            self.adapter.set_local_transform(Transform {
                position: body.pos,
                rotation: vn_client_core::msgs::quat_of_yaw(yaw),
                velocity: v,
            });
        }
        let _ = self.core.pump(
            &mut self.adapter,
            &PumpInput {
                frame_index: frame,
                time_us: now_us,
                dt_us,
                world_ready: true,
            },
        );
        for e in self.core.take_events(usize::MAX) {
            match e {
                Event::Connected { .. } => {
                    self.connected_us
                        .get_or_insert(now_us.saturating_sub(self.started_us));
                }
                Event::Disconnected { reason } => self.ended = Some(reason),
                _ => {}
            }
        }
        if self.offset.is_none()
            && self
                .core
                .entities()
                .any(|e| e.own_avatar && e.handle.is_some())
        {
            let p = self.adapter.local_transform().position;
            self.offset = Some(Vec3::new(p.x - pos.x, p.y - pos.y, p.z - pos.z));
        }
    }
}

/// Totals one shard of bots contributes.
#[derive(Default)]
struct Shard {
    connect: Histogram,
    rtt: Histogram,
    frame: Histogram,
    down_rate: Histogram,
    entities: Histogram,
    late_frames: u64,
    connected: usize,
    in_session: usize,
    ended: BTreeMap<String, u64>,
    bytes_up: u64,
    bytes_down: u64,
    dgrams_up: u64,
    dgrams_down: u64,
    owner_updates: u64,
    corrections: u64,
    snapshots_in: u64,
    records_in: u64,
    decode_errors: u64,
    rebinds: u64,
    packets_up: u64,
    packets_lost_up: u64,
    retransmits: u64,
    send_errors: u64,
    region_changes: u64,
    group_edges: u64,
}

impl Shard {
    fn absorb(&mut self, bots: &[Bot], secs: f64) {
        for b in bots {
            let s = b.core.stats();
            if let Some(c) = b.connected_us {
                self.connected = self.connected.saturating_add(1);
                self.connect.record(c);
            }
            if b.core.state() == ConnState::InSession {
                self.in_session = self.in_session.saturating_add(1);
                if s.rtt_us > 0 {
                    self.rtt.record(s.rtt_us);
                }
            }
            if let Some(r) = b.ended {
                *self.ended.entry(reason_name(r).to_owned()).or_default() += 1;
            }
            self.bytes_up = self.bytes_up.saturating_add(s.bytes_out);
            self.bytes_down = self.bytes_down.saturating_add(s.bytes_in);
            self.dgrams_up = self.dgrams_up.saturating_add(s.datagrams_out);
            self.dgrams_down = self.dgrams_down.saturating_add(s.datagrams_in);
            self.owner_updates = self.owner_updates.saturating_add(s.owner_updates);
            self.corrections = self.corrections.saturating_add(s.corrections);
            self.snapshots_in = self.snapshots_in.saturating_add(s.snapshots_in);
            self.records_in = self.records_in.saturating_add(s.records_in);
            self.decode_errors = self.decode_errors.saturating_add(s.decode_errors);
            self.rebinds = self.rebinds.saturating_add(s.rebinds);
            self.packets_up = self.packets_up.saturating_add(s.packets_sent);
            self.packets_lost_up = self.packets_lost_up.saturating_add(s.packets_lost);
            self.retransmits = self.retransmits.saturating_add(s.retransmits);
            self.send_errors = self.send_errors.saturating_add(s.send_errors);
            if secs > 0.0 {
                self.down_rate.record((s.bytes_in as f64 / secs) as u64);
            }
            self.entities
                .record(b.core.entities().filter(|e| !e.own_avatar).count() as u64);
        }
    }

    fn merge(&mut self, o: Shard) {
        self.connect.merge(&o.connect);
        self.rtt.merge(&o.rtt);
        self.frame.merge(&o.frame);
        self.down_rate.merge(&o.down_rate);
        self.entities.merge(&o.entities);
        self.late_frames = self.late_frames.saturating_add(o.late_frames);
        self.connected = self.connected.saturating_add(o.connected);
        self.in_session = self.in_session.saturating_add(o.in_session);
        for (k, v) in o.ended {
            *self.ended.entry(k).or_default() += v;
        }
        self.bytes_up = self.bytes_up.saturating_add(o.bytes_up);
        self.bytes_down = self.bytes_down.saturating_add(o.bytes_down);
        self.dgrams_up = self.dgrams_up.saturating_add(o.dgrams_up);
        self.dgrams_down = self.dgrams_down.saturating_add(o.dgrams_down);
        self.owner_updates = self.owner_updates.saturating_add(o.owner_updates);
        self.corrections = self.corrections.saturating_add(o.corrections);
        self.snapshots_in = self.snapshots_in.saturating_add(o.snapshots_in);
        self.records_in = self.records_in.saturating_add(o.records_in);
        self.decode_errors = self.decode_errors.saturating_add(o.decode_errors);
        self.rebinds = self.rebinds.saturating_add(o.rebinds);
        self.packets_up = self.packets_up.saturating_add(o.packets_up);
        self.packets_lost_up = self.packets_lost_up.saturating_add(o.packets_lost_up);
        self.retransmits = self.retransmits.saturating_add(o.retransmits);
        self.send_errors = self.send_errors.saturating_add(o.send_errors);
    }
}

fn frames_for(cfg: &VnNetConfig) -> Result<(u64, u32), VnNetError> {
    if !(cfg.duration_s.is_finite()
        && cfg.duration_s > 0.0
        && cfg.duration_s <= crate::run::MAX_DURATION_S)
    {
        return Err(VnNetError::Config(format!(
            "duration must be in (0, {}] s",
            crate::run::MAX_DURATION_S
        )));
    }
    if !(10..=240).contains(&cfg.fps) {
        return Err(VnNetError::Config("--fps must be in 10..=240".into()));
    }
    let dt_us = 1_000_000 / cfg.fps;
    Ok(((cfg.duration_s * f64::from(cfg.fps)).ceil() as u64, dt_us))
}

/// Advances `world` to `now_us` (30 Hz ticks).
fn step_world(world: &mut MockWorld, tracker: &mut CrossingTracker, now_us: u64) {
    while crate::fleet::tick_time_us(world.tick().get()) < now_us {
        world.step();
        tracker.observe(world);
    }
}

/// Runs the fleet over vn-net and reports what the real client measured.
pub fn run_vn_net(cfg: &VnNetConfig) -> Result<VnNetReport, VnNetError> {
    match &cfg.target {
        Target::InProcess { npcs, max_visible } => run_in_process(cfg, *npcs, *max_visible),
        Target::Gateway { npcs } => run_gateway(cfg, *npcs),
        Target::Udp {
            server,
            tokens,
            spread_sources,
        } => run_udp(cfg, *server, tokens, *spread_sources),
    }
}

fn loopback_source(i: usize) -> IpAddr {
    // 127.1.0.0 + i: stays clear of 127.0.0.0/16, distinct per bot up to 16.7M bots.
    let n = u32::try_from(i).unwrap_or(0) & 0x00FF_FFFF;
    IpAddr::V4(Ipv4Addr::from(
        0x7F00_0000u32 | 0x0001_0000u32.wrapping_add(n),
    ))
}

fn run_in_process(
    cfg: &VnNetConfig,
    npcs: u32,
    max_visible: usize,
) -> Result<VnNetReport, VnNetError> {
    let (frames, dt_us) = frames_for(cfg)?;
    let n = cfg.fleet.bots;
    if n == 0 || n > MAX_BOTS_PER_THREAD {
        return Err(VnNetError::Config(format!(
            "in-process runs take 1..={MAX_BOTS_PER_THREAD} bots"
        )));
    }
    let mut mem = MemorySamples::default();
    sample(&mut mem);
    let mut world = MockWorld::new(cfg.fleet.map.clone(), cfg.fleet.scenario, n, cfg.fleet.seed)?;
    let mut tracker = CrossingTracker::new(&world);
    let spawn_points: Vec<Vec3> = world.agents().iter().map(|a| a.pos().to_vec3()).collect();
    let net = MemNet::with_capacity(n.saturating_mul(8).max(8192));
    let server_addr = SocketAddr::from(([127, 0, 0, 1], 40_000));
    let mut srv_io = net.endpoint(server_addr);
    let mut server = DevServer::new(
        DevServerConfig {
            npcs,
            v_max: BOT_V_MAX,
            max_sessions: u32::try_from(n).unwrap_or(u32::MAX),
            max_visible_avatars: max_visible,
            rng_seed: Some(cfg.fleet.seed),
            spawn_points,
            ..DevServerConfig::default()
        },
        server_addr,
        0,
    )
    .map_err(|e| VnNetError::Config(e.to_string()))?;
    let mut bots = Vec::with_capacity(n);
    for i in 0..n {
        let mut b = Bot::new(i, cfg.fleet.seed);
        let (token, session) = server
            .mint_token(0)
            .map_err(|e| VnNetError::Config(e.to_string()))?;
        let io = net.endpoint(SocketAddr::new(loopback_source(i), 50_000));
        b.core
            .connect_token(&token, session, Box::new(io))
            .map_err(|e| VnNetError::Config(e.to_string()))?;
        bots.push(b);
    }
    let wall = Instant::now();
    let mut shard = Shard::default();
    let mut buf = vec![0u8; vn_client_core::net::RECV_BUF];
    for frame in 0..frames {
        let now = frame.saturating_mul(u64::from(dt_us));
        if frame > 0 && frame % (30 * u64::from(cfg.fps)) == 0 {
            sample(&mut mem);
        }
        step_world(&mut world, &mut tracker, now);
        while let Ok(Some((len, from))) = srv_io.recv_from(&mut buf) {
            if let Some(d) = buf.get(..len) {
                server.handle_datagram(now, from, d);
            }
        }
        server.advance(now);
        while let Some(t) = server.poll_transmit() {
            let _ = srv_io.send_to(t.to, &t.data);
        }
        let t = Instant::now();
        for b in &mut bots {
            b.frame(&world, frame, now, dt_us);
        }
        shard
            .frame
            .record(u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    let secs = frames as f64 * f64::from(dt_us) / 1e6;
    sample(&mut mem);
    shard.absorb(&bots, secs);
    let totals = tracker.totals();
    shard.region_changes = totals.region_changes;
    shard.group_edges = totals.group_edges;
    let server_view = Some(ServerView::of(server.stats(), server.net_stats()));
    Ok(report(
        cfg,
        "vn-net (in-process dev-server double, in-memory datagrams, virtual clock)",
        "dev-server double (test fixture, not vn-server)".to_owned(),
        1,
        secs,
        wall.elapsed().as_secs_f64(),
        shard,
        server_view,
        None,
        mem,
    ))
}

fn run_gateway(cfg: &VnNetConfig, npcs: u32) -> Result<VnNetReport, VnNetError> {
    let (frames, dt_us) = frames_for(cfg)?;
    let n = cfg.fleet.bots;
    if n == 0 || n > MAX_BOTS_PER_THREAD {
        return Err(VnNetError::Config(format!(
            "in-process runs take 1..={MAX_BOTS_PER_THREAD} bots"
        )));
    }
    let mut mem = MemorySamples::default();
    sample(&mut mem);
    let mut world = MockWorld::new(cfg.fleet.map.clone(), cfg.fleet.scenario, n, cfg.fleet.seed)?;
    let mut tracker = CrossingTracker::new(&world);
    let spawn_points: Vec<Vec3> = world.agents().iter().map(|a| a.pos().to_vec3()).collect();
    let net = MemNet::with_capacity(n.saturating_mul(8).max(8192));
    let gw_addr = SocketAddr::from(([127, 0, 0, 1], 40_000));
    let mut gw_io = net.endpoint(gw_addr);
    let first_session = 1u64;
    let mut host = crate::gwsim::GatewayHost::new(crate::gwsim::GatewayHostConfig {
        addr: gw_addr,
        spawn_points,
        first_session,
        npcs,
        seed: cfg.fleet.seed,
        duration_s: cfg.duration_s,
    })
    .map_err(VnNetError::Config)?;
    let mut rng = StdRng::seed_from_u64(cfg.fleet.seed);
    let mut bots = Vec::with_capacity(n);
    for i in 0..n {
        let mut b = Bot::new(i, cfg.fleet.seed);
        let session = first_session.saturating_add(i as u64);
        // Every bot connects at virtual time 0 (the first frame), so its token is minted then.
        let token = host
            .mint_token(session, 0, &mut rng)
            .map_err(VnNetError::Config)?;
        let io = net.endpoint(SocketAddr::new(loopback_source(i), 50_000));
        b.core
            .connect_token(&token, session, Box::new(io))
            .map_err(|e| VnNetError::Config(e.to_string()))?;
        bots.push(b);
    }
    let wall = Instant::now();
    let mut shard = Shard::default();
    for frame in 0..frames {
        let now = frame.saturating_mul(u64::from(dt_us));
        if frame > 0 && frame % (30 * u64::from(cfg.fps)) == 0 {
            sample(&mut mem);
        }
        step_world(&mut world, &mut tracker, now);
        host.step(now, &mut gw_io);
        let t = Instant::now();
        for b in &mut bots {
            b.frame(&world, frame, now, dt_us);
        }
        shard
            .frame
            .record(u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    let secs = frames as f64 * f64::from(dt_us) / 1e6;
    sample(&mut mem);
    shard.absorb(&bots, secs);
    let totals = tracker.totals();
    shard.region_changes = totals.region_changes;
    shard.group_edges = totals.group_edges;
    let mut r = report(
        cfg,
        "vn-net (in-process real gateway: vn_gateway::Edge over vn_net::Server; stand-in Cell and cell manager; \
         in-memory datagrams, virtual clock)",
        "vn-gateway (in-process)".to_owned(),
        1,
        secs,
        wall.elapsed().as_secs_f64(),
        shard,
        None,
        None,
        mem,
    );
    r.gateway = Some(GatewayView::of(&host));
    Ok(r)
}

fn sample(mem: &mut MemorySamples) {
    // MemorySamples::sample is private to run.rs; replicate it on the public fields.
    let Some(v) = rss_kib() else {
        return;
    };
    if mem.start_kib.is_none() {
        mem.start_kib = Some(v);
    }
    mem.end_kib = Some(v);
    mem.max_kib = Some(mem.max_kib.map_or(v, |m| m.max(v)));
    mem.samples = mem.samples.saturating_add(1);
    mem.series_kib.push(v);
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Receive buffer each bot socket asks for [INVENTED]: a bot thread pumps hundreds of cores per frame, so a socket
/// may wait one slow frame; the kernel charges the buffer only while datagrams are queued.
pub const BOT_RCVBUF: usize = 1024 * 1024;

/// A bot's UDP socket: bound to `source` (else an ephemeral port of the server's family), with [`BOT_RCVBUF`].
fn bot_socket(source: Option<SocketAddr>, server: SocketAddr) -> Result<UdpIo, VnNetError> {
    let any = |s: SocketAddr| -> SocketAddr {
        match (s, s.ip().is_loopback()) {
            (SocketAddr::V4(_), true) => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            (SocketAddr::V4(_), false) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            (SocketAddr::V6(_), true) => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
            (SocketAddr::V6(_), false) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
        }
    };
    let bound = match source {
        Some(src) => crate::sock::bind_udp(src, BOT_RCVBUF)
            .or_else(|_| crate::sock::bind_udp(any(server), BOT_RCVBUF)),
        None => crate::sock::bind_udp(any(server), BOT_RCVBUF),
    };
    let (sock, _) = bound?;
    Ok(UdpIo::from_socket(sock)?)
}

fn token_for(
    tokens: &Tokens,
    server: SocketAddr,
    i: usize,
    rng: &mut StdRng,
) -> Result<(Vec<u8>, u64), VnNetError> {
    match tokens {
        Tokens::DevKey {
            key,
            world,
            first_session,
        } => {
            let session = first_session.saturating_add(i as u64);
            let id = SessionId::new(session)
                .map_err(|e| VnNetError::Config(format!("session id {session}: {e}")))?;
            let mint = DevTokenMint::new(Key::from_bytes(*key), WorldId::new(*world));
            let t = mint
                .mint(id, &[server], unix_now(), rng)
                .map_err(|e| VnNetError::Config(format!("minting a dev token: {e}")))?;
            Ok((t.to_vec(), session))
        }
        Tokens::Given(list) => list
            .get(i)
            .map(|(s, t)| (t.clone(), *s))
            .ok_or_else(|| VnNetError::Config(format!("no token for bot {i}"))),
    }
}

fn run_udp(
    cfg: &VnNetConfig,
    server: SocketAddr,
    tokens: &Tokens,
    spread_sources: bool,
) -> Result<VnNetReport, VnNetError> {
    let (frames, dt_us) = frames_for(cfg)?;
    let n = cfg.fleet.bots;
    let threads = cfg.threads.clamp(1, n.max(1));
    if n == 0 || n.div_ceil(threads) > MAX_BOTS_PER_THREAD {
        return Err(VnNetError::Config(format!(
            "bots must be in 1..={} per thread",
            MAX_BOTS_PER_THREAD
        )));
    }
    if let Tokens::Given(list) = tokens
        && list.len() < n
    {
        return Err(VnNetError::Config(format!(
            "--tokens-file holds {} tokens for {n} bots",
            list.len()
        )));
    }
    let spread = spread_sources
        && server.ip().is_loopback()
        && server.is_ipv4()
        && cfg!(target_os = "linux");
    let kernel_before = crate::sock::KernelUdp::read();
    let mut mem = MemorySamples::default();
    sample(&mut mem);
    // Build every shard's bots and sockets before the clock starts.
    let per = n.div_ceil(threads);
    let mut shards: Vec<Vec<Bot>> = Vec::with_capacity(threads);
    let mut rng = StdRng::seed_from_u64(cfg.fleet.seed);
    for t in 0..threads {
        let lo = t.saturating_mul(per);
        let hi = lo.saturating_add(per).min(n);
        let mut bots = Vec::with_capacity(hi.saturating_sub(lo));
        for i in lo..hi {
            let mut b = Bot::new(i, cfg.fleet.seed);
            let io = bot_socket(
                if spread {
                    Some(SocketAddr::new(loopback_source(i), 0))
                } else {
                    None
                },
                server,
            )?;
            let (token, session) = token_for(tokens, server, i, &mut rng)?;
            b.core
                .connect_token(&token, session, Box::new(io) as Box<dyn DatagramIo>)
                .map_err(|e| VnNetError::Config(format!("bot {i}: {e}")))?;
            bots.push(b);
        }
        shards.push(bots);
    }
    let start = Instant::now();
    let wall = Instant::now();
    let results: Vec<Result<Shard, VnNetError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = shards
            .into_iter()
            .map(|mut bots| {
                let fleet = cfg.fleet.clone();
                scope.spawn(move || -> Result<Shard, VnNetError> {
                    let mut world =
                        MockWorld::new(fleet.map.clone(), fleet.scenario, fleet.bots, fleet.seed)?;
                    let mut tracker = CrossingTracker::new(&world);
                    let mut shard = Shard::default();
                    for b in &mut bots {
                        b.started_us = 0;
                    }
                    for frame in 0..frames {
                        let due = start
                            .checked_add(Duration::from_micros(
                                frame.saturating_mul(u64::from(dt_us)),
                            ))
                            .unwrap_or(start);
                        let now_inst = Instant::now();
                        if now_inst < due {
                            std::thread::sleep(due.saturating_duration_since(now_inst));
                        } else if now_inst.saturating_duration_since(due)
                            > Duration::from_micros(u64::from(dt_us))
                        {
                            shard.late_frames = shard.late_frames.saturating_add(1);
                        }
                        let now = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                        step_world(&mut world, &mut tracker, now);
                        let t = Instant::now();
                        for b in &mut bots {
                            b.frame(&world, frame, now, dt_us);
                        }
                        shard
                            .frame
                            .record(u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX));
                    }
                    let secs = start.elapsed().as_secs_f64();
                    shard.absorb(&bots, secs);
                    let totals = tracker.totals();
                    shard.region_changes = totals.region_changes;
                    shard.group_edges = totals.group_edges;
                    for b in &mut bots {
                        b.core.disconnect(DisconnectReason::Requested);
                    }
                    Ok(shard)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(VnNetError::Config("a bot thread panicked".into())))
            })
            .collect()
    });
    let mut total = Shard::default();
    let mut first = true;
    for r in results {
        let s = r?;
        // Every thread steps an identical world: take the coverage once.
        let (rc, ge) = (s.region_changes, s.group_edges);
        total.merge(s);
        if first {
            total.region_changes = rc;
            total.group_edges = ge;
            first = false;
        }
    }
    sample(&mut mem);
    let secs = start.elapsed().as_secs_f64();
    let label = match tokens {
        Tokens::DevKey { .. } => "vn-net udp (bot-minted loopback dev tokens)",
        Tokens::Given(_) => "vn-net udp (given tokens)",
    };
    Ok(report(
        cfg,
        label,
        server.to_string(),
        threads,
        secs,
        wall.elapsed().as_secs_f64(),
        total,
        None,
        kernel_before
            .zip(crate::sock::KernelUdp::read())
            .map(|(b, a)| a.since(b)),
        mem,
    ))
}

#[allow(clippy::too_many_arguments)]
fn report(
    cfg: &VnNetConfig,
    transport: &str,
    server: String,
    threads: usize,
    secs: f64,
    wall_s: f64,
    s: Shard,
    server_stats: Option<ServerView>,
    kernel_udp: Option<crate::sock::KernelUdp>,
    memory: MemorySamples,
) -> VnNetReport {
    let bots = cfg.fleet.bots.max(1) as f64;
    let per_s = |b: u64| {
        if secs > 0.0 {
            b as f64 / secs / bots
        } else {
            0.0
        }
    };
    VnNetReport {
        tool: "vn-bot",
        version: env!("CARGO_PKG_VERSION"),
        transport: transport.to_owned(),
        server,
        scenario: cfg.fleet.scenario.name().to_owned(),
        bots: cfg.fleet.bots,
        seed: cfg.fleet.seed,
        threads,
        duration_s: secs,
        wall_s,
        connected: s.connected,
        in_session_at_end: s.in_session,
        ended: EndReasons(s.ended),
        connect_us: s.connect.summary(),
        rtt_us: s.rtt.summary(),
        frame_us: s.frame.summary(),
        late_frames: s.late_frames,
        up_bytes_per_s_per_bot: per_s(s.bytes_up),
        down_bytes_per_s_per_bot: per_s(s.bytes_down),
        down_bytes_per_s: s.down_rate.summary(),
        datagrams_up: s.dgrams_up,
        datagrams_down: s.dgrams_down,
        owner_updates: s.owner_updates,
        corrections: s.corrections,
        snapshots_in: s.snapshots_in,
        records_in: s.records_in,
        decode_errors: s.decode_errors,
        rebinds: s.rebinds,
        packets_up: s.packets_up,
        packets_lost_up: s.packets_lost_up,
        retransmits: s.retransmits,
        send_errors: s.send_errors,
        kernel_udp,
        entities: s.entities.summary(),
        server_stats,
        gateway: None,
        region_changes: s.region_changes,
        group_edges: s.group_edges,
        memory,
    }
}

impl VnNetReport {
    /// JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Human-readable text.
    pub fn to_text(&self) -> String {
        use std::fmt::Write as _;
        let mut o = String::new();
        let sum = |s: &Summary| {
            format!(
                "p50 {} p90 {} p99 {} max {} (n={})",
                s.p50, s.p90, s.p99, s.max, s.count
            )
        };
        let _ = writeln!(
            o,
            "vn-bot {} | transport: {} | server: {}",
            self.version, self.transport, self.server
        );
        let _ = writeln!(
            o,
            "scenario {} | bots {} | threads {} | {:.1} s run in {:.1} s wall | seed {}",
            self.scenario, self.bots, self.threads, self.duration_s, self.wall_s, self.seed
        );
        let _ = writeln!(
            o,
            "sessions: connected {} / {}, in session at end {}, ended {:?}",
            self.connected, self.bots, self.in_session_at_end, self.ended.0
        );
        let _ = writeln!(o, "connect (to Welcome) µs: {}", sum(&self.connect_us));
        let _ = writeln!(o, "rtt (vn-net srtt) µs:    {}", sum(&self.rtt_us));
        let _ = writeln!(
            o,
            "frame (all bots of a thread) µs: {}; late frames {}",
            sum(&self.frame_us),
            self.late_frames
        );
        let _ = writeln!(
            o,
            "traffic per bot: up {:.0} B/s, down {:.0} B/s (down distribution B/s: {}); datagrams up {} down {}",
            self.up_bytes_per_s_per_bot,
            self.down_bytes_per_s_per_bot,
            sum(&self.down_bytes_per_s),
            self.datagrams_up,
            self.datagrams_down
        );
        let _ = writeln!(
            o,
            "client: owner updates {}, corrections {}, snapshots {}, records {}, decode errors {}, rebinds {}",
            self.owner_updates,
            self.corrections,
            self.snapshots_in,
            self.records_in,
            self.decode_errors,
            self.rebinds
        );
        let _ = writeln!(
            o,
            "vn-net (bots): packets up {}, lost up {} ({:.3}%), retransmits {}, socket send errors {}",
            self.packets_up,
            self.packets_lost_up,
            if self.packets_up > 0 {
                self.packets_lost_up as f64 * 100.0 / self.packets_up as f64
            } else {
                0.0
            },
            self.retransmits,
            self.send_errors
        );
        if let Some(k) = &self.kernel_udp {
            let _ = writeln!(
                o,
                "kernel UDP over the run (system-wide): InErrors {}, RcvbufErrors {}, SndbufErrors {}",
                k.in_errors, k.rcvbuf_errors, k.sndbuf_errors
            );
        }
        let _ = writeln!(o, "remote entities per bot at end: {}", sum(&self.entities));
        if let Some(s) = &self.server_stats {
            let _ = writeln!(
                o,
                "dev-server double: sessions {} (closed {}), owner accepted {} rejected {}, snapshots {} records {}, \
                 refused sends {}, udp send drops {}, dropped auth/replay/rate {}/{}/{}",
                s.sessions_opened,
                s.sessions_closed,
                s.owner_accepted,
                s.owner_rejected,
                s.snapshots,
                s.records,
                s.send_refused,
                s.udp_send_dropped,
                s.dropped_auth,
                s.dropped_replay,
                s.dropped_rate
            );
        }
        if let Some(g) = &self.gateway {
            let _ = writeln!(
                o,
                "gateway: binds {}, authority fetches {}, owner updates accepted {} routed to the Cell {} \
                 (undecodable {}, misattributed {}), inputs rejected {} buffered {} expired {}, frames {}, \
                 snapshots acked {} lost {}, panics {}, dropped auth/replay/rate {}/{}/{}",
                g.host.binds,
                g.host.fetches,
                g.owner_updates,
                g.host.owner_items,
                g.host.owner_undecodable,
                g.host.owner_misattributed,
                g.inputs_rejected,
                g.inputs_buffered,
                g.inputs_expired,
                g.frames,
                g.snapshots_acked,
                g.snapshots_lost,
                g.panics,
                g.dropped_auth,
                g.dropped_replay,
                g.dropped_rate
            );
        }
        let _ = writeln!(
            o,
            "mock world: {} Region changes, {} group-edge crossings",
            self.region_changes, self.group_edges
        );
        if let (Some(a), Some(b)) = (self.memory.start_kib, self.memory.end_kib) {
            let _ = writeln!(
                o,
                "rss KiB: start {a} end {b} max {}",
                self.memory.max_kib.unwrap_or(b)
            );
        }
        o
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn bot_body_accelerates_within_the_limit_and_follows_its_agent() {
        let mut b = Body {
            pos: Vec3::new(0.0, 0.0, 0.0),
            vel: Vec3::new(0.0, 0.0, 0.0),
        };
        let dt = 1.0 / 60.0;
        let mut prev = b.vel;
        for i in 0..600 {
            let t = i as f32 * dt;
            // The agent cruises at 30 m/s along +x from the anchor.
            b.step(Vec3::new(30.0 * t, 0.0, 0.0), Vec3::new(30.0, 0.0, 0.0), dt);
            let dv = ((b.vel.x - prev.x).powi(2) + (b.vel.y - prev.y).powi(2)).sqrt();
            assert!(dv <= BOT_ACCEL * dt * 1.001, "step {i}: dv {dv}");
            prev = b.vel;
        }
        assert!(
            (b.vel.x - 30.0).abs() < 0.5,
            "cruise speed reached: {:?}",
            b.vel
        );
        assert!(b.vel.x <= 30.0 + 1e-3, "never faster than the agent");
        // It trails the agent by about v²/(2a) = 30 m.
        let lag = 30.0 * 599.0 * dt - b.pos.x;
        assert!((25.0..35.0).contains(&lag), "lag {lag}");
    }
    use super::*;
    use vn_mockworld::{MockMap, Scenario};

    fn cfg(bots: usize, scenario: Scenario, secs: f64) -> VnNetConfig {
        VnNetConfig {
            fleet: FleetConfig {
                bots,
                scenario,
                seed: 5,
                map: Arc::new(MockMap::builtin().unwrap()),
            },
            duration_s: secs,
            fps: 60,
            threads: 1,
            target: Target::InProcess {
                npcs: 4,
                max_visible: 16,
            },
        }
    }

    #[test]
    fn in_process_fleet_connects_and_moves_without_corrections() {
        let r = run_vn_net(&cfg(24, Scenario::Walk, 3.0)).unwrap();
        assert_eq!(r.connected, 24, "{}", r.to_text());
        assert_eq!(r.in_session_at_end, 24);
        assert!(r.ended.0.is_empty(), "{:?}", r.ended);
        assert_eq!(r.decode_errors, 0);
        let s = r.server_stats.unwrap();
        assert_eq!(s.sessions_opened, 24);
        assert_eq!(s.owner_rejected, 0, "{}", r.to_text());
        assert_eq!(r.corrections, 0);
        assert_eq!(s.dropped_auth, 0);
        // ≈ 20 Hz owner updates per bot over ~3 s.
        assert!(r.owner_updates >= 24 * 50, "{}", r.owner_updates);
        // Each bot sees the NPCs and up to 16 other avatars.
        assert!(r.entities.min >= 4 + 16, "{:?}", r.entities);
        assert!(r.records_in > 0 && r.snapshots_in > 0);
    }

    #[test]
    fn in_process_runs_are_deterministic() {
        let a = run_vn_net(&cfg(8, Scenario::Drive, 2.0)).unwrap();
        let b = run_vn_net(&cfg(8, Scenario::Drive, 2.0)).unwrap();
        assert_eq!(
            (
                a.datagrams_up,
                a.datagrams_down,
                a.owner_updates,
                a.records_in
            ),
            (
                b.datagrams_up,
                b.datagrams_down,
                b.owner_updates,
                b.records_in
            )
        );
        assert_eq!(
            a.server_stats.unwrap().records,
            b.server_stats.unwrap().records
        );
    }

    #[test]
    fn udp_rejects_too_few_given_tokens_and_bad_rates() {
        let mut c = cfg(2, Scenario::Walk, 1.0);
        c.target = Target::Udp {
            server: "127.0.0.1:9".parse().unwrap(),
            tokens: Tokens::Given(Arc::new(vec![])),
            spread_sources: false,
        };
        assert!(matches!(run_vn_net(&c), Err(VnNetError::Config(_))));
        let mut c = cfg(2, Scenario::Walk, 1.0);
        c.fps = 1;
        assert!(matches!(run_vn_net(&c), Err(VnNetError::Config(_))));
    }

    #[test]
    fn loopback_sources_are_distinct_and_loopback() {
        let a = loopback_source(0);
        let b = loopback_source(70_000);
        assert_ne!(a, b);
        assert!(a.is_loopback() && b.is_loopback());
        assert_eq!(a, IpAddr::V4(Ipv4Addr::new(127, 1, 0, 0)));
    }
}
