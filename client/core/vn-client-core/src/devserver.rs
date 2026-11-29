// SPDX-License-Identifier: MIT OR Apache-2.0
//! **Test double** of the server side of the dev wire (feature `dev-server`).
//!
//! Not a server crate and not the framework's server: it stands in for `vn-server`'s relay → gateway → cell path
//! only so the client core, `vn-mock-client` and tests can run end to end while those crates are placeholders
//! (wave-1 NEEDS). It does what the client contract needs and nothing more: Hello → Welcome, an owned avatar per
//! session (Spawn with the own-avatar flag, OwnershipGrant), a few deterministic server-driven NPCs, 20 Hz
//! snapshots, 1 Hz keyframes (Spawn/Grant resends, since the dev wire is unreliable), owner-update validation with
//! the ADR-0003 §D8 single-update bound (`≤ 2·v_max·Δt + 0.5 m`, else Correction), Ping/Pong, timeouts.
//! TODO(M1-integration): delete once `vn-server run` serves `vn-mock-client` over vn-net.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use vn_types::{Vec3, WireEntityId};

use crate::interp::TICK_HZ;
use crate::math::{Quat, Transform, length, sub};
use crate::reconcile::seq_newer;
use crate::wire::{self, Direction, MAX_SNAPSHOT_ENTRIES, Msg, SPAWN_FLAG_OWN_AVATAR};

/// Peer key chosen by the embedding loop.
pub type PeerId = u64;

/// Most sessions the double holds [INVENTED].
pub const MAX_SESSIONS: usize = 64;
/// Snapshot interval (20 Hz).
pub const SNAPSHOT_INTERVAL_US: u64 = 50_000;
/// Keyframe interval.
pub const KEYFRAME_INTERVAL_US: u64 = 1_000_000;
/// Session timeout.
pub const SESSION_TIMEOUT_US: u64 = 10_000_000;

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
}

impl Default for DevServerConfig {
    fn default() -> Self {
        Self {
            npcs: 4,
            v_max: 12.0,
            spawn: Vec3::ZERO,
            up_hz: 20,
        }
    }
}

/// Counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevServerStats {
    /// Sessions opened.
    pub sessions_opened: u64,
    /// Sessions closed (Bye or timeout).
    pub sessions_closed: u64,
    /// Owner updates accepted.
    pub owner_accepted: u64,
    /// Owner updates rejected (a Correction was sent).
    pub owner_rejected: u64,
    /// Datagrams refused.
    pub decode_errors: u64,
    /// Snapshots sent.
    pub snapshots: u64,
}

#[derive(Debug, Clone)]
struct Session {
    session: u64,
    avatar: WireEntityId,
    epoch: u16,
    transform: Transform,
    last_owner_us: u64,
    last_seq: Option<u16>,
    last_recv_us: u64,
    /// Accepted moves in the last second (time, metres): the ADR-0003 §D8 path budget.
    path: VecDeque<(u64, f32)>,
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
            rotation: {
                let h = (th + core::f32::consts::FRAC_PI_2) * 0.5;
                Quat {
                    x: 0.0,
                    y: 0.0,
                    z: h.sin(),
                    w: h.cos(),
                }
            },
            velocity: Vec3::new(
                -self.radius * self.omega * s,
                self.radius * self.omega * c,
                0.0,
            ),
        }
    }
}

/// The double. Pure state machine: the caller feeds datagrams and time and sends what lands in `out`.
#[derive(Debug, Clone)]
pub struct DevServer {
    cfg: DevServerConfig,
    start_us: Option<u64>,
    tick: u32,
    next_wire: u64,
    next_session: u64,
    sessions: BTreeMap<PeerId, Session>,
    npcs: Vec<Npc>,
    last_snapshot_us: Option<u64>,
    last_keyframe_us: Option<u64>,
    stats: DevServerStats,
}

type Out = Vec<(PeerId, Vec<u8>)>;

fn push(out: &mut Out, peer: PeerId, session: u64, msg: &Msg) {
    if let Ok(b) = wire::encode(session, msg) {
        out.push((peer, b));
    }
}

impl DevServer {
    /// A server with `cfg.npcs` NPCs (deterministic layout).
    pub fn new(cfg: DevServerConfig) -> DevServer {
        let mut s = DevServer {
            start_us: None,
            tick: 0,
            next_wire: 1000,
            next_session: 1,
            sessions: BTreeMap::new(),
            npcs: Vec::new(),
            last_snapshot_us: None,
            last_keyframe_us: None,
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
        s
    }

    fn alloc_wire(&mut self) -> Option<WireEntityId> {
        let id = WireEntityId::new(self.next_wire).ok()?;
        self.next_wire = self.next_wire.saturating_add(1);
        Some(id)
    }

    /// Counters.
    pub fn stats(&self) -> DevServerStats {
        self.stats
    }

    /// Open sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Current tick.
    pub fn tick(&self) -> u32 {
        self.tick
    }

    /// Last accepted avatar transform of the session at `peer`.
    pub fn avatar_transform(&self, peer: PeerId) -> Option<Transform> {
        self.sessions.get(&peer).map(|s| s.transform)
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

    /// Wire id of the avatar of the session at `peer`.
    pub fn avatar_id(&self, peer: PeerId) -> Option<WireEntityId> {
        self.sessions.get(&peer).map(|s| s.avatar)
    }

    fn sync_tick(&mut self, now_us: u64) {
        let start = *self.start_us.get_or_insert(now_us);
        let ticks = now_us.saturating_sub(start).saturating_mul(TICK_HZ as u64) / 1_000_000;
        self.tick = u32::try_from(ticks.saturating_add(1)).unwrap_or(u32::MAX);
    }

    fn spawn_msgs_for(&self, peer: PeerId, out: &mut Out) {
        let Some(me) = self.sessions.get(&peer) else {
            return;
        };
        push(
            out,
            peer,
            me.session,
            &Msg::Spawn {
                id: me.avatar,
                kind: 1,
                model: 1,
                flags: SPAWN_FLAG_OWN_AVATAR,
                tick: self.tick,
                transform: me.transform,
            },
        );
        push(
            out,
            peer,
            me.session,
            &Msg::Grant {
                id: me.avatar,
                epoch: me.epoch,
            },
        );
        for n in &self.npcs {
            push(
                out,
                peer,
                me.session,
                &Msg::Spawn {
                    id: n.id,
                    kind: n.kind,
                    model: n.model,
                    flags: 0,
                    tick: self.tick,
                    transform: n.transform(self.tick),
                },
            );
        }
        for (p, s) in &self.sessions {
            if *p != peer {
                push(
                    out,
                    peer,
                    me.session,
                    &Msg::Spawn {
                        id: s.avatar,
                        kind: 1,
                        model: 1,
                        flags: 0,
                        tick: self.tick,
                        transform: s.transform,
                    },
                );
            }
        }
    }

    fn close(&mut self, peer: PeerId, out: &mut Out) {
        if let Some(gone) = self.sessions.remove(&peer) {
            self.stats.sessions_closed = self.stats.sessions_closed.saturating_add(1);
            for (p, s) in &self.sessions {
                push(out, *p, s.session, &Msg::Despawn { id: gone.avatar });
            }
        }
    }

    /// Handle one datagram from `peer` at local time `now_us`.
    pub fn handle(&mut self, peer: PeerId, bytes: &[u8], now_us: u64, out: &mut Out) {
        self.sync_tick(now_us);
        let Ok((header_session, msg)) = wire::decode(bytes, Direction::ToServer) else {
            self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
            return;
        };
        if let Msg::Hello { .. } = msg {
            if let Some(s) = self.sessions.get(&peer) {
                let session = s.session;
                self.welcome(peer, session, out);
                return;
            }
            if self.sessions.len() >= MAX_SESSIONS {
                push(
                    out,
                    peer,
                    0,
                    &Msg::Kick {
                        reason: "dev server full".into(),
                    },
                );
                return;
            }
            let Some(avatar) = self.alloc_wire() else {
                return;
            };
            let session = self.next_session;
            self.next_session = self.next_session.saturating_add(1);
            let idx = self.sessions.len() as f32;
            let spawn = Transform::at(Vec3::new(
                self.cfg.spawn.x + 2.0 * idx,
                self.cfg.spawn.y,
                self.cfg.spawn.z,
            ));
            self.sessions.insert(
                peer,
                Session {
                    session,
                    avatar,
                    epoch: 1,
                    transform: spawn,
                    last_owner_us: now_us,
                    last_seq: None,
                    last_recv_us: now_us,
                    path: VecDeque::new(),
                },
            );
            self.stats.sessions_opened = self.stats.sessions_opened.saturating_add(1);
            self.welcome(peer, session, out);
            for (p, s) in &self.sessions {
                if *p != peer {
                    push(
                        out,
                        *p,
                        s.session,
                        &Msg::Spawn {
                            id: avatar,
                            kind: 1,
                            model: 1,
                            flags: 0,
                            tick: self.tick,
                            transform: spawn,
                        },
                    );
                }
            }
            return;
        }
        let v_max = self.cfg.v_max;
        let tick = self.tick;
        let Some(s) = self.sessions.get_mut(&peer) else {
            self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
            return;
        };
        if header_session != s.session {
            self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
            return;
        }
        s.last_recv_us = now_us;
        match msg {
            Msg::Owner {
                id,
                epoch,
                seq,
                transform,
            } => {
                if id != s.avatar
                    || epoch != s.epoch
                    || s.last_seq.is_some_and(|l| !seq_newer(seq, l))
                {
                    return;
                }
                s.last_seq = Some(seq);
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
                    let c = Msg::Correction {
                        id,
                        epoch,
                        seq,
                        transform: s.transform,
                    };
                    push(out, peer, s.session, &c);
                }
            }
            Msg::Ping { client_time_us } => {
                push(
                    out,
                    peer,
                    s.session,
                    &Msg::Pong {
                        client_time_us,
                        tick,
                    },
                );
            }
            Msg::Bye => self.close(peer, out),
            _ => {}
        }
    }

    fn welcome(&mut self, peer: PeerId, session: u64, out: &mut Out) {
        push(
            out,
            peer,
            session,
            &Msg::Welcome {
                session,
                tick: self.tick,
                up_hz: self.cfg.up_hz,
                interp_min_ms: 66,
                interp_max_ms: 200,
            },
        );
        self.spawn_msgs_for(peer, out);
    }

    /// Advance to `now_us`: snapshots at 20 Hz, keyframes at 1 Hz, timeouts.
    pub fn advance(&mut self, now_us: u64, out: &mut Out) {
        self.sync_tick(now_us);
        let timed_out: Vec<PeerId> = self
            .sessions
            .iter()
            .filter(|(_, s)| now_us.saturating_sub(s.last_recv_us) > SESSION_TIMEOUT_US)
            .map(|(p, _)| *p)
            .collect();
        for p in timed_out {
            self.close(p, out);
        }
        if self
            .last_keyframe_us
            .is_none_or(|t| now_us.saturating_sub(t) >= KEYFRAME_INTERVAL_US)
        {
            self.last_keyframe_us = Some(now_us);
            let peers: Vec<PeerId> = self.sessions.keys().copied().collect();
            for p in peers {
                self.spawn_msgs_for(p, out);
            }
        }
        if self
            .last_snapshot_us
            .is_some_and(|t| now_us.saturating_sub(t) < SNAPSHOT_INTERVAL_US)
        {
            return;
        }
        self.last_snapshot_us = Some(now_us);
        let tick = self.tick;
        for (peer, me) in &self.sessions {
            let mut entries: Vec<(WireEntityId, Transform)> = self
                .npcs
                .iter()
                .map(|n| (n.id, n.transform(tick)))
                .collect();
            entries.extend(
                self.sessions
                    .iter()
                    .filter(|(p, _)| *p != peer)
                    .map(|(_, s)| (s.avatar, s.transform)),
            );
            for chunk in entries.chunks(MAX_SNAPSHOT_ENTRIES) {
                push(
                    out,
                    *peer,
                    me.session,
                    &Msg::Snapshot {
                        tick,
                        entries: chunk.to_vec(),
                    },
                );
                self.stats.snapshots = self.stats.snapshots.saturating_add(1);
            }
        }
    }
}

/// The double on a loopback UDP socket, in its own thread (wall clock).
pub struct UdpDevServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<DevServerStats>>,
}

impl UdpDevServer {
    /// Bind `127.0.0.1:0` and serve until [`UdpDevServer::stop`].
    pub fn spawn(cfg: DevServerConfig) -> io::Result<UdpDevServer> {
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        sock.set_read_timeout(Some(Duration::from_millis(2)))?;
        let addr = sock.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::Builder::new()
            .name("vn-dev-server".into())
            .spawn(move || serve(sock, cfg, &stop2))?;
        Ok(UdpDevServer {
            addr,
            stop,
            thread: Some(thread),
        })
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stop and return the counters.
    pub fn stop(mut self) -> DevServerStats {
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

fn serve(sock: UdpSocket, cfg: DevServerConfig, stop: &AtomicBool) -> DevServerStats {
    let started = Instant::now();
    let mut server = DevServer::new(cfg);
    let mut peers: BTreeMap<SocketAddr, PeerId> = BTreeMap::new();
    let mut addrs: BTreeMap<PeerId, SocketAddr> = BTreeMap::new();
    let mut next_peer: PeerId = 1;
    let mut buf = vec![0u8; wire::MAX_DATAGRAM];
    let mut out: Out = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let now = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let peer = match peers.get(&from) {
                    Some(p) => Some(*p),
                    // Bound the address map (the double serves loopback only, but stays bounded anyway).
                    None if peers.len() < MAX_SESSIONS * 4 => {
                        let p = next_peer;
                        next_peer = next_peer.saturating_add(1);
                        peers.insert(from, p);
                        addrs.insert(p, from);
                        Some(p)
                    }
                    None => None,
                };
                if let (Some(peer), Some(bytes)) = (peer, buf.get(..n)) {
                    server.handle(peer, bytes, now, &mut out);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => {}
        }
        server.advance(now, &mut out);
        for (peer, bytes) in out.drain(..) {
            if let Some(a) = addrs.get(&peer) {
                let _ = sock.send_to(&bytes, a);
            }
        }
    }
    server.stats()
}
