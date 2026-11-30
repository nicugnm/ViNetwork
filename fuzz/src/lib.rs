// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers of the ViNetwork fuzz targets (threat model §10). Every oracle failure is a `panic!` with a
//! message naming the property, so libFuzzer records the input under `fuzz/artifacts/<target>/`.

use sha2::{Digest, Sha256};

/// A keyed test MAC (64 bytes): the harness's stand-in for a signature only it can make. The fuzzer can copy a
/// MAC the harness produced, never compute one for a digest the harness did not sign.
pub fn mac64(secret: u64, digest: &[u8]) -> [u8; 64] {
    let mut h = Sha256::new();
    h.update(secret.to_le_bytes());
    h.update(digest);
    let out: [u8; 32] = h.finalize().into();
    let mut s = [0u8; 64];
    s[..32].copy_from_slice(&out);
    s[32..].copy_from_slice(&out);
    s
}

/// Splits `data` into at most `max` pieces at 0xFF 0x00 separators (a cheap multi-message framing for corpora).
pub fn split_messages(data: &[u8], max: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + 1 < data.len() && out.len() + 1 < max {
        if data[i] == 0xFF && data[i + 1] == 0x00 {
            out.push(&data[start..i]);
            start = i + 2;
            i += 2;
        } else {
            i += 1;
        }
    }
    out.push(&data[start.min(data.len())..]);
    out
}

/// A deterministic gateway (`vn_net::Server`) with one honest client, driven by hand: the honest client's
/// datagrams are captured (an on-path observer's view) and the fuzzer injects datagrams from **attacker**
/// addresses (it sees what the server sends them) and **victim** addresses (spoofed sources: it never sees what
/// the server sends there). FZ-2 and FZ-3.
#[cfg(feature = "net")]
pub mod networld {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use vn_net::crypto::{self, ConnectTokenParams, Key};
    use vn_net::server::{RouteConfig, Server, ServerConfig, ServerEvent};
    use vn_net::{Client, ClientConfig, ClientId};
    use vn_proto::PROTOCOL_ID;
    use vn_proto::netcode::{AddressList, ConnectToken, VnUserData};

    /// Server start (Unix seconds); tokens are created one second later (netcode 1.03 restart rule).
    pub const START_UNIX: u64 = 1_000_000;
    /// The only session with a token minted under the server's key.
    pub const HONEST_SESSION: u64 = 100;
    /// World id of the tokens and tickets.
    pub const WORLD_ID: u64 = 0x5EED;

    /// The gateway's address.
    pub fn server_addr() -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 1], 40_000))
    }
    /// The honest client's first address.
    pub fn honest_addr() -> SocketAddr {
        SocketAddr::from(([10, 1, 0, 1], 50_001))
    }
    /// The honest client's address after NAT re-mapping `i`.
    pub fn honest_remap(i: u8) -> SocketAddr {
        SocketAddr::from(([10, 1, 9, i % 4 + 1], 61_000 + u16::from(i % 4)))
    }
    /// Attacker-owned address `i` (8 of them).
    pub fn attacker(i: u8) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, i % 8 + 1], 40_000 + u16::from(i % 8)))
    }
    /// Spoofed victim address `i` (8 of them).
    pub fn victim(i: u8) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, i % 8 + 1], 9_000 + u16::from(i % 8)))
    }
    /// True for the victim addresses.
    pub fn is_victim(a: &SocketAddr) -> bool {
        (0..8).any(|i| victim(i) == *a)
    }
    /// Address `i` of a later honest client (4 of them): a player joining from an address an attacker may have
    /// named as the source of a spoofed REBIND (T4secu-9).
    pub fn newcomer_addr(i: u8) -> SocketAddr {
        SocketAddr::from(([100, 64, 7, i % 4 + 1], 7_000 + u16::from(i % 4)))
    }
    /// The session of newcomer `i`.
    pub fn newcomer_session(i: u8) -> u64 {
        NEWCOMER_SESSION + u64::from(i % 4)
    }
    /// First session of the later honest clients ([`newcomer_addr`]).
    pub const NEWCOMER_SESSION: u64 = 101;

    /// The server's connect-token key.
    pub fn token_key() -> Key {
        Key::from_bytes([0x11; 32])
    }
    /// A key the server does not know.
    pub fn wrong_key() -> Key {
        Key::from_bytes([0x66; 32])
    }
    /// The route-ticket key.
    pub fn route_key() -> Key {
        Key::from_bytes([0x22; 32])
    }

    /// A token for `session` under `key`, created `create` (Unix s) and living `life` s.
    pub fn token(
        key: &Key,
        session: u64,
        create: u64,
        life: u64,
        seed: u64,
    ) -> Option<ConnectToken> {
        let user_data = VnUserData {
            world_id: vn_types::WorldId::new(WORLD_ID),
            session_id: vn_types::SessionId::new(session).ok()?,
            proto_minor: 0,
            group: 1,
        }
        .encode();
        let params = ConnectTokenParams {
            protocol_id: PROTOCOL_ID,
            create_timestamp: create,
            expire_timestamp: create.saturating_add(life),
            timeout_seconds: 10,
            client_id: session,
            server_addresses: AddressList::new(vec![server_addr()]).ok()?,
            user_data,
        };
        crypto::generate_connect_token(key, &params, &mut StdRng::seed_from_u64(seed)).ok()
    }

    /// The world.
    pub struct World {
        /// Start instant.
        pub t0: Instant,
        /// Now.
        pub now: Instant,
        /// The gateway.
        pub server: Server,
        /// The honest client.
        pub client: Client,
        /// Where the honest client's datagrams come from (NAT mapping).
        pub client_addr: SocketAddr,
        /// Every address the honest client has had.
        pub honest_addrs: Vec<SocketAddr>,
        /// The honest client's datagrams (newest last, at most 64).
        pub captured: Vec<Vec<u8>>,
        /// What the server sent to attacker addresses (at most 64).
        pub attacker_inbox: Vec<(SocketAddr, Vec<u8>)>,
        /// Bytes received by the server per source.
        pub rx: HashMap<SocketAddr, u64>,
        /// Bytes sent by the server per destination.
        pub tx: HashMap<SocketAddr, u64>,
        /// Every server event so far.
        pub events: Vec<ServerEvent>,
        /// Live connections per session (Connected − Disconnected).
        pub live: HashMap<u64, i64>,
        /// The honest client's id once connected.
        pub honest_id: Option<ClientId>,
        /// Later honest clients (each with a valid token for its own session) and their addresses.
        pub newcomers: Vec<(u64, SocketAddr, Client)>,
    }

    impl World {
        /// A world whose server has REBIND enabled (`route`) or not.
        pub fn new(route: bool) -> Self {
            let t0 = Instant::now();
            let mut cfg = ServerConfig::new(PROTOCOL_ID, vec![token_key()], vec![server_addr()]);
            cfg.rng_seed = Some([3; 32]);
            cfg.max_clients = 8;
            cfg.max_pending = 64;
            cfg.history_capacity = 256;
            cfg.max_events = 4096;
            cfg.max_transmits = 4096;
            cfg.request_bucket_slots = 64;
            if route {
                cfg.route = Some(RouteConfig {
                    key: route_key(),
                    world_id: WORLD_ID,
                    gateway_id: 7,
                    ticket_lifetime_secs: 3600,
                });
            }
            // Deterministic: token expiry follows the harness's simulated instants, never the host's wall clock.
            cfg.wall_clock = vn_net::WallClock::Simulated;
            let server = match Server::new(cfg, t0, START_UNIX) {
                Ok(s) => s,
                Err(e) => panic!("harness server config refused: {e:?}"),
            };
            let mut cc = ClientConfig::new(PROTOCOL_ID);
            cc.rng_seed = Some([9; 32]);
            let mut client = Client::new(cc);
            if let Some(t) = token(&token_key(), HONEST_SESSION, START_UNIX + 1, 30, 1) {
                let _ = client.connect(t0, t);
            }
            Self {
                t0,
                now: t0,
                server,
                client,
                client_addr: honest_addr(),
                honest_addrs: vec![honest_addr()],
                captured: Vec::new(),
                attacker_inbox: Vec::new(),
                rx: HashMap::new(),
                tx: HashMap::new(),
                events: Vec::new(),
                live: HashMap::new(),
                honest_id: None,
                newcomers: Vec::new(),
            }
        }

        /// Unix seconds of the gateway's simulated clock now.
        pub fn unix_now(&self) -> u64 {
            START_UNIX.saturating_add(self.now.saturating_duration_since(self.t0).as_secs())
        }

        /// Starts a later honest client for `session` at `addr` with a fresh valid token; false if its token could
        /// not be made or the address or session is taken.
        pub fn add_newcomer(&mut self, session: u64, addr: SocketAddr) -> bool {
            if self
                .newcomers
                .iter()
                .any(|(s, a, _)| *s == session || *a == addr)
            {
                return false;
            }
            let create = self.unix_now().max(START_UNIX.saturating_add(1));
            let Some(t) = token(&token_key(), session, create, 30, session) else {
                return false;
            };
            let mut cc = ClientConfig::new(PROTOCOL_ID);
            cc.rng_seed = Some([session as u8; 32]);
            let mut c = Client::new(cc);
            if c.connect(self.now, t).is_err() {
                return false;
            }
            self.newcomers.push((session, addr, c));
            true
        }

        /// Hands `data` from `from` to the server (counted).
        pub fn inject(&mut self, from: SocketAddr, data: &[u8]) {
            let c = self.rx.entry(from).or_insert(0);
            *c = c.saturating_add(data.len() as u64);
            self.server.handle_datagram(self.now, from, data);
            self.drain();
        }

        /// Moves the honest client to another address (NAT re-mapping).
        pub fn remap(&mut self, to: SocketAddr) {
            self.client_addr = to;
            if !self.honest_addrs.contains(&to) {
                self.honest_addrs.push(to);
            }
        }

        /// Advances time by `ms`, running the honest client; `up`/`down` choose whether its datagrams reach the
        /// server and the server's reach it (loss in either direction).
        pub fn step(&mut self, ms: u64, up: bool, down: bool) {
            self.now += Duration::from_millis(ms.max(1));
            let now = self.now;
            self.client.update(now);
            while let Some(t) = self.client.poll_transmit() {
                if self.captured.len() >= 64 {
                    self.captured.remove(0);
                }
                self.captured.push(t.data.clone());
                if up {
                    let from = self.client_addr;
                    self.inject(from, &t.data);
                }
            }
            // Later honest clients: their own links never lose datagrams.
            let mut out = Vec::new();
            for (_, a, c) in &mut self.newcomers {
                c.update(now);
                while let Some(t) = c.poll_transmit() {
                    out.push((*a, t.data));
                }
                while let Some(_e) = c.poll_event() {}
            }
            for (a, d) in out {
                self.inject(a, &d);
            }
            self.server.update(now);
            self.drain_with(down);
        }

        fn drain(&mut self) {
            self.drain_with(true);
        }

        fn drain_with(&mut self, down: bool) {
            let now = self.now;
            while let Some(t) = self.server.poll_transmit() {
                let c = self.tx.entry(t.to).or_insert(0);
                *c = c.saturating_add(t.data.len() as u64);
                if t.to == self.client_addr {
                    if down {
                        self.client.handle_datagram(now, server_addr(), &t.data);
                    }
                } else if let Some((_, _, c)) =
                    self.newcomers.iter_mut().find(|(_, a, _)| *a == t.to)
                {
                    c.handle_datagram(now, server_addr(), &t.data);
                } else if (0..8).any(|i| attacker(i) == t.to) {
                    if self.attacker_inbox.len() >= 64 {
                        self.attacker_inbox.remove(0);
                    }
                    self.attacker_inbox.push((t.to, t.data));
                }
            }
            while let Some(_r) = self.server.poll_routed() {}
            while let Some(e) = self.server.poll_event() {
                match &e {
                    ServerEvent::Connected {
                        client,
                        session,
                        addr,
                        ..
                    } => {
                        let newcomer = self.newcomers.iter().find(|(s, _, _)| s == session);
                        if *session != HONEST_SESSION && newcomer.is_none() {
                            panic!(
                                "session {session} connected without a valid token (from {addr})"
                            );
                        }
                        if *session == HONEST_SESSION && !self.honest_addrs.contains(addr) {
                            panic!(
                                "the honest session connected at {addr}, never the honest client's"
                            );
                        }
                        if let Some((_, a, _)) = newcomer
                            && a != addr
                        {
                            panic!("session {session} connected at {addr}, its client is at {a}");
                        }
                        let n = self.live.entry(*session).or_insert(0);
                        *n += 1;
                        if *n > 1 {
                            panic!("session {session} connected twice at once");
                        }
                        if *session == HONEST_SESSION {
                            self.honest_id = Some(*client);
                        }
                    }
                    ServerEvent::Disconnected { session, .. } => {
                        let n = self.live.entry(*session).or_insert(0);
                        *n -= 1;
                    }
                    _ => {}
                }
                if self.events.len() < 4096 {
                    self.events.push(e);
                }
            }
            while let Some(_e) = self.client.poll_event() {}
        }

        /// Anti-amplification (S-QUIC, T9): the server never sent a spoofed victim more than 3 × what came "from"
        /// it. Victims never answer, so nothing but their spoofed datagrams can unlock more.
        pub fn check_amplification(&self) {
            for (a, sent) in &self.tx {
                if is_victim(a) {
                    let got = self.rx.get(a).copied().unwrap_or(0);
                    if *sent > got.saturating_mul(3) {
                        panic!("amplification to victim {a}: sent {sent} B for {got} B received");
                    }
                }
            }
        }
    }
}
