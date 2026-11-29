// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared test harness: a simulated world (server + clients over `SimNetwork`, with a NAT model) and a raw,
//! hand-driven "hostile" client that knows its session keys and can craft any packet.
#![allow(
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand::SeedableRng;
use rand::rngs::StdRng;
use vn_net::crypto::{self, ConnectTokenParams, Key};
use vn_net::packet::{open_packet, seal_packet};
use vn_net::server::{RouteConfig, Server, ServerConfig, ServerEvent};
use vn_net::sim::{LinkConfig, SimNetwork};
use vn_net::{Client, ClientConfig, ClientEvent};
use vn_proto::PROTOCOL_ID;
use vn_proto::netcode::{
    self, AddressList, ChallengeBody, ConnectToken, PacketType, Receiver, VnUserData,
};

pub const START_UNIX: u64 = 1_000_000;
pub const WORLD_ID: u64 = 0x5EED;
pub const GATEWAY_ID: u32 = 7;

pub fn server_addr() -> SocketAddr {
    "10.0.0.1:40000".parse().unwrap()
}

pub fn client_addr(i: u16) -> SocketAddr {
    SocketAddr::from(([10, 1, (i >> 8) as u8, (i & 0xFF) as u8], 50_000 + i))
}

pub fn token_key() -> Key {
    Key::from_bytes([0x11; 32])
}

pub fn route_key() -> Key {
    Key::from_bytes([0x22; 32])
}

pub fn user_data(session: u64) -> [u8; 256] {
    VnUserData {
        world_id: vn_types::WorldId::new(WORLD_ID),
        session_id: vn_types::SessionId::new(session).unwrap(),
        proto_minor: 0,
        group: 1,
    }
    .encode()
}

/// A token issued one second after the server start (the netcode 1.03 restart rule needs that).
pub fn token_for(key: &Key, session: u64, addrs: Vec<SocketAddr>, seed: u64) -> ConnectToken {
    token_at(key, session, addrs, seed, START_UNIX + 1, 30)
}

pub fn token_at(
    key: &Key,
    session: u64,
    addrs: Vec<SocketAddr>,
    seed: u64,
    create: u64,
    life: u64,
) -> ConnectToken {
    let params = ConnectTokenParams {
        protocol_id: PROTOCOL_ID,
        create_timestamp: create,
        expire_timestamp: create + life,
        timeout_seconds: 10,
        client_id: session,
        server_addresses: AddressList::new(addrs).unwrap(),
        user_data: user_data(session),
    };
    crypto::generate_connect_token(key, &params, &mut StdRng::seed_from_u64(seed)).unwrap()
}

pub fn server_config() -> ServerConfig {
    let mut cfg = ServerConfig::new(PROTOCOL_ID, vec![token_key()], vec![server_addr()]);
    cfg.rng_seed = Some([3; 32]);
    cfg.max_clients = 64;
    cfg.route = Some(RouteConfig {
        key: route_key(),
        world_id: WORLD_ID,
        gateway_id: GATEWAY_ID,
        ticket_lifetime_secs: 3600,
    });
    cfg
}

pub fn client_config(seed: u8) -> ClientConfig {
    let mut c = ClientConfig::new(PROTOCOL_ID);
    c.rng_seed = Some([seed; 32]);
    c
}

pub struct SimClient {
    pub client: Client,
    /// The address the server sees (NAT mapping).
    pub nat: SocketAddr,
    pub events: Vec<ClientEvent>,
}

pub struct World {
    pub net: SimNetwork,
    pub server: Server,
    pub clients: Vec<SimClient>,
    pub t0: Instant,
    pub now: Instant,
    pub server_events: Vec<ServerEvent>,
}

impl World {
    pub fn new(link: LinkConfig, seed: u64) -> Self {
        Self::with_config(link, seed, server_config())
    }

    pub fn with_config(link: LinkConfig, seed: u64, cfg: ServerConfig) -> Self {
        let t0 = Instant::now();
        Self {
            net: SimNetwork::new(seed, link),
            server: Server::new(cfg, t0, START_UNIX).unwrap(),
            clients: Vec::new(),
            t0,
            now: t0,
            server_events: Vec::new(),
        }
    }

    pub fn add_client(&mut self, seed: u8, token: ConnectToken) -> usize {
        let i = self.clients.len();
        let mut client = Client::new(client_config(seed));
        client.connect(self.now, token).unwrap();
        self.clients.push(SimClient {
            client,
            nat: client_addr(u16::try_from(i).unwrap() + 1),
            events: Vec::new(),
        });
        i
    }

    /// Advances by `dt`: delivers due datagrams, updates every endpoint, sends what they produced.
    pub fn step(&mut self, dt: Duration) {
        self.now += dt;
        let now = self.now;
        for d in self.net.deliver(now) {
            if self.server_listens(d.to) {
                self.server.handle_datagram(now, d.from, &d.data);
            } else if let Some(c) = self.clients.iter_mut().find(|c| c.nat == d.to) {
                c.client.handle_datagram(now, d.from, &d.data);
            }
        }
        self.server.update(now);
        while let Some(t) = self.server.poll_transmit() {
            self.net.send(now, server_addr(), t.to, t.data);
        }
        while let Some(e) = self.server.poll_event() {
            self.server_events.push(e);
        }
        for c in &mut self.clients {
            c.client.update(now);
            while let Some(t) = c.client.poll_transmit() {
                self.net.send(now, c.nat, t.to, t.data);
            }
            while let Some(e) = c.client.poll_event() {
                c.events.push(e);
            }
        }
    }

    fn server_listens(&self, a: SocketAddr) -> bool {
        a.ip() == server_addr().ip()
    }

    pub fn run(&mut self, total: Duration, dt: Duration) {
        let end = self.now + total;
        while self.now < end {
            self.step(dt);
        }
    }

    /// Runs until `pred` holds or `limit` elapses; returns whether it held.
    pub fn run_until(
        &mut self,
        limit: Duration,
        dt: Duration,
        mut pred: impl FnMut(&mut World) -> bool,
    ) -> bool {
        let end = self.now + limit;
        while self.now < end {
            self.step(dt);
            if pred(self) {
                return true;
            }
        }
        false
    }

    pub fn connected_ids(&self) -> Vec<vn_net::ClientId> {
        self.server_events
            .iter()
            .filter_map(|e| match e {
                ServerEvent::Connected { client, .. } => Some(*client),
                _ => None,
            })
            .collect()
    }
}

/// A hand-driven client with known keys (to craft hostile packets).
pub struct RawSession {
    pub addr: SocketAddr,
    pub c2s: Key,
    pub s2c: Key,
    pub seq: u64,
}

impl RawSession {
    pub fn seal(&mut self, ty: PacketType, body: &[u8]) -> Vec<u8> {
        let seq = self.seq;
        self.seq += 1;
        seal_packet(&self.c2s, PROTOCOL_ID, ty, seq, None, body).unwrap()
    }

    pub fn open(&self, datagram: &[u8]) -> Option<(PacketType, u64, Vec<u8>)> {
        let p = netcode::parse_encrypted(datagram, Receiver::Client).ok()?;
        let body = open_packet(&self.s2c, PROTOCOL_ID, &p)?;
        Some((p.packet_type, p.sequence, body.as_slice().to_vec()))
    }
}

/// Completes the handshake directly against `server` and returns the session keys.
pub fn raw_handshake(
    server: &mut Server,
    now: Instant,
    from: SocketAddr,
    token: &ConnectToken,
    salt: [u8; 8],
) -> RawSession {
    let req = netcode::write_connection_request(
        PROTOCOL_ID,
        token.expire_timestamp,
        &token.nonce,
        &token.encrypted_private,
        &salt,
    );
    server.handle_datagram(now, from, &req);
    let ch = server.poll_transmit().expect("challenge");
    assert_eq!(ch.to, from);
    let p = netcode::parse_encrypted(&ch.data, Receiver::Client).unwrap();
    assert_eq!(p.packet_type, PacketType::ConnectionChallenge);
    let nonce = p.server_nonce.unwrap();
    let s2c = crypto::derive_connection_key(&token.server_to_client_key, &salt, &nonce);
    let c2s = crypto::derive_connection_key(&token.client_to_server_key, &salt, &nonce);
    let body = open_packet(&s2c, PROTOCOL_ID, &p).unwrap();
    let challenge = ChallengeBody::decode(body.as_slice()).unwrap();
    let mut sess = RawSession {
        addr: from,
        c2s,
        s2c,
        seq: 0,
    };
    let resp = sess.seal(PacketType::ConnectionResponse, &challenge.encode());
    server.handle_datagram(now, from, &resp);
    let ka = server.poll_transmit().expect("keep-alive");
    let (ty, _, _) = sess.open(&ka.data).unwrap();
    assert_eq!(ty, PacketType::KeepAlive);
    sess
}

pub fn drain_server(server: &mut Server) -> (Vec<vn_net::Transmit>, Vec<ServerEvent>) {
    let t = std::iter::from_fn(|| server.poll_transmit()).collect();
    let e = std::iter::from_fn(|| server.poll_event()).collect();
    (t, e)
}
