// SPDX-License-Identifier: MIT OR Apache-2.0
//! The gateway-facing seam: routing flags for a relay in front (T9 3× bound), the `Transport` session calls,
//! automatic TIMESYNC echoes keeping path liveness armed, link statistics, and the dev token mint.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

mod common;

use std::time::{Duration, Instant};

use common::*;
use rand::SeedableRng;
use rand::rngs::StdRng;
use vn_net::sim::{LinkConfig, SimNetwork};
use vn_net::{
    Client, ClientEvent, ClientId, DevTokenMint, RoutedTransmit, Server, ServerEvent, Transport,
};
use vn_proto::channel::ChannelId;
use vn_proto::netcode::{PacketType, Receiver};
use vn_types::{SessionId, WorldId};

struct Pair {
    net: SimNetwork,
    server: Server,
    client: Client,
    nat: std::net::SocketAddr,
    now: Instant,
    routed: Vec<RoutedTransmit>,
    server_events: Vec<ServerEvent>,
    client_events: Vec<ClientEvent>,
}

impl Pair {
    fn new(auto_echo: bool) -> Self {
        let t0 = Instant::now();
        let server = Server::new(server_config(), t0, START_UNIX).unwrap();
        let mut cfg = client_config(9);
        cfg.auto_timesync_echo = auto_echo;
        let mut client = Client::new(cfg);
        client
            .connect(t0, token_for(&token_key(), 77, vec![server_addr()], 1))
            .unwrap();
        Self {
            net: SimNetwork::new(5, LinkConfig::ideal(Duration::from_millis(10))),
            server,
            client,
            nat: client_addr(1),
            now: t0,
            routed: Vec::new(),
            server_events: Vec::new(),
            client_events: Vec::new(),
        }
    }

    fn step(&mut self, dt: Duration) {
        self.now += dt;
        let now = self.now;
        for d in self.net.deliver(now) {
            if d.to == server_addr() {
                Transport::handle_datagram(&mut self.server, now, d.from, &d.data);
            } else {
                self.client.handle_datagram(now, d.from, &d.data);
            }
        }
        Transport::update(&mut self.server, now);
        while let Some(r) = Transport::poll_routed(&mut self.server) {
            self.net
                .send(now, server_addr(), r.transmit.to, r.transmit.data.clone());
            self.routed.push(r);
        }
        while let Some(e) = Transport::poll_event(&mut self.server) {
            self.server_events.push(e);
        }
        self.client.update(now);
        while let Some(t) = self.client.poll_transmit() {
            self.net.send(now, self.nat, t.to, t.data);
        }
        while let Some(e) = self.client.poll_event() {
            self.client_events.push(e);
        }
    }

    fn run(&mut self, total: Duration) {
        let end = self.now + total;
        while self.now < end {
            self.step(Duration::from_millis(10));
        }
    }

    fn client_id(&self) -> ClientId {
        self.server_events
            .iter()
            .find_map(|e| match e {
                ServerEvent::Connected { client, .. } => Some(*client),
                _ => None,
            })
            .expect("connected")
    }
}

fn packet_type(datagram: &[u8]) -> PacketType {
    vn_proto::netcode::parse_encrypted(datagram, Receiver::Client)
        .unwrap()
        .packet_type
}

#[test]
fn routing_flags_vouch_only_for_connected_paths() {
    let mut p = Pair::new(true);
    p.run(Duration::from_millis(500));
    let id = p.client_id();
    assert_eq!(ClientId::new(id.slot(), id.generation()), id);
    // The challenge went to a half-open mapping: not vouched for. Everything after CONNECTED is.
    let challenge = p
        .routed
        .iter()
        .find(|r| packet_type(&r.transmit.data) == PacketType::ConnectionChallenge)
        .unwrap();
    assert!(!challenge.validated && !challenge.close);
    let keep_alives: Vec<_> = p
        .routed
        .iter()
        .filter(|r| packet_type(&r.transmit.data) == PacketType::KeepAlive)
        .collect();
    assert!(!keep_alives.is_empty());
    assert!(keep_alives.iter().all(|r| r.validated && !r.close));
    // Local disconnect: ten redundant packets, only the last one closes the relay flow.
    let before = p.routed.len();
    Transport::disconnect(&mut p.server, id);
    p.step(Duration::from_millis(10));
    let disc: Vec<_> = p.routed[before..]
        .iter()
        .filter(|r| packet_type(&r.transmit.data) == PacketType::Disconnect)
        .collect();
    assert_eq!(disc.len(), 10);
    assert!(disc.iter().all(|r| r.validated));
    assert_eq!(disc.iter().filter(|r| r.close).count(), 1);
    assert!(disc.last().unwrap().close);
}

#[test]
fn transport_session_calls_and_auto_echo_keep_the_path_live() {
    let mut p = Pair::new(true);
    p.run(Duration::from_millis(500));
    let id = p.client_id();
    let t: &mut dyn Transport = &mut p.server;
    assert!(t.mark_bound(id));
    assert!(t.route_ticket(p.now, id).is_some());
    assert_eq!(t.client_addr(id), Some(p.nat));
    // TIMESYNC every 500 ms for 5 s: the client answers by itself, so the path never stalls.
    for i in 0..10u32 {
        Transport::send_timesync(&mut p.server, p.now, id, 0, i, 0).unwrap();
        Transport::send(
            &mut p.server,
            id,
            ChannelId::Control,
            b"\x00\x05\x01\x00\x01",
        )
        .unwrap();
        p.run(Duration::from_millis(500));
    }
    assert!(
        !p.server_events
            .iter()
            .any(|e| matches!(e, ServerEvent::PathStalled { .. }))
    );
    let echoes = p
        .server_events
        .iter()
        .filter(|e| {
            matches!(e, ServerEvent::Chunk { chunk_type, .. } if *chunk_type == vn_proto::vnp::chunk_type::TIMESYNC)
        })
        .count();
    assert!(echoes >= 9, "{echoes}");
    let msgs = p
        .client_events
        .iter()
        .filter(|e| {
            matches!(
                e,
                ClientEvent::Message {
                    channel: ChannelId::Control,
                    ..
                }
            )
        })
        .count();
    assert_eq!(msgs, 10);
    let stats = Transport::link_stats(&p.server, id).unwrap();
    assert!(stats.srtt.is_some() && stats.min_rtt.is_some());
    assert!(stats.packets_sent > 0);
    assert!(stats.loss_ratio() < 0.01);
}

#[test]
fn without_echoes_the_path_stalls() {
    let mut p = Pair::new(false);
    p.run(Duration::from_millis(500));
    let id = p.client_id();
    Transport::send_timesync(&mut p.server, p.now, id, 0, 0, 0).unwrap();
    p.run(Duration::from_secs(3));
    assert!(
        p.server_events
            .iter()
            .any(|e| matches!(e, ServerEvent::PathStalled { .. }))
    );
}

#[test]
fn dev_tokens_connect() {
    let t0 = Instant::now();
    let mint = DevTokenMint::new(token_key(), WorldId::new(WORLD_ID));
    let local: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
    let mut cfg = server_config();
    cfg.public_addresses = vec![local];
    let mut server = Server::new(cfg, t0, START_UNIX).unwrap();
    let bytes = mint
        .mint(
            SessionId::new(5).unwrap(),
            &[local],
            START_UNIX + 1,
            &mut StdRng::seed_from_u64(3),
        )
        .unwrap();
    let mut client = Client::new(client_config(1));
    client.connect_bytes(t0, &bytes).unwrap();
    let mut net = SimNetwork::new(1, LinkConfig::ideal(Duration::from_millis(5)));
    let nat = client_addr(1);
    let mut now = t0;
    let mut connected = None;
    for _ in 0..100 {
        now += Duration::from_millis(10);
        for d in net.deliver(now) {
            if d.to == local {
                server.handle_datagram(now, d.from, &d.data);
            } else {
                client.handle_datagram(now, d.from, &d.data);
            }
        }
        server.update(now);
        while let Some(t) = server.poll_transmit() {
            net.send(now, local, t.to, t.data);
        }
        while let Some(e) = server.poll_event() {
            if let ServerEvent::Connected {
                session, user_data, ..
            } = e
            {
                connected = Some((session, user_data));
            }
        }
        client.update(now);
        while let Some(t) = client.poll_transmit() {
            net.send(now, nat, t.to, t.data);
        }
    }
    let (session, ud) = connected.expect("dev token connects");
    assert_eq!(session, 5);
    let ud = vn_proto::netcode::VnUserData::decode(&ud).unwrap();
    assert_eq!(ud.world_id, WorldId::new(WORLD_ID));
}
