// SPDX-License-Identifier: MIT OR Apache-2.0
//! Network seam over real loopback UDP: client (`vn_net::Client` on a tokio socket) → relay (`vn_relay::RelayServer`,
//! in-process port as in the cluster of one, ADR-0002 §D2.7) → gateway (`vn_gateway::Edge` over `vn_net::Server`)
//! and back through `RelayHandle::send_down` with the server's routing flags.
//!
//! Covers the netcode handshake through the relay (half-open flow, then validated by the gateway), `Hello` /
//! `SessionBind` / `Welcome`, Spawn and SNAPSHOT deltas against acked baselines, the route ticket opening at the relay
//! with the relay's own key, and a NAT rebinding: the client moves to a new socket, REBINDs through the relay (ticket
//! opened by the relay, provisional flow under the 3× bound), answers the PATH challenge, and the gateway promotes
//! the path and sends a fresh `RouteTicket` on CONTROL.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use rand::SeedableRng;
use rand::rngs::StdRng;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Receiver;
use vn_gateway::{BindResult, Edge, EdgeOutput, Effect};
use vn_net::{Client, ClientConfig, ClientEvent, ClientState, DevTokenMint, Server};
use vn_relay::{
    ChannelPort, DownstreamPacket, GatewaySelectKey, Relay, RelayConfig, RelayHandle, RelayId,
    RelayKeys, RelayServer, RouteTicketKey, UpstreamPacket,
};
use vn_types::PlayerId;

struct Rig {
    _relay: RelayServer,
    handle: RelayHandle,
    up: Receiver<UpstreamPacket>,
    edge: Edge<Server>,
    client: Client,
    sock: UdpSocket,
    model: ClientModel,
    cell: CellStream,
    last_tick: Instant,
    ticket_set: bool,
    down_refused: usize,
    outputs: Vec<EdgeOutput>,
}

impl Rig {
    async fn new() -> Self {
        let mut relay = Relay::new(
            RelayConfig::new(RelayId(1), WORLD),
            RelayKeys {
                route: RouteTicketKey::new(&route_key_bytes()),
                select: GatewaySelectKey::new([0x77; 32]),
                membership: None,
                allow_map: None,
            },
            Instant::now(),
        );
        // Cluster of one: relay and gateway share the edge child, no signed membership needed.
        relay.set_live_gateways(vec![GW]);
        let (port, up) = ChannelPort::new(4096);
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let relay = RelayServer::start(relay, vec![listener], Arc::new(port));
        let handle = relay.handle();
        let unix = unix_now();
        // The gateway answers for the relay listener address the token lists (netcode "server address").
        let edge = edge(relay_addr, Instant::now(), unix - 1);
        let token = DevTokenMint::new(token_key(), WORLD)
            .mint(
                sid(4242),
                &[relay_addr],
                unix,
                &mut StdRng::seed_from_u64(11),
            )
            .unwrap();
        let mut client = Client::new(ClientConfig::new(vn_proto::PROTOCOL_ID));
        client.connect_bytes(Instant::now(), &token).unwrap();
        Self {
            _relay: relay,
            handle,
            up,
            edge,
            client,
            sock: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            model: ClientModel::default(),
            cell: CellStream::new(4),
            last_tick: Instant::now(),
            ticket_set: false,
            down_refused: 0,
            outputs: Vec::new(),
        }
    }

    /// One pass of every loop: relay → gateway, gateway clocks, gateway → relay → client, client clocks.
    fn pump(&mut self) {
        let now = Instant::now();
        while let Ok(up) = self.up.try_recv() {
            assert_eq!(up.gateway, GW);
            self.edge.handle_datagram(now, up.src, &up.datagram);
        }
        if self.cell.player.is_some()
            && now.duration_since(self.last_tick) >= Duration::from_micros(33_333)
        {
            self.last_tick = now;
            let d = self.cell.next();
            self.edge.gateway_mut().on_cell_delta(&d, now);
        }
        self.edge.update(now);
        while let Some(r) = self.edge.poll_routed() {
            let p = DownstreamPacket {
                gateway: GW,
                dst: r.transmit.to,
                validated: r.validated,
                close: r.close,
                datagram: r.transmit.data,
            };
            if self.handle.send_down(&p).is_err() {
                self.down_refused += 1;
            }
        }
        for o in self.edge.drain() {
            if let EdgeOutput::Gateway(Effect::SessionBind { session, .. }) = &o {
                let s = *session;
                self.edge.on_session_bind(
                    s,
                    BindResult::Bound {
                        player: PlayerId::new(9).unwrap(),
                        class_k: 128,
                    },
                    now,
                );
                self.cell.player = Some((eid(1), s));
            }
            self.outputs.push(o);
        }
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = self.sock.try_recv_from(&mut buf) {
            self.client.handle_datagram(now, from, &buf[..n]);
        }
        self.client.update(now);
        while let Some(t) = self.client.poll_transmit() {
            let _ = self.sock.try_send_to(&t.data, t.to);
        }
        let q = self.edge.gateway().config().kin_quant;
        while let Some(e) = self.client.poll_event() {
            self.model.on_event(&e, &q);
            if let ClientEvent::Connected { .. } = e {
                self.client
                    .send(vn_proto::ChannelId::Control, &hello_bytes())
                    .unwrap();
            }
            if !self.ticket_set
                && let Some(t) = self.model.welcome.as_ref().and_then(|w| w.ticket())
            {
                self.client.set_route_ticket(*t);
                self.ticket_set = true;
            }
        }
    }

    async fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&Self) -> bool) -> bool {
        let end = Instant::now() + limit;
        while Instant::now() < end {
            self.pump();
            if done(self) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        false
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_relay_gateway_handshake_data_and_rebind_over_loopback_udp() {
    let mut rig = Rig::new().await;
    let old_addr = rig.sock.local_addr().unwrap();

    // Handshake through the relay, Hello → SessionBind → Welcome, then snapshots.
    let ok = rig
        .run_until(Duration::from_secs(10), |r| {
            r.model.welcome.is_some() && r.model.snapshot_chunks >= 30
        })
        .await;
    assert!(
        ok,
        "welcome {:?}, chunks {}",
        rig.model.welcome.is_some(),
        rig.model.snapshot_chunks
    );
    assert_eq!(rig.client.state(), ClientState::Connected);
    assert_eq!(rig.model.decode_errors, 0);
    assert_eq!(rig.model.spawns.len(), 5, "player + 4 NPCs");
    let own = rig.model.own_slot().expect("own entity");
    assert_eq!(rig.model.grants.get(&own), Some(&0), "own entity granted");
    assert_eq!(rig.model.grants.len(), 1);
    let deltas = rig.model.records.iter().filter(|r| r.2 > 0).count();
    assert!(deltas > 0, "acked baselines turn records into deltas");
    // The relay validated the client's flow once the gateway vouched for it (keep-alive after CONNECTED).
    assert!(
        rig.handle
            .with_core(|r| r.flows().get(&old_addr).is_some_and(|f| f.is_validated()))
    );
    // Welcome's route ticket is the gateway transport's and opens at the relay with the relay's key.
    let ticket = *rig.model.welcome.as_ref().unwrap().ticket().unwrap();
    let opened = RouteTicketKey::new(&route_key_bytes())
        .open_checked(&ticket, WORLD, unix_now())
        .unwrap();
    assert_eq!(opened.gateway_id, GW);
    assert_eq!(opened.session_id, sid(4242));
    assert_eq!(opened.generation, 0);

    // NAT rebinding: the client's packets now leave from a new socket; the old one is gone.
    rig.sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let new_addr = rig.sock.local_addr().unwrap();
    let chunks_before = rig.model.snapshot_chunks;
    let conn = rig.edge.gateway().conn_of(sid(4242)).unwrap();
    let ok = rig
        .run_until(Duration::from_secs(10), |r| {
            !r.model.route_tickets.is_empty()
                && r.edge
                    .gateway()
                    .session(conn)
                    .is_some_and(|s| s.addr == new_addr)
                && r.model.snapshot_chunks > chunks_before + 20
        })
        .await;
    assert!(
        ok,
        "tickets {}, addr {:?}, chunks {} → {}",
        rig.model.route_tickets.len(),
        rig.edge.gateway().session(conn).map(|s| s.addr),
        chunks_before,
        rig.model.snapshot_chunks
    );
    assert_eq!(rig.client.state(), ClientState::Connected);
    // The fresh ticket names generation 1 and the relay can steer with it.
    let next = RouteTicketKey::new(&route_key_bytes())
        .open_checked(rig.model.route_tickets.last().unwrap(), WORLD, unix_now())
        .unwrap();
    assert_eq!(next.generation, 1);
    // The relay saw a REBIND, kept a provisional flow, and validated it after the gateway's promotion.
    assert!(
        rig.handle
            .with_core(|r| r.flows().get(&new_addr).is_some_and(|f| f.is_validated()))
    );
    assert_eq!(rig.model.decode_errors, 0);
    let st = rig.handle.with_core(|r| r.stats().clone());
    assert!(st.forwarded_up > 50 && st.forwarded_down > 50, "{st:?}");
    eprintln!(
        "relay: up {} / down {} datagrams; client: {} snapshot chunks, {} records ({} deltas); gateway: {:?}; \
         refused downstream {}",
        st.forwarded_up,
        st.forwarded_down,
        rig.model.snapshot_chunks,
        rig.model.records.len(),
        rig.model.records.iter().filter(|r| r.2 > 0).count(),
        rig.edge.gateway().stats(),
        rig.down_refused,
    );
}
