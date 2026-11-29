// SPDX-License-Identifier: MIT OR Apache-2.0
//! Network seam over the deterministic link simulator: a real `vn-net` client and the gateway over a real `vn-net`
//! server (`vn_gateway::Edge`), no shims on the wire. Covers: netcode handshake with a dev connect token, `Hello` →
//! `SessionBind` → `Welcome` (with the server's route ticket), Spawn/Despawn on CONTROL, SNAPSHOT deltas against
//! acknowledged baselines decoded by a client model, the OwnershipGrant of the client's own entity, OWNER chunks
//! upstream, `client->service` events, and the shutdown Kick.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use rand::SeedableRng;
use rand::rngs::StdRng;
use vn_gateway::encode::{OwnerRecord, encode_owner_chunk, kinematics};
use vn_gateway::events::encode_event;
use vn_gateway::{BindResult, EdgeOutput, Effect};
use vn_net::sim::{LinkConfig, SimNetwork};
use vn_net::{Client, ClientConfig, ClientEvent, ClientState, DevTokenMint};
use vn_proto::control::KickReason;
use vn_proto::vnp::{Chunk, OwnerChunk};
use vn_types::codec::SchemaVersion;
use vn_types::{PlayerId, Vec3};

fn gw_addr() -> SocketAddr {
    "127.0.0.1:40000".parse().unwrap()
}

fn cl_addr() -> SocketAddr {
    "127.0.0.2:50000".parse().unwrap()
}

struct World {
    net: SimNetwork,
    edge: vn_gateway::Edge<vn_net::Server>,
    client: Client,
    model: ClientModel,
    cell: CellStream,
    outputs: Vec<EdgeOutput>,
    client_events: Vec<ClientEvent>,
    last_tick: Instant,
    now: Instant,
    bind_answer: Option<BindResult>,
    ticket_set: bool,
}

impl World {
    fn new(link: LinkConfig, seed: u64) -> Self {
        let t0 = Instant::now();
        let unix = 1_900_000_000;
        let edge = edge(gw_addr(), t0, unix - 1);
        let mint = DevTokenMint::new(token_key(), WORLD);
        let token = mint
            .mint(
                sid(77),
                &[gw_addr()],
                unix,
                &mut StdRng::seed_from_u64(seed),
            )
            .unwrap();
        let mut cfg = ClientConfig::new(vn_proto::PROTOCOL_ID);
        cfg.rng_seed = Some([seed as u8; 32]);
        let mut client = Client::new(cfg);
        client.connect_bytes(t0, &token).unwrap();
        Self {
            net: SimNetwork::new(seed, link),
            edge,
            client,
            model: ClientModel::default(),
            cell: CellStream::new(3),
            outputs: Vec::new(),
            client_events: Vec::new(),
            last_tick: t0,
            now: t0,
            bind_answer: Some(BindResult::Bound {
                player: PlayerId::new(5077).unwrap(),
                class_k: 128,
            }),
            ticket_set: false,
        }
    }

    fn step(&mut self, now: Instant) {
        self.now = now;
        for d in self.net.deliver(now) {
            if d.to == gw_addr() {
                self.edge.handle_datagram(now, d.from, &d.data);
            } else if d.to == cl_addr() {
                self.client.handle_datagram(now, d.from, &d.data);
            }
        }
        // The Cell stream: 30 Hz, once the player is placed (the layer placer does it after the bind).
        if self.cell.player.is_some()
            && now.duration_since(self.last_tick) >= Duration::from_micros(33_333)
        {
            self.last_tick = now;
            let d = self.cell.next();
            self.edge.gateway_mut().on_cell_delta(&d, now);
        }
        self.edge.update(now);
        while let Some(r) = self.edge.poll_routed() {
            self.net
                .send(now, gw_addr(), r.transmit.to, r.transmit.data);
        }
        for o in self.edge.drain() {
            if let EdgeOutput::Gateway(Effect::SessionBind { session, .. }) = &o
                && let Some(answer) = self.bind_answer
            {
                // `auth` accepts the bind (T4/T12 checks are vn-auth's).
                let s = *session;
                self.edge.on_session_bind(s, answer, now);
                self.cell.player = Some((eid(1), s));
            }
            self.outputs.push(o);
        }
        self.client.update(now);
        while let Some(t) = self.client.poll_transmit() {
            self.net.send(now, cl_addr(), t.to, t.data);
        }
        let q = self.edge.gateway().config().kin_quant;
        while let Some(e) = self.client.poll_event() {
            self.model.on_event(&e, &q);
            // The client core's first CONTROL message is Hello (ADR-0002 §D3).
            if let ClientEvent::Connected { .. } = &e {
                self.client
                    .send(vn_proto::ChannelId::Control, &hello_bytes())
                    .unwrap();
            }
            // The client core hands Welcome's route ticket to vn-net (REBIND needs it).
            if !self.ticket_set
                && let Some(ticket) = self.model.welcome.as_ref().and_then(|w| w.ticket())
            {
                self.client.set_route_ticket(*ticket);
                self.ticket_set = true;
            }
            self.client_events.push(e);
        }
    }

    fn run(&mut self, d: Duration) {
        let end = self.now + d;
        while self.now < end {
            let n = self.now + Duration::from_millis(5);
            self.step(n);
        }
    }
}

#[test]
fn handshake_bind_spawn_and_snapshot_deltas_over_vn_net() {
    let mut w = World::new(LinkConfig::ideal(Duration::from_millis(15)), 1);
    w.run(Duration::from_secs(3));
    assert_eq!(w.client.state(), ClientState::Connected);
    // Hello went out as the first CONTROL message? The gateway's SessionBind says so.
    assert!(w.outputs.iter().any(|o| matches!(
        o,
        EdgeOutput::Gateway(Effect::SessionBind { session, .. }) if *session == sid(77)
    )));
    let welcome = w.model.welcome.clone().expect("Welcome on CONTROL");
    let ticket = welcome.ticket().expect("route ticket (REBIND configured)");
    // The ticket is the transport's: it opens with the route key and names this gateway and session.
    let opened = vn_net::crypto::open_route_ticket(
        &vn_net::crypto::Key::from_bytes(route_key_bytes()),
        vn_proto::PROTOCOL_ID,
        ticket,
    )
    .unwrap();
    assert_eq!((opened.gateway_id, opened.session_id), (GW.get(), 77));
    assert_eq!(opened.generation, 0);
    // Spawns: the player (self + owned) and three NPCs.
    assert_eq!(w.model.spawns.len(), 4, "{:?}", w.model.spawns);
    let own = w.model.own_slot().expect("own entity");
    assert_ne!(
        w.model.spawns[&own].flags & vn_proto::replctl::SPAWN_FLAG_OWNED,
        0
    );
    // ... and its OwnershipGrant (the client simulates only granted entities); the NPCs get none.
    assert_eq!(
        w.model.grants.keys().copied().collect::<Vec<_>>(),
        vec![own]
    );
    // Snapshots: every record decoded against the client's own history; most are deltas once acked.
    assert_eq!(w.model.decode_errors, 0);
    assert!(w.model.snapshot_chunks > 40, "{}", w.model.snapshot_chunks);
    let deltas = w.model.records.iter().filter(|r| r.2 > 0).count();
    assert!(
        deltas * 10 >= w.model.records.len() * 7,
        "{deltas} deltas of {}",
        w.model.records.len()
    );
    // Decoded positions are the Cell's positions at the snapshot tick (1 cm quantisation).
    let npc_slot = *w
        .model
        .spawns
        .iter()
        .find(|(_, s)| s.flags == 0)
        .map(|(slot, _)| slot)
        .unwrap();
    let npc = w.cell.npcs.clone();
    let mut checked = 0;
    for (slot, tick, _, pos) in &w.model.records {
        if *slot != npc_slot {
            continue;
        }
        let best = npc
            .iter()
            .map(|e| w.cell.position(*e, *tick).distance_squared(*pos).sqrt())
            .fold(f32::MAX, f32::min);
        assert!(best < 0.02, "npc record off by {best} m at tick {tick}");
        checked += 1;
    }
    assert!(checked > 10);
    let stats = w.edge.gateway().stats();
    assert!(stats.snapshots_acked > 20, "{stats:?}");

    // OWNER upstream: the client reports its own entity; the gateway decodes and routes it (buffered until the
    // authority fetch is answered, which is the cell manager's; counted as an accepted owner update).
    let q = w.edge.gateway().config().kin_quant;
    let state = q
        .quantize(&kinematics(
            Vec3::new(11.0, 20.0, 1.0),
            Vec3::new(1.0, 0.0, 0.0),
            0,
        ))
        .unwrap();
    let body = encode_owner_chunk(
        &[OwnerRecord {
            slot: own,
            ownership_epoch: 0,
            owner_seq: 1,
            state,
        }],
        &q,
        1150,
    )
    .unwrap();
    w.client
        .send_chunk(
            &Chunk::Owner(OwnerChunk {
                count: body[0],
                records: &body[1..],
            }),
            false,
        )
        .unwrap();
    // A client->service event on EVENTS (vn-proto envelope).
    w.client
        .send(
            vn_proto::ChannelId::Events,
            &encode_event(SHOP_EVENT, SchemaVersion::new(1), b"apple"),
        )
        .unwrap();
    w.run(Duration::from_millis(300));
    assert_eq!(w.edge.gateway().stats().owner_updates, 1);
    let svc = w
        .outputs
        .iter()
        .find_map(|o| match o {
            EdgeOutput::Gateway(Effect::ToService(s)) => Some(s.clone()),
            _ => None,
        })
        .expect("service event");
    assert_eq!(svc.payload, b"apple");
    assert_eq!(svc.player, PlayerId::new(5077).ok());

    // Shutdown: the client gets a Kick{Shutdown} on CONTROL before the disconnect.
    w.edge.gateway_mut().shutdown(w.now);
    w.run(Duration::from_millis(500));
    assert_eq!(
        w.model.kicks.last().map(|k| k.reason),
        Some(KickReason::Shutdown)
    );
    assert!(w.client.state() != ClientState::Connected);
}

#[test]
fn deltas_survive_loss_and_jitter() {
    let link = LinkConfig {
        loss_permille: 50,
        jitter: Duration::from_millis(10),
        reorder_permille: 20,
        reorder_delay: Duration::from_millis(25),
        ..LinkConfig::ideal(Duration::from_millis(30))
    };
    let mut w = World::new(link, 9);
    w.run(Duration::from_secs(5));
    assert_eq!(w.client.state(), ClientState::Connected);
    // Lost chunks never become baselines, so the client decodes every record it receives.
    assert_eq!(w.model.decode_errors, 0);
    assert!(w.model.snapshot_chunks > 50, "{}", w.model.snapshot_chunks);
    let deltas = w.model.records.iter().filter(|r| r.2 > 0).count();
    assert!(
        deltas * 2 >= w.model.records.len(),
        "{deltas}/{}",
        w.model.records.len()
    );
    let st = w.edge.gateway().stats();
    assert!(
        st.snapshots_lost > 0,
        "5% loss shows up as lost chunks: {st:?}"
    );
}

#[test]
fn refused_bind_closes_without_welcome() {
    let mut w = World::new(LinkConfig::ideal(Duration::from_millis(10)), 3);
    w.bind_answer = Some(BindResult::Refused);
    w.run(Duration::from_secs(2));
    assert!(w.model.welcome.is_none());
    assert!(w.outputs.iter().any(|o| matches!(
        o,
        EdgeOutput::Gateway(Effect::SessionClosed {
            reason: vn_gateway::CloseReason::BindRefused,
            ..
        })
    )));
    assert_ne!(w.client.state(), ClientState::Connected);
}
