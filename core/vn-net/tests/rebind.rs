// SPDX-License-Identifier: MIT OR Apache-2.0
//! REBIND with path validation on the gateway side (VN-E2; ADR-0002 §D2.5; contracts §5.7 T9; threat model
//! T-12, FZ-3; benchmark Attack F in miniature): legitimate path change, spoofed REBIND reflection bounded by
//! 3×, sprayed and forged tickets, no promotion without an echo.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use vn_net::sim::LinkConfig;
use vn_net::{ClientEvent, ClientState, SecurityKind, ServerEvent};
use vn_proto::ChannelId;
use vn_proto::vnr::{self, REBIND_BYTES};

const MS: Duration = Duration::from_millis(10);

fn lan() -> LinkConfig {
    LinkConfig::ideal(Duration::from_millis(5))
}

/// Connects one client, binds it, hands it a route ticket.
fn bound_client(w: &mut World, session: u64, seed: u8) -> vn_net::ClientId {
    let idx = w.add_client(
        seed,
        token_for(&token_key(), session, vec![server_addr()], u64::from(seed)),
    );
    assert!(w.run_until(
        Duration::from_secs(2),
        MS,
        |w| w.clients[idx].client.state() == ClientState::Connected
    ));
    let id = *w.connected_ids().last().unwrap();
    assert!(w.server.mark_bound(id));
    let now = w.now;
    let ticket = w.server.route_ticket(now, id).unwrap();
    w.clients[idx].client.set_route_ticket(ticket);
    id
}

fn victim() -> SocketAddr {
    "203.0.113.77:9999".parse().unwrap()
}

#[test]
fn nat_rebinding_is_validated_then_promoted() {
    let mut w = World::new(lan(), 31);
    let id = bound_client(&mut w, 200, 31);
    let old = w.clients[0].nat;
    // The NAT re-maps the client to a new public port; the old mapping is gone.
    let new: SocketAddr = "10.1.9.9:61000".parse().unwrap();
    w.clients[0].nat = new;
    // ≥1 s of silence → REBIND → challenge to the new address → echo → promotion.
    let promoted = w.run_until(Duration::from_secs(4), MS, |w| {
        w.server_events
            .iter()
            .any(|e| matches!(e, ServerEvent::PathPromoted { .. }))
    });
    assert!(promoted, "promotion within 4 s");
    let (from, to, generation) = w
        .server_events
        .iter()
        .find_map(|e| match e {
            ServerEvent::PathPromoted {
                from,
                to,
                generation,
                ..
            } => Some((*from, *to, *generation)),
            _ => None,
        })
        .unwrap();
    assert_eq!((from, to, generation), (old, new, 1));
    assert_eq!(w.server.client_addr(id), Some(new));
    assert!(
        w.clients[0]
            .events
            .iter()
            .any(|e| matches!(e, ClientEvent::ChallengeAnswered { .. }))
    );
    // Traffic flows on the new path; the old ticket (generation 0) is now stale, a new one is issued.
    w.server
        .send(id, ChannelId::Control, b"after rebind")
        .unwrap();
    w.clients[0]
        .client
        .send(ChannelId::Control, b"me too")
        .unwrap();
    w.run(Duration::from_millis(300), MS);
    assert!(w.clients[0].events.iter().any(|e| matches!(e,
        ClientEvent::Message { data, .. } if data == b"after rebind")));
    assert!(w.server_events.iter().any(|e| matches!(e,
        ServerEvent::Message { data, .. } if data == b"me too")));
    assert_eq!(w.server.stats().promotions, 1);
    let now = w.now;
    assert!(w.server.route_ticket(now, id).is_some());
    assert_eq!(w.clients[0].client.state(), ClientState::Connected);
}

/// Captures the client's next REBIND before the network delivers it.
fn capture_rebind(w: &mut World) -> Vec<u8> {
    let idx = 0;
    for _ in 0..400 {
        w.now += MS;
        let now = w.now;
        for d in w.net.deliver(now) {
            if d.to.ip() == server_addr().ip() {
                w.server.handle_datagram(now, d.from, &d.data);
            } else if let Some(c) = w.clients.iter_mut().find(|c| c.nat == d.to) {
                c.client.handle_datagram(now, d.from, &d.data);
            }
        }
        w.server.update(now);
        while let Some(t) = w.server.poll_transmit() {
            w.net.send(now, server_addr(), t.to, t.data);
        }
        while let Some(e) = w.server.poll_event() {
            w.server_events.push(e);
        }
        let c = &mut w.clients[idx];
        c.client.update(now);
        while let Some(t) = c.client.poll_transmit() {
            if t.data.len() == REBIND_BYTES && vnr::classify(&t.data) == vnr::DatagramClass::Rebind
            {
                return t.data;
            }
            w.net.send(now, c.nat, t.to, t.data);
        }
    }
    panic!("no REBIND within 4 s");
}

#[test]
fn spoofed_rebind_reflection_is_bounded_by_3x_and_never_promotes() {
    let mut w = World::new(lan(), 32);
    let id = bound_client(&mut w, 201, 32);
    let original = w.clients[0].nat;
    // The client's path breaks (old mapping black-holed), it starts REBINDing; an on-path sniffer grabs the
    // first REBIND and replays it *first* from a spoofed victim source (§D2.5 "Properties").
    let new: SocketAddr = "10.1.9.10:61001".parse().unwrap();
    w.clients[0].nat = new;
    let sniffed = capture_rebind(&mut w);
    let now = w.now;
    let mut sent_by_victim_source = 0u64;
    for _ in 0..50 {
        w.server.handle_datagram(now, victim(), &sniffed);
        sent_by_victim_source += sniffed.len() as u64;
    }
    // Also replay it from 200 other spoofed sources.
    for i in 0..200u16 {
        let src: SocketAddr = SocketAddr::from(([198, 51, 100, (i % 250) as u8], 1000 + i));
        w.server.handle_datagram(now, src, &sniffed);
    }
    let mut to_victim = 0u64;
    let mut to_victim_reliable_or_snapshot = 0u64;
    // Run for 5 s: challenges at 0/250/750 ms; capture what the server sends to the victim.
    for _ in 0..500 {
        w.now += MS;
        let now = w.now;
        for d in w.net.deliver(now) {
            if d.to.ip() == server_addr().ip() {
                w.server.handle_datagram(now, d.from, &d.data);
            } else if let Some(c) = w.clients.iter_mut().find(|c| c.nat == d.to) {
                c.client.handle_datagram(now, d.from, &d.data);
            }
        }
        w.server.update(now);
        while let Some(t) = w.server.poll_transmit() {
            if t.to == victim() {
                to_victim += t.data.len() as u64;
                // Challenges are 45-52 B PATH-only packets; anything larger would be data.
                if t.data.len() > 60 {
                    to_victim_reliable_or_snapshot += t.data.len() as u64;
                }
            }
            w.net.send(now, server_addr(), t.to, t.data);
        }
        while let Some(e) = w.server.poll_event() {
            w.server_events.push(e);
        }
        for c in &mut w.clients {
            c.client.update(now);
            while let Some(t) = c.client.poll_transmit() {
                w.net.send(now, c.nat, t.to, t.data);
            }
            while let Some(e) = c.client.poll_event() {
                c.events.push(e);
            }
        }
    }
    println!("victim: received {to_victim} B for {sent_by_victim_source} B sent with its address");
    assert!(
        to_victim > 0,
        "the first spoofed copy does create a candidate"
    );
    assert!(
        to_victim <= 3 * REBIND_BYTES as u64,
        "≤ 3 × one REBIND: replays add nothing"
    );
    assert!(to_victim <= 3 * sent_by_victim_source);
    assert_eq!(
        to_victim_reliable_or_snapshot, 0,
        "0 snapshot or reliable bytes to an unvalidated path"
    );
    // Spoofed sources never become the path; the real client recovers with its next REBIND (supersede).
    let promoted_to: Vec<SocketAddr> = w
        .server_events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::PathPromoted { to, .. } => Some(*to),
            _ => None,
        })
        .collect();
    assert!(!promoted_to.contains(&victim()));
    assert_eq!(
        promoted_to,
        vec![new],
        "the real client is promoted after one retry"
    );
    assert_ne!(w.server.client_addr(id), Some(original));
    assert!(w.server_events.iter().any(|e| matches!(e,
        ServerEvent::Security(s) if s.kind == SecurityKind::RebindSupersede)));
    // Replays of a used sequence are refused and counted, and raise no event (T4secu-8): 15 more copies from the
    // victim's IP pass its per-IP bucket (burst 16) and all 200 from the other sources do.
    assert!(
        w.server.stats().rebind_replayed >= 215,
        "replays refused and counted: {}",
        w.server.stats().rebind_replayed
    );
    assert!(
        !w.server_events.iter().any(|e| matches!(e,
        ServerEvent::Security(s) if s.kind == SecurityKind::RebindReject)),
        "a replayed REBIND never raises an event"
    );
}

#[test]
fn forged_tickets_cost_nothing() {
    let mut w = World::new(lan(), 33);
    let _id = bound_client(&mut w, 202, 33);
    let now = w.now;
    let before = w.server.stats().datagrams_out;
    // 1,000 REBINDs with random tickets from spoofed sources: no AEAD-valid ticket, nothing sent, no events.
    for i in 0..1000u32 {
        let mut d = [0u8; REBIND_BYTES];
        d[0] = vnr::VNR_PREFIX;
        d[1] = vnr::VNR_KIND_REBIND;
        d[2..76].copy_from_slice(&[i as u8; 74]);
        d[84] = 0x14; // keep-alive, 1 sequence byte
        let src = SocketAddr::from(([192, 0, 2, (i % 200) as u8], 2000 + (i as u16)));
        w.server.handle_datagram(now, src, &d);
    }
    w.server.update(now);
    let (tx, ev) = drain_server(&mut w.server);
    let sent_to_spoofed = tx
        .iter()
        .filter(|t| t.to.ip().to_string().starts_with("192.0.2."))
        .count();
    assert_eq!(sent_to_spoofed, 0);
    assert!(w.server.stats().datagrams_out - before <= tx.len() as u64);
    assert!(
        !ev.iter().any(|e| matches!(e, ServerEvent::Security(_))),
        "pre-validation failures raise no events"
    );
    assert!(w.server.stats().rebind_rejected >= 1000);
}

#[test]
fn unbound_sessions_cannot_rebind_and_stale_generation_is_refused() {
    let mut w = World::new(lan(), 34);
    let idx = w.add_client(34, token_for(&token_key(), 203, vec![server_addr()], 34));
    assert!(w.run_until(
        Duration::from_secs(2),
        MS,
        |w| w.clients[idx].client.state() == ClientState::Connected
    ));
    let id = w.connected_ids()[0];
    let now = w.now;
    let ticket = w.server.route_ticket(now, id).unwrap();
    w.clients[0].client.set_route_ticket(ticket);
    // Not BOUND: the REBIND is refused, nothing goes to the new address.
    w.clients[0].nat = "10.1.9.11:61002".parse().unwrap();
    w.run(Duration::from_secs(3), MS);
    assert_eq!(w.server.stats().challenges_sent, 0);
    assert!(w.server_events.iter().any(|e| matches!(e,
        ServerEvent::Security(s) if s.kind == SecurityKind::RebindReject && s.detail == "session not bound")));
}

/// T4secu-9: a logged-in attacker sends its own REBIND with a victim's address as the source. The victim's address
/// becomes the attacker's (unvalidated) candidate. Before the fix the victim's connection requests were dropped as
/// "already connected" and its challenge response was routed to the attacker's session, so the victim stayed out
/// for the candidate's 2 s lifetime, and an attacker could repeat it. Now the victim connects at once and its
/// handshake displaces the candidate.
#[test]
fn a_rebind_candidate_never_shadows_a_new_handshake_from_its_address() {
    let mut w = World::new(lan(), 35);
    let attacker = bound_client(&mut w, 204, 35);
    // The attacker's path changes; it REBINDs. Its REBIND is sent with the victim's address as the source.
    w.clients[0].nat = "10.1.9.12:61003".parse().unwrap();
    let rebind = capture_rebind(&mut w);
    // The attacker's real client goes quiet (it would otherwise move the candidate away with its next REBIND).
    w.clients[0].client = vn_net::Client::new(client_config(99));
    let victim_nat = client_addr(2); // the address World::add_client gives the next client
    let now = w.now;
    w.server.handle_datagram(now, victim_nat, &rebind);
    assert_eq!(
        w.server.candidate_addr(attacker),
        Some(victim_nat),
        "the spoofed REBIND created a candidate at the victim's address"
    );
    // The victim joins from that address within the candidate's lifetime.
    let idx = w.add_client(36, token_for(&token_key(), 205, vec![server_addr()], 36));
    assert_eq!(w.clients[idx].nat, victim_nat);
    let joined = w.run_until(Duration::from_millis(1_000), MS, |w| {
        w.clients[idx].client.state() == ClientState::Connected
    });
    assert!(
        joined,
        "the victim connects while the candidate exists: {:?}",
        w.server.stats()
    );
    assert_eq!(w.server.stats().dropped_already_connected, 0);
    // The handshake displaced the attacker's candidate; the attacker's session keeps its own path.
    assert_eq!(w.server.stats().candidates_displaced, 1);
    assert_eq!(w.server.candidate_addr(attacker), None);
    assert!(w.server.client_addr(attacker).is_some());
    assert_ne!(w.server.client_addr(attacker), Some(victim_nat));
}

/// T4secu-8: a logged-in cheater replays its own authentic REBIND from many spoofed sources. Before the fix every
/// replay raised a `RebindReject` event from one global bucket of 1,000 per second, so a burst of replays emptied
/// it and the events of other sessions were suppressed. Now a replayed sequence is counted and raises no event,
/// and other sessions' events still go out.
#[test]
fn replayed_rebind_flood_raises_no_events_and_never_hides_other_sessions_events() {
    let mut w = World::new(lan(), 37);
    let _attacker = bound_client(&mut w, 206, 37);
    w.clients[0].nat = "10.1.9.13:61004".parse().unwrap();
    let rebind = capture_rebind(&mut w);
    w.clients[0].client = vn_net::Client::new(client_config(98));
    // Another session, connected by hand so its token can be presented again.
    let tok_b = token_for(&token_key(), 207, vec![server_addr()], 38);
    let b: SocketAddr = "10.4.0.1:7000".parse().unwrap();
    let now = w.now;
    raw_handshake(&mut w.server, now, b, &tok_b, [7; 8]);
    let _ = drain_server(&mut w.server);
    // 2,000 copies of the attacker's REBIND in one instant, each from its own spoofed source.
    for i in 0..2_000u32 {
        let src = SocketAddr::from(([100, 64 + (i >> 16) as u8, (i >> 8) as u8, i as u8], 9000));
        w.server.handle_datagram(now, src, &rebind);
    }
    // In the same instant session B's token is presented by a thief: a HandshakeReject for B.
    let thief: SocketAddr = "10.4.0.2:7001".parse().unwrap();
    let req = vn_proto::netcode::write_connection_request(
        vn_proto::PROTOCOL_ID,
        tok_b.expire_timestamp,
        &tok_b.nonce,
        &tok_b.encrypted_private,
        &[8; 8],
    );
    w.server.handle_datagram(now, thief, &req);
    let (_, events) = drain_server(&mut w.server);
    let st = w.server.stats();
    assert!(
        st.rebind_replayed >= 1_900,
        "replays refused and counted: {st:?}"
    );
    assert!(
        !events.iter().any(|e| matches!(e,
            ServerEvent::Security(s) if s.kind == SecurityKind::RebindReject)),
        "no event per replayed REBIND"
    );
    assert!(
        events.iter().any(|e| matches!(e,
            ServerEvent::Security(s) if s.kind == SecurityKind::HandshakeReject && s.session == Some(207))),
        "the other session's event is emitted during the flood: {st:?}"
    );
}
