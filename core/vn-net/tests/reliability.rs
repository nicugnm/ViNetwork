// SPDX-License-Identifier: MIT OR Apache-2.0
//! Channel tests over an impaired link (ADR-0002 §D6, §D7; contracts §5.11): loss, jitter, reordering and
//! duplication on reliable channels; fragmentation limits in both directions; hostile fragment streams.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

mod common;

use std::time::Duration;

use common::*;
use vn_net::sim::LinkConfig;
use vn_net::{ClientEvent, ClientState, DisconnectReason, SecurityKind, SendError, ServerEvent};
use vn_proto::fragment::{FRAGMENT_SIZE, FragmentHeader};
use vn_proto::netcode::PacketType;
use vn_proto::vnp::{PacketWriter, ReliableChunk};
use vn_proto::{ChannelId, Chunk, Direction};

const MS: Duration = Duration::from_millis(10);

fn bad_link() -> LinkConfig {
    LinkConfig {
        latency: Duration::from_millis(30),
        jitter: Duration::from_millis(20),
        loss_permille: 100,
        duplicate_permille: 50,
        reorder_permille: 100,
        reorder_delay: Duration::from_millis(40),
        down: false,
    }
}

fn connect(w: &mut World, session: u64, seed: u8) -> vn_net::ClientId {
    let idx = w.add_client(
        seed,
        token_for(&token_key(), session, vec![server_addr()], u64::from(seed)),
    );
    assert!(
        w.run_until(Duration::from_secs(10), MS, |w| w.clients[idx]
            .client
            .state()
            == ClientState::Connected),
        "handshake over the bad link"
    );
    *w.connected_ids().last().unwrap()
}

#[test]
fn reliable_ordered_and_unordered_survive_loss_reorder_duplication() {
    let mut w = World::new(bad_link(), 21);
    let id = connect(&mut w, 100, 21);
    for i in 0..200u32 {
        w.clients[0]
            .client
            .send(ChannelId::Events, &i.to_le_bytes())
            .unwrap();
        w.clients[0]
            .client
            .send(ChannelId::State, &(1000 + i).to_le_bytes())
            .unwrap();
        w.server
            .send(id, ChannelId::Events, &(2000 + i).to_le_bytes())
            .unwrap();
    }
    w.run(Duration::from_secs(20), MS);
    let to_u32 = |d: &Vec<u8>| u32::from_le_bytes(d.as_slice().try_into().unwrap());
    let server_events: Vec<u32> = w
        .server_events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::Message {
                channel: ChannelId::Events,
                data,
                ..
            } => Some(to_u32(data)),
            _ => None,
        })
        .collect();
    assert_eq!(
        server_events,
        (0..200).collect::<Vec<_>>(),
        "ordered, exactly once"
    );
    let mut state: Vec<u32> = w
        .server_events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::Message {
                channel: ChannelId::State,
                data,
                ..
            } => Some(to_u32(data)),
            _ => None,
        })
        .collect();
    let n = state.len();
    state.sort_unstable();
    state.dedup();
    assert_eq!(state.len(), n, "unordered: no duplicates");
    assert_eq!(
        state,
        (1000..1200).collect::<Vec<_>>(),
        "unordered: complete"
    );
    let client_events: Vec<u32> = w.clients[0]
        .events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::Message {
                channel: ChannelId::Events,
                data,
            } => Some(to_u32(data)),
            _ => None,
        })
        .collect();
    assert_eq!(client_events, (2000..2200).collect::<Vec<_>>());
    let st = w.net.stats();
    assert!(
        st.dropped > 0 && st.duplicated > 0 && st.reordered > 0,
        "{st:?}"
    );
    assert!(w.server.connection(id).unwrap().stats().retransmits > 0);
}

#[test]
fn fragmented_messages_both_directions_under_loss() {
    let mut w = World::new(bad_link(), 22);
    let id = connect(&mut w, 101, 22);
    let up: Vec<u8> = (0..16 * 1024u32).map(|i| (i % 253) as u8).collect();
    let down: Vec<u8> = (0..200 * 1024u32).map(|i| (i % 251) as u8).collect();
    w.clients[0].client.send(ChannelId::Events, &up).unwrap();
    w.server.send(id, ChannelId::Bulk, &down).unwrap();
    let got = w.run_until(Duration::from_secs(60), MS, |w| {
        let up_ok = w
            .server_events
            .iter()
            .any(|e| matches!(e, ServerEvent::Message { channel: ChannelId::Events, data, .. } if data.len() == 16 * 1024));
        let down_ok = w.clients[0]
            .events
            .iter()
            .any(|e| matches!(e, ClientEvent::Message { channel: ChannelId::Bulk, .. }));
        up_ok && down_ok
    });
    if !got {
        let c = w.server.connection(id).map(|c| {
            (
                c.stats(),
                c.srtt(),
                c.send_rate(),
                c.queued_reliable_bytes(),
            )
        });
        let cc = w.clients[0].client.connection().map(|c| {
            (
                c.stats(),
                c.srtt(),
                c.send_rate(),
                c.queued_reliable_bytes(),
                c.inbound_buffered(),
            )
        });
        let up = w.server_events.iter().any(|e| {
            matches!(
                e,
                ServerEvent::Message {
                    channel: ChannelId::Events,
                    ..
                }
            )
        });
        let down = w.clients[0].events.iter().any(|e| {
            matches!(
                e,
                ClientEvent::Message {
                    channel: ChannelId::Bulk,
                    ..
                }
            )
        });
        panic!(
            "up={up} down={down} client_state={:?}\nserver conn {c:?}\nclient conn {cc:?}\nnet {:?}",
            w.clients[0].client.state(),
            w.net.stats()
        );
    }
    let up_got = w
        .server_events
        .iter()
        .find_map(|e| match e {
            ServerEvent::Message {
                channel: ChannelId::Events,
                data,
                ..
            } => Some(data.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(up_got, up);
    let down_got = w.clients[0]
        .events
        .iter()
        .find_map(|e| match e {
            ClientEvent::Message {
                channel: ChannelId::Bulk,
                data,
            } => Some(data.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(down_got, down);
}

#[test]
fn asymmetric_limits_refuse_oversized_and_client_bulk() {
    let mut w = World::new(LinkConfig::ideal(Duration::from_millis(5)), 23);
    let id = connect(&mut w, 102, 23);
    let c = &mut w.clients[0].client;
    assert!(matches!(
        c.send(ChannelId::Events, &vec![0; 16 * 1024 + 1]),
        Err(SendError::TooLarge { .. })
    ));
    assert!(matches!(
        c.send(ChannelId::Bulk, b"x"),
        Err(SendError::ChannelNotAllowed(ChannelId::Bulk))
    ));
    assert!(
        w.server
            .send(id, ChannelId::Bulk, &vec![0; 256 * 1024])
            .is_ok()
    );
    assert!(matches!(
        w.server.send(id, ChannelId::Bulk, &vec![0; 256 * 1024 + 1]),
        Err(SendError::TooLarge { .. })
    ));
    assert!(matches!(
        w.server.send(id, ChannelId::Claims, b"x"),
        Err(SendError::ChannelNotAllowed(_))
    ));
}

fn reliable_packet(
    ch: ChannelId,
    msg_seq: u16,
    frag: Option<FragmentHeader>,
    data: &[u8],
) -> Vec<u8> {
    let mut pw = PacketWriter::new(&Default::default(), Direction::ClientToServer).unwrap();
    assert!(
        pw.push(&Chunk::Reliable(ReliableChunk {
            channel: ch,
            msg_seq,
            fragment: frag,
            data,
        }))
        .unwrap()
    );
    pw.finish()
}

#[test]
fn hostile_oversized_fragment_stream_disconnects_with_security_event() {
    let mut w = World::new(LinkConfig::ideal(Duration::from_millis(5)), 24);
    let now = w.now;
    let tok = token_for(&token_key(), 103, vec![server_addr()], 24);
    let mut s = raw_handshake(&mut w.server, now, client_addr(1), &tok, [4; 8]);
    drain_server(&mut w.server);
    // 17 fragments × 1,152 B > the 16 KB client cap: refused on the first fragment.
    let f = FragmentHeader {
        frag_id: 1,
        index: 0,
        count: 17,
    };
    let p = s.seal(
        PacketType::Payload,
        &reliable_packet(ChannelId::Events, 0, Some(f), &[0; FRAGMENT_SIZE]),
    );
    w.server.handle_datagram(now, client_addr(1), &p);
    w.server.update(now);
    let (_, ev) = drain_server(&mut w.server);
    assert!(
        ev.iter()
            .any(|e| matches!(e, ServerEvent::Security(s) if s.kind == SecurityKind::DecodeError))
    );
    assert!(ev.iter().any(|e| matches!(
        e,
        ServerEvent::Disconnected {
            reason: DisconnectReason::ProtocolViolation,
            ..
        }
    )));
    assert_eq!(w.server.reassembly_bytes(), 0, "budget released");
}

#[test]
fn hostile_concurrent_reassemblies_and_bulk_refused() {
    let mut w = World::new(LinkConfig::ideal(Duration::from_millis(5)), 25);
    let now = w.now;
    let tok = token_for(&token_key(), 104, vec![server_addr()], 25);
    let mut s = raw_handshake(&mut w.server, now, client_addr(1), &tok, [5; 8]);
    drain_server(&mut w.server);
    for (i, id) in [10u16, 11].iter().enumerate() {
        let f = FragmentHeader {
            frag_id: *id,
            index: 0,
            count: 2,
        };
        let p = s.seal(
            PacketType::Payload,
            &reliable_packet(ChannelId::State, i as u16, Some(f), &[0; FRAGMENT_SIZE]),
        );
        w.server.handle_datagram(now, client_addr(1), &p);
    }
    assert_eq!(w.server.connected_clients(), 1);
    assert_eq!(w.server.reassembly_bytes(), 2 * FRAGMENT_SIZE);
    let f = FragmentHeader {
        frag_id: 12,
        index: 0,
        count: 2,
    };
    let p = s.seal(
        PacketType::Payload,
        &reliable_packet(ChannelId::State, 2, Some(f), &[0; FRAGMENT_SIZE]),
    );
    w.server.handle_datagram(now, client_addr(1), &p);
    w.server.update(now);
    assert_eq!(
        w.server.connected_clients(),
        0,
        "third concurrent reassembly is a violation"
    );
    assert_eq!(w.server.reassembly_bytes(), 0);
    drain_server(&mut w.server);

    // A client BULK chunk can be encoded by hand, but the server refuses it.
    let now = w.now;
    let tok = token_for(&token_key(), 105, vec![server_addr()], 26);
    let mut s = raw_handshake(&mut w.server, now, client_addr(2), &tok, [6; 8]);
    drain_server(&mut w.server);
    let mut raw = vec![0u8; 8]; // VNP header
    raw.extend_from_slice(&[0x01, 0x04, ChannelId::Bulk as u8, 0, 0, 0x42]);
    let p = s.seal(PacketType::Payload, &raw);
    w.server.handle_datagram(now, client_addr(2), &p);
    w.server.update(now);
    assert_eq!(w.server.connected_clients(), 0);
}

#[test]
fn reassembly_times_out_after_two_seconds() {
    let mut w = World::new(LinkConfig::ideal(Duration::from_millis(5)), 27);
    let t0 = w.now;
    let tok = token_for(&token_key(), 106, vec![server_addr()], 27);
    let mut s = raw_handshake(&mut w.server, t0, client_addr(1), &tok, [7; 8]);
    drain_server(&mut w.server);
    let f = FragmentHeader {
        frag_id: 1,
        index: 0,
        count: 3,
    };
    let p = s.seal(
        PacketType::Payload,
        &reliable_packet(ChannelId::State, 0, Some(f), &[0; FRAGMENT_SIZE]),
    );
    w.server.handle_datagram(t0, client_addr(1), &p);
    // Keep the session alive with keep-alives; the partial message must still expire.
    for i in 1..=20u64 {
        let now = t0 + Duration::from_millis(100 * i);
        let k = s.seal(PacketType::KeepAlive, &[0; 8]);
        w.server.handle_datagram(now, client_addr(1), &k);
        w.server.update(now);
    }
    assert_eq!(w.server.connected_clients(), 0);
    assert_eq!(w.server.reassembly_bytes(), 0);
}

#[test]
fn unreliable_sequenced_and_tracked_snapshots() {
    let mut w = World::new(bad_link(), 28);
    let id = connect(&mut w, 107, 28);
    let mut tokens = Vec::new();
    for tick in 0..100u32 {
        w.clients[0]
            .client
            .send(ChannelId::OwnerInput, &tick.to_le_bytes())
            .unwrap();
        let snap = Chunk::Snapshot(vn_proto::vnp::SnapshotChunk {
            tick,
            count: 0,
            records: &[],
        });
        tokens.push(w.server.send_chunk(id, &snap, true).unwrap().unwrap());
        w.run(Duration::from_millis(50), MS);
    }
    w.run(Duration::from_secs(3), MS);
    let seen: Vec<u32> = w
        .server_events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::Message {
                channel: ChannelId::OwnerInput,
                data,
                ..
            } => Some(u32::from_le_bytes(data.as_slice().try_into().unwrap())),
            _ => None,
        })
        .collect();
    assert!(
        seen.windows(2).all(|p| p[0] < p[1]),
        "latest wins: strictly increasing"
    );
    assert!(seen.len() > 70, "most arrive at 10% loss: {}", seen.len());
    let (mut delivered, mut lost) = (0, 0);
    for e in &w.server_events {
        match e {
            ServerEvent::Delivered { .. } => delivered += 1,
            ServerEvent::Lost { .. } => lost += 1,
            _ => {}
        }
    }
    assert_eq!(
        delivered + lost,
        tokens.len(),
        "every tracked snapshot resolves exactly once"
    );
    assert!(delivered > 70);
}
