// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-1 (threat model §10, gate M1): VNP payload decode on every channel, both directions (`vn-proto`).
//!
//! Oracles beyond "no panic, no UB":
//! - every chunk the packet walk or `parse_chunk_body` accepts re-encodes (`encode_chunk`) to the **same body** and
//!   re-parses to the same chunk (decode∘encode round-trips; a non-canonical accepted body is a finding);
//! - the walk yields at most `MAX_CHUNKS_PER_PACKET` chunks and stops after the first error;
//! - a chunk accepted for one direction passes `check_direction` for that direction;
//! - every CONTROL / replication-control message that decodes re-seals and decodes to the same value;
//! - SNAPSHOT record headers and PROXY entries decode within the body's bits;
//! - fragment reassembly never completes a message above the channel's limit.
//!
//! Depth ≤ 64 (§10) concerns nested payload values; VNP has no nesting, the payload value depth is FZ-22's.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use vn_proto::bits::BitReader;
use vn_proto::channel::{ChannelId, Direction};
use vn_proto::control::{self, Drain, Hello, Kick, RouteTicketMsg, Welcome};
use vn_proto::fragment::{FragmentHeader, NoGlobalCap, Reassembled, Reassembler, ReassemblyLimits};
use vn_proto::replctl::{Correction, Despawn, OwnershipGrant, OwnershipRevoke, Spawn};
use vn_proto::snapshot::SnapshotRecordHeader;
use vn_proto::vnp::{self, Chunk, MAX_CHUNKS_PER_PACKET};
use vn_types::codec::Versioned;

fn direction(b: u8) -> Direction {
    if b & 1 == 0 {
        Direction::ClientToServer
    } else {
        Direction::ServerToClient
    }
}

/// decode∘encode on one accepted chunk: same body bytes, same chunk.
fn round_trip(chunk: &Chunk<'_>, body: &[u8], sender: Direction) {
    if chunk.check_direction(sender).is_err() {
        panic!("accepted chunk fails check_direction({sender:?}): {chunk:?}");
    }
    let enc = match vnp::encode_chunk(chunk, sender) {
        Ok(e) => e,
        Err(e) => panic!("accepted chunk does not re-encode: {e:?} {chunk:?}"),
    };
    // type u8 | len varint (1-2 B) | body
    let hdr = enc.len() - chunk.body_len();
    let re_body = &enc[hdr..];
    if re_body != body {
        panic!(
            "non-canonical body accepted: type {:#x}\n in: {body:02x?}\nout: {re_body:02x?}",
            enc[0]
        );
    }
    match vnp::parse_chunk_body(enc[0], re_body, sender) {
        Ok(again) if again == *chunk => {}
        other => panic!("re-parse differs: {other:?} vs {chunk:?}"),
    }
}

fn packet(data: &[u8], sender: Direction) {
    let Ok((_hdr, mut it)) = vnp::parse_packet(data, sender) else {
        return;
    };
    let mut n = 0usize;
    let mut errored = false;
    while let Some(r) = it.next_with_body() {
        if errored {
            panic!("chunk iterator continued after an error");
        }
        n += 1;
        if n > MAX_CHUNKS_PER_PACKET + 1 {
            panic!("more than MAX_CHUNKS_PER_PACKET results");
        }
        match r {
            Ok((chunk, body)) => {
                round_trip(&chunk, body, sender);
                snapshot_records(&chunk);
            }
            Err(_) => errored = true,
        }
    }
}

fn snapshot_records(chunk: &Chunk<'_>) {
    if let Chunk::Snapshot(s) = chunk {
        let mut r = BitReader::new(s.records);
        for _ in 0..s.count {
            if SnapshotRecordHeader::read(&mut r).is_err() {
                break;
            }
        }
    }
}

fn body(data: &[u8], sender: Direction) {
    let Some((&ty, b)) = data.split_first() else {
        return;
    };
    if let Ok(chunk) = vnp::parse_chunk_body(ty, b, sender) {
        round_trip(&chunk, b, sender);
        snapshot_records(&chunk);
    }
}

fn versioned<T: Versioned + PartialEq + core::fmt::Debug>(env: &control::Envelope<'_>) {
    let Ok(m) = control::decode_message::<T>(env) else {
        return;
    };
    let sealed = control::seal_envelope(&m)
        .unwrap_or_else(|e| panic!("decoded message does not re-seal: {e:?} {m:?}"));
    let env2 = control::open_envelope(&sealed).expect("own envelope");
    match control::decode_message::<T>(&env2) {
        Ok(again) if again == m => {}
        other => panic!("message round trip differs: {other:?} vs {m:?}"),
    }
}

fn messages(data: &[u8]) {
    let Ok(env) = control::open_envelope(data) else {
        return;
    };
    versioned::<Hello>(&env);
    versioned::<Welcome>(&env);
    versioned::<RouteTicketMsg>(&env);
    versioned::<Drain>(&env);
    versioned::<Kick>(&env);
    versioned::<Spawn>(&env);
    versioned::<Despawn>(&env);
    versioned::<OwnershipGrant>(&env);
    versioned::<OwnershipRevoke>(&env);
    versioned::<Correction>(&env);
}

/// Fragments `(frag_id u16, index u8, count u8, len u8, bytes)` into one channel's reassembler.
fn fragments(data: &[u8], sender: Direction) {
    let Some((&ch, mut rest)) = data.split_first() else {
        return;
    };
    let Ok(channel) = ChannelId::from_u8(ch & 0x07) else {
        return;
    };
    let limits = ReassemblyLimits::for_channel(channel, sender);
    let mut r = Reassembler::new(limits);
    let t0 = Instant::now();
    let mut step = 0u64;
    while rest.len() >= 5 {
        let hdr = FragmentHeader {
            frag_id: u16::from_le_bytes([rest[0], rest[1]]),
            index: rest[2],
            count: rest[3],
        };
        let len = usize::from(rest[4]).min(rest.len() - 5);
        let frag = &rest[5..5 + len];
        rest = &rest[5 + len..];
        step += 1;
        let now = t0 + Duration::from_millis(step * 7);
        if let Ok(Reassembled::Complete(msg)) = r.insert(now, hdr, frag, &mut NoGlobalCap)
            && msg.len() > limits.max_message_bytes
        {
            panic!(
                "reassembled {} bytes above the channel limit {}",
                msg.len(),
                limits.max_message_bytes
            );
        }
        if r.in_progress() > limits.max_concurrent {
            panic!(
                "{} partial messages above {}",
                r.in_progress(),
                limits.max_concurrent
            );
        }
        if step.is_multiple_of(16) {
            let _ = r.expire(now, &mut NoGlobalCap);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let sender = direction(sel);
    match (sel >> 1) & 3 {
        0 => packet(rest, sender),
        1 => body(rest, sender),
        2 => messages(rest),
        _ => fragments(rest, sender),
    }
});
