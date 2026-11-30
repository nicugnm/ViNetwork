// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-2 (threat model §10, gate M1): the netcode handshake, stateful (`vn-net`).
//!
//! One honest client with a valid token (session 100) handshakes with a deterministic gateway while the fuzzer
//! interleaves: raw datagrams from attacker and spoofed victim addresses, mutations and replays of the honest
//! client's captured datagrams (an on-path observer), datagrams the gateway sent to attacker addresses, whole
//! handshakes by clients holding tokens under a wrong key, expired or not yet valid tokens, and loss.
//!
//! Oracles (`fuzz/src/lib.rs` `networld`): no session connects without a valid token (only session 100 ever
//! connects, and only at an address the honest client used); a session is never connected twice at once; the
//! gateway never sends a spoofed victim more than 3 × what it received from it.
//!
//! Differential anchor against the `netcode.c` reference (`Op::Reference`): the reference's own packets
//! (`core/vn-net/tests/vectors/netcode103_packets.txt`, produced by netcode.c with libsodium; byte equality of
//! `vn-net`'s writers is pinned by `core/vn-net/tests/netcode_packets_vector.rs`) are edited by the fuzzer and read
//! by `vn-net` with the reference keys. Oracle (the reference's acceptance rule): an encrypted packet opens only
//! when every byte is the reference's, and then to the reference body; a connection request's private token opens
//! only when everything but the unauthenticated client salt is unchanged. A live link to the C implementation is
//! not built (BSD-3 `netcode.c` stays out of the repository).
#![no_main]

use std::sync::OnceLock;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vn_fuzz::networld::{self, World};
use vn_net::crypto::{Key, open_private_token};
use vn_net::packet::open_packet;
use vn_net::{Client, ClientConfig};
use vn_proto::PROTOCOL_ID;
use vn_proto::netcode::{self, CLIENT_SALT_BYTES, CONNECTION_REQUEST_BYTES, Receiver};

/// The reference vectors (tag, bytes).
fn reference() -> &'static [(String, Vec<u8>)] {
    static V: OnceLock<Vec<(String, Vec<u8>)>> = OnceLock::new();
    V.get_or_init(|| {
        include_str!("../../core/vn-net/tests/vectors/netcode103_packets.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once(' '))
            .map(|(tag, hex)| {
                let bytes = (0..hex.len() / 2)
                    .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0))
                    .collect();
                (tag.to_owned(), bytes)
            })
            .collect()
    })
}

/// The reference's protocol id and keys (see the vector file's driver).
const REF_PROTOCOL_ID: u64 = 0x1122_3344_5566_7788;
const REF_EXPIRE: u64 = 1_764_400_000;

fn reference_packet(which: u8, edits: &[(u16, u8)]) {
    let v = reference();
    let packets: Vec<&(String, Vec<u8>)> =
        v.iter().filter(|(t, _)| !t.starts_with("CT_")).collect();
    if packets.is_empty() {
        panic!("harness: no reference vectors");
    }
    let (tag, orig) = packets[usize::from(which) % packets.len()];
    let mut m = orig.clone();
    for &(pos, xor) in edits.iter().take(8) {
        let i = usize::from(pos) % m.len();
        m[i] ^= xor;
    }
    if tag == "REQUEST" {
        let token_key = Key::from_bytes(core::array::from_fn(|i| 0x40 + i as u8));
        let opens = |b: &[u8]| {
            netcode::parse_connection_request(b, REF_PROTOCOL_ID).is_ok_and(|r| {
                open_private_token(
                    &[token_key.clone()],
                    REF_PROTOCOL_ID,
                    r.expire_timestamp,
                    r.token_nonce,
                    r.encrypted_private,
                )
                .is_ok()
            })
        };
        if !opens(orig) {
            panic!("the reference connection request does not open");
        }
        let authenticated = CONNECTION_REQUEST_BYTES - CLIENT_SALT_BYTES;
        if opens(&m) && m[..authenticated] != orig[..authenticated] {
            panic!("an edited reference connection request opened");
        }
        if let Ok(r) = netcode::parse_connection_request(&m, REF_PROTOCOL_ID)
            && opens(&m)
            && r.expire_timestamp != REF_EXPIRE
        {
            panic!("a request opened with another expiry");
        }
        return;
    }
    let key = Key::from_bytes(core::array::from_fn(|i| 0x60 + i as u8));
    let open = |b: &[u8]| {
        [Receiver::Server, Receiver::Client]
            .into_iter()
            .find_map(|r| {
                netcode::parse_encrypted(b, r).ok().and_then(|p| {
                    open_packet(&key, REF_PROTOCOL_ID, &p).map(|o| o.as_slice().to_vec())
                })
            })
    };
    let Some(body) = open(orig) else {
        panic!("reference packet {tag} does not open");
    };
    match open(&m) {
        Some(b) if m != *orig => {
            panic!("edited reference packet {tag} opened to {} bytes", b.len())
        }
        Some(b) if b != body => panic!("reference packet {tag} opened to another body"),
        None if m == *orig => panic!("reference packet {tag} stopped opening"),
        _ => {}
    }
}

#[derive(Arbitrary, Debug)]
enum Op {
    /// Raw bytes from an attacker (`victim == false`) or a spoofed victim.
    Raw {
        victim: bool,
        who: u8,
        bytes: Vec<u8>,
    },
    /// A captured honest datagram with one byte xored, from an attacker, a victim or the honest address.
    Mutate {
        src: u8,
        who: u8,
        which: u8,
        pos: u16,
        xor: u8,
    },
    /// A captured honest datagram replayed unchanged.
    Replay { src: u8, who: u8, which: u8 },
    /// Something the gateway sent an attacker, echoed back from anywhere.
    Echo { src: u8, who: u8, which: u8 },
    /// A full client with an invalid token handshakes from an attacker address.
    Forged { kind: u8, who: u8, steps: u8 },
    /// Time passes for the honest client (with loss up or down).
    Step { ms: u16, up: bool, down: bool },
    /// A netcode.c reference packet with up to 8 xor edits, read with the reference keys (differential anchor).
    Reference { which: u8, edits: Vec<(u16, u8)> },
}

fn source(src: u8, who: u8, w: &World) -> std::net::SocketAddr {
    match src % 3 {
        0 => networld::attacker(who),
        1 => networld::victim(who),
        _ => w.client_addr,
    }
}

fuzz_target!(|ops: Vec<Op>| {
    let mut w = World::new(false);
    for op in ops.into_iter().take(256) {
        match op {
            Op::Raw { victim, who, bytes } => {
                let from = if victim {
                    networld::victim(who)
                } else {
                    networld::attacker(who)
                };
                w.inject(from, &bytes);
            }
            Op::Mutate {
                src,
                who,
                which,
                pos,
                xor,
            } => {
                if w.captured.is_empty() {
                    continue;
                }
                let mut d = w.captured[usize::from(which) % w.captured.len()].clone();
                if !d.is_empty() {
                    let i = usize::from(pos) % d.len();
                    d[i] ^= xor | 1;
                }
                let from = source(src, who, &w);
                w.inject(from, &d);
            }
            Op::Replay { src, who, which } => {
                if w.captured.is_empty() {
                    continue;
                }
                let d = w.captured[usize::from(which) % w.captured.len()].clone();
                let from = source(src, who, &w);
                w.inject(from, &d);
            }
            Op::Echo { src, who, which } => {
                if w.attacker_inbox.is_empty() {
                    continue;
                }
                let (_, d) = w.attacker_inbox[usize::from(which) % w.attacker_inbox.len()].clone();
                let from = source(src, who, &w);
                w.inject(from, &d);
            }
            Op::Forged { kind, who, steps } => {
                // A wrong key, an expired token, a token from before the server's start, or a token for the
                // honest session under a wrong key.
                let start = networld::START_UNIX;
                let t = match kind % 4 {
                    0 => networld::token(
                        &networld::wrong_key(),
                        200 + u64::from(who),
                        start + 1,
                        30,
                        2,
                    ),
                    1 => networld::token(
                        &networld::token_key(),
                        300 + u64::from(who),
                        start - 100,
                        30,
                        3,
                    ),
                    2 => networld::token(
                        &networld::token_key(),
                        400 + u64::from(who),
                        start - 5,
                        30,
                        4,
                    ),
                    _ => networld::token(
                        &networld::wrong_key(),
                        networld::HONEST_SESSION,
                        start + 1,
                        30,
                        5,
                    ),
                };
                let Some(t) = t else { continue };
                let mut cc = ClientConfig::new(PROTOCOL_ID);
                cc.rng_seed = Some([who; 32]);
                let mut c = Client::new(cc);
                if c.connect(w.now, t).is_err() {
                    continue;
                }
                let me = networld::attacker(who);
                for _ in 0..(steps % 16) {
                    w.now += std::time::Duration::from_millis(100);
                    let now = w.now;
                    c.update(now);
                    while let Some(tx) = c.poll_transmit() {
                        w.inject(me, &tx.data);
                    }
                    let inbox: Vec<Vec<u8>> = w
                        .attacker_inbox
                        .iter()
                        .filter(|(to, _)| *to == me)
                        .map(|(_, d)| d.clone())
                        .collect();
                    for d in inbox {
                        c.handle_datagram(now, networld::server_addr(), &d);
                    }
                    w.attacker_inbox.retain(|(to, _)| *to != me);
                }
            }
            Op::Step { ms, up, down } => w.step(u64::from(ms % 2000), up, down),
            Op::Reference { which, edits } => reference_packet(which, &edits),
        }
        w.check_amplification();
    }
    // Honest liveness is not an oracle here (the fuzzer may drop every honest datagram).
});
