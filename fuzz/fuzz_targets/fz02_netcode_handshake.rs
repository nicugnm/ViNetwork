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
//! Not covered (NEEDS, wave-1): the differential oracle against the `netcode.c` reference; it needs byte-exact
//! vectors from the C implementation.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vn_fuzz::networld::{self, World};
use vn_net::{Client, ClientConfig};
use vn_proto::PROTOCOL_ID;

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
        }
        w.check_amplification();
    }
    // Honest liveness is not an oracle here (the fuzzer may drop every honest datagram).
});
