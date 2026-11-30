// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-3 (threat model §10, gate M1 for the gateway; the relay half is in FZ-4 and gated M3): REBIND and path
//! validation with spoofed sources, stateful (`vn-net` server = the gateway's transport; ADR-0002 rev 4 §D2.5, T9).
//!
//! The honest client connects, is bound and holds a route ticket. Then the fuzzer mixes NAT re-mappings and loss
//! (which make the honest client REBIND), replays and mutations of its captured REBINDs and datagrams from attacker
//! and spoofed victim addresses, REBINDs built around the captured ticket with fuzzed fields, and echoes of what
//! the gateway sent attacker addresses.
//!
//! Oracles: tx ≤ 3 × rx towards every spoofed victim (no reflection amplification); a path is only ever promoted
//! to an address of the honest client (no promotion without an echo: only the honest client can answer a
//! challenge); the active address after a promotion is the promoted one; ≤ 1 provisional candidate per session
//! (the validator holds one, `candidate_bytes` never reports more than 3 × on it); plus FZ-2's handshake oracles.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vn_fuzz::networld::{self, World};
use vn_net::ServerEvent;
use vn_proto::vnr::{self, DatagramClass, REBIND_BYTES};

#[derive(Arbitrary, Debug)]
enum Op {
    /// Time passes with loss up or down (silence makes the honest client REBIND).
    Step { ms: u16, up: bool, down: bool },
    /// The honest client's NAT mapping changes.
    Remap { to: u8 },
    /// A captured honest REBIND (or any captured datagram), replayed from an attacker or victim.
    Replay {
        victim: bool,
        who: u8,
        which: u8,
        rebind_only: bool,
    },
    /// A REBIND around the captured ticket with fuzzed rebind id and keep-alive bytes.
    Craft {
        victim: bool,
        who: u8,
        rebind_id: u64,
        tail: Vec<u8>,
    },
    /// A captured datagram with one byte xored.
    Mutate {
        victim: bool,
        who: u8,
        which: u8,
        pos: u16,
        xor: u8,
    },
    /// What the gateway sent attacker `which`, echoed from anywhere.
    Echo { victim: bool, who: u8, which: u8 },
    /// Raw bytes.
    Raw {
        victim: bool,
        who: u8,
        bytes: Vec<u8>,
    },
}

fn src(victim: bool, who: u8) -> std::net::SocketAddr {
    if victim {
        networld::victim(who)
    } else {
        networld::attacker(who)
    }
}

/// A connected, bound honest client holding a route ticket (or `None` if the handshake did not finish).
fn bound_world() -> Option<World> {
    let mut w = World::new(true);
    for _ in 0..300 {
        w.step(10, true, true);
        if w.honest_id.is_some() {
            break;
        }
    }
    let id = w.honest_id?;
    if !w.server.mark_bound(id) {
        return None;
    }
    let now = w.now;
    let ticket = w.server.route_ticket(now, id)?;
    w.client.set_route_ticket(ticket);
    w.step(10, true, true);
    Some(w)
}

fn check(w: &World, promoted_seen: &mut usize) {
    w.check_amplification();
    for e in w.events.iter().skip(*promoted_seen) {
        if let ServerEvent::PathPromoted { to, client, .. } = e {
            if !w.honest_addrs.contains(to) {
                panic!("path promoted to {to}, which never answered a challenge");
            }
            if let Some(active) = w.server.client_addr(*client)
                && active != *to
                && !w.honest_addrs.contains(&active)
            {
                panic!("after promotion to {to} the active address is {active}");
            }
        }
    }
    *promoted_seen = w.events.len();
    if let Some(id) = w.honest_id
        && let Some((tx, rx)) = w.server.candidate_bytes(id)
        && tx > rx.saturating_mul(3)
    {
        panic!("candidate path: {tx} B sent for {rx} B received");
    }
}

fn captured_rebind(w: &World, which: u8) -> Option<Vec<u8>> {
    let r: Vec<&Vec<u8>> = w
        .captured
        .iter()
        .filter(|d| d.len() == REBIND_BYTES && vnr::classify(d) == DatagramClass::Rebind)
        .collect();
    (!r.is_empty()).then(|| r[usize::from(which) % r.len()].clone())
}

fuzz_target!(|ops: Vec<Op>| {
    let Some(mut w) = bound_world() else {
        panic!("harness: the honest client did not connect on a clean network");
    };
    let mut seen = 0usize;
    for op in ops.into_iter().take(256) {
        match op {
            Op::Step { ms, up, down } => w.step(u64::from(ms % 3000), up, down),
            Op::Remap { to } => w.remap(networld::honest_remap(to)),
            Op::Replay {
                victim,
                who,
                which,
                rebind_only,
            } => {
                let d = if rebind_only {
                    captured_rebind(&w, which)
                } else {
                    (!w.captured.is_empty())
                        .then(|| w.captured[usize::from(which) % w.captured.len()].clone())
                };
                if let Some(d) = d {
                    w.inject(src(victim, who), &d);
                }
            }
            Op::Craft {
                victim,
                who,
                rebind_id,
                tail,
            } => {
                let Some(mut d) = captured_rebind(&w, 0) else {
                    continue;
                };
                // | prefix 2 | ticket 74 | rebind_id 8 | keep-alive … |
                let off = 2 + vnr::ROUTE_TICKET_BYTES;
                if d.len() >= off + 8 {
                    d[off..off + 8].copy_from_slice(&rebind_id.to_le_bytes());
                    for (i, b) in tail
                        .iter()
                        .enumerate()
                        .take(d.len().saturating_sub(off + 8))
                    {
                        d[off + 8 + i] = *b;
                    }
                }
                w.inject(src(victim, who), &d);
            }
            Op::Mutate {
                victim,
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
                w.inject(src(victim, who), &d);
            }
            Op::Echo { victim, who, which } => {
                if w.attacker_inbox.is_empty() {
                    continue;
                }
                let (_, d) = w.attacker_inbox[usize::from(which) % w.attacker_inbox.len()].clone();
                w.inject(src(victim, who), &d);
            }
            Op::Raw { victim, who, bytes } => w.inject(src(victim, who), &bytes),
        }
        check(&w, &mut seen);
    }
});
