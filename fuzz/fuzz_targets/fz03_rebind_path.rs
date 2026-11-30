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
//!
//! T4secu-9: the fuzzer can also replay the honest client's REBIND with a **newcomer's** address as the spoofed
//! source (the address becomes the honest session's unvalidated candidate), then start a later honest client with
//! its own valid token at that address. Oracle: the newcomer connects within 1.5 s on a clean link (a candidate never
//! shadows a handshake), unless its IP's request bucket refused it; and once it is connected no other session keeps
//! a candidate at its address.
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
    /// A captured honest REBIND replayed with newcomer address `slot` as the spoofed source (T4secu-9).
    SpoofAt { slot: u8, which: u8 },
    /// A later honest client with a valid token joins from newcomer address `slot`.
    Newcomer { slot: u8 },
}

/// Clean-link time a newcomer gets to connect [INVENTED: the client resends its request every 100 ms].
const NEWCOMER_DEADLINE_MS: u64 = 1_500;

/// T4secu-9 oracle: a later honest client joins from `slot`'s address, whatever candidate sits there.
fn newcomer(w: &mut World, slot: u8) {
    let addr = networld::newcomer_addr(slot);
    let session = networld::newcomer_session(slot);
    // Leave room in the 8 slots, and one newcomer per address and session.
    if w.server.connected_clients() >= 6 || !w.add_newcomer(session, addr) {
        return;
    }
    let shadowed = w
        .honest_id
        .and_then(|id| w.server.candidate_addr(id))
        .is_some_and(|c| c == addr);
    let rate_before = w.server.stats().dropped_rate;
    let mut waited = 0;
    let connected = |w: &World| {
        w.newcomers
            .iter()
            .any(|(s, _, c)| *s == session && c.state() == vn_net::ClientState::Connected)
    };
    while !connected(w) && waited < NEWCOMER_DEADLINE_MS {
        w.step(10, true, true);
        waited += 10;
    }
    if !connected(w) {
        if w.server.stats().dropped_rate > rate_before {
            return; // its IP's request bucket refused it (accepted limitation under spoofing)
        }
        panic!(
            "a later honest client at {addr} did not connect within {NEWCOMER_DEADLINE_MS} ms \
             (a candidate of the honest session was there: {shadowed}); stats {:?}",
            w.server.stats()
        );
    }
    if let Some(id) = w.honest_id
        && w.server.candidate_addr(id) == Some(addr)
    {
        panic!("the honest session keeps a candidate at {addr}, a connected client's address");
    }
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
            Op::SpoofAt { slot, which } => {
                if let Some(d) = captured_rebind(&w, which) {
                    w.inject(networld::newcomer_addr(slot), &d);
                }
            }
            Op::Newcomer { slot } => newcomer(&mut w, slot),
        }
        check(&w, &mut seen);
    }
});
