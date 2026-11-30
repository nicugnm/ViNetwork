// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-4 (threat model §10, gate M1): relay admission and the attack-mode allow-map (`vn-relay` sans-I/O core),
//! with the relay half of FZ-3 (REBIND provisional flows, gated M3) and signed snapshots (FZ-5, M3) on the way.
//!
//! The fuzzer drives one relay with connection requests, session packets, REBINDs (around tickets the harness
//! sealed, or forged), raw datagrams, gateway→client datagrams, membership and allow-map snapshots (signed with the
//! right key, a wrong key, or not at all), attack mode, deny entries, sweeps and time.
//!
//! Oracles:
//! - only classified datagrams are forwarded: every `Forward` re-classifies, a forwarded REBIND carries a ticket
//!   the harness sealed, a forwarded session packet has a flow, and requests and REBINDs go to a live gateway
//!   (session packets follow their flow; see the open question at the check);
//! - attack mode: connection requests from sources outside the accepted allow-map are forwarded at most at the
//!   global budget (burst + rate × elapsed);
//! - unvalidated addresses never receive more than 3 × what was forwarded from them (S-QUIC, T9);
//! - at most one provisional flow per (session, generation).
#![no_main]

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use arbitrary::Arbitrary;
use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;
use vn_relay::classify::{self, NetcodeType, PacketClass, build};
use vn_relay::relay::{Downstream, RelayConfig, RelayKeys, UpstreamKind, Verdict};
use vn_relay::select::GatewaySelectKey;
use vn_relay::snapshot::{
    Prefix, SignedSnapshot, SnapshotKind, SnapshotUpdate, encode_allow_map, encode_membership,
};
use vn_relay::ticket::{RouteTicket, RouteTicketKey};
use vn_relay::{ListenerSlot, Relay, RelayId};
use vn_types::{NodeId, SessionId, WorldId};

const W: WorldId = WorldId::new(0xABCD);
const UNIX_MS: u64 = 1_800_000_000_000;

fn route_key() -> RouteTicketKey {
    RouteTicketKey::new(&[0x11; 32])
}
fn membership_key() -> SigningKey {
    SigningKey::from_bytes(&[3u8; 32])
}
fn allow_key() -> SigningKey {
    SigningKey::from_bytes(&[4u8; 32])
}
fn wrong_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}
fn gateway(i: u8) -> NodeId {
    NodeId::new(11 + u32::from(i % 4))
}

/// 24 client addresses: IPv4 in three /24s, IPv6 in two /48s, and IPv4-mapped IPv6.
fn addr(i: u8) -> SocketAddr {
    let i = i % 24;
    let port = 40_000 + u16::from(i);
    match i % 6 {
        0 | 1 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, i + 1)), port),
        2 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i + 1)), port),
        3 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i + 1)), port),
        4 => SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0xdb8,
                u16::from(i % 2),
                0,
                0,
                0,
                0,
                u16::from(i),
            )),
            port,
        ),
        _ => SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(203, 0, 113, i + 1).to_ipv6_mapped()),
            port,
        ),
    }
}

#[derive(Arbitrary, Debug)]
enum Op {
    Request {
        src: u8,
        slot: u8,
        expiry_s: i16,
        nonce: u8,
    },
    Session {
        src: u8,
        slot: u8,
        ty: u8,
        seq: u64,
        body: u16,
    },
    Rebind {
        src: u8,
        slot: u8,
        session: u8,
        generation: u8,
        gw: u8,
        forged: bool,
        rebind_id: u64,
        seq: u64,
    },
    Raw {
        src: u8,
        slot: u8,
        bytes: Vec<u8>,
    },
    Down {
        gw: u8,
        dst: u8,
        validated: bool,
        close: bool,
        len: u16,
    },
    Attack {
        on: bool,
    },
    AllowMap {
        key: u8,
        version: u8,
        srcs: Vec<u8>,
        expires_s: i16,
    },
    Membership {
        key: u8,
        version: u8,
        gws: Vec<u8>,
    },
    Deny {
        src: u8,
        ttl_ms: u16,
    },
    Advance {
        ms: u16,
    },
    Sweep,
}

struct Model {
    sealed: HashSet<[u8; 74]>,
    rebind_pairs: HashSet<(u64, u16)>,
    allow: HashSet<Prefix>,
    allow_version: u64,
    attack_outside: u64,
    up_bytes: HashMap<SocketAddr, u64>,
    unvalidated_down: HashMap<SocketAddr, u64>,
}

fn signer(k: u8) -> Option<SigningKey> {
    match k % 3 {
        0 => Some(allow_key()),
        1 => Some(wrong_key()),
        _ => None,
    }
}

fuzz_target!(|ops: Vec<Op>| {
    let t0 = Instant::now();
    let mut now = t0;
    let keys = RelayKeys {
        route: route_key(),
        select: GatewaySelectKey::new([0x22; 32]),
        membership: Some(membership_key().verifying_key()),
        allow_map: Some(allow_key().verifying_key()),
    };
    let mut cfg = RelayConfig::new(RelayId(1), W);
    // Small tables (the defaults allocate 2^16-entry buckets and a 512 KB sketch per run); the logic is the same.
    cfg.bucket_bits = 6;
    cfg.sketch_bits = 6;
    cfg.history_capacity = 256;
    cfg.deny_capacity = 256;
    cfg.flows.capacity = 64;
    cfg.flows.unvalidated_capacity = 32;
    let max_expiry = cfg.max_request_expiry.as_secs();
    let budget = cfg.attack_request_budget;
    let mut r = Relay::new(cfg, keys, now);
    r.set_live_gateways(vec![gateway(0), gateway(1), gateway(2)]);
    let mut m = Model {
        sealed: HashSet::new(),
        rebind_pairs: HashSet::new(),
        allow: HashSet::new(),
        allow_version: 0,
        attack_outside: 0,
        up_bytes: HashMap::new(),
        unvalidated_down: HashMap::new(),
    };
    for op in ops.into_iter().take(512) {
        let unix_ms = UNIX_MS + now.duration_since(t0).as_millis() as u64;
        let unix_s = unix_ms / 1000;
        let (src, slot, dgram): (SocketAddr, u8, Vec<u8>) = match op {
            Op::Request {
                src,
                slot,
                expiry_s,
                nonce,
            } => {
                let exp = unix_s.saturating_add_signed(i64::from(expiry_s));
                (addr(src), slot, build::request(exp, [nonce; 24]))
            }
            Op::Session {
                src,
                slot,
                ty,
                seq,
                body,
            } => {
                let ty = match ty % 5 {
                    0 => NetcodeType::Response,
                    1 => NetcodeType::KeepAlive,
                    2 => NetcodeType::Payload,
                    3 => NetcodeType::Disconnect,
                    _ => NetcodeType::Challenge,
                };
                (
                    addr(src),
                    slot,
                    build::session(ty, seq, usize::from(body % 1400)),
                )
            }
            Op::Rebind {
                src,
                slot,
                session,
                generation,
                gw,
                forged,
                rebind_id,
                seq,
            } => {
                let session_id = u64::from(session % 8) + 1;
                let generation = u16::from(generation % 4);
                let t = RouteTicket {
                    world_id: W,
                    gateway_id: gateway(gw),
                    session_id: SessionId::new(session_id).expect("non-zero"),
                    conn_tag: 77,
                    generation,
                    expiry_unix_s: u32::try_from(unix_s + 3600).unwrap_or(u32::MAX),
                };
                let mut nonce = [0u8; 24];
                nonce[..8].copy_from_slice(&rebind_id.to_le_bytes());
                let sealed = if forged {
                    RouteTicketKey::new(&[0x77; 32]).seal_with_nonce(&t, nonce)
                } else {
                    let s = route_key().seal_with_nonce(&t, nonce);
                    m.sealed.insert(s);
                    m.rebind_pairs.insert((session_id, generation));
                    s
                };
                (
                    addr(src),
                    slot,
                    build::rebind(&sealed, rebind_id, seq.max(1)),
                )
            }
            Op::Raw { src, slot, bytes } => (addr(src), slot, bytes),
            Op::Down {
                gw,
                dst,
                validated,
                close,
                len,
            } => {
                let dst = addr(dst);
                let before = r.flows().get(&dst).map(|f| f.is_validated());
                let d = Downstream {
                    gateway: gateway(gw),
                    dst,
                    validated,
                    close,
                    len: usize::from(len),
                };
                if r.on_downstream(&d, now).is_ok() && before == Some(false) && !validated {
                    let c = m.unvalidated_down.entry(dst).or_insert(0);
                    *c += u64::from(len);
                    let up = m.up_bytes.get(&dst).copied().unwrap_or(0);
                    if *c > up.saturating_mul(3) {
                        panic!(
                            "amplification to unvalidated {dst}: {c} B down for {up} B forwarded up"
                        );
                    }
                }
                if let Some(f) = r.flows().get(&dst)
                    && !f.is_validated()
                    && f.bytes_out > f.bytes_in.saturating_mul(3)
                {
                    panic!(
                        "flow {dst}: {} B out for {} B in while unvalidated",
                        f.bytes_out, f.bytes_in
                    );
                }
                continue;
            }
            Op::Attack { on } => {
                r.set_attack_mode(on);
                continue;
            }
            Op::AllowMap {
                key,
                version,
                srcs,
                expires_s,
            } => {
                let prefixes: Vec<Prefix> = srcs
                    .iter()
                    .take(64)
                    .map(|s| Prefix::of(addr(*s).ip()))
                    .collect();
                let body = encode_allow_map(&prefixes);
                let expires = unix_ms.saturating_add_signed(i64::from(expires_s) * 1000);
                let bytes = match signer(key) {
                    Some(k) => SignedSnapshot::sign(
                        &k,
                        SnapshotKind::AllowMap,
                        W,
                        u64::from(version),
                        unix_ms,
                        expires,
                        &body,
                    )
                    .unwrap_or_default(),
                    None => body,
                };
                if let Ok(SnapshotUpdate::AllowMap(_)) = r.apply_snapshot(&bytes, unix_ms) {
                    if !key.is_multiple_of(3) {
                        panic!("allow-map accepted without the auth key's signature");
                    }
                    if u64::from(version) < m.allow_version {
                        panic!(
                            "stale allow-map version {version} accepted after {}",
                            m.allow_version
                        );
                    }
                    m.allow_version = u64::from(version);
                    m.allow = prefixes.into_iter().collect();
                }
                continue;
            }
            Op::Membership { key, version, gws } => {
                let members: Vec<NodeId> = gws.iter().take(8).map(|g| gateway(*g)).collect();
                let body = encode_membership(&members);
                let k = match key % 3 {
                    0 => Some(membership_key()),
                    1 => Some(wrong_key()),
                    _ => None,
                };
                let bytes = match k {
                    Some(k) => SignedSnapshot::sign(
                        &k,
                        SnapshotKind::Membership,
                        W,
                        u64::from(version),
                        unix_ms,
                        unix_ms + 60_000,
                        &body,
                    )
                    .unwrap_or_default(),
                    None => body,
                };
                if r.apply_snapshot(&bytes, unix_ms).is_ok() && !key.is_multiple_of(3) {
                    panic!("membership accepted without the cell manager's signature");
                }
                continue;
            }
            Op::Deny { src, ttl_ms } => {
                r.deny(addr(src), Duration::from_millis(u64::from(ttl_ms)), now);
                continue;
            }
            Op::Advance { ms } => {
                now += Duration::from_millis(u64::from(ms));
                continue;
            }
            Op::Sweep => {
                r.sweep(now);
                continue;
            }
        };
        let attack = r.attack_mode();
        let verdict = r.on_client_datagram(ListenerSlot(slot % 4), src, &dgram, now, unix_ms);
        let Verdict::Forward(up) = verdict else {
            continue;
        };
        // Requests and REBINDs are admitted only towards live gateways (the relay checks both). Session packets
        // follow their flow, which outlives a membership change: whether such flows should drain or be evicted
        // (a revoked gateway, B11) is an open design question (NEEDS network-architect; reproducer
        // fuzz/artifacts/fz04_relay_admission/flow-to-removed-gateway.bin, checked with VN_FUZZ_STRICT_LIVE=1).
        let strict = std::env::var_os("VN_FUZZ_STRICT_LIVE").is_some();
        let follows_flow = matches!(up.kind, UpstreamKind::Data)
            && matches!(
                classify::classify(up.datagram, unix_s, max_expiry),
                Ok(PacketClass::Session(_))
            );
        if (strict || !follows_flow) && !r.live_gateways().contains(&up.gateway) {
            panic!("forwarded to {:?}, not a live gateway", up.gateway);
        }
        let class = match classify::classify(up.datagram, unix_s, max_expiry) {
            Ok(c) => c,
            Err(e) => panic!(
                "forwarded an unclassified datagram ({e:?}): {} B",
                up.datagram.len()
            ),
        };
        match (class, &up.kind) {
            (PacketClass::Request(_), UpstreamKind::Data) => {
                if attack && !m.allow.contains(&Prefix::of(src.ip())) {
                    m.attack_outside += 1;
                    let secs = now.duration_since(t0).as_secs_f64();
                    let bound = budget.burst + budget.per_sec * secs + 1.0;
                    if m.attack_outside as f64 > bound {
                        panic!(
                            "attack mode forwarded {} requests outside the allow-map (bound {bound})",
                            m.attack_outside
                        );
                    }
                }
            }
            (PacketClass::Rebind(rb), UpstreamKind::Rebind { .. }) => {
                if !m.sealed.contains(rb.ticket) {
                    panic!("forwarded a REBIND whose ticket the harness never sealed");
                }
            }
            (PacketClass::Session(_), UpstreamKind::Data) => {
                if r.flows().get(&src).is_none() {
                    panic!("forwarded a session packet from {src} without a flow");
                }
            }
            (c, k) => panic!("class {c:?} forwarded as {k:?}"),
        }
        let c = m.up_bytes.entry(src).or_insert(0);
        *c += up.datagram.len() as u64;
        if r.flows().provisional_len() > m.rebind_pairs.len() {
            panic!(
                "{} provisional flows for {} (session, generation) pairs",
                r.flows().provisional_len(),
                m.rebind_pairs.len()
            );
        }
    }
});
