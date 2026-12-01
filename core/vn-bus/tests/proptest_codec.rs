// SPDX-License-Identifier: MIT OR Apache-2.0
//! Codec properties for every catalogue message and the frame header (contracts §3.3 B1; ADR-0001 rev 4 §4 I0;
//! threat model FZ-6: decoders never panic, decode∘encode round-trips, encodings are canonical).

use std::collections::HashSet;

use proptest::prelude::*;
use vn_bus::frame::{
    DEFAULT_MAX_FRAME_LEN, FrameHeader, MAX_DEADLINE_MS, RpcMeta, SendMeta, TraceContext,
    decode_frame, encode_frame, encode_message,
};
use vn_bus::identity::extract_identity_uri;
use vn_bus::msg::{self, RULES, rule_for};
use vn_bus::testing::{sample_messages, sample_offer, sample_token};
use vn_bus::{BusMessage, PeerIdentity};
use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, DecodeError, EntityId, LeaseEpoch, MessageType, NodeId,
    Role, RoleSet, SchemaVersion, Tick, TrustDomain, WorldId,
};

#[test]
fn samples_cover_the_catalogue() {
    let sampled: HashSet<MessageType> = sample_messages()
        .iter()
        .map(BusMessage::message_type)
        .collect();
    let catalogue: HashSet<MessageType> = RULES.iter().map(|r| r.ty).collect();
    assert_eq!(
        sampled, catalogue,
        "every catalogue type has a sample and vice versa"
    );
    assert_eq!(sample_messages().len(), RULES.len());
}

#[test]
fn samples_round_trip_body_and_frame() {
    for m in sample_messages() {
        let body = m.encode_body().unwrap();
        let rule = m.rule();
        assert!(
            body.len() <= rule_max(&m),
            "{}: {} > cap",
            rule.name,
            body.len()
        );
        assert_eq!(
            BusMessage::decode(m.message_type(), m.version(), &body).unwrap(),
            m,
            "{}",
            rule.name
        );
        // Through a whole frame, with the header fields the rule demands.
        let lease = (rule.lease == vn_bus::LeaseRule::Required).then(|| sample_token(1, 2));
        let rpc = match rule.kind {
            vn_bus::Kind::Oneway => RpcMeta::None,
            vn_bus::Kind::Request { .. } => RpcMeta::Request {
                corr: 5,
                deadline_ms: 1000,
            },
            vn_bus::Kind::Response => RpcMeta::Response { corr: 5 },
        };
        let header = FrameHeader {
            ty: m.message_type(),
            ver: m.version(),
            tick: Tick::new(9),
            lease,
            to: m.rule().addressed.then(|| sample_token(2, 1)),
            trace: TraceContext {
                trace_id: [1; 16],
                span_id: [2; 8],
                flags: 1,
            },
            rpc,
        };
        let frame = encode_frame(&header, &body, DEFAULT_MAX_FRAME_LEN).unwrap();
        let f = decode_frame(&frame, DEFAULT_MAX_FRAME_LEN).unwrap();
        assert_eq!(f.header, header);
        assert_eq!(
            BusMessage::decode(f.header.ty, f.header.ver, f.body).unwrap(),
            m
        );
    }
}

fn rule_max(m: &BusMessage) -> usize {
    // MAX_ENCODED_LEN is not on the rule; re-check through decode of an oversized body instead.
    let body = m.encode_body().unwrap();
    let mut big = body.clone();
    big.resize(DEFAULT_MAX_FRAME_LEN, 0);
    match BusMessage::decode(m.message_type(), m.version(), &big) {
        Err(DecodeError::MessageTooLarge { max, .. }) => max,
        Err(DecodeError::TrailingBytes { .. }) => DEFAULT_MAX_FRAME_LEN,
        other => panic!("{}: oversized body decoded as {other:?}", m.rule().name),
    }
}

/// Every type decodes its current schema version N and, once it has bumped, N−1 (B1); nothing else. Today every
/// type is at version 1 except `HeartbeatAck` (2, ADR-0012), whose version-1 decoder `msg::control` tests.
#[test]
fn only_the_current_and_the_previous_version_decode() {
    for m in sample_messages() {
        let body = m.encode_body().unwrap();
        let current = m.version().get();
        for v in [0u8, current + 1, 255] {
            assert!(
                matches!(
                    BusMessage::decode(m.message_type(), SchemaVersion::new(v), &body),
                    Err(DecodeError::UnsupportedVersion { .. })
                ),
                "{} v{v}",
                m.rule().name
            );
        }
    }
    assert!(matches!(
        BusMessage::decode(MessageType::new(0x0001), SchemaVersion::new(1), &[]),
        Err(DecodeError::UnknownMessageType(1))
    ));
}

#[test]
fn offer_digest_binds_every_input() {
    let o = sample_offer(42, sample_token(1, 2), CellId::new(2));
    let d = o.digest();
    let h = o.offer.header;
    let variants = [
        msg::OfferHeader {
            entity: EntityId::new(43).unwrap(),
            ..h
        },
        msg::OfferHeader {
            epoch: AuthorityEpoch::new(5),
            ..h
        },
        msg::OfferHeader {
            source: sample_token(9, 2),
            ..h
        },
        msg::OfferHeader {
            source: sample_token(1, 3),
            ..h
        },
        msg::OfferHeader {
            target: sample_token(3, 1),
            ..h
        },
        msg::OfferHeader {
            target: sample_token(2, 2),
            ..h
        },
        msg::OfferHeader {
            attempt: h.attempt + 1,
            ..h
        },
        msg::OfferHeader {
            decision: None,
            ..h
        },
    ];
    for v in variants {
        assert_ne!(v.digest(), d);
    }
    // Fields outside the digest do not change it (they are covered by the transfer itself).
    let mut other = o.clone();
    other.record.owner_seq = 1;
    other.v_d = vn_types::Vec3::new(9.0, 9.0, 9.0);
    assert_eq!(other.digest(), d);
    // The bus's helper and vn-repl's header digest are the same function (one definition).
    assert_eq!(
        msg::offer_digest(h.entity, h.epoch, h.source, h.target, h.decision, h.attempt),
        d
    );
    let body = |winner| msg::ResolveBody {
        entity: EntityId::new(42).unwrap(),
        epoch: AuthorityEpoch::new(5),
        winner,
        decision: msg::DecisionId::new(1),
    };
    assert_ne!(
        body(sample_token(2, 1)).digest(),
        body(sample_token(3, 1)).digest()
    );
    assert_ne!(
        body(sample_token(2, 1)).digest(),
        body(sample_token(2, 2)).digest()
    );
}

#[derive(Debug, Clone)]
enum Mutation {
    Flip(usize, u8),
    Truncate(usize),
    Insert(usize, u8),
    Extend(Vec<u8>),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), 1u8..=255).prop_map(|(i, x)| Mutation::Flip(i, x)),
        any::<usize>().prop_map(Mutation::Truncate),
        (any::<usize>(), any::<u8>()).prop_map(|(i, b)| Mutation::Insert(i, b)),
        proptest::collection::vec(any::<u8>(), 1..16).prop_map(Mutation::Extend),
    ]
}

fn apply(mut v: Vec<u8>, m: &Mutation) -> Vec<u8> {
    match m {
        Mutation::Flip(i, x) if !v.is_empty() => {
            let i = i % v.len();
            v[i] ^= x;
        }
        Mutation::Truncate(i) => {
            let i = if v.is_empty() { 0 } else { i % v.len() };
            v.truncate(i);
        }
        Mutation::Insert(i, b) => {
            let i = i % (v.len() + 1);
            v.insert(i, *b);
        }
        Mutation::Extend(tail) => v.extend_from_slice(tail),
        Mutation::Flip(..) => {}
    }
    v
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, ..ProptestConfig::default() })]

    /// Random bodies for every type: never a panic; anything accepted re-encodes to the same bytes.
    #[test]
    fn random_bodies_never_panic_and_are_canonical(
        idx in 0usize..RULES.len(),
        body in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let ty = RULES[idx].ty;
        for v in [1u8, 2] {
            if let Ok(m) = BusMessage::decode(ty, SchemaVersion::new(v), &body) {
                if m.version().get() == v {
                    prop_assert_eq!(m.encode_body().unwrap(), body.clone());
                } else {
                    // An N−1 body (B1) decodes into the current schema; re-encoded, it reads back the same.
                    let again = BusMessage::decode(ty, m.version(), &m.encode_body().unwrap()).unwrap();
                    prop_assert_eq!(again, m);
                }
            }
        }
    }

    /// Mutated samples: never a panic; anything accepted re-encodes to the mutated bytes (canonical form).
    #[test]
    fn mutated_samples_never_panic_and_are_canonical(
        idx in 0usize..64,
        muts in proptest::collection::vec(mutation(), 1..4),
    ) {
        let samples = sample_messages();
        let m = &samples[idx % samples.len()];
        let mut bytes = m.encode_body().unwrap();
        for mu in &muts {
            bytes = apply(bytes, mu);
        }
        if let Ok(d) = BusMessage::decode(m.message_type(), m.version(), &bytes) {
            prop_assert_eq!(d.message_type(), m.message_type());
            prop_assert_eq!(d.encode_body().unwrap(), bytes);
        }
    }

    /// Frame headers round-trip for every valid field combination.
    #[test]
    fn frame_headers_round_trip(
        ty in any::<u16>(), ver in any::<u8>(), tick in any::<u64>(),
        lease in proptest::option::of((any::<u32>(), any::<u32>())),
        trace in (any::<[u8; 16]>(), any::<[u8; 8]>(), any::<u8>()),
        rpc in prop_oneof![
            Just(RpcMeta::None),
            (1u64.., 1u32..=MAX_DEADLINE_MS).prop_map(|(corr, deadline_ms)| RpcMeta::Request { corr, deadline_ms }),
            (1u64..).prop_map(|corr| RpcMeta::Response { corr }),
        ],
        body in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let header = FrameHeader {
            ty: MessageType::new(ty),
            ver: SchemaVersion::new(ver),
            tick: Tick::new(tick),
            lease: lease.map(|(c, e)| CellLeaseToken { cell: CellId::new(c), lease_epoch: LeaseEpoch::new(e) }),
            to: None,
            trace: TraceContext { trace_id: trace.0, span_id: trace.1, flags: trace.2 },
            rpc,
        };
        let frame = encode_frame(&header, &body, DEFAULT_MAX_FRAME_LEN).unwrap();
        let f = decode_frame(&frame, DEFAULT_MAX_FRAME_LEN).unwrap();
        prop_assert_eq!(f.header, header);
        prop_assert_eq!(f.body, &body[..]);
    }

    /// Random frames: never a panic; anything accepted re-encodes identically.
    #[test]
    fn random_frames_never_panic_and_are_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..160)) {
        if let Ok(f) = decode_frame(&bytes, 4096) {
            prop_assert_eq!(&encode_frame(&f.header, f.body, 4096).unwrap()[..], &bytes[..]);
        }
    }

    /// Identities round-trip through their URI for every single-domain role set.
    #[test]
    fn identity_uris_round_trip(world in any::<u64>(), node in any::<u32>(), domain in 0u8..3, mask in 1u16..(1 << 14)) {
        let domain = [TrustDomain::Core, TrustDomain::Edge, TrustDomain::Script][usize::from(domain)];
        let roles = Role::ALL
            .iter()
            .enumerate()
            .filter(|(i, r)| mask & (1 << i) != 0 && r.domain() == domain)
            .fold(RoleSet::EMPTY, |s, (_, r)| s.with(*r));
        prop_assume!(!roles.is_empty());
        let id = PeerIdentity::new(WorldId::new(world), NodeId::new(node), roles, domain).unwrap();
        prop_assert_eq!(PeerIdentity::from_uri(&id.to_uri()), Ok(id));
    }

    /// Hostile URIs and DER never panic.
    #[test]
    fn identity_parsers_never_panic(s in "\\PC{0,300}", der in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = PeerIdentity::from_uri(&s);
        let _ = PeerIdentity::from_uri(&format!("vn://{s}"));
        let _ = extract_identity_uri(&der);
    }
}

#[test]
fn every_rule_is_reachable_by_type() {
    for r in RULES {
        assert_eq!(rule_for(r.ty).unwrap().name, r.name);
    }
    // A one-way frame for a request type is refused at the kind check, so `encode_message` does not care.
    let f = encode_message(
        &msg::BusPing { nonce: 1 },
        &SendMeta::default(),
        RpcMeta::None,
        DEFAULT_MAX_FRAME_LEN,
    )
    .unwrap();
    assert!(decode_frame(&f, DEFAULT_MAX_FRAME_LEN).is_ok());
}
