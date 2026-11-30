// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-6 (threat model §10, gate M1): bus frames and control-plane messages, versions N and N−1 (`vn-bus`).
//!
//! Two parts per input:
//! 1. **Pure decoders.** `decode_frame` on the bytes; an accepted frame re-encodes (`encode_frame`) to the same
//!    bytes; an accepted body (`BusMessage::decode`, at the header's version: N or N−1) re-encodes at N and decodes
//!    to the same message.
//! 2. **The real receive pipeline.** Fresh in-process buses for a sender and a receiver of the fuzzer's choice
//!    (script, edge and core roles); the fuzzer's frame goes through `Link::send_raw_frame` (the hook that skips
//!    every sender-side check), followed by a `BusPing` sentinel on the same link (FIFO). Every message the
//!    receiver's inbox delivers before the sentinel must satisfy its rule for that sender and receiver: kind,
//!    sender role and domain, receiver role, and a current lease when the rule requires one. A delivered message
//!    that fails one of them was handled before its role/domain check (the §10 oracle).
#![no_main]

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use vn_bus::authz::{
    AuthzViews, LeaseRule, LeaseStatus, check_kind, check_lease, check_receiver, check_sender,
};
use vn_bus::frame::{FrameHeader, RpcMeta, TraceContext, decode_frame, encode_frame};
use vn_bus::identity::PeerIdentity;
use vn_bus::inproc;
use vn_bus::link::{Bus, BusConfig};
use vn_bus::msg::{BusMessage, BusPing};
use vn_bus::testing::{RecordingSink, StaticViews, sample_messages};
use vn_types::codec::{SchemaVersion, Versioned, encode_versioned};
use vn_types::{
    CellId, CellLeaseToken, LeaseEpoch, NodeId, Role, RoleSet, Tick, TrustDomain, WorldId,
};

const WORLD: WorldId = WorldId::new(0xB05);
const MAX_FRAME: usize = 64 << 10;
const SENTINEL: u64 = 0x05e1_71e1;

fn identity(i: u8, node: u32) -> PeerIdentity {
    let (role, domain) = match i % 6 {
        0 => (Role::CellWorker, TrustDomain::Script),
        1 => (Role::Gateway, TrustDomain::Edge),
        2 => (Role::CellManager, TrustDomain::Core),
        3 => (Role::Store, TrustDomain::Core),
        4 => (Role::Auth, TrustDomain::Core),
        _ => (Role::Services, TrustDomain::Script),
    };
    match PeerIdentity::new(WORLD, NodeId::new(node), RoleSet::single(role), domain) {
        Ok(p) => p,
        Err(e) => panic!("harness identity: {e:?}"),
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"))
    })
}

/// One sample of every catalogue type with its encoded body, encoded once (bodies above the fuzz frame cap are
/// left out: they cannot ride a frame here).
fn samples() -> &'static [(BusMessage, Vec<u8>)] {
    static S: OnceLock<Vec<(BusMessage, Vec<u8>)>> = OnceLock::new();
    S.get_or_init(|| {
        sample_messages()
            .into_iter()
            .filter_map(|m| {
                let b = m.encode_body().ok()?;
                (b.len() + 64 <= MAX_FRAME).then_some((m, b))
            })
            .collect()
    })
}

/// Part 1: the pure decoders.
fn pure(data: &[u8]) {
    let Ok(frame) = decode_frame(data, MAX_FRAME) else {
        return;
    };
    match encode_frame(&frame.header, frame.body, MAX_FRAME) {
        Ok(again) if again.as_ref() == data => {}
        other => panic!("frame does not re-encode to its bytes: {other:?}"),
    }
    let Ok(msg) = BusMessage::decode(frame.header.ty, frame.header.ver, frame.body) else {
        return;
    };
    let body = msg
        .encode_body()
        .unwrap_or_else(|e| panic!("decoded message does not re-encode: {e:?}"));
    match BusMessage::decode(msg.message_type(), msg.version(), &body) {
        Ok(again) if again == msg => {}
        other => panic!("message round trip differs: {other:?} vs {msg:?}"),
    }
}

/// A frame for sample `i` with fuzz bytes xored over its body, at version N or N−1, with the fuzzer's rpc / lease.
fn structured(sel: &[u8], overlay: &[u8]) -> Option<Vec<u8>> {
    let s = samples();
    let flags = *sel.get(1)?;
    let (c, e) = (*sel.get(2)?, *sel.get(3)?);
    let (m, body) = s.get(usize::from(*sel.first()?) % s.len().max(1))?;
    let mut body = body.clone();
    for (b, x) in body.iter_mut().zip(overlay) {
        *b ^= *x;
    }
    if let Some(&cut) = sel.get(4)
        && cut & 0x80 != 0
    {
        body.truncate(usize::from(cut & 0x7f).min(body.len()));
    }
    let ver = if flags & 1 == 0 {
        m.version()
    } else {
        SchemaVersion::new(m.version().get().saturating_sub(1))
    };
    let rpc = match (flags >> 1) & 3 {
        0 => RpcMeta::None,
        1 => RpcMeta::Request {
            corr: 7,
            deadline_ms: 1000,
        },
        _ => RpcMeta::Response { corr: 7 },
    };
    let lease = (flags & 8 != 0).then(|| CellLeaseToken {
        cell: CellId::new(u32::from(c % 4) + 1),
        lease_epoch: LeaseEpoch::new(u32::from(e % 4) + 1),
    });
    let header = FrameHeader {
        ty: m.message_type(),
        ver,
        tick: Tick::new(5),
        lease,
        trace: TraceContext::NONE,
        rpc,
    };
    encode_frame(&header, &body, MAX_FRAME)
        .ok()
        .map(|b| b.to_vec())
}

fn sentinel() -> Vec<u8> {
    let body = encode_versioned(&BusPing { nonce: SENTINEL }).unwrap_or_default();
    let header = FrameHeader {
        ty: BusPing::TYPE,
        ver: BusPing::VERSION,
        tick: Tick::new(5),
        lease: None,
        trace: TraceContext::NONE,
        rpc: RpcMeta::Request {
            corr: u64::MAX,
            deadline_ms: 1000,
        },
    };
    encode_frame(&header, &body, MAX_FRAME)
        .map(|b| b.to_vec())
        .unwrap_or_default()
}

/// Part 2: the real receive pipeline.
fn live(sender_kind: u8, receiver_kind: u8, frame: Vec<u8>) {
    let sender_id = identity(sender_kind, 11);
    let receiver_id = identity(receiver_kind, 21);
    let views = Arc::new(StaticViews::new());
    // Node 11 holds Cell 2 at lease epoch 3: lease-bearing frames with that token pass B4, others do not.
    views.set_lease(CellId::new(2), NodeId::new(11), LeaseEpoch::new(3));
    let cfg = BusConfig {
        max_frame_len: MAX_FRAME,
        lease_wait: Duration::from_millis(1),
        ..BusConfig::default()
    };
    runtime().block_on(async move {
        let sink = Arc::new(RecordingSink::new());
        let a = Bus::new(sender_id, cfg.clone(), AuthzViews::from_one(views.clone()), sink.clone());
        let b = Bus::new(receiver_id, cfg, AuthzViews::from_one(views.clone()), sink);
        let Ok((to_b, at_b)) = inproc::connect(&a, &b) else {
            return;
        };
        let Some(mut inbox) = b.take_inbox() else {
            panic!("harness: inbox taken");
        };
        if to_b.send_raw_frame(frame.into()).is_err() || to_b.send_raw_frame(sentinel().into()).is_err() {
            return;
        }
        loop {
            let got = tokio::select! {
                m = inbox.recv() => m,
                () = at_b.closed() => None,
                () = tokio::time::sleep(Duration::from_millis(500)) => None,
            };
            let Some(inb) = got else { break };
            if let BusMessage::BusPing(p) = &inb.message
                && p.nonce == SENTINEL
            {
                break;
            }
            let rule = inb.message.rule();
            let peer = inb.link.peer();
            if let Err(d) = check_kind(rule, &inb.header.rpc, inb.header.lease.is_some()) {
                panic!("{} delivered with the wrong kind: {d:?}", rule.name);
            }
            if let Err(d) = check_sender(rule, peer) {
                panic!("{} delivered from a sender its rule refuses ({peer:?}): {d:?}", rule.name);
            }
            if let Err(d) = check_receiver(rule, b.local()) {
                panic!("{} delivered to a receiver its rule refuses: {d:?}", rule.name);
            }
            if rule.lease == LeaseRule::Required {
                let Some(token) = inb.header.lease else {
                    panic!("{} delivered without the lease its rule requires", rule.name);
                };
                if check_lease(views.as_ref(), token, peer.node()) != LeaseStatus::Current {
                    panic!("{} delivered under a lease that is not the sender's current one: {token:?}", rule.name);
                }
            }
        }
        a.links().iter().for_each(|l| l.close());
        b.links().iter().for_each(|l| l.close());
    });
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let (head, rest) = data.split_at(3);
    pure(rest);
    let frame = if head[2] & 1 == 0 {
        rest.to_vec()
    } else {
        let (sel, overlay) = rest.split_at(rest.len().min(5));
        match structured(sel, overlay) {
            Some(f) => {
                pure(&f);
                f
            }
            None => return,
        }
    };
    live(head[0], head[1], frame);
});
