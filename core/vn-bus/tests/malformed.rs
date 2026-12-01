// SPDX-License-Identifier: MIT OR Apache-2.0
//! Malformed frames from an authenticated peer (ADR-0001 rev 4 §4 I0; threat model FZ-6), on both buses.
//!
//! Frame-level damage that keeps frame boundaries intact is dropped and counted (`net.decode_error`), and the link
//! survives; a bad `len` prefix desynchronises a byte stream, so it closes the link on both buses; too many malformed
//! frames in a window close the link.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use vn_bus::frame::{FrameHeader, RpcMeta, TraceContext, encode_frame, encode_message};
use vn_bus::msg::*;
use vn_bus::testing::{StaticViews, sample_token};
use vn_bus::{BusConfig, BusMessage, CloseReason, SecurityEventKind, SendMeta};
use vn_types::{
    AuthorityEpoch, BoundedVec, CellId, EntityId, LeaseEpoch, MessageType, NodeId, Role,
    SchemaVersion, Tick, Versioned,
};

const MAX: usize = 1 << 24;

fn views() -> Arc<StaticViews> {
    let v = Arc::new(StaticViews::new());
    v.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(2));
    v
}

fn accept() -> Accept {
    Accept {
        entity: EntityId::new(1).unwrap(),
        epoch: AuthorityEpoch::new(1),
        attempt: 1,
    }
}

fn header(ty: MessageType, ver: u8, lease: bool) -> FrameHeader {
    FrameHeader {
        ty,
        ver: SchemaVersion::new(ver),
        tick: Tick::new(1),
        lease: lease.then(|| sample_token(1, 2)),
        to: lease.then(|| sample_token(9, 1)),
        trace: TraceContext::NONE,
        rpc: RpcMeta::None,
    }
}

fn hostile_frames() -> Vec<(&'static str, Bytes)> {
    let good = encode_message(
        &accept(),
        &SendMeta::default()
            .with_lease(sample_token(1, 2))
            .with_to(sample_token(9, 1)),
        RpcMeta::None,
        MAX,
    )
    .unwrap();
    let body = &good[57..];
    let mut out = vec![
        (
            "unknown type",
            encode_frame(&header(MessageType::new(0x7777), 1, false), b"xyz", MAX).unwrap(),
        ),
        (
            "version N+1",
            encode_frame(&header(Accept::TYPE, 3, true), body, MAX).unwrap(),
        ),
        (
            "version 0 (never existed)",
            encode_frame(&header(Accept::TYPE, 0, true), body, MAX).unwrap(),
        ),
        (
            "version 1 of a clean-break type (ADR-0003 rev 4.2: no v1 reader)",
            encode_frame(&header(Accept::TYPE, 1, true), body, MAX).unwrap(),
        ),
    ];
    let mut trailing = body.to_vec();
    trailing.push(0);
    out.push((
        "trailing bytes",
        encode_frame(&header(Accept::TYPE, 2, true), &trailing, MAX).unwrap(),
    ));
    out.push((
        "truncated body",
        encode_frame(&header(Accept::TYPE, 2, true), &body[..body.len() - 1], MAX).unwrap(),
    ));
    out.push((
        "body above the type cap",
        encode_frame(&header(Accept::TYPE, 2, true), &[0u8; 65], MAX).unwrap(),
    ));
    let mut flags = good.to_vec();
    flags[7] = 0x80;
    out.push(("unknown flag", flags.into()));
    let mut lease_without_flag = encode_message(
        &CellSubscribe {
            cells: BoundedVec::empty(),
            from_tick: Tick::new(1),
        },
        &SendMeta::default(),
        RpcMeta::None,
        MAX,
    )
    .unwrap()
    .to_vec();
    lease_without_flag[16] = 9;
    out.push(("lease fields without flag", lease_without_flag.into()));
    // A hostile length prefix inside a BoundedVec: count far above the cap and the bytes present.
    let mut sub = encode_message(
        &CellSubscribe {
            cells: BoundedVec::empty(),
            from_tick: Tick::new(1),
        },
        &SendMeta::default(),
        RpcMeta::None,
        MAX,
    )
    .unwrap()
    .to_vec();
    sub[57] = 0xff; // varint count 0xff 0xff 0x03 ...
    sub.splice(50..50, [0xff, 0x03]);
    let len = u32::try_from(sub.len() - 4).unwrap();
    sub[..4].copy_from_slice(&len.to_le_bytes());
    out.push(("hostile sequence length", sub.into()));
    // A non-finite float in a Ghost position.
    let ghost = Ghost {
        entity: EntityId::new(1).unwrap(),
        epoch: AuthorityEpoch::new(1),
        tick: Tick::new(1),
        kin: vn_bus::msg::Kinematics::default(),
        speed: 0.0,
        changed: None,
    };
    let mut nan = encode_message(
        &ghost,
        &SendMeta::default()
            .with_lease(sample_token(1, 2))
            .with_to(sample_token(9, 1)),
        RpcMeta::None,
        MAX,
    )
    .unwrap()
    .to_vec();
    nan[57 + 8 + 4 + 8..57 + 8 + 4 + 8 + 4].copy_from_slice(&f32::NAN.to_le_bytes());
    out.push(("non-finite float", nan.into()));
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_frames_are_dropped_and_the_link_survives() {
    for mode in MODES {
        let pki = Pki::new("w");
        let v = views();
        let a = Node::new(&pki, 10, &[Role::CellWorker], v.clone());
        let mut b = Node::new(&pki, 11, &[Role::CellWorker], v.clone());
        let (l, peer) = link(mode, &a, &b).await;
        let frames = hostile_frames();
        let n = frames.len();
        for (_, f) in &frames {
            l.send_raw_frame(f.clone()).unwrap();
        }
        // A good frame after all of them still arrives.
        l.send(
            &accept(),
            SendMeta::default()
                .with_lease(sample_token(1, 2))
                .with_to(sample_token(9, 1)),
        )
        .await
        .unwrap();
        assert_eq!(
            recv(&mut b.inbox).await.message,
            BusMessage::Accept(accept())
        );
        let s = b.bus.stats();
        assert_eq!(
            usize::try_from(s.malformed).unwrap(),
            n,
            "{mode:?}: every hostile frame counted ({:?})",
            frames.iter().map(|(w, _)| *w).collect::<Vec<_>>()
        );
        assert_eq!(b.sink.count(SecurityEventKind::DecodeError), n);
        assert!(!peer.is_closed());
        expect_nothing(&mut b.inbox, Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_length_prefix_closes_the_link() {
    for mode in MODES {
        for (what, frame) in [
            (
                "len below header",
                Bytes::from_static(&[3, 0, 0, 0, 1, 2, 3]),
            ),
            ("len above maximum", {
                let mut f = vec![0u8; 64];
                f[..4].copy_from_slice(&u32::MAX.to_le_bytes());
                Bytes::from(f)
            }),
        ] {
            let pki = Pki::new("w");
            let v = views();
            let a = Node::new(&pki, 10, &[Role::CellWorker], v.clone());
            let b = Node::new(&pki, 11, &[Role::CellWorker], v.clone());
            let (l, peer) = link(mode, &a, &b).await;
            l.send_raw_frame(frame).unwrap();
            peer.closed().await;
            assert_eq!(
                peer.close_reason(),
                Some(CloseReason::Framing),
                "{mode:?}: {what}"
            );
            l.closed().await;
            assert_eq!(
                b.sink.count(SecurityEventKind::DecodeError),
                1,
                "{mode:?}: {what}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_many_malformed_frames_close_the_link() {
    for mode in MODES {
        let pki = Pki::new("w");
        let v = views();
        let config = BusConfig {
            malformed_limit: 3,
            ..BusConfig::default()
        };
        let a = Node::new(&pki, 10, &[Role::CellWorker], v.clone());
        let b = Node::with_config(&pki, 11, &[Role::CellWorker], v.clone(), config);
        let (l, peer) = link(mode, &a, &b).await;
        for _ in 0..4 {
            l.send_raw_frame(
                encode_frame(&header(MessageType::new(0x7777), 1, false), b"", MAX).unwrap(),
            )
            .unwrap();
        }
        peer.closed().await;
        assert_eq!(
            peer.close_reason(),
            Some(CloseReason::TooManyMalformed),
            "{mode:?}"
        );
    }
}
