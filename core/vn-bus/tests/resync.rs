// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded queues with backpressure and the RESYNC rule for lagging subscribers (contracts §3.3 B3; ADR-0002 §D9:
//! "a subscriber >3 ticks behind gets RESYNC: a keyframe carrying (entity, epoch, holder)").

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use vn_bus::msg::*;
use vn_bus::testing::{StaticViews, sample_authority_changed, sample_token};
use vn_bus::{BusConfig, BusMessage, SendError, SendMeta};
use vn_types::{
    AuthorityEpoch, BoundedBytes, BoundedVec, CellId, EntityId, LeaseEpoch, NodeId, Role, Tick,
    Vec3,
};

fn views() -> Arc<StaticViews> {
    let v = Arc::new(StaticViews::new());
    v.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(2));
    v
}

fn delta(tick: u64) -> CellDelta {
    CellDelta {
        tick: Tick::new(tick),
        records: BoundedBytes::new(vec![0xab; 64 * 1024]).unwrap(),
        authority: BoundedVec::empty(),
    }
}

fn at(tick: u64) -> SendMeta {
    SendMeta::at(Tick::new(tick)).with_lease(sample_token(1, 2))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lagging_subscriber_gets_resync() {
    for mode in MODES {
        let pki = Pki::new("w");
        let v = views();
        let small_inbox = BusConfig {
            inbox_capacity: 1,
            wire_frames: 1,
            ..BusConfig::default()
        };
        let cw = Node::with_config(
            &pki,
            10,
            &[Role::CellWorker],
            v.clone(),
            small_inbox.clone(),
        );
        let mut gw = Node::with_config(&pki, 20, &[Role::Gateway], v.clone(), small_inbox);
        let (to_gw, _) = link(mode, &cw, &gw).await;

        // The gateway stops reading; the cell keeps publishing one delta per tick.
        let mut resync_at = None;
        for tick in 1..=5_000u64 {
            match to_gw.try_send(&delta(tick), at(tick)) {
                Ok(()) => {}
                Err(SendError::ResyncRequired { cell }) => {
                    assert_eq!(cell, CellId::new(1));
                    resync_at = Some(tick);
                    break;
                }
                Err(e) => panic!("unexpected {e:?}"),
            }
            // Give the writer a chance to fill the wire, like a 30 Hz tick would.
            tokio::task::yield_now().await;
        }
        let r = resync_at.expect("the subscriber never lagged");
        let stats = to_gw.stats();
        assert_eq!(stats.resyncs, 1, "{mode:?}");
        let dropped = stats.deltas_dropped;
        assert!(dropped >= 1, "{mode:?}: lagging deltas must be dropped");

        // Until a keyframe goes out, further deltas of that Cell are refused.
        assert_eq!(
            to_gw.try_send(&delta(r + 1), at(r + 1)),
            Err(SendError::ResyncRequired {
                cell: CellId::new(1)
            })
        );
        let keyframe = Resync {
            tick: Tick::new(r + 1),
            entries: BoundedVec::new(vec![sample_authority_changed(
                42,
                CellId::new(1),
                CellId::new(2),
            )])
            .unwrap(),
            records: BoundedBytes::new(vec![0xcd; 1024]).unwrap(),
        };
        to_gw.send(&keyframe, at(r + 1)).await.unwrap();
        to_gw.send(&delta(r + 2), at(r + 2)).await.unwrap();

        // The gateway catches up: a consecutive prefix of deltas, the keyframe, then the stream resumes.
        let mut prefix = 0u64;
        loop {
            let m = recv(&mut gw.inbox).await;
            match m.message {
                BusMessage::CellDelta(d) => {
                    assert_eq!(
                        d.tick.get(),
                        prefix + 1,
                        "{mode:?}: deltas before the keyframe are a prefix"
                    );
                    prefix += 1;
                }
                BusMessage::Resync(k) => {
                    assert_eq!(k, keyframe);
                    break;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        match recv(&mut gw.inbox).await.message {
            BusMessage::CellDelta(d) => assert_eq!(d.tick.get(), r + 2),
            other => panic!("unexpected {other:?}"),
        }
        // Nothing was lost silently: every accepted delta was delivered or dropped by RESYNC.
        assert_eq!(prefix + dropped, r - 1, "{mode:?}");
        println!("{mode:?}: resync at tick {r}, delivered {prefix}, dropped {dropped}");
    }
}

fn ghost(entity: u64) -> Ghost {
    Ghost {
        entity: EntityId::new(entity).unwrap(),
        epoch: AuthorityEpoch::new(1),
        tick: Tick::new(1),
        position: Vec3::ZERO,
        velocity: Vec3::ZERO,
        state: BoundedBytes::new(vec![7; 16 * 1024]).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backpressure_bounds_the_queue_and_send_waits() {
    for mode in MODES {
        let pki = Pki::new("w");
        let v = views();
        let config = BusConfig {
            inbox_capacity: 1,
            wire_frames: 1,
            data_queue_frames: 8,
            ..BusConfig::default()
        };
        let a = Node::with_config(&pki, 10, &[Role::CellWorker], v.clone(), config.clone());
        let mut b = Node::with_config(&pki, 11, &[Role::CellWorker], v.clone(), config);
        let (l, _) = link(mode, &a, &b).await;

        // Fill until the lane stays full: the writer may still move one write batch (≤256 KiB) onto the wire.
        let mut accepted = 0u64;
        let mut e = 1u64;
        loop {
            match l.try_send(&ghost(e), at(1)) {
                Ok(()) => {
                    accepted += 1;
                    e += 1;
                    assert!(e < 10_000, "{mode:?}: the queue never filled");
                    tokio::task::yield_now().await;
                }
                Err(SendError::Backpressure) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if l.try_send(&ghost(e), at(1)) == Err(SendError::Backpressure) {
                        break;
                    }
                    accepted += 1;
                    e += 1;
                }
                Err(other) => panic!("unexpected {other:?}"),
            }
        }
        assert!(accepted < 10_000, "{mode:?}: the queue never filled");
        assert!(l.queued_frames() <= 8, "{mode:?}: the lane is bounded");
        assert!(l.stats().backpressure >= 1);

        // A waiting send completes once the receiver drains; nothing is dropped and order holds.
        let marker = 1_000_000u64;
        let l2 = l.clone();
        let waiting = tokio::spawn(async move { l2.send(&ghost(marker), at(1)).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished(), "{mode:?}: send must wait for room");
        for e in 1..=accepted {
            match recv(&mut b.inbox).await.message {
                BusMessage::Ghost(g) => assert_eq!(g.entity.get(), e, "{mode:?}"),
                other => panic!("unexpected {other:?}"),
            }
        }
        match recv(&mut b.inbox).await.message {
            BusMessage::Ghost(g) => assert_eq!(g.entity.get(), marker),
            other => panic!("unexpected {other:?}"),
        }
        waiting.await.unwrap().unwrap();
        println!("{mode:?}: {accepted} frames before backpressure");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_drops_queued_frames_at_most_once() {
    let pki = Pki::new("w");
    let v = views();
    let config = BusConfig {
        inbox_capacity: 1,
        wire_frames: 1,
        ..BusConfig::default()
    };
    let a = Node::with_config(&pki, 10, &[Role::CellWorker], v.clone(), config.clone());
    let mut b = Node::with_config(&pki, 11, &[Role::CellWorker], v.clone(), config);
    let (l, peer) = link(Mode::InProc, &a, &b).await;
    let mut accepted = 0u64;
    for e in 1..=20u64 {
        if l.try_send(&ghost(e), at(1)).is_ok() {
            accepted += 1;
        }
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(l.queued_frames() > 0);
    l.close();
    assert_eq!(l.try_send(&ghost(99), at(1)), Err(SendError::Closed));
    // Frames already on the wire are still delivered; the peer sees the close once its role drains them.
    let mut delivered = 0u64;
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(200), b.inbox.recv()).await {
        delivered += 1;
    }
    peer.closed().await;
    eventually(
        "every accepted frame delivered or dropped at close, none twice",
        || delivered + l.stats().dropped_on_close == accepted,
    )
    .await;
    assert!(l.stats().dropped_on_close > 0);
}
