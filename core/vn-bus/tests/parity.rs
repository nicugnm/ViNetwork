// SPDX-License-Identifier: MIT OR Apache-2.0
//! The in-process bus and the UDS + mTLS bus behave identically (contracts §3.3 B4, B5 serialize-always).
//!
//! One scenario runs over both transports and records every observable outcome (deliveries, answers, refusals,
//! security events, counters, close reasons) in a transcript; the transcripts must be equal.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use vn_bus::frame::{RpcMeta, encode_message};
use vn_bus::msg::*;
use vn_bus::testing::{StaticViews, sample_offer, sample_token};
use vn_bus::{BusMessage, RpcError, SendError, SendMeta};
use vn_types::{
    AuthorityEpoch, BoundedVec, CellId, EntityId, LeaseEpoch, NodeId, Role, SessionId, Tick,
    UnixMillis,
};

fn kinds(n: &Node) -> Vec<String> {
    n.sink
        .events()
        .iter()
        .map(|e| e.kind.as_type().to_owned())
        .collect()
}

async fn scenario(mode: Mode) -> Vec<String> {
    let pki = Pki::new("world");
    let views = Arc::new(StaticViews::new());
    views.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(2));
    views.set_lease(CellId::new(2), NodeId::new(11), LeaseEpoch::new(3));
    views.bind_session(SessionId::new(5).unwrap(), NodeId::new(20));

    let mut a = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
    let mut b = Node::new(&pki, 11, &[Role::CellWorker], views.clone());
    let mut cm = Node::new(&pki, 1, &[Role::CellManager], views.clone());
    let gw = Node::new(&pki, 20, &[Role::Relay, Role::Gateway], views.clone());
    let (a_b, b_a) = link(mode, &a, &b).await;
    let (a_cm, _cm_a) = link(mode, &a, &cm).await;
    let (gw_b, _b_gw) = link(mode, &gw, &b).await;
    let cm_a = cm.bus.link_to(NodeId::new(10)).unwrap();

    let mut t = Vec::new();
    let lease_a = SendMeta::at(Tick::new(100))
        .with_lease(sample_token(1, 2))
        .with_to(sample_token(2, 1));

    // 1. Per-link FIFO.
    for i in 1..=100u64 {
        a_b.send(
            &Accept {
                entity: EntityId::new(i).unwrap(),
                epoch: AuthorityEpoch::new(1),
                attempt: 1,
            },
            lease_a,
        )
        .await
        .unwrap();
    }
    for i in 1..=100u64 {
        let m = recv(&mut b.inbox).await;
        match m.message {
            BusMessage::Accept(acc) => assert_eq!(acc.entity.get(), i, "FIFO order"),
            other => panic!("unexpected {other:?}"),
        }
    }
    t.push("fifo: 100 in order".to_owned());

    // 2. A valid Offer arrives intact with the sender's certificate identity and lease token.
    let offer = sample_offer(42, sample_token(1, 2), CellId::new(2));
    a_b.send(&offer, lease_a).await.unwrap();
    let m = recv(&mut b.inbox).await;
    assert_eq!(m.message, BusMessage::Offer(offer.clone()));
    t.push(format!(
        "offer from {} lease {:?} tick {}",
        m.peer(),
        m.header.lease,
        m.header.tick.get()
    ));

    // 3. Request/response.
    let hb = NodeHeartbeat {
        seq: 1,
        tick: Tick::new(100),
        wall: UnixMillis::new(1),
        tick_offset_us: 0,
    };
    let (ack, ()) = tokio::join!(
        a_cm.request(&hb, SendMeta::at(Tick::new(100)), Duration::from_secs(5)),
        async {
            let mut m = recv(&mut cm.inbox).await;
            assert!(m.is_request());
            let BusMessage::NodeHeartbeat(h) = &m.message else {
                panic!("expected a heartbeat")
            };
            let ack = HeartbeatAck {
                seq: h.seq,
                tick: Tick::new(101),
                renewed: 1,
                world_rx_us: 3_366_000,
                world_tx_us: 3_366_010,
                horizon: Tick::new(1_901),
            };
            m.respond(&ack, SendMeta::at(Tick::new(101))).unwrap();
        }
    );
    t.push(format!("heartbeat ack {:?}", ack.unwrap()));

    // 4. A gateway (relay+gateway certificate) sends an Offer: refused by role (B4, ADR-0002 §D9 row 2).
    let raw = encode_message(&offer, &lease_a, RpcMeta::None, 1 << 20).unwrap();
    gw_b.send_raw_frame(raw).unwrap();
    eventually("gateway Offer denied", || b.bus.stats().denied == 1).await;
    t.push(format!("gateway offer: events {:?}", kinds(&b)));
    b.sink.clear();

    // 5. Stale lease epoch, 6. a lease held by another node.
    let acc = Accept {
        entity: EntityId::new(1).unwrap(),
        epoch: AuthorityEpoch::new(1),
        attempt: 1,
    };
    let stale = SendMeta::at(Tick::new(100))
        .with_lease(sample_token(1, 1))
        .with_to(sample_token(9, 1));
    a_b.send(&acc, stale).await.unwrap();
    let foreign = SendMeta::at(Tick::new(100))
        .with_lease(sample_token(2, 3))
        .with_to(sample_token(9, 1));
    a_b.send(&acc, foreign).await.unwrap();
    eventually("lease denials", || b.bus.stats().denied == 3).await;
    t.push(format!("stale/foreign lease: events {:?}", kinds(&b)));
    b.sink.clear();

    // 7. ClientBatch: bound session delivered, unbound session refused (T12).
    let batch = |s: u64| ClientBatch {
        session: SessionId::new(s).unwrap(),
        tick: Tick::new(5),
        items: BoundedVec::empty(),
    };
    gw_b.send(&batch(5), SendMeta::at(Tick::new(5)))
        .await
        .unwrap();
    let m = recv(&mut b.inbox).await;
    t.push(format!(
        "client batch from {} delivered: {:?}",
        m.peer(),
        m.message
    ));
    gw_b.send(&batch(6), SendMeta::at(Tick::new(5)))
        .await
        .unwrap();
    eventually("unbound session denied", || b.bus.stats().denied == 4).await;
    t.push(format!("unbound session: events {:?}", kinds(&b)));
    b.sink.clear();

    // 8. A malformed body is dropped; the link keeps working.
    let mut bad = encode_message(&acc, &lease_a, RpcMeta::None, 1 << 20)
        .unwrap()
        .to_vec();
    bad.truncate(bad.len() - 2);
    let len = u32::try_from(bad.len() - 4).unwrap();
    bad[..4].copy_from_slice(&len.to_le_bytes());
    a_b.send_raw_frame(bad.into()).unwrap();
    let (pong, ()) = tokio::join!(
        a_b.request(
            &BusPing { nonce: 7 },
            SendMeta::default(),
            Duration::from_secs(5)
        ),
        async {
            let mut m = recv(&mut b.inbox).await;
            let BusMessage::BusPing(p) = &m.message else {
                panic!("expected ping")
            };
            let pong = BusPong { nonce: p.nonce };
            m.respond(&pong, SendMeta::default()).unwrap();
        }
    );
    t.push(format!(
        "after malformed: {:?}, events {:?}",
        pong.unwrap(),
        kinds(&b)
    ));
    b.sink.clear();

    // 9. Deadline: the handler answers too late.
    let (late, ()) = tokio::join!(
        a_b.request(
            &BusPing { nonce: 8 },
            SendMeta::default(),
            Duration::from_millis(50)
        ),
        async {
            let mut m = recv(&mut b.inbox).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            let r = m.respond(&BusPong { nonce: 8 }, SendMeta::default());
            assert_eq!(r, Err(SendError::DeadlinePassed));
        }
    );
    t.push(format!("late answer: {late:?}"));

    // 10. A dropped request fails fast with NoHandler.
    let fetch = AuthorityFetch {
        entity: EntityId::new(42).unwrap(),
        anchor: None,
        request: vn_bus::msg::FetchId(1),
        claim: None,
    };
    let (nohandler, ()) = tokio::join!(
        a_cm.request(&fetch, SendMeta::default(), Duration::from_secs(5)),
        async {
            let m = recv(&mut cm.inbox).await;
            drop(m);
        }
    );
    t.push(format!("dropped request: {nohandler:?}"));
    assert!(matches!(
        nohandler,
        Err(RpcError::Remote {
            code: BusErrorCode::NoHandler,
            ..
        })
    ));

    // 11. An unsolicited AuthorityRecord (response only, A3) is dropped without delivery.
    let record = AuthorityRecord {
        body: AuthorityRecordBody {
            entity: EntityId::new(42).unwrap(),
            epoch: AuthorityEpoch::new(9),
            holder: vn_bus::testing::sample_token(1, 2),
            decision: vn_bus::msg::DecisionId::new(3),
            request: vn_bus::msg::FetchId(1),
        },
        signature: Signature([1; 64]),
    };
    let raw = encode_message(
        &record,
        &SendMeta::default(),
        RpcMeta::Response { corr: 999 },
        1 << 20,
    )
    .unwrap();
    cm_a.send_raw_frame(raw.clone()).unwrap();
    let raw_oneway = encode_message(&record, &SendMeta::default(), RpcMeta::None, 1 << 20).unwrap();
    cm_a.send_raw_frame(raw_oneway).unwrap();
    eventually("unsolicited record dropped", || {
        a.bus.stats().late_responses == 1 && a.bus.stats().denied == 1
    })
    .await;
    t.push(format!("unsolicited record: events {:?}", kinds(&a)));
    expect_nothing(&mut a.inbox, Duration::from_millis(30)).await;

    // 12. A framing error closes the link on both sides.
    a_b.send_raw_frame(bytes::Bytes::from_static(&[3, 0, 0, 0, 1, 2, 3]))
        .unwrap();
    b_a.closed().await;
    a_b.closed().await;
    t.push(format!(
        "framing error: b {:?}, a {:?}, events {:?}",
        b_a.close_reason(),
        a_b.close_reason(),
        kinds(&b)
    ));

    let s = b.bus.stats();
    t.push(format!(
        "b counters: delivered {} denied {} malformed {} responses {} late_answers {}",
        s.delivered, s.denied, s.malformed, s.responses, s.late_answers
    ));
    t
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_process_uds_and_tcp_behave_identically() {
    let in_proc = scenario(Mode::InProc).await;
    let uds = scenario(Mode::Uds).await;
    let tcp = scenario(Mode::Tcp).await;
    for line in &in_proc {
        println!("{line}");
    }
    assert_eq!(in_proc, uds);
    assert_eq!(in_proc, tcp);
    assert!(in_proc.len() >= 12);
    // Spot-check the expectations themselves, not only their equality.
    assert!(in_proc[3].contains("bus.role_denied"), "{}", in_proc[3]);
    assert!(
        in_proc[4].matches("repl.stale_lease").count() == 2,
        "{}",
        in_proc[4]
    );
    assert!(in_proc[6].contains("bus.session_denied"), "{}", in_proc[6]);
    assert!(in_proc[7].contains("net.decode_error"), "{}", in_proc[7]);
    assert!(in_proc[8].contains("DeadlineExceeded"), "{}", in_proc[8]);
    assert!(
        in_proc[10].contains("bus.kind_violation"),
        "{}",
        in_proc[10]
    );
    assert!(
        in_proc[11].contains("Some(Framing)") && in_proc[11].contains("Some(PeerClosed)"),
        "{}",
        in_proc[11]
    );
}
