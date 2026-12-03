// SPDX-License-Identifier: MIT OR Apache-2.0
//! Request/response with deadlines and the contracts §5.2 delivery classes on the bus.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use vn_bus::frame::{RpcMeta, encode_message};
use vn_bus::msg::*;
use vn_bus::testing::StaticViews;
use vn_bus::{
    BusConfig, BusMessage, Delivery, Routed, RpcError, SecurityEventKind, SendError, SendMeta,
};
use vn_types::{BoundedBytes, BoundedString, NodeId, ResourceId, Role, Tick, UnixMillis};

fn call(id: u8) -> ServiceCall {
    ServiceCall {
        call_id: CallId::from_parts(1_800_000_000_000, [id; 10]),
        target: ResourceId::new("shop").unwrap(),
        service: BoundedString::try_from("orders").unwrap(),
        method: BoundedString::try_from("place").unwrap(),
        ctx: CallerContext {
            resource: Some(ResourceId::new("shop-ui").unwrap()),
            side: ScriptSide::Sim,
            actor: None,
            space: None,
        },
        receipt: None,
        attested_record: None,
        fence: None,
        args: BoundedBytes::from_slice(b"{\"sku\":1}").unwrap(),
        key: None,
        attempt: 0,
        idem: None,
    }
}

fn hb(seq: u64) -> NodeHeartbeat {
    NodeHeartbeat {
        seq,
        tick: Tick::new(seq),
        wall: UnixMillis::new(1),
        tick_offset_us: 0,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_calls_are_at_least_once_with_one_call_id() {
    assert_eq!(
        <ServiceCall as Routed>::RULE.delivery,
        Delivery::AtLeastOnce
    );
    for mode in MODES {
        let pki = Pki::new("w");
        let views = Arc::new(StaticViews::new());
        views.host_resource(NodeId::new(10), ResourceId::new("shop-ui").unwrap());
        let caller = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
        let mut svc = Node::new(&pki, 30, &[Role::Services], views.clone());
        let _ = link(mode, &caller, &svc).await;
        let req = call(7);
        let (reply, attempts) = tokio::join!(
            caller.bus.call_at_least_once(
                NodeId::new(30),
                &req,
                SendMeta::default(),
                Duration::from_secs(20),
                Duration::from_millis(100),
            ),
            async {
                // The first attempt is "lost" (the handler is too slow); the retry carries the same CallId.
                let mut first = recv(&mut svc.inbox).await;
                let mut second = recv(&mut svc.inbox).await;
                let (BusMessage::ServiceCall(a), BusMessage::ServiceCall(b)) =
                    (&first.message, &second.message)
                else {
                    panic!("expected two calls")
                };
                assert_eq!(
                    a.call_id, b.call_id,
                    "{mode:?}: retries keep the CallId (P3)"
                );
                assert_eq!(a, b);
                let reply = ServiceReply {
                    call_id: b.call_id,
                    result: ServiceResult::Ok(BoundedBytes::from_slice(b"ok").unwrap()),
                };
                assert_eq!(
                    first.respond(&reply, SendMeta::default()),
                    Err(SendError::DeadlinePassed)
                );
                second.respond(&reply, SendMeta::default()).unwrap();
                2
            }
        );
        let reply = reply.unwrap();
        assert_eq!(reply.call_id, req.call_id);
        assert_eq!(attempts, 2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_least_once_waits_for_a_link_and_gives_up_at_the_deadline() {
    let pki = Pki::new("w");
    let views = Arc::new(StaticViews::new());
    views.host_resource(NodeId::new(10), ResourceId::new("shop-ui").unwrap());
    let caller = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
    // No link yet: retried until the overall deadline.
    let start = tokio::time::Instant::now();
    let r = caller
        .bus
        .call_at_least_once(
            NodeId::new(30),
            &call(1),
            SendMeta::default(),
            Duration::from_millis(300),
            Duration::from_millis(50),
        )
        .await;
    assert_eq!(r, Err(RpcError::DeadlineExceeded));
    assert!(start.elapsed() >= Duration::from_millis(300));

    // The link appears while the call is retrying: the call goes through.
    let mut svc = Node::new(&pki, 30, &[Role::Services], views.clone());
    let req = call(2);
    let (r, ()) = tokio::join!(
        caller.bus.call_at_least_once(
            NodeId::new(30),
            &req,
            SendMeta::default(),
            Duration::from_secs(5),
            Duration::from_millis(200)
        ),
        async {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = link(Mode::InProc, &caller, &svc).await;
            let mut m = recv(&mut svc.inbox).await;
            let reply = ServiceReply {
                call_id: req.call_id,
                result: ServiceResult::Err {
                    code: 1,
                    message: BoundedString::try_from("nope").unwrap(),
                },
            };
            m.respond(&reply, SendMeta::default()).unwrap();
        }
    );
    assert!(matches!(
        r.unwrap().result,
        ServiceResult::Err { code: 1, .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deadlines_pending_bounds_and_link_failure() {
    for mode in MODES {
        let pki = Pki::new("w");
        let views = Arc::new(StaticViews::new());
        let config = BusConfig {
            max_pending_requests: 2,
            ..BusConfig::default()
        };
        let cw = Node::with_config(&pki, 10, &[Role::CellWorker], views.clone(), config);
        let mut cm = Node::new(&pki, 1, &[Role::CellManager], views.clone());
        let (l, peer) = link(mode, &cw, &cm).await;

        // The deadline travels with the request.
        let first = hb(1);
        let (r, ()) = tokio::join!(
            l.request(&first, SendMeta::default(), Duration::from_millis(800)),
            async {
                let mut m = recv(&mut cm.inbox).await;
                let left = m
                    .deadline()
                    .unwrap()
                    .saturating_duration_since(tokio::time::Instant::now());
                assert!(
                    left <= Duration::from_millis(800) && left > Duration::from_millis(500),
                    "{left:?}"
                );
                // A wrong response type is refused locally.
                let wrong = LeaseHolderCheckResult {
                    verdict: vn_bus::msg::HolderVerdict::Live,
                };
                assert!(matches!(
                    m.respond(&wrong, SendMeta::default()),
                    Err(SendError::WrongResponseType { .. })
                ));
                m.respond(
                    &HeartbeatAck {
                        seq: 1,
                        tick: Tick::new(1),
                        renewed: 0,
                        world_rx_us: i64::MIN,
                        world_tx_us: i64::MIN,
                        horizon: Tick::MAX,
                    },
                    SendMeta::default(),
                )
                .unwrap();
            }
        );
        assert_eq!(r.unwrap().seq, 1);

        // At most `max_pending_requests` outstanding per link.
        let l1 = l.clone();
        let l2 = l.clone();
        let p1 = tokio::spawn(async move {
            l1.request(&hb(2), SendMeta::default(), Duration::from_secs(10))
                .await
        });
        let p2 = tokio::spawn(async move {
            l2.request(&hb(3), SendMeta::default(), Duration::from_secs(10))
                .await
        });
        let held = vec![recv(&mut cm.inbox).await, recv(&mut cm.inbox).await];
        assert_eq!(
            l.request(&hb(4), SendMeta::default(), Duration::from_secs(1))
                .await,
            Err(RpcError::TooManyPending)
        );
        // A hostile answer of the wrong type with a valid correlation id: refused and reported.
        let corr = match held[0].header.rpc {
            RpcMeta::Request { corr, .. } => corr,
            other => panic!("{other:?}"),
        };
        let wrong = LeaseHolderCheckResult {
            verdict: vn_bus::msg::HolderVerdict::Live,
        };
        held[0]
            .link
            .send_raw_frame(
                encode_message(
                    &wrong,
                    &SendMeta::default(),
                    RpcMeta::Response { corr },
                    1 << 20,
                )
                .unwrap(),
            )
            .unwrap();
        // Link failure: every pending request fails (at-most-once).
        eventually("bad response", || {
            cw.sink.count(SecurityEventKind::BadResponse) == 1
        })
        .await;
        peer.close();
        let r1 = p1.await.unwrap();
        let r2 = p2.await.unwrap();
        let mut outcomes = vec![format!("{r1:?}"), format!("{r2:?}")];
        outcomes.sort();
        assert!(
            outcomes.iter().any(|o| o.contains("BadResponse")),
            "{outcomes:?}"
        );
        assert!(
            outcomes.iter().any(|o| o.contains("LinkClosed")),
            "{outcomes:?}"
        );
        drop(held);
        assert_eq!(
            l.request(&hb(5), SendMeta::default(), Duration::from_secs(1))
                .await,
            Err(RpcError::LinkClosed)
        );
    }
}
