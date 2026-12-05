// SPDX-License-Identifier: MIT OR Apache-2.0
//! Receiver-side authorization (contracts §3.3 B4, B11, TD5, T12; ADR-0002 §D9 receiver table), on both buses.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use vn_bus::frame::{RpcMeta, encode_message};
use vn_bus::msg::*;
use vn_bus::testing::{StaticViews, sample_offer, sample_receipt, sample_token};
use vn_bus::{
    BusConfig, BusMessage, Denial, PeerRefused, RpcError, SecurityEventKind, SendError, SendMeta,
    inproc,
};
use vn_types::{
    AuthorityEpoch, BoundedBytes, BoundedString, BoundedVec, CellId, EntityId, LeaseEpoch, NodeId,
    PlayerId, ResourceId, Role, RoleSet, SessionId, Tick, UnixMillis,
};

const MAX: usize = 1 << 24;

fn shared_views() -> Arc<StaticViews> {
    let v = Arc::new(StaticViews::new());
    v.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(2));
    v.set_lease(CellId::new(2), NodeId::new(11), LeaseEpoch::new(3));
    v
}

fn lease_meta() -> SendMeta {
    SendMeta::at(Tick::new(100)).with_lease(sample_token(1, 2))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_role_sending_offer_is_denied() {
    for mode in MODES {
        let pki = Pki::new("w");
        let views = shared_views();
        let mut target = Node::new(&pki, 11, &[Role::CellWorker], views.clone());
        let offer = sample_offer(42, sample_token(1, 2), CellId::new(2));
        let wrong: [&[Role]; 6] = [
            &[Role::Gateway],
            &[Role::Relay],
            &[Role::Services],
            &[Role::PluginHost],
            &[Role::CellManager],
            &[Role::Store],
        ];
        for (i, roles) in wrong.iter().enumerate() {
            let node = 30 + u32::try_from(i).unwrap();
            // Even if the map says this node holds the lease, a non-cell-worker may not send an Offer.
            views.set_lease(CellId::new(1), NodeId::new(node), LeaseEpoch::new(2));
            let hostile = Node::new(&pki, node, roles, views.clone());
            let (l, _) = link(mode, &hostile, &target).await;
            // The sender-side sanity check refuses it ...
            assert!(matches!(
                l.try_send(&offer, lease_meta().with_to(sample_token(2, 1))),
                Err(SendError::WouldBeDenied(Denial::Role { .. }))
            ));
            // ... and the receiver refuses the raw frame by the certificate's role, before decoding the body.
            let before = target.sink.count(SecurityEventKind::RoleDenied);
            l.send_raw_frame(
                encode_message(
                    &offer,
                    &lease_meta().with_to(sample_token(2, 1)),
                    RpcMeta::None,
                    MAX,
                )
                .unwrap(),
            )
            .unwrap();
            eventually("role denial", || {
                target.sink.count(SecurityEventKind::RoleDenied) == before + 1
            })
            .await;
        }
        expect_nothing(&mut target.inbox, Duration::from_millis(30)).await;
        // The right role with the current lease is delivered.
        views.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(2));
        let cw = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
        let (l, _) = link(mode, &cw, &target).await;
        l.send(&offer, lease_meta().with_to(sample_token(2, 1)))
            .await
            .unwrap();
        assert_eq!(
            recv(&mut target.inbox).await.message,
            BusMessage::Offer(offer.clone())
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_sending_control_plane_rpc_is_denied() {
    for mode in MODES {
        let pki = Pki::new("w");
        let views = shared_views();
        let mut cm = Node::new(&pki, 1, &[Role::CellManager], views.clone());
        let mut ca = Node::new(&pki, 2, &[Role::Ca], views.clone());
        let relay = Node::new(&pki, 40, &[Role::Relay], views.clone());
        let (to_cm, _) = link(mode, &relay, &cm).await;
        let (to_ca, _) = link(mode, &relay, &ca).await;

        let hb = NodeHeartbeat {
            seq: 1,
            tick: Tick::new(1),
            wall: UnixMillis::new(1),
            tick_offset_us: 0,
        };
        // Sender side: the bus will not even build it.
        assert!(matches!(
            to_cm
                .request(&hb, SendMeta::default(), Duration::from_secs(1))
                .await,
            Err(RpcError::Send(SendError::WouldBeDenied(
                Denial::Role { .. }
            )))
        ));
        // Receiver side: raw control-plane requests from a relay certificate are refused by role.
        let req = |corr| RpcMeta::Request {
            corr,
            deadline_ms: 1000,
        };
        let fetch = AuthorityFetch {
            entity: EntityId::new(1).unwrap(),
            anchor: None,
            request: vn_bus::msg::FetchId(1),
            claim: None,
        };
        let renew = CertRenewRequest {
            csr: BoundedBytes::from_slice(&[0x30; 64]).unwrap(),
        };
        let fence = FenceCheck {
            lease: vn_types::FencedLease {
                resource: ResourceId::new("shop").unwrap(),
                key: vn_types::LeaseKey::new("k").unwrap(),
                epoch: vn_types::FenceEpoch::new(1),
            },
            actor: EntityId::new(1).unwrap(),
            space: vn_types::SpaceRef::BASE,
        };
        to_cm
            .send_raw_frame(encode_message(&hb, &SendMeta::default(), req(1), MAX).unwrap())
            .unwrap();
        to_cm
            .send_raw_frame(encode_message(&fetch, &SendMeta::default(), req(2), MAX).unwrap())
            .unwrap();
        to_cm
            .send_raw_frame(encode_message(&fence, &SendMeta::default(), req(3), MAX).unwrap())
            .unwrap();
        to_cm
            .send_raw_frame(
                encode_message(&EntityIdBlockRequest {}, &SendMeta::default(), req(4), MAX)
                    .unwrap(),
            )
            .unwrap();
        to_ca
            .send_raw_frame(encode_message(&renew, &SendMeta::default(), req(5), MAX).unwrap())
            .unwrap();
        eventually("relay RPCs denied", || {
            cm.sink.count(SecurityEventKind::RoleDenied) == 4
                && ca.sink.count(SecurityEventKind::RoleDenied) == 1
        })
        .await;
        expect_nothing(&mut cm.inbox, Duration::from_millis(30)).await;
        expect_nothing(&mut ca.inbox, Duration::from_millis(10)).await;
        // A relay may still use link-level liveness.
        let (pong, ()) = tokio::join!(
            to_cm.request(
                &BusPing { nonce: 1 },
                SendMeta::default(),
                Duration::from_secs(5)
            ),
            async {
                let mut m = recv(&mut cm.inbox).await;
                m.respond(&BusPong { nonce: 1 }, SendMeta::default())
                    .unwrap();
            }
        );
        assert_eq!(pong.unwrap(), BusPong { nonce: 1 });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_checks_stale_foreign_and_body_mismatch() {
    for mode in MODES {
        let pki = Pki::new("w");
        let views = shared_views();
        let a = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
        let mut b = Node::new(&pki, 11, &[Role::CellWorker], views.clone());
        let (l, _) = link(mode, &a, &b).await;
        let acc = Accept {
            entity: EntityId::new(1).unwrap(),
            epoch: AuthorityEpoch::new(1),
            attempt: 1,
        };
        // Missing token on an authority-bearing type: refused before the lease check.
        l.send_raw_frame(encode_message(&acc, &SendMeta::default(), RpcMeta::None, MAX).unwrap())
            .unwrap();
        // Stale epoch and a lease held by another node.
        l.send(
            &acc,
            SendMeta::default()
                .with_lease(sample_token(1, 1))
                .with_to(sample_token(9, 1)),
        )
        .await
        .unwrap();
        l.send(
            &acc,
            SendMeta::default()
                .with_lease(sample_token(2, 3))
                .with_to(sample_token(9, 1)),
        )
        .await
        .unwrap();
        // An Offer whose body names a different source than the header token.
        let offer = sample_offer(42, sample_token(1, 2), CellId::new(2));
        let mut lying = offer.clone();
        lying.offer.header.source = sample_token(2, 3);
        l.send_raw_frame(
            encode_message(
                &lying,
                &lease_meta().with_to(sample_token(2, 1)),
                RpcMeta::None,
                MAX,
            )
            .unwrap(),
        )
        .unwrap();
        // An AuthorityChanged claiming another holder.
        let ac = vn_bus::testing::sample_authority_changed(42, sample_token(2, 2), CellId::new(1));
        l.send_raw_frame(encode_message(&ac, &lease_meta(), RpcMeta::None, MAX).unwrap())
            .unwrap();
        eventually("lease denials", || b.bus.stats().denied == 5).await;
        assert_eq!(b.sink.count(SecurityEventKind::KindViolation), 1);
        assert_eq!(b.sink.count(SecurityEventKind::StaleLease), 2);
        assert_eq!(b.sink.count(SecurityEventKind::BodyMismatch), 2);
        expect_nothing(&mut b.inbox, Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_newer_than_map_waits_for_delta_and_keeps_fifo() {
    for mode in MODES {
        let pki = Pki::new("w");
        let views = shared_views();
        let config = BusConfig {
            lease_wait: Duration::from_millis(300),
            ..BusConfig::default()
        };
        let a = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
        let mut b = Node::with_config(&pki, 11, &[Role::CellWorker], views.clone(), config);
        let (l, _) = link(mode, &a, &b).await;
        let acc = |e: u64| Accept {
            entity: EntityId::new(e).unwrap(),
            epoch: AuthorityEpoch::new(1),
            attempt: 1,
        };
        // Epoch 3 is newer than the receiver's map (epoch 2): it waits.
        l.send(
            &acc(1),
            SendMeta::default()
                .with_lease(sample_token(1, 3))
                .with_to(sample_token(9, 1)),
        )
        .await
        .unwrap();
        // Later frames on the same link (one needs no lease at all) must not overtake it.
        let sub = CellSubscribe {
            cells: BoundedVec::new(vec![CellId::new(1)]).unwrap(),
            from_tick: Tick::new(1),
        };
        l.send(&sub, SendMeta::default()).await.unwrap();
        l.send(
            &acc(2),
            SendMeta::default()
                .with_lease(sample_token(1, 3))
                .with_to(sample_token(9, 1)),
        )
        .await
        .unwrap();
        expect_nothing(&mut b.inbox, Duration::from_millis(80)).await;
        assert_eq!(b.bus.stats().lease_deferred, 1);
        // The map delta arrives.
        views.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(3));
        b.bus.lease_view_changed();
        let first = recv(&mut b.inbox).await;
        assert!(matches!(first.message, BusMessage::Accept(ref x) if x.entity.get() == 1));
        assert_eq!(
            recv(&mut b.inbox).await.message,
            BusMessage::CellSubscribe(sub)
        );
        let third = recv(&mut b.inbox).await;
        assert!(matches!(third.message, BusMessage::Accept(ref x) if x.entity.get() == 2));
        expect_nothing(&mut b.inbox, Duration::from_millis(30)).await;

        // A lease that never appears is dropped after the wait, without a security event (gaps never emit).
        l.send(
            &acc(3),
            SendMeta::default()
                .with_lease(sample_token(7, 1))
                .with_to(sample_token(9, 1)),
        )
        .await
        .unwrap();
        eventually("lease wait expired", || b.bus.stats().lease_expired == 1).await;
        assert!(b.sink.events().is_empty(), "{:?}", b.sink.events());
        // The link still works afterwards.
        l.send(
            &acc(4),
            SendMeta::default()
                .with_lease(sample_token(1, 3))
                .with_to(sample_token(9, 1)),
        )
        .await
        .unwrap();
        assert!(
            matches!(recv(&mut b.inbox).await.message, BusMessage::Accept(ref x) if x.entity.get() == 4)
        );
        views.set_lease(CellId::new(1), NodeId::new(10), LeaseEpoch::new(2));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grants_must_reach_the_right_node_and_role() {
    for mode in MODES {
        let pki = Pki::new("w");
        let views = shared_views();
        let cm = Node::new(&pki, 1, &[Role::CellManager], views.clone());
        let mut gw = Node::new(&pki, 20, &[Role::Gateway], views.clone());
        let mut cw = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
        let (to_gw, _) = link(mode, &cm, &gw).await;
        let (to_cw, _) = link(mode, &cm, &cw).await;
        let BusMessage::CellLeaseGrant(grant) = vn_bus::testing::sample_messages()
            .into_iter()
            .find(|m| matches!(m, BusMessage::CellLeaseGrant(_)))
            .unwrap()
        else {
            unreachable!()
        };
        // Cell leases only to cell-worker (B11).
        to_gw
            .send_raw_frame(
                encode_message(&grant, &SendMeta::default(), RpcMeta::None, MAX).unwrap(),
            )
            .unwrap();
        eventually("misrouted", || {
            gw.sink.count(SecurityEventKind::Misrouted) == 1
        })
        .await;
        // Addressed to another node.
        let mut other = grant.clone();
        other.holder = NodeId::new(99);
        to_cw.send(&other, SendMeta::default()).await.unwrap();
        eventually("not for this node", || {
            cw.sink.count(SecurityEventKind::BodyMismatch) == 1
        })
        .await;
        // The right node.
        let mut mine = grant.clone();
        mine.holder = NodeId::new(10);
        to_cw.send(&mine, SendMeta::default()).await.unwrap();
        assert_eq!(
            recv(&mut cw.inbox).await.message,
            BusMessage::CellLeaseGrant(mine)
        );
        expect_nothing(&mut gw.inbox, Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn monotonic_versions_and_deny_list() {
    for mode in MODES {
        let pki = Pki::new("w");
        let views = shared_views();
        let cm = Node::new(&pki, 1, &[Role::CellManager], views.clone());
        let mut cw = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
        let gw = Node::new(&pki, 20, &[Role::Gateway], views.clone());
        let (to_cw, _) = link(mode, &cm, &cw).await;
        let (gw_cw, cw_gw) = link(mode, &gw, &cw).await;
        let delta = |v| PartitionMapDelta {
            version: v,
            base_version: v - 1,
            changes: BoundedVec::empty(),
        };
        for v in [5, 5, 4, 6] {
            to_cw.send(&delta(v), SendMeta::default()).await.unwrap();
        }
        let got: Vec<u64> = vec![recv(&mut cw.inbox).await, recv(&mut cw.inbox).await]
            .into_iter()
            .map(|m| match m.message {
                BusMessage::PartitionMapDelta(d) => d.version,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(got, vec![5, 6]);
        assert_eq!(cw.sink.count(SecurityEventKind::VersionRegression), 2);

        // B11: the cell manager deny-lists the gateway; the bus applies it and closes the link.
        let deny = CertDenyList {
            version: 1,
            nodes: BoundedVec::new(vec![NodeId::new(20)]).unwrap(),
        };
        to_cw.send(&deny, SendMeta::default()).await.unwrap();
        cw_gw.closed().await;
        gw_cw.closed().await;
        assert_eq!(cw_gw.close_reason(), Some(vn_bus::CloseReason::DenyListed));
        assert!(cw.bus.deny_list().contains(NodeId::new(20)));
        assert_eq!(cw.sink.count(SecurityEventKind::CertRevoked), 1);
        // It is still delivered to the role.
        assert!(matches!(
            recv(&mut cw.inbox).await.message,
            BusMessage::CertDenyList(_)
        ));
        // New links from that node are refused.
        if mode == Mode::InProc {
            assert!(matches!(
                inproc::connect(&gw.bus, &cw.bus),
                Err(PeerRefused::DenyListed(_))
            ));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn caller_context_is_bound_to_assignment_td5() {
    for mode in MODES {
        let pki = Pki::new("w");
        let views = shared_views();
        let mut svc = Node::new(&pki, 30, &[Role::Services], views.clone());
        let cw = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
        let gw = Node::new(&pki, 20, &[Role::Gateway], views.clone());
        let (cw_svc, _) = link(mode, &cw, &svc).await;
        let (gw_svc, _) = link(mode, &gw, &svc).await;
        let session = SessionId::new(5).unwrap();
        let player = PlayerId::new(6).unwrap();
        views.bind_session(session, NodeId::new(20));
        let call = |ctx: CallerContext, receipt: Option<Receipt>| ServiceCall {
            call_id: CallId::from_parts(1, [0; 10]),
            target: ResourceId::new("shop").unwrap(),
            service: BoundedString::try_from("orders").unwrap(),
            method: BoundedString::try_from("place").unwrap(),
            ctx,
            receipt,
            attested_record: None,
            fence: None,
            args: BoundedBytes::empty(),
            key: None,
            attempt: 0,
            idem: None,
        };
        let script = |actor| CallerContext {
            resource: Some(ResourceId::new("shop-ui").unwrap()),
            side: ScriptSide::Sim,
            actor,
            space: None,
        };
        let client = |actor| CallerContext {
            resource: None,
            side: ScriptSide::Client,
            actor,
            space: None,
        };
        let req = |corr| RpcMeta::Request {
            corr,
            deadline_ms: 1000,
        };
        let raw = |c: &ServiceCall, corr| {
            encode_message(c, &SendMeta::default(), req(corr), MAX).unwrap()
        };

        // Not hosted → refused; acting for a player without receipt or authority → refused.
        cw_svc
            .send_raw_frame(raw(&call(script(None), None), 1))
            .unwrap();
        eventually("unhosted resource denied", || svc.bus.stats().denied == 1).await;
        views.host_resource(NodeId::new(10), ResourceId::new("shop-ui").unwrap());
        cw_svc
            .send_raw_frame(raw(&call(script(Some(Actor::Player(player))), None), 2))
            .unwrap();
        // Gateway: no receipt; receipt of another gateway; unbound session; a script resource asserted.
        gw_svc
            .send_raw_frame(raw(&call(client(None), None), 3))
            .unwrap();
        let foreign = sample_receipt(NodeId::new(21), session, player);
        gw_svc
            .send_raw_frame(raw(&call(client(None), Some(foreign)), 4))
            .unwrap();
        let unbound = sample_receipt(NodeId::new(20), SessionId::new(77).unwrap(), player);
        gw_svc
            .send_raw_frame(raw(&call(client(None), Some(unbound)), 5))
            .unwrap();
        let good = sample_receipt(NodeId::new(20), session, player);
        gw_svc
            .send_raw_frame(raw(&call(script(None), Some(good.clone())), 6))
            .unwrap();
        eventually("TD5 denials", || svc.bus.stats().denied == 6).await;
        assert_eq!(svc.sink.count(SecurityEventKind::AssignmentDenied), 5);
        assert_eq!(svc.sink.count(SecurityEventKind::SessionDenied), 1);
        expect_nothing(&mut svc.inbox, Duration::from_millis(30)).await;

        // Allowed: hosted resource, player via receipt; gateway with its own receipt for a bound session.
        cw_svc
            .send_raw_frame(raw(
                &call(script(Some(Actor::Player(player))), Some(good.clone())),
                7,
            ))
            .unwrap();
        gw_svc
            .send_raw_frame(raw(
                &call(client(Some(Actor::Player(player))), Some(good)),
                8,
            ))
            .unwrap();
        let first = recv(&mut svc.inbox).await;
        let second = recv(&mut svc.inbox).await;
        assert!(matches!(first.message, BusMessage::ServiceCall(_)));
        assert!(matches!(second.message, BusMessage::ServiceCall(_)));
        assert_eq!(
            [first.peer().node(), second.peer().node()]
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>(),
            [NodeId::new(10), NodeId::new(20)].into_iter().collect()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identities_from_different_worlds_never_share_a_bus() {
    let pki = Pki::new("w");
    let views = shared_views();
    let a = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
    let other = vn_bus::PeerIdentity::for_roles(
        vn_types::WorldId::new(0xcd),
        NodeId::new(11),
        RoleSet::single(Role::CellWorker),
    )
    .unwrap();
    let bus = vn_bus::Bus::new(
        other,
        BusConfig::default(),
        vn_bus::AuthzViews::deny_all(),
        Arc::new(vn_bus::TracingSecuritySink),
    );
    assert!(matches!(
        inproc::connect(&a.bus, &bus),
        Err(PeerRefused::WorldMismatch { .. })
    ));
}

/// G4 (contracts B12, rev 4.4 R0-6): a caller-side denial whose detail starts `B12:` is logged under rule `B12`,
/// every other assignment denial under `TD5`.
#[test]
fn b12_assignment_denials_name_rule_b12() {
    let b12 = Denial::Assignment {
        what: "B12: side not given by the sender's roles",
    };
    assert_eq!(b12.clause(), "B12");
    let td5 = Denial::Assignment {
        what: "resource not hosted by the sender",
    };
    assert_eq!(td5.clause(), "TD5");
}
