// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cross-host TCP+mTLS, 32-byte routing preamble, active deny-list closure, and M3 catalogue authz tests
//! (ADR-0014 §D2, §D4, §D5; M3 WP-1/WP-2/WP-4).

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use ed25519_dalek::SigningKey;
use tokio::net::TcpListener;
use vn_bus::frame::{RpcMeta, encode_message};
use vn_bus::membership::{
    ASSIGNMENT_DOMAIN, AssignmentSnapshot, DENYLIST_DOMAIN, HostState, MEMBERSHIP_DOMAIN,
    MemberAddr, MemberHost, MemberNode, MembershipSnapshot, MembershipView, NodeAssignment,
    SignedAssignmentView, SignedDenyListSnapshot, assignment_body_digest, sign_artefact,
    verify_artefact,
};
use vn_bus::msg::*;
use vn_bus::preamble::{PREAMBLE_TIMEOUT, Preamble, PreambleKind, read_preamble};
use vn_bus::testing::StaticViews;
use vn_bus::{
    AssignmentView, AuthzViews, Bus, BusConfig, BusMessage, CloseReason, ExpectedPeer, SendMeta,
    TlsSide, tcp,
};
use vn_types::codec::{BoundedBytes, BoundedString, BoundedVec};
use vn_types::{HostId, NodeId, ResourceId, Role, RoleSet, SpaceRef, Tick, TrustDomain};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preamble_dial_and_tcp_mtls_round_trip() {
    let pki = Pki::new("world");
    let views = Arc::new(StaticViews::new());

    let host_a = Node::new(&pki, 10, &[Role::Host], views.clone());
    let mut cm = Node::new(&pki, 1, &[Role::CellManager], views.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let preamble = Preamble {
        kind: PreambleKind::Control,
        world: WORLD,
        dialler: host_a.node(),
        target: cm.node(),
        nonce: 0x1234_5678_9abc_def0,
    };

    let (client_link, server_link) = tokio::join!(
        async {
            tcp::dial_with_preamble(
                addr,
                &preamble,
                &host_a.bus,
                &host_a.tls,
                ExpectedPeer::node(cm.node()).with_roles(RoleSet::single(Role::CellManager)),
            )
            .await
            .unwrap()
        },
        async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let got = read_preamble(&mut stream, PREAMBLE_TIMEOUT).await.unwrap();
            assert_eq!(got, preamble);
            tcp::connect(
                &cm.bus,
                &cm.tls,
                stream,
                TlsSide::Server,
                ExpectedPeer::node(got.dialler),
            )
            .await
            .unwrap()
        }
    );

    assert_eq!(client_link.peer().node(), cm.node());
    assert_eq!(server_link.peer().node(), host_a.node());

    // HostRegister / HostRegisterAck over TCP+mTLS.
    let reg = HostRegister {
        host: HostId::from_digest_prefix(&[0x55; 32]).unwrap(),
        advertise: BoundedString::try_from("127.0.0.1:7443".to_owned()).unwrap(),
        failure_domain: BoundedString::try_from("rack-a".to_owned()).unwrap(),
        roles: RoleSet::of(&[Role::CellWorker, Role::Gateway]),
        config_digest: [0x11; 32],
        lock_digest: [0x22; 32],
        boot_nonce: 42,
    };

    let (ack, ()) = tokio::join!(
        client_link.request(&reg, SendMeta::at(Tick::new(1)), Duration::from_secs(5)),
        async {
            let mut m = recv(&mut cm.inbox).await;
            assert_eq!(m.message, BusMessage::HostRegister(reg.clone()));
            m.respond(
                &HostRegisterAck {
                    accepted: true,
                    reason: BoundedString::default(),
                    membership_version: 3,
                    assignment_version: 2,
                    denylist_version: 1,
                },
                SendMeta::at(Tick::new(2)),
            )
            .unwrap();
        }
    );
    let ack = ack.unwrap();
    assert!(ack.accepted);
    assert_eq!(ack.membership_version, 3);

    // Active deny_nodes closes live TCP link immediately (ADR-0014 §D5) while retaining historical PeerKeys so
    // ADR-0003 (A3, A4, C6, H6-9) crash-recovery sweeps can still verify pre-crash Offer/Commit signatures.
    assert!(cm.bus.peer_keys().get(host_a.node()).is_some());
    assert!(!cm.bus.is_denied(host_a.node()));
    cm.bus.deny_nodes([host_a.node()]);
    server_link.closed().await;
    client_link.closed().await;
    assert_eq!(server_link.close_reason(), Some(CloseReason::DenyListed));
    assert!(cm.bus.is_denied(host_a.node()));
    assert!(cm.bus.peer_keys().get(host_a.node()).is_some());

    // Self-deny detection on host_a.
    assert!(!host_a.bus.is_self_denied());
    host_a.bus.deny_nodes([host_a.node()]);
    assert!(host_a.bus.is_self_denied());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_role_in_edge_domain_cannot_impersonate_gateway_for_service_calls() {
    // ADR-0014 §D2: Role::Host lives in TrustDomain::Edge, so no bus rule may authorize by domain == edge alone.
    let pki = Pki::new("world");
    let views = Arc::new(StaticViews::new());

    let host = Node::new(&pki, 10, &[Role::Host], views.clone());
    let svc = Node::new(&pki, 20, &[Role::Services], views.clone());
    let (h_s, _s_h) = link(Mode::Tcp, &host, &svc).await;

    let call = ServiceCall {
        call_id: CallId::from_parts(1_800_000_000_000, [1u8; 10]),
        target: ResourceId::new("core-shop").unwrap(),
        service: BoundedString::try_from("inventory".to_owned()).unwrap(),
        method: BoundedString::try_from("ping".to_owned()).unwrap(),
        ctx: CallerContext {
            side: ScriptSide::Client,
            resource: None,
            actor: None,
            space: Some(SpaceRef::BASE),
        },
        receipt: None,
        attested_record: None,
        fence: None,
        args: BoundedBytes::default(),
        key: None,
        attempt: 0,
        idem: None,
    };
    let raw = encode_message(
        &call,
        &SendMeta::at(Tick::new(1)),
        RpcMeta::Request {
            corr: 1,
            deadline_ms: 5_000,
        },
        1 << 20,
    )
    .unwrap();
    h_s.send_raw_frame(raw).unwrap();

    eventually("Host ServiceCall denied by role", || {
        svc.bus.stats().denied == 1
    })
    .await;
    assert!(
        svc.sink
            .events()
            .iter()
            .any(|e| e.kind.as_type() == "bus.role_denied")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_snapshots_and_raft_and_lanes_round_trip_over_tcp() {
    let pki = Pki::new("world");
    let views = Arc::new(StaticViews::new());
    let cm = Node::new(&pki, 1, &[Role::CellManager], views.clone());
    let mut store_a = Node::new(&pki, 2, &[Role::Store], views.clone());
    let mut store_b = Node::new(&pki, 3, &[Role::Store], views.clone());

    let (cm_a, _a_cm) = link(Mode::Tcp, &cm, &store_a).await;
    let (a_b, _b_a) = link(Mode::Tcp, &store_a, &store_b).await;

    // Sign MembershipSnapshot, AssignmentSnapshot, SignedDenyListSnapshot with a CM key.
    let cm_key = SigningKey::from_bytes(&[0x42; 32]);
    let cm_pub = cm_key.verifying_key().to_bytes();

    let host_id = HostId::from_digest_prefix(&[0xAB; 32]).unwrap();
    let res = ResourceId::new("core-shop").unwrap();

    let assign_snap = AssignmentSnapshot {
        world: WORLD,
        version: 1,
        deployment_gen: 1,
        entries: BoundedVec::try_from(vec![NodeAssignment {
            node: NodeId::new(20),
            roles: RoleSet::single(Role::Services),
            sim_resources: BoundedVec::default(),
            service_resources: BoundedVec::try_from(vec![res.clone()]).unwrap(),
            plugins: BoundedVec::default(),
            dedicated: None,
        }])
        .unwrap(),
    };
    let assign_digest = assignment_body_digest(&assign_snap).unwrap();

    let mem_snap = MembershipSnapshot {
        world: WORLD,
        version: 1,
        deployment_gen: 1,
        config_digest: [0x11; 32],
        lock_digest: [0x22; 32],
        assignment_version: 1,
        assignment_digest: assign_digest,
        hosts: BoundedVec::try_from(vec![MemberHost {
            host_id,
            failure_domain: BoundedString::try_from("az-1".to_owned()).unwrap(),
            agent_node: NodeId::new(10),
            addresses: BoundedVec::try_from(vec![MemberAddr("127.0.0.1:7443".parse().unwrap())])
                .unwrap(),
            state: HostState::Active,
        }])
        .unwrap(),
        nodes: BoundedVec::try_from(vec![MemberNode {
            node: NodeId::new(2),
            host_id,
            roles: RoleSet::single(Role::Store),
            domain: TrustDomain::Core,
            pubkey: [0x22; 32],
            ready: true,
        }])
        .unwrap(),
    };

    let deny_snap = SignedDenyListSnapshot {
        world: WORLD,
        version: 1,
        nodes: BoundedVec::try_from(vec![NodeId::new(99)]).unwrap(),
    };

    let mem_art = sign_artefact(MEMBERSHIP_DOMAIN, cm.node(), &cm_key, &mem_snap).unwrap();
    let assign_art = sign_artefact(ASSIGNMENT_DOMAIN, cm.node(), &cm_key, &assign_snap).unwrap();
    let deny_art = sign_artefact(DENYLIST_DOMAIN, cm.node(), &cm_key, &deny_snap).unwrap();

    cm_a.send(
        &MembershipPush {
            version: 1,
            artefact: mem_art,
        },
        SendMeta::at(Tick::new(5)),
    )
    .await
    .unwrap();
    cm_a.send(
        &AssignmentPush {
            version: 1,
            artefact: assign_art,
        },
        SendMeta::at(Tick::new(5)),
    )
    .await
    .unwrap();
    cm_a.send(
        &SignedDenyListPush {
            version: 1,
            artefact: deny_art,
        },
        SendMeta::at(Tick::new(5)),
    )
    .await
    .unwrap();

    let mem_view = MembershipView::new(WORLD, store_a.bus.peer_keys().clone());
    let assign_view = SignedAssignmentView::new(WORLD).with_leases(views.clone());

    for _ in 0..3 {
        let m = recv(&mut store_a.inbox).await;
        match m.message {
            BusMessage::MembershipPush(p) => {
                mem_view.apply_signed(&cm_pub, &p.artefact).unwrap();
            }
            BusMessage::AssignmentPush(p) => {
                assign_view
                    .apply_signed(&cm_pub, &p.artefact, Instant::now())
                    .unwrap();
            }
            BusMessage::SignedDenyListPush(p) => {
                let snap: SignedDenyListSnapshot =
                    verify_artefact(DENYLIST_DOMAIN, &cm_pub, &p.artefact).unwrap();
                assert_eq!(snap.world, WORLD);
                store_a.bus.deny_nodes(snap.nodes.into_vec());
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(assign_view.hosts_resource(NodeId::new(20), &res));
    assert!(store_a.bus.deny_list().contains(NodeId::new(99)));
    assert_eq!(mem_view.version(), 1);

    // RaftAppendEntries over TCP+mTLS between store peers.
    let append = RaftAppendEntries {
        group_kind: RaftGroupKind::StorePartition,
        group_id: 0,
        payload: BoundedBytes::try_from(vec![1, 2, 3, 4]).unwrap(),
    };
    let (reply, ()) = tokio::join!(
        a_b.request(&append, SendMeta::at(Tick::new(6)), Duration::from_secs(5)),
        async {
            let mut m = recv(&mut store_b.inbox).await;
            assert_eq!(m.message, BusMessage::RaftAppendEntries(append.clone()));
            m.respond(
                &RaftAppendReply {
                    group_kind: RaftGroupKind::StorePartition,
                    group_id: 0,
                    payload: BoundedBytes::try_from(vec![9, 9]).unwrap(),
                },
                SendMeta::at(Tick::new(6)),
            )
            .unwrap();
        }
    );
    assert_eq!(reply.unwrap().payload.as_slice(), &[9, 9]);

    // TimeProbe over TCP+mTLS.
    let mut cm_probe = Node::new(&pki, 4, &[Role::CellManager], views.clone());
    let (s_cm, _cm_s) = link(Mode::Tcp, &store_a, &cm_probe).await;
    let (probe_ack, ()) = tokio::join!(
        s_cm.request(
            &TimeProbe {
                seq: 7,
                t1_mono_us: 1_000_000,
            },
            SendMeta::at(Tick::new(10)),
            Duration::from_secs(5)
        ),
        async {
            let mut m = recv(&mut cm_probe.inbox).await;
            let BusMessage::TimeProbe(p) = &m.message else {
                panic!("expected TimeProbe");
            };
            m.respond(
                &TimeProbeAck {
                    seq: p.seq,
                    t1_mono_us: p.t1_mono_us,
                    t2_world_us: 2_000_000,
                    t3_world_us: 2_000_050,
                    horizon: Tick::new(500),
                },
                SendMeta::at(Tick::new(10)),
            )
            .unwrap();
        }
    );
    let probe_ack = probe_ack.unwrap();
    assert_eq!(probe_ack.seq, 7);
    assert_eq!(probe_ack.t3_world_us, 2_000_050);

    // Unused bus config sanity check.
    let _ = Bus::new(
        identity(99, &[Role::Store]),
        BusConfig::default(),
        AuthzViews::deny_all(),
        Arc::new(vn_bus::testing::RecordingSink::new()),
    );
}
