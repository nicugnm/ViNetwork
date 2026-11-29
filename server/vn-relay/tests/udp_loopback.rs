// SPDX-License-Identifier: MIT OR Apache-2.0
//! Loopback tests of both relay modes (ADR-0002 rev 4 §D2.2, §D2.7): in-process (cluster of one) and standalone
//! with authenticated link frames. Loopback only; no external network.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use vn_relay::classify::{NetcodeType, build};
use vn_relay::runtime::unix_now_ms;
use vn_relay::{
    ChannelPort, DownstreamPacket, GatewayLinkEnd, GatewaySelectKey, LinkKey, LinkPort, Relay,
    RelayConfig, RelayId, RelayKeys, RelayServer, RouteTicket, RouteTicketKey, UpFrame,
    UpstreamKind,
};
use vn_types::{NodeId, SessionId, WorldId};

const W: WorldId = WorldId::new(0x5151);
const GW: NodeId = NodeId::new(21);

fn keys() -> RelayKeys {
    RelayKeys {
        route: RouteTicketKey::new(&[0x31; 32]),
        select: GatewaySelectKey::new([0x32; 32]),
        membership: None,
        allow_map: None,
    }
}

async fn listeners(n: usize) -> Vec<UdpSocket> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    v
}

fn request() -> Vec<u8> {
    build::request(unix_now_ms() / 1000 + 30, [4u8; 24])
}

async fn recv(sock: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = vec![0u8; 2048];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("timed out")
        .unwrap();
    buf.truncate(n);
    (buf, from)
}

#[tokio::test]
async fn in_process_mode_forwards_both_ways() {
    let mut relay = Relay::new(
        RelayConfig::new(RelayId(1), W),
        keys(),
        std::time::Instant::now(),
    );
    relay.set_live_gateways(vec![GW]);
    let (port, mut up_rx) = ChannelPort::new(1024);
    let server = RelayServer::start(relay, listeners(3).await, Arc::new(port));
    let handle = server.handle();
    let relay_addr = handle.listener_addr(1).unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client.local_addr().unwrap();
    // Garbage first: dropped, never reaches the gateway.
    client.send_to(&[0x55; 77], relay_addr).await.unwrap();
    client.send_to(&request(), relay_addr).await.unwrap();
    let up = tokio::time::timeout(Duration::from_secs(5), up_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up.gateway, GW);
    assert_eq!(up.src, client_addr);
    assert_eq!(up.listener.0, 1);
    assert_eq!(up.datagram.len(), 1086);
    assert_eq!(up.kind, UpstreamKind::Data);

    // Gateway answers (challenge-sized), then validates the address.
    let challenge = build::session(NetcodeType::Challenge, 1, 308);
    handle
        .send_down(&DownstreamPacket {
            gateway: GW,
            dst: client_addr,
            validated: false,
            close: false,
            datagram: challenge.clone(),
        })
        .unwrap();
    let (got, from) = recv(&client).await;
    assert_eq!(got, challenge);
    assert_eq!(
        from, relay_addr,
        "downstream leaves from the listener the flow arrived on"
    );
    client
        .send_to(&build::session(NetcodeType::Response, 1, 308), relay_addr)
        .await
        .unwrap();
    let up = tokio::time::timeout(Duration::from_secs(5), up_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up.datagram.len(), 1 + 1 + 308 + 16);
    handle
        .send_down(&DownstreamPacket {
            gateway: GW,
            dst: client_addr,
            validated: true,
            close: false,
            datagram: build::session(NetcodeType::KeepAlive, 2, 8),
        })
        .unwrap();
    let _ = recv(&client).await;
    assert!(handle.with_core(|r| r.flows().get(&client_addr).unwrap().is_validated()));
    // A gateway that does not own the flow cannot send to the client.
    assert!(
        handle
            .send_down(&DownstreamPacket {
                gateway: NodeId::new(99),
                dst: client_addr,
                validated: true,
                close: false,
                datagram: vec![1, 2, 3],
            })
            .is_err()
    );
    assert!(handle.with_core(|r| r.stats().total_drops()) >= 1);
}

#[tokio::test]
async fn in_process_rebind_supersede_over_udp() {
    let route = RouteTicketKey::new(&[0x31; 32]);
    let mut relay = Relay::new(
        RelayConfig::new(RelayId(1), W),
        keys(),
        std::time::Instant::now(),
    );
    relay.set_live_gateways(vec![GW]);
    let (port, mut up_rx) = ChannelPort::new(64);
    let server = RelayServer::start(relay, listeners(1).await, Arc::new(port));
    let handle = server.handle();
    let relay_addr = handle.listener_addr(0).unwrap();
    let ticket = route.seal(&RouteTicket {
        world_id: W,
        gateway_id: GW,
        session_id: SessionId::new(7).unwrap(),
        conn_tag: 1,
        generation: 0,
        expiry_unix_s: u32::try_from(unix_now_ms() / 1000 + 600).unwrap(),
    });
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    a.send_to(&build::rebind(&ticket, 1, 100), relay_addr)
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), up_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        first.kind,
        UpstreamKind::Rebind {
            keepalive_seq: 100,
            superseded: None,
            ..
        }
    ));
    b.send_to(&build::rebind(&ticket, 2, 101), relay_addr)
        .await
        .unwrap();
    let second = tokio::time::timeout(Duration::from_secs(5), up_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        second.kind,
        UpstreamKind::Rebind { keepalive_seq: 101, superseded: Some(prev), .. } if prev == a.local_addr().unwrap()
    ));
    let sid = SessionId::new(7).unwrap();
    assert_eq!(
        handle.with_core(|r| r.provisional_addr(sid, 0)),
        Some(b.local_addr().unwrap())
    );
    // The superseded path gets nothing; the candidate gets ≤3× what it sent (160 B → 480 B).
    assert!(
        handle
            .send_down(&DownstreamPacket {
                gateway: GW,
                dst: a.local_addr().unwrap(),
                validated: false,
                close: false,
                datagram: vec![0; 46]
            })
            .is_err()
    );
    for _ in 0..3 {
        handle
            .send_down(&DownstreamPacket {
                gateway: GW,
                dst: b.local_addr().unwrap(),
                validated: false,
                close: false,
                datagram: vec![0; 46],
            })
            .unwrap();
    }
    assert!(
        handle
            .send_down(&DownstreamPacket {
                gateway: GW,
                dst: b.local_addr().unwrap(),
                validated: false,
                close: false,
                datagram: vec![0; 400]
            })
            .is_err()
    );
}

#[tokio::test]
async fn standalone_mode_uses_authenticated_link_frames() {
    let mut relay = Relay::new(
        RelayConfig::new(RelayId(3), W),
        keys(),
        std::time::Instant::now(),
    );
    relay.set_live_gateways(vec![GW]);
    // The gateway's link endpoint and the relay's link socket.
    let gw_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let link_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let key = LinkKey::from_bytes([0x77; 32]); // in production: exported from the mTLS control session
    let port = Arc::new(LinkPort::new(link_sock.clone(), RelayId(3)));
    port.add_link(GW, &key, gw_sock.local_addr().unwrap());
    let mut server = RelayServer::start(relay, listeners(1).await, port.clone());
    server.start_link_receiver(link_sock.clone(), port.clone());
    let handle = server.handle();
    let relay_addr = handle.listener_addr(0).unwrap();
    let mut gw_end = GatewayLinkEnd::new(&key, RelayId(3));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&request(), relay_addr).await.unwrap();
    let (frame, from) = recv(&gw_sock).await;
    assert_eq!(from, link_sock.local_addr().unwrap());
    assert_eq!(frame.len(), 33 + 1086 + 16);
    let UpFrame::Data { src, datagram, .. } = gw_end.open_up(&frame, from).unwrap() else {
        panic!("expected data")
    };
    assert_eq!(src, client.local_addr().unwrap());
    assert_eq!(datagram.len(), 1086);
    // Replayed frame at the gateway: refused.
    assert!(gw_end.open_up(&frame, from).is_err());

    // Downstream: an authenticated frame reaches the client; a forged one does not.
    let challenge = build::session(NetcodeType::Challenge, 1, 308);
    let down = gw_end.seal_down(src, false, false, &challenge).unwrap();
    gw_sock
        .send_to(&down, link_sock.local_addr().unwrap())
        .await
        .unwrap();
    let (got, _) = recv(&client).await;
    assert_eq!(got, challenge);
    let mut forger = GatewayLinkEnd::new(&LinkKey::from_bytes([0x78; 32]), RelayId(3));
    let forged = forger.seal_down(src, true, false, &[9u8; 40]).unwrap();
    gw_sock
        .send_to(&forged, link_sock.local_addr().unwrap())
        .await
        .unwrap();
    // The replayed genuine frame is refused too.
    gw_sock
        .send_to(&down, link_sock.local_addr().unwrap())
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let r = tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await;
    assert!(r.is_err(), "nothing forged or replayed reaches the client");
    assert!(!handle.with_core(|r| r.flows().get(&src).unwrap().is_validated()));
}
