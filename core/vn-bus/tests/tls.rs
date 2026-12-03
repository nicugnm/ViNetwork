// SPDX-License-Identifier: MIT OR Apache-2.0
//! mTLS link setup over UDS (contracts §3.3 B6, B9, B11, TD1): certificate role mismatches, unexpected peers,
//! foreign CAs, expiry, deny-listed certificates. The sender's identity always comes from its certificate.

mod common;

use std::io;
use std::sync::Arc;

use common::*;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::UnixStream;
use vn_bus::testing::StaticViews;
use vn_bus::{
    BusTls, ExpectedPeer, IdentityError, LinkError, NodeCredentials, PeerRefused,
    SecurityEventKind, TlsError, TlsSide, uds,
};
use vn_types::{NodeId, Role, RoleSet, WorldId};

/// A hostile peer that presents any certificate and accepts any server.
#[derive(Debug)]
struct AcceptAll;

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn hostile_client(stream: UnixStream, creds: NodeCredentials) -> io::Result<()> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut c = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_client_auth_cert(creds.chain, creds.key)
        .unwrap();
    c.alpn_protocols = vec![vn_bus::tls::ALPN.to_vec()];
    let _s = tokio_rustls::TlsConnector::from(Arc::new(c))
        .connect(ServerName::try_from("x").unwrap(), stream)
        .await?;
    Ok(())
}

async fn hostile_server(stream: UnixStream, creds: NodeCredentials) -> io::Result<()> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut c = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(creds.chain, creds.key)
        .unwrap();
    c.alpn_protocols = vec![vn_bus::tls::ALPN.to_vec()];
    let _s = tokio_rustls::TlsAcceptor::from(Arc::new(c))
        .accept(stream)
        .await?;
    Ok(())
}

fn server_node(pki: &Pki) -> Node {
    Node::new(pki, 11, &[Role::CellWorker], Arc::new(StaticViews::new()))
}

async fn accept_hostile(pki: &Pki, uri_list: &[&str]) -> (Node, Result<vn_bus::Link, LinkError>) {
    let srv = server_node(pki);
    let (sa, sb) = UnixStream::pair().unwrap();
    let creds = pki.issue_uris(uri_list, false);
    let (_, res) = tokio::join!(
        hostile_client(sa, creds),
        uds::connect(&srv.bus, &srv.tls, sb, TlsSide::Server, ExpectedPeer::any())
    );
    (srv, res)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_role_mismatch_is_refused() {
    let pki = Pki::new("w");
    for (uri, why) in [
        (
            "vn://00000000000000ab/node/30/script/gateway",
            "role outside its declared domain",
        ),
        (
            "vn://00000000000000ab/node/30/edge/gateway+cell-worker",
            "mixed trust domains (TD1)",
        ),
        (
            "vn://00000000000000ab/node/30/core/cell-worker",
            "script role in a core certificate",
        ),
    ] {
        let (srv, res) = accept_hostile(&pki, &[uri]).await;
        assert!(
            matches!(
                res,
                Err(LinkError::Identity(IdentityError::DomainMismatch { .. }))
            ),
            "{why}: {res:?}"
        );
        assert_eq!(srv.sink.count(SecurityEventKind::CertInvalid), 1, "{why}");
        assert!(srv.bus.links().is_empty());
    }
    // A non-canonical spelling, no identity, two identities.
    let (_, res) =
        accept_hostile(&pki, &["vn://00000000000000ab/node/30/edge/gateway+relay"]).await;
    assert!(
        matches!(res, Err(LinkError::Identity(IdentityError::BadUri(_)))),
        "{res:?}"
    );
    let (_, res) = accept_hostile(&pki, &[]).await;
    assert!(
        matches!(
            res,
            Err(LinkError::Identity(IdentityError::MissingIdentity))
        ),
        "{res:?}"
    );
    let (_, res) = accept_hostile(
        &pki,
        &[
            "vn://00000000000000ab/node/30/edge/gateway",
            "vn://00000000000000ab/node/31/script/cell-worker",
        ],
    )
    .await;
    assert!(
        matches!(
            res,
            Err(LinkError::Identity(IdentityError::AmbiguousIdentity))
        ),
        "{res:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dialling_side_checks_the_server_certificate_too() {
    let pki = Pki::new("w");
    let client = Node::new(&pki, 10, &[Role::CellWorker], Arc::new(StaticViews::new()));
    let (sa, sb) = UnixStream::pair().unwrap();
    let bad = pki.issue_uris(&["vn://00000000000000ab/node/1/edge/cell-manager"], false);
    let (res, _) = tokio::join!(
        uds::connect(
            &client.bus,
            &client.tls,
            sa,
            TlsSide::Client,
            ExpectedPeer::node(NodeId::new(1))
        ),
        hostile_server(sb, bad)
    );
    assert!(
        matches!(
            res,
            Err(LinkError::Identity(IdentityError::DomainMismatch { .. }))
        ),
        "{res:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_peer_is_refused() {
    let pki = Pki::new("w");
    let srv = server_node(&pki);
    let client = Node::new(&pki, 10, &[Role::CellWorker], Arc::new(StaticViews::new()));
    // The supervisor brokered this descriptor for the cell manager (node 1); a cell worker answers.
    for (expected, want_node) in [
        (ExpectedPeer::node(NodeId::new(1)), true),
        (
            ExpectedPeer::node(NodeId::new(10)).with_roles(RoleSet::single(Role::CellManager)),
            false,
        ),
    ] {
        let (sa, sb) = UnixStream::pair().unwrap();
        let (_, res) = tokio::join!(
            uds::connect(
                &client.bus,
                &client.tls,
                sa,
                TlsSide::Client,
                ExpectedPeer::any()
            ),
            uds::connect(&srv.bus, &srv.tls, sb, TlsSide::Server, expected)
        );
        if want_node {
            assert!(
                matches!(
                    res,
                    Err(LinkError::Refused(PeerRefused::UnexpectedNode { .. }))
                ),
                "{res:?}"
            );
        } else {
            assert!(
                matches!(
                    res,
                    Err(LinkError::Refused(PeerRefused::UnexpectedRoles { .. }))
                ),
                "{res:?}"
            );
        }
    }
    assert_eq!(srv.sink.count(SecurityEventKind::CertInvalid), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_world_foreign_ca_and_expired_certificates_are_refused() {
    let pki = Pki::new("w");
    let srv = server_node(&pki);

    // Same CA, another world (B9).
    let (sa, sb) = UnixStream::pair().unwrap();
    let other_world = vn_bus::PeerIdentity::for_roles(
        WorldId::new(0xcd),
        NodeId::new(10),
        RoleSet::single(Role::CellWorker),
    )
    .unwrap();
    let (_, res) = tokio::join!(
        hostile_client(sa, pki.issue(&other_world)),
        uds::connect(&srv.bus, &srv.tls, sb, TlsSide::Server, ExpectedPeer::any())
    );
    assert!(
        matches!(
            res,
            Err(LinkError::Refused(PeerRefused::WorldMismatch { .. }))
        ),
        "{res:?}"
    );

    // A certificate from another CA: the chain check fails during the handshake.
    let foreign = Pki::new("other");
    let (sa, sb) = UnixStream::pair().unwrap();
    let (_, res) = tokio::join!(
        hostile_client(sa, foreign.issue(&identity(10, &[Role::CellWorker]))),
        uds::connect(&srv.bus, &srv.tls, sb, TlsSide::Server, ExpectedPeer::any())
    );
    assert!(matches!(res, Err(LinkError::Handshake(_))), "{res:?}");

    // An expired certificate.
    let (sa, sb) = UnixStream::pair().unwrap();
    let expired = pki.issue_uris(&[&identity(10, &[Role::CellWorker]).to_uri()], true);
    let (_, res) = tokio::join!(
        hostile_client(sa, expired),
        uds::connect(&srv.bus, &srv.tls, sb, TlsSide::Server, ExpectedPeer::any())
    );
    assert!(matches!(res, Err(LinkError::Handshake(_))), "{res:?}");
    assert!(srv.bus.links().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_listed_certificate_is_refused_at_handshake() {
    let pki = Pki::new("w");
    let srv = server_node(&pki);
    let client = Node::new(&pki, 10, &[Role::CellWorker], Arc::new(StaticViews::new()));
    srv.bus.deny_nodes([NodeId::new(10)]);
    let (sa, sb) = UnixStream::pair().unwrap();
    let (_, res) = tokio::join!(
        uds::connect(
            &client.bus,
            &client.tls,
            sa,
            TlsSide::Client,
            ExpectedPeer::any()
        ),
        uds::connect(&srv.bus, &srv.tls, sb, TlsSide::Server, ExpectedPeer::any())
    );
    assert!(
        matches!(res, Err(LinkError::Refused(PeerRefused::DenyListed(_)))),
        "{res:?}"
    );
    assert_eq!(srv.sink.count(SecurityEventKind::CertRevoked), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_identity_must_match_the_certificate() {
    let pki = Pki::new("w");
    let srv = server_node(&pki);
    let wrong_tls = pki.tls(&identity(12, &[Role::CellWorker]));
    let (_sa, sb) = UnixStream::pair().unwrap();
    let res = uds::connect(
        &srv.bus,
        &wrong_tls,
        sb,
        TlsSide::Server,
        ExpectedPeer::any(),
    )
    .await;
    assert!(
        matches!(res, Err(LinkError::LocalIdentityMismatch { .. })),
        "{res:?}"
    );
    // A node cannot even build its TLS configuration from a certificate without a valid identity.
    let no_id = pki.issue_uris(&[], false);
    assert!(matches!(
        BusTls::new(no_id, &pki.anchors()),
        Err(TlsError::Identity(IdentityError::MissingIdentity))
    ));
    assert!(matches!(
        BusTls::new(pki.issue(&identity(1, &[Role::Ca])), &[]),
        Err(TlsError::NoTrustAnchors)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inherited_descriptor_path_works() {
    // The child mode receives an OwnedFd; convert it like the supervisor hand-off does.
    let pki = Pki::new("w");
    let mut srv = server_node(&pki);
    let client = Node::new(&pki, 10, &[Role::CellWorker], Arc::new(StaticViews::new()));
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let a = uds::stream_from_fd(std::os::fd::OwnedFd::from(a));
    let b = uds::stream_from_fd(std::os::fd::OwnedFd::from(b));
    let (la, lb) = tokio::join!(
        uds::connect_std(
            &client.bus,
            &client.tls,
            a,
            TlsSide::Client,
            ExpectedPeer::node(NodeId::new(11))
        ),
        uds::connect_std(
            &srv.bus,
            &srv.tls,
            b,
            TlsSide::Server,
            ExpectedPeer::node(NodeId::new(10))
        )
    );
    let la = la.unwrap();
    let lb = lb.unwrap();
    assert_eq!(lb.peer(), &identity(10, &[Role::CellWorker]));
    assert_eq!(la.transport(), vn_bus::TransportKind::Uds);
    let sub = vn_bus::msg::CellSubscribe {
        cells: vn_types::BoundedVec::empty(),
        from_tick: vn_types::Tick::new(1),
    };
    la.send(&sub, vn_bus::SendMeta::default()).await.unwrap();
    let m = recv(&mut srv.inbox).await;
    assert_eq!(
        m.peer().to_uri(),
        "vn://00000000000000ab/node/10/script/cell-worker"
    );
}

/// W6code-26 (net.md N-A2): the 57-byte frame header is a breaking change, so the bus ALPN is `vn-bus/2` and a
/// `vn-bus/1` peer fails the TLS handshake (ALPN mismatch) instead of exchanging mis-parsed headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vn_bus_1_peer_fails_the_handshake() {
    assert_eq!(vn_bus::tls::ALPN, b"vn-bus/2");
    let pki = Pki::new("w");
    let srv = server_node(&pki);
    let creds = pki.issue(&identity(10, &[Role::CellWorker]));
    let (sa, sb) = UnixStream::pair().unwrap();
    let old_client = async move {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut c = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAll))
            .with_client_auth_cert(creds.chain, creds.key)
            .unwrap();
        c.alpn_protocols = vec![b"vn-bus/1".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(c))
            .connect(ServerName::try_from("x").unwrap(), sa)
            .await
            .map(|_| ())
    };
    let (client, res) = tokio::join!(
        old_client,
        uds::connect(&srv.bus, &srv.tls, sb, TlsSide::Server, ExpectedPeer::any())
    );
    assert!(client.is_err(), "a vn-bus/1 client completed the handshake");
    assert!(
        matches!(res, Err(LinkError::Handshake(_) | LinkError::Alpn)),
        "{res:?}"
    );
    assert!(srv.bus.links().is_empty());
}
