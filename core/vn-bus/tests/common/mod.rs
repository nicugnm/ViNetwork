// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers for the vn-bus integration tests: a local rcgen PKI, nodes, and transport-agnostic links.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, SanType,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use vn_bus::testing::{RecordingSink, StaticViews};
use vn_bus::{
    AuthzViews, Bus, BusConfig, BusTls, ExpectedPeer, Inbound, Inbox, Link, NodeCredentials,
    PeerIdentity, TlsSide, inproc, tcp, uds,
};
use vn_types::{NodeId, Role, RoleSet, WorldId};

pub const WORLD: WorldId = vn_bus::testing::SAMPLE_WORLD;

/// A throw-away world CA (Ed25519, like child certificates).
pub struct Pki {
    params: CertificateParams,
    key: KeyPair,
    der: CertificateDer<'static>,
}

impl Pki {
    pub fn new(name: &str) -> Self {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params.self_signed(&key).unwrap();
        Self {
            der: cert.der().clone(),
            params,
            key,
        }
    }

    pub fn anchors(&self) -> Vec<CertificateDer<'static>> {
        vec![self.der.clone()]
    }

    /// Issues a node certificate with the given URI SANs (none, one or several) and optional expiry in the past.
    pub fn issue_uris(&self, uris: &[&str], expired: bool) -> NodeCredentials {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "vn-node");
        params.distinguished_name = dn;
        params.subject_alt_names = uris
            .iter()
            .map(|u| SanType::URI((*u).try_into().unwrap()))
            .collect();
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if expired {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        NodeCredentials {
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        }
    }

    pub fn issue(&self, id: &PeerIdentity) -> NodeCredentials {
        self.issue_uris(&[&id.to_uri()], false)
    }

    pub fn tls(&self, id: &PeerIdentity) -> BusTls {
        BusTls::new(self.issue(id), &self.anchors()).unwrap()
    }
}

pub fn identity(node: u32, roles: &[Role]) -> PeerIdentity {
    PeerIdentity::for_roles(WORLD, NodeId::new(node), RoleSet::of(roles)).unwrap()
}

pub struct Node {
    pub id: PeerIdentity,
    pub bus: Bus,
    pub inbox: Inbox,
    pub views: Arc<StaticViews>,
    pub sink: Arc<RecordingSink>,
    pub tls: BusTls,
}

impl Node {
    pub fn new(pki: &Pki, node: u32, roles: &[Role], views: Arc<StaticViews>) -> Self {
        Self::with_config(pki, node, roles, views, BusConfig::default())
    }

    pub fn with_config(
        pki: &Pki,
        node: u32,
        roles: &[Role],
        views: Arc<StaticViews>,
        config: BusConfig,
    ) -> Self {
        let id = identity(node, roles);
        let sink = Arc::new(RecordingSink::new());
        let bus = Bus::new(
            id,
            config,
            AuthzViews::from_one(views.clone()),
            sink.clone(),
        );
        let inbox = bus.take_inbox().unwrap();
        Self {
            id,
            tls: pki.tls(&id),
            bus,
            inbox,
            views,
            sink,
        }
    }

    pub fn node(&self) -> NodeId {
        self.id.node()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    InProc,
    Uds,
    Tcp,
}

pub const MODES: [Mode; 3] = [Mode::InProc, Mode::Uds, Mode::Tcp];

/// Links `a` and `b` over the chosen transport; returns (a's link to b, b's link to a).
pub async fn link(mode: Mode, a: &Node, b: &Node) -> (Link, Link) {
    match mode {
        Mode::InProc => inproc::connect(&a.bus, &b.bus).unwrap(),
        Mode::Uds => {
            let (sa, sb) = UnixStream::pair().unwrap();
            let (la, lb) = tokio::join!(
                uds::connect(
                    &a.bus,
                    &a.tls,
                    sa,
                    TlsSide::Client,
                    ExpectedPeer::node(b.node())
                ),
                uds::connect(
                    &b.bus,
                    &b.tls,
                    sb,
                    TlsSide::Server,
                    ExpectedPeer::node(a.node())
                ),
            );
            (la.unwrap(), lb.unwrap())
        }
        Mode::Tcp => {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_res, server_res) =
                tokio::join!(TcpStream::connect(addr), listener.accept());
            let sa = client_res.unwrap();
            let (sb, _) = server_res.unwrap();
            let (la, lb) = tokio::join!(
                tcp::connect(
                    &a.bus,
                    &a.tls,
                    sa,
                    TlsSide::Client,
                    ExpectedPeer::node(b.node())
                ),
                tcp::connect(
                    &b.bus,
                    &b.tls,
                    sb,
                    TlsSide::Server,
                    ExpectedPeer::node(a.node())
                ),
            );
            (la.unwrap(), lb.unwrap())
        }
    }
}

pub async fn recv(inbox: &mut Inbox) -> Inbound {
    tokio::time::timeout(Duration::from_secs(10), inbox.recv())
        .await
        .expect("timed out waiting for a bus message")
        .expect("bus gone")
}

/// Asserts that nothing arrives for `wait`.
pub async fn expect_nothing(inbox: &mut Inbox, wait: Duration) {
    if let Ok(Some(m)) = tokio::time::timeout(wait, inbox.recv()).await {
        panic!("unexpected message {:?}", m.message);
    }
}

/// Polls `f` until it holds (≤10 s).
pub async fn eventually(what: &str, f: impl Fn() -> bool) {
    let start = tokio::time::Instant::now();
    while !f() {
        if start.elapsed() > Duration::from_secs(10) {
            panic!("condition never held: {what}");
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}
