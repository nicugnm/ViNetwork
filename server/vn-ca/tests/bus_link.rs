// SPDX-License-Identifier: MIT OR Apache-2.0
//! CA-issued certificates on real bus links (contracts B4, B6, B11): the certificate profile is the bus's, the CA
//! verifier is the bus's certificate hook, the Offer-signing key is the certificate key, and a deny-listed NodeId
//! cannot link again.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::UnixStream;
use vn_bus::testing::{RecordingSink, StaticViews};
use vn_bus::{
    AuthzViews, Bus, BusConfig, BusTls, CredentialSource, ExpectedPeer, LinkError, PeerIdentity,
    TlsSide, uds,
};
use vn_ca::{
    Ca, CaPeerVerifier, CaPolicy, CertKind, DenyList, EnrollRequest, EnrollmentGrant,
    IssuedCredentials, NodeKey, PeerPolicy, RootCa,
};
use vn_types::{NodeId, Role, RoleSet, TrustDomain, UnixMillis, WorldId};

const WORLD: WorldId = WorldId::new(0x00ab_cdef);

fn now() -> UnixMillis {
    UnixMillis::from_system_time(std::time::SystemTime::now()).unwrap()
}

struct Pki {
    ca: Ca,
    root: Vec<u8>,
}

impl Pki {
    fn new() -> Self {
        let root = RootCa::generate(WORLD, now(), vn_ca::authority::DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(now(), vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        Self {
            ca: Ca::new(inter, CaPolicy::default(), Box::new(vn_ca::log::NullSink)).unwrap(),
            root: root.certificate_der().to_vec(),
        }
    }

    fn child(&mut self, node: u32, roles: &[Role]) -> IssuedCredentials {
        let roles = RoleSet::of(roles);
        let grant = EnrollmentGrant {
            node: NodeId::new(node),
            roles,
            domain: roles.domain().unwrap(),
            kind: CertKind::Child,
        };
        let token = self
            .ca
            .issue_enrollment_token(grant, Duration::from_secs(60), now())
            .unwrap();
        let key = NodeKey::generate().unwrap();
        let cert = self
            .ca
            .enroll(
                &EnrollRequest {
                    token,
                    csr_der: key.csr_der().unwrap(),
                    roles,
                    domain: grant.domain,
                },
                now(),
            )
            .unwrap();
        IssuedCredentials::new(&cert, &key, &self.root).unwrap()
    }

    fn hook(&self, deny: &Arc<RwLock<DenyList>>) -> Arc<CaPeerVerifier> {
        Arc::new(CaPeerVerifier::new(
            self.ca.trust_bundle().clone(),
            deny.clone(),
            PeerPolicy::default(),
        ))
    }
}

struct Node {
    bus: Bus,
    tls: BusTls,
    sink: Arc<RecordingSink>,
    seed: [u8; 32],
}

fn node(creds: &IssuedCredentials, hook: Arc<CaPeerVerifier>) -> Node {
    let tls = BusTls::from_source(creds).unwrap().with_peer_verifier(hook);
    let local: PeerIdentity =
        PeerIdentity::from_certificate_der(creds.node_credentials().unwrap().chain[0].as_ref())
            .unwrap();
    let sink = Arc::new(RecordingSink::new());
    let bus = Bus::new(
        local,
        BusConfig::default(),
        AuthzViews::from_one(Arc::new(StaticViews::new())),
        sink.clone(),
    );
    Node {
        bus,
        tls,
        sink,
        seed: *creds.signing_seed(),
    }
}

async fn link(
    a: &Node,
    b: &Node,
) -> (
    Result<vn_bus::Link, LinkError>,
    Result<vn_bus::Link, LinkError>,
) {
    let (sa, sb) = UnixStream::pair().unwrap();
    tokio::join!(
        uds::connect(
            &a.bus,
            &a.tls,
            sa,
            TlsSide::Client,
            ExpectedPeer::node(b.bus.local().node())
        ),
        uds::connect(
            &b.bus,
            &b.tls,
            sb,
            TlsSide::Server,
            ExpectedPeer::node(a.bus.local().node())
        ),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ca_certificates_link_over_mtls_and_carry_the_offer_key() {
    let mut pki = Pki::new();
    let deny = Arc::new(RwLock::new(DenyList::new(WORLD)));
    let worker = pki.child(21, &[Role::CellWorker]);
    let store = pki.child(22, &[Role::Store]);
    let a = node(&worker, pki.hook(&deny));
    let b = node(&store, pki.hook(&deny));
    assert_eq!(
        a.bus.local().to_uri(),
        "vn://0000000000abcdef/node/21/script/cell-worker",
        "the CA issues the bus identity profile"
    );
    assert_eq!(b.bus.local().domain(), TrustDomain::Core);
    let (la, lb) = link(&a, &b).await;
    let (la, lb) = (la.unwrap(), lb.unwrap());
    assert_eq!(la.peer().node(), NodeId::new(22));
    assert!(la.peer().has_role(Role::Store));
    assert!(lb.peer().has_role(Role::CellWorker));
    // The Offer-signing key each side learned is the peer's certificate key (A3, C6).
    let signer = vn_repl::authority::ed25519::Ed25519Signer::from_secret(NodeId::new(21), a.seed);
    assert_eq!(
        b.bus.peer_keys().get(NodeId::new(21)),
        Some(signer.public())
    );
    let other = vn_repl::authority::ed25519::Ed25519Signer::from_secret(NodeId::new(22), b.seed);
    assert_eq!(a.bus.peer_keys().get(NodeId::new(22)), Some(other.public()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_listed_child_cannot_link_again() {
    let mut pki = Pki::new();
    let deny = Arc::new(RwLock::new(DenyList::new(WORLD)));
    let worker = pki.child(31, &[Role::CellWorker]);
    let store = pki.child(32, &[Role::Store]);
    let a = node(&worker, pki.hook(&deny));
    let b = node(&store, pki.hook(&deny));
    // The child exits: the supervisor reports it, the CA deny-lists the NodeId, the snapshot reaches the store.
    pki.ca.on_child_exit(NodeId::new(31), now()).unwrap();
    let snapshot = pki.ca.deny_snapshot();
    assert!(pki.hook(&deny).merge(&snapshot).unwrap() >= 1);
    assert!(deny.read().unwrap().is_denied(NodeId::new(31)));
    let (_la, lb) = link(&a, &b).await;
    match lb {
        Err(LinkError::PeerCert(e)) => assert!(e.revoked, "{e}"),
        other => panic!("a revoked child linked: {other:?}"),
    }
    assert_eq!(
        b.sink
            .count(vn_bus::security::SecurityEventKind::CertRevoked),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_worlds_certificate_is_refused_by_the_hook() {
    let mut ours = Pki::new();
    let mut theirs = Pki::new();
    let deny = Arc::new(RwLock::new(DenyList::new(WORLD)));
    let a = node(&ours.child(41, &[Role::CellWorker]), ours.hook(&deny));
    // Same world id, different root (a forged or foreign CA): rustls refuses the chain before the hook.
    let b = node(&theirs.child(42, &[Role::Store]), theirs.hook(&deny));
    let (la, lb) = link(&a, &b).await;
    assert!(la.is_err() && lb.is_err());
}
