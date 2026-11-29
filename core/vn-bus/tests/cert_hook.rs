// SPDX-License-Identifier: MIT OR Apache-2.0
//! The certificate-verifier hook (B6, B11) and the peer-key directory learned from certificates (A3, C6).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use rustls_pki_types::CertificateDer;
use tokio::net::UnixStream;
use vn_bus::security::SecurityEventKind;
use vn_bus::{
    ExpectedPeer, LinkError, PeerCertRejected, PeerCertVerifier, PeerIdentity, TlsSide,
    extract_ed25519_public_key, inproc, uds,
};
use vn_types::{NodeId, Role};

/// Refuses one NodeId (as vn-ca's deny list would) and counts calls.
struct DenyOne {
    node: NodeId,
    calls: AtomicUsize,
}

impl PeerCertVerifier for DenyOne {
    fn verify_peer(
        &self,
        chain: &[CertificateDer<'_>],
        identity: &PeerIdentity,
    ) -> Result<(), PeerCertRejected> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        assert!(!chain.is_empty(), "the hook sees the peer chain");
        if identity.node() == self.node {
            Err(PeerCertRejected {
                reason: format!("node {} is deny-listed", self.node),
                revoked: true,
            })
        } else {
            Ok(())
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hook_refuses_and_admits_peers() {
    let pki = Pki::new("w");
    let views = std::sync::Arc::new(vn_bus::testing::StaticViews::new());
    let a = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
    let b = Node::new(&pki, 11, &[Role::CellWorker], views.clone());
    let hook = Arc::new(DenyOne {
        node: NodeId::new(11),
        calls: AtomicUsize::new(0),
    });
    let a_tls = a.tls.clone().with_peer_verifier(hook.clone());
    let (sa, sb) = UnixStream::pair().unwrap();
    let (la, _lb) = tokio::join!(
        uds::connect(
            &a.bus,
            &a_tls,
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
    assert!(matches!(
        la,
        Err(LinkError::PeerCert(PeerCertRejected { revoked: true, .. }))
    ));
    assert_eq!(a.sink.count(SecurityEventKind::CertRevoked), 1);
    assert_eq!(hook.calls.load(Ordering::Relaxed), 1);
    assert!(
        a.bus.peer_keys().get(NodeId::new(11)).is_none(),
        "no key learned from a refused peer"
    );

    // Node 12 passes the hook; both ends learn each other's certificate key.
    let c = Node::new(&pki, 12, &[Role::CellWorker], views);
    let (sa, sc) = UnixStream::pair().unwrap();
    let (la, lc) = tokio::join!(
        uds::connect(
            &a.bus,
            &a_tls,
            sa,
            TlsSide::Client,
            ExpectedPeer::node(c.node())
        ),
        uds::connect(
            &c.bus,
            &c.tls,
            sc,
            TlsSide::Server,
            ExpectedPeer::node(a.node())
        ),
    );
    la.unwrap();
    lc.unwrap();
    assert_eq!(hook.calls.load(Ordering::Relaxed), 2);
    assert_eq!(a.bus.peer_keys().get(NodeId::new(12)), c.tls.local_key());
    assert_eq!(c.bus.peer_keys().get(NodeId::new(10)), a.tls.local_key());
    assert_eq!(a.bus.local_key(), a.tls.local_key());
    assert!(a.tls.local_key().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_links_hand_over_keys_like_mtls() {
    let pki = Pki::new("w");
    let views = std::sync::Arc::new(vn_bus::testing::StaticViews::new());
    let a = Node::new(&pki, 10, &[Role::CellWorker], views.clone());
    let b = Node::new(&pki, 11, &[Role::Store], views);
    a.bus.set_local_key(a.tls.local_key().unwrap());
    b.bus.set_local_key(b.tls.local_key().unwrap());
    inproc::connect(&a.bus, &b.bus).unwrap();
    assert_eq!(b.bus.peer_keys().get(NodeId::new(10)), a.tls.local_key());
    assert_eq!(a.bus.peer_keys().get(NodeId::new(11)), b.tls.local_key());
    // One key per NodeId: a different key for a known node is refused.
    assert!(!a.bus.peer_keys().insert(NodeId::new(11), [9; 32]));
}

#[test]
fn ed25519_key_extraction_is_strict() {
    let pki = Pki::new("w");
    let creds = pki.issue(&identity(7, &[Role::CellWorker]));
    let der = creds.chain[0].as_ref();
    let key = extract_ed25519_public_key(der).unwrap();
    assert_ne!(key, [0; 32]);
    // Every truncation and every single-byte flip either fails or yields a key (never panics).
    for n in 0..der.len() {
        let _ = extract_ed25519_public_key(&der[..n]);
    }
    for i in 0..der.len() {
        let mut d = der.to_vec();
        d[i] ^= 0x5a;
        let _ = extract_ed25519_public_key(&d);
    }
    assert!(extract_ed25519_public_key(&[]).is_err());
    // The PKCS#8 seed belongs to the certificate's public key.
    let rustls_pki_types::PrivateKeyDer::Pkcs8(k) = &creds.key else {
        panic!("rcgen keys are PKCS#8");
    };
    let seed = vn_bus::ed25519_seed_from_pkcs8(k.secret_pkcs8_der()).unwrap();
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    assert_eq!(public, key);
}
