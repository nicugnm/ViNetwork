// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hostile certificate and CSR bytes never panic and never verify (ADR-0001 §4 I0; threat model T-35).

use std::sync::OnceLock;
use std::time::Duration;

use proptest::prelude::*;
use vn_ca::{
    Ca, CaPolicy, CertKind, EnrollRequest, EnrollmentGrant, IssuedCertificate, NodeKey, PeerPolicy,
    RootCa,
};
use vn_types::{NodeId, Role, RoleSet, TrustDomain, UnixMillis, WorldId};

const NOW: UnixMillis = UnixMillis::new(1_764_400_000_000);

struct Fixture {
    ca: std::sync::Mutex<Ca>,
    cert: IssuedCertificate,
    csr: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let world = WorldId::new(77);
        let root = RootCa::generate(world, NOW, vn_ca::authority::DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(NOW, vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        let mut ca = Ca::new(inter, CaPolicy::default(), Box::new(vn_ca::log::NullSink)).unwrap();
        let grant = EnrollmentGrant {
            node: NodeId::new(1),
            roles: RoleSet::single(Role::Store),
            domain: TrustDomain::Core,
            kind: CertKind::Node,
        };
        let token = ca
            .issue_enrollment_token(grant, Duration::from_secs(60), NOW)
            .unwrap();
        let key = NodeKey::generate().unwrap();
        let csr = key.csr_der().unwrap();
        let cert = ca
            .enroll(
                &EnrollRequest {
                    token,
                    csr_der: csr.clone(),
                    roles: grant.roles,
                    domain: grant.domain,
                },
                NOW,
            )
            .unwrap();
        Fixture {
            ca: std::sync::Mutex::new(ca),
            cert,
            csr,
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn random_bytes_never_verify(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let f = fixture();
        let ca = f.ca.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        prop_assert!(ca.verify(&bytes, NOW, &PeerPolicy::default()).is_err());
    }

    #[test]
    fn mutated_csrs_never_panic(pos in any::<prop::sample::Index>(), xor in 1u8..=255) {
        let f = fixture();
        let mut csr = f.csr.clone();
        let i = pos.index(csr.len());
        csr[i] ^= xor;
        // A fresh CA per case: tokens and NodeIds never collide across cases.
        let world = WorldId::new(78);
        let root = RootCa::generate(world, NOW, vn_ca::authority::DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root.issue_intermediate(NOW, vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME).unwrap();
        let mut ca = Ca::new(inter, CaPolicy::default(), Box::new(vn_ca::log::NullSink)).unwrap();
        let grant = EnrollmentGrant {
            node: NodeId::new(2),
            roles: RoleSet::single(Role::Store),
            domain: TrustDomain::Core,
            kind: CertKind::Child,
        };
        let token = ca.issue_enrollment_token(grant, Duration::from_secs(60), NOW).unwrap();
        let r = ca.enroll(&EnrollRequest { token, csr_der: csr, roles: grant.roles, domain: grant.domain }, NOW);
        // A flipped byte may still be a valid CSR (e.g. inside the subject name, which is ignored); then the
        // certificate still carries exactly the grant.
        if let Ok(cert) = r {
            prop_assert_eq!(cert.identity.node(), grant.node);
            prop_assert_eq!(cert.identity.roles(), grant.roles);
        }
    }
}

/// Exhaustive and deterministic: every byte of a valid certificate, flipped three ways, breaks verification.
#[test]
fn every_single_byte_flip_is_refused() {
    let f = fixture();
    let ca =
        f.ca.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(ca.verify(&f.cert.der, NOW, &PeerPolicy::default()).is_ok());
    let mut accepted = Vec::new();
    for i in 0..f.cert.der.len() {
        for xor in [0x01u8, 0x80, 0xff] {
            let mut der = f.cert.der.clone();
            der[i] ^= xor;
            if ca.verify(&der, NOW, &PeerPolicy::default()).is_ok() {
                accepted.push((i, xor));
            }
        }
    }
    assert!(accepted.is_empty(), "accepted mutations: {accepted:?}");
}
