// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end `ca` flows through the public API (contracts B11, §5.7; threat model T-35 "certificate-reuse and
//! enrollment negative tests").

use std::sync::{Arc, Mutex};
use std::time::Duration;

use vn_ca::log::{LogSink, verify_chain};
use vn_ca::verify::VerifyError;
use vn_ca::{
    Ca, CaError, CaPolicy, CertKind, EnrollError, EnrollRequest, EnrollmentGrant, NodeKey,
    PeerPolicy, RootCa, TrustBundle, verify_peer,
};
use vn_types::{NodeId, Role, RoleSet, TrustDomain, UnixMillis, WorldId};

const NOW: UnixMillis = UnixMillis::new(1_764_400_000_000);
const WORLD: WorldId = WorldId::new(0x00c0_ffee);

#[derive(Clone, Default)]
struct MemSink(Arc<Mutex<Vec<String>>>);
impl LogSink for MemSink {
    fn append(&mut self, line: &str) -> std::io::Result<()> {
        self.0.lock().unwrap().push(line.to_owned());
        Ok(())
    }
}

fn ca_with(policy: CaPolicy) -> (Ca, MemSink) {
    let root = RootCa::generate(WORLD, NOW, vn_ca::authority::DEFAULT_ROOT_LIFETIME).unwrap();
    let inter = root
        .issue_intermediate(NOW, vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
        .unwrap();
    let sink = MemSink::default();
    (
        Ca::new(inter, policy, Box::new(sink.clone())).unwrap(),
        sink,
    )
}

fn edge_grant(node: u32, kind: CertKind) -> EnrollmentGrant {
    EnrollmentGrant {
        node: NodeId::new(node),
        roles: RoleSet::of(&[Role::Relay, Role::Gateway]),
        domain: TrustDomain::Edge,
        kind,
    }
}

fn enroll(
    ca: &mut Ca,
    grant: EnrollmentGrant,
    at: UnixMillis,
) -> (vn_ca::IssuedCertificate, NodeKey) {
    let token = ca
        .issue_enrollment_token(grant, Duration::from_secs(60), at)
        .unwrap();
    let key = NodeKey::generate().unwrap();
    let req = EnrollRequest {
        token,
        csr_der: key.csr_der().unwrap(),
        roles: grant.roles,
        domain: grant.domain,
    };
    (ca.enroll(&req, at).unwrap(), key)
}

#[test]
fn certificate_carries_exactly_the_grant() {
    let (mut ca, _) = ca_with(CaPolicy::default());
    let (cert, _) = enroll(&mut ca, edge_grant(10, CertKind::Child), NOW);
    let peer = ca.verify(&cert.der, NOW, &PeerPolicy::default()).unwrap();
    assert_eq!(peer.identity.world(), WORLD);
    assert_eq!(peer.identity.node(), NodeId::new(10));
    assert_eq!(
        peer.identity.roles(),
        RoleSet::of(&[Role::Relay, Role::Gateway])
    );
    assert_eq!(peer.identity.domain(), TrustDomain::Edge);
    assert_eq!(peer.identity.kind(), CertKind::Child);
    assert_eq!(peer.serial, cert.serial);
}

#[test]
fn receivers_check_role_and_domain() {
    let (mut ca, _) = ca_with(CaPolicy::default());
    let (cert, _) = enroll(&mut ca, edge_grant(11, CertKind::Child), NOW);
    // A cell lease may only go to `cell-worker` (B11 role table): an edge peer is refused.
    let workers_only = PeerPolicy {
        any_of_roles: Some(RoleSet::single(Role::CellWorker)),
        ..PeerPolicy::default()
    };
    assert_eq!(
        ca.verify(&cert.der, NOW, &workers_only),
        Err(VerifyError::RoleNotPermitted)
    );
    let core_only = PeerPolicy {
        domain: Some(TrustDomain::Core),
        ..PeerPolicy::default()
    };
    assert_eq!(
        ca.verify(&cert.der, NOW, &core_only),
        Err(VerifyError::RoleNotPermitted)
    );
    let gateways = PeerPolicy {
        any_of_roles: Some(RoleSet::single(Role::Gateway)),
        domain: Some(TrustDomain::Edge),
        ..PeerPolicy::default()
    };
    assert!(ca.verify(&cert.der, NOW, &gateways).is_ok());
}

#[test]
fn lifetime_checks() {
    let policy = CaPolicy {
        child_cert_lifetime: Duration::from_secs(3600),
        ..CaPolicy::default()
    };
    let (mut ca, _) = ca_with(policy);
    let (child, _) = enroll(&mut ca, edge_grant(12, CertKind::Child), NOW);
    let (node, _) = enroll(&mut ca, edge_grant(13, CertKind::Node), NOW);
    assert_eq!(child.not_after, UnixMillis::new(NOW.get() + 3_600_000));
    assert_eq!(
        node.not_after,
        UnixMillis::new(NOW.get() + 24 * 3_600_000),
        "node certificates ≤24 h"
    );
    let just_after = UnixMillis::new(child.not_after.get() + 1000);
    assert_eq!(
        ca.verify(&child.der, just_after, &PeerPolicy::default()),
        Err(VerifyError::Expired)
    );
    assert!(
        ca.verify(&node.der, just_after, &PeerPolicy::default())
            .is_ok()
    );
    // A receiver with a stricter lifetime policy refuses a 24 h certificate.
    let strict = PeerPolicy {
        max_lifetime: Duration::from_secs(3600 + 60),
        ..PeerPolicy::default()
    };
    assert_eq!(
        ca.verify(&node.der, NOW, &strict),
        Err(VerifyError::LifetimeTooLong)
    );
    assert!(ca.verify(&child.der, NOW, &strict).is_ok());
    // Not yet valid before notBefore (60 s back-dating; the intermediate is not valid yet either).
    let early = UnixMillis::new(NOW.get() - 61_000);
    assert!(matches!(
        ca.verify(&node.der, early, &PeerPolicy::default()),
        Err(VerifyError::Expired | VerifyError::UntrustedIssuer)
    ));
    // Policies above 24 h are refused at construction.
    let root = RootCa::generate(WORLD, NOW, vn_ca::authority::DEFAULT_ROOT_LIFETIME).unwrap();
    let inter = root
        .issue_intermediate(NOW, Duration::from_secs(86_400 * 30))
        .unwrap();
    let bad = CaPolicy {
        node_cert_lifetime: Duration::from_secs(86_401),
        ..CaPolicy::default()
    };
    assert!(matches!(
        Ca::new(inter, bad, Box::new(vn_ca::log::NullSink)),
        Err(CaError::Policy(_))
    ));
}

#[test]
fn enrollment_tokens_are_single_use() {
    let (mut ca, _) = ca_with(CaPolicy::default());
    let grant = edge_grant(20, CertKind::Child);
    let token = ca
        .issue_enrollment_token(grant, Duration::from_secs(60), NOW)
        .unwrap();
    let key = NodeKey::generate().unwrap();
    let req = EnrollRequest {
        token,
        csr_der: key.csr_der().unwrap(),
        roles: grant.roles,
        domain: grant.domain,
    };
    assert!(ca.enroll(&req, NOW).is_ok());
    assert!(matches!(
        ca.enroll(&req, NOW),
        Err(CaError::Token(EnrollError::AlreadyUsed))
    ));
    // The enrolled NodeId cannot get a second token either (NodeIds enroll once).
    assert!(matches!(
        ca.issue_enrollment_token(grant, Duration::from_secs(60), NOW),
        Err(CaError::NodeInUse(_))
    ));
}

#[test]
fn enrollment_tokens_expire_and_are_capped() {
    let (mut ca, _) = ca_with(CaPolicy::default());
    let grant = edge_grant(21, CertKind::Child);
    assert!(matches!(
        ca.issue_enrollment_token(grant, Duration::from_secs(15 * 60 + 1), NOW),
        Err(CaError::Token(EnrollError::BadTtl))
    ));
    let token = ca
        .issue_enrollment_token(grant, Duration::from_secs(15 * 60), NOW)
        .unwrap();
    let key = NodeKey::generate().unwrap();
    let req = EnrollRequest {
        token,
        csr_der: key.csr_der().unwrap(),
        roles: grant.roles,
        domain: grant.domain,
    };
    let later = UnixMillis::new(NOW.get() + 15 * 60 * 1000);
    assert!(matches!(
        ca.enroll(&req, later),
        Err(CaError::Token(EnrollError::Expired))
    ));
}

#[test]
fn enrollment_tokens_are_role_bound() {
    let (mut ca, _) = ca_with(CaPolicy::default());
    let grant = edge_grant(22, CertKind::Child);
    let token = ca
        .issue_enrollment_token(grant, Duration::from_secs(60), NOW)
        .unwrap();
    let key = NodeKey::generate().unwrap();
    // A script child presenting an edge token is refused, and the token is burned.
    let wrong = EnrollRequest {
        token: token.clone(),
        csr_der: key.csr_der().unwrap(),
        roles: RoleSet::single(Role::CellWorker),
        domain: TrustDomain::Script,
    };
    assert!(matches!(
        ca.enroll(&wrong, NOW),
        Err(CaError::Token(EnrollError::RoleMismatch))
    ));
    let right = EnrollRequest {
        roles: grant.roles,
        domain: grant.domain,
        ..wrong
    };
    assert!(matches!(
        ca.enroll(&right, NOW),
        Err(CaError::Token(EnrollError::AlreadyUsed))
    ));
    // Grants violating TD1/TD2 are refused at issue time.
    let mixed = EnrollmentGrant {
        roles: RoleSet::of(&[Role::Gateway, Role::CellManager]),
        ..edge_grant(23, CertKind::Node)
    };
    assert!(
        ca.issue_enrollment_token(mixed, Duration::from_secs(60), NOW)
            .is_err()
    );
}

#[test]
fn csr_is_only_a_public_key() {
    let (mut ca, _) = ca_with(CaPolicy::default());
    let grant = edge_grant(24, CertKind::Child);
    let token = ca
        .issue_enrollment_token(grant, Duration::from_secs(60), NOW)
        .unwrap();
    // Garbage CSR: refused (and the token is consumed).
    let req = EnrollRequest {
        token,
        csr_der: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        roles: grant.roles,
        domain: grant.domain,
    };
    assert!(matches!(ca.enroll(&req, NOW), Err(CaError::Csr(_))));
    assert!(matches!(
        ca.enroll(&req, NOW),
        Err(CaError::Token(EnrollError::AlreadyUsed))
    ));
}

#[test]
fn renewal_keeps_identity_and_requires_a_live_certificate() {
    let (mut ca, _) = ca_with(CaPolicy::default());
    let (cert, _) = enroll(&mut ca, edge_grant(30, CertKind::Node), NOW);
    let key2 = NodeKey::generate().unwrap();
    let later = UnixMillis::new(NOW.get() + 20 * 3_600_000);
    let renewed = ca
        .renew(&cert.der, &key2.csr_der().unwrap(), later)
        .unwrap();
    assert_eq!(
        renewed.identity, cert.identity,
        "roles and domain never change across renewals"
    );
    assert_ne!(renewed.serial, cert.serial);
    assert_eq!(
        renewed.not_after,
        UnixMillis::new(later.get() + 24 * 3_600_000)
    );
    // An expired certificate cannot renew.
    let too_late = UnixMillis::new(cert.not_after.get() + 1000);
    assert!(matches!(
        ca.renew(&cert.der, &key2.csr_der().unwrap(), too_late),
        Err(CaError::Presented(VerifyError::Expired))
    ));
    // A certificate from another world's CA cannot renew here.
    let (mut other, _) = {
        let root = RootCa::generate(
            WorldId::new(1),
            NOW,
            vn_ca::authority::DEFAULT_ROOT_LIFETIME,
        )
        .unwrap();
        let inter = root
            .issue_intermediate(NOW, vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        (
            Ca::new(inter, CaPolicy::default(), Box::new(vn_ca::log::NullSink)).unwrap(),
            (),
        )
    };
    let foreign = {
        let token = other
            .issue_enrollment_token(edge_grant(30, CertKind::Node), Duration::from_secs(60), NOW)
            .unwrap();
        let k = NodeKey::generate().unwrap();
        other
            .enroll(
                &EnrollRequest {
                    token,
                    csr_der: k.csr_der().unwrap(),
                    roles: edge_grant(30, CertKind::Node).roles,
                    domain: TrustDomain::Edge,
                },
                NOW,
            )
            .unwrap()
    };
    assert!(matches!(
        ca.renew(&foreign.der, &key2.csr_der().unwrap(), NOW),
        Err(CaError::Presented(VerifyError::UntrustedIssuer))
    ));
}

#[test]
fn child_exit_revokes_everywhere() {
    let (mut ca, sink) = ca_with(CaPolicy::default());
    let (cert, _) = enroll(&mut ca, edge_grant(40, CertKind::Child), NOW);
    assert!(ca.is_live(NodeId::new(40)));
    ca.on_child_exit(NodeId::new(40), NOW).unwrap();
    assert!(!ca.is_live(NodeId::new(40)));
    // The CA refuses it ...
    assert_eq!(
        ca.verify(&cert.der, NOW, &PeerPolicy::default()),
        Err(VerifyError::Revoked(40))
    );
    // ... and so does any receiver that merged the distributed snapshot.
    let snap_bytes = ca.deny_snapshot().to_bytes().unwrap();
    let snap = vn_ca::DenyListSnapshot::from_bytes(&snap_bytes).unwrap();
    let mut remote = vn_ca::DenyList::new(WORLD);
    remote.merge(&snap).unwrap();
    let trust = TrustBundle::new(
        WORLD,
        ca.trust_bundle().root_der().to_vec(),
        ca.trust_bundle().intermediates().to_vec(),
    )
    .unwrap();
    assert_eq!(
        verify_peer(&trust, &remote, &cert.der, NOW, &PeerPolicy::default()),
        Err(VerifyError::Revoked(40))
    );
    // No renewal, no new token, no re-enrollment for a deny-listed NodeId.
    let k = NodeKey::generate().unwrap();
    assert!(ca.renew(&cert.der, &k.csr_der().unwrap(), NOW).is_err());
    assert!(matches!(
        ca.issue_enrollment_token(
            edge_grant(40, CertKind::Child),
            Duration::from_secs(60),
            NOW
        ),
        Err(CaError::Denied(_))
    ));
    // The deny entry lives until the certificate's horizon, then is pruned (the certificate is expired by then).
    assert_eq!(
        ca.deny_list().get(NodeId::new(40)).unwrap().horizon,
        cert.not_after
    );
    ca.prune(UnixMillis::new(cert.not_after.get() + 1000));
    assert!(ca.deny_list().is_empty());
    // Exit of an unknown NodeId still deny-lists it (fail closed) and is reported.
    assert!(matches!(
        ca.on_child_exit(NodeId::new(999), NOW),
        Err(CaError::UnknownNode(_))
    ));
    assert!(ca.deny_list().is_denied(NodeId::new(999)));
    // Every step is in the hash-chained issuance log.
    let lines = sink.0.lock().unwrap().clone();
    assert!(lines.len() >= 4);
    assert_eq!(
        verify_chain(lines.iter().map(String::as_str)),
        Ok(lines.len() as u64)
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"type\":\"revoked\"") && l.contains("child_exit"))
    );
}

#[test]
fn foreign_world_and_garbage_certificates_refused() {
    let (mut ca, _) = ca_with(CaPolicy::default());
    let (cert, _) = enroll(&mut ca, edge_grant(50, CertKind::Child), NOW);
    let other_root = RootCa::generate(
        WorldId::new(2),
        NOW,
        vn_ca::authority::DEFAULT_ROOT_LIFETIME,
    )
    .unwrap();
    let other_inter = other_root
        .issue_intermediate(NOW, vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
        .unwrap();
    let other_trust = TrustBundle::new(
        WorldId::new(2),
        other_root.certificate_der().to_vec(),
        vec![other_inter.certificate_der().to_vec()],
    )
    .unwrap();
    let deny = vn_ca::DenyList::new(WorldId::new(2));
    assert_eq!(
        verify_peer(&other_trust, &deny, &cert.der, NOW, &PeerPolicy::default()),
        Err(VerifyError::UntrustedIssuer)
    );
    for garbage in [&[][..], &[0x30][..], &[0xff; 64][..], &vec![0x30; 9000][..]] {
        assert!(ca.verify(garbage, NOW, &PeerPolicy::default()).is_err());
    }
    // A CA certificate is never accepted as a peer.
    assert!(
        ca.verify(
            ca.trust_bundle().intermediates()[0].as_slice(),
            NOW,
            &PeerPolicy::default()
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn world_init_then_load_from_secrets() {
    let mut r = [0u8; 8];
    rand::fill(&mut r);
    let root_dir = std::env::temp_dir().join(format!(
        "vn-ca-init-{}-{:016x}",
        std::process::id(),
        u64::from_le_bytes(r)
    ));
    let secrets =
        vn_ca::SecretsDir::open_or_create(root_dir.join("secrets"), vn_ca::Enforcement::Strict)
            .unwrap();
    let root = Ca::init_world(WORLD, &secrets, NOW).unwrap();
    // The offline root key is not in the secrets directory.
    let ca_dir = root_dir.join("secrets").join("ca");
    let names: Vec<_> = std::fs::read_dir(&ca_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
    for n in &names {
        let body = std::fs::read_to_string(ca_dir.join(n)).unwrap();
        assert!(
            !body.contains(root.key_pem().as_str()),
            "root key never written by the CA"
        );
    }
    let mut ca = Ca::load(
        WORLD,
        &secrets,
        CaPolicy::default(),
        Box::new(vn_ca::log::NullSink),
    )
    .unwrap();
    assert_eq!(ca.trust_bundle().root_der(), root.certificate_der());
    let (cert, _) = enroll(&mut ca, edge_grant(60, CertKind::Child), NOW);
    assert!(ca.verify(&cert.der, NOW, &PeerPolicy::default()).is_ok());
    let _ = std::fs::remove_dir_all(&root_dir);
}

/// W3code-9: a restarted `ca` continues one issuance chain. Before `Ca::resuming`, every start began a new chain at
/// sequence 0 (vn-server wrote one file per start), so a removed file between two starts could not be detected.
#[test]
fn a_restarted_ca_continues_one_issuance_chain_and_refuses_a_log_with_a_missing_predecessor() {
    let root = RootCa::generate(WORLD, NOW, vn_ca::authority::DEFAULT_ROOT_LIFETIME).unwrap();
    let inter = || {
        root.issue_intermediate(NOW, vn_ca::authority::DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap()
    };
    let sink = MemSink::default();
    // First start: a new chain.
    let mut ca = Ca::resuming(inter(), CaPolicy::default(), Box::new(sink.clone()), None).unwrap();
    let _ = enroll(&mut ca, edge_grant(70, CertKind::Child), NOW);
    drop(ca);
    let first: Vec<String> = sink.0.lock().unwrap().clone();
    assert!(first.len() >= 2, "token + enrollment records");
    // Restart: continue after the last durable record.
    let last = vn_ca::log::last_verified(first.iter().map(String::as_str))
        .unwrap()
        .unwrap();
    let mut ca = Ca::resuming(
        inter(),
        CaPolicy::default(),
        Box::new(sink.clone()),
        Some(&last),
    )
    .unwrap();
    let _ = enroll(&mut ca, edge_grant(71, CertKind::Child), NOW);
    let all: Vec<String> = sink.0.lock().unwrap().clone();
    assert!(all.len() > first.len());
    // One chain from genesis across the restart (verify_chain checks every link and the sequence).
    assert_eq!(
        verify_chain(all.iter().map(String::as_str)).unwrap(),
        u64::try_from(all.len()).unwrap()
    );
    assert_eq!(
        vn_ca::log::last_verified(all.iter().map(String::as_str))
            .unwrap()
            .unwrap()
            .seq,
        u64::try_from(all.len() - 1).unwrap()
    );
    // A log whose first records were removed has no genesis predecessor: refused (fail closed).
    let cut: Vec<&str> = all.iter().skip(1).map(String::as_str).collect();
    assert!(vn_ca::log::last_verified(cut).is_err());
    // A record removed in the middle breaks the chain: refused.
    let mut holed: Vec<&str> = all.iter().map(String::as_str).collect();
    holed.remove(1);
    assert!(vn_ca::log::last_verified(holed).is_err());
    // A record of another world is refused as a resume point.
    let mut foreign = last.clone();
    foreign.world = "00000000deadbeef".into();
    assert!(matches!(
        Ca::resuming(
            inter(),
            CaPolicy::default(),
            Box::new(vn_ca::log::NullSink),
            Some(&foreign)
        ),
        Err(CaError::Chain(_))
    ));
}

#[test]
fn a_torn_final_line_is_not_part_of_the_log() {
    let (lines, n) = vn_ca::log::complete_lines("{\"a\":1}\n{\"b\":2}\n{\"c\"");
    assert_eq!(lines, vec!["{\"a\":1}", "{\"b\":2}"]);
    assert_eq!(n, 16);
    let (lines, n) = vn_ca::log::complete_lines("");
    assert!(lines.is_empty());
    assert_eq!(n, 0);
}
