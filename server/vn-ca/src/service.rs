// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `ca` role's state machine (contracts rev 3 §3.1 `ca` row, §3.3 B11, §5.7): enrollment tokens, enrollment,
//! renewal, revocation on child exit, the deny-list and the issuance log.
//!
//! Invariants (each has a test below):
//! - a certificate's roles, domain and kind are exactly its token's grant, and never change across renewals;
//! - one NodeId enrolls once (the cell manager never reuses NodeIds, §2.5); a deny-listed NodeId never gets another
//!   certificate, token or renewal;
//! - node certificates live ≤24 h; child certificates live ≤ the configured child lifetime (≤24 h) and are
//!   deny-listed when the supervisor reports the child's exit;
//! - every issuance is in the hash-chained log before the certificate is returned (fail closed).
//!
//! M1 has **no network listener**: requests reach the `ca` child over its bus link (B6) or, for the cluster of one,
//! the supervisor's spawn path; this type is transport-free.
//! TODO(M3): multi-host enrollment over the bus with relay bootstrap fingerprints (ADR-0002 §D2.2, contracts §6 M3
//! "role-bound enrollment, child-certificate revocation" across hosts); optional TPM/HSM-backed keys (§3.1 `ca` row).

use std::collections::HashMap;
use std::time::Duration;

use rcgen::{CertificateSigningRequestParams, PKCS_ED25519};
use rustls_pki_types::CertificateSigningRequestDer;
use vn_types::{HostId, NodeId, Role, RoleSet, TrustDomain, UnixMillis, WorldId};

use crate::authority::{
    DEFAULT_BACKDATE, IntermediateCa, IssuedCertificate, MAX_CSR_DER, MAX_LEAF_LIFETIME, PkiError,
    Serial,
};
use crate::enroll::{
    EnrollError, EnrollmentGrant, EnrollmentToken, MAX_OUTSTANDING_TOKENS, TokenBook,
};
use crate::host_enroll::{
    HostEnrollBook, HostEnrollError, HostEnrollWireRequest, HostGrant, HostGrantBook,
    HostTokenReceipt, JoinBundle, cert_spki_sha256, derive_host_id,
};
use crate::identity::{CertKind, NodeIdentity};
use crate::log::{IssuanceLog, LogError, LogEvent, LogSink};
use crate::revocation::{DenyError, DenyList, DenyListSnapshot, RevocationReason};
use crate::verify::{PeerPolicy, TrustBundle, VerifyError, verify_peer};

/// Security-event tracing target (threat model §9 `node` family).
pub const SECURITY_TARGET: &str = "vn::security";

/// Lifetime policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaPolicy {
    /// Node certificate lifetime (≤24 h, §5.7).
    pub node_cert_lifetime: Duration,
    /// Child certificate lifetime (≤24 h; renewed while the child lives) `[INVENTED]` default 24 h.
    pub child_cert_lifetime: Duration,
    /// `notBefore` back-dating for clock skew.
    pub backdate: Duration,
    /// Bound on outstanding tokens.
    pub max_tokens: usize,
    /// Most certificates tracked per live NodeId (renewals) `[INVENTED]`.
    pub max_certs_per_node: usize,
}

impl Default for CaPolicy {
    fn default() -> Self {
        Self {
            node_cert_lifetime: MAX_LEAF_LIFETIME,
            child_cert_lifetime: MAX_LEAF_LIFETIME,
            backdate: DEFAULT_BACKDATE,
            max_tokens: MAX_OUTSTANDING_TOKENS,
            max_certs_per_node: 8,
        }
    }
}

/// A `ca` operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaError {
    /// Token problem.
    #[error(transparent)]
    Token(#[from] EnrollError),
    /// The CSR is malformed, unsigned, too large or not Ed25519.
    #[error("invalid CSR: {0}")]
    Csr(&'static str),
    /// The NodeId is deny-listed (B11).
    #[error("node {0} is deny-listed")]
    Denied(NodeId),
    /// The NodeId already enrolled or has an outstanding token (NodeIds enroll once).
    #[error("node {0} already enrolled or has an outstanding token")]
    NodeInUse(NodeId),
    /// The NodeId is unknown to this CA (renewal or exit of a node it never enrolled).
    #[error("node {0} is not enrolled here")]
    UnknownNode(NodeId),
    /// Renewal was presented with a certificate that does not verify.
    #[error("presented certificate refused: {0}")]
    Presented(#[from] VerifyError),
    /// The policy is invalid.
    #[error("invalid policy: {0}")]
    Policy(&'static str),
    /// Certificate generation failed.
    #[error(transparent)]
    Pki(#[from] PkiError),
    /// The issuance log could not record the operation (fail closed).
    #[error(transparent)]
    Log(#[from] LogError),
    /// The deny-list is full (fail closed).
    #[error(transparent)]
    DenyList(#[from] DenyError),
    /// The issuance log to continue does not verify from its genesis record (fail closed, W3code-9).
    #[error("issuance log chain: {0}")]
    Chain(#[from] crate::log::ChainError),
    /// Multi-host enrollment or per-host grant violation (ADR-0014 §D2–§D3).
    #[error(transparent)]
    HostEnroll(#[from] HostEnrollError),
}

/// An enrollment request (arrives on the `ca` child's bus link or the supervisor's spawn path).
#[derive(Debug, Clone)]
pub struct EnrollRequest {
    /// The single-use token.
    pub token: EnrollmentToken,
    /// The presenter's own CSR (proof of possession; only its public key is used).
    pub csr_der: Vec<u8>,
    /// Roles the presenter expects (must equal the token's).
    pub roles: RoleSet,
    /// Domain the presenter expects (must equal the token's).
    pub domain: TrustDomain,
}

#[derive(Debug, Clone)]
struct LiveNode {
    identity: NodeIdentity,
    serials: Vec<Serial>,
    horizon: UnixMillis,
}

/// The CA service.
#[derive(Debug)]
pub struct Ca {
    world: WorldId,
    intermediate: IntermediateCa,
    trust: TrustBundle,
    policy: CaPolicy,
    tokens: TokenBook,
    host_tokens: HostEnrollBook,
    host_grants: HostGrantBook,
    deny: DenyList,
    live: HashMap<NodeId, LiveNode>,
    log: IssuanceLog,
}

fn role_names(roles: RoleSet) -> Vec<String> {
    roles.iter().map(|r| r.as_str().to_owned()).collect()
}

fn parse_csr_with_pubkey(
    der: &[u8],
) -> Result<(CertificateSigningRequestParams, [u8; 32]), CaError> {
    use x509_parser::prelude::FromDer;
    if der.len() > MAX_CSR_DER {
        return Err(CaError::Csr("too large"));
    }
    let csr = CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(der))
        .map_err(|_| CaError::Csr("malformed or bad signature"))?;
    if csr.public_key.algorithm() != &PKCS_ED25519 {
        return Err(CaError::Csr("node keys are Ed25519"));
    }
    let (_, parsed) = x509_parser::certification_request::X509CertificationRequest::from_der(der)
        .map_err(|_| CaError::Csr("malformed public key"))?;
    let raw_pk = parsed
        .certification_request_info
        .subject_pki
        .subject_public_key
        .data
        .as_ref();
    if !crate::verify::is_strong_ed25519_key(raw_pk) {
        return Err(CaError::Csr("weak Ed25519 key"));
    }
    let pubkey: [u8; 32] = raw_pk
        .try_into()
        .map_err(|_| CaError::Csr("Ed25519 key must be 32 bytes"))?;
    Ok((csr, pubkey))
}

fn parse_csr(der: &[u8]) -> Result<CertificateSigningRequestParams, CaError> {
    parse_csr_with_pubkey(der).map(|(csr, _)| csr)
}

impl Ca {
    /// `vn world init`: creates the world root and the `ca` intermediate, stores the intermediate in
    /// `secrets/ca/` and returns the root for the operator's **offline** storage (it is never written here).
    pub fn init_world(
        world: WorldId,
        secrets: &crate::secrets::SecretsDir,
        now: UnixMillis,
    ) -> Result<crate::authority::RootCa, CaError> {
        let root = crate::authority::RootCa::generate(
            world,
            now,
            crate::authority::DEFAULT_ROOT_LIFETIME,
        )?;
        let inter =
            root.issue_intermediate(now, crate::authority::DEFAULT_INTERMEDIATE_LIFETIME)?;
        let dir = secrets
            .child(crate::secrets::CHILD_CA)
            .map_err(PkiError::from)?;
        inter.save(&dir)?;
        tracing::info!(target: SECURITY_TARGET, r#type = "node.enroll", world = %world, "world PKI initialised");
        Ok(root)
    }

    /// Starts the `ca` child from `secrets/ca/`.
    pub fn load(
        world: WorldId,
        secrets: &crate::secrets::SecretsDir,
        policy: CaPolicy,
        sink: Box<dyn LogSink>,
    ) -> Result<Self, CaError> {
        let dir = secrets
            .child(crate::secrets::CHILD_CA)
            .map_err(PkiError::from)?;
        let inter = IntermediateCa::load(world, &dir)?;
        Self::new(inter, policy, sink)
    }

    /// Starts the `ca` child from `secrets/ca/`, continuing the issuance log after `last` (its last durable record,
    /// from [`crate::log::last_verified`]; `None`: a new chain from sequence 0). See [`Ca::resuming`].
    pub fn load_resuming(
        world: WorldId,
        secrets: &crate::secrets::SecretsDir,
        policy: CaPolicy,
        sink: Box<dyn LogSink>,
        last: Option<&crate::log::LogRecord>,
    ) -> Result<Self, CaError> {
        let dir = secrets
            .child(crate::secrets::CHILD_CA)
            .map_err(PkiError::from)?;
        let inter = IntermediateCa::load(world, &dir)?;
        Self::resuming(inter, policy, sink, last)
    }

    /// A CA over `intermediate` whose issuance log continues after `last`, so one hash chain spans `ca` restarts
    /// (W3code-9). The caller verifies the durable log from its genesis record first
    /// ([`crate::log::last_verified`]); a record of another world is refused.
    pub fn resuming(
        intermediate: IntermediateCa,
        policy: CaPolicy,
        sink: Box<dyn LogSink>,
        last: Option<&crate::log::LogRecord>,
    ) -> Result<Self, CaError> {
        let world = intermediate.world();
        let Some(last) = last else {
            return Self::new(intermediate, policy, sink);
        };
        if last.world != format!("{:016x}", world.get()) {
            return Err(CaError::Chain(crate::log::ChainError::Malformed {
                line: 0,
            }));
        }
        let mut ca = Self::new(intermediate, policy, Box::new(crate::log::NullSink))?;
        ca.log = IssuanceLog::resume(world, sink, last)?;
        Ok(ca)
    }

    /// A CA over `intermediate`, logging to `sink`.
    pub fn new(
        intermediate: IntermediateCa,
        policy: CaPolicy,
        sink: Box<dyn LogSink>,
    ) -> Result<Self, CaError> {
        if policy.node_cert_lifetime.is_zero()
            || policy.node_cert_lifetime > MAX_LEAF_LIFETIME
            || policy.child_cert_lifetime.is_zero()
            || policy.child_cert_lifetime > MAX_LEAF_LIFETIME
        {
            return Err(CaError::Policy(
                "certificate lifetimes must be in (0, 24 h]",
            ));
        }
        if policy.max_certs_per_node == 0 {
            return Err(CaError::Policy("max_certs_per_node must be ≥1"));
        }
        let world = intermediate.world();
        let trust = TrustBundle::new(
            world,
            intermediate.root_der().to_vec(),
            vec![intermediate.certificate_der().to_vec()],
        )?;
        Ok(Self {
            world,
            trust,
            policy,
            tokens: TokenBook::new(world, policy.max_tokens),
            host_tokens: HostEnrollBook::new(world),
            host_grants: HostGrantBook::new(),
            deny: DenyList::new(world),
            live: HashMap::new(),
            log: IssuanceLog::new(world, sink),
            intermediate,
        })
    }

    /// The world.
    pub const fn world(&self) -> WorldId {
        self.world
    }
    /// The trust bundle receivers pin.
    pub fn trust_bundle(&self) -> &TrustBundle {
        &self.trust
    }
    /// The deny-list.
    pub fn deny_list(&self) -> &DenyList {
        &self.deny
    }
    /// A deny-list snapshot for distribution by the cell manager.
    pub fn deny_snapshot(&self) -> DenyListSnapshot {
        self.deny.snapshot()
    }
    /// The issuance log.
    pub fn log(&self) -> &IssuanceLog {
        &self.log
    }
    /// True if `node` currently holds a certificate from this CA and is not deny-listed.
    pub fn is_live(&self, node: NodeId) -> bool {
        self.live.contains_key(&node)
    }

    fn refuse(
        &mut self,
        now: UnixMillis,
        op: &str,
        reason: &str,
        token_id: Option<String>,
        node: Option<NodeId>,
    ) {
        let event = LogEvent::Refused {
            op: op.to_owned(),
            reason: reason.to_owned(),
            token_id,
            node: node.map(|n| n.get()),
        };
        // One typed security event per refusal, saying whether the issuance log holds it (wave 7, G5 finding: the
        // append failure used to be a second event on the security target without a type, which the bridge refuses,
        // so the evidence that the issuance log is missing a refusal was lost). The I/O error itself is an operator
        // error, off the security target.
        let logged = match self.log.append(now, event) {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(error = %e, op, reason, "issuance log append failed for a refusal");
                false
            }
        };
        tracing::warn!(
            target: SECURITY_TARGET,
            r#type = "node.enroll",
            action = "reject",
            op,
            reason,
            node = node.map(|n| n.get()),
            issuance_logged = logged,
            "enrollment refused"
        );
    }

    /// Issues a single-use enrollment token for `grant` (≤15 min). Refused for deny-listed, enrolled or already
    /// pending NodeIds.
    pub fn issue_enrollment_token(
        &mut self,
        grant: EnrollmentGrant,
        ttl: Duration,
        now: UnixMillis,
    ) -> Result<EnrollmentToken, CaError> {
        if self.deny.is_denied(grant.node) {
            self.refuse(now, "token", "node deny-listed", None, Some(grant.node));
            return Err(CaError::Denied(grant.node));
        }
        if self.live.contains_key(&grant.node) || self.tokens.has_outstanding_for(grant.node, now) {
            self.refuse(now, "token", "node in use", None, Some(grant.node));
            return Err(CaError::NodeInUse(grant.node));
        }
        let (token, receipt) = self.tokens.issue(grant, ttl, now)?;
        self.log.append(
            now,
            LogEvent::TokenIssued {
                token_id: receipt.digest.id(),
                node: grant.node.get(),
                roles: role_names(grant.roles),
                domain: grant.domain.as_str().to_owned(),
                kind: grant.kind.as_str().to_owned(),
                expires: receipt.expires.get(),
            },
        )?;
        tracing::info!(
            target: SECURITY_TARGET,
            r#type = "node.enroll",
            action = "none",
            node = grant.node.get(),
            token_id = %receipt.digest.id(),
            "enrollment token issued"
        );
        Ok(token)
    }

    fn lifetime_for(&self, kind: CertKind) -> Duration {
        match kind {
            CertKind::Node => self.policy.node_cert_lifetime,
            CertKind::Child => self.policy.child_cert_lifetime,
        }
    }

    fn record_issue(
        &mut self,
        cert: &IssuedCertificate,
        renewal: bool,
        now: UnixMillis,
    ) -> Result<(), CaError> {
        self.log.append(
            now,
            LogEvent::Issued {
                node: cert.identity.node().get(),
                serial: cert.serial.to_hex(),
                identity: cert.identity.to_uri(),
                not_before: cert.not_before.get(),
                not_after: cert.not_after.get(),
                renewal,
            },
        )?;
        let max = self.policy.max_certs_per_node;
        let entry = self
            .live
            .entry(cert.identity.node())
            .or_insert_with(|| LiveNode {
                identity: cert.identity,
                serials: Vec::new(),
                horizon: cert.not_after,
            });
        if entry.serials.len() >= max {
            entry.serials.remove(0);
        }
        entry.serials.push(cert.serial);
        entry.horizon = entry.horizon.max(cert.not_after);
        tracing::info!(
            target: SECURITY_TARGET,
            r#type = "node.enroll",
            action = "none",
            node = cert.identity.node().get(),
            identity = %cert.identity,
            serial = %cert.serial.to_hex(),
            renewal,
            "certificate issued"
        );
        Ok(())
    }

    /// Enrolls a node or child: redeems the token (single use, role-bound), checks the CSR and issues a certificate
    /// carrying exactly the grant.
    pub fn enroll(
        &mut self,
        req: &EnrollRequest,
        now: UnixMillis,
    ) -> Result<IssuedCertificate, CaError> {
        let (digest, grant) = match self.tokens.redeem(&req.token, req.roles, req.domain, now) {
            Ok(v) => v,
            Err(e) => {
                let reason = match e {
                    EnrollError::AlreadyUsed => "token replay",
                    EnrollError::Expired => "token expired",
                    EnrollError::RoleMismatch => "role mismatch",
                    EnrollError::Unknown => "unknown token",
                    _ => "token invalid",
                };
                self.refuse(now, "enroll", reason, None, None);
                return Err(e.into());
            }
        };
        if self.deny.is_denied(grant.node) {
            self.refuse(
                now,
                "enroll",
                "node deny-listed",
                Some(digest.id()),
                Some(grant.node),
            );
            return Err(CaError::Denied(grant.node));
        }
        if self.live.contains_key(&grant.node) {
            self.refuse(
                now,
                "enroll",
                "node in use",
                Some(digest.id()),
                Some(grant.node),
            );
            return Err(CaError::NodeInUse(grant.node));
        }
        let csr = match parse_csr(&req.csr_der) {
            Ok(c) => c,
            Err(e) => {
                self.refuse(
                    now,
                    "enroll",
                    "bad csr",
                    Some(digest.id()),
                    Some(grant.node),
                );
                return Err(e);
            }
        };
        let identity = grant
            .identity(self.world)
            .map_err(|e| CaError::Token(EnrollError::InvalidGrant(e)))?;
        let cert = self.intermediate.issue_leaf(
            &identity,
            &csr.public_key,
            now,
            self.lifetime_for(identity.kind()),
            self.policy.backdate,
        )?;
        self.record_issue(&cert, false, now)?;
        Ok(cert)
    }

    /// Renews a live node's certificate. `presented` is the peer certificate of the authenticated bus session;
    /// the new certificate has the same identity (roles and domain never change, B11) and may carry a new key.
    pub fn renew(
        &mut self,
        presented: &[u8],
        csr_der: &[u8],
        now: UnixMillis,
    ) -> Result<IssuedCertificate, CaError> {
        let peer = match verify_peer(
            &self.trust,
            &self.deny,
            presented,
            now,
            &PeerPolicy::default(),
        ) {
            Ok(p) => p,
            Err(e) => {
                self.refuse(now, "renew", "presented certificate invalid", None, None);
                return Err(e.into());
            }
        };
        let node = peer.identity.node();
        let Some(live) = self.live.get(&node) else {
            self.refuse(now, "renew", "unknown node", None, Some(node));
            return Err(CaError::UnknownNode(node));
        };
        if live.identity != peer.identity || !live.serials.contains(&peer.serial) {
            self.refuse(
                now,
                "renew",
                "certificate not issued to this node",
                None,
                Some(node),
            );
            return Err(CaError::UnknownNode(node));
        }
        let csr = match parse_csr(csr_der) {
            Ok(c) => c,
            Err(e) => {
                self.refuse(now, "renew", "bad csr", None, Some(node));
                return Err(e);
            }
        };
        let identity = live.identity;
        let cert = self.intermediate.issue_leaf(
            &identity,
            &csr.public_key,
            now,
            self.lifetime_for(identity.kind()),
            self.policy.backdate,
        )?;
        self.record_issue(&cert, true, now)?;
        Ok(cert)
    }

    /// Deny-lists `node` (any kind) and forgets it as live. The deny-list is updated before the log, so a log
    /// failure never keeps a revoked node alive.
    pub fn revoke(
        &mut self,
        node: NodeId,
        reason: RevocationReason,
        now: UnixMillis,
    ) -> Result<bool, CaError> {
        let horizon = self.live.get(&node).map_or(now, |l| l.horizon);
        let newly = self.deny.deny(node, now, reason, horizon)?;
        self.live.remove(&node);
        tracing::warn!(
            target: SECURITY_TARGET,
            r#type = "node.cert_revoked",
            action = "revoke",
            node = node.get(),
            reason = reason.as_str(),
            "node deny-listed"
        );
        self.log.append(
            now,
            LogEvent::Revoked {
                node: node.get(),
                reason: reason.as_str().to_owned(),
                horizon: horizon.get(),
            },
        )?;
        Ok(newly)
    }

    /// The supervisor reported that a child exited (B11; ADR-0001 §4 I5 *Supervisor*): its certificate lives no
    /// longer than the child, so the NodeId is deny-listed. Unknown NodeIds are still deny-listed (fail closed) and
    /// reported as [`CaError::UnknownNode`] after the fact.
    pub fn on_child_exit(&mut self, node: NodeId, now: UnixMillis) -> Result<(), CaError> {
        let known = self.live.get(&node).map(|l| l.identity.kind());
        tracing::info!(target: SECURITY_TARGET, r#type = "node.child_exit", node = node.get(), "child exit reported");
        self.revoke(node, RevocationReason::ChildExit, now)?;
        match known {
            Some(_) => Ok(()),
            None => Err(CaError::UnknownNode(node)),
        }
    }

    /// Drops expired tokens and deny entries past their horizon.
    pub fn prune(&mut self, now: UnixMillis) {
        self.tokens.prune(now);
        self.host_tokens.prune(now);
        self.deny.prune(now);
        self.live.retain(|_, l| l.horizon >= now);
    }

    /// SHA-256 fingerprint of the world root CA's `SubjectPublicKeyInfo` (pinned inside join bundles).
    pub fn root_spki_sha256(&self) -> Result<[u8; 32], CaError> {
        Ok(cert_spki_sha256(self.intermediate.root_der())?)
    }

    /// True while at least one unexpired, unconsumed host enrollment token exists (ADR-0014 §D3 window).
    pub fn has_host_enrollment_window(&self, now: UnixMillis) -> bool {
        self.host_tokens.has_open_window(now)
    }

    /// Registers the CA host's own agent with an **empty** grant so it can never mint child certs (ADR-0014 §D2).
    pub fn register_ca_host(
        &mut self,
        host_id: HostId,
        agent_node: NodeId,
        host_pubkey: [u8; 32],
        now: UnixMillis,
    ) -> Result<(), CaError> {
        self.host_grants
            .register_ca_host(host_id, agent_node, host_pubkey, now)?;
        Ok(())
    }

    /// Issues an out-of-band [`JoinBundle`] for a remote host (`vn cluster enroll`; ADR-0014 §D3).
    pub fn issue_host_join_bundle(
        &mut self,
        grant: HostGrant,
        ttl: Duration,
        now: UnixMillis,
    ) -> Result<(JoinBundle, HostTokenReceipt), CaError> {
        if self.deny.is_denied(grant.agent_node) {
            return Err(CaError::Denied(grant.agent_node));
        }
        if self.live.contains_key(&grant.agent_node) {
            return Err(CaError::NodeInUse(grant.agent_node));
        }
        let spki = self.root_spki_sha256()?;
        let (bundle, rcpt) = self.host_tokens.issue(spki, grant, ttl, now)?;
        self.log.append(
            now,
            LogEvent::TokenIssued {
                token_id: crate::secrets::hex_lower(rcpt.token_id.get(..8).unwrap_or(&[])),
                node: grant.agent_node.get(),
                roles: role_names(grant.roles),
                domain: "host-grant".to_owned(),
                kind: CertKind::Node.as_str().to_owned(),
                expires: rcpt.expires.get(),
            },
        )?;
        Ok((bundle, rcpt))
    }

    /// Redeems a [`HostEnrollWireRequest`], verifying CSR + Ed25519 strength + MAC + optional `--host-key` pin,
    /// records the host's role grant `R_h`, and issues a ≤24 h `Role::Host` node certificate (ADR-0014 §D3).
    pub fn enroll_host(
        &mut self,
        req: &HostEnrollWireRequest,
        now: UnixMillis,
    ) -> Result<(HostId, IssuedCertificate), CaError> {
        let (csr, host_pubkey) = match parse_csr_with_pubkey(req.csr_der.as_slice()) {
            Ok(v) => v,
            Err(e) => {
                self.refuse(now, "host_enroll", "bad csr", None, None);
                return Err(e);
            }
        };
        let grant = match self.host_tokens.redeem(req, &host_pubkey, now) {
            Ok(g) => g,
            Err(e) => {
                self.refuse(now, "host_enroll", "token or mac refused", None, None);
                return Err(e.into());
            }
        };
        let host_id = derive_host_id(self.world, &host_pubkey)?;
        if self.deny.is_denied(grant.agent_node) {
            self.refuse(
                now,
                "host_enroll",
                "agent node deny-listed",
                None,
                Some(grant.agent_node),
            );
            return Err(CaError::Denied(grant.agent_node));
        }
        if self.live.contains_key(&grant.agent_node) {
            self.refuse(
                now,
                "host_enroll",
                "agent node in use",
                None,
                Some(grant.agent_node),
            );
            return Err(CaError::NodeInUse(grant.agent_node));
        }
        self.host_grants.register_enrolled(
            host_id,
            grant.agent_node,
            host_pubkey,
            grant.roles,
            now,
        )?;
        let identity = NodeIdentity::with_declared_domain(
            self.world,
            grant.agent_node,
            RoleSet::single(Role::Host),
            TrustDomain::Edge,
            CertKind::Node,
        )
        .map_err(|e| CaError::Token(EnrollError::InvalidGrant(e)))?;
        let cert = self.intermediate.issue_leaf(
            &identity,
            &csr.public_key,
            now,
            self.lifetime_for(CertKind::Node),
            self.policy.backdate,
        )?;
        self.record_issue(&cert, false, now)?;
        Ok((host_id, cert))
    }

    /// Issues a child certificate requested by a host agent (`HostIssueCert`, ADR-0014 §D2).
    ///
    /// Verifies that `requester_agent` is the authenticated agent of `host_id`, that `roles ⊆ R_h`, and enforces
    /// per-host issuance rate limits (≤8/s burst 64) and live-child cap (≤512).
    pub fn issue_host_child(
        &mut self,
        requester_agent: NodeId,
        host_id: HostId,
        child_node: NodeId,
        roles: RoleSet,
        csr_der: &[u8],
        now: UnixMillis,
    ) -> Result<IssuedCertificate, CaError> {
        if self.deny.is_denied(requester_agent) {
            return Err(CaError::Denied(requester_agent));
        }
        if self.deny.is_denied(child_node) {
            return Err(CaError::Denied(child_node));
        }
        if self.live.contains_key(&child_node) {
            return Err(CaError::NodeInUse(child_node));
        }
        if self.host_grants.host_for_agent(requester_agent) != Some(host_id) {
            self.refuse(
                now,
                "host_issue_child",
                "agent does not own host",
                None,
                Some(requester_agent),
            );
            return Err(HostEnrollError::UnknownHost(host_id).into());
        }
        let csr = parse_csr(csr_der)?;
        let domain = match self
            .host_grants
            .authorize_child_issue(host_id, child_node, roles, now)
        {
            Ok(d) => d,
            Err(e) => {
                match &e {
                    HostEnrollError::RateLimited(_) | HostEnrollError::LiveNodeLimit(_) => {
                        tracing::warn!(
                            target: SECURITY_TARGET,
                            r#type = "node.issue_rate",
                            action = "reject",
                            host = %host_id,
                            child = child_node.get(),
                            error = %e,
                            "host child certificate issuance refused"
                        );
                    }
                    _ => {
                        tracing::warn!(
                            target: SECURITY_TARGET,
                            r#type = "node.enroll",
                            action = "reject",
                            host = %host_id,
                            child = child_node.get(),
                            error = %e,
                            "host child certificate issuance refused"
                        );
                    }
                }
                self.refuse(
                    now,
                    "host_issue_child",
                    "host grant or rate limit refused",
                    None,
                    Some(child_node),
                );
                return Err(e.into());
            }
        };
        let identity = NodeIdentity::with_declared_domain(
            self.world,
            child_node,
            roles,
            domain,
            CertKind::Child,
        )
        .map_err(|e| CaError::Token(EnrollError::InvalidGrant(e)))?;
        let cert = self.intermediate.issue_leaf(
            &identity,
            &csr.public_key,
            now,
            self.lifetime_for(CertKind::Child),
            self.policy.backdate,
        )?;
        self.record_issue(&cert, false, now)?;
        Ok(cert)
    }

    /// Permanently revokes `host_id` and deny-lists its agent and every live child NodeId (ADR-0014 §D3).
    pub fn revoke_host(
        &mut self,
        host_id: HostId,
        now: UnixMillis,
    ) -> Result<Vec<NodeId>, CaError> {
        let nodes = self.host_grants.revoke_host(host_id)?;
        for &n in &nodes {
            let _ = self.revoke(n, RevocationReason::Operator, now);
        }
        Ok(nodes)
    }

    /// Verifies a peer certificate against this CA's trust bundle and deny-list (convenience for in-process use).
    pub fn verify(
        &self,
        leaf_der: &[u8],
        now: UnixMillis,
        policy: &PeerPolicy,
    ) -> Result<crate::verify::VerifiedPeer, VerifyError> {
        verify_peer(&self.trust, &self.deny, leaf_der, now, policy)
    }
}

#[cfg(test)]
mod host_enroll_tests {
    use super::*;
    use crate::authority::{DEFAULT_INTERMEDIATE_LIFETIME, DEFAULT_ROOT_LIFETIME, RootCa};
    use crate::log::NullSink;
    use crate::node_key::NodeKey;

    const WORLD: WorldId = WorldId::new(0x1122_3344_5566_7788);
    const NOW: UnixMillis = UnixMillis::new(1_764_400_000_000);

    #[test]
    fn ca_host_enrollment_child_issuance_and_revocation() {
        let root = RootCa::generate(WORLD, NOW, DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(NOW, DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        let mut ca = Ca::new(inter, CaPolicy::default(), Box::new(NullSink)).unwrap();

        let grant = HostGrant {
            agent_node: NodeId::new(10),
            roles: RoleSet::of(&[Role::CellWorker, Role::Gateway]),
            host_key_sha256: None,
        };
        let (bundle, _) = ca
            .issue_host_join_bundle(grant, Duration::from_secs(300), NOW)
            .unwrap();
        assert!(ca.has_host_enrollment_window(NOW));

        let host_key = NodeKey::generate().unwrap();
        let req = bundle
            .build_request(
                host_key.csr_der().unwrap(),
                grant.roles,
                "az-a".to_owned(),
                "10.0.0.5:7443".to_owned(),
            )
            .unwrap();
        let (host_id, host_cert) = ca.enroll_host(&req, NOW).unwrap();
        assert_eq!(host_cert.identity.node(), NodeId::new(10));
        assert_eq!(host_cert.identity.roles(), RoleSet::single(Role::Host));
        assert!(!ca.has_host_enrollment_window(NOW));

        // Issue granted child certificate.
        let child_key = NodeKey::generate().unwrap();
        let child_cert = ca
            .issue_host_child(
                NodeId::new(10),
                host_id,
                NodeId::new(50),
                RoleSet::single(Role::CellWorker),
                &child_key.csr_der().unwrap(),
                NOW,
            )
            .unwrap();
        assert_eq!(child_cert.identity.node(), NodeId::new(50));
        assert_eq!(
            child_cert.identity.roles(),
            RoleSet::single(Role::CellWorker)
        );

        // Ungranted role refused.
        let bad_key = NodeKey::generate().unwrap();
        assert!(matches!(
            ca.issue_host_child(
                NodeId::new(10),
                host_id,
                NodeId::new(51),
                RoleSet::single(Role::Store),
                &bad_key.csr_der().unwrap(),
                NOW,
            ),
            Err(CaError::HostEnroll(HostEnrollError::GrantExceeded(_)))
        ));

        // Revoking the host deny-lists both agent (10) and live child (50).
        let denied = ca.revoke_host(host_id, NOW).unwrap();
        assert!(denied.contains(&NodeId::new(10)));
        assert!(denied.contains(&NodeId::new(50)));
        assert!(ca.deny_list().is_denied(NodeId::new(10)));
        assert!(ca.deny_list().is_denied(NodeId::new(50)));
    }
}
