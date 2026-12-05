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
use vn_types::{NodeId, RoleSet, TrustDomain, UnixMillis, WorldId};

use crate::authority::{
    DEFAULT_BACKDATE, IntermediateCa, IssuedCertificate, MAX_CSR_DER, MAX_LEAF_LIFETIME, PkiError,
    Serial,
};
use crate::enroll::{
    EnrollError, EnrollmentGrant, EnrollmentToken, MAX_OUTSTANDING_TOKENS, TokenBook,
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
    deny: DenyList,
    live: HashMap<NodeId, LiveNode>,
    log: IssuanceLog,
}

fn role_names(roles: RoleSet) -> Vec<String> {
    roles.iter().map(|r| r.as_str().to_owned()).collect()
}

fn parse_csr(der: &[u8]) -> Result<CertificateSigningRequestParams, CaError> {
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
    if !crate::verify::is_strong_ed25519_key(
        parsed
            .certification_request_info
            .subject_pki
            .subject_public_key
            .data
            .as_ref(),
    ) {
        return Err(CaError::Csr("weak Ed25519 key"));
    }
    Ok(csr)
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
        self.deny.prune(now);
        self.live.retain(|_, l| l.horizon >= now);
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
