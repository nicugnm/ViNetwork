// SPDX-License-Identifier: MIT OR Apache-2.0
//! Receiver-side verification of a peer certificate (contracts rev 3 §3.3 B4, B6, B11; §3.1 TD1, TD2).
//!
//! [`verify_peer`] is what a bus endpoint runs on the peer certificate of an mTLS session before it trusts any
//! message: chain to the world's pinned root through a known intermediate, validity at `now`, Ed25519 only,
//! `CA:FALSE`, client+server EKU, a leaf lifetime ≤24 h (+ back-dating), exactly one canonical identity URI for
//! **this** world, a NodeId that is not deny-listed, and the caller's role/domain expectations (B4: "receivers
//! check domain and role"). Every input is bounded and every failure is an error, never a panic (I0).
//!
//! The bus (`core/vn-bus`) cannot depend on this crate (B2); [`crate::bus::CaPeerVerifier`] wraps this function
//! as the bus's certificate-verifier hook.

use std::time::Duration;

use vn_types::{RoleSet, TrustDomain, UnixMillis, WorldId};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::OID_SIG_ED25519;

use crate::authority::{DEFAULT_BACKDATE, MAX_CERT_DER, MAX_LEAF_LIFETIME, Serial};
use crate::clock;
use crate::identity::{NodeIdentity, URI_PREFIX};
use crate::revocation::DenyList;

/// Most intermediates trusted at once (current + previous during intermediate rotation).
pub const MAX_INTERMEDIATES: usize = 4;

/// Why a peer certificate was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// A certificate is larger than [`MAX_CERT_DER`] or not exactly one DER certificate.
    #[error("certificate encoding: {0}")]
    Encoding(&'static str),
    /// The trust bundle is invalid.
    #[error("trust bundle: {0}")]
    Trust(&'static str),
    /// Not signed by a trusted intermediate.
    #[error("not issued by this world's CA")]
    UntrustedIssuer,
    /// Outside its validity window.
    #[error("certificate not valid at this time")]
    Expired,
    /// Lifetime longer than the 24 h policy.
    #[error("certificate lifetime exceeds policy")]
    LifetimeTooLong,
    /// Wrong algorithm, CA flag or key usage.
    #[error("certificate profile: {0}")]
    Profile(&'static str),
    /// Missing, duplicated or malformed identity URI.
    #[error("identity: {0}")]
    Identity(&'static str),
    /// The identity belongs to another world (B9).
    #[error("certificate is for world {got}, expected {want}")]
    WrongWorld {
        /// Expected world.
        want: WorldId,
        /// Certificate's world.
        got: WorldId,
    },
    /// The NodeId is deny-listed (B11).
    #[error("node {0} is deny-listed")]
    Revoked(u32),
    /// The peer's roles or domain are not what the receiver accepts (B4).
    #[error("peer role or domain not permitted here")]
    RoleNotPermitted,
}

/// What a receiver accepts from a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPolicy {
    /// The peer must hold at least one of these roles (`None`: any role).
    pub any_of_roles: Option<RoleSet>,
    /// The peer's domain must be this (`None`: any domain).
    pub domain: Option<TrustDomain>,
    /// Longest accepted leaf lifetime (`notAfter − notBefore`).
    pub max_lifetime: Duration,
}

impl Default for PeerPolicy {
    fn default() -> Self {
        Self {
            any_of_roles: None,
            domain: None,
            max_lifetime: MAX_LEAF_LIFETIME.saturating_add(DEFAULT_BACKDATE),
        }
    }
}

/// A verified peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// The identity from the certificate.
    pub identity: NodeIdentity,
    /// The serial.
    pub serial: Serial,
    /// `notAfter`.
    pub not_after: UnixMillis,
}

/// The world's pinned root and its current intermediates (DER).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustBundle {
    world: WorldId,
    root: Vec<u8>,
    intermediates: Vec<Vec<u8>>,
}

fn parse_one(der: &[u8]) -> Result<X509Certificate<'_>, VerifyError> {
    if der.len() > MAX_CERT_DER {
        return Err(VerifyError::Encoding("certificate too large"));
    }
    let (rest, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| VerifyError::Encoding("not a DER certificate"))?;
    if !rest.is_empty() {
        return Err(VerifyError::Encoding("trailing bytes"));
    }
    Ok(cert)
}

fn valid_at(cert: &X509Certificate<'_>, now: UnixMillis) -> bool {
    let nb = clock::from_unix_secs(cert.validity().not_before.timestamp());
    let na = clock::from_unix_secs(cert.validity().not_after.timestamp());
    let now = clock::truncate_secs(now);
    nb <= now && now <= na
}

/// Returns `(not_before, not_after)` of a DER X.509 certificate, for scheduling renewal before expiry.
pub fn cert_validity(der: &[u8]) -> Option<(UnixMillis, UnixMillis)> {
    let cert = parse_one(der).ok()?;
    let nb = clock::from_unix_secs(cert.validity().not_before.timestamp());
    let na = clock::from_unix_secs(cert.validity().not_after.timestamp());
    Some((nb, na))
}

fn is_ed25519(cert: &X509Certificate<'_>) -> bool {
    cert.signature_algorithm.algorithm == OID_SIG_ED25519
        && cert.tbs_certificate.signature.algorithm == OID_SIG_ED25519
        && cert.public_key().algorithm.algorithm == OID_SIG_ED25519
}

/// Rejects malformed or small-order Ed25519 public keys (W8secu-3).
pub(crate) fn is_strong_ed25519_key(raw: &[u8]) -> bool {
    let Ok(bytes): Result<[u8; 32], _> = raw.try_into() else {
        return false;
    };
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).is_ok_and(|k| !k.is_weak())
}

/// DER `AlgorithmIdentifier` of Ed25519 (RFC 8410 §3: parameters absent).
const ED25519_ALG_ID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
        return;
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count();
    let significant = bytes.get(skip..).unwrap_or(&[]);
    out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
    out.extend_from_slice(significant);
}

/// The outer, unsigned layers of a certificate (outer SEQUENCE, signatureAlgorithm, signature BIT STRING) are not
/// covered by the signature, and the parser tolerates non-canonical tags there (found by
/// `tests/hostile_inputs.rs`). Re-encode them canonically and require byte equality, so a certificate has exactly
/// one accepted encoding (no malleability of hashes, pins or logs).
fn is_canonical_ed25519_cert(der: &[u8], cert: &X509Certificate<'_>) -> bool {
    let sig = cert.signature_value.data.as_ref();
    if sig.len() != 64 || cert.signature_value.unused_bits != 0 {
        return false;
    }
    let tbs: &[u8] = cert.tbs_certificate.as_ref();
    let mut content = Vec::with_capacity(tbs.len().saturating_add(80));
    content.extend_from_slice(tbs);
    content.extend_from_slice(&ED25519_ALG_ID);
    content.extend_from_slice(&[0x03, 0x41, 0x00]);
    content.extend_from_slice(sig);
    let mut outer = Vec::with_capacity(content.len().saturating_add(6));
    outer.push(0x30);
    push_der_len(&mut outer, content.len());
    outer.extend_from_slice(&content);
    outer == der
}

impl TrustBundle {
    /// Builds and checks a bundle: the root is a self-signed Ed25519 CA; every intermediate is an Ed25519 CA with
    /// path length 0 signed by the root.
    pub fn new(
        world: WorldId,
        root: Vec<u8>,
        intermediates: Vec<Vec<u8>>,
    ) -> Result<Self, VerifyError> {
        if intermediates.is_empty() || intermediates.len() > MAX_INTERMEDIATES {
            return Err(VerifyError::Trust("need 1..=4 intermediates"));
        }
        let r = parse_one(&root)?;
        if !is_canonical_ed25519_cert(&root, &r) {
            return Err(VerifyError::Trust("root encoding is not canonical"));
        }
        if !r.is_ca() || !is_ed25519(&r) || r.issuer().as_raw() != r.subject().as_raw() {
            return Err(VerifyError::Trust("root is not a self-signed Ed25519 CA"));
        }
        r.verify_signature(None)
            .map_err(|_| VerifyError::Trust("root self-signature"))?;
        for der in &intermediates {
            let i = parse_one(der)?;
            if !is_canonical_ed25519_cert(der, &i) {
                return Err(VerifyError::Trust("intermediate encoding is not canonical"));
            }
            let path_len = i
                .basic_constraints()
                .ok()
                .flatten()
                .and_then(|bc| bc.value.path_len_constraint);
            if !i.is_ca() || path_len != Some(0) || !is_ed25519(&i) {
                return Err(VerifyError::Trust("intermediate profile"));
            }
            if i.issuer().as_raw() != r.subject().as_raw() {
                return Err(VerifyError::Trust("intermediate not issued by root"));
            }
            i.verify_signature(Some(r.public_key()))
                .map_err(|_| VerifyError::Trust("intermediate signature"))?;
        }
        Ok(Self {
            world,
            root,
            intermediates,
        })
    }

    /// The world.
    pub const fn world(&self) -> WorldId {
        self.world
    }
    /// The root DER.
    pub fn root_der(&self) -> &[u8] {
        &self.root
    }
    /// The intermediates' DER.
    pub fn intermediates(&self) -> &[Vec<u8>] {
        &self.intermediates
    }
}

/// Verifies `leaf_der` at `now` against `trust`, `deny` and `policy`.
pub fn verify_peer(
    trust: &TrustBundle,
    deny: &DenyList,
    leaf_der: &[u8],
    now: UnixMillis,
    policy: &PeerPolicy,
) -> Result<VerifiedPeer, VerifyError> {
    let leaf = parse_one(leaf_der)?;
    let root = parse_one(&trust.root)?;

    // Chain: some trusted intermediate (itself valid now) must have signed the leaf.
    let mut chained = false;
    for der in &trust.intermediates {
        let inter = parse_one(der)?;
        if inter.subject().as_raw() != leaf.issuer().as_raw() || !valid_at(&inter, now) {
            continue;
        }
        if inter.issuer().as_raw() != root.subject().as_raw() {
            continue;
        }
        if leaf.verify_signature(Some(inter.public_key())).is_ok() {
            chained = true;
            break;
        }
    }
    if !chained {
        return Err(VerifyError::UntrustedIssuer);
    }

    // Profile.
    if !is_ed25519(&leaf) {
        return Err(VerifyError::Profile("not Ed25519"));
    }
    if !is_strong_ed25519_key(leaf.public_key().subject_public_key.data.as_ref()) {
        return Err(VerifyError::Profile("weak Ed25519 key"));
    }
    if !is_canonical_ed25519_cert(leaf_der, &leaf) {
        return Err(VerifyError::Encoding("non-canonical certificate encoding"));
    }
    match leaf.basic_constraints() {
        Ok(Some(bc)) if bc.value.ca => return Err(VerifyError::Profile("leaf is a CA")),
        Ok(_) => {}
        Err(_) => return Err(VerifyError::Profile("basic constraints")),
    }
    match leaf.extended_key_usage() {
        Ok(Some(eku)) if eku.value.client_auth && eku.value.server_auth => {}
        _ => return Err(VerifyError::Profile("extended key usage")),
    }

    // Validity and lifetime.
    if !valid_at(&leaf, now) {
        return Err(VerifyError::Expired);
    }
    let lifetime_secs = leaf
        .validity()
        .not_after
        .timestamp()
        .saturating_sub(leaf.validity().not_before.timestamp());
    let max_secs = i64::try_from(policy.max_lifetime.as_secs()).unwrap_or(i64::MAX);
    if lifetime_secs > max_secs {
        return Err(VerifyError::LifetimeTooLong);
    }

    // Identity: exactly one `vn://` URI (the `vn_bus::identity` profile), canonical; the kind from the common name.
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| VerifyError::Identity("subject alternative name"))?
        .ok_or(VerifyError::Identity("no subject alternative name"))?;
    let mut uris = 0usize;
    let mut found: Option<&str> = None;
    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name {
            uris = uris.saturating_add(1);
            if uri.starts_with(URI_PREFIX) {
                if found.is_some() {
                    return Err(VerifyError::Identity("more than one identity URI"));
                }
                found = Some(uri);
            }
        }
    }
    // The bus profile says exactly one URI SAN: no other URI may ride along.
    if uris > 1 {
        return Err(VerifyError::Identity("more than one URI SAN"));
    }
    let uri = found.ok_or(VerifyError::Identity("no identity URI"))?;
    let bus_identity =
        vn_bus::PeerIdentity::from_uri(uri).map_err(|_| VerifyError::Identity("malformed URI"))?;
    let mut cns = leaf.subject().iter_common_name();
    let cn = match (cns.next(), cns.next()) {
        (Some(cn), None) => cn
            .as_str()
            .map_err(|_| VerifyError::Identity("common name"))?,
        _ => return Err(VerifyError::Identity("exactly one common name")),
    };
    let kind = NodeIdentity::kind_from_common_name(cn, bus_identity.node())
        .map_err(|_| VerifyError::Identity("common name"))?;
    let identity = Some(
        NodeIdentity::from_uri(uri, kind).map_err(|_| VerifyError::Identity("malformed URI"))?,
    );
    let identity = identity.ok_or(VerifyError::Identity("no identity URI"))?;
    if identity.world() != trust.world {
        return Err(VerifyError::WrongWorld {
            want: trust.world,
            got: identity.world(),
        });
    }
    if deny.world() != trust.world {
        return Err(VerifyError::Trust("deny-list is for another world"));
    }
    if deny.is_denied(identity.node()) {
        return Err(VerifyError::Revoked(identity.node().get()));
    }
    if let Some(any) = policy.any_of_roles
        && !identity.roles().intersects(any)
    {
        return Err(VerifyError::RoleNotPermitted);
    }
    if let Some(d) = policy.domain
        && identity.domain() != d
    {
        return Err(VerifyError::RoleNotPermitted);
    }
    let serial = Serial::from_raw(leaf.raw_serial()).ok_or(VerifyError::Profile("serial"))?;
    Ok(VerifiedPeer {
        identity,
        serial,
        not_after: clock::from_unix_secs(leaf.validity().not_after.timestamp()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// W8secu-3 regression: small-order Ed25519 public keys (identity and low-order torsion points) are rejected.
    #[test]
    fn weak_small_order_ed25519_keys_are_refused() {
        let weak_points: [[u8; 32]; 4] = [
            // Identity point (order 1).
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            // Order-2 point (0, -1).
            [
                0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            // Order-4 point.
            [0; 32],
            // Order-8 point.
            [
                0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
                0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
                0x92, 0xac, 0x03, 0x7a,
            ],
        ];
        for pt in &weak_points {
            assert!(!is_strong_ed25519_key(pt), "weak key accepted: {pt:02x?}");
        }
        assert!(!is_strong_ed25519_key(&[0u8; 31]));
        let good = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(is_strong_ed25519_key(&good));
    }
}
