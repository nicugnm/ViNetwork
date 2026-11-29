// SPDX-License-Identifier: MIT OR Apache-2.0
//! The per-world PKI (contracts rev 3 §5.7 key table, B6, B9; threat model T-35):
//!
//! ```text
//! root CA (offline, operator)  ──signs──►  intermediate (`ca` child, secrets/ca/)  ──signs──►  node ≤24 h / child per spawn
//! ```
//!
//! - One PKI per world (B9: different operators' worlds never share a CA). The root is created by `vn world init`
//!   and kept offline by the operator ([`RootCa::key_pem`] is handed to the operator, never written by this crate).
//! - Every key is Ed25519 (`[INVENTED]` choice: small, deterministic signatures; supported by rustls' ring provider
//!   and by x509-parser's verifier).
//! - The intermediate is path-length 0; leaves are `CA:FALSE`, `digitalSignature`, EKU server+client auth (mTLS in
//!   both directions, B6), with the identity URI SAN of [`crate::identity`].
//! - Leaves never outlive their issuer and never exceed [`MAX_LEAF_LIFETIME`] (24 h, §5.7).
//!
//! Signing policy (tokens, deny-list, renewals) lives in [`crate::service::Ca`]; this module only knows how to
//! produce well-formed certificates.

use std::time::Duration;

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData, SanType, SerialNumber,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use vn_types::{UnixMillis, WorldId};
use zeroize::Zeroizing;

use crate::clock::{self, TimeRangeError};
use crate::identity::NodeIdentity;
use crate::secrets::{ChildSecrets, SecretsError, fill_random, hex_lower};

/// Longest leaf lifetime: node certificates ≤24 h (contracts §5.7); child certificates are capped the same way and
/// are additionally deny-listed when the child exits (B11).
pub const MAX_LEAF_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Default root lifetime `[INVENTED]` (operator-held, offline).
pub const DEFAULT_ROOT_LIFETIME: Duration = Duration::from_secs(10 * 365 * 24 * 3600);
/// Default intermediate lifetime `[INVENTED]`: renewing it needs the offline root, so it is not hours.
pub const DEFAULT_INTERMEDIATE_LIFETIME: Duration = Duration::from_secs(90 * 24 * 3600);
/// Back-dating of `notBefore` to absorb clock skew between hosts `[INVENTED]`.
pub const DEFAULT_BACKDATE: Duration = Duration::from_secs(60);
/// Largest certificate DER this crate parses (bounded input, ADR-0001 §4 I0).
pub const MAX_CERT_DER: usize = 8 * 1024;
/// Largest CSR DER this crate parses.
pub const MAX_CSR_DER: usize = 4 * 1024;
/// Largest PEM file this crate reads from the secrets directory.
pub const MAX_PEM: usize = 16 * 1024;

/// File names inside `secrets/ca/` (ADR-0001 rev 4 §4 I5).
pub mod files {
    /// The intermediate's private key (0600).
    pub const INTERMEDIATE_KEY: &str = "intermediate.key.pem";
    /// The intermediate certificate.
    pub const INTERMEDIATE_CERT: &str = "intermediate.crt.pem";
    /// The world root certificate (trust anchor; public).
    pub const ROOT_CERT: &str = "root.crt.pem";
}

/// A PKI operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PkiError {
    /// rcgen refused to build or sign.
    #[error("certificate generation: {0}")]
    Rcgen(#[from] rcgen::Error),
    /// A time could not be represented.
    #[error(transparent)]
    Time(#[from] TimeRangeError),
    /// The requested validity is invalid.
    #[error("invalid validity: {0}")]
    Validity(&'static str),
    /// A certificate or key could not be parsed or does not match.
    #[error("invalid certificate or key: {0}")]
    Invalid(&'static str),
    /// The identity belongs to another world (B9).
    #[error("identity world {got} is not this CA's world {want}")]
    WrongWorld {
        /// This CA's world.
        want: WorldId,
        /// The identity's world.
        got: WorldId,
    },
    /// Secrets directory error.
    #[error(transparent)]
    Secrets(#[from] SecretsError),
}

/// A certificate serial number: 16 random bytes, positive and non-zero (RFC 5280 §4.1.2.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Serial(pub [u8; 16]);

impl Serial {
    /// A fresh random serial.
    pub fn random() -> Self {
        let mut b = [0u8; 16];
        fill_random(&mut b);
        if let Some(first) = b.first_mut() {
            // Positive (top bit clear) and non-zero with a fixed-length DER encoding.
            *first = (*first & 0x7f) | 0x40;
        }
        Self(b)
    }

    /// Lowercase hex.
    pub fn to_hex(&self) -> String {
        hex_lower(&self.0)
    }

    /// From the raw DER integer bytes of a certificate we issued (exactly 16 bytes).
    pub fn from_raw(raw: &[u8]) -> Option<Self> {
        <[u8; 16]>::try_from(raw).ok().map(Self)
    }
}

impl core::fmt::Debug for Serial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Serial({})", self.to_hex())
    }
}

/// A leaf certificate issued by the intermediate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCertificate {
    /// The identity in the certificate.
    pub identity: NodeIdentity,
    /// Serial number.
    pub serial: Serial,
    /// `notBefore` (whole seconds).
    pub not_before: UnixMillis,
    /// `notAfter` (whole seconds).
    pub not_after: UnixMillis,
    /// Leaf DER.
    pub der: Vec<u8>,
    /// Issuer chain (intermediate DER), leaf-first order after `der`.
    pub chain: Vec<Vec<u8>>,
}

impl IssuedCertificate {
    /// The leaf as PEM.
    pub fn pem(&self) -> String {
        der_to_pem(&self.der)
    }
}

fn world_dn(world: WorldId, cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::OrganizationName,
        format!("ViNetwork world {:016x}", world.get()),
    );
    dn.push(DnType::CommonName, cn.to_owned());
    dn
}

fn ca_params(
    world: WorldId,
    cn: &str,
    not_before: UnixMillis,
    not_after: UnixMillis,
    path_len: u8,
) -> Result<CertificateParams, PkiError> {
    let mut p = CertificateParams::default();
    p.distinguished_name = world_dn(world, cn);
    p.not_before = clock::to_offset(not_before)?;
    p.not_after = clock::to_offset(not_after)?;
    p.serial_number = Some(SerialNumber::from_slice(&Serial::random().0));
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.use_authority_key_identifier_extension = path_len == 0;
    Ok(p)
}

fn add(t: UnixMillis, d: Duration) -> UnixMillis {
    t.saturating_add(d)
}

/// The offline world root (generated by `vn world init`).
pub struct RootCa {
    world: WorldId,
    issuer: Issuer<'static, KeyPair>,
    der: Vec<u8>,
    not_after: UnixMillis,
}

impl core::fmt::Debug for RootCa {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RootCa")
            .field("world", &self.world)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl RootCa {
    /// Generates a fresh root for `world`.
    pub fn generate(world: WorldId, now: UnixMillis, lifetime: Duration) -> Result<Self, PkiError> {
        let not_before = clock::truncate_secs(clock::saturating_sub(now, DEFAULT_BACKDATE));
        let not_after = clock::truncate_secs(add(now, lifetime));
        let key = KeyPair::generate_for(&PKCS_ED25519)?;
        let params = ca_params(world, "ViNetwork world root CA", not_before, not_after, 1)?;
        let cert = params.self_signed(&key)?;
        let der = cert.der().to_vec();
        tracing::info!(world = %world, "generated world root CA");
        Ok(Self {
            world,
            issuer: Issuer::new(params, key),
            der,
            not_after,
        })
    }

    /// Loads a root from PEM (the operator's offline copy).
    pub fn from_pem(world: WorldId, cert_pem: &str, key_pem: &str) -> Result<Self, PkiError> {
        let (der, not_after) = load_ca_cert(cert_pem)?;
        let key = KeyPair::from_pem(key_pem)?;
        check_key_matches(&der, &key)?;
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(der.as_slice()), key)?;
        Ok(Self {
            world,
            issuer,
            der,
            not_after,
        })
    }

    /// The world.
    pub const fn world(&self) -> WorldId {
        self.world
    }
    /// The root certificate (trust anchor) DER.
    pub fn certificate_der(&self) -> &[u8] {
        &self.der
    }
    /// The root certificate as PEM.
    pub fn certificate_pem(&self) -> String {
        der_to_pem(&self.der)
    }
    /// The root private key as PEM, for the operator's offline storage only.
    pub fn key_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(self.issuer.key().serialize_pem())
    }

    /// Issues the `ca` child's intermediate; it never outlives the root.
    pub fn issue_intermediate(
        &self,
        now: UnixMillis,
        lifetime: Duration,
    ) -> Result<IntermediateCa, PkiError> {
        let not_before = clock::truncate_secs(clock::saturating_sub(now, DEFAULT_BACKDATE));
        let not_after = clock::truncate_secs(add(now, lifetime)).min(self.not_after);
        if not_after <= now {
            return Err(PkiError::Validity(
                "root expires before the intermediate would start",
            ));
        }
        let key = KeyPair::generate_for(&PKCS_ED25519)?;
        let params = ca_params(self.world, "ViNetwork world ca", not_before, not_after, 0)?;
        let cert = params.signed_by(&key, &self.issuer)?;
        let der = cert.der().to_vec();
        tracing::info!(world = %self.world, not_after = not_after.get(), "issued ca intermediate");
        Ok(IntermediateCa {
            world: self.world,
            issuer: Issuer::new(params, key),
            der,
            root_der: self.der.clone(),
            not_after,
        })
    }
}

/// The intermediate held by the `ca` core child.
pub struct IntermediateCa {
    world: WorldId,
    issuer: Issuer<'static, KeyPair>,
    der: Vec<u8>,
    root_der: Vec<u8>,
    not_after: UnixMillis,
}

impl core::fmt::Debug for IntermediateCa {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntermediateCa")
            .field("world", &self.world)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl IntermediateCa {
    /// The world.
    pub const fn world(&self) -> WorldId {
        self.world
    }
    /// The intermediate certificate DER.
    pub fn certificate_der(&self) -> &[u8] {
        &self.der
    }
    /// The root certificate DER (trust anchor).
    pub fn root_der(&self) -> &[u8] {
        &self.root_der
    }
    /// `notAfter` of the intermediate.
    pub const fn not_after(&self) -> UnixMillis {
        self.not_after
    }

    /// Writes key (0600), certificate and root into `secrets/ca/`.
    pub fn save(&self, dir: &ChildSecrets) -> Result<(), PkiError> {
        let key = Zeroizing::new(self.issuer.key().serialize_pem());
        dir.write(files::INTERMEDIATE_KEY, key.as_bytes())?;
        dir.write(files::INTERMEDIATE_CERT, der_to_pem(&self.der).as_bytes())?;
        dir.write(files::ROOT_CERT, der_to_pem(&self.root_der).as_bytes())?;
        Ok(())
    }

    /// Loads the intermediate from `secrets/ca/`.
    pub fn load(world: WorldId, dir: &ChildSecrets) -> Result<Self, PkiError> {
        let key_pem = dir.read(files::INTERMEDIATE_KEY, MAX_PEM)?;
        let cert_pem = dir.read(files::INTERMEDIATE_CERT, MAX_PEM)?;
        let root_pem = dir.read(files::ROOT_CERT, MAX_PEM)?;
        let key_pem = core::str::from_utf8(&key_pem).map_err(|_| PkiError::Invalid("key PEM"))?;
        let cert_pem =
            core::str::from_utf8(&cert_pem).map_err(|_| PkiError::Invalid("certificate PEM"))?;
        let root_pem =
            core::str::from_utf8(&root_pem).map_err(|_| PkiError::Invalid("root PEM"))?;
        let (der, not_after) = load_ca_cert(cert_pem)?;
        let (root_der, _) = load_ca_cert(root_pem)?;
        let key = KeyPair::from_pem(key_pem)?;
        check_key_matches(&der, &key)?;
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(der.as_slice()), key)?;
        Ok(Self {
            world,
            issuer,
            der,
            root_der,
            not_after,
        })
    }

    /// Signs a leaf for `identity` over `subject_key`. Policy (who may get which identity) is the caller's job.
    pub(crate) fn issue_leaf(
        &self,
        identity: &NodeIdentity,
        subject_key: &impl PublicKeyData,
        now: UnixMillis,
        lifetime: Duration,
        backdate: Duration,
    ) -> Result<IssuedCertificate, PkiError> {
        if identity.world() != self.world {
            return Err(PkiError::WrongWorld {
                want: self.world,
                got: identity.world(),
            });
        }
        if lifetime.is_zero() || lifetime > MAX_LEAF_LIFETIME {
            return Err(PkiError::Validity("leaf lifetime must be in (0, 24 h]"));
        }
        let not_before = clock::truncate_secs(clock::saturating_sub(now, backdate));
        let not_after = clock::truncate_secs(add(now, lifetime)).min(self.not_after);
        if not_after <= now {
            return Err(PkiError::Validity(
                "intermediate expired; renew it from the offline root",
            ));
        }
        let serial = Serial::random();
        let mut p = CertificateParams::default();
        // The kind rides in the common name (`vn <kind> <node>`); the bus identity is the URI SAN.
        p.distinguished_name = world_dn(self.world, &identity.common_name());
        p.not_before = clock::to_offset(not_before)?;
        p.not_after = clock::to_offset(not_after)?;
        p.serial_number = Some(SerialNumber::from_slice(&serial.0));
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let uri = Ia5String::try_from(identity.to_uri())
            .map_err(|_| PkiError::Invalid("identity URI is not IA5"))?;
        p.subject_alt_names = vec![SanType::URI(uri)];
        p.use_authority_key_identifier_extension = true;
        let cert = p.signed_by(subject_key, &self.issuer)?;
        Ok(IssuedCertificate {
            identity: *identity,
            serial,
            not_before,
            not_after,
            der: cert.der().to_vec(),
            chain: vec![self.der.clone()],
        })
    }
}

/// DER → PEM (`CERTIFICATE`).
pub fn der_to_pem(der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity((der.len().saturating_mul(4) / 3).saturating_add(4));
    for chunk in der.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let idx = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63];
        for (i, v) in idx.iter().enumerate() {
            if i <= chunk.len() {
                let c = B64.get(*v as usize).copied().unwrap_or(b'=');
                b64.push(char::from(c));
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = String::with_capacity(b64.len().saturating_add(80));
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    let bytes = b64.as_bytes();
    for line in bytes.chunks(64) {
        out.push_str(core::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// PEM → DER for one `CERTIFICATE` block, bounded.
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>, PkiError> {
    if pem.len() > MAX_PEM {
        return Err(PkiError::Invalid("PEM too large"));
    }
    let der = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| PkiError::Invalid("certificate PEM"))?;
    if der.len() > MAX_CERT_DER {
        return Err(PkiError::Invalid("certificate too large"));
    }
    Ok(der.to_vec())
}

fn load_ca_cert(pem: &str) -> Result<(Vec<u8>, UnixMillis), PkiError> {
    let der = pem_to_der(pem)?;
    let (rest, x) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| PkiError::Invalid("certificate DER"))?;
    if !rest.is_empty() || !x.is_ca() {
        return Err(PkiError::Invalid("not a CA certificate"));
    }
    let not_after = clock::from_unix_secs(x.validity().not_after.timestamp());
    Ok((der, not_after))
}

fn check_key_matches(cert_der: &[u8], key: &KeyPair) -> Result<(), PkiError> {
    let (_, x) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|_| PkiError::Invalid("certificate DER"))?;
    if x.public_key().subject_public_key.data.as_ref() != key.public_key_raw() {
        return Err(PkiError::Invalid("key does not match certificate"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::CertKind;
    use vn_types::{NodeId, Role, RoleSet};

    const NOW: UnixMillis = UnixMillis::new(1_764_400_000_000);

    #[test]
    fn root_intermediate_leaf_shapes() {
        let world = WorldId::new(7);
        let root = RootCa::generate(world, NOW, DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(NOW, DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let id = NodeIdentity::new(
            world,
            NodeId::new(3),
            RoleSet::single(Role::Auth),
            CertKind::Child,
        )
        .unwrap();
        let leaf = inter
            .issue_leaf(&id, &leaf_key, NOW, MAX_LEAF_LIFETIME, DEFAULT_BACKDATE)
            .unwrap();
        let (_, x) = x509_parser::parse_x509_certificate(&leaf.der).unwrap();
        assert!(!x.is_ca());
        assert_eq!(Serial::from_raw(x.raw_serial()), Some(leaf.serial));
        let lifetime = x.validity().not_after.timestamp() - x.validity().not_before.timestamp();
        assert_eq!(lifetime, 24 * 3600 + 60);
        let (_, ix) = x509_parser::parse_x509_certificate(inter.certificate_der()).unwrap();
        assert!(ix.is_ca());
        assert_eq!(
            ix.basic_constraints()
                .unwrap()
                .unwrap()
                .value
                .path_len_constraint,
            Some(0)
        );
        x.verify_signature(Some(ix.public_key())).unwrap();
        // PEM round trip.
        assert_eq!(pem_to_der(&leaf.pem()).unwrap(), leaf.der);
    }

    #[test]
    fn leaf_policy_limits() {
        let world = WorldId::new(7);
        let root = RootCa::generate(world, NOW, DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(NOW, DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let id = NodeIdentity::new(
            world,
            NodeId::new(3),
            RoleSet::single(Role::Auth),
            CertKind::Node,
        )
        .unwrap();
        assert!(matches!(
            inter.issue_leaf(
                &id,
                &key,
                NOW,
                MAX_LEAF_LIFETIME + Duration::from_secs(1),
                DEFAULT_BACKDATE
            ),
            Err(PkiError::Validity(_))
        ));
        let other = NodeIdentity::new(
            WorldId::new(8),
            NodeId::new(3),
            RoleSet::single(Role::Auth),
            CertKind::Node,
        )
        .unwrap();
        assert!(matches!(
            inter.issue_leaf(&other, &key, NOW, MAX_LEAF_LIFETIME, DEFAULT_BACKDATE),
            Err(PkiError::WrongWorld { .. })
        ));
        // A leaf never outlives the intermediate.
        let short = root
            .issue_intermediate(NOW, Duration::from_secs(3600))
            .unwrap();
        let leaf = short
            .issue_leaf(&id, &key, NOW, MAX_LEAF_LIFETIME, DEFAULT_BACKDATE)
            .unwrap();
        assert_eq!(leaf.not_after, short.not_after());
    }

    #[cfg(unix)]
    #[test]
    fn save_and_load_round_trip() {
        use crate::secrets::{Enforcement, SecretsDir, test_util::ScratchDir};
        let scratch = ScratchDir::new("pki");
        let secrets =
            SecretsDir::open_or_create(scratch.0.join("secrets"), Enforcement::Strict).unwrap();
        let dir = secrets.child(crate::secrets::CHILD_CA).unwrap();
        let world = WorldId::new(9);
        let root = RootCa::generate(world, NOW, DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(NOW, DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        inter.save(&dir).unwrap();
        let loaded = IntermediateCa::load(world, &dir).unwrap();
        assert_eq!(loaded.certificate_der(), inter.certificate_der());
        assert_eq!(loaded.root_der(), root.certificate_der());
        // The reloaded issuer signs leaves that chain to the same intermediate.
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let id = NodeIdentity::new(
            world,
            NodeId::new(1),
            RoleSet::single(Role::Store),
            CertKind::Node,
        )
        .unwrap();
        let leaf = loaded
            .issue_leaf(&id, &key, NOW, MAX_LEAF_LIFETIME, DEFAULT_BACKDATE)
            .unwrap();
        let (_, x) = x509_parser::parse_x509_certificate(&leaf.der).unwrap();
        let (_, ix) = x509_parser::parse_x509_certificate(inter.certificate_der()).unwrap();
        x.verify_signature(Some(ix.public_key())).unwrap();
        // Root reload from the operator's PEM copy.
        let r2 = RootCa::from_pem(world, &root.certificate_pem(), &root.key_pem()).unwrap();
        assert_eq!(r2.certificate_der(), root.certificate_der());
        // A mismatched key is refused.
        let other = RootCa::generate(world, NOW, DEFAULT_ROOT_LIFETIME).unwrap();
        assert!(RootCa::from_pem(world, &root.certificate_pem(), &other.key_pem()).is_err());
    }
}
