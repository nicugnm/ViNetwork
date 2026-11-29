// SPDX-License-Identifier: MIT OR Apache-2.0
//! The enrolling side: a node or child generates its own Ed25519 key and sends only a CSR (proof of possession)
//! together with its single-use enrollment token (contracts B11; ADR-0001 rev 4 §4 I5: "a certificate issued per
//! spawn through the enrollment path (token on an inherited descriptor)").
//!
//! The private key never leaves the process that generated it; the CA ignores everything in the CSR except the
//! public key, so a CSR cannot ask for roles, names or extensions.

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519};
use zeroize::Zeroizing;

use crate::authority::PkiError;

/// A node's or child's own key pair.
pub struct NodeKey {
    key: KeyPair,
}

impl core::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeKey").finish_non_exhaustive()
    }
}

impl NodeKey {
    /// Generates a fresh Ed25519 key.
    pub fn generate() -> Result<Self, PkiError> {
        Ok(Self {
            key: KeyPair::generate_for(&PKCS_ED25519)?,
        })
    }

    /// Loads a key from PKCS#8 PEM.
    pub fn from_pem(pem: &str) -> Result<Self, PkiError> {
        let key = KeyPair::from_pem(pem)?;
        if !key.is_compatible(&PKCS_ED25519) {
            return Err(PkiError::Invalid("node keys are Ed25519"));
        }
        Ok(Self { key })
    }

    /// The PKCS#8 PEM (for the child's own memory or its `secrets/<child>/`; never argv or environment).
    pub fn private_key_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(self.key.serialize_pem())
    }

    /// The raw 32-byte Ed25519 public key.
    pub fn public_key_raw(&self) -> &[u8] {
        self.key.public_key_raw()
    }

    /// A PKCS#10 CSR (DER) carrying only the public key and a neutral subject.
    pub fn csr_der(&self) -> Result<Vec<u8>, PkiError> {
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "vn-enroll");
        p.distinguished_name = dn;
        Ok(p.serialize_request(&self.key)?.der().to_vec())
    }

    /// The 32-byte Ed25519 seed (the key signs the node's Offers, A3; the caller keeps it zeroized).
    pub fn ed25519_seed(&self) -> Result<Zeroizing<[u8; 32]>, PkiError> {
        let der = Zeroizing::new(self.key.serialize_der());
        vn_bus::ed25519_seed_from_pkcs8(&der)
            .map(Zeroizing::new)
            .map_err(|_| PkiError::Invalid("node key is not an Ed25519 PKCS#8 key"))
    }

    /// The underlying rcgen key (for TLS configuration by the bus).
    pub fn key_pair(&self) -> &KeyPair {
        &self.key
    }
}
