// SPDX-License-Identifier: MIT OR Apache-2.0
//! The CA's seam with the bus (contracts §3.3 B4, B6, B11; ADR-0002 §D9).
//!
//! - [`CaPeerVerifier`] implements `vn_bus::PeerCertVerifier`, the bus's receiver-side certificate hook: after rustls
//!   validated the chain against the world root, every link runs [`crate::verify_peer`] (Ed25519 only, canonical
//!   encoding, `CA:FALSE`, client+server EKU, ≤24 h lifetime, one identity URI of this world, the kind in the common
//!   name, the NodeId deny list, the receiver's role/domain policy) and requires that the identity the CA reads is
//!   the identity the bus parsed. The bus cannot depend on this crate (B2), so `vn-server` plugs the hook in with
//!   `vn_bus::BusTls::with_peer_verifier`.
//! - [`IssuedCredentials`] implements `vn_bus::CredentialSource` for a certificate this CA issued plus the subject's
//!   own key, so a child builds its `BusTls` from what enrollment returned. The same key signs the node's Offers
//!   (A3): [`IssuedCredentials::signing_seed`].

use std::sync::{Arc, PoisonError, RwLock};

use rustls_pki_types::CertificateDer;
use vn_bus::{CredentialSource, NodeCredentials, PeerCertRejected, PeerIdentity, TlsError};
use vn_types::UnixMillis;
use zeroize::Zeroizing;

use crate::authority::{IssuedCertificate, PkiError, der_to_pem};
use crate::node_key::NodeKey;
use crate::revocation::{DenyError, DenyList, DenyListSnapshot};
use crate::verify::{PeerPolicy, TrustBundle, VerifyError, verify_peer};

/// A deny list shared between the process that learns revocations and its bus verifier.
pub type SharedDenyList = Arc<RwLock<DenyList>>;

/// Wall-clock source of the verifier (validity windows).
pub type WallClock = Arc<dyn Fn() -> UnixMillis + Send + Sync>;

fn system_wall() -> UnixMillis {
    UnixMillis::from_system_time(std::time::SystemTime::now()).unwrap_or(UnixMillis::EPOCH)
}

/// The bus certificate hook backed by this world's trust bundle and deny list.
pub struct CaPeerVerifier {
    trust: TrustBundle,
    deny: SharedDenyList,
    policy: PeerPolicy,
    clock: WallClock,
}

impl core::fmt::Debug for CaPeerVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CaPeerVerifier")
            .field("world", &self.trust.world())
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl CaPeerVerifier {
    /// A verifier over `trust` and `deny` with the host wall clock.
    pub fn new(trust: TrustBundle, deny: SharedDenyList, policy: PeerPolicy) -> Self {
        Self::with_clock(trust, deny, policy, Arc::new(system_wall))
    }

    /// A verifier with an explicit clock (tests).
    pub fn with_clock(
        trust: TrustBundle,
        deny: SharedDenyList,
        policy: PeerPolicy,
        clock: WallClock,
    ) -> Self {
        Self {
            trust,
            deny,
            policy,
            clock,
        }
    }

    /// The shared deny list (merge cell-manager snapshots into it, B11).
    pub fn deny_list(&self) -> &SharedDenyList {
        &self.deny
    }

    /// Merges a deny-list snapshot (returns the number of new entries).
    pub fn merge(&self, snapshot: &DenyListSnapshot) -> Result<usize, DenyError> {
        self.deny
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .merge(snapshot)
    }
}

impl vn_bus::PeerCertVerifier for CaPeerVerifier {
    fn verify_peer(
        &self,
        chain: &[CertificateDer<'_>],
        identity: &PeerIdentity,
    ) -> Result<(), PeerCertRejected> {
        let refuse = |reason: String, revoked: bool| PeerCertRejected { reason, revoked };
        let leaf = chain
            .first()
            .ok_or_else(|| refuse("empty certificate chain".to_owned(), false))?;
        let now = (self.clock)();
        let verified = {
            let deny = self.deny.read().unwrap_or_else(PoisonError::into_inner);
            verify_peer(&self.trust, &deny, leaf.as_ref(), now, &self.policy)
        };
        match verified {
            Ok(v) => {
                let ours = v
                    .identity
                    .peer()
                    .map_err(|e| refuse(format!("identity: {e}"), false))?;
                if ours != *identity {
                    return Err(refuse(
                        "the CA and the bus read different identities".to_owned(),
                        false,
                    ));
                }
                Ok(())
            }
            Err(VerifyError::Revoked(n)) => Err(refuse(format!("node {n} is deny-listed"), true)),
            Err(e) => Err(refuse(e.to_string(), false)),
        }
    }
}

/// A certificate this CA issued, its issuer chain, the subject's private key and the world root: everything a child
/// needs to build its bus TLS configuration.
pub struct IssuedCredentials {
    chain_pem: String,
    key_pem: Zeroizing<String>,
    root_der: Vec<u8>,
    seed: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for IssuedCredentials {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IssuedCredentials").finish_non_exhaustive()
    }
}

impl IssuedCredentials {
    /// Credentials from an issued certificate and the key whose CSR it answered.
    pub fn new(cert: &IssuedCertificate, key: &NodeKey, root_der: &[u8]) -> Result<Self, PkiError> {
        let mut chain_pem = der_to_pem(&cert.der);
        for c in &cert.chain {
            chain_pem.push_str(&der_to_pem(c));
        }
        Ok(Self {
            chain_pem,
            key_pem: key.private_key_pem(),
            root_der: root_der.to_vec(),
            seed: key.ed25519_seed()?,
        })
    }

    /// The Ed25519 seed of the certificate key: the node signs its Offers with it (A3), so receivers verify Offers
    /// with the key its certificate carries.
    pub fn signing_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.seed)
    }
}

impl CredentialSource for IssuedCredentials {
    fn node_credentials(&self) -> Result<NodeCredentials, TlsError> {
        NodeCredentials::from_pem(self.chain_pem.as_bytes(), self.key_pem.as_bytes())
    }
    fn trust_anchors(&self) -> Result<Vec<CertificateDer<'static>>, TlsError> {
        Ok(vec![CertificateDer::from(self.root_der.clone())])
    }
}
