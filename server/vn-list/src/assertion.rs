// SPDX-License-Identifier: MIT OR Apache-2.0
//! Central identity assertion format pinned per world (contracts T2, ADR-0007 §Options; M5).
//!
//! Any identity issuer can mint Ed25519-signed assertions; worlds pin trusted issuer verifying keys
//! in config (never depending on a single project-run identity service per contracts §5.16).

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use vn_types::WorldId;

use crate::descriptor::encode_frame;

/// Maximum assertion lifetime (10 minutes `[INVENTED]`).
pub const MAX_ASSERTION_TTL_S: u64 = 600;
/// Maximum replay-nonce table size.
pub const MAX_CONSUMED_NONCES: usize = 65_536;

/// Signed central identity assertion presented at `/join` (contracts T2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityAssertion {
    /// Issuer identifier (pinned in world config).
    pub issuer: String,
    /// Subject identifier (pseudonymous account id at `issuer`).
    pub subject: String,
    /// Target world bound into the signature (prevents cross-world replay).
    pub world_id: WorldId,
    /// Single-use nonce bound to the join challenge.
    pub nonce: String,
    /// Issuance timestamp (Unix seconds).
    pub issued_at_s: u64,
    /// Expiry timestamp (Unix seconds).
    pub expires_at_s: u64,
    /// 64-byte Ed25519 signature by the pinned issuer key.
    pub signature: Vec<u8>,
}

/// Errors from verifying an [`IdentityAssertion`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AssertionError {
    /// Issuer is not pinned by this world.
    #[error("untrusted assertion issuer")]
    UntrustedIssuer,
    /// Assertion bound to a different `WorldId`.
    #[error("assertion world_id mismatch")]
    WorldMismatch,
    /// Assertion expired or TTL exceeds maximum.
    #[error("assertion expired or invalid validity window")]
    Expired,
    /// Nonce already consumed (replay).
    #[error("assertion nonce already used")]
    ReplayedNonce,
    /// Signature malformed or invalid.
    #[error("assertion signature invalid")]
    BadSignature,
}

/// Canonical signing payload for an [`IdentityAssertion`].
pub fn assertion_signing_bytes(a: &IdentityAssertion) -> Vec<u8> {
    let world_be = a.world_id.get().to_be_bytes();
    let issued_be = a.issued_at_s.to_be_bytes();
    let exp_be = a.expires_at_s.to_be_bytes();
    encode_frame(
        b"vn-id-assertion/1",
        &[
            a.issuer.as_bytes(),
            a.subject.as_bytes(),
            &world_be,
            a.nonce.as_bytes(),
            &issued_be,
            &exp_be,
        ],
    )
}

/// Signs an [`IdentityAssertion`] using `issuer_sk`.
pub fn sign_assertion(
    issuer: impl Into<String>,
    subject: impl Into<String>,
    world_id: WorldId,
    nonce: impl Into<String>,
    issued_at_s: u64,
    expires_at_s: u64,
    issuer_sk: &SigningKey,
) -> IdentityAssertion {
    let mut a = IdentityAssertion {
        issuer: issuer.into(),
        subject: subject.into(),
        world_id,
        nonce: nonce.into(),
        issued_at_s,
        expires_at_s,
        signature: Vec::new(),
    };
    let msg = assertion_signing_bytes(&a);
    a.signature = issuer_sk.sign(&msg).to_bytes().to_vec();
    a
}

/// Per-world verifier holding pinned issuer keys and single-use nonce replay tracking.
#[derive(Debug, Clone)]
pub struct AssertionVerifier {
    world: WorldId,
    issuers: HashMap<String, VerifyingKey>,
    consumed_nonces: HashSet<(String, String)>,
}

impl AssertionVerifier {
    /// Creates a verifier bound to `world`.
    pub fn new(world: WorldId) -> Self {
        Self {
            world,
            issuers: HashMap::new(),
            consumed_nonces: HashSet::new(),
        }
    }

    /// Pins a trusted issuer Ed25519 verifying key.
    pub fn pin_issuer(&mut self, issuer: impl Into<String>, key: VerifyingKey) {
        self.issuers.insert(issuer.into(), key);
    }

    /// Verifies `assertion` at `now_s`, consuming its nonce to prevent replay.
    pub fn verify(
        &mut self,
        assertion: &IdentityAssertion,
        now_s: u64,
    ) -> Result<String, AssertionError> {
        if assertion.world_id != self.world {
            return Err(AssertionError::WorldMismatch);
        }
        let vk = self
            .issuers
            .get(&assertion.issuer)
            .ok_or(AssertionError::UntrustedIssuer)?;
        if assertion.expires_at_s <= assertion.issued_at_s
            || assertion.expires_at_s.saturating_sub(assertion.issued_at_s) > MAX_ASSERTION_TTL_S
            || now_s >= assertion.expires_at_s
        {
            return Err(AssertionError::Expired);
        }
        let key = (assertion.issuer.clone(), assertion.nonce.clone());
        if assertion.nonce.is_empty() || self.consumed_nonces.contains(&key) {
            return Err(AssertionError::ReplayedNonce);
        }
        let sig_arr: [u8; 64] = assertion
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| AssertionError::BadSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = assertion_signing_bytes(assertion);
        vk.verify(&msg, &sig)
            .map_err(|_| AssertionError::BadSignature)?;

        if self.consumed_nonces.len() >= MAX_CONSUMED_NONCES {
            self.consumed_nonces.clear();
        }
        self.consumed_nonces.insert(key);
        Ok(assertion.subject.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assertion_verifies_world_binding_and_blocks_replay() {
        let sk = SigningKey::from_bytes(&[0x31; 32]);
        let world = WorldId::new(99);
        let mut ver = AssertionVerifier::new(world);
        ver.pin_issuer("community-auth.example", sk.verifying_key());

        let a = sign_assertion(
            "community-auth.example",
            "user-42",
            world,
            "chal-1",
            1_000,
            1_300,
            &sk,
        );
        assert_eq!(ver.verify(&a, 1_100), Ok("user-42".into()));
        // Replay rejected.
        assert_eq!(ver.verify(&a, 1_101), Err(AssertionError::ReplayedNonce));

        // Cross-world replay rejected.
        let other = sign_assertion(
            "community-auth.example",
            "user-42",
            WorldId::new(100),
            "chal-2",
            1_000,
            1_300,
            &sk,
        );
        assert_eq!(
            ver.verify(&other, 1_100),
            Err(AssertionError::WorldMismatch)
        );
    }
}
