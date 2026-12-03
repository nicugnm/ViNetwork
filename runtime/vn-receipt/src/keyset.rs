// SPDX-License-Identifier: MIT OR Apache-2.0
//! The receipt key set (contracts P6: "the key set `auth` signs under a per-world attestation root that owners pin
//! (keys rotate daily; the set is re-fetched ≤60 s)"; §3.1: each gateway has its own receipt key).
//!
//! There is **one** signed form: the bus message [`vn_bus::msg::ReceiptKeySet`] (type 0x2105, `auth` → gateways,
//! cell workers, services, plugin host), signed by the attestation root over
//! [`ReceiptKeySet::signing_input`]. Owner backends fetch the same bytes (the message's vn-types encoding) over
//! HTTPS, so one verifier serves every audience. The set names no world: the attestation root is per world, so a set
//! of another world never verifies against this world's pinned root. Versions only grow: a verifier refuses a set
//! that is not newer than the one it holds (no rollback to a set that still lists a revoked gateway).
//!
//! **Freshness** (contracts revision 4.4 P6 "Key-set freshness"): `version` is the set's signing instant in UTC ms,
//! strictly above every version signed before (`auth`: `max(prev + 1, wall ms)`, persisted), and `auth` re-signs at
//! least every 60 s and at once on announce, expiry or revocation. A verifier refuses at install a set not newer than
//! the installed one or older than its maximum age (10 min by default, [`KeySet::check_fresh`]) and refuses receipts
//! (`P6.keyset_stale`) while the installed set is that old, so a verifier cut off from `auth` (or fed an old set
//! after a restart) stops accepting keys `auth` has since revoked.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use vn_bus::msg::{ReceiptKey, ReceiptKeySet, Signature as BusSignature};
use vn_types::{BoundedVec, NodeId, UnixMillis};

/// Largest number of gateway keys in one set (the bus bound of `ReceiptKeySet.keys`).
pub const MAX_KEYS: usize = 1024;
/// Largest encoded set (the bus bound of `ReceiptKeySet`).
pub const MAX_ENCODED: usize = 1024 * 64 + 128;

/// One gateway's receipt verification key and its validity window (UTC milliseconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayKey {
    /// The gateway node that holds the private key.
    pub gateway: NodeId,
    /// Ed25519 public key.
    pub key: [u8; 32],
    /// First instant the key may sign.
    pub not_before_ms: u64,
    /// Last instant the key may sign.
    pub not_after_ms: u64,
}

/// A verified receipt key set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet {
    /// The signing instant in UTC ms, strictly increasing (a newer set replaces an older one, never the reverse).
    pub version: u64,
    /// Keys.
    pub keys: Vec<GatewayKey>,
}

/// Why a key set was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeySetError {
    /// Malformed bytes.
    #[error("malformed receipt key set")]
    Malformed,
    /// Too many keys.
    #[error("receipt key set above {MAX_KEYS} keys")]
    TooManyKeys,
    /// The root signature does not verify (also: a set of another world, whose root differs).
    #[error("receipt key set signature does not verify against the pinned attestation root")]
    BadSignature,
    /// Older than (or equal to) the set already installed.
    #[error("receipt key set version {got} is not newer than {held}")]
    Rollback {
        /// Offered version.
        got: u64,
        /// Installed version.
        held: u64,
    },
    /// Signed longer ago than the verifier's maximum key-set age (contracts P6 "Key-set freshness").
    #[error("receipt key set version {version} is older than {max_age_ms} ms at {now_ms}")]
    Stale {
        /// The set's version (its signing instant, UTC ms).
        version: u64,
        /// The verifier's wall clock.
        now_ms: u64,
        /// The maximum age.
        max_age_ms: u64,
    },
}

impl KeySet {
    /// The unsigned bus message of this set.
    fn to_bus(&self) -> Result<ReceiptKeySet, KeySetError> {
        if self.keys.len() > MAX_KEYS {
            return Err(KeySetError::TooManyKeys);
        }
        let keys: Vec<ReceiptKey> = self
            .keys
            .iter()
            .map(|k| ReceiptKey {
                gateway: k.gateway,
                public_key: k.key,
                not_before: UnixMillis::new(k.not_before_ms),
                not_after: UnixMillis::new(k.not_after_ms),
            })
            .collect();
        Ok(ReceiptKeySet {
            version: self.version,
            keys: BoundedVec::new(keys).map_err(|_| KeySetError::TooManyKeys)?,
            sig: BusSignature::ZERO,
        })
    }

    /// Signs the set with the world's attestation root (done by `auth`, which holds the root's signing key or an
    /// operator-delegated key, contracts §5.7). Returns the signed bus message.
    pub fn sign_message(&self, root: &SigningKey) -> Result<ReceiptKeySet, KeySetError> {
        let mut msg = self.to_bus()?;
        let input = msg.signing_input().map_err(|_| KeySetError::TooManyKeys)?;
        msg.sig = BusSignature(root.sign(&input).to_bytes());
        Ok(msg)
    }

    /// [`KeySet::sign_message`], encoded (the bytes owner backends fetch).
    pub fn sign(&self, root: &SigningKey) -> Result<Vec<u8>, KeySetError> {
        let msg = self.sign_message(root)?;
        vn_types::codec::encode_to_vec(&msg, MAX_ENCODED).map_err(|_| KeySetError::TooManyKeys)
    }

    /// Verifies a signed bus message against the pinned root public key.
    pub fn verify_message(msg: &ReceiptKeySet, root: &[u8; 32]) -> Result<Self, KeySetError> {
        let vk = VerifyingKey::from_bytes(root).map_err(|_| KeySetError::BadSignature)?;
        let input = msg.signing_input().map_err(|_| KeySetError::Malformed)?;
        vk.verify_strict(&input, &Signature::from_bytes(&msg.sig.0))
            .map_err(|_| KeySetError::BadSignature)?;
        Ok(Self {
            version: msg.version,
            keys: msg
                .keys
                .iter()
                .map(|k| GatewayKey {
                    gateway: k.gateway,
                    key: k.public_key,
                    not_before_ms: k.not_before.get(),
                    not_after_ms: k.not_after.get(),
                })
                .collect(),
        })
    }

    /// Decodes and verifies encoded set bytes (never panics; bounded by [`MAX_ENCODED`]).
    pub fn verify(signed: &[u8], root: &[u8; 32]) -> Result<Self, KeySetError> {
        if signed.len() > MAX_ENCODED {
            return Err(KeySetError::TooManyKeys);
        }
        let msg: ReceiptKeySet =
            vn_types::codec::decode_exact(signed).map_err(|_| KeySetError::Malformed)?;
        Self::verify_message(&msg, root)
    }

    /// Refuses a set signed more than `max_age_ms` (+ `skew_ms`) before `now_ms` (its `version` is its signing instant,
    /// UTC ms). A version ahead of the clock is not stale.
    pub fn check_fresh(
        &self,
        now_ms: u64,
        max_age_ms: u64,
        skew_ms: u64,
    ) -> Result<(), KeySetError> {
        if now_ms
            > self
                .version
                .saturating_add(max_age_ms)
                .saturating_add(skew_ms)
        {
            return Err(KeySetError::Stale {
                version: self.version,
                now_ms,
                max_age_ms,
            });
        }
        Ok(())
    }

    /// The keys of `gateway` valid at `now_ms` within `skew_ms` (a key stays usable for verification for
    /// `grace_ms` after its last signing instant, so receipts signed just before a rotation still verify).
    pub fn keys_for(
        &self,
        gateway: NodeId,
        now_ms: u64,
        skew_ms: u64,
        grace_ms: u64,
    ) -> impl Iterator<Item = &GatewayKey> {
        self.keys.iter().filter(move |k| {
            k.gateway == gateway
                && now_ms >= k.not_before_ms.saturating_sub(skew_ms)
                && now_ms
                    <= k.not_after_ms
                        .saturating_add(grace_ms)
                        .saturating_add(skew_ms)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(version: u64) -> KeySet {
        KeySet {
            version,
            keys: vec![GatewayKey {
                gateway: NodeId::new(3),
                key: SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes(),
                not_before_ms: 1_000,
                not_after_ms: 2_000,
            }],
        }
    }

    #[test]
    fn signed_sets_verify_and_tampering_fails() {
        let root = SigningKey::from_bytes(&[1; 32]);
        let pinned = root.verifying_key().to_bytes();
        let signed = set(4).sign(&root).unwrap();
        assert_eq!(KeySet::verify(&signed, &pinned).unwrap(), set(4));
        let other = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        assert_eq!(
            KeySet::verify(&signed, &other),
            Err(KeySetError::BadSignature)
        );
        for i in 0..signed.len() {
            let mut t = signed.clone();
            t[i] ^= 1;
            assert!(KeySet::verify(&t, &pinned).is_err(), "byte {i}");
        }
        assert!(KeySet::verify(&signed[..10], &pinned).is_err());
        // The bus message auth sends is the same signed object.
        let msg = set(4).sign_message(&root).unwrap();
        assert_eq!(KeySet::verify_message(&msg, &pinned).unwrap(), set(4));
    }

    #[test]
    fn validity_window_with_skew_and_grace() {
        let s = set(1);
        let g = NodeId::new(3);
        assert_eq!(s.keys_for(g, 500, 100, 0).count(), 0);
        assert_eq!(s.keys_for(g, 950, 100, 0).count(), 1);
        assert_eq!(s.keys_for(g, 2_050, 100, 0).count(), 1);
        assert_eq!(s.keys_for(g, 2_150, 100, 0).count(), 0);
        assert_eq!(s.keys_for(g, 2_150, 100, 30_000).count(), 1);
        assert_eq!(s.keys_for(NodeId::new(4), 1_500, 100, 0).count(), 0);
    }

    proptest::proptest! {
        #[test]
        fn verify_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
            let _ = KeySet::verify(&bytes, &[7; 32]);
        }
    }
}
