// SPDX-License-Identifier: MIT OR Apache-2.0
//! Clean-room TUF (The Update Framework) metadata & artifact verification chain (contracts §5.19; M5).
//!
//! Enforces:
//! - Threshold Ed25519 signatures with distinct key deduplication (`verify_threshold`).
//! - Root key rotation (`update_root`: signed by BOTH old root threshold AND new root threshold, `version == prev + 1`).
//! - Freeze attack defense (strict `expires_at_s > now_s` on every role).
//! - Rollback defense (strictly non-decreasing versions on timestamp, snapshot, and targets).
//! - Mix-and-match defense (timestamp pins snapshot SHA-256+version; snapshot pins targets SHA-256+version;
//!   targets pins exact artifact length + SHA-256).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hex-encoded SHA-256 key identifier of an Ed25519 verifying key.
pub type KeyId = String;

/// Computes the deterministic [`KeyId`] (hex SHA-256) of a 32-byte Ed25519 verifying key.
pub fn key_id_of(pubkey: &[u8; 32]) -> KeyId {
    hex_encode(&Sha256::digest(pubkey))
}

fn hex_encode(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        for n in [b >> 4, b & 0x0F] {
            if let Some(&c) = H.get(usize::from(n)) {
                s.push(char::from(c));
            }
        }
    }
    s
}

/// One detached Ed25519 signature over a TUF metadata payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetaSignature {
    /// Key identifier matching `RootMeta::keys`.
    pub key_id: KeyId,
    /// 64-byte Ed25519 signature bytes.
    pub sig: Vec<u8>,
}

/// Signed envelope wrapping canonical JSON metadata bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMeta {
    /// Canonical JSON bytes of the signed metadata role.
    pub payload_json: Vec<u8>,
    /// Detached threshold signatures.
    pub signatures: Vec<MetaSignature>,
}

/// Authorized key set and minimum signature threshold for a TUF role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleKeys {
    /// Minimum distinct valid signatures required (`>= 1`).
    pub threshold: usize,
    /// Authorized key ids.
    pub key_ids: Vec<KeyId>,
}

/// TUF `root.json` metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootMeta {
    /// Monotonic root version (`>= 1`).
    pub version: u64,
    /// Expiry timestamp (Unix seconds).
    pub expires_at_s: u64,
    /// Map of `KeyId -> 32-byte Ed25519 verifying key`.
    pub keys: BTreeMap<KeyId, [u8; 32]>,
    /// Root role threshold & keys.
    pub root: RoleKeys,
    /// Timestamp role threshold & keys.
    pub timestamp: RoleKeys,
    /// Snapshot role threshold & keys.
    pub snapshot: RoleKeys,
    /// Targets role threshold & keys.
    pub targets: RoleKeys,
}

/// TUF `timestamp.json` metadata pinning the latest `snapshot.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampMeta {
    /// Monotonic timestamp version.
    pub version: u64,
    /// Expiry timestamp (Unix seconds; short-lived to defeat freeze attacks).
    pub expires_at_s: u64,
    /// Expected `snapshot.json` version.
    pub snapshot_version: u64,
    /// Expected SHA-256 of `snapshot.json`'s `payload_json`.
    pub snapshot_sha256: [u8; 32],
}

/// TUF `snapshot.json` metadata pinning `targets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMeta {
    /// Monotonic snapshot version.
    pub version: u64,
    /// Expiry timestamp (Unix seconds).
    pub expires_at_s: u64,
    /// Expected `targets.json` version.
    pub targets_version: u64,
    /// Expected SHA-256 of `targets.json`'s `payload_json`.
    pub targets_sha256: [u8; 32],
}

/// Verified artifact entry inside `targets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetEntry {
    /// Exact artifact length in bytes.
    pub length: u64,
    /// Expected SHA-256 digest of the artifact bytes.
    pub sha256: [u8; 32],
}

/// TUF `targets.json` metadata listing release artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetsMeta {
    /// Monotonic targets version.
    pub version: u64,
    /// Expiry timestamp (Unix seconds).
    pub expires_at_s: u64,
    /// Map of relative target path -> length + SHA-256.
    pub targets: BTreeMap<String, TargetEntry>,
}

/// Errors returned by [`TufVerifier`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TufError {
    /// Metadata JSON failed to parse.
    #[error("malformed TUF metadata JSON: {0}")]
    MalformedJson(String),
    /// Metadata has expired (freeze attack defense).
    #[error("TUF {role} metadata expired")]
    Expired {
        /// Role name.
        role: &'static str,
    },
    /// Insufficient valid distinct signatures to meet role threshold.
    #[error("TUF {role} threshold not met: got {got}, need {need}")]
    ThresholdNotMet {
        /// Role name.
        role: &'static str,
        /// Valid distinct signatures found.
        got: usize,
        /// Required threshold.
        need: usize,
    },
    /// Version rolled back or skipped on root rotation.
    #[error("TUF {role} version error: got {got}, expected {expected}")]
    VersionError {
        /// Role name.
        role: &'static str,
        /// Observed version.
        got: u64,
        /// Minimum or exact expected version.
        expected: u64,
    },
    /// SHA-256 digest mismatch between parent metadata and child metadata/target.
    #[error("TUF {role} digest mismatch")]
    DigestMismatch {
        /// Role or target name.
        role: &'static str,
    },
    /// Target path not present in `targets.json`.
    #[error("target not found in targets.json: {0}")]
    UnknownTarget(String),
    /// Downloaded artifact length did not match `targets.json`.
    #[error("target length mismatch: got {got}, expected {expected}")]
    LengthMismatch {
        /// Actual byte length.
        got: u64,
        /// Expected byte length.
        expected: u64,
    },
}

/// Signs any serializable TUF role metadata with one or more Ed25519 signing keys.
pub fn sign_meta<T: Serialize>(meta: &T, signers: &[&SigningKey]) -> Result<SignedMeta, TufError> {
    let payload_json =
        serde_json::to_vec(meta).map_err(|e| TufError::MalformedJson(e.to_string()))?;
    let mut signatures = Vec::with_capacity(signers.len());
    for sk in signers {
        let pk = sk.verifying_key().to_bytes();
        let sig = sk.sign(&payload_json).to_bytes().to_vec();
        signatures.push(MetaSignature {
            key_id: key_id_of(&pk),
            sig,
        });
    }
    Ok(SignedMeta {
        payload_json,
        signatures,
    })
}

fn verify_threshold(
    role: &'static str,
    signed: &SignedMeta,
    role_keys: &RoleKeys,
    keyring: &BTreeMap<KeyId, [u8; 32]>,
) -> Result<(), TufError> {
    if role_keys.threshold == 0 {
        return Err(TufError::ThresholdNotMet {
            role,
            got: 0,
            need: 1,
        });
    }
    let allowed: BTreeSet<&str> = role_keys.key_ids.iter().map(String::as_str).collect();
    let mut verified_keys = BTreeSet::new();
    for s in &signed.signatures {
        if !allowed.contains(s.key_id.as_str()) || verified_keys.contains(s.key_id.as_str()) {
            continue;
        }
        let Some(pk_bytes) = keyring.get(&s.key_id) else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_bytes(pk_bytes) else {
            continue;
        };
        let Ok(sig_arr) = <[u8; 64]>::try_from(s.sig.as_slice()) else {
            continue;
        };
        if vk
            .verify(&signed.payload_json, &Signature::from_bytes(&sig_arr))
            .is_ok()
        {
            verified_keys.insert(s.key_id.as_str());
        }
    }
    if verified_keys.len() < role_keys.threshold {
        return Err(TufError::ThresholdNotMet {
            role,
            got: verified_keys.len(),
            need: role_keys.threshold,
        });
    }
    Ok(())
}

/// Stateful TUF client verifier holding trusted root and anti-rollback high-water marks.
#[derive(Debug, Clone)]
pub struct TufVerifier {
    root: RootMeta,
    min_timestamp_version: u64,
    min_snapshot_version: u64,
    min_targets_version: u64,
}

impl TufVerifier {
    /// Initializes a verifier from a pinned, embedded `root.json` (must be self-signed to threshold).
    pub fn from_pinned_root(signed_root: &SignedMeta, now_s: u64) -> Result<Self, TufError> {
        let root: RootMeta = serde_json::from_slice(&signed_root.payload_json)
            .map_err(|e| TufError::MalformedJson(e.to_string()))?;
        verify_threshold("root", signed_root, &root.root, &root.keys)?;
        if now_s >= root.expires_at_s {
            return Err(TufError::Expired { role: "root" });
        }
        Ok(Self {
            root,
            min_timestamp_version: 0,
            min_snapshot_version: 0,
            min_targets_version: 0,
        })
    }

    /// Current trusted root metadata.
    pub const fn root(&self) -> &RootMeta {
        &self.root
    }

    /// Rotates `root.json` by exactly +1 version, verifying signatures under BOTH the previous root threshold
    /// AND the new root threshold.
    pub fn update_root(&mut self, next_signed: &SignedMeta, now_s: u64) -> Result<(), TufError> {
        let next: RootMeta = serde_json::from_slice(&next_signed.payload_json)
            .map_err(|e| TufError::MalformedJson(e.to_string()))?;
        let expected_ver = self.root.version.saturating_add(1);
        if next.version != expected_ver {
            return Err(TufError::VersionError {
                role: "root",
                got: next.version,
                expected: expected_ver,
            });
        }
        verify_threshold("root(old)", next_signed, &self.root.root, &self.root.keys)?;
        verify_threshold("root(new)", next_signed, &next.root, &next.keys)?;
        if now_s >= next.expires_at_s {
            return Err(TufError::Expired { role: "root" });
        }
        self.root = next;
        Ok(())
    }

    /// Verifies `timestamp -> snapshot -> targets` against the current trusted root and advances anti-rollback floors.
    pub fn verify_metadata_chain(
        &mut self,
        signed_timestamp: &SignedMeta,
        signed_snapshot: &SignedMeta,
        signed_targets: &SignedMeta,
        now_s: u64,
    ) -> Result<TargetsMeta, TufError> {
        if now_s >= self.root.expires_at_s {
            return Err(TufError::Expired { role: "root" });
        }

        // 1. Timestamp
        verify_threshold(
            "timestamp",
            signed_timestamp,
            &self.root.timestamp,
            &self.root.keys,
        )?;
        let ts: TimestampMeta = serde_json::from_slice(&signed_timestamp.payload_json)
            .map_err(|e| TufError::MalformedJson(e.to_string()))?;
        if now_s >= ts.expires_at_s {
            return Err(TufError::Expired { role: "timestamp" });
        }
        if ts.version < self.min_timestamp_version {
            return Err(TufError::VersionError {
                role: "timestamp",
                got: ts.version,
                expected: self.min_timestamp_version,
            });
        }

        // 2. Snapshot (digest + version pinned by timestamp)
        let snap_hash: [u8; 32] = Sha256::digest(&signed_snapshot.payload_json).into();
        if snap_hash != ts.snapshot_sha256 {
            return Err(TufError::DigestMismatch { role: "snapshot" });
        }
        verify_threshold(
            "snapshot",
            signed_snapshot,
            &self.root.snapshot,
            &self.root.keys,
        )?;
        let snap: SnapshotMeta = serde_json::from_slice(&signed_snapshot.payload_json)
            .map_err(|e| TufError::MalformedJson(e.to_string()))?;
        if now_s >= snap.expires_at_s {
            return Err(TufError::Expired { role: "snapshot" });
        }
        if snap.version != ts.snapshot_version || snap.version < self.min_snapshot_version {
            return Err(TufError::VersionError {
                role: "snapshot",
                got: snap.version,
                expected: ts.snapshot_version.max(self.min_snapshot_version),
            });
        }

        // 3. Targets (digest + version pinned by snapshot)
        let tgt_hash: [u8; 32] = Sha256::digest(&signed_targets.payload_json).into();
        if tgt_hash != snap.targets_sha256 {
            return Err(TufError::DigestMismatch { role: "targets" });
        }
        verify_threshold(
            "targets",
            signed_targets,
            &self.root.targets,
            &self.root.keys,
        )?;
        let targets: TargetsMeta = serde_json::from_slice(&signed_targets.payload_json)
            .map_err(|e| TufError::MalformedJson(e.to_string()))?;
        if now_s >= targets.expires_at_s {
            return Err(TufError::Expired { role: "targets" });
        }
        if targets.version != snap.targets_version || targets.version < self.min_targets_version {
            return Err(TufError::VersionError {
                role: "targets",
                got: targets.version,
                expected: snap.targets_version.max(self.min_targets_version),
            });
        }

        self.min_timestamp_version = ts.version;
        self.min_snapshot_version = snap.version;
        self.min_targets_version = targets.version;
        Ok(targets)
    }

    /// Verifies downloaded artifact `bytes` against its signed entry in `targets`.
    pub fn verify_target_bytes(
        targets: &TargetsMeta,
        target_path: &str,
        bytes: &[u8],
    ) -> Result<[u8; 32], TufError> {
        let entry = targets
            .targets
            .get(target_path)
            .ok_or_else(|| TufError::UnknownTarget(target_path.to_owned()))?;
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if actual_len != entry.length {
            return Err(TufError::LengthMismatch {
                got: actual_len,
                expected: entry.length,
            });
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if digest != entry.sha256 {
            return Err(TufError::DigestMismatch { role: "target" });
        }
        Ok(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tuf_fixture() -> (
        SigningKey,
        SigningKey,
        SigningKey,
        SigningKey,
        SigningKey,
        SignedMeta,
    ) {
        let r1 = SigningKey::from_bytes(&[1; 32]);
        let r2 = SigningKey::from_bytes(&[2; 32]);
        let ts = SigningKey::from_bytes(&[3; 32]);
        let sn = SigningKey::from_bytes(&[4; 32]);
        let tg = SigningKey::from_bytes(&[5; 32]);

        let mut keys = BTreeMap::new();
        for sk in [&r1, &r2, &ts, &sn, &tg] {
            let pk = sk.verifying_key().to_bytes();
            keys.insert(key_id_of(&pk), pk);
        }
        let root = RootMeta {
            version: 1,
            expires_at_s: 10_000,
            keys,
            root: RoleKeys {
                threshold: 2,
                key_ids: vec![
                    key_id_of(&r1.verifying_key().to_bytes()),
                    key_id_of(&r2.verifying_key().to_bytes()),
                ],
            },
            timestamp: RoleKeys {
                threshold: 1,
                key_ids: vec![key_id_of(&ts.verifying_key().to_bytes())],
            },
            snapshot: RoleKeys {
                threshold: 1,
                key_ids: vec![key_id_of(&sn.verifying_key().to_bytes())],
            },
            targets: RoleKeys {
                threshold: 1,
                key_ids: vec![key_id_of(&tg.verifying_key().to_bytes())],
            },
        };
        let signed_root = sign_meta(&root, &[&r1, &r2]).unwrap();
        (r1, r2, ts, sn, tg, signed_root)
    }

    #[test]
    fn tuf_chain_verifies_artifact_and_blocks_rollback_freeze_and_tamper() {
        let (_r1, _r2, ts_sk, sn_sk, tg_sk, signed_root) = build_tuf_fixture();
        let mut verifier = TufVerifier::from_pinned_root(&signed_root, 1_000).unwrap();

        let artifact = b"vn-mock-client-binary-v1";
        let artifact_sha: [u8; 32] = Sha256::digest(artifact).into();
        let mut tmap = BTreeMap::new();
        tmap.insert(
            "bin/vn-mock-client".into(),
            TargetEntry {
                length: artifact.len() as u64,
                sha256: artifact_sha,
            },
        );
        let targets = TargetsMeta {
            version: 2,
            expires_at_s: 5_000,
            targets: tmap,
        };
        let signed_targets = sign_meta(&targets, &[&tg_sk]).unwrap();
        let snap = SnapshotMeta {
            version: 2,
            expires_at_s: 5_000,
            targets_version: 2,
            targets_sha256: Sha256::digest(&signed_targets.payload_json).into(),
        };
        let signed_snap = sign_meta(&snap, &[&sn_sk]).unwrap();
        let ts = TimestampMeta {
            version: 2,
            expires_at_s: 2_000,
            snapshot_version: 2,
            snapshot_sha256: Sha256::digest(&signed_snap.payload_json).into(),
        };
        let signed_ts = sign_meta(&ts, &[&ts_sk]).unwrap();

        let verified = verifier
            .verify_metadata_chain(&signed_ts, &signed_snap, &signed_targets, 1_500)
            .unwrap();
        assert_eq!(
            TufVerifier::verify_target_bytes(&verified, "bin/vn-mock-client", artifact),
            Ok(artifact_sha)
        );

        // Tampered binary fails digest check!
        assert_eq!(
            TufVerifier::verify_target_bytes(
                &verified,
                "bin/vn-mock-client",
                b"vn-mock-client-binary-vX"
            ),
            Err(TufError::DigestMismatch { role: "target" })
        );

        // Expired timestamp fails freeze check!
        assert_eq!(
            verifier.verify_metadata_chain(&signed_ts, &signed_snap, &signed_targets, 2_001),
            Err(TufError::Expired { role: "timestamp" })
        );

        // Rollback to timestamp version 1 fails!
        let old_ts = TimestampMeta {
            version: 1,
            expires_at_s: 3_000,
            snapshot_version: 2,
            snapshot_sha256: Sha256::digest(&signed_snap.payload_json).into(),
        };
        let signed_old_ts = sign_meta(&old_ts, &[&ts_sk]).unwrap();
        assert_eq!(
            verifier.verify_metadata_chain(&signed_old_ts, &signed_snap, &signed_targets, 1_600),
            Err(TufError::VersionError {
                role: "timestamp",
                got: 1,
                expected: 2,
            })
        );
    }
}
