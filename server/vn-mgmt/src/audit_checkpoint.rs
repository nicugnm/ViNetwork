// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ed25519-signed periodic audit checkpoints and offline chain verifier (ADR-0007 §D7; M5).
//!
//! Checkpoints bind `(world_id, record_count, head_hash, issued_at_ms)` with the world's management audit signing
//! key so truncation or post-hoc rewriting of the JSONL audit log is cryptographically detectable by external
//! witnesses and `vn admin verify-audit`.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use vn_types::WorldId;

use crate::audit::{AuditRecord, verify_chain};
use crate::rbac::encode_frame;

/// Signed audit-log checkpoint (ADR-0007 §D7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCheckpoint {
    /// World id.
    pub world_id: u64,
    /// Number of audit records committed up to this checkpoint (`next_seq`; 0 = empty log).
    pub record_count: u64,
    /// Hex-encoded SHA-256 chain head at `record_count - 1` (or 64 zeros when `record_count == 0`).
    pub head_hash: String,
    /// Issuance timestamp (UTC ms).
    pub issued_at_ms: u64,
    /// Hex-encoded 32-byte Ed25519 verifying key.
    pub signer_pubkey_hex: String,
    /// Hex-encoded 64-byte Ed25519 signature over [`checkpoint_signing_input`].
    pub signature_hex: String,
}

/// Errors returned while verifying checkpoints or audit logs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuditVerifyError {
    /// Audit JSONL line failed to parse.
    #[error("malformed audit record at line {line}: {reason}")]
    MalformedRecord {
        /// 1-based line number.
        line: usize,
        /// Parse error message.
        reason: String,
    },
    /// SHA-256 hash chain broken at record index `index`.
    #[error("audit hash chain broken at record {index}")]
    ChainBroken {
        /// 0-based index of first invalid record.
        index: usize,
    },
    /// Checkpoint hex field malformed or wrong length.
    #[error("invalid hex encoding in checkpoint field {field}")]
    BadHex {
        /// Field name.
        field: &'static str,
    },
    /// Checkpoint signer key did not match expected verifying key.
    #[error("checkpoint signer key mismatch")]
    SignerMismatch,
    /// Checkpoint Ed25519 signature invalid.
    #[error("checkpoint signature invalid")]
    BadSignature,
    /// Checkpoint world id did not match expected world.
    #[error("checkpoint world id mismatch")]
    WorldMismatch,
    /// Audit log was truncated before the checkpointed `record_count`.
    #[error("audit log truncated: log has {log_len} records, checkpoint requires {expected}")]
    Truncated {
        /// Actual log length.
        log_len: usize,
        /// Checkpointed record count.
        expected: u64,
    },
    /// Hash at the checkpointed sequence does not match the checkpoint's `head_hash`.
    #[error("checkpoint head hash mismatch at record_count {record_count}")]
    HeadMismatch {
        /// Checkpointed record count.
        record_count: u64,
    },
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

fn hex_decode<const N: usize>(s: &str, field: &'static str) -> Result<[u8; N], AuditVerifyError> {
    let bytes = s.as_bytes();
    if bytes.len() != N.saturating_mul(2) {
        return Err(AuditVerifyError::BadHex { field });
    }
    let mut out = [0_u8; N];
    for i in 0..N {
        let hi = bytes
            .get(i.saturating_mul(2))
            .copied()
            .and_then(hex_nibble)
            .ok_or(AuditVerifyError::BadHex { field })?;
        let lo = bytes
            .get(i.saturating_mul(2).saturating_add(1))
            .copied()
            .and_then(hex_nibble)
            .ok_or(AuditVerifyError::BadHex { field })?;
        if let Some(slot) = out.get_mut(i) {
            *slot = (hi << 4) | lo;
        }
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Canonical signing input for an [`AuditCheckpoint`].
pub fn checkpoint_signing_input(
    world_id: u64,
    record_count: u64,
    head_hash: &[u8; 32],
    issued_at_ms: u64,
) -> Vec<u8> {
    encode_frame(
        b"vn-mgmt-audit-checkpoint/1",
        &[
            &world_id.to_be_bytes(),
            &record_count.to_be_bytes(),
            head_hash,
            &issued_at_ms.to_be_bytes(),
        ],
    )
}

/// Signs [`AuditCheckpoint`] values using the world's Ed25519 audit signing key.
pub struct AuditCheckpointSigner {
    world: WorldId,
    signing_key: SigningKey,
}

impl AuditCheckpointSigner {
    /// Creates a signer for `world` from `signing_key`.
    pub const fn new(world: WorldId, signing_key: SigningKey) -> Self {
        Self { world, signing_key }
    }

    /// Public verifying key distributed to witnesses and operators.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Signs a checkpoint covering `(record_count, head_hash)` at `issued_at_ms`.
    pub fn sign(
        &self,
        record_count: u64,
        head_hash: [u8; 32],
        issued_at_ms: u64,
    ) -> AuditCheckpoint {
        let msg =
            checkpoint_signing_input(self.world.get(), record_count, &head_hash, issued_at_ms);
        let sig = self.signing_key.sign(&msg).to_bytes();
        AuditCheckpoint {
            world_id: self.world.get(),
            record_count,
            head_hash: hex_encode(&head_hash),
            issued_at_ms,
            signer_pubkey_hex: hex_encode(&self.signing_key.verifying_key().to_bytes()),
            signature_hex: hex_encode(&sig),
        }
    }
}

/// Verifies a standalone [`AuditCheckpoint`] signature against `expected_signer` (if supplied) and `expected_world`.
pub fn verify_checkpoint(
    cp: &AuditCheckpoint,
    expected_world: Option<WorldId>,
    expected_signer: Option<&VerifyingKey>,
) -> Result<[u8; 32], AuditVerifyError> {
    if let Some(w) = expected_world
        && cp.world_id != w.get()
    {
        return Err(AuditVerifyError::WorldMismatch);
    }
    let pk_bytes: [u8; 32] = hex_decode(&cp.signer_pubkey_hex, "signer_pubkey_hex")?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| AuditVerifyError::BadHex {
        field: "signer_pubkey_hex",
    })?;
    if let Some(exp) = expected_signer
        && exp.to_bytes() != pk_bytes
    {
        return Err(AuditVerifyError::SignerMismatch);
    }
    let head: [u8; 32] = hex_decode(&cp.head_hash, "head_hash")?;
    let sig_bytes: [u8; 64] = hex_decode(&cp.signature_hex, "signature_hex")?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = checkpoint_signing_input(cp.world_id, cp.record_count, &head, cp.issued_at_ms);
    vk.verify(&msg, &sig)
        .map_err(|_| AuditVerifyError::BadSignature)?;
    Ok(head)
}

/// Parses a JSONL audit log, verifies the full SHA-256 chain from genesis, and validates every supplied
/// [`AuditCheckpoint`] against the chain (detecting tampering, reordering, or truncation).
pub fn verify_audit_chain(
    jsonl: &str,
    checkpoints: &[AuditCheckpoint],
    expected_world: Option<WorldId>,
    expected_signer: Option<&VerifyingKey>,
) -> Result<usize, AuditVerifyError> {
    let mut records = Vec::new();
    for (idx, raw_line) in jsonl.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: AuditRecord =
            serde_json::from_str(trimmed).map_err(|e| AuditVerifyError::MalformedRecord {
                line: idx.saturating_add(1),
                reason: e.to_string(),
            })?;
        records.push(rec);
    }
    let count = verify_chain(&records).map_err(|index| AuditVerifyError::ChainBroken { index })?;

    for cp in checkpoints {
        let head = verify_checkpoint(cp, expected_world, expected_signer)?;
        let expected_hex = hex_encode(&head);
        if cp.record_count == 0 {
            if head != [0_u8; 32] {
                return Err(AuditVerifyError::HeadMismatch { record_count: 0 });
            }
            continue;
        }
        let needed = usize::try_from(cp.record_count).map_err(|_| AuditVerifyError::Truncated {
            log_len: count,
            expected: cp.record_count,
        })?;
        if count < needed {
            return Err(AuditVerifyError::Truncated {
                log_len: count,
                expected: cp.record_count,
            });
        }
        let rec_idx = needed.saturating_sub(1);
        let Some(rec) = records.get(rec_idx) else {
            return Err(AuditVerifyError::Truncated {
                log_len: count,
                expected: cp.record_count,
            });
        };
        if rec.chain != expected_hex {
            return Err(AuditVerifyError::HeadMismatch {
                record_count: cp.record_count,
            });
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditEntry, AuditLog, AuditSink};
    use std::sync::{Arc, Mutex};

    struct VecSink(Arc<Mutex<Vec<String>>>);
    impl AuditSink for VecSink {
        fn append(&mut self, line: &str) -> std::io::Result<()> {
            self.0.lock().unwrap().push(line.to_owned());
            Ok(())
        }
    }

    #[test]
    fn signed_checkpoints_verify_and_catch_truncation_or_tamper() {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let mut log = AuditLog::new(Box::new(VecSink(lines.clone())));
        let world = WorldId::new(42);
        let signer = AuditCheckpointSigner::new(world, SigningKey::from_bytes(&[0x77; 32]));

        log.append(AuditEntry {
            at: 100,
            r#type: "mgmt.login",
            action: "allow",
            uid: 0,
            pid: None,
            detail: "ok",
        })
        .unwrap();
        let (cnt1, head1) = log.head();
        let cp1 = signer.sign(cnt1, head1, 101);

        log.append(AuditEntry {
            at: 200,
            r#type: "mgmt.kick",
            action: "kick",
            uid: 0,
            pid: None,
            detail: "p1",
        })
        .unwrap();
        let (cnt2, head2) = log.head();
        let cp2 = signer.sign(cnt2, head2, 201);

        let full = lines.lock().unwrap().join("\n");
        let vk = signer.verifying_key();
        assert_eq!(
            verify_audit_chain(&full, &[cp1.clone(), cp2.clone()], Some(world), Some(&vk)),
            Ok(2)
        );

        // Truncating the second line fails against cp2!
        let truncated = lines.lock().unwrap()[0].clone();
        assert!(matches!(
            verify_audit_chain(
                &truncated,
                &[cp1.clone(), cp2.clone()],
                Some(world),
                Some(&vk)
            ),
            Err(AuditVerifyError::Truncated {
                log_len: 1,
                expected: 2
            })
        ));

        // Tampering with cp2 signature fails!
        let mut bad_cp = cp2;
        bad_cp.issued_at_ms = 999;
        assert_eq!(
            verify_audit_chain(&full, &[bad_cp], Some(world), Some(&vk)),
            Err(AuditVerifyError::BadSignature)
        );
    }
}
