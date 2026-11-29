// SPDX-License-Identifier: MIT OR Apache-2.0
//! The record envelope (ADR-0008 §D2) `[INVENTED]` layout:
//!
//! ```text
//! format u8 = 1 | kind u8 | len u32 LE | payload (len bytes) | tag [16]
//! tag = keyed BLAKE3(key = store tag key, "vn-store/envelope/v1" ‖ domain ‖ table ‖ key ‖ format ‖ kind ‖ len ‖ payload)[..16]
//! ```
//!
//! The tag binds a value to its place (domain = Raft group or partition, table, key), so a record copied to another
//! key or partition fails, and it is keyed, so writer-chosen bytes cannot forge it (defeats the 1-phase checksum
//! class in K3). It is verified on every read, snapshot build and install; a bad tag is corruption and is never
//! skipped. The tag key lives in `secrets/store/` (contracts §5.7); loading it is the supervisor's job.

use std::fmt;

use super::error::StorageError;

/// Envelope format byte.
pub const FORMAT_V1: u8 = 1;
/// Tag length in bytes.
pub const TAG_LEN: usize = 16;
/// Header length (format, kind, len).
pub const HEADER_LEN: usize = 6;
/// Total overhead of an envelope.
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;
/// Largest payload an envelope carries `[INVENTED]` (snapshots of one partition at 50k are ≈12.5 MiB, ADR-0008 §D3).
pub const MAX_PAYLOAD: usize = 256 << 20;

const DOMAIN_SEP: &[u8] = b"vn-store/envelope/v1\0";

/// The store's record-tag key (32 bytes). Debug output never shows it.
#[derive(Clone)]
pub struct TagKey([u8; 32]);

impl TagKey {
    /// A key from raw bytes (read from `secrets/store/` by the caller).
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// A sub-key for one purpose, derived from a master key (BLAKE3 `derive_key`).
    pub fn derive(master: &[u8; 32], context: &str) -> Self {
        let mut material = Vec::with_capacity(32usize.saturating_add(context.len()));
        material.extend_from_slice(master);
        Self(blake3::derive_key(context, &material))
    }
    /// A fixed key for tests and benches only. Never use it for a real world.
    pub const fn insecure_test_key() -> Self {
        Self([0x42; 32])
    }
}

impl fmt::Debug for TagKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TagKey(<redacted>)")
    }
}

/// What a record is; part of the tag, so a value of one kind cannot be read as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    /// An openraft log entry.
    LogEntry = 1,
    /// Raft metadata (vote, committed, last purged).
    RaftMeta = 2,
    /// A state-machine snapshot.
    Snapshot = 3,
    /// A checkpoint batch.
    Checkpoint = 4,
    /// A fence floor or other small control record.
    Control = 5,
    /// Anything else (tests, tools).
    Generic = 6,
}

impl RecordKind {
    /// The kind for a raw byte.
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::LogEntry),
            2 => Some(Self::RaftMeta),
            3 => Some(Self::Snapshot),
            4 => Some(Self::Checkpoint),
            5 => Some(Self::Control),
            6 => Some(Self::Generic),
            _ => None,
        }
    }
}

/// Where a record lives: the tag covers it.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    /// Raft group or partition id.
    pub domain: u64,
    /// Table name.
    pub table: &'static str,
    /// Record key.
    pub key: &'a [u8],
}

fn tag(key: &TagKey, scope: &Scope<'_>, kind: RecordKind, payload: &[u8]) -> [u8; TAG_LEN] {
    let mut h = blake3::Hasher::new_keyed(&key.0);
    h.update(DOMAIN_SEP);
    h.update(&scope.domain.to_le_bytes());
    h.update(&(scope.table.len() as u64).to_le_bytes());
    h.update(scope.table.as_bytes());
    h.update(&(scope.key.len() as u64).to_le_bytes());
    h.update(scope.key);
    h.update(&[FORMAT_V1, kind as u8]);
    h.update(&(payload.len() as u64).to_le_bytes());
    h.update(payload);
    let full = h.finalize();
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(full.as_bytes().get(..TAG_LEN).unwrap_or(&[0u8; TAG_LEN]));
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Wraps `payload` in an envelope for `scope`.
pub fn seal(
    key: &TagKey,
    scope: Scope<'_>,
    kind: RecordKind,
    payload: &[u8],
) -> Result<Vec<u8>, StorageError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(StorageError::TooLarge {
            len: payload.len(),
            max: MAX_PAYLOAD,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| StorageError::TooLarge {
        len: payload.len(),
        max: MAX_PAYLOAD,
    })?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(OVERHEAD));
    out.push(FORMAT_V1);
    out.push(kind as u8);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&tag(key, &scope, kind, payload));
    Ok(out)
}

/// Verifies an envelope for `scope` and returns its payload. Every mismatch is [`StorageError::Corrupted`].
pub fn open<'a>(
    key: &TagKey,
    scope: Scope<'_>,
    expected: RecordKind,
    bytes: &'a [u8],
) -> Result<&'a [u8], StorageError> {
    let bad = |reason: &'static str| StorageError::corrupted(scope.table, scope.key, reason);
    let header = bytes
        .get(..HEADER_LEN)
        .ok_or_else(|| bad("envelope shorter than its header"))?;
    let (format, kind, len_bytes) = match header {
        [f, k, l0, l1, l2, l3] => (*f, *k, [*l0, *l1, *l2, *l3]),
        _ => return Err(bad("envelope header")),
    };
    if format != FORMAT_V1 {
        return Err(bad("unknown envelope format"));
    }
    if RecordKind::from_u8(kind) != Some(expected) {
        return Err(bad("unexpected record kind"));
    }
    let len = usize::try_from(u32::from_le_bytes(len_bytes)).map_err(|_| bad("envelope length"))?;
    if len > MAX_PAYLOAD {
        return Err(bad("envelope length above cap"));
    }
    let payload_end = HEADER_LEN
        .checked_add(len)
        .ok_or_else(|| bad("envelope length"))?;
    let total = payload_end
        .checked_add(TAG_LEN)
        .ok_or_else(|| bad("envelope length"))?;
    if bytes.len() != total {
        return Err(bad("envelope length mismatch"));
    }
    let payload = bytes
        .get(HEADER_LEN..payload_end)
        .ok_or_else(|| bad("envelope payload"))?;
    let stored = bytes
        .get(payload_end..total)
        .ok_or_else(|| bad("envelope tag"))?;
    if !ct_eq(stored, &tag(key, &scope, expected, payload)) {
        return Err(bad("record tag mismatch"));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope<'static> = Scope {
        domain: 7,
        table: "t",
        key: b"k",
    };

    #[test]
    fn round_trip() {
        let k = TagKey::insecure_test_key();
        let env = seal(&k, SCOPE, RecordKind::Generic, b"hello").unwrap();
        assert_eq!(
            open(&k, SCOPE, RecordKind::Generic, &env).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn every_single_bit_flip_is_detected() {
        let k = TagKey::insecure_test_key();
        let env = seal(&k, SCOPE, RecordKind::Checkpoint, b"payload bytes").unwrap();
        for i in 0..env.len() {
            for bit in 0..8 {
                let mut bad = env.clone();
                bad[i] ^= 1 << bit;
                assert!(
                    open(&k, SCOPE, RecordKind::Checkpoint, &bad).is_err(),
                    "flip at {i}:{bit} undetected"
                );
            }
        }
    }

    #[test]
    fn bound_to_scope_kind_and_key() {
        let k = TagKey::insecure_test_key();
        let env = seal(&k, SCOPE, RecordKind::Generic, b"x").unwrap();
        let other_key = Scope { key: b"j", ..SCOPE };
        let other_domain = Scope { domain: 8, ..SCOPE };
        assert!(open(&k, other_key, RecordKind::Generic, &env).is_err());
        assert!(open(&k, other_domain, RecordKind::Generic, &env).is_err());
        assert!(open(&k, SCOPE, RecordKind::Checkpoint, &env).is_err());
        let k2 = TagKey::from_bytes([1; 32]);
        assert!(open(&k2, SCOPE, RecordKind::Generic, &env).is_err());
    }

    #[test]
    fn truncated_and_extended_are_detected() {
        let k = TagKey::insecure_test_key();
        let env = seal(&k, SCOPE, RecordKind::Generic, b"abc").unwrap();
        for cut in 0..env.len() {
            assert!(open(&k, SCOPE, RecordKind::Generic, &env[..cut]).is_err());
        }
        let mut longer = env.clone();
        longer.push(0);
        assert!(open(&k, SCOPE, RecordKind::Generic, &longer).is_err());
    }

    #[test]
    fn debug_redacts_key() {
        assert_eq!(
            format!("{:?}", TagKey::insecure_test_key()),
            "TagKey(<redacted>)"
        );
    }
}
