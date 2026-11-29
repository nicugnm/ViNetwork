// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-resource CallId dedupe (contracts §5.3 P3; ADR-0008 §D7 "Dedupe").
//!
//! A table of at most `capacity` entries kept for the retention horizon (≥24 h). When full, the oldest entry is
//! evicted and the **watermark** rises to its time; a call whose UUIDv7 time is at or below the watermark, or older
//! than the horizon, is refused `Expired`, so a retry is deduplicated or refused, never applied twice.

use std::collections::{BTreeSet, HashMap};

use vn_bus::msg::CallId;

/// What an applied write returned (replayed to a retry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A set applied at this version.
    Set {
        /// The version.
        version: u64,
    },
    /// A delete applied.
    Deleted {
        /// Whether the key existed.
        existed: bool,
    },
}

/// One dedupe record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The CallId's UUIDv7 time (ms).
    pub time_ms: u64,
    /// Digest of the request, to detect a CallId reused for a different request.
    pub digest: [u8; 16],
    /// The outcome.
    pub outcome: Outcome,
}

/// The UUIDv7 timestamp of a CallId (RFC 9562 §5.7: the first 48 bits, big-endian milliseconds) `[CONFIRMED]`.
pub fn call_time_ms(id: &CallId) -> u64 {
    let b = id.as_bytes();
    let mut eight = [0u8; 8];
    if let Some(src) = b.get(..6)
        && let Some(dst) = eight.get_mut(2..)
    {
        dst.copy_from_slice(src);
    }
    u64::from_be_bytes(eight)
}

/// Why a CallId is refused before any lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// At or below the watermark, or older than the horizon.
    Expired,
    /// Further in the future than the allowed skew.
    Future,
}

/// One resource's dedupe table.
#[derive(Debug, Clone, Default)]
pub struct DedupeTable {
    by_id: HashMap<CallId, Record>,
    by_time: BTreeSet<(u64, CallId)>,
    watermark_ms: u64,
}

impl DedupeTable {
    /// An empty table with `watermark_ms`.
    pub fn with_watermark(watermark_ms: u64) -> Self {
        Self {
            watermark_ms,
            ..Self::default()
        }
    }
    /// Entries held.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }
    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
    /// The eviction watermark.
    pub fn watermark_ms(&self) -> u64 {
        self.watermark_ms
    }
    /// Admission check for a new call at `now_ms`.
    pub fn admit(
        &self,
        id: &CallId,
        now_ms: u64,
        retention_ms: u64,
        future_ms: u64,
    ) -> Result<(), Refusal> {
        let t = call_time_ms(id);
        if t > now_ms.saturating_add(future_ms) {
            return Err(Refusal::Future);
        }
        if t <= self.watermark_ms || t < now_ms.saturating_sub(retention_ms) {
            return Err(Refusal::Expired);
        }
        Ok(())
    }
    /// The record of `id`, if present.
    pub fn get(&self, id: &CallId) -> Option<&Record> {
        self.by_id.get(id)
    }
    /// Inserts a record; when above `capacity`, evicts the oldest and raises the watermark. Returns evicted ids.
    pub fn insert(&mut self, id: CallId, rec: Record, capacity: usize) -> Vec<CallId> {
        if let Some(old) = self.by_id.insert(id, rec) {
            self.by_time.remove(&(old.time_ms, id));
        }
        self.by_time.insert((rec.time_ms, id));
        let mut evicted = Vec::new();
        while self.by_id.len() > capacity.max(1) {
            let Some((t, oldest)) = self.by_time.pop_first() else {
                break;
            };
            self.by_id.remove(&oldest);
            self.watermark_ms = self.watermark_ms.max(t);
            evicted.push(oldest);
        }
        evicted
    }
    /// Drops entries older than `before_ms` (at most `max` per call); they are refused by age anyway.
    pub fn prune(&mut self, before_ms: u64, max: usize) -> Vec<CallId> {
        let mut out = Vec::new();
        while out.len() < max {
            let Some(&(t, id)) = self.by_time.first() else {
                break;
            };
            if t >= before_ms {
                break;
            }
            self.by_time.pop_first();
            self.by_id.remove(&id);
            out.push(id);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(ms: u64, r: u8) -> CallId {
        CallId::from_parts(ms, [r; 10])
    }

    #[test]
    fn uuidv7_time() {
        assert_eq!(call_time_ms(&id(1_764_000_000_123, 1)), 1_764_000_000_123);
    }

    #[test]
    fn eviction_raises_watermark_and_refuses_older_calls() {
        let mut t = DedupeTable::default();
        let rec = |ms| Record {
            time_ms: ms,
            digest: [0; 16],
            outcome: Outcome::Set { version: 1 },
        };
        for ms in 1..=3u64 {
            assert!(t.insert(id(ms * 1000, 0), rec(ms * 1000), 3).is_empty());
        }
        let ev = t.insert(id(4000, 0), rec(4000), 3);
        assert_eq!(ev, vec![id(1000, 0)]);
        assert_eq!(t.watermark_ms(), 1000);
        let day = 86_400_000;
        assert_eq!(
            t.admit(&id(1000, 9), 5000, day, 300_000),
            Err(Refusal::Expired)
        );
        assert_eq!(
            t.admit(&id(999, 9), 5000, day, 300_000),
            Err(Refusal::Expired)
        );
        assert!(t.admit(&id(1001, 9), 5000, day, 300_000).is_ok());
        assert_eq!(
            t.admit(&id(5000 + 300_001, 9), 5000, day, 300_000),
            Err(Refusal::Future)
        );
        assert_eq!(
            t.admit(&id(1001, 9), 1001 + day + 1, day, 300_000),
            Err(Refusal::Expired)
        );
    }

    #[test]
    fn prune_by_age() {
        let mut t = DedupeTable::default();
        for ms in 1..=10u64 {
            t.insert(
                id(ms, 0),
                Record {
                    time_ms: ms,
                    digest: [0; 16],
                    outcome: Outcome::Deleted { existed: true },
                },
                100,
            );
        }
        assert_eq!(t.prune(6, 3).len(), 3);
        assert_eq!(t.prune(6, 100).len(), 2);
        assert_eq!(t.len(), 5);
    }
}
