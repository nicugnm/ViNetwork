// SPDX-License-Identifier: MIT OR Apache-2.0
//! P9 limits (contracts §5.3 P9; ADR-0008 §D7). Every number is an `[INVENTED]` config default.

use std::time::Duration;

/// A token-bucket rate: sustained operations per second and a burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateSpec {
    /// Sustained rate per second.
    pub per_s: u32,
    /// Burst (bucket size).
    pub burst: u32,
}

/// Bytes a stored entry costs beyond its key and value (metadata, envelope, index) `[INVENTED]`.
pub const ENTRY_OVERHEAD: u64 = 64;

/// Limits of the KV service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvLimits {
    /// Longest key (P9: 256 B).
    pub max_key: usize,
    /// Largest value (P9: 16 KB, read as 16 KiB).
    pub max_value: usize,
    /// Bytes per resource: keys, values and [`ENTRY_OVERHEAD`] (P9: 64 MB, ADR-0008: 64 MiB).
    pub quota_bytes: u64,
    /// Keys per resource (ADR-0008 §D7: 100k).
    pub quota_keys: u64,
    /// Bytes per world (ADR-0008 §D7: 4 GiB).
    pub world_bytes: u64,
    /// Writes per resource (P9: 200/s with a 2 s burst).
    pub writes: RateSpec,
    /// Reads per resource (ADR-0008 §D7: 1,000/s, burst 2,000).
    pub reads: RateSpec,
    /// Lists per resource (ADR-0008 §D7: 20/s).
    pub lists: RateSpec,
    /// Keys per list page (ADR-0008 §D7: ≤100).
    pub list_max_keys: usize,
    /// Bytes per list page (ADR-0008 §D7: ≤256 KiB).
    pub list_max_bytes: usize,
    /// Pending writes per resource (ADR-0008 §D7: ≤64 per resource per partition; a namespace lives in one).
    pub max_pending: usize,
    /// Dedupe entries per resource (ADR-0008 §D7: 200k).
    pub dedupe_entries: usize,
    /// Dedupe retention (P3: ≥24 h).
    pub dedupe_retention: Duration,
    /// How far in the future a CallId's UUIDv7 time may be `[INVENTED]`.
    pub max_future_skew: Duration,
    /// Store partitions a namespace hashes into (ADR-0008 §D5 default 16).
    pub partitions: u16,
    /// Bytes per group-commit batch (ADR-0008 §D2: 4 MiB).
    pub batch_bytes: usize,
    /// Group-commit window (ADR-0008 §D2: 2 ms).
    pub commit_window: Duration,
    /// Items per priority lane.
    pub lane_cap: usize,
}

impl Default for KvLimits {
    fn default() -> Self {
        Self {
            max_key: 256,
            max_value: 16 * 1024,
            quota_bytes: 64 << 20,
            quota_keys: 100_000,
            world_bytes: 4 << 30,
            writes: RateSpec {
                per_s: 200,
                burst: 400,
            },
            reads: RateSpec {
                per_s: 1000,
                burst: 2000,
            },
            lists: RateSpec {
                per_s: 20,
                burst: 40,
            },
            list_max_keys: 100,
            list_max_bytes: 256 * 1024,
            max_pending: 64,
            dedupe_entries: 200_000,
            dedupe_retention: Duration::from_secs(24 * 3600),
            max_future_skew: Duration::from_secs(300),
            partitions: 16,
            batch_bytes: crate::fair::BATCH_BYTES,
            commit_window: Duration::from_millis(2),
            lane_cap: 1024,
        }
    }
}
