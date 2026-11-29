// SPDX-License-Identifier: MIT OR Apache-2.0
//! KV errors (ADR-0008 §D7: `RateLimited{retryAfterMs}`, `QuotaExceeded`, `StaleLease`, `Expired`, `KvDisabled`,
//! `StoreFull`; plus the CAS result, access and validation refusals).

/// Which quota a write would exceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quota {
    /// The resource's byte quota.
    Bytes,
    /// The resource's key quota.
    Keys,
    /// The world's byte quota.
    World,
}

/// A refused or failed KV call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KvError {
    /// Over a rate or pending limit; retry after the given time. Nothing was queued.
    #[error("rate limited; retry after {retry_after_ms} ms")]
    RateLimited {
        /// Milliseconds until the call may succeed.
        retry_after_ms: u64,
    },
    /// The write would exceed a quota.
    #[error("quota exceeded: {0:?}")]
    QuotaExceeded(Quota),
    /// The fence epoch is below the floor, or the lease authority refused it (P4).
    #[error("stale lease (floor {floor})")]
    StaleLease {
        /// The current floor (0 when the lease authority refused).
        floor: u64,
    },
    /// The CallId is older than the dedupe horizon or the eviction watermark (P3): it may already have applied.
    #[error("call id expired")]
    Expired,
    /// KV is disabled for the world or this resource (owner switch).
    #[error("kv disabled")]
    KvDisabled,
    /// The store is low on disk (ADR-0008 §D2).
    #[error("store full")]
    StoreFull,
    /// A compare-and-set did not match; `current` is the key's version (`None`: absent).
    #[error("version mismatch (current {current:?})")]
    CasMismatch {
        /// The current version.
        current: Option<u64>,
    },
    /// The principal may not access this namespace or key (no `kv:` grant).
    #[error("access denied")]
    Denied,
    /// The request is malformed (sizes, cursor, CallId reuse, future CallId).
    #[error("invalid request: {0}")]
    Invalid(&'static str),
    /// The store failed (I/O, corruption); the store child fail-stops and restarts (ADR-0008 §D2).
    #[error("store unavailable: {0}")]
    Unavailable(String),
}

impl From<vn_storage::StorageError> for KvError {
    fn from(e: vn_storage::StorageError) -> Self {
        if e.is_corruption() {
            tracing::error!(error = %e, "kv record failed its integrity check");
        }
        KvError::Unavailable(e.to_string())
    }
}
