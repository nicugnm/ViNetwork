// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wall-clock helpers. Certificate validity uses UTC wall time ([`UnixMillis`]), never lease timing (B8). X.509
//! times have one-second resolution, so everything here truncates to whole seconds.

use std::time::Duration;

use time::OffsetDateTime;
use vn_types::UnixMillis;

/// A time could not be represented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("time out of range")]
pub struct TimeRangeError;

/// `UnixMillis` → `OffsetDateTime`, truncated to the second.
pub(crate) fn to_offset(t: UnixMillis) -> Result<OffsetDateTime, TimeRangeError> {
    let secs = i64::try_from(t.get() / 1000).map_err(|_| TimeRangeError)?;
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| TimeRangeError)
}

/// Seconds since the epoch (as used inside X.509) → `UnixMillis`; negative times clamp to the epoch.
pub(crate) fn from_unix_secs(secs: i64) -> UnixMillis {
    let secs = u64::try_from(secs).unwrap_or(0);
    UnixMillis::new(secs.saturating_mul(1000))
}

/// Truncates to whole seconds (X.509 resolution).
pub(crate) fn truncate_secs(t: UnixMillis) -> UnixMillis {
    UnixMillis::new((t.get() / 1000).saturating_mul(1000))
}

/// `t − d`, saturating at the epoch.
pub(crate) fn saturating_sub(t: UnixMillis, d: Duration) -> UnixMillis {
    let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    UnixMillis::new(t.get().saturating_sub(ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        let t = UnixMillis::new(1_764_400_000_123);
        assert_eq!(truncate_secs(t).get(), 1_764_400_000_000);
        assert_eq!(to_offset(t).unwrap().unix_timestamp(), 1_764_400_000);
        assert_eq!(from_unix_secs(-5), UnixMillis::EPOCH);
        assert_eq!(
            saturating_sub(UnixMillis::new(5), Duration::from_secs(1)),
            UnixMillis::EPOCH
        );
        assert!(to_offset(UnixMillis::new(u64::MAX)).is_err());
    }
}
