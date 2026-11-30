// SPDX-License-Identifier: MIT OR Apache-2.0
//! Clocks, timestamps and record ids.
//!
//! Every record's `ts` is a fresh wall-clock reading at write time; windows, rates and quotas use the monotonic
//! clock only, so a wall-clock step (this host steps CLOCK_REALTIME by about +1.8 s every ~31 s) never stretches or
//! shrinks an aggregation window or a rate bucket.

use std::hash::{BuildHasher as _, Hasher as _};
use std::time::Instant;

/// The two clocks the writer reads.
pub trait Clock: Send + Sync {
    /// UTC wall clock, Unix milliseconds (for `ts` and record ids only).
    fn wall_ms(&self) -> u64;
    /// Monotonic clock (windows, rates, quotas).
    fn mono(&self) -> Instant;
}

/// The system clocks.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn wall_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
    fn mono(&self) -> Instant {
        Instant::now()
    }
}

/// RFC 3339 UTC with milliseconds (`2026-11-30T12:34:56.789Z`).
pub fn rfc3339_ms(unix_ms: u64) -> String {
    let secs = unix_ms / 1000;
    let ms = unix_ms % 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

/// Days since 1970-01-01 to (year, month, day) (H. Hinnant's civil-from-days, unsigned form).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe
        .saturating_sub(doe / 1460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (doy.saturating_mul(5).saturating_add(2)) / 153;
    let d = doy
        .saturating_sub((mp.saturating_mul(153).saturating_add(2)) / 5)
        .saturating_add(1);
    let mo = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let y = if mo <= 2 { y.saturating_add(1) } else { y };
    (y, mo, d)
}

/// Generates UUIDv7 record ids: 48-bit Unix ms, then 74 bits from a per-writer random seed (from the OS-seeded
/// `RandomState`) and a counter, so ids are unique per writer and unpredictable enough for an id (not a secret).
#[derive(Debug)]
pub struct IdGen {
    seed: u64,
    counter: u64,
}

impl Default for IdGen {
    fn default() -> Self {
        Self::new()
    }
}

impl IdGen {
    /// A generator with a fresh seed.
    pub fn new() -> Self {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(0x7665_2d73_6563_6c6f);
        Self {
            seed: h.finish(),
            counter: 0,
        }
    }

    /// The next id at `unix_ms`.
    pub fn next(&mut self, unix_ms: u64) -> String {
        self.counter = self.counter.wrapping_add(1);
        let mut b = [0u8; 16];
        for (dst, src) in b.iter_mut().zip(unix_ms.to_be_bytes().iter().skip(2)) {
            *dst = *src;
        }
        let r = self.seed ^ self.counter.rotate_left(17);
        let tail = r.to_be_bytes();
        let c = self.counter.to_be_bytes();
        for (dst, src) in b
            .iter_mut()
            .skip(6)
            .zip(c.iter().skip(6).chain(tail.iter()))
        {
            *dst = *src;
        }
        if let Some(x) = b.get_mut(6) {
            *x = (*x & 0x0F) | 0x70;
        }
        if let Some(x) = b.get_mut(8) {
            *x = (*x & 0x3F) | 0x80;
        }
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            hex.get(0..8).unwrap_or(""),
            hex.get(8..12).unwrap_or(""),
            hex.get(12..16).unwrap_or(""),
            hex.get(16..20).unwrap_or(""),
            hex.get(20..32).unwrap_or("")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339_ms(951_782_400_123), "2000-02-29T00:00:00.123Z");
        assert_eq!(rfc3339_ms(1_796_083_200_000), "2026-12-01T00:00:00.000Z");
        assert_eq!(rfc3339_ms(1_796_083_199_999), "2026-11-30T23:59:59.999Z");
    }

    #[test]
    fn ids_are_v7_and_unique() {
        let mut g = IdGen::new();
        let a = g.next(1_796_083_200_000);
        let b = g.next(1_796_083_200_000);
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert_eq!(a.as_bytes()[14], b'7');
        assert!(matches!(a.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    }
}
