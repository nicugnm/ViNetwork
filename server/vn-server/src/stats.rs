// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tick-duration statistics (the M1 exit gate: tick p99 < 15 ms; contracts §5.18 `top`).
//!
//! A fixed, allocation-free histogram: 1 µs resolution below 1 ms, then 64 sub-buckets per power of two (≤1.6%
//! relative error), up to ~67 s. Recording is a relaxed atomic increment, so a worker thread never blocks on a
//! reader. Windows are taken by snapshot-and-subtract.

use std::sync::atomic::{AtomicU64, Ordering};

/// Linear buckets (µs).
const LINEAR: u64 = 1024;
/// Sub-buckets per power of two above [`LINEAR`].
const SUB: u64 = 64;
/// Powers of two covered above [`LINEAR`] (1 ms .. ~67 s).
const OCTAVES: u64 = 16;
/// Bucket count.
pub const BUCKETS: usize = (LINEAR + SUB * OCTAVES) as usize;

/// A tick-duration histogram.
#[derive(Debug)]
pub struct TickHistogram {
    counts: Box<[AtomicU64]>,
    max_us: AtomicU64,
}

impl Default for TickHistogram {
    fn default() -> Self {
        Self::new()
    }
}

fn bucket_of(us: u64) -> usize {
    if us < LINEAR {
        return usize::try_from(us).unwrap_or(0);
    }
    // us >= 1024: octave o = floor(log2(us)) - 10, sub-bucket from the next 6 bits.
    let lz = 63u64.saturating_sub(u64::from(us.leading_zeros()));
    let octave = lz.saturating_sub(10);
    if octave >= OCTAVES {
        return BUCKETS.saturating_sub(1);
    }
    let shift = lz.saturating_sub(6);
    let sub = (us >> shift) & (SUB - 1);
    usize::try_from(LINEAR + octave * SUB + sub).unwrap_or(BUCKETS.saturating_sub(1))
}

/// The upper bound (µs) of bucket `i`.
fn bucket_upper(i: usize) -> u64 {
    let i = i as u64;
    if i < LINEAR {
        return i;
    }
    let k = i - LINEAR;
    let octave = k / SUB;
    let sub = k % SUB;
    let lz = octave + 10;
    let shift = lz - 6;
    ((SUB + sub + 1) << shift).saturating_sub(1)
}

impl TickHistogram {
    /// An empty histogram.
    pub fn new() -> Self {
        let counts: Vec<AtomicU64> = (0..BUCKETS).map(|_| AtomicU64::new(0)).collect();
        Self {
            counts: counts.into_boxed_slice(),
            max_us: AtomicU64::new(0),
        }
    }

    /// Records one tick of `us` microseconds.
    pub fn record(&self, us: u64) {
        if let Some(c) = self.counts.get(bucket_of(us)) {
            c.fetch_add(1, Ordering::Relaxed);
        }
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    /// A copy of the counts.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            counts: self
                .counts
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .collect(),
            max_us: self.max_us.load(Ordering::Relaxed),
        }
    }
}

/// Counts at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    counts: Vec<u64>,
    max_us: u64,
}

impl Snapshot {
    /// Samples recorded.
    pub fn count(&self) -> u64 {
        self.counts.iter().sum()
    }
    /// The largest sample ever recorded (not windowed).
    pub fn max_us(&self) -> u64 {
        self.max_us
    }
    /// `self − earlier` (a window); the max is the lifetime max.
    pub fn since(&self, earlier: &Snapshot) -> Snapshot {
        Snapshot {
            counts: self
                .counts
                .iter()
                .zip(earlier.counts.iter().chain(std::iter::repeat(&0)))
                .map(|(a, b)| a.saturating_sub(*b))
                .collect(),
            max_us: self.max_us,
        }
    }
    /// Adds another histogram's counts (all workers together).
    pub fn merge(&mut self, other: &Snapshot) {
        for (a, b) in self.counts.iter_mut().zip(other.counts.iter()) {
            *a = a.saturating_add(*b);
        }
        self.max_us = self.max_us.max(other.max_us);
    }
    /// The `q` quantile (0..=1) in µs (bucket upper bound), or 0 when empty.
    pub fn quantile_us(&self, q: f64) -> u64 {
        let n = self.count();
        if n == 0 {
            return 0;
        }
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let rank = ((q.clamp(0.0, 1.0) * n as f64).ceil() as u64).max(1);
        let mut seen = 0u64;
        for (i, c) in self.counts.iter().enumerate() {
            seen = seen.saturating_add(*c);
            if seen >= rank {
                return bucket_upper(i);
            }
        }
        self.max_us
    }
    /// The largest bucket with a sample in this window (µs upper bound).
    pub fn window_max_us(&self) -> u64 {
        self.counts
            .iter()
            .enumerate()
            .rev()
            .find(|(_, c)| **c > 0)
            .map_or(0, |(i, _)| bucket_upper(i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_monotonic_and_tight() {
        let mut last = 0;
        for us in [
            0u64, 1, 500, 1023, 1024, 1500, 4096, 15_000, 33_333, 1_000_000, 60_000_000,
        ] {
            let b = bucket_of(us);
            assert!(b >= last, "{us}");
            last = b;
            let up = bucket_upper(b);
            assert!(up >= us, "{us} <= {up}");
            if us >= LINEAR {
                assert!((up - us) as f64 / us as f64 <= 0.02, "{us} {up}");
            }
        }
        assert_eq!(bucket_of(u64::MAX), BUCKETS - 1);
    }

    #[test]
    fn quantiles_and_windows() {
        let h = TickHistogram::new();
        for _ in 0..990 {
            h.record(500);
        }
        let a = h.snapshot();
        for _ in 0..10 {
            h.record(20_000);
        }
        let b = h.snapshot();
        assert_eq!(b.count(), 1000);
        assert_eq!(b.quantile_us(0.5), 500);
        assert!(b.quantile_us(0.99) == 500);
        assert!(b.quantile_us(0.995) >= 20_000);
        let w = b.since(&a);
        assert_eq!(w.count(), 10);
        assert!(w.quantile_us(0.5) >= 20_000 && w.quantile_us(0.5) < 20_400);
        assert_eq!(b.max_us(), 20_000);
        let mut m = a.clone();
        m.merge(&w);
        assert_eq!(m.count(), 1000);
        assert_eq!(Snapshot::default_empty().quantile_us(0.99), 0);
    }

    impl Snapshot {
        fn default_empty() -> Self {
            TickHistogram::new().snapshot()
        }
    }
}
