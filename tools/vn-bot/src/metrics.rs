// SPDX-License-Identifier: MIT OR Apache-2.0
//! Metrics math for the load generator: histograms, RTT/jitter estimation, bandwidth and loss accounting.
//!
//! - [`Histogram`]: log-linear buckets (HDR-style) over `u64` values with a bounded relative error (default
//!   1/32 ≈ 3.1%); constant memory, mergeable, exact min/max/mean.
//! - [`RttEstimator`]: RFC 6298 smoothed RTT and variation (α = 1/8, β = 1/4), RFC 3550 §6.4.1 interarrival jitter
//!   (gain 1/16) and the minimum RTT, as ADR-0002/ADR-0003 V8 consume them.
//! - [`Traffic`]: bytes and datagrams per direction, rates per second.
//! - [`SeqTracker`]: loss, reordering and duplicates from per-stream sequence numbers.

/// Log-linear histogram of `u64` samples.
///
/// Values below `2^sub_bits` are stored exactly; above, each power-of-two range is split into `2^sub_bits` equal
/// buckets, so a reported percentile is within a relative error of `2^-sub_bits` of the true sample value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Histogram {
    sub_bits: u32,
    counts: Vec<u64>,
    total: u64,
    min: u64,
    max: u64,
    sum: u128,
}

impl Default for Histogram {
    fn default() -> Self {
        Self::new(5)
    }
}

impl Histogram {
    /// A histogram with `2^sub_bits` sub-buckets per power of two (`sub_bits` clamped to 1..=10).
    #[must_use]
    pub fn new(sub_bits: u32) -> Self {
        let sub_bits = sub_bits.clamp(1, 10);
        let groups = 64 - sub_bits as usize + 1;
        Self {
            sub_bits,
            counts: vec![0; groups << sub_bits],
            total: 0,
            min: u64::MAX,
            max: 0,
            sum: 0,
        }
    }

    /// Maximum relative error of a reported percentile.
    #[must_use]
    pub fn relative_error(&self) -> f64 {
        1.0 / f64::from(1u32 << self.sub_bits)
    }

    fn index(&self, v: u64) -> usize {
        let sub = 1u64 << self.sub_bits;
        if v < sub {
            return v as usize;
        }
        let msb = 63 - v.leading_zeros(); // >= sub_bits
        let group = (msb - self.sub_bits + 1) as usize;
        let offset = ((v >> (msb - self.sub_bits)) - sub) as usize;
        (group << self.sub_bits) + offset
    }

    /// The smallest value that maps to bucket `idx`.
    fn lower_bound(&self, idx: usize) -> u64 {
        let sub = 1usize << self.sub_bits;
        if idx < sub {
            return idx as u64;
        }
        let group = idx >> self.sub_bits;
        let offset = (idx & (sub - 1)) as u64;
        let shift = (group - 1) as u32;
        ((1u64 << self.sub_bits) + offset) << shift
    }

    /// The largest value that maps to bucket `idx`.
    fn upper_bound(&self, idx: usize) -> u64 {
        let sub = 1usize << self.sub_bits;
        if idx < sub {
            return idx as u64;
        }
        let group = idx >> self.sub_bits;
        let shift = (group - 1) as u32;
        self.lower_bound(idx).saturating_add((1u64 << shift) - 1)
    }

    /// Records one sample.
    pub fn record(&mut self, v: u64) {
        self.record_n(v, 1);
    }

    /// Records `n` samples of value `v`.
    pub fn record_n(&mut self, v: u64, n: u64) {
        if n == 0 {
            return;
        }
        let idx = self.index(v);
        if let Some(c) = self.counts.get_mut(idx) {
            *c = c.saturating_add(n);
        }
        self.total = self.total.saturating_add(n);
        self.min = self.min.min(v);
        self.max = self.max.max(v);
        self.sum = self.sum.saturating_add(u128::from(v) * u128::from(n));
    }

    /// Adds every sample of `other` (which must have the same precision; otherwise samples are re-bucketed at
    /// their bucket's lower bound).
    pub fn merge(&mut self, other: &Histogram) {
        if other.sub_bits == self.sub_bits {
            for (a, b) in self.counts.iter_mut().zip(&other.counts) {
                *a = a.saturating_add(*b);
            }
            self.total = self.total.saturating_add(other.total);
            self.sum = self.sum.saturating_add(other.sum);
            if other.total > 0 {
                self.min = self.min.min(other.min);
                self.max = self.max.max(other.max);
            }
        } else {
            for (i, c) in other.counts.iter().enumerate() {
                if *c > 0 {
                    self.record_n(other.lower_bound(i), *c);
                }
            }
        }
    }

    /// Number of samples.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.total
    }

    /// Smallest sample (exact), `None` if empty.
    #[must_use]
    pub fn min(&self) -> Option<u64> {
        (self.total > 0).then_some(self.min)
    }

    /// Largest sample (exact), `None` if empty.
    #[must_use]
    pub fn max(&self) -> Option<u64> {
        (self.total > 0).then_some(self.max)
    }

    /// Arithmetic mean (exact), `None` if empty.
    #[must_use]
    pub fn mean(&self) -> Option<f64> {
        (self.total > 0).then(|| self.sum as f64 / self.total as f64)
    }

    /// The value at quantile `q` ∈ [0, 1] (nearest-rank: the smallest sample with at least `ceil(q·n)` samples at
    /// or below it), reported as the upper bound of its bucket clamped to the exact max. `None` if empty.
    #[must_use]
    pub fn quantile(&self, q: f64) -> Option<u64> {
        if self.total == 0 {
            return None;
        }
        let q = if q.is_nan() { 0.0 } else { q.clamp(0.0, 1.0) };
        let rank = ((q * self.total as f64).ceil() as u64).clamp(1, self.total);
        let mut seen = 0u64;
        for (i, c) in self.counts.iter().enumerate() {
            seen = seen.saturating_add(*c);
            if seen >= rank {
                return Some(self.upper_bound(i).clamp(self.min, self.max));
            }
        }
        Some(self.max)
    }

    /// Shorthand for the summary the reports print.
    #[must_use]
    pub fn summary(&self) -> Summary {
        Summary {
            count: self.total,
            min: self.min().unwrap_or(0),
            p50: self.quantile(0.50).unwrap_or(0),
            p90: self.quantile(0.90).unwrap_or(0),
            p99: self.quantile(0.99).unwrap_or(0),
            p999: self.quantile(0.999).unwrap_or(0),
            max: self.max().unwrap_or(0),
            mean: self.mean().unwrap_or(0.0),
        }
    }
}

/// Fixed percentile summary of a histogram (values in the histogram's unit).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Summary {
    /// Samples.
    pub count: u64,
    /// Minimum.
    pub min: u64,
    /// Median.
    pub p50: u64,
    /// 90th percentile.
    pub p90: u64,
    /// 99th percentile.
    pub p99: u64,
    /// 99.9th percentile.
    pub p999: u64,
    /// Maximum.
    pub max: u64,
    /// Mean.
    pub mean: f64,
}

/// RFC 6298 RTT smoothing plus RFC 3550 jitter and min RTT. All values in microseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RttEstimator {
    srtt: Option<f64>,
    rttvar: f64,
    min_rtt: Option<u64>,
    jitter: f64,
    last_transit: Option<i64>,
    samples: u64,
}

impl RttEstimator {
    /// A fresh estimator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one round-trip sample.
    pub fn on_rtt(&mut self, rtt_us: u64) {
        let r = rtt_us as f64;
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2.0;
            }
            Some(s) => {
                self.rttvar = 0.75 * self.rttvar + 0.25 * (s - r).abs();
                self.srtt = Some(0.875 * s + 0.125 * r);
            }
        }
        self.min_rtt = Some(self.min_rtt.map_or(rtt_us, |m| m.min(rtt_us)));
        self.samples = self.samples.saturating_add(1);
    }

    /// Feeds one one-way transit sample (receive time − send time, any common offset) for RFC 3550 jitter.
    pub fn on_transit(&mut self, transit_us: i64) {
        if let Some(prev) = self.last_transit {
            let d = transit_us.saturating_sub(prev).unsigned_abs() as f64;
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.last_transit = Some(transit_us);
    }

    /// Smoothed RTT.
    #[must_use]
    pub fn srtt_us(&self) -> Option<f64> {
        self.srtt
    }
    /// RTT variation.
    #[must_use]
    pub fn rttvar_us(&self) -> f64 {
        self.rttvar
    }
    /// RFC 6298 retransmission timeout (srtt + max(G, 4·rttvar), clock granularity G = 1 ms), floored at 1 s as
    /// RFC 6298 §2.4 recommends; `None` before the first sample.
    #[must_use]
    pub fn rto_us(&self) -> Option<f64> {
        self.srtt
            .map(|s| (s + (4.0 * self.rttvar).max(1_000.0)).max(1_000_000.0))
    }
    /// Minimum RTT seen.
    #[must_use]
    pub fn min_rtt_us(&self) -> Option<u64> {
        self.min_rtt
    }
    /// RFC 3550 interarrival jitter.
    #[must_use]
    pub fn jitter_us(&self) -> f64 {
        self.jitter
    }
    /// RTT samples seen.
    #[must_use]
    pub fn samples(&self) -> u64 {
        self.samples
    }
}

/// Datagram and byte counters for one direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flow {
    /// Datagrams.
    pub datagrams: u64,
    /// Payload bytes.
    pub bytes: u64,
}

impl Flow {
    /// Counts one datagram.
    pub fn add(&mut self, bytes: usize) {
        self.datagrams = self.datagrams.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes as u64);
    }
    /// Adds another flow.
    pub fn merge(&mut self, o: Flow) {
        self.datagrams = self.datagrams.saturating_add(o.datagrams);
        self.bytes = self.bytes.saturating_add(o.bytes);
    }
    /// Bytes per second over `secs` (0 for a non-positive duration).
    #[must_use]
    pub fn bytes_per_s(&self, secs: f64) -> f64 {
        if secs > 0.0 {
            self.bytes as f64 / secs
        } else {
            0.0
        }
    }
    /// Datagrams per second over `secs`.
    #[must_use]
    pub fn datagrams_per_s(&self, secs: f64) -> f64 {
        if secs > 0.0 {
            self.datagrams as f64 / secs
        } else {
            0.0
        }
    }
}

/// Up and down traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Client → server.
    pub up: Flow,
    /// Server → client.
    pub down: Flow,
}

impl Traffic {
    /// Adds another traffic record.
    pub fn merge(&mut self, o: Traffic) {
        self.up.merge(o.up);
        self.down.merge(o.down);
    }
}

/// Loss, reordering and duplicate detection for one sequenced stream (sequence numbers start at 0).
///
/// A sequence number below the highest seen is *late* (reordered) unless it was already received (duplicate).
/// Loss = expected − unique received, where expected = highest + 1. A window of 1024 recent sequence numbers
/// distinguishes duplicates from late arrivals; anything older than the window counts as late.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqTracker {
    highest: Option<u64>,
    window: Window1024,
    received: u64,
    duplicates: u64,
    late: u64,
}

/// A 1024-bit window, bit i = sequence `highest − i` received.
type Window1024 = [u128; 8];

impl Default for SeqTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SeqTracker {
    const WINDOW: u64 = 1024;

    /// A fresh tracker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            highest: None,
            window: [0; 8],
            received: 0,
            duplicates: 0,
            late: 0,
        }
    }

    fn bit(&self, back: u64) -> bool {
        let (word, bit) = ((back / 128) as usize, back % 128);
        self.window.get(word).is_some_and(|w| (w >> bit) & 1 == 1)
    }

    fn set(&mut self, back: u64) {
        let (word, bit) = ((back / 128) as usize, back % 128);
        if let Some(w) = self.window.get_mut(word) {
            *w |= 1u128 << bit;
        }
    }

    fn shift(&mut self, by: u64) {
        if by >= Self::WINDOW {
            self.window = [0; 8];
            return;
        }
        let words = (by / 128) as usize;
        let bits = (by % 128) as u32;
        let mut out = [0u128; 8];
        for (i, slot) in out.iter_mut().enumerate() {
            let Some(src) = i.checked_sub(words) else {
                continue;
            };
            let cur = self.window.get(src).copied().unwrap_or(0);
            let mut v = if bits == 0 { cur } else { cur << bits };
            if bits > 0
                && let Some(prev_idx) = src.checked_sub(1)
            {
                let prev = self.window.get(prev_idx).copied().unwrap_or(0);
                v |= prev >> (128 - bits);
            }
            *slot = v;
        }
        self.window = out;
    }

    /// Records the arrival of `seq`.
    pub fn on_seq(&mut self, seq: u64) {
        match self.highest {
            None => {
                self.highest = Some(seq);
                self.set(0);
                self.received = 1;
            }
            Some(h) if seq > h => {
                self.shift(seq - h);
                self.set(0);
                self.highest = Some(seq);
                self.received = self.received.saturating_add(1);
            }
            Some(h) => {
                let back = h - seq;
                if back < Self::WINDOW {
                    if self.bit(back) {
                        self.duplicates = self.duplicates.saturating_add(1);
                        return;
                    }
                    self.set(back);
                }
                self.late = self.late.saturating_add(1);
                self.received = self.received.saturating_add(1);
            }
        }
    }

    /// Sequence numbers that should have arrived (highest + 1).
    #[must_use]
    pub fn expected(&self) -> u64 {
        self.highest.map_or(0, |h| h.saturating_add(1))
    }
    /// Unique sequence numbers received.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.received
    }
    /// Never-received sequence numbers below the highest.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.expected().saturating_sub(self.received)
    }
    /// Duplicate arrivals.
    #[must_use]
    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }
    /// Arrivals below the highest sequence seen (reordered).
    #[must_use]
    pub fn late(&self) -> u64 {
        self.late
    }
    /// Lost fraction of expected.
    #[must_use]
    pub fn loss_ratio(&self) -> f64 {
        let e = self.expected();
        if e == 0 {
            0.0
        } else {
            self.lost() as f64 / e as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn histogram_small_values_are_exact() {
        let mut h = Histogram::new(5);
        for v in 0..32 {
            h.record(v);
        }
        assert_eq!(h.count(), 32);
        assert_eq!(h.min(), Some(0));
        assert_eq!(h.max(), Some(31));
        assert_eq!(h.quantile(0.5), Some(15));
        assert_eq!(h.quantile(1.0), Some(31));
        assert_eq!(h.quantile(0.0), Some(0));
        assert_eq!(h.mean(), Some(15.5));
    }

    #[test]
    fn histogram_empty_and_edges() {
        let h = Histogram::default();
        assert_eq!(h.quantile(0.5), None);
        assert_eq!(h.mean(), None);
        assert_eq!(h.summary(), Summary::default());
        let mut h = Histogram::new(3);
        h.record(u64::MAX);
        h.record(0);
        assert_eq!(h.max(), Some(u64::MAX));
        assert_eq!(h.quantile(1.0), Some(u64::MAX));
        assert_eq!(h.quantile(f64::NAN), Some(0));
    }

    #[test]
    fn bucket_bounds_are_consistent() {
        let h = Histogram::new(4);
        for v in [
            0u64,
            1,
            15,
            16,
            17,
            31,
            32,
            33,
            1000,
            65_535,
            1 << 40,
            u64::MAX,
        ] {
            let i = h.index(v);
            assert!(h.lower_bound(i) <= v && v <= h.upper_bound(i), "v = {v}");
        }
    }

    #[test]
    fn histogram_merge() {
        let mut a = Histogram::new(5);
        let mut b = Histogram::new(5);
        a.record_n(10, 3);
        b.record_n(1000, 1);
        a.merge(&b);
        assert_eq!(a.count(), 4);
        assert_eq!(a.max(), Some(1000));
        let mut c = Histogram::new(2);
        c.merge(&a);
        assert_eq!(c.count(), 4);
    }

    proptest! {
        /// The reported quantile is within the documented relative error of the exact nearest-rank value.
        #[test]
        fn quantile_within_relative_error(mut values in proptest::collection::vec(0u64..10_000_000, 1..400), q in 0.0f64..=1.0) {
            let mut h = Histogram::new(5);
            for v in &values { h.record(*v); }
            values.sort_unstable();
            let n = values.len() as u64;
            let rank = ((q * n as f64).ceil() as u64).clamp(1, n);
            let exact = values[(rank - 1) as usize];
            let got = h.quantile(q).unwrap();
            let tol = (exact as f64 * h.relative_error()).ceil() as u64;
            prop_assert!(got >= exact, "got {got} < exact {exact}");
            prop_assert!(got <= exact + tol, "got {got} > exact {exact} + {tol}");
            prop_assert_eq!(h.min(), values.first().copied());
            prop_assert_eq!(h.max(), values.last().copied());
        }

        /// Loss, duplicate and late counts match a straightforward set-based model.
        #[test]
        fn seq_tracker_matches_model(seqs in proptest::collection::vec(0u64..3000, 1..500)) {
            let mut t = SeqTracker::new();
            let mut seen = std::collections::BTreeSet::new();
            let mut highest: Option<u64> = None;
            let (mut dup, mut late) = (0u64, 0u64);
            for s in &seqs {
                t.on_seq(*s);
                match highest {
                    Some(h) if *s <= h => {
                        if seen.contains(s) && h - s < 1024 { dup += 1; continue; }
                        late += 1;
                    }
                    _ => highest = Some(*s),
                }
                seen.insert(*s);
            }
            prop_assert_eq!(t.duplicates(), dup);
            prop_assert_eq!(t.late(), late);
            prop_assert_eq!(t.expected(), highest.unwrap() + 1);
        }
    }

    #[test]
    fn seq_tracker_basic() {
        let mut t = SeqTracker::new();
        for s in [0, 1, 2, 4, 3, 3, 7] {
            t.on_seq(s);
        }
        assert_eq!(t.expected(), 8);
        assert_eq!(t.received(), 6);
        assert_eq!(t.lost(), 2); // 5 and 6
        assert_eq!(t.duplicates(), 1);
        assert_eq!(t.late(), 1);
        assert!((t.loss_ratio() - 0.25).abs() < 1e-12);
        let mut far = SeqTracker::new();
        far.on_seq(0);
        far.on_seq(5000);
        far.on_seq(0);
        assert_eq!(
            far.duplicates(),
            0,
            "outside the window it counts as late, not duplicate"
        );
        assert_eq!(far.late(), 1);
    }

    #[test]
    fn rtt_estimator_follows_rfc6298() {
        let mut e = RttEstimator::new();
        assert_eq!(e.rto_us(), None);
        e.on_rtt(100_000);
        assert_eq!(e.srtt_us(), Some(100_000.0));
        assert_eq!(e.rttvar_us(), 50_000.0);
        e.on_rtt(200_000);
        // rttvar = 0.75·50000 + 0.25·|100000 − 200000| = 62500; srtt = 0.875·100000 + 0.125·200000 = 112500.
        assert_eq!(e.rttvar_us(), 62_500.0);
        assert_eq!(e.srtt_us(), Some(112_500.0));
        assert_eq!(e.min_rtt_us(), Some(100_000));
        assert_eq!(e.rto_us(), Some(1_000_000.0));
        assert_eq!(e.samples(), 2);
    }

    #[test]
    fn jitter_follows_rfc3550() {
        let mut e = RttEstimator::new();
        e.on_transit(1000);
        e.on_transit(1160); // D = 160 → J = 10
        assert_eq!(e.jitter_us(), 10.0);
        e.on_transit(1000); // D = 160 → J = 10 + (160 − 10)/16 = 19.375
        assert_eq!(e.jitter_us(), 19.375);
    }

    #[test]
    fn flow_rates() {
        let mut f = Flow::default();
        f.add(100);
        f.add(300);
        assert_eq!(f.bytes_per_s(2.0), 200.0);
        assert_eq!(f.datagrams_per_s(2.0), 1.0);
        assert_eq!(f.bytes_per_s(0.0), 0.0);
    }
}
