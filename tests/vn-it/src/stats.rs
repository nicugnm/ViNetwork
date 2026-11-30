// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tick-time histograms, RSS samples and the one-line summaries the exit tests print (the report quotes them).

use std::time::Duration;

pub use vn_bot::metrics::{Histogram, Summary};
pub use vn_bot::run::rss_kib;

/// Microseconds of a duration (saturating).
pub fn us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// A histogram in microseconds with 1/64 relative error.
pub fn histogram() -> Histogram {
    Histogram::new(6)
}

/// `label: n=… p50=… p90=… p99=… p99.9=… max=… mean=… (unit)`.
pub fn line(label: &str, h: &Histogram, unit: &str) -> String {
    let s = h.summary();
    format!(
        "{label}: n={} p50={} p90={} p99={} p99.9={} max={} mean={:.1} ({unit})",
        s.count, s.p50, s.p90, s.p99, s.p999, s.max, s.mean
    )
}

/// RSS samples over a run (memory-growth soaks).
#[derive(Debug, Clone, Default)]
pub struct Rss {
    /// Samples in KiB, in order.
    pub series_kib: Vec<u64>,
}

impl Rss {
    /// Takes one sample (no-op where `/proc/self/status` is unavailable).
    pub fn sample(&mut self) {
        if let Some(v) = rss_kib() {
            self.series_kib.push(v);
        }
    }
    /// Growth from the sample at `warm` (after warm-up) to the last one, in KiB.
    pub fn growth_after(&self, warm: usize) -> Option<i64> {
        let w = *self.series_kib.get(warm)?;
        let l = *self.series_kib.last()?;
        Some(l as i64 - w as i64)
    }
    /// `rss KiB: start=… warm=… end=… max=… growth_after_warmup=…`.
    pub fn line(&self, warm: usize) -> String {
        format!(
            "rss KiB: start={:?} warm={:?} end={:?} max={:?} growth_after_warmup={:?} samples={}",
            self.series_kib.first(),
            self.series_kib.get(warm),
            self.series_kib.last(),
            self.series_kib.iter().max(),
            self.growth_after(warm),
            self.series_kib.len()
        )
    }
}

/// True when the test binary was built with optimizations (the tick gate is a release-build number).
pub const fn optimized() -> bool {
    !cfg!(debug_assertions)
}

/// The command of the dedicated serial release step for the timing-sensitive perf gates (also
/// `sh tests/ci/exit-suites.sh perf`, which adds the release-binary runs: 200 bots through `vn-server` and `vn admin
/// reload`). Perf gates (the tick p99 gate, honest movement under 200-client load and on S11 links, reload < 1 s) are
/// release-build numbers and must not run under parallel debug load, where a stalled harness loop fails them for
/// reasons a deployment does not have (T4code-17). They carry
/// `#[cfg_attr(debug_assertions, ignore = "timing-sensitive perf gate: ...")]`, so a debug `cargo test` lists them as
/// `ignored`, never as passed; run explicitly (`--ignored`) they still assert the gate.
pub const PERF_STEP: &str = "cargo test --release -p vn-it --test m1_tick_p99 --test m1_edge_chaos --test m2_runtime -- --test-threads 1";
