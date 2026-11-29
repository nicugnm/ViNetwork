// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real-time 30 Hz driver (ADR-0002 §D7 tick 30 Hz; contracts §2.5 `Tick = floor((t − t0) × 30)`, B8 local
//! monotonic time). The host passes `t0` as a local `Instant` derived from the ConsensusLog's t0 and the measured
//! per-node offset; the worker itself never reads a clock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use vn_types::Tick;

use crate::msg::Envelope;
use crate::worker::CellWorker;

/// Maps local monotonic time to world ticks.
#[derive(Debug, Clone, Copy)]
pub struct TickClock {
    /// A local instant.
    anchor: Instant,
    /// World time (since t0) at `anchor`.
    base: Duration,
}

impl TickClock {
    /// A clock whose tick 0 starts at `t0`.
    pub fn new(t0: Instant) -> Self {
        Self {
            anchor: t0,
            base: Duration::ZERO,
        }
    }
    /// A clock that reads `elapsed` world time (since t0) at the local instant `anchor`. Use it when t0 lies
    /// before anything an `Instant` can represent (a persistent world restarted after the host rebooted).
    pub fn anchored(anchor: Instant, elapsed: Duration) -> Self {
        Self {
            anchor,
            base: elapsed,
        }
    }
    /// The current tick.
    pub fn now(&self) -> Tick {
        Tick::from_elapsed(
            self.base
                .saturating_add(Instant::now().saturating_duration_since(self.anchor)),
        )
    }
    /// The instant tick `t` starts.
    pub fn start_of(&self, t: Tick) -> Instant {
        let off = t.start_offset();
        match off.checked_sub(self.base) {
            Some(after) => self.anchor.checked_add(after).unwrap_or(self.anchor),
            None => self
                .anchor
                .checked_sub(self.base.saturating_sub(off))
                .unwrap_or(self.anchor),
        }
    }
}

/// What the driver observed (for `vn admin top` and the tick p99 gate).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct DriverStats {
    /// Ticks run.
    pub ticks: u64,
    /// Ticks skipped because the loop fell behind (it never runs a tick twice or out of order).
    pub skipped: u64,
    /// Longest tick.
    pub max_tick: Duration,
}

/// Runs `worker` at 30 Hz until `stop` is set. `io` delivers the tick's output and returns inbound envelopes for the
/// next tick (the bus). A late loop skips to the current tick instead of running a burst (no catch-up storms).
pub fn run(
    worker: &mut CellWorker,
    clock: TickClock,
    stop: &AtomicBool,
    mut io: impl FnMut(Vec<Envelope>) -> Vec<Envelope>,
) -> DriverStats {
    let mut stats = DriverStats::default();
    let mut next = clock.now();
    while !stop.load(Ordering::Relaxed) {
        let now = clock.now();
        if now < next {
            std::thread::sleep(
                clock
                    .start_of(next)
                    .saturating_duration_since(Instant::now()),
            );
            continue;
        }
        if let Some(behind) = now.checked_since(next) {
            stats.skipped = stats.skipped.saturating_add(behind.get());
        }
        let started = Instant::now();
        for env in io(Vec::new()) {
            if worker.deliver(env).is_err() {
                tracing::warn!("cell-worker inbox full; dropping inbound envelope");
            }
        }
        let out = worker.tick(now);
        let _ = io(out);
        stats.ticks = stats.ticks.saturating_add(1);
        stats.max_tick = stats.max_tick.max(started.elapsed());
        next = now.next().unwrap_or(Tick::MAX);
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_maps_instants_to_ticks() {
        let t0 = Instant::now();
        let c = TickClock::new(t0);
        assert!(c.now() >= Tick::ZERO);
        let t = Tick::new(90);
        assert_eq!(c.start_of(t).duration_since(t0), t.start_offset());
        assert_eq!(Tick::from_elapsed(c.start_of(t).duration_since(t0)), t);
    }
}
