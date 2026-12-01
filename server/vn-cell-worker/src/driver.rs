// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real-time 30 Hz driver (ADR-0002 §D7 tick 30 Hz; contracts §2.5; B8 local monotonic time) and the world
//! tick clock it runs on.
//!
//! **Cluster time (W3code-1, T4code-22).** A [`TickClock`] never reads the wall clock. There is one world timeline,
//! owned by the cell manager:
//!
//! - in the one-process layout every role runs on the cell manager's own clock ([`TickClock::reference`]);
//! - in the child layout every child derives its clock from the [`ClusterEpoch`] the cell manager published and the
//!   host's shared monotonic clock ([`TickClock::from_published`] with [`host_sample`]), so a child started at any
//!   time agrees with the cell manager and the store however often the wall clock steps.
//!
//! Heartbeat answers carry the cell manager's tick; the bus binding feeds them to [`TickClock::observe_reference`],
//! which corrects a derived clock that disagrees by more than a tick with bounded slew (see
//! [`vn_types::time::Timeline`]); the reference itself is never corrected. The worker itself never reads a clock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use vn_types::Tick;
use vn_types::time::{ClusterClock, ClusterEpoch, EpochError, HostSample, Steer, Timeline};

use crate::msg::Envelope;
use crate::worker::CellWorker;

/// Maps local monotonic time to world ticks.
#[derive(Debug, Clone, Copy)]
pub struct TickClock {
    inner: Inner,
}

#[derive(Debug, Clone, Copy)]
enum Inner {
    /// A fixed mapping (tests, harnesses): never corrected.
    Fixed {
        /// A local instant.
        anchor: Instant,
        /// World time (since t0) at `anchor`.
        base: Duration,
    },
    /// A clock derived from the cluster timeline: corrected by the reference's heartbeat answers.
    Cluster(ClusterClock),
    /// The reference timeline itself (the cell manager's clock): read, never corrected by heartbeats.
    Reference(ClusterClock),
}

impl TickClock {
    /// A fixed clock whose tick 0 starts at `t0` (tests and harnesses; not corrected by heartbeats).
    pub fn new(t0: Instant) -> Self {
        Self {
            inner: Inner::Fixed {
                anchor: t0,
                base: Duration::ZERO,
            },
        }
    }
    /// A fixed clock that reads `elapsed` world time (since t0) at the local instant `anchor` (tests and harnesses
    /// only: anchoring to a one-time `wall − t0` reading is the W3code-1 defect; production clocks come from the cell
    /// manager: [`TickClock::reference`], [`TickClock::from_published`]).
    pub fn anchored(anchor: Instant, elapsed: Duration) -> Self {
        Self {
            inner: Inner::Fixed {
                anchor,
                base: elapsed,
            },
        }
    }
    /// A derived clock on the shared timeline `clock`, corrected by heartbeat answers.
    pub fn cluster(clock: ClusterClock) -> Self {
        Self {
            inner: Inner::Cluster(clock),
        }
    }
    /// The reference clock: the cell manager's own timeline (one-process layout). Heartbeat answers never correct
    /// it (they come from the same timeline; a correction would feed back into the cell manager).
    pub fn reference(clock: ClusterClock) -> Self {
        Self {
            inner: Inner::Reference(clock),
        }
    }
    /// The clock the published `epoch` gives this process, from one reading of the host's shared monotonic clock
    /// (allocates one shared timeline: call once per process role).
    pub fn from_epoch(epoch: ClusterEpoch, sample: HostSample) -> Self {
        Self::cluster(ClusterClock::new(Timeline::from_epoch(epoch, sample)))
    }
    /// The clock of a child process from the cell manager's published epoch in its 64-bit form
    /// ([`ClusterEpoch::pack`], carried in the child's start configuration) and one [`host_sample`]. Refuses a
    /// missing value, a wall-clock t0 of an older cell manager and a foreign tick rate: a child never falls back to
    /// anchoring its ticks on the wall clock.
    pub fn from_published(published: u64, sample: HostSample) -> Result<Self, EpochError> {
        ClusterEpoch::unpack(published).map(|e| Self::from_epoch(e, sample))
    }
    /// The shared cluster clock, if this is one (derived or reference).
    pub fn cluster_clock(&self) -> Option<ClusterClock> {
        match self.inner {
            Inner::Cluster(c) | Inner::Reference(c) => Some(c),
            Inner::Fixed { .. } => None,
        }
    }
    /// The tick at local instant `at`.
    pub fn tick_at(&self, at: Instant) -> Tick {
        match self.inner {
            Inner::Fixed { anchor, base } => {
                Tick::from_elapsed(base.saturating_add(at.saturating_duration_since(anchor)))
            }
            Inner::Cluster(c) | Inner::Reference(c) => c.tick_at(at),
        }
    }
    /// The current tick.
    pub fn now(&self) -> Tick {
        self.tick_at(Instant::now())
    }
    /// The instant tick `t` starts.
    pub fn start_of(&self, t: Tick) -> Instant {
        match self.inner {
            Inner::Fixed { anchor, base } => {
                let off = t.start_offset();
                match off.checked_sub(base) {
                    Some(after) => anchor.checked_add(after).unwrap_or(anchor),
                    None => anchor
                        .checked_sub(base.saturating_sub(off))
                        .unwrap_or(anchor),
                }
            }
            Inner::Cluster(c) | Inner::Reference(c) => c.start_of(t),
        }
    }
    /// B8 correction from the cell manager's heartbeat answer: it read `tick` at some instant between `sent` and
    /// `received`. A derived cluster clock that disagrees by more than one tick is corrected (forward beyond 1 s
    /// steps, anything else slews at 5 %); a fixed or reference clock is never changed.
    pub fn observe_reference(&self, tick: Tick, sent: Instant, received: Instant) -> Steer {
        match self.inner {
            Inner::Fixed { .. } | Inner::Reference(_) => Steer::Kept,
            Inner::Cluster(c) => c.observe_reference(tick, sent, received),
        }
    }
    /// ADR-0012 D5 (F1): the horizon from the cell manager's heartbeat answer (its committed clock mark). A derived
    /// cluster clock never reads a tick at or beyond it (HELD there); returns true if the horizon rose. The reference
    /// clock's horizon is the cell manager's own (it sets it when a mark commits); a fixed clock has none.
    pub fn observe_horizon(&self, horizon: Tick) -> bool {
        match self.inner {
            Inner::Fixed { .. } | Inner::Reference(_) => false,
            Inner::Cluster(c) => c.observe_horizon(horizon),
        }
    }
    /// The horizon this clock reads below, if one is known.
    pub fn horizon(&self) -> Option<Tick> {
        self.cluster_clock().and_then(|c| c.horizon())
    }
    /// True while the clock is HELD at its horizon (ADR-0012 D5): its reads stay at `horizon − 1` until a higher
    /// horizon arrives.
    pub fn held(&self) -> bool {
        self.cluster_clock().is_some_and(|c| c.held())
    }
}

/// Reads the host's shared monotonic clock together with the local [`Instant`] (W3code-1).
///
/// On Unix this is `CLOCK_MONOTONIC`, one clock for every process of the host (time namespaces aside, which the
/// supervisor does not use), so children derive the same world position from the cell manager's
/// [`ClusterEpoch`]. Elsewhere it is the time since this process first asked, which is consistent within one
/// process (the one-process layout) only.
pub fn host_sample() -> HostSample {
    let before = Instant::now();
    let mono_ns = host_mono_ns(before);
    let after = Instant::now();
    // The midpoint of the two local readings bounds the pairing error by half their distance (sub-microsecond).
    let instant = before
        .checked_add(
            after
                .saturating_duration_since(before)
                .checked_div(2)
                .unwrap_or_default(),
        )
        .unwrap_or(before);
    HostSample { instant, mono_ns }
}

#[cfg(unix)]
fn host_mono_ns(_at: Instant) -> u64 {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

#[cfg(not(unix))]
fn host_mono_ns(at: Instant) -> u64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let origin = *ORIGIN.get_or_init(|| at);
    u64::try_from(at.saturating_duration_since(origin).as_nanos()).unwrap_or(u64::MAX)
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

    #[test]
    fn host_samples_are_monotonic_and_pair_with_instants() {
        let a = host_sample();
        std::thread::sleep(Duration::from_millis(20));
        let b = host_sample();
        let local = b.instant.duration_since(a.instant).as_nanos();
        let host = u128::from(b.mono_ns - a.mono_ns);
        // Same clock (Linux: std's Instant is CLOCK_MONOTONIC too): the pairing error is far below a millisecond.
        assert!(
            local.abs_diff(host) < 1_000_000,
            "local {local} host {host}"
        );
    }

    /// Two clocks derived from one epoch at different moments (two children) read the same tick; a heartbeat
    /// answer from the cell manager on the same timeline never corrects them, and one 3.5 s ahead is pulled back.
    #[test]
    fn epoch_clocks_agree_and_heartbeats_correct_only_real_errors() {
        let cm = TickClock::cluster(ClusterClock::new(Timeline::new(
            Instant::now(),
            Duration::from_secs(40),
        )));
        let epoch = cm.cluster_clock().unwrap().epoch(host_sample()).unwrap();
        let a = TickClock::from_epoch(epoch, host_sample());
        std::thread::sleep(Duration::from_millis(5));
        let b = TickClock::from_epoch(epoch, host_sample());
        let at = Instant::now();
        assert!(a.tick_at(at).get().abs_diff(b.tick_at(at).get()) <= 1);
        assert!(a.tick_at(at).get().abs_diff(cm.tick_at(at).get()) <= 1);
        let sent = Instant::now();
        let tick = cm.now();
        assert_eq!(a.observe_reference(tick, sent, Instant::now()), Steer::Kept);
        // A clock 3.5 s ahead slews back.
        let ahead = TickClock::cluster(ClusterClock::new(Timeline::new(
            Instant::now(),
            cm.cluster_clock().unwrap().world_at(Instant::now()) + Duration::from_millis(3_500),
        )));
        let sent = Instant::now();
        let tick = cm.now();
        assert!(matches!(
            ahead.observe_reference(tick, sent, Instant::now()),
            Steer::Slewing(e) if e < -3_400_000_000
        ));
        // A fixed clock is never changed.
        let fixed = TickClock::new(Instant::now());
        assert_eq!(
            fixed.observe_reference(tick, sent, Instant::now()),
            Steer::Kept
        );
    }

    /// The child-layout derivation (W3code-1): a child clock comes only from a published epoch. A missing value or a
    /// wall-clock t0 (what the cell manager published before the fix, and what `wall − t0` anchoring consumed) is
    /// refused instead of being anchored on the wall clock.
    #[test]
    fn children_derive_only_from_a_published_epoch() {
        let reference = ClusterClock::new(Timeline::new(Instant::now(), Duration::from_secs(95)));
        let published = reference.epoch(host_sample()).unwrap().pack();
        let child = TickClock::from_published(published, host_sample()).unwrap();
        let at = Instant::now();
        assert!(
            child
                .tick_at(at)
                .get()
                .abs_diff(reference.tick_at(at).get())
                <= 1
        );
        assert_eq!(
            TickClock::from_published(0, host_sample()).err(),
            Some(EpochError::Missing)
        );
        assert_eq!(
            TickClock::from_published(1_800_000_000_000, host_sample()).err(),
            Some(EpochError::WallClock)
        );
    }

    /// The reference (the cell manager's own clock in the one-process layout) is never corrected by a heartbeat
    /// answer, even one that disagrees: a correction would feed back into the cell manager's timeline.
    #[test]
    fn the_reference_clock_is_never_steered() {
        let cm = ClusterClock::new(Timeline::new(Instant::now(), Duration::from_secs(10)));
        let reference = TickClock::reference(cm);
        let sent = Instant::now();
        let far = Tick::from_elapsed(Duration::from_secs(60));
        assert_eq!(
            reference.observe_reference(far, sent, Instant::now()),
            Steer::Kept
        );
        assert_eq!(cm.snapshot().corrections(), 0);
        assert!(reference.cluster_clock().unwrap().same_as(&cm));
    }
}
