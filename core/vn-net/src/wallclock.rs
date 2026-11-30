// SPDX-License-Identifier: MIT OR Apache-2.0
//! Unix time for connect-token and route-ticket expiry (W3code-2; ADR-0002 rev 4 §D10 item 2; contracts §5.7).
//!
//! Token expiry is a **wall-clock contract** between `auth`, which mints tokens with its wall clock, and the
//! gateway. The gateway therefore compares it with its *current* wall clock at every check. It never uses a reading
//! taken once at start and advanced by the monotonic clock: on a host whose `CLOCK_REALTIME` steps against
//! `CLOCK_MONOTONIC` (NTP steps; this project's WSL2 build host steps about +1.8 s every ~31 s), such an anchored
//! clock drifts away from auth's, and once the drift passes the skew tolerance every fresh token is refused until
//! the gateway restarts. Timers (handshake timeouts, keep-alives, buckets) stay on the monotonic `Instant`s the host
//! passes.
//!
//! The rules, with the current wall reading *w*, the start reading *w0*, `max_token_lifetime_secs` *L*,
//! `max_clock_skew_secs` *s* and *P* the highest time the token history was purged at ([`check_token_time`]):
//!
//! | Check | Refused when | Skew |
//! |---|---|---|
//! | expired | expiry ≤ max(*w*, *P*) | none: a token is never accepted after it expires |
//! | ceiling | expiry > *w* + *L* + *s* | auth's clock may run *s* ahead |
//! | restart rule | expiry − *L* ≤ *w0* | none: replay safety across a restart (below) |
//!
//! **Backward steps.** The history drops entries whose token expired at or before the time it is purged at, and the
//! "expired" check never uses a time below *P*. So a token whose history entry was purged can never be accepted
//! again after the wall clock steps back: replay safety does not depend on a monotone wall clock. The price is that
//! a backward step longer than *L* refuses fresh tokens until the wall clock catches up (fail closed; counted in
//! `dropped_expired` and logged by the server at a low rate).
//!
//! **The restart rule** anchors on *w0* by design: it is about the start event. The token history (T8: one token,
//! one address) is lost when the gateway restarts, so a token created before the start may already have been used
//! on the previous instance and is refused. It gets **no** skew allowance: a tolerance of *s* would let a token
//! created up to *s* seconds before a crash (and possibly used then) connect a second time after the restart. The
//! price falls on availability only: while auth's clock runs behind the gateway's, its tokens are refused during
//! the first seconds after a gateway start, and the client asks for a new one. The rule only matters during the
//! first *L* seconds: after that, any token that is not expired was created after the start. Hosts pass a start
//! reading taken just before [`crate::Server::new`] (`vn-server`'s edge passes the wall clock minus one second).

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// A start reading within this many seconds of the system clock means the host runs on real time
/// ([`WallClock::Detect`]) `[INVENTED]`. Real hosts pass a reading taken a moment earlier (the edge: the wall clock
/// minus one second); simulations pass arbitrary anchors (tests use 10^6, 1.8 × 10^9 or 1.9 × 10^9). Kept small,
/// because a simulation whose anchor happens to lie within the window of the real date is resolved to the system
/// clock: hosts should state [`WallClock::System`] or [`WallClock::Simulated`] explicitly.
pub const DETECT_WINDOW_SECS: u64 = 60;

/// Where a gateway reads Unix time for token and route-ticket expiry.
#[derive(Clone, Default)]
pub enum WallClock {
    /// Decided once when the server starts: [`WallClock::System`] if the start reading the host passed is within
    /// [`DETECT_WINDOW_SECS`] of the system clock, else [`WallClock::Simulated`]. A real host passes a fresh
    /// reading and gets the system clock; a simulation passes its own anchor and keeps it. Hosts should prefer the
    /// explicit variants.
    #[default]
    Detect,
    /// The operating system's real-time clock, read at every check (production gateways).
    System,
    /// The start reading advanced by the `Instant`s the host passes (deterministic simulations and tests). A real
    /// host must not use it: real wall-clock steps are invisible to it, and auth's tokens drift out of range.
    Simulated,
    /// A host function of the host's `Instant` returning Unix seconds (tests that step the wall clock; hosts with
    /// their own time service).
    Custom(Arc<dyn Fn(Instant) -> u64 + Send + Sync>),
}

impl WallClock {
    /// A [`WallClock::Custom`] from a function.
    pub fn custom(f: impl Fn(Instant) -> u64 + Send + Sync + 'static) -> Self {
        WallClock::Custom(Arc::new(f))
    }
}

impl core::fmt::Debug for WallClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            WallClock::Detect => "Detect",
            WallClock::System => "System",
            WallClock::Simulated => "Simulated",
            WallClock::Custom(_) => "Custom",
        })
    }
}

/// What a [`TokenClock`] resolved its [`WallClock`] to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallSource {
    /// The system real-time clock.
    System,
    /// The start reading advanced by monotonic time.
    Simulated,
    /// A host function.
    Custom,
}

/// The system real-time clock in Unix seconds (0 before 1970).
pub fn system_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Clone)]
enum Source {
    System,
    Simulated,
    Custom(Arc<dyn Fn(Instant) -> u64 + Send + Sync>),
}

/// One reading of a [`TokenClock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// The current wall clock (Unix seconds).
    pub wall: u64,
    /// The highest time the token history was purged at (Unix seconds).
    pub purged: u64,
}

impl Reading {
    /// The time the "expired" check uses: never below a purge, so a backward step cannot revive a purged token.
    pub fn accept_now(self) -> u64 {
        self.wall.max(self.purged)
    }
}

/// Why a token's times were refused ([`check_token_time`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTimeRefusal {
    /// The token expired.
    Expired,
    /// The expiry is further ahead than the longest lifetime plus the skew.
    BeyondCeiling,
    /// The token was created at or before the second the server started (restart rule, no skew allowance).
    BeforeStart,
}

/// The gateway's time rules for a connect token with `expiry` (module docs).
pub fn check_token_time(
    expiry: u64,
    r: Reading,
    start_unix: u64,
    max_lifetime_secs: u64,
    max_skew_secs: u64,
) -> Result<(), TokenTimeRefusal> {
    if expiry <= r.accept_now() {
        return Err(TokenTimeRefusal::Expired);
    }
    if expiry
        > r.wall
            .saturating_add(max_lifetime_secs)
            .saturating_add(max_skew_secs)
    {
        return Err(TokenTimeRefusal::BeyondCeiling);
    }
    if expiry.saturating_sub(max_lifetime_secs) <= start_unix {
        return Err(TokenTimeRefusal::BeforeStart);
    }
    Ok(())
}

/// A gateway's token clock: the configured wall source, the start reading, the purge floor and step detection.
#[derive(Clone)]
pub struct TokenClock {
    source: Source,
    start: Instant,
    start_unix: u64,
    purged: u64,
    last: Option<(Instant, u64)>,
    step_threshold_secs: u64,
    steps: u64,
    last_step_secs: i64,
}

impl core::fmt::Debug for TokenClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenClock")
            .field("source", &self.source())
            .field("start_unix", &self.start_unix)
            .field("purged", &self.purged)
            .field("steps", &self.steps)
            .finish_non_exhaustive()
    }
}

impl TokenClock {
    /// A clock for a server started at `now` whose host read `start_unix` (Unix seconds). A wall step larger than
    /// `step_threshold_secs` against the monotonic clock is counted ([`TokenClock::steps`]).
    pub fn new(clock: &WallClock, now: Instant, start_unix: u64, step_threshold_secs: u64) -> Self {
        let source = match clock {
            WallClock::System => Source::System,
            WallClock::Simulated => Source::Simulated,
            WallClock::Custom(f) => Source::Custom(f.clone()),
            WallClock::Detect => {
                if system_unix_secs().abs_diff(start_unix) <= DETECT_WINDOW_SECS {
                    Source::System
                } else {
                    Source::Simulated
                }
            }
        };
        Self {
            source,
            start: now,
            start_unix,
            purged: 0,
            last: None,
            step_threshold_secs,
            steps: 0,
            last_step_secs: 0,
        }
    }

    /// The resolved source.
    pub fn source(&self) -> WallSource {
        match self.source {
            Source::System => WallSource::System,
            Source::Simulated => WallSource::Simulated,
            Source::Custom(_) => WallSource::Custom,
        }
    }

    /// The start reading (restart rule).
    pub fn start_unix(&self) -> u64 {
        self.start_unix
    }

    /// Wall steps against the monotonic clock seen so far (each larger than the threshold).
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// The size of the last counted step in seconds (positive: forward).
    pub fn last_step_secs(&self) -> i64 {
        self.last_step_secs
    }

    fn raw(&self, now: Instant) -> u64 {
        match &self.source {
            Source::System => system_unix_secs(),
            Source::Simulated => self
                .start_unix
                .saturating_add(now.saturating_duration_since(self.start).as_secs()),
            Source::Custom(f) => f(now),
        }
    }

    /// Reads the wall clock at `now`.
    pub fn read(&mut self, now: Instant) -> Reading {
        let wall = self.raw(now);
        if let Some((at, prev)) = self.last
            && now >= at
        {
            // Both sides are whole seconds: a difference of 1 is truncation, not a step.
            let mono = i128::from(now.saturating_duration_since(at).as_secs());
            let delta = i128::from(wall)
                .saturating_sub(i128::from(prev))
                .saturating_sub(mono);
            if delta.unsigned_abs() > u128::from(self.step_threshold_secs.max(1)) {
                self.steps = self.steps.saturating_add(1);
                self.last_step_secs =
                    i64::try_from(delta).unwrap_or(if delta < 0 { i64::MIN } else { i64::MAX });
            }
        }
        if self.last.is_none_or(|(at, _)| now >= at) {
            self.last = Some((now, wall));
        }
        Reading {
            wall,
            purged: self.purged,
        }
    }

    /// The token history was purged (or may have been) at `unix`: acceptance never uses an earlier time.
    pub fn note_purged(&mut self, unix: u64) {
        self.purged = self.purged.max(unix);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::*;

    const L: u64 = 30;
    const S: u64 = 2;

    fn r(wall: u64) -> Reading {
        Reading { wall, purged: 0 }
    }

    #[test]
    fn rules_match_the_table() {
        let start = 1_000;
        // A fresh full-lifetime token.
        assert_eq!(check_token_time(1_100 + L, r(1_100), start, L, S), Ok(()));
        // Expired at the second it expires.
        assert_eq!(
            check_token_time(1_100, r(1_100), start, L, S),
            Err(TokenTimeRefusal::Expired)
        );
        // Ceiling: auth up to S ahead is fine, more is not.
        assert_eq!(
            check_token_time(1_100 + L + S, r(1_100), start, L, S),
            Ok(())
        );
        assert_eq!(
            check_token_time(1_100 + L + S + 1, r(1_100), start, L, S),
            Err(TokenTimeRefusal::BeyondCeiling)
        );
        // Restart rule: created after the start second passes; at or before it never, whatever the skew.
        assert_eq!(
            check_token_time(start + 1 + L, r(start + 1), start, L, S),
            Ok(())
        );
        for created in [start, start - 1, start - S, start - S - 1] {
            assert_eq!(
                check_token_time(created + L, r(start + 1), start, L, S),
                Err(TokenTimeRefusal::BeforeStart),
                "created {} s before the start",
                start - created
            );
        }
        // The purge floor wins over a wall clock that stepped back.
        let back = Reading {
            wall: 1_090,
            purged: 1_100,
        };
        assert_eq!(
            check_token_time(1_095, back, start, L, S),
            Err(TokenTimeRefusal::Expired)
        );
        assert_eq!(check_token_time(1_101, back, start, L, S), Ok(()));
    }

    #[test]
    fn detect_picks_the_system_clock_only_for_a_real_reading() {
        let t0 = Instant::now();
        let real = system_unix_secs();
        assert_eq!(
            TokenClock::new(&WallClock::Detect, t0, real.saturating_sub(1), S).source(),
            WallSource::System
        );
        assert_eq!(
            TokenClock::new(&WallClock::Detect, t0, 1_000_000, S).source(),
            WallSource::Simulated
        );
        assert_eq!(
            TokenClock::new(&WallClock::System, t0, 1_000_000, S).source(),
            WallSource::System
        );
    }

    #[test]
    fn simulated_follows_the_host_instants_and_custom_follows_its_function() {
        let t0 = Instant::now();
        let mut c = TokenClock::new(&WallClock::Simulated, t0, 5_000, S);
        assert_eq!(c.read(t0 + Duration::from_secs(42)).wall, 5_042);
        let wall = Arc::new(AtomicU64::new(7_000));
        let w2 = wall.clone();
        let mut c = TokenClock::new(
            &WallClock::custom(move |_| w2.load(Ordering::Relaxed)),
            t0,
            7_000,
            S,
        );
        assert_eq!(c.read(t0).wall, 7_000);
        wall.store(7_005, Ordering::Relaxed);
        // A +5 s step within one monotonic second is counted.
        assert_eq!(c.read(t0 + Duration::from_millis(10)).wall, 7_005);
        assert_eq!((c.steps(), c.last_step_secs()), (1, 5));
        // Ordinary progress is not a step.
        wall.store(7_015, Ordering::Relaxed);
        c.read(t0 + Duration::from_secs(10));
        assert_eq!(c.steps(), 1);
    }

    #[test]
    fn purge_floor_only_rises() {
        let t0 = Instant::now();
        let mut c = TokenClock::new(&WallClock::Simulated, t0, 100, S);
        c.note_purged(150);
        c.note_purged(120);
        assert_eq!(c.read(t0).accept_now(), 150);
    }
}
