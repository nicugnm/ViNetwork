// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ticks and time (contracts rev 3 §2.5 `Tick` row; ADR-0002 §D7 tick 30 Hz; §3.3 B8 local monotonic time).
//!
//! - [`Tick`] is `floor((t − t0) × 30)` with `t0` recorded in the ConsensusLog; u64 in memory and on the bus.
//! - [`WireTick`] is the u32 form used on the client wire (ADR-0002 §D5); [`WireTick::extend`] recovers the full tick
//!   with serial-number arithmetic relative to a nearby reference tick.
//! - [`TickSpan`] is a non-negative number of ticks; [`UnixMillis`] is a wall-clock timestamp (expiries, records).
//!
//! Lease timing uses the local monotonic clock (`std::time::Instant`, B8); these types never read a clock except
//! [`UnixMillis::now`] and [`ClusterClock::now`] (which reads the local monotonic clock, never the wall clock).
//!
//! ## Cluster time (W3code-1, T4code-22)
//!
//! A world has **one** timeline, owned by the cell manager, and no process derives it from the wall clock:
//!
//! - [`ClusterEpoch`] is what the cell manager publishes: the host's shared monotonic clock (Linux
//!   `CLOCK_MONOTONIC`, the same in every process of the host) at world position zero, and the tick rate. A child
//!   derives its ticks from its own reading of that clock plus the epoch, so a child started at any time agrees with
//!   every other process to the millisecond however often the wall clock steps.
//! - [`Timeline`] is the pure mapping "local monotonic instant → world position" with **bounded slew**: a
//!   correction is applied at no more than [`MAX_SLEW_PPM`] (ticks never repeat or run backwards), except that a clock
//!   found more than [`STEP_FORWARD_AFTER`] behind steps forward at once.
//! - [`ClusterClock`] is a `Copy` handle to one shared [`Timeline`] (every copy sees the same corrections); its tick
//!   reads are clamped below the committed horizon (HELD beyond it) and never decrease (ADR-0012 D5, F1, F4).
//!
//! The wall clock is used only for display (t0, the world's creation time) and for token expiries with a skew
//! tolerance; never to place a tick.

use core::fmt;
use core::time::Duration;
use std::sync::{Mutex, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

/// Simulation tick rate in Hz (ADR-0002 §D7, ADR-0003).
pub const TICK_HZ: u32 = 30;

const NANOS_PER_SEC: u128 = 1_000_000_000;

/// A world tick: `floor((t − t0) × 30)` (contracts §2.5). Monotonic; never reused.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Tick(u64);

impl Tick {
    /// Tick 0 (`t0`).
    pub const ZERO: Tick = Tick(0);
    /// The largest representable tick.
    pub const MAX: Tick = Tick(u64::MAX);

    /// Wraps a raw tick number.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }
    /// The raw tick number.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The tick containing the instant `since_t0` after `t0`: `floor(since_t0 × 30)`, saturating at [`Tick::MAX`].
    pub fn from_elapsed(since_t0: Duration) -> Self {
        let scaled = since_t0.as_nanos().saturating_mul(u128::from(TICK_HZ));
        let ticks = scaled.checked_div(NANOS_PER_SEC).unwrap_or(0);
        Self(u64::try_from(ticks).unwrap_or(u64::MAX))
    }

    /// The offset from `t0` at which this tick starts, rounded up to the next nanosecond so that
    /// `Tick::from_elapsed(t.start_offset()) == t`.
    pub fn start_offset(self) -> Duration {
        let nanos = u128::from(self.0).saturating_mul(NANOS_PER_SEC);
        let hz = u128::from(TICK_HZ);
        let whole = nanos.checked_div(hz).unwrap_or(0);
        let rem = nanos.checked_rem(hz).unwrap_or(0);
        let ceil = if rem == 0 {
            whole
        } else {
            whole.saturating_add(1)
        };
        let secs = u64::try_from(ceil.checked_div(NANOS_PER_SEC).unwrap_or(0)).unwrap_or(u64::MAX);
        let sub = u32::try_from(ceil.checked_rem(NANOS_PER_SEC).unwrap_or(0)).unwrap_or(0);
        Duration::new(secs, sub)
    }

    /// `self + span`, or `None` on overflow.
    pub const fn checked_add(self, span: TickSpan) -> Option<Self> {
        match self.0.checked_add(span.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
    /// `self + span`, saturating at [`Tick::MAX`].
    pub const fn saturating_add(self, span: TickSpan) -> Self {
        Self(self.0.saturating_add(span.0))
    }
    /// `self − span`, saturating at [`Tick::ZERO`].
    pub const fn saturating_sub(self, span: TickSpan) -> Self {
        Self(self.0.saturating_sub(span.0))
    }
    /// The span from `earlier` to `self`, or `None` if `earlier` is later than `self`.
    pub const fn checked_since(self, earlier: Tick) -> Option<TickSpan> {
        match self.0.checked_sub(earlier.0) {
            Some(v) => Some(TickSpan(v)),
            None => None,
        }
    }
    /// The next tick, or `None` at [`Tick::MAX`].
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
    /// The low 32 bits, as sent on the client wire (ADR-0002 §D5).
    pub const fn to_wire(self) -> WireTick {
        WireTick(self.0 as u32)
    }
}

impl fmt::Debug for Tick {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tick({})", self.0)
    }
}
impl fmt::Display for Tick {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl Encode for Tick {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u64(self.0)
    }
}
impl<'de> Decode<'de> for Tick {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_u64()?))
    }
}

/// A non-negative number of ticks.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TickSpan(u64);

impl TickSpan {
    /// Zero ticks.
    pub const ZERO: TickSpan = TickSpan(0);

    /// A span of `ticks` ticks.
    pub const fn from_ticks(ticks: u64) -> Self {
        Self(ticks)
    }
    /// A span of exactly `secs` seconds (`secs × 30` ticks, saturating).
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(TICK_HZ as u64))
    }
    /// The smallest span that covers `d` (rounded up to whole ticks, saturating).
    pub fn from_duration_ceil(d: Duration) -> Self {
        let scaled = d.as_nanos().saturating_mul(u128::from(TICK_HZ));
        let whole = scaled.checked_div(NANOS_PER_SEC).unwrap_or(0);
        let rem = scaled.checked_rem(NANOS_PER_SEC).unwrap_or(0);
        let ticks = if rem == 0 {
            whole
        } else {
            whole.saturating_add(1)
        };
        Self(u64::try_from(ticks).unwrap_or(u64::MAX))
    }
    /// The number of ticks.
    pub const fn get(self) -> u64 {
        self.0
    }
    /// The span as wall time (`ticks / 30` seconds, rounded down to the nanosecond).
    pub fn as_duration(self) -> Duration {
        let nanos = u128::from(self.0).saturating_mul(NANOS_PER_SEC);
        let total = nanos.checked_div(u128::from(TICK_HZ)).unwrap_or(0);
        let secs = u64::try_from(total.checked_div(NANOS_PER_SEC).unwrap_or(0)).unwrap_or(u64::MAX);
        let sub = u32::try_from(total.checked_rem(NANOS_PER_SEC).unwrap_or(0)).unwrap_or(0);
        Duration::new(secs, sub)
    }
    /// `self + other`, saturating.
    pub const fn saturating_add(self, other: TickSpan) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

impl fmt::Debug for TickSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TickSpan({})", self.0)
    }
}
impl Encode for TickSpan {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u64(self.0)
    }
}
impl<'de> Decode<'de> for TickSpan {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_u64()?))
    }
}

/// The u32 wire form of a [`Tick`] (contracts §2.5: "u64 (u32 wire)").
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct WireTick(u32);

impl WireTick {
    /// Wraps a raw wire tick.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }
    /// The raw wire tick.
    pub const fn get(self) -> u32 {
        self.0
    }
    /// Recovers the full tick whose low 32 bits are `self` and that is closest to `reference`
    /// (serial-number arithmetic, valid while the true tick is within ±2^31 ticks ≈ 2.27 years of the reference).
    /// Returns `None` if the result would fall outside the u64 range.
    pub const fn extend(self, reference: Tick) -> Option<Tick> {
        let low = reference.0 as u32;
        let delta = self.0.wrapping_sub(low) as i32;
        match reference.0.checked_add_signed(delta as i64) {
            Some(v) => Some(Tick(v)),
            None => None,
        }
    }
}

impl fmt::Debug for WireTick {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WireTick({})", self.0)
    }
}
impl Encode for WireTick {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u32(self.0)
    }
}
impl<'de> Decode<'de> for WireTick {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_u32()?))
    }
}

/// Wall-clock milliseconds since the Unix epoch (UTC). Used for expiries and records, never for lease timing (B8).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UnixMillis(u64);

impl UnixMillis {
    /// The Unix epoch.
    pub const EPOCH: UnixMillis = UnixMillis(0);

    /// Wraps raw milliseconds.
    pub const fn new(millis: u64) -> Self {
        Self(millis)
    }
    /// Raw milliseconds.
    pub const fn get(self) -> u64 {
        self.0
    }
    /// The current wall-clock time; clocks before 1970 read as [`UnixMillis::EPOCH`].
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now()).unwrap_or(Self::EPOCH)
    }
    /// Converts a [`SystemTime`]; `None` before the epoch or beyond u64 milliseconds.
    pub fn from_system_time(t: SystemTime) -> Option<Self> {
        let d = t.duration_since(UNIX_EPOCH).ok()?;
        u64::try_from(d.as_millis()).ok().map(Self)
    }
    /// `self + d`, saturating.
    pub fn saturating_add(self, d: Duration) -> Self {
        Self(
            self.0
                .saturating_add(u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        )
    }
    /// Time from `earlier` to `self`; zero if `earlier` is later.
    pub const fn saturating_since(self, earlier: UnixMillis) -> Duration {
        Duration::from_millis(self.0.saturating_sub(earlier.0))
    }
    /// True if `self` is strictly before `other`.
    pub const fn is_before(self, other: UnixMillis) -> bool {
        self.0 < other.0
    }
}

impl fmt::Debug for UnixMillis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnixMillis({})", self.0)
    }
}
impl Encode for UnixMillis {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u64(self.0)
    }
}
impl<'de> Decode<'de> for UnixMillis {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_u64()?))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Cluster time (W3code-1, T4code-22)
// ---------------------------------------------------------------------------------------------------------------

/// Most a [`Timeline`] slews, in parts per million of elapsed local time `[INVENTED]` (5 %: one second of
/// correction per 20 s). B8's drift check sees a slewing node as drifting and refuses it new leases until it is back
/// on the cluster timeline, which is the point.
pub const MAX_SLEW_PPM: u32 = 50_000;
/// A clock found further **behind** the reference than this steps forward at once instead of slewing
/// `[INVENTED]` (its ticks skip, they never repeat). A clock ahead of the reference only ever slews back.
pub const STEP_FORWARD_AFTER: Duration = Duration::from_secs(1);
/// Largest correction one observation applies `[INVENTED]` (bounds the effect of one wrong answer).
pub const MAX_CORRECTION: Duration = Duration::from_secs(3600);
/// A reference answer corrects the clock only when it proves an error beyond this `[INVENTED]` (one tick: heartbeat
/// answers carry whole ticks, so smaller errors are not observable from them).
pub const REFERENCE_TOLERANCE: Duration = Duration::from_nanos(1_000_000_000 / TICK_HZ as u64);

const NANOS_PER_MILLI: i128 = 1_000_000;
const PPM: i128 = 1_000_000;
const EPOCH_TAG: u64 = 0xC1;
const EPOCH_ORIGIN_BITS: u32 = 48;
const EPOCH_ORIGIN_BIAS: i64 = 1 << 47;
const EPOCH_ORIGIN_MASK: u64 = (1 << EPOCH_ORIGIN_BITS) - 1;

/// Why a published cluster epoch cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EpochError {
    /// Nothing was published (0).
    #[error("no cluster epoch published")]
    Missing,
    /// The value is a wall-clock t0 (an older cell manager), not a cluster epoch.
    #[error("a wall-clock t0, not a cluster epoch")]
    WallClock,
    /// The published tick rate is not this build's [`TICK_HZ`].
    #[error("tick rate {0} Hz is not this build's tick rate")]
    TickRate(u32),
    /// The origin lies outside the representable ±4,400 years.
    #[error("cluster epoch out of range")]
    Range,
}

/// One reading of the host's shared monotonic clock (Linux `CLOCK_MONOTONIC`: the same value in every process of the
/// host) together with the local [`Instant`] taken at the same moment. The reading itself is host code (vn-server,
/// `vn_cell_worker::driver::host_sample`); tests inject samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSample {
    /// The local monotonic instant.
    pub instant: Instant,
    /// The host's shared monotonic clock at `instant`, in nanoseconds.
    pub mono_ns: u64,
}

/// The cluster time source the cell manager publishes (B8, W3code-1): the host's shared monotonic clock reading at
/// world position zero, in whole milliseconds, and the tick rate.
///
/// Every process of the host derives the same world position from it with its own monotonic reading
/// ([`ClusterEpoch::world_at`]); the wall clock plays no part, so wall-clock steps cannot split the cluster's ticks.
/// The origin may lie before the host booted (a world older than this boot): it is signed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClusterEpoch {
    origin_ms: i64,
    tick_hz: u32,
}

impl ClusterEpoch {
    /// The epoch whose world position is `world` when the host clock reads `host_mono_ns`. The origin is rounded
    /// down to whole milliseconds, so [`ClusterEpoch::world_at`] gives at most 1 ms more than `world`, never less.
    pub fn at(host_mono_ns: u64, world: Duration) -> Result<Self, EpochError> {
        let world_ns = i128::try_from(world.as_nanos()).map_err(|_| EpochError::Range)?;
        let origin_ns = i128::from(host_mono_ns).saturating_sub(world_ns);
        let origin_ms = origin_ns
            .checked_div_euclid(NANOS_PER_MILLI)
            .ok_or(EpochError::Range)?;
        Self::new(i64::try_from(origin_ms).map_err(|_| EpochError::Range)?)
    }
    /// An epoch with origin `origin_ms` at this build's tick rate.
    pub fn new(origin_ms: i64) -> Result<Self, EpochError> {
        if !(-EPOCH_ORIGIN_BIAS..EPOCH_ORIGIN_BIAS).contains(&origin_ms) {
            return Err(EpochError::Range);
        }
        Ok(Self {
            origin_ms,
            tick_hz: TICK_HZ,
        })
    }
    /// The host monotonic reading (ms) at world position zero.
    pub const fn origin_ms(self) -> i64 {
        self.origin_ms
    }
    /// The published tick rate (Hz).
    pub const fn tick_hz(self) -> u32 {
        self.tick_hz
    }
    /// The world position (time since t0 on the cluster timeline) when the host clock reads `host_mono_ns`; zero
    /// before the origin.
    pub fn world_at(self, host_mono_ns: u64) -> Duration {
        let origin_ns = i128::from(self.origin_ms).saturating_mul(NANOS_PER_MILLI);
        let ns = i128::from(host_mono_ns).saturating_sub(origin_ns);
        Duration::from_nanos(u64::try_from(ns.max(0)).unwrap_or(u64::MAX))
    }
    /// The 64-bit published form: tag `0xC1` (bits 63..56), tick rate (55..48), origin + 2^47 (47..0). Zero and a
    /// plain wall-clock millisecond count (top byte zero) never decode as an epoch.
    pub fn pack(self) -> u64 {
        let biased = self.origin_ms.saturating_add(EPOCH_ORIGIN_BIAS);
        let origin = u64::try_from(biased).unwrap_or(0) & EPOCH_ORIGIN_MASK;
        let hz = u64::from(self.tick_hz) & 0xff;
        (EPOCH_TAG << 56) | (hz << EPOCH_ORIGIN_BITS) | origin
    }
    /// Decodes [`ClusterEpoch::pack`]'s form; refuses a missing value, a wall-clock t0 and a foreign tick rate.
    pub fn unpack(raw: u64) -> Result<Self, EpochError> {
        if raw == 0 {
            return Err(EpochError::Missing);
        }
        if raw >> 56 != EPOCH_TAG {
            return Err(EpochError::WallClock);
        }
        let hz = u32::try_from((raw >> EPOCH_ORIGIN_BITS) & 0xff).unwrap_or(0);
        if hz != TICK_HZ {
            return Err(EpochError::TickRate(hz));
        }
        let origin = i64::try_from(raw & EPOCH_ORIGIN_MASK).map_err(|_| EpochError::Range)?;
        Self::new(origin.saturating_sub(EPOCH_ORIGIN_BIAS))
    }
}

impl fmt::Debug for ClusterEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClusterEpoch(origin {} ms, {} Hz)",
            self.origin_ms, self.tick_hz
        )
    }
}

/// What a correction did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Steer {
    /// Nothing: the error was within tolerance.
    Kept,
    /// The clock slews by this many nanoseconds (negative: back) at [`MAX_SLEW_PPM`].
    Slewing(i64),
    /// The clock stepped forward by this many nanoseconds.
    Stepped(i64),
}

/// The world timeline on one process's monotonic clock, with bounded slew (pure: every method takes the local
/// instant; nothing here reads a clock).
///
/// `world(t) = base + (t − anchor) + c(t)`, where the correction `c` moves from `from` (in force at `since`) towards
/// `to` by at most [`MAX_SLEW_PPM`] of the elapsed time. `world` never decreases, so ticks never repeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeline {
    anchor: Instant,
    base: i128,
    from: i128,
    to: i128,
    since: i128,
    corrections: u64,
}

fn to_i128(d: Duration) -> i128 {
    i128::try_from(d.as_nanos()).unwrap_or(i128::MAX)
}

impl Timeline {
    /// A timeline at world position `world` at local instant `anchor`.
    pub fn new(anchor: Instant, world: Duration) -> Self {
        Self {
            anchor,
            base: to_i128(world),
            from: 0,
            to: 0,
            since: 0,
            corrections: 0,
        }
    }
    /// The timeline a published epoch gives this process, from one host sample.
    pub fn from_epoch(epoch: ClusterEpoch, sample: HostSample) -> Self {
        Self::new(sample.instant, epoch.world_at(sample.mono_ns))
    }

    fn local(&self, at: Instant) -> i128 {
        match at.checked_duration_since(self.anchor) {
            Some(d) => to_i128(d),
            None => to_i128(self.anchor.saturating_duration_since(at)).saturating_neg(),
        }
    }
    fn correction(&self, d: i128) -> i128 {
        if d <= self.since {
            return self.from;
        }
        let span = d
            .saturating_sub(self.since)
            .saturating_mul(i128::from(MAX_SLEW_PPM))
            .checked_div(PPM)
            .unwrap_or(0);
        let want = self.to.saturating_sub(self.from);
        self.from
            .saturating_add(want.clamp(span.saturating_neg(), span))
    }
    fn world_ns(&self, d: i128) -> i128 {
        self.base
            .saturating_add(d)
            .saturating_add(self.correction(d))
    }
    fn instant_at(&self, d: i128) -> Instant {
        let mag = Duration::from_nanos(u64::try_from(d.saturating_abs()).unwrap_or(u64::MAX));
        if d >= 0 {
            self.anchor.checked_add(mag).unwrap_or(self.anchor)
        } else {
            self.anchor.checked_sub(mag).unwrap_or(self.anchor)
        }
    }

    /// The world position (time since t0 on the cluster timeline) at local instant `at`; zero before t0.
    pub fn world_at(&self, at: Instant) -> Duration {
        let ns = self.world_ns(self.local(at)).max(0);
        Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX))
    }
    /// The world position in signed microseconds (B8 offsets).
    pub fn world_us(&self, at: Instant) -> i64 {
        let us = self
            .world_ns(self.local(at))
            .checked_div(1_000)
            .unwrap_or(0);
        i64::try_from(us).unwrap_or(if us < 0 { i64::MIN } else { i64::MAX })
    }
    /// The tick at local instant `at`.
    pub fn tick_at(&self, at: Instant) -> Tick {
        Tick::from_elapsed(self.world_at(at))
    }
    /// The earliest local instant at which the world position is at least `world`.
    pub fn instant_of(&self, world: Duration) -> Instant {
        let w = to_i128(world);
        let at_since = self.world_ns(self.since);
        let rate = i128::from(MAX_SLEW_PPM);
        let want = self.to.saturating_sub(self.from);
        let mut d = if w <= at_since {
            w.saturating_sub(self.base).saturating_sub(self.from)
        } else {
            // End of the slew: |want| / rate of elapsed time (rounded up).
            let slew_len = want
                .saturating_abs()
                .saturating_mul(PPM)
                .saturating_add(rate.saturating_sub(1))
                .checked_div(rate)
                .unwrap_or(0);
            let after = w.saturating_sub(self.base).saturating_sub(self.to);
            if after >= self.since.saturating_add(slew_len) {
                after
            } else {
                // While slewing the slope is 1 ± rate: x × (PPM ± rate) / PPM ≥ w − world(since).
                let slope = if want >= 0 {
                    PPM.saturating_add(rate)
                } else {
                    PPM.saturating_sub(rate)
                };
                let need = w.saturating_sub(at_since).saturating_mul(PPM);
                let x = need
                    .saturating_add(slope.saturating_sub(1))
                    .checked_div(slope)
                    .unwrap_or(0);
                self.since.saturating_add(x)
            }
        };
        // Integer rounding of the correction can leave the estimate a few nanoseconds short or long.
        for _ in 0..16 {
            if self.world_ns(d) >= w {
                break;
            }
            d = d.saturating_add(1);
        }
        for _ in 0..16 {
            if self.world_ns(d.saturating_sub(1)) >= w {
                d = d.saturating_sub(1);
            } else {
                break;
            }
        }
        self.instant_at(d)
    }
    /// The local instant tick `t` starts.
    pub fn start_of(&self, t: Tick) -> Instant {
        self.instant_of(t.start_offset())
    }
    /// The correction still to be slewed at `at`, in nanoseconds (negative: back).
    pub fn pending_ns(&self, at: Instant) -> i64 {
        let left = self.to.saturating_sub(self.correction(self.local(at)));
        i64::try_from(left).unwrap_or(if left < 0 { i64::MIN } else { i64::MAX })
    }
    /// Corrections applied so far.
    pub fn corrections(&self) -> u64 {
        self.corrections
    }

    /// Shifts the timeline by `delta_ns` from `at` on (positive: the reference is ahead of this clock). More than
    /// [`STEP_FORWARD_AFTER`] forward steps at once; anything else (every backward correction) slews at
    /// [`MAX_SLEW_PPM`], replacing a correction still in progress. Clamped to [`MAX_CORRECTION`].
    pub fn steer(&mut self, at: Instant, delta_ns: i64) -> Steer {
        let cap = i64::try_from(MAX_CORRECTION.as_nanos()).unwrap_or(i64::MAX);
        let delta = delta_ns.clamp(cap.saturating_neg(), cap);
        let d = self.local(at);
        let now = self.correction(d);
        self.corrections = self.corrections.saturating_add(1);
        let step_after = i64::try_from(STEP_FORWARD_AFTER.as_nanos()).unwrap_or(i64::MAX);
        let target = now.saturating_add(i128::from(delta));
        self.since = d;
        self.to = target;
        if delta > step_after {
            self.from = target;
            Steer::Stepped(delta)
        } else {
            self.from = now;
            Steer::Slewing(delta)
        }
    }

    /// The error of this clock against a reference that answered `tick` at some instant between `sent` and
    /// `received` (a heartbeat answer), in nanoseconds (positive: the reference is ahead), if the answer proves an
    /// error beyond [`REFERENCE_TOLERANCE`]. The smallest correction consistent with the answer is returned, so an
    /// answer never over-corrects.
    pub fn reference_error(&self, tick: Tick, sent: Instant, received: Instant) -> Option<i64> {
        let (sent, received) = if received < sent {
            (received, sent)
        } else {
            (sent, received)
        };
        let ref_lo = to_i128(tick.start_offset());
        let ref_hi = to_i128(tick.next().unwrap_or(Tick::MAX).start_offset());
        let ours_lo = self.world_ns(self.local(sent));
        let ours_hi = self.world_ns(self.local(received));
        let lo = ref_lo.saturating_sub(ours_hi);
        let hi = ref_hi.saturating_sub(ours_lo);
        let tol = to_i128(REFERENCE_TOLERANCE);
        let err = if lo > tol {
            lo
        } else if hi < tol.saturating_neg() {
            hi
        } else {
            return None;
        };
        Some(i64::try_from(err).unwrap_or(if err < 0 { i64::MIN } else { i64::MAX }))
    }

    /// Re-anchors the timeline at `world` from `at` on, dropping any correction (the cell manager adopting the
    /// cluster's published epoch before it serves; never for a running clock, whose ticks could repeat).
    pub fn rebase(&mut self, at: Instant, world: Duration) {
        *self = Self {
            corrections: self.corrections,
            ..Self::new(at, world)
        };
    }

    /// The epoch to publish for this timeline, from one host sample.
    pub fn epoch(&self, sample: HostSample) -> Result<ClusterEpoch, EpochError> {
        ClusterEpoch::at(sample.mono_ns, self.world_at(sample.instant))
    }
}

/// The shared state behind a [`ClusterClock`].
#[derive(Debug, Clone)]
struct Shared {
    timeline: Timeline,
    /// The committed horizon (ADR-0012 D5): no tick at or beyond it is ever read. `Tick::MAX`: none known yet.
    horizon: Tick,
    /// The highest tick any reader was given (ADR-0012 F4): no reader ever sees a lower one.
    high_water: Tick,
}

impl Shared {
    fn read(&mut self, at: Instant) -> Tick {
        let raw = self.timeline.tick_at(at);
        let capped = if raw >= self.horizon {
            self.horizon.saturating_sub(TickSpan::from_ticks(1))
        } else {
            raw
        };
        let t = capped.max(self.high_water);
        self.high_water = t;
        t
    }
}

/// A `Copy` handle to one shared [`Timeline`]: the cell manager's clock in the one-process layout, or a child's
/// clock derived from the published [`ClusterEpoch`]. Every copy reads and corrects the same timeline.
///
/// Tick reads ([`ClusterClock::now`], [`ClusterClock::tick_at`]) are guarded twice (ADR-0012):
///
/// - **Horizon (D5, F1).** Once a horizon is known (the cell manager's committed clock mark, carried in heartbeat
///   answers; the cell manager sets its own), every read is clamped to `horizon − 1` and the clock is **HELD** while
///   the timeline is at or beyond it ([`ClusterClock::held`]); a later, higher horizon releases it (the ticks skip
///   forward to the timeline). So no process ticks or stamps a tick at or beyond a mark that is not committed.
/// - **Monotone (F4).** Every read is at least the highest tick any reader was given before, whatever the local
///   monotonic clock or a re-base does.
///
/// World positions ([`ClusterClock::world_at`], [`ClusterClock::world_us`]) are the raw timeline: the B8 reference,
/// the published epoch and the cell manager's horizon arithmetic use them.
///
/// The timeline is allocated once and never freed (so the handle can be `Copy`): create one per process role, not
/// per tick or per message.
#[derive(Clone, Copy)]
pub struct ClusterClock {
    cell: &'static Mutex<Shared>,
}

/// How long a reader waits before it checks a HELD clock again ([`ClusterClock::start_of`] of a tick at or beyond the
/// horizon) `[INVENTED]`.
pub const HELD_RECHECK: Duration = Duration::from_millis(100);

impl ClusterClock {
    /// A shared clock over `timeline` (one allocation for the life of the process), with no horizon yet.
    pub fn new(timeline: Timeline) -> Self {
        Self {
            cell: Box::leak(Box::new(Mutex::new(Shared {
                timeline,
                horizon: Tick::MAX,
                high_water: Tick::ZERO,
            }))),
        }
    }
    /// The clock a published epoch gives this process.
    pub fn from_epoch(epoch: ClusterEpoch, sample: HostSample) -> Self {
        Self::new(Timeline::from_epoch(epoch, sample))
    }
    fn with<R>(&self, f: impl FnOnce(&mut Shared) -> R) -> R {
        let mut g = self.cell.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut g)
    }
    /// The current tick (local monotonic clock; never the wall clock), clamped below the horizon and never below a
    /// tick read before.
    pub fn now(&self) -> Tick {
        self.tick_at(Instant::now())
    }
    /// The tick at local instant `at`, clamped below the horizon and never below a tick read before (so an `at`
    /// earlier than a previous read gives that read's tick).
    pub fn tick_at(&self, at: Instant) -> Tick {
        self.with(|s| s.read(at))
    }
    /// The raw timeline's world position at local instant `at` (not clamped).
    pub fn world_at(&self, at: Instant) -> Duration {
        self.with(|s| s.timeline.world_at(at))
    }
    /// The raw world position at `at` in signed microseconds (B8).
    pub fn world_us(&self, at: Instant) -> i64 {
        self.with(|s| s.timeline.world_us(at))
    }
    /// The local instant tick `t` starts. A tick at or beyond the horizon does not start until a higher horizon is
    /// known: the answer is [`HELD_RECHECK`] from now, so a driver sleeping until it wakes to check again.
    pub fn start_of(&self, t: Tick) -> Instant {
        self.with(|s| {
            if t >= s.horizon {
                let now = Instant::now();
                now.checked_add(HELD_RECHECK).unwrap_or(now)
            } else {
                s.timeline.start_of(t)
            }
        })
    }
    /// See [`Timeline::steer`].
    pub fn steer(&self, at: Instant, delta_ns: i64) -> Steer {
        self.with(|s| s.timeline.steer(at, delta_ns))
    }
    /// Corrects this clock from a reference's answer (see [`Timeline::reference_error`]); returns what it did.
    pub fn observe_reference(&self, tick: Tick, sent: Instant, received: Instant) -> Steer {
        self.with(|s| match s.timeline.reference_error(tick, sent, received) {
            Some(err) => s.timeline.steer(received, err),
            None => Steer::Kept,
        })
    }
    /// Raises the horizon to `horizon` (ADR-0012 D5: the reference's committed clock mark). Never lowers it; returns
    /// true if it rose.
    ///
    /// Zero and [`Tick::MAX`] say "the reference knows no horizon" (`Tick::MAX` is what a version-1 `HeartbeatAck`
    /// decodes to, and this clock's own "none known yet") and are ignored: "none known" never replaces a known
    /// horizon, so it can never lift the clamp (ADR-0012 F1, W6code-23).
    pub fn observe_horizon(&self, horizon: Tick) -> bool {
        if horizon == Tick::ZERO || horizon == Tick::MAX {
            return false;
        }
        self.with(|s| {
            if s.horizon != Tick::MAX && horizon <= s.horizon {
                return false;
            }
            s.horizon = horizon;
            true
        })
    }
    /// The horizon, if one is known.
    pub fn horizon(&self) -> Option<Tick> {
        self.with(|s| (s.horizon != Tick::MAX).then_some(s.horizon))
    }
    /// True while the timeline is at or beyond the horizon at `at` (HELD: reads are clamped to `horizon − 1`).
    pub fn held_at(&self, at: Instant) -> bool {
        self.with(|s| s.timeline.tick_at(at) >= s.horizon)
    }
    /// True while the clock is HELD now.
    pub fn held(&self) -> bool {
        self.held_at(Instant::now())
    }
    /// The highest tick any reader was given (F4).
    pub fn high_water(&self) -> Tick {
        self.with(|s| s.high_water)
    }
    /// See [`Timeline::rebase`]. The horizon and the high-water tick stay: a re-base before serving (cm open) leaves
    /// both untouched, and one that would move reads back is held at the high-water tick instead.
    pub fn rebase(&self, at: Instant, world: Duration) {
        self.with(|s| s.timeline.rebase(at, world));
    }
    /// The epoch to publish for this clock, from one host sample.
    pub fn epoch(&self, sample: HostSample) -> Result<ClusterEpoch, EpochError> {
        self.with(|s| s.timeline.epoch(sample))
    }
    /// A copy of the timeline.
    pub fn snapshot(&self) -> Timeline {
        self.with(|s| s.timeline.clone())
    }
    /// True if both handles share one timeline.
    pub fn same_as(&self, other: &ClusterClock) -> bool {
        core::ptr::eq(self.cell, other.cell)
    }
}

impl fmt::Debug for ClusterClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.with(|s| s.clone());
        f.debug_struct("ClusterClock")
            .field("timeline", &s.timeline)
            .field("horizon", &s.horizon)
            .field("high_water", &s.high_water)
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Cross-host cluster time synchronization (ADR-0012 §D6, F3/F5/F6/F9; ADR-0014 §D7)
// ---------------------------------------------------------------------------------------------------------------

/// Maximum accepted probe round-trip time (µs; 200 ms; ADR-0012 §D6).
pub const MAX_PROBE_RTT_US: u64 = 200_000;
/// Qualification uncertainty ceiling: remote host transitions `Unsynced → Synced` only when half-RTT ≤ 5 ms.
pub const QUALIFY_MAX_UNCERTAINTY_US: u64 = 5_000;
/// Minimum valid probes required before qualification (startup burst; ADR-0012 §D6).
pub const QUALIFY_MIN_SAMPLES: usize = 4;
/// Rolling minimum-RTT filter window size.
pub const TIME_FILTER_WINDOW: usize = 8;
/// Clock drift threshold (ppm) above which the host is flagged/fenced (contracts B8: > 1,000 ppm).
pub const DRIFT_REFUSAL_PPM: i64 = 1_000;
/// Default receiver tick window (F9: ±15 ticks = ±500 ms at 30 Hz).
pub const DEFAULT_RECEIVER_TICK_WINDOW: u64 = 15;

/// Remote host synchronization state (ADR-0012 §D6; ADR-0014 §D7: remote hosts start `Unsynced`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSyncState {
    /// Not yet qualified (≤ 5 ms uncertainty across ≥ 4 probes): refuses leases and simulation ticks.
    Unsynced,
    /// Qualified and actively steered against the cell manager reference.
    Synced,
    /// Drift exceeded [`DRIFT_REFUSAL_PPM`] (1,000 ppm): host must fence and exit/quarantine.
    DriftExceeded,
}

/// One four-timestamp sample from `TimeProbe`/`TimeProbeAck` or `HeartbeatAck` v2 (ADR-0012 §D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FourTimestampSample {
    /// Local monotonic transmit time (µs; t1).
    pub t1_mono_us: u64,
    /// Reference world time at receipt (µs; t2).
    pub t2_world_us: i64,
    /// Reference world time at answer transmit (µs; t3).
    pub t3_world_us: i64,
    /// Local monotonic receipt time (µs; t4).
    pub t4_mono_us: u64,
}

/// Filtered estimate produced from a valid [`FourTimestampSample`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeEstimate {
    /// Round-trip network delay `(t4 - t1) - (t3 - t2)` in µs.
    pub rtt_us: u64,
    /// Half-RTT uncertainty upper bound (`rtt_us / 2`) in µs.
    pub uncertainty_us: u64,
    /// Estimated `world_us - local_mono_us` offset in µs.
    pub offset_us: i64,
    /// Local monotonic midpoint when this sample was taken (µs).
    pub at_mono_us: u64,
}

/// Why a four-timestamp probe sample was discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeProbeError {
    /// Local or reference timestamps moved backwards.
    NonMonotonic,
    /// Reference reported unknown world time (`i64::MIN`).
    ReferenceUnknown,
    /// Round-trip exceeded [`MAX_PROBE_RTT_US`] (spike / congestion).
    RttTooHigh(u64),
}

/// Cross-host four-timestamp clock estimator and qualification gate (ADR-0012 §D6, F5/F6; ADR-0014 §D7).
#[derive(Debug, Clone)]
pub struct RemoteTimeSync {
    state: TimeSyncState,
    window: Vec<TimeEstimate>,
    valid_samples: usize,
    anchor_sample: Option<TimeEstimate>,
    last_drift_ppm: i64,
}

impl Default for RemoteTimeSync {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteTimeSync {
    /// Starts a remote host `Unsynced` (ADR-0014 §D7: never assumes same-host `ClusterEpoch`).
    pub fn new() -> Self {
        Self {
            state: TimeSyncState::Unsynced,
            window: Vec::with_capacity(TIME_FILTER_WINDOW),
            valid_samples: 0,
            anchor_sample: None,
            last_drift_ppm: 0,
        }
    }

    /// Current sync state.
    pub const fn state(&self) -> TimeSyncState {
        self.state
    }
    /// True once qualified and not drift-exceeded.
    pub const fn is_synced(&self) -> bool {
        matches!(self.state, TimeSyncState::Synced)
    }
    /// Most recently measured drift in parts per million.
    pub const fn last_drift_ppm(&self) -> i64 {
        self.last_drift_ppm
    }

    /// Minimum-RTT estimate in the rolling window (NTP clock filter).
    pub fn best_estimate(&self) -> Option<TimeEstimate> {
        self.window.iter().copied().min_by_key(|e| e.rtt_us)
    }

    /// Ingests one four-timestamp exchange sample, updates the min-RTT filter, checks drift (F5) and qualification.
    pub fn observe(&mut self, s: FourTimestampSample) -> Result<TimeEstimate, TimeProbeError> {
        if s.t2_world_us == i64::MIN || s.t3_world_us == i64::MIN {
            return Err(TimeProbeError::ReferenceUnknown);
        }
        if s.t4_mono_us < s.t1_mono_us || s.t3_world_us < s.t2_world_us {
            return Err(TimeProbeError::NonMonotonic);
        }
        let local_elapsed = i128::from(s.t4_mono_us).saturating_sub(i128::from(s.t1_mono_us));
        let ref_processing = i128::from(s.t3_world_us).saturating_sub(i128::from(s.t2_world_us));
        let rtt = local_elapsed.saturating_sub(ref_processing);
        if rtt < 0 {
            return Err(TimeProbeError::NonMonotonic);
        }
        let rtt_us = u64::try_from(rtt).unwrap_or(u64::MAX);
        if rtt_us > MAX_PROBE_RTT_US {
            return Err(TimeProbeError::RttTooHigh(rtt_us));
        }

        // offset = ((t2 - t1) + (t3 - t4)) / 2
        let d1 = i128::from(s.t2_world_us).saturating_sub(i128::from(s.t1_mono_us));
        let d2 = i128::from(s.t3_world_us).saturating_sub(i128::from(s.t4_mono_us));
        let offset = d1.saturating_add(d2) / 2;
        let offset_us = i64::try_from(offset).unwrap_or(0);
        let at_mono_us = s
            .t1_mono_us
            .saturating_add(s.t4_mono_us.saturating_sub(s.t1_mono_us) / 2);

        let est = TimeEstimate {
            rtt_us,
            uncertainty_us: rtt_us / 2,
            offset_us,
            at_mono_us,
        };

        if self.window.len() >= TIME_FILTER_WINDOW {
            self.window.remove(0);
        }
        self.window.push(est);
        self.valid_samples = self.valid_samples.saturating_add(1);

        if let Some(best) = self.best_estimate() {
            // Check sustained drift over >= 1 s baseline against anchor sample (B8 / F5).
            if let Some(anchor) = self.anchor_sample {
                let dt_us = best.at_mono_us.saturating_sub(anchor.at_mono_us);
                if dt_us >= 1_000_000 {
                    let d_off =
                        i128::from(best.offset_us).saturating_sub(i128::from(anchor.offset_us));
                    let ppm = d_off
                        .saturating_mul(1_000_000)
                        .checked_div(i128::from(dt_us))
                        .unwrap_or(0);
                    let ppm_i64 = i64::try_from(ppm).unwrap_or(i64::MAX);
                    self.last_drift_ppm = ppm_i64;
                    if ppm_i64.saturating_abs() > DRIFT_REFUSAL_PPM {
                        self.state = TimeSyncState::DriftExceeded;
                    }
                    self.anchor_sample = Some(best);
                }
            } else if best.uncertainty_us <= QUALIFY_MAX_UNCERTAINTY_US {
                self.anchor_sample = Some(best);
            }

            if self.state == TimeSyncState::Unsynced
                && self.valid_samples >= QUALIFY_MIN_SAMPLES
                && best.uncertainty_us <= QUALIFY_MAX_UNCERTAINTY_US
            {
                self.state = TimeSyncState::Synced;
            }
        }

        Ok(est)
    }

    /// Steers `clock` towards the best filtered estimate at local instant `now` (bounded slew, ADR-0012 §D6).
    pub fn steer_clock(
        &self,
        clock: &ClusterClock,
        now: Instant,
        local_mono_us: u64,
    ) -> Option<Steer> {
        let best = self.best_estimate()?;
        let target_world_us = i128::from(local_mono_us).saturating_add(i128::from(best.offset_us));
        if target_world_us < 0 {
            return None;
        }
        let target_ns = target_world_us.saturating_mul(1_000);
        let cur_ns = i128::try_from(clock.world_at(now).as_nanos()).unwrap_or(i128::MAX);
        let delta_ns = i64::try_from(target_ns.saturating_sub(cur_ns)).ok()?;
        Some(clock.steer(now, delta_ns))
    }
}

/// Receiver tick-window admission check (ADR-0012 F9): refuses peer frames stamped outside
/// `[local_tick - max_skew, local_tick + max_skew]`.
pub const fn admit_peer_tick(local_tick: Tick, peer_tick: Tick, max_skew_ticks: u64) -> bool {
    local_tick.get().abs_diff(peer_tick.get()) <= max_skew_ticks
}

#[cfg(feature = "serde")]
mod serde_impls {
    use super::{Tick, UnixMillis};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    impl Serialize for Tick {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0)
        }
    }
    impl<'de> Deserialize<'de> for Tick {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            u64::deserialize(d).map(Tick)
        }
    }
    impl Serialize for UnixMillis {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0)
        }
    }
    impl<'de> Deserialize<'de> for UnixMillis {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            u64::deserialize(d).map(UnixMillis)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_time_sync_qualifies_filters_rtt_spikes_detects_drift_and_checks_f9_window() {
        let mut sync = RemoteTimeSync::new();
        assert_eq!(sync.state(), TimeSyncState::Unsynced);

        // High-RTT probes (> 10 ms RTT => > 5 ms uncertainty) do NOT qualify even after 4 samples.
        for i in 0..4u64 {
            let t1 = 1_000_000 + i * 100_000;
            let est = sync
                .observe(FourTimestampSample {
                    t1_mono_us: t1,
                    t2_world_us: (t1 as i64) + 500_000 + 8_000,
                    t3_world_us: (t1 as i64) + 500_000 + 8_050,
                    t4_mono_us: t1 + 16_050, // RTT = 16 ms -> uncertainty = 8 ms > 5 ms
                })
                .unwrap();
            assert_eq!(est.rtt_us, 16_000);
        }
        assert_eq!(sync.state(), TimeSyncState::Unsynced);

        // One low-RTT probe (RTT = 2 ms -> uncertainty = 1 ms <= 5 ms) immediately qualifies!
        let est = sync
            .observe(FourTimestampSample {
                t1_mono_us: 1_500_000,
                t2_world_us: 2_001_000,
                t3_world_us: 2_001_050,
                t4_mono_us: 1_502_050,
            })
            .unwrap();
        assert_eq!(est.rtt_us, 2_000);
        assert_eq!(est.offset_us, 500_000);
        assert_eq!(sync.state(), TimeSyncState::Synced);

        // Spike RTT (> 200 ms) is rejected without perturbing the estimate.
        assert!(matches!(
            sync.observe(FourTimestampSample {
                t1_mono_us: 1_600_000,
                t2_world_us: 2_200_000,
                t3_world_us: 2_200_010,
                t4_mono_us: 1_900_010,
            }),
            Err(TimeProbeError::RttTooHigh(300_000))
        ));

        // Sustained excessive drift (> 1,000 ppm over 2 s = 4,000 µs offset jump) triggers DriftExceeded!
        for i in 0..TIME_FILTER_WINDOW as u64 {
            let t1 = 3_600_000 + i * 10_000;
            sync.observe(FourTimestampSample {
                t1_mono_us: t1,
                t2_world_us: (t1 as i64) + 505_000 + 1_000,
                t3_world_us: (t1 as i64) + 505_000 + 1_020,
                t4_mono_us: t1 + 2_020,
            })
            .unwrap();
        }
        assert_eq!(sync.state(), TimeSyncState::DriftExceeded);
        assert!(sync.last_drift_ppm().abs() > DRIFT_REFUSAL_PPM);

        // F9 receiver tick window.
        assert!(admit_peer_tick(
            Tick::new(100),
            Tick::new(115),
            DEFAULT_RECEIVER_TICK_WINDOW
        ));
        assert!(!admit_peer_tick(
            Tick::new(100),
            Tick::new(116),
            DEFAULT_RECEIVER_TICK_WINDOW
        ));
    }

    #[test]
    fn tick_from_elapsed_is_floor_times_30() {
        assert_eq!(Tick::from_elapsed(Duration::ZERO), Tick::ZERO);
        assert_eq!(Tick::from_elapsed(Duration::from_millis(33)), Tick::new(0));
        assert_eq!(Tick::from_elapsed(Duration::from_millis(34)), Tick::new(1));
        assert_eq!(Tick::from_elapsed(Duration::from_secs(1)), Tick::new(30));
        assert_eq!(Tick::from_elapsed(Duration::from_secs(10)), Tick::new(300));
        assert_eq!(Tick::from_elapsed(Duration::MAX), Tick::MAX);
    }

    #[test]
    fn start_offset_inverts_from_elapsed() {
        for raw in [
            0u64,
            1,
            2,
            29,
            30,
            31,
            299,
            300,
            1_000_003,
            u64::from(u32::MAX),
        ] {
            let t = Tick::new(raw);
            assert_eq!(Tick::from_elapsed(t.start_offset()), t, "tick {raw}");
            if raw > 0 {
                let before = t.start_offset() - Duration::from_nanos(1);
                assert_eq!(Tick::from_elapsed(before), Tick::new(raw - 1));
            }
        }
    }

    #[test]
    fn spans() {
        assert_eq!(TickSpan::from_secs(10).get(), 300);
        assert_eq!(
            TickSpan::from_duration_ceil(Duration::from_millis(1)).get(),
            1
        );
        assert_eq!(
            TickSpan::from_duration_ceil(Duration::from_secs(2)).get(),
            60
        );
        assert_eq!(TickSpan::from_secs(1).as_duration(), Duration::from_secs(1));
        assert_eq!(
            Tick::new(10).checked_since(Tick::new(4)),
            Some(TickSpan::from_ticks(6))
        );
        assert_eq!(Tick::new(4).checked_since(Tick::new(10)), None);
        assert_eq!(Tick::MAX.checked_add(TickSpan::from_ticks(1)), None);
        assert_eq!(Tick::MAX.next(), None);
    }

    #[test]
    fn wire_tick_extension() {
        let reference = Tick::new((5u64 << 32) + 10);
        // Slightly behind across the 32-bit boundary.
        let t = Tick::new((5u64 << 32) - 3);
        assert_eq!(t.to_wire().extend(reference), Some(t));
        // Slightly ahead.
        let t = Tick::new((5u64 << 32) + 1000);
        assert_eq!(t.to_wire().extend(reference), Some(t));
        // Near zero: a far-negative result is refused.
        assert_eq!(WireTick::new(u32::MAX).extend(Tick::new(5)), None);
    }

    #[test]
    fn unix_millis() {
        let a = UnixMillis::new(1_000);
        let b = a.saturating_add(Duration::from_millis(500));
        assert_eq!(b.get(), 1_500);
        assert_eq!(b.saturating_since(a), Duration::from_millis(500));
        assert_eq!(a.saturating_since(b), Duration::ZERO);
        assert!(a.is_before(b));
        assert!(UnixMillis::now().get() > 1_700_000_000_000);
    }

    // ---- cluster time ------------------------------------------------------------------------------------------

    use proptest::prelude::*;

    /// A host whose shared monotonic clock reads `mono0 + (t − i0)` at local instant `t`.
    fn sample(i0: Instant, mono0: u64, after: Duration) -> HostSample {
        HostSample {
            instant: i0 + after,
            mono_ns: mono0 + u64::try_from(after.as_nanos()).unwrap(),
        }
    }

    #[test]
    fn epoch_packs_and_refuses_wall_clock_values() {
        for origin in [0i64, 1, -1, 123_456_789, -(1 << 47), (1 << 47) - 1] {
            let e = ClusterEpoch::new(origin).unwrap();
            assert_eq!(ClusterEpoch::unpack(e.pack()), Ok(e), "origin {origin}");
            assert_eq!(e.tick_hz(), TICK_HZ);
        }
        assert_eq!(ClusterEpoch::new(1 << 47), Err(EpochError::Range));
        assert_eq!(ClusterEpoch::unpack(0), Err(EpochError::Missing));
        // A wall-clock t0 (what older cell managers published) is never mistaken for an epoch.
        assert_eq!(
            ClusterEpoch::unpack(1_800_000_000_000),
            Err(EpochError::WallClock)
        );
        let foreign = (ClusterEpoch::new(5).unwrap().pack() & !(0xff << 48)) | (60 << 48);
        assert_eq!(ClusterEpoch::unpack(foreign), Err(EpochError::TickRate(60)));
    }

    #[test]
    fn epoch_rounds_the_origin_down_so_the_world_never_runs_back() {
        let mono = 5_000_000_123_456u64;
        let world = Duration::from_nanos(1_234_567_890);
        let e = ClusterEpoch::at(mono, world).unwrap();
        let w = e.world_at(mono);
        assert!(w >= world && w - world < Duration::from_millis(1), "{w:?}");
        // A world older than this boot: the origin is negative.
        let e = ClusterEpoch::at(1_000_000_000, Duration::from_secs(86_400)).unwrap();
        assert!(e.origin_ms() < 0);
        assert_eq!(e.world_at(1_000_000_000), Duration::from_secs(86_400));
        assert_eq!(e.world_at(0), Duration::from_secs(86_399));
    }

    /// W3code-1 at the type level: two processes that start at different times, while the wall clock steps by
    /// +1.8 s every 31 s, derive the same tick from the epoch and their own monotonic readings. (The old
    /// derivation, `wall − t0` read once at each process start, put the later process ahead by every step since.)
    #[test]
    fn processes_started_at_different_times_agree_whatever_the_wall_clock_does() {
        let i0 = Instant::now();
        let mono0 = 777_000_000_000u64;
        let wall_step = |since_start: Duration| -> Duration {
            Duration::from_millis(1_800) * u32::try_from(since_start.as_secs() / 31).unwrap()
        };
        // The cell manager starts at 0 with world position 0 and publishes.
        let cm = Timeline::new(i0, Duration::ZERO);
        let published = cm.epoch(sample(i0, mono0, Duration::ZERO)).unwrap().pack();
        // A worker restarted 95 s later (three wall steps, +5.4 s) derives its clock from the epoch.
        let started = Duration::from_secs(95);
        assert_eq!(wall_step(started), Duration::from_millis(5_400));
        let epoch = ClusterEpoch::unpack(published).unwrap();
        let worker = Timeline::from_epoch(epoch, sample(i0, mono0, started));
        let old_way = Timeline::new(i0 + started, started + wall_step(started));
        for later in [96u64, 120, 400, 3_600] {
            let at = i0 + Duration::from_secs(later);
            let (c, w) = (cm.tick_at(at), worker.tick_at(at));
            assert!(
                c.get().abs_diff(w.get()) <= 1,
                "{later} s: cm {c} worker {w}"
            );
            assert!(
                old_way.tick_at(at).get() >= c.get() + 160,
                "the old derivation ran ahead"
            );
        }
    }

    #[test]
    fn behind_steps_forward_ahead_slews_back_and_ticks_never_repeat() {
        let i0 = Instant::now();
        let mut t = Timeline::new(i0, Duration::from_secs(100));
        // 3 s behind: step.
        let at = i0 + Duration::from_secs(1);
        assert_eq!(t.steer(at, 3_000_000_000), Steer::Stepped(3_000_000_000));
        assert_eq!(t.world_at(at), Duration::from_secs(104));
        // 1 s ahead: slew back at 5 %, taking 20 s; the world keeps moving forward meanwhile.
        let at = i0 + Duration::from_secs(2);
        assert_eq!(t.steer(at, -1_000_000_000), Steer::Slewing(-1_000_000_000));
        let mut last = t.world_at(at);
        for ms in (0..25_000u64).step_by(7) {
            let w = t.world_at(at + Duration::from_millis(ms));
            assert!(w >= last, "{ms} ms");
            last = w;
        }
        assert_eq!(
            t.world_at(at + Duration::from_secs(10)),
            Duration::from_secs(105) + Duration::from_millis(9_500)
        );
        assert_eq!(
            t.world_at(at + Duration::from_secs(30)),
            Duration::from_secs(105) + Duration::from_secs(29)
        );
        assert_eq!(t.pending_ns(at + Duration::from_secs(30)), 0);
        assert_eq!(t.corrections(), 2);
    }

    #[test]
    fn a_reference_on_the_same_timeline_never_corrects() {
        let i0 = Instant::now();
        let t = Timeline::new(i0, Duration::from_secs(10));
        for ms in 0..200u64 {
            let sent = i0 + Duration::from_millis(ms * 5);
            let at = sent + Duration::from_micros(150);
            let received = at + Duration::from_micros(150);
            assert_eq!(t.reference_error(t.tick_at(at), sent, received), None);
        }
        // 3.5 s ahead of the reference (the reviewer's restarted worker): a negative error of about 3.5 s.
        let ahead = Timeline::new(i0, Duration::from_millis(13_500));
        let sent = i0 + Duration::from_secs(1);
        let err = ahead
            .reference_error(t.tick_at(sent), sent, sent + Duration::from_micros(300))
            .unwrap();
        assert!((-3_500_000_000..=-3_460_000_000).contains(&err), "{err}");
    }

    #[test]
    fn cluster_clock_copies_share_corrections() {
        let i0 = Instant::now();
        let a = ClusterClock::new(Timeline::new(i0, Duration::ZERO));
        let b = a;
        assert!(a.same_as(&b));
        b.steer(i0, 2_000_000_000);
        assert_eq!(a.world_at(i0), Duration::from_secs(2));
        let c = ClusterClock::new(Timeline::new(i0, Duration::ZERO));
        assert!(!a.same_as(&c));
    }

    /// ADR-0012 D5 / F1: once a horizon is known, no read reaches it. At the horizon the clock is HELD (reads stay at
    /// `horizon − 1`, the next tick's start is a re-check later); a lower or zero horizon changes nothing; a higher one
    /// releases the clock, whose ticks then skip forward to the timeline.
    #[test]
    fn a_clock_never_reads_at_or_beyond_its_horizon_and_is_held_there() {
        let i0 = Instant::now();
        let c = ClusterClock::new(Timeline::new(i0, Duration::from_secs(100)));
        assert_eq!(c.horizon(), None);
        let horizon = Tick::from_elapsed(Duration::from_secs(105));
        assert!(c.observe_horizon(horizon));
        assert!(
            !c.observe_horizon(Tick::new(horizon.get() - 30)),
            "never lowered"
        );
        assert!(!c.observe_horizon(Tick::ZERO));
        assert_eq!(c.horizon(), Some(horizon));
        let before = i0 + Duration::from_secs(4);
        assert_eq!(
            c.tick_at(before),
            Tick::from_elapsed(Duration::from_secs(104))
        );
        assert!(!c.held_at(before));
        let past = i0 + Duration::from_secs(9);
        assert_eq!(c.tick_at(past).get(), horizon.get() - 1);
        assert!(c.held_at(past));
        // A driver waiting for the horizon tick re-checks later instead of running it.
        let next = c.start_of(horizon);
        assert!(next > Instant::now() && next <= Instant::now() + HELD_RECHECK);
        // A higher horizon releases the clock: the ticks skip to the timeline (never repeat).
        assert!(c.observe_horizon(Tick::from_elapsed(Duration::from_secs(200))));
        assert!(!c.held_at(past));
        assert_eq!(
            c.tick_at(past),
            Tick::from_elapsed(Duration::from_secs(109))
        );
    }

    /// W6code-23 (ADR-0012 F1): "no horizon known" never lowers a known horizon. A version-1 `HeartbeatAck` decodes
    /// its horizon as `Tick::MAX` (none known); before the fix that value replaced the known horizon, which lifted
    /// the clamp: a HELD clock was released and read ticks at and beyond the committed mark.
    #[test]
    fn no_horizon_known_never_replaces_a_known_horizon() {
        let i0 = Instant::now();
        let c = ClusterClock::new(Timeline::new(i0, Duration::from_secs(100)));
        let horizon = Tick::from_elapsed(Duration::from_secs(105));
        assert!(c.observe_horizon(horizon));
        let past = i0 + Duration::from_secs(9);
        assert!(c.held_at(past));
        // A v1 answer ("none known") arrives: nothing changes, the clock stays HELD below the horizon.
        c.observe_horizon(Tick::MAX);
        assert_eq!(c.horizon(), Some(horizon), "a known horizon was replaced");
        assert!(c.held_at(past));
        assert!(!c.observe_horizon(Tick::MAX), "\"none known\" is no rise");
        assert_eq!(c.tick_at(past).get(), horizon.get() - 1);
        let next = c.start_of(horizon);
        assert!(
            next <= Instant::now() + HELD_RECHECK,
            "the horizon tick never starts"
        );
        // A real, higher mark still releases it.
        assert!(c.observe_horizon(Tick::from_elapsed(Duration::from_secs(200))));
        assert!(!c.held_at(past));
        // Before any horizon is known, "none known" leaves it unknown.
        let fresh = ClusterClock::new(Timeline::new(i0, Duration::from_secs(100)));
        assert!(!fresh.observe_horizon(Tick::MAX));
        assert_eq!(fresh.horizon(), None);
    }

    /// ADR-0012 F4 (test S4): an instant source that runs back 1 s, or a re-base backwards, never gives any reader a
    /// lower tick than one already read.
    #[test]
    fn reads_never_run_back_whatever_the_instant_source_does() {
        let i0 = Instant::now();
        let c = ClusterClock::new(Timeline::new(i0, Duration::from_secs(50)));
        let reader = c;
        let t2 = c.tick_at(i0 + Duration::from_secs(2));
        // The local clock "runs back" by a second: every reader still sees at least t2.
        assert_eq!(reader.tick_at(i0 + Duration::from_secs(1)), t2);
        assert_eq!(c.high_water(), t2);
        // A re-base 10 s back holds reads at the high-water tick until the timeline passes it.
        c.rebase(i0 + Duration::from_secs(2), Duration::from_secs(42));
        assert_eq!(reader.tick_at(i0 + Duration::from_secs(5)), t2);
        assert!(reader.tick_at(i0 + Duration::from_secs(20)) > t2);
        // The world position (B8, epochs) is the raw timeline.
        assert_eq!(
            c.world_at(i0 + Duration::from_secs(2)),
            Duration::from_secs(42)
        );
    }

    proptest! {
        /// `start_of` inverts the timeline exactly, also while slewing in either direction.
        #[test]
        fn start_of_is_the_first_instant_of_the_tick(
            base_ms in 0u64..10_000_000,
            delta in -900_000_000i64..5_000_000_000,
            steer_after_ms in 0u64..5_000,
            ticks in proptest::collection::vec(0u64..20_000, 1..20),
        ) {
            let i0 = Instant::now();
            let mut t = Timeline::new(i0, Duration::from_millis(base_ms));
            t.steer(i0 + Duration::from_millis(steer_after_ms), delta);
            let first = t.tick_at(i0).get();
            for k in ticks {
                let tick = Tick::new(first + k);
                let s = t.start_of(tick);
                prop_assert_eq!(t.tick_at(s), tick);
                if let Some(before) = s.checked_sub(Duration::from_nanos(1))
                    && before >= i0
                {
                    prop_assert!(t.tick_at(before) < tick);
                }
            }
        }

        /// The world position never decreases, whatever corrections are applied.
        #[test]
        fn world_never_runs_back(
            steps in proptest::collection::vec((0u64..3_000, -2_000_000_000i64..3_000_000_000), 1..12),
        ) {
            let i0 = Instant::now();
            let mut t = Timeline::new(i0, Duration::from_secs(50));
            let mut at = i0;
            let mut last = t.world_at(at);
            for (gap_ms, delta) in steps {
                for k in 0..20u64 {
                    let probe = at + Duration::from_millis(gap_ms * k / 20);
                    let w = t.world_at(probe);
                    prop_assert!(w >= last);
                    last = w;
                }
                at += Duration::from_millis(gap_ms);
                t.steer(at, delta);
                let w = t.world_at(at);
                prop_assert!(w >= last);
                last = w;
            }
        }
    }
}
