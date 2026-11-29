// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ticks and time (contracts rev 3 §2.5 `Tick` row; ADR-0002 §D7 tick 30 Hz; §3.3 B8 local monotonic time).
//!
//! - [`Tick`] is `floor((t − t0) × 30)` with `t0` recorded in the ConsensusLog; u64 in memory and on the bus.
//! - [`WireTick`] is the u32 form used on the client wire (ADR-0002 §D5); [`WireTick::extend`] recovers the full tick
//!   with serial-number arithmetic relative to a nearby reference tick.
//! - [`TickSpan`] is a non-negative number of ticks; [`UnixMillis`] is a wall-clock timestamp (expiries, records).
//!
//! Lease timing uses the local monotonic clock (`std::time::Instant`, B8); these types never read a clock except
//! [`UnixMillis::now`].

use core::fmt;
use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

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
}
