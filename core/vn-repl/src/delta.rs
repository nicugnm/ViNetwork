// SPDX-License-Identifier: MIT OR Apache-2.0
//! Kinematic deltas against acknowledged baselines (ADR-0002 §D5 SNAPSHOT, ADR-0003 §D12).
//!
//! A snapshot record is `slot 9b, gen 3b, baseline_age 5b, mask 8b, fields` (ADR-0002 §D5). This module encodes the
//! header and the masked fields; the gateway frames records into datagrams.
//!
//! - `baseline_age` counts **ticks** back from the snapshot tick to the baseline (1..=31); 0 means "no baseline",
//!   and then every field is present at full width (a keyframe record). The unit (ticks) is `[INVENTED]`: ADR-0002
//!   gives only the 5-bit width.
//! - Each present field is either a *small* signed delta against the baseline (flag 1, `small_bits[f]` bits) or a full
//!   value (flag 0, full width). Without a baseline no flags are sent.
//! - The sender keeps a [`BaselineRing`] of what it sent per entity and picks the newest acknowledged state within 31
//!   ticks; the receiver keeps a [`ReceivedHistory`] to resolve `baseline_age`.

use std::collections::VecDeque;

use vn_types::{ClientSlot, Tick};

use crate::bits::{BitError, BitReader, BitWriter, fits_signed};
use crate::schema::{KIN_FIELDS, KinematicQuant, QuantKin};

/// Largest baseline age (5 bits).
pub const MAX_BASELINE_AGE: u8 = 31;
/// History kept per entity on both sides (covers every representable baseline age).
pub const HISTORY_LEN: usize = 32;

/// A delta could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeltaError {
    /// Bit-level failure (truncated input, padding).
    #[error(transparent)]
    Bits(#[from] BitError),
    /// A record without baseline did not carry every field.
    #[error("keyframe record must carry every field")]
    PartialKeyframe,
    /// A value is out of its field's range.
    #[error("field {field} out of range")]
    OutOfRange {
        /// The field index.
        field: usize,
    },
    /// The referenced baseline is unknown to the receiver.
    #[error("unknown baseline (age {age})")]
    UnknownBaseline {
        /// The age.
        age: u8,
    },
    /// The slot header is invalid.
    #[error("invalid slot header")]
    BadSlot,
}

/// Encodes `cur` against `base` (or in full without one). Returns the mask written.
pub fn encode_kin_delta(
    w: &mut BitWriter,
    quant: &KinematicQuant,
    base: Option<&QuantKin>,
    cur: &QuantKin,
) -> Result<u8, BitError> {
    let mask = match base {
        Some(b) => cur.diff_mask(b),
        None => u8::MAX,
    };
    w.write(u64::from(mask), 8)?;
    for i in 0..KIN_FIELDS {
        if mask & (1u8 << i) == 0 {
            continue;
        }
        let (Some(q), Some(v)) = (quant.fields.get(i), cur.0.get(i)) else {
            continue;
        };
        let small = quant.small_bits.get(i).copied().unwrap_or(0);
        match base.and_then(|b| b.0.get(i)) {
            Some(bv) => {
                let d = i64::from(*v).wrapping_sub(i64::from(*bv));
                if small > 0 && fits_signed(d, small) {
                    w.write_bool(true)?;
                    w.write_signed(d, small)?;
                } else {
                    w.write_bool(false)?;
                    w.write(u64::from(*v), q.bits())?;
                }
            }
            None => w.write(u64::from(*v), q.bits())?,
        }
    }
    Ok(mask)
}

/// Decodes a record written by [`encode_kin_delta`]. Every value is range-checked.
pub fn decode_kin_delta(
    r: &mut BitReader<'_>,
    quant: &KinematicQuant,
    base: Option<&QuantKin>,
) -> Result<QuantKin, DeltaError> {
    let mask = u8::try_from(r.read(8)?).map_err(|_| DeltaError::BadSlot)?;
    if base.is_none() && mask != u8::MAX {
        return Err(DeltaError::PartialKeyframe);
    }
    let mut out = base.copied().unwrap_or_default();
    for i in 0..KIN_FIELDS {
        if mask & (1u8 << i) == 0 {
            continue;
        }
        let q = quant
            .fields
            .get(i)
            .ok_or(DeltaError::OutOfRange { field: i })?;
        let small = quant.small_bits.get(i).copied().unwrap_or(0);
        let value = match base.and_then(|b| b.0.get(i)) {
            Some(bv) => {
                if r.read_bool()? {
                    if small == 0 {
                        return Err(DeltaError::OutOfRange { field: i });
                    }
                    let d = r.read_signed(small)?;
                    let v = i64::from(*bv)
                        .checked_add(d)
                        .ok_or(DeltaError::OutOfRange { field: i })?;
                    u32::try_from(v).map_err(|_| DeltaError::OutOfRange { field: i })?
                } else {
                    u32::try_from(r.read(q.bits())?)
                        .map_err(|_| DeltaError::OutOfRange { field: i })?
                }
            }
            None => {
                u32::try_from(r.read(q.bits())?).map_err(|_| DeltaError::OutOfRange { field: i })?
            }
        };
        if value > q.max_q() {
            return Err(DeltaError::OutOfRange { field: i });
        }
        if let Some(slot) = out.0.get_mut(i) {
            *slot = value;
        }
    }
    Ok(out)
}

/// The 17-bit snapshot record header `slot 9b, gen 3b, baseline_age 5b` (ADR-0002 §D5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    /// The client slot.
    pub slot: ClientSlot,
    /// Baseline age in ticks (0 = none).
    pub baseline_age: u8,
}

impl RecordHeader {
    /// Writes the header.
    pub fn encode(&self, w: &mut BitWriter) -> Result<(), BitError> {
        if self.baseline_age > MAX_BASELINE_AGE {
            return Err(BitError::Width { bits: 5 });
        }
        w.write(u64::from(self.slot.slot()), 9)?;
        w.write(u64::from(self.slot.generation()), 3)?;
        w.write(u64::from(self.baseline_age), 5)
    }
    /// Reads and validates a header.
    pub fn decode(r: &mut BitReader<'_>) -> Result<Self, DeltaError> {
        let slot = u16::try_from(r.read(9)?).map_err(|_| DeltaError::BadSlot)?;
        let generation = u8::try_from(r.read(3)?).map_err(|_| DeltaError::BadSlot)?;
        let baseline_age = u8::try_from(r.read(5)?).map_err(|_| DeltaError::BadSlot)?;
        let slot = ClientSlot::new(slot, generation).map_err(|_| DeltaError::BadSlot)?;
        Ok(Self { slot, baseline_age })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sent {
    tick: Tick,
    state: QuantKin,
    acked: bool,
}

/// Sender-side history of one entity on one connection: what was sent at which tick, and what was acknowledged.
#[derive(Debug, Clone, Default)]
pub struct BaselineRing {
    sent: VecDeque<Sent>,
}

impl BaselineRing {
    /// An empty ring.
    pub fn new() -> Self {
        Self::default()
    }
    /// Records the state sent in the snapshot of `tick` (ticks must not decrease; a repeat replaces).
    pub fn record_sent(&mut self, tick: Tick, state: QuantKin) {
        if let Some(last) = self.sent.back_mut() {
            if last.tick == tick {
                last.state = state;
                last.acked = false;
                return;
            }
            if last.tick > tick {
                return;
            }
        }
        if self.sent.len() >= HISTORY_LEN {
            self.sent.pop_front();
        }
        self.sent.push_back(Sent {
            tick,
            state,
            acked: false,
        });
    }
    /// Marks the snapshot of `tick` acknowledged by the client.
    pub fn ack(&mut self, tick: Tick) {
        if let Some(s) = self.sent.iter_mut().find(|s| s.tick == tick) {
            s.acked = true;
        }
    }
    /// The newest acknowledged state usable as a baseline for a snapshot at `now`: `(age, state)`.
    pub fn pick(&self, now: Tick) -> Option<(u8, QuantKin)> {
        self.sent.iter().rev().filter(|s| s.acked).find_map(|s| {
            let age = now.checked_since(s.tick)?.get();
            let age = u8::try_from(age).ok()?;
            (1..=MAX_BASELINE_AGE)
                .contains(&age)
                .then_some((age, s.state))
        })
    }
    /// Forgets everything (entity despawned for this client, slot reused).
    pub fn reset(&mut self) {
        self.sent.clear();
    }
}

/// Receiver-side history of one entity: decoded states by tick.
#[derive(Debug, Clone, Default)]
pub struct ReceivedHistory {
    states: VecDeque<(Tick, QuantKin)>,
}

impl ReceivedHistory {
    /// An empty history.
    pub fn new() -> Self {
        Self::default()
    }
    /// Stores the state decoded for `tick`.
    pub fn insert(&mut self, tick: Tick, state: QuantKin) {
        if let Some((t, s)) = self.states.back_mut() {
            if *t == tick {
                *s = state;
                return;
            }
            if *t > tick {
                return;
            }
        }
        if self.states.len() >= HISTORY_LEN {
            self.states.pop_front();
        }
        self.states.push_back((tick, state));
    }
    /// The baseline a record at `tick` with `age` refers to.
    pub fn baseline(&self, tick: Tick, age: u8) -> Result<Option<QuantKin>, DeltaError> {
        if age == 0 {
            return Ok(None);
        }
        let want = tick.saturating_sub(vn_types::TickSpan::from_ticks(u64::from(age)));
        self.states
            .iter()
            .find(|(t, _)| *t == want)
            .map(|(_, s)| Some(*s))
            .ok_or(DeltaError::UnknownBaseline { age })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Kinematics;
    use proptest::prelude::*;
    use vn_types::Vec3;

    fn quant() -> KinematicQuant {
        KinematicQuant::standard(-10_000.0, -10_000.0).unwrap()
    }

    fn q(x: f32, y: f32, vx: f32) -> QuantKin {
        quant()
            .quantize(&Kinematics {
                pos: Vec3::new(x, y, 5.0),
                vel: Vec3::new(vx, 0.0, 0.0),
                yaw: 0.5,
                flags: 0,
            })
            .unwrap()
    }

    #[test]
    fn delta_is_smaller_than_keyframe() {
        let qz = quant();
        let base = q(100.0, 200.0, 1.5);
        let cur = q(100.2, 200.0, 1.5);
        let mut wk = BitWriter::new(64);
        encode_kin_delta(&mut wk, &qz, None, &cur).unwrap();
        let mut wd = BitWriter::new(64);
        let mask = encode_kin_delta(&mut wd, &qz, Some(&base), &cur).unwrap();
        assert_eq!(mask, 0b1);
        assert!(
            wd.bit_len() < 24 && wk.bit_len() > 100,
            "{} {}",
            wd.bit_len(),
            wk.bit_len()
        );
        let bytes = wd.into_bytes();
        let got = decode_kin_delta(&mut BitReader::new(&bytes), &qz, Some(&base)).unwrap();
        assert_eq!(got, cur);
        let bytes = wk.into_bytes();
        assert_eq!(
            decode_kin_delta(&mut BitReader::new(&bytes), &qz, None).unwrap(),
            cur
        );
    }

    #[test]
    fn partial_keyframe_rejected() {
        let qz = quant();
        let mut w = BitWriter::new(64);
        encode_kin_delta(&mut w, &qz, Some(&q(0.0, 0.0, 0.0)), &q(1.0, 0.0, 0.0)).unwrap();
        let bytes = w.into_bytes();
        assert_eq!(
            decode_kin_delta(&mut BitReader::new(&bytes), &qz, None),
            Err(DeltaError::PartialKeyframe)
        );
    }

    #[test]
    fn baselines_pick_newest_acked_within_31_ticks() {
        let mut ring = BaselineRing::new();
        for t in 0..40u64 {
            ring.record_sent(Tick::new(t), q(t as f32, 0.0, 0.0));
        }
        assert_eq!(ring.pick(Tick::new(40)), None);
        ring.ack(Tick::new(20));
        ring.ack(Tick::new(30));
        assert_eq!(ring.pick(Tick::new(40)).map(|(a, _)| a), Some(10));
        assert_eq!(ring.pick(Tick::new(62)).map(|(a, _)| a), None);
        let mut hist = ReceivedHistory::new();
        hist.insert(Tick::new(30), q(30.0, 0.0, 0.0));
        assert_eq!(
            hist.baseline(Tick::new(40), 10).unwrap(),
            Some(q(30.0, 0.0, 0.0))
        );
        assert!(hist.baseline(Tick::new(40), 11).is_err());
        assert_eq!(hist.baseline(Tick::new(40), 0).unwrap(), None);
    }

    #[test]
    fn header_round_trip() {
        let h = RecordHeader {
            slot: ClientSlot::new(511, 7).unwrap(),
            baseline_age: 31,
        };
        let mut w = BitWriter::new(8);
        h.encode(&mut w).unwrap();
        let bytes = w.into_bytes();
        assert_eq!(
            RecordHeader::decode(&mut BitReader::new(&bytes)).unwrap(),
            h
        );
        let bad = RecordHeader {
            baseline_age: 32,
            ..h
        };
        assert!(bad.encode(&mut BitWriter::new(8)).is_err());
    }

    fn arb_quant_kin() -> impl Strategy<Value = QuantKin> {
        (
            0u32..(1 << 21),
            0u32..(1 << 21),
            0u32..(1 << 20),
            0u32..(1 << 13),
            0u32..(1 << 13),
            0u32..(1 << 13),
            0u32..(1 << 10),
            0u32..256,
        )
            .prop_map(|(a, b, c, d, e, f, g, h)| QuantKin([a, b, c, d, e, f, g, h]))
    }

    proptest! {
        #![proptest_config(ProptestConfig { rng_seed: proptest::test_runner::RngSeed::Fixed(0x01626975), ..ProptestConfig::default() })]
        #[test]
        fn prop_delta_round_trip(base in arb_quant_kin(), cur in arb_quant_kin(), use_base in any::<bool>()) {
            let qz = quant();
            let b = use_base.then_some(&base);
            let mut w = BitWriter::new(64);
            encode_kin_delta(&mut w, &qz, b, &cur).unwrap();
            let bytes = w.into_bytes();
            let mut r = BitReader::new(&bytes);
            prop_assert_eq!(decode_kin_delta(&mut r, &qz, b).unwrap(), cur);
            prop_assert!(r.finish().is_ok());
        }

        #[test]
        fn prop_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..24), base in arb_quant_kin()) {
            let qz = quant();
            let _ = decode_kin_delta(&mut BitReader::new(&bytes), &qz, Some(&base));
            let _ = decode_kin_delta(&mut BitReader::new(&bytes), &qz, None);
            let _ = RecordHeader::decode(&mut BitReader::new(&bytes));
        }
    }
}
