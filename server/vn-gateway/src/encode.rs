// SPDX-License-Identifier: MIT OR Apache-2.0
//! Downstream encodings the gateway produces (ADR-0002 rev 4 §D5 chunk bodies, CONTROL messages).
//!
//! Local shim `[INVENTED]` layouts until `vn-proto` (chunks, CONTROL) and `vn-repl` (kinematic records and deltas
//! against acked baselines) export theirs; `spec/net.md` will carry the normative bit layouts. The frame builder only
//! depends on [`RecordEncoder`], so swapping the encoding does not touch interest or budgeting.
//!
//! SNAPSHOT body: `tick u32 ‖ n u8 ‖ n bit-packed records ‖ zero pad to a byte`; record header
//! `slot 9b, gen 3b, baseline_age 5b, mask 8b` (ADR-0002 §D5) then, by mask bit, position (x, y 21 b each at 1 cm
//! around a ±10,485.76 m origin; z 18 b at 1 cm from −500 m), velocity (3 × 12 b signed, 0.125 m/s), heading (8 b).
//! `baseline_age = 0` means absolute (no baseline): TODO(M1-next): deltas against acked baselines via `vn-repl`
//! (`BaselineRing`), ADR-0003 §D12.

use vn_types::{ClientSlot, Vec3, WireTick};

/// Largest SNAPSHOT chunk body (never fragmented; fits one datagram with headers).
pub const MAX_SNAPSHOT_CHUNK: usize = 1100;

/// Mask bit: position.
pub const MASK_POS: u8 = 0x01;
/// Mask bit: velocity.
pub const MASK_VEL: u8 = 0x02;
/// Mask bit: heading.
pub const MASK_HEADING: u8 = 0x04;

const XY_ORIGIN: f32 = 10_485.76;
const Z_ORIGIN: f32 = 500.0;

/// An MSB-first bit writer with a byte cap (64-bit accumulator; whole bytes flushed as they fill).
#[derive(Debug, Clone)]
pub struct BitWriter {
    bytes: Vec<u8>,
    acc: u64,
    acc_bits: u32,
    max: usize,
}

impl BitWriter {
    /// A writer holding at most `max` bytes.
    pub fn new(max: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(max.min(2048)),
            acc: 0,
            acc_bits: 0,
            max,
        }
    }

    /// Bits written.
    pub fn bit_len(&self) -> usize {
        self.bytes
            .len()
            .saturating_mul(8)
            .saturating_add(usize::try_from(self.acc_bits).unwrap_or(0))
    }

    /// Bytes the content occupies (a partial byte counts).
    pub fn byte_len(&self) -> usize {
        self.bit_len().div_ceil(8)
    }

    /// True if `bits` more bits fit.
    pub fn fits(&self, bits: usize) -> bool {
        self.bit_len().saturating_add(bits).div_ceil(8) <= self.max
    }

    /// Writes the low `n` bits of `v` (n ≤ 32). Returns false (and writes nothing) if it would exceed the cap.
    pub fn write(&mut self, v: u32, n: u32) -> bool {
        let n = n.min(32);
        if !self.fits(usize::try_from(n).unwrap_or(32)) {
            return false;
        }
        let mask = if n == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << n).wrapping_sub(1)
        };
        // acc_bits < 8 before the write, so acc_bits + n ≤ 39 and the shift cannot overflow.
        self.acc = (self.acc.checked_shl(n).unwrap_or(0)) | (u64::from(v) & mask);
        self.acc_bits = self.acc_bits.wrapping_add(n);
        while self.acc_bits >= 8 {
            self.acc_bits = self.acc_bits.wrapping_sub(8);
            let byte = (self.acc.checked_shr(self.acc_bits).unwrap_or(0) & 0xFF) as u8;
            self.bytes.push(byte);
        }
        self.acc &= (1u64 << self.acc_bits).wrapping_sub(1);
        true
    }

    /// The bytes (last byte zero-padded).
    pub fn into_bytes(mut self) -> Vec<u8> {
        if self.acc_bits > 0 {
            let pad = 8u32.wrapping_sub(self.acc_bits);
            self.bytes
                .push((self.acc.checked_shl(pad).unwrap_or(0) & 0xFF) as u8);
        }
        self.bytes
    }
}

/// One record to encode.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KinRecord {
    /// Slot in the client's view.
    pub slot: ClientSlot,
    /// Position.
    pub position: Vec3,
    /// Server-derived velocity.
    pub velocity: Vec3,
    /// Heading, 1/256 turns.
    pub heading: u8,
}

/// Encodes snapshot records. The frame builder asks for sizes before committing a record to the budget.
pub trait RecordEncoder {
    /// Bits this record needs.
    fn record_bits(&self, r: &KinRecord) -> usize;
    /// Appends the record; false if it did not fit.
    fn write_record(&self, w: &mut BitWriter, r: &KinRecord) -> bool;
}

/// The local absolute-record encoder.
#[derive(Debug, Default, Clone, Copy)]
pub struct AbsoluteEncoder;

fn quant(v: f32, origin: f32, scale: f32, bits: u32) -> u32 {
    let max = (1u64 << bits).saturating_sub(1);
    #[allow(clippy::cast_precision_loss)]
    let maxf = max as f32;
    let q = ((v + origin) * scale).round().clamp(0.0, maxf);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let out = if q.is_finite() { q as u32 } else { 0 };
    out
}

fn quant_signed(v: f32, scale: f32, bits: u32) -> u32 {
    let half = 1i64 << bits.saturating_sub(1);
    #[allow(clippy::cast_precision_loss)]
    let (lo, hi) = (-(half as f32), half.saturating_sub(1) as f32);
    let q = (v * scale).round().clamp(lo, hi);
    #[allow(clippy::cast_possible_truncation)]
    let qi = if q.is_finite() { q as i64 } else { 0 };
    let mask = (1i64 << bits).saturating_sub(1);
    u32::try_from(qi & mask).unwrap_or(0)
}

impl RecordEncoder for AbsoluteEncoder {
    fn record_bits(&self, _r: &KinRecord) -> usize {
        25 + 21 + 21 + 18 + 36 + 8
    }

    fn write_record(&self, w: &mut BitWriter, r: &KinRecord) -> bool {
        if !w.fits(self.record_bits(r)) {
            return false;
        }
        let mask = MASK_POS | MASK_VEL | MASK_HEADING;
        w.write(u32::from(r.slot.slot()), 9)
            && w.write(u32::from(r.slot.generation()), 3)
            && w.write(0, 5)
            && w.write(u32::from(mask), 8)
            && w.write(quant(r.position.x, XY_ORIGIN, 100.0, 21), 21)
            && w.write(quant(r.position.y, XY_ORIGIN, 100.0, 21), 21)
            && w.write(quant(r.position.z, Z_ORIGIN, 100.0, 18), 18)
            && w.write(quant_signed(r.velocity.x, 8.0, 12), 12)
            && w.write(quant_signed(r.velocity.y, 8.0, 12), 12)
            && w.write(quant_signed(r.velocity.z, 8.0, 12), 12)
            && w.write(u32::from(r.heading), 8)
    }
}

/// Builds one SNAPSHOT chunk body.
#[derive(Debug)]
pub struct SnapshotChunk {
    tick: WireTick,
    n: u8,
    bits: BitWriter,
}

impl SnapshotChunk {
    /// Header bytes (tick u32 + n u8).
    pub const HEADER: usize = 5;

    /// An empty chunk for `tick` with `max` body bytes.
    pub fn new(tick: WireTick, max: usize) -> Self {
        Self {
            tick,
            n: 0,
            bits: BitWriter::new(max.saturating_sub(Self::HEADER)),
        }
    }

    /// Records in the chunk.
    pub fn len(&self) -> usize {
        usize::from(self.n)
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Bytes the chunk body occupies so far.
    pub fn byte_len(&self) -> usize {
        Self::HEADER.saturating_add(self.bits.byte_len())
    }

    /// Bytes the chunk body would occupy after adding `bits` more bits.
    pub fn byte_len_with(&self, bits: usize) -> usize {
        Self::HEADER.saturating_add(self.bits.bit_len().saturating_add(bits).div_ceil(8))
    }

    /// Appends a record; false if full (255 records or the byte cap).
    pub fn push(&mut self, enc: &dyn RecordEncoder, r: &KinRecord) -> bool {
        if self.n == u8::MAX {
            return false;
        }
        if enc.write_record(&mut self.bits, r) {
            self.n = self.n.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// The chunk body.
    pub fn finish(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_len());
        out.extend_from_slice(&self.tick.get().to_le_bytes());
        out.push(self.n);
        out.extend_from_slice(&self.bits.into_bytes());
        out
    }
}

/// CONTROL messages the gateway sends (local TLV `[INVENTED]`: `type u8 ‖ body`, little-endian).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlOut {
    /// Session accepted (ADR-0002 §D3 `Welcome{features, tick, budget, route_ticket(gen 0), profile}`).
    Welcome {
        /// Negotiated feature set.
        features: u64,
        /// Current tick (wire).
        tick: WireTick,
        /// Downstream budget in units of 16 B/s.
        down_bps_16: u16,
        /// Upstream rate (20 or 30 Hz).
        up_hz: u8,
        /// 0 = production, 1 = dev.
        profile: u8,
        /// Route ticket, generation 0.
        route_ticket: Vec<u8>,
    },
    /// An entity entered the client's view.
    Spawn {
        /// Slot and generation.
        slot: ClientSlot,
        /// Wire id (keyed permutation of the EntityId).
        wire_id: u64,
        /// Archetype.
        archetype: u32,
        /// Flags: bit 0 = the client's own entity, bit 1 = owned by the client, bit 2 = proxy.
        flags: u8,
    },
    /// An entity left the view.
    Despawn {
        /// Slot and generation.
        slot: ClientSlot,
    },
    /// The client now simulates the entity.
    OwnershipGrant {
        /// Slot.
        slot: ClientSlot,
        /// Ownership epoch.
        ownership_epoch: u16,
    },
    /// The client no longer simulates the entity.
    OwnershipRevoke {
        /// Slot.
        slot: ClientSlot,
        /// Ownership epoch.
        ownership_epoch: u16,
    },
    /// The session ends.
    Kick {
        /// Reason code.
        reason: u8,
    },
}

impl ControlOut {
    /// Encodes the message.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32);
        match self {
            ControlOut::Welcome {
                features,
                tick,
                down_bps_16,
                up_hz,
                profile,
                route_ticket,
            } => {
                v.push(1);
                v.extend_from_slice(&features.to_le_bytes());
                v.extend_from_slice(&tick.get().to_le_bytes());
                v.extend_from_slice(&down_bps_16.to_le_bytes());
                v.push(*up_hz);
                v.push(*profile);
                let n = u8::try_from(route_ticket.len()).unwrap_or(u8::MAX);
                v.push(n);
                v.extend_from_slice(route_ticket.get(..usize::from(n)).unwrap_or(&[]));
            }
            ControlOut::Spawn {
                slot,
                wire_id,
                archetype,
                flags,
            } => {
                v.push(2);
                v.extend_from_slice(&slot.pack12().to_le_bytes());
                v.extend_from_slice(&wire_id.to_le_bytes());
                v.extend_from_slice(&archetype.to_le_bytes());
                v.push(*flags);
            }
            ControlOut::Despawn { slot } => {
                v.push(3);
                v.extend_from_slice(&slot.pack12().to_le_bytes());
            }
            ControlOut::OwnershipGrant {
                slot,
                ownership_epoch,
            } => {
                v.push(4);
                v.extend_from_slice(&slot.pack12().to_le_bytes());
                v.extend_from_slice(&ownership_epoch.to_le_bytes());
            }
            ControlOut::OwnershipRevoke {
                slot,
                ownership_epoch,
            } => {
                v.push(5);
                v.extend_from_slice(&slot.pack12().to_le_bytes());
                v.extend_from_slice(&ownership_epoch.to_le_bytes());
            }
            ControlOut::Kick { reason } => {
                v.push(6);
                v.push(*reason);
            }
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitReader<'a> {
        b: &'a [u8],
        pos: usize,
    }
    impl BitReader<'_> {
        fn read(&mut self, n: u32) -> u32 {
            let mut v = 0;
            for _ in 0..n {
                let byte = self.b[self.pos / 8];
                let bit = (byte >> (7 - (self.pos % 8))) & 1;
                v = (v << 1) | u32::from(bit);
                self.pos += 1;
            }
            v
        }
    }

    #[test]
    fn record_layout_roundtrip() {
        let enc = AbsoluteEncoder;
        let slot = ClientSlot::new(300, 5).unwrap();
        let r = KinRecord {
            slot,
            position: Vec3::new(1234.56, -789.01, 42.5),
            velocity: Vec3::new(10.0, -3.5, 0.25),
            heading: 200,
        };
        let mut c = SnapshotChunk::new(WireTick::new(77), MAX_SNAPSHOT_CHUNK);
        assert!(c.push(&enc, &r));
        let body = c.finish();
        assert_eq!(body.len(), 5 + (129usize).div_ceil(8));
        assert_eq!(&body[..4], &77u32.to_le_bytes());
        assert_eq!(body[4], 1);
        let mut rd = BitReader {
            b: &body[5..],
            pos: 0,
        };
        assert_eq!(rd.read(9), 300);
        assert_eq!(rd.read(3), 5);
        assert_eq!(rd.read(5), 0);
        assert_eq!(rd.read(8), 7);
        let x = rd.read(21) as f32 / 100.0 - XY_ORIGIN;
        let y = rd.read(21) as f32 / 100.0 - XY_ORIGIN;
        let z = rd.read(18) as f32 / 100.0 - Z_ORIGIN;
        assert!(
            (x - 1234.56).abs() < 0.011 && (y + 789.01).abs() < 0.011 && (z - 42.5).abs() < 0.011
        );
        let vx = rd.read(12);
        assert_eq!(vx, 80);
        let vy = rd.read(12);
        assert_eq!(vy, (4096 - 28) as u32);
    }

    #[test]
    fn chunk_respects_cap() {
        let enc = AbsoluteEncoder;
        let mut c = SnapshotChunk::new(WireTick::new(1), 200);
        let r = KinRecord {
            slot: ClientSlot::new(1, 0).unwrap(),
            position: Vec3::ZERO,
            velocity: Vec3::ZERO,
            heading: 0,
        };
        let mut n = 0;
        while c.push(&enc, &r) {
            n += 1;
        }
        assert_eq!(n, (195 * 8) / 129);
        assert!(c.finish().len() <= 200);
        // Non-finite values cannot reach here (decoders refuse them), but quantisation is total anyway.
        assert_eq!(quant(f32::NAN, 0.0, 1.0, 8), 0);
        assert_eq!(quant(1.0e30, 0.0, 1.0, 8), 255);
    }
}
