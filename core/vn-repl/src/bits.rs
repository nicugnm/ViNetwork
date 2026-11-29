// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded, panic-free bit packing for snapshot records (ADR-0002 §D5 "bit-packed where noted"; ADR-0003 §D12).
//!
//! Bits are written LSB-first into little-endian bytes. A [`BitWriter`] refuses to grow past its byte limit; a
//! [`BitReader`] returns [`BitError`] at the end of input and never reads past its slice.

/// A bit-level read or write failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BitError {
    /// The reader ran out of bits.
    #[error("bit stream ended: needed {needed} more bits")]
    Eof {
        /// Bits still needed.
        needed: u32,
    },
    /// The writer would exceed its byte limit.
    #[error("bit stream exceeds {max} bytes")]
    Capacity {
        /// The limit.
        max: usize,
    },
    /// A width above 64 bits, or a value that does not fit its width.
    #[error("value does not fit in {bits} bits")]
    Width {
        /// The width.
        bits: u32,
    },
    /// Padding bits after the last value were not zero.
    #[error("non-zero padding")]
    Padding,
}

/// Appends bit fields to a bounded buffer.
#[derive(Debug, Clone)]
pub struct BitWriter {
    buf: Vec<u8>,
    bit_len: u64,
    max_bytes: usize,
}

impl BitWriter {
    /// A writer that refuses to grow beyond `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            bit_len: 0,
            max_bytes,
        }
    }

    /// Bits written so far.
    pub fn bit_len(&self) -> u64 {
        self.bit_len
    }

    /// Writes the low `bits` bits of `value` (`bits ≤ 64`; the value must fit).
    pub fn write(&mut self, value: u64, bits: u32) -> Result<(), BitError> {
        if bits > 64 {
            return Err(BitError::Width { bits });
        }
        if bits < 64 && value >> bits != 0 {
            return Err(BitError::Width { bits });
        }
        let new_len = self.bit_len.saturating_add(u64::from(bits));
        let bytes_needed =
            usize::try_from(new_len.div_ceil(8)).map_err(|_| BitError::Capacity {
                max: self.max_bytes,
            })?;
        if bytes_needed > self.max_bytes {
            return Err(BitError::Capacity {
                max: self.max_bytes,
            });
        }
        if self.buf.len() < bytes_needed {
            self.buf.resize(bytes_needed, 0);
        }
        let mut remaining = bits;
        let mut v = value;
        let mut pos = self.bit_len;
        while remaining > 0 {
            let byte_idx = usize::try_from(pos / 8).map_err(|_| BitError::Capacity {
                max: self.max_bytes,
            })?;
            let bit_off = (pos % 8) as u32;
            // bit_off < 8, so the subtraction cannot wrap.
            let take = 8u32.wrapping_sub(bit_off).min(remaining);
            let mask: u64 = (1u64 << take).wrapping_sub(1);
            let chunk = (v & mask) as u8;
            if let Some(b) = self.buf.get_mut(byte_idx) {
                *b |= chunk << bit_off;
            }
            v = v.checked_shr(take).unwrap_or(0);
            remaining = remaining.saturating_sub(take);
            pos = pos.saturating_add(u64::from(take));
        }
        self.bit_len = new_len;
        Ok(())
    }

    /// Writes one bit.
    pub fn write_bool(&mut self, b: bool) -> Result<(), BitError> {
        self.write(u64::from(b), 1)
    }

    /// Writes a signed value in `bits` bits using two's complement (`-2^(bits-1) ≤ v < 2^(bits-1)`).
    pub fn write_signed(&mut self, v: i64, bits: u32) -> Result<(), BitError> {
        if bits == 0 || bits > 64 {
            return Err(BitError::Width { bits });
        }
        if !fits_signed(v, bits) {
            return Err(BitError::Width { bits });
        }
        let mask = if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits).wrapping_sub(1)
        };
        self.write((v as u64) & mask, bits)
    }

    /// The packed bytes (zero-padded to a byte boundary).
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// The packed bytes so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

/// True if `v` fits in `bits`-bit two's complement.
pub fn fits_signed(v: i64, bits: u32) -> bool {
    if bits == 0 {
        return false;
    }
    if bits >= 64 {
        return true;
    }
    // 1 ≤ bits ≤ 63 here, so the shift and the negation are in range.
    let lim = 1i64 << bits.wrapping_sub(1);
    v >= lim.wrapping_neg() && v < lim
}

/// Reads bit fields from a slice.
#[derive(Debug, Clone)]
pub struct BitReader<'a> {
    buf: &'a [u8],
    pos: u64,
}

impl<'a> BitReader<'a> {
    /// A reader over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bits left.
    pub fn remaining(&self) -> u64 {
        (self.buf.len() as u64)
            .saturating_mul(8)
            .saturating_sub(self.pos)
    }

    /// Reads `bits ≤ 64` bits.
    pub fn read(&mut self, bits: u32) -> Result<u64, BitError> {
        if bits > 64 {
            return Err(BitError::Width { bits });
        }
        let rem = self.remaining();
        if u64::from(bits) > rem {
            return Err(BitError::Eof {
                needed: bits.saturating_sub(u32::try_from(rem).unwrap_or(u32::MAX)),
            });
        }
        let mut out: u64 = 0;
        let mut got: u32 = 0;
        while got < bits {
            let byte_idx =
                usize::try_from(self.pos / 8).map_err(|_| BitError::Eof { needed: bits })?;
            let bit_off = (self.pos % 8) as u32;
            // bit_off < 8 and got < bits inside the loop.
            let take = 8u32.wrapping_sub(bit_off).min(bits.wrapping_sub(got));
            let byte = *self.buf.get(byte_idx).ok_or(BitError::Eof {
                needed: bits.saturating_sub(got),
            })?;
            let mask: u64 = (1u64 << take).wrapping_sub(1);
            let chunk = (u64::from(byte) >> bit_off) & mask;
            out |= chunk << got;
            got = got.saturating_add(take);
            self.pos = self.pos.saturating_add(u64::from(take));
        }
        Ok(out)
    }

    /// Reads one bit.
    pub fn read_bool(&mut self) -> Result<bool, BitError> {
        Ok(self.read(1)? == 1)
    }

    /// Reads a two's complement value of `bits` bits.
    pub fn read_signed(&mut self, bits: u32) -> Result<i64, BitError> {
        if bits == 0 || bits > 64 {
            return Err(BitError::Width { bits });
        }
        let raw = self.read(bits)?;
        if bits == 64 {
            return Ok(raw as i64);
        }
        // 1 ≤ bits < 64 here.
        let sign = 1u64 << bits.wrapping_sub(1);
        Ok(if raw & sign != 0 {
            (raw | !((1u64 << bits).wrapping_sub(1))) as i64
        } else {
            raw as i64
        })
    }

    /// Checks that the rest of the current byte is zero padding and no whole bytes remain.
    pub fn finish(&mut self) -> Result<(), BitError> {
        let rem = self.remaining();
        if rem >= 8 {
            return Err(BitError::Padding);
        }
        let bits = u32::try_from(rem).unwrap_or(0);
        if bits > 0 && self.read(bits)? != 0 {
            return Err(BitError::Padding);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn round_trip_known() {
        let mut w = BitWriter::new(16);
        w.write(0b101, 3).unwrap();
        w.write_bool(true).unwrap();
        w.write(0x1F_FFFF, 21).unwrap();
        w.write_signed(-5, 6).unwrap();
        let bytes = w.into_bytes();
        let mut r = BitReader::new(&bytes);
        assert_eq!(r.read(3).unwrap(), 0b101);
        assert!(r.read_bool().unwrap());
        assert_eq!(r.read(21).unwrap(), 0x1F_FFFF);
        assert_eq!(r.read_signed(6).unwrap(), -5);
        r.finish().unwrap();
    }

    #[test]
    fn errors() {
        let mut w = BitWriter::new(1);
        assert_eq!(w.write(4, 2), Err(BitError::Width { bits: 2 }));
        w.write(0xFF, 8).unwrap();
        assert_eq!(w.write(1, 1), Err(BitError::Capacity { max: 1 }));
        let mut r = BitReader::new(&[0xFF]);
        assert!(matches!(r.read(9), Err(BitError::Eof { .. })));
        let mut r = BitReader::new(&[0x80]);
        r.read(1).unwrap();
        assert_eq!(r.finish(), Err(BitError::Padding));
        assert!(!fits_signed(32, 6) && fits_signed(-32, 6));
    }

    proptest! {
        #![proptest_config(ProptestConfig { rng_seed: proptest::test_runner::RngSeed::Fixed(0x75e8fa9d), ..ProptestConfig::default() })]
        #[test]
        fn prop_round_trip(fields in proptest::collection::vec((any::<u64>(), 1u32..=64), 0..40)) {
            let mut w = BitWriter::new(1024);
            let mut expect = Vec::new();
            for (v, bits) in &fields {
                let v = if *bits == 64 { *v } else { v & ((1u64 << bits) - 1) };
                w.write(v, *bits).unwrap();
                expect.push((v, *bits));
            }
            let bytes = w.into_bytes();
            let mut r = BitReader::new(&bytes);
            for (v, bits) in expect {
                prop_assert_eq!(r.read(bits).unwrap(), v);
            }
            prop_assert!(r.finish().is_ok());
        }

        #[test]
        fn prop_reader_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..32), widths in proptest::collection::vec(0u32..70, 0..40)) {
            let mut r = BitReader::new(&bytes);
            for b in widths {
                let _ = r.read(b);
                let _ = r.read_signed(b);
            }
        }
    }
}
