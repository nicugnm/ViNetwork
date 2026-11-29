// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded, panic-free bit packing for the bit-packed chunk bodies of ADR-0002 rev 4 §D5 (SNAPSHOT record
//! headers, PROXY entries, OWNER record headers, INPUT).
//!
//! Bits are written least-significant first into little-endian bytes. A stream ends on a byte boundary; the
//! padding bits of the last byte must be zero, so every value has exactly one encoding (decode∘encode is the
//! identity, threat model FZ-1).

use crate::error::ProtoError;

/// Writes bit fields into a byte buffer with a hard size limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    /// Bits used in the last byte (0 = the last byte is full or the buffer is empty).
    used: u32,
}

impl BitWriter {
    /// A writer that refuses to grow beyond `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
            used: 0,
        }
    }

    /// Total bits written.
    pub fn bit_len(&self) -> usize {
        let full = self.buf.len().saturating_mul(8);
        if self.used == 0 {
            full
        } else {
            full.saturating_sub(8).saturating_add(self.used as usize)
        }
    }

    /// Writes the low `bits` bits of `value` (1..=64). Fails if `value` does not fit in `bits` or the limit is hit.
    pub fn write(&mut self, value: u64, bits: u32) -> Result<(), ProtoError> {
        if bits == 0 || bits > 64 {
            return Err(ProtoError::Invalid("bit width"));
        }
        if bits < 64 && value >> bits != 0 {
            return Err(ProtoError::Invalid("bit field value"));
        }
        let mut remaining = bits;
        let mut v = value;
        while remaining > 0 {
            if self.used == 0 {
                if self.buf.len() >= self.max_bytes {
                    return Err(ProtoError::Encode(
                        vn_types::EncodeError::CapacityExceeded {
                            needed: self.buf.len().saturating_add(1),
                            max: self.max_bytes,
                        },
                    ));
                }
                self.buf.push(0);
            }
            let free = 8u32.saturating_sub(self.used);
            let take = free.min(remaining);
            let mask = low_mask(take);
            let chunk = (v & mask) as u8;
            if let Some(last) = self.buf.last_mut() {
                *last |= chunk.wrapping_shl(self.used);
            }
            self.used = self.used.saturating_add(take) % 8;
            v = v.checked_shr(take).unwrap_or(0);
            remaining = remaining.saturating_sub(take);
        }
        Ok(())
    }

    /// Writes a boolean as one bit.
    pub fn write_bool(&mut self, b: bool) -> Result<(), ProtoError> {
        self.write(u64::from(b), 1)
    }

    /// The bytes written so far (the last byte zero padded).
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Consumes the writer.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Reads bit fields from untrusted bytes.
#[derive(Debug, Clone)]
pub struct BitReader<'a> {
    buf: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    /// A reader over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, bit_pos: 0 }
    }

    /// Bits not yet read.
    pub fn remaining_bits(&self) -> usize {
        self.buf
            .len()
            .saturating_mul(8)
            .saturating_sub(self.bit_pos)
    }

    /// Reads `bits` bits (1..=64).
    pub fn read(&mut self, bits: u32) -> Result<u64, ProtoError> {
        if bits == 0 || bits > 64 {
            return Err(ProtoError::Invalid("bit width"));
        }
        if self.remaining_bits() < bits as usize {
            return Err(ProtoError::Decode(vn_types::DecodeError::UnexpectedEof {
                needed: (bits as usize).div_ceil(8),
                remaining: self.remaining_bits() / 8,
            }));
        }
        let mut out: u64 = 0;
        let mut got: u32 = 0;
        while got < bits {
            let byte_index = self.bit_pos / 8;
            let bit_in_byte = (self.bit_pos % 8) as u32;
            let byte = *self
                .buf
                .get(byte_index)
                .ok_or(ProtoError::Invalid("bit stream"))?;
            let avail = 8u32.saturating_sub(bit_in_byte);
            let take = avail.min(bits.saturating_sub(got));
            let chunk = u64::from(byte.wrapping_shr(bit_in_byte)) & low_mask(take);
            out |= chunk.checked_shl(got).unwrap_or(0);
            got = got.saturating_add(take);
            self.bit_pos = self.bit_pos.saturating_add(take as usize);
        }
        Ok(out)
    }

    /// Reads one bit as a boolean.
    pub fn read_bool(&mut self) -> Result<bool, ProtoError> {
        Ok(self.read(1)? == 1)
    }

    /// Bytes consumed, counting a partly read byte as consumed.
    pub fn bytes_consumed(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }

    /// Checks that only zero padding of the current byte remains and returns the unread tail bytes.
    pub fn align(&mut self) -> Result<&'a [u8], ProtoError> {
        let rem = self.bit_pos % 8;
        let pad = if rem == 0 {
            0
        } else {
            8usize.saturating_sub(rem)
        };
        if pad > 0 && self.read(pad as u32)? != 0 {
            return Err(ProtoError::NonZeroPadding("bit stream"));
        }
        Ok(self.buf.get(self.bit_pos / 8..).unwrap_or(&[]))
    }

    /// Fails unless the stream is exhausted except for zero padding in the last byte.
    pub fn finish(mut self) -> Result<(), ProtoError> {
        let tail = self.align()?;
        if !tail.is_empty() {
            return Err(ProtoError::Decode(vn_types::DecodeError::TrailingBytes {
                count: tail.len(),
            }));
        }
        Ok(())
    }
}

const fn low_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits).wrapping_sub(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn packs_lsb_first() {
        let mut w = BitWriter::new(8);
        w.write(0b101, 3).unwrap();
        w.write(0b11, 2).unwrap();
        w.write(0x1FF, 9).unwrap();
        assert_eq!(w.bit_len(), 14);
        let bytes = w.into_vec();
        assert_eq!(bytes.len(), 2);
        let mut r = BitReader::new(&bytes);
        assert_eq!(r.read(3).unwrap(), 0b101);
        assert_eq!(r.read(2).unwrap(), 0b11);
        assert_eq!(r.read(9).unwrap(), 0x1FF);
        r.finish().unwrap();
    }

    #[test]
    fn refuses_oversized_values_and_limits() {
        let mut w = BitWriter::new(1);
        assert!(w.write(4, 2).is_err());
        w.write(0xFF, 8).unwrap();
        assert!(w.write(1, 1).is_err());
    }

    #[test]
    fn nonzero_padding_rejected() {
        let r = BitReader::new(&[0b1000_0001]);
        let mut r2 = r.clone();
        assert_eq!(r2.read(1).unwrap(), 1);
        assert!(r2.finish().is_err());
    }

    proptest! {
        #[test]
        fn round_trip(fields in proptest::collection::vec((1u32..=64, any::<u64>()), 0..40)) {
            let mut w = BitWriter::new(1024);
            let fields: Vec<(u32, u64)> = fields.into_iter()
                .map(|(b, v)| (b, if b == 64 { v } else { v & ((1u64 << b) - 1) }))
                .collect();
            for (b, v) in &fields { w.write(*v, *b).unwrap(); }
            let bytes = w.into_vec();
            let mut r = BitReader::new(&bytes);
            for (b, v) in &fields { prop_assert_eq!(r.read(*b).unwrap(), *v); }
            prop_assert!(r.finish().is_ok());
        }

        #[test]
        fn reader_never_panics(data in proptest::collection::vec(any::<u8>(), 0..64), widths in proptest::collection::vec(0u32..70, 0..40)) {
            let mut r = BitReader::new(&data);
            for w in widths { let _ = r.read(w); }
            let _ = r.finish();
        }
    }
}
