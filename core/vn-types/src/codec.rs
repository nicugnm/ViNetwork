// SPDX-License-Identifier: MIT OR Apache-2.0
//! Versioned, bounded, panic-free binary codec.
//!
//! Governing sections: contracts rev 3 §3.3 **B1** (messages are schemas with `type u16, ver u8`; readers accept N
//! and N−1), §5.13 (floats from the network are finite), ADR-0001 rev 4 §4 **I0** (panic-free ingress, nesting depth
//! ≤ 64 `[INVENTED]`), threat model FZ-1/FZ-6 (decode∘encode round-trips; role checks precede handling).
//!
//! # Wire conventions
//!
//! - Fixed-width integers and floats are little-endian (ADR-0002 §D5).
//! - Lengths and counts are unsigned LEB128 varints, at most 10 bytes, and must be **canonical** (no redundant
//!   trailing `0x80 0x00` groups), so every value has exactly one encoding.
//! - `bool` is exactly `0` or `1`; `Option<T>` is a `0`/`1` tag followed by `T`.
//! - There is deliberately **no** `Decode` impl for `Vec<T>`, `String` or `Vec<u8>`: variable-length data must use
//!   [`BoundedVec`], [`BoundedString`] or [`BoundedBytes`], so every length on the wire has a declared maximum.
//!
//! # Allocation bounds
//!
//! A decoder never allocates more than the input it was given: byte strings are borrowed or copied only after the
//! length was checked against the remaining input, and sequence pre-allocation is `min(count, remaining bytes)`.
//!
//! # Versioning
//!
//! A message type implements [`Versioned`]. [`decode_versioned`] checks the size cap, accepts exactly the current
//! version N and N−1 (B1), runs the type's [`Versioned::decode_body`] and rejects trailing bytes.

use core::fmt;
use core::ops::Deref;

/// Maximum nesting depth of any decoder (ADR-0001 §4 I0, `[INVENTED]` 64).
pub const MAX_DEPTH: u16 = 64;

/// Maximum encoded length of a LEB128 `u64`.
pub const MAX_VARINT_LEN: usize = 10;

/// Errors produced while decoding untrusted bytes. Every variant is a normal, expected outcome for hostile input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input ended before a field was complete.
    #[error("unexpected end of input: needed {needed} bytes, {remaining} remaining")]
    UnexpectedEof {
        /// Bytes the field needed.
        needed: usize,
        /// Bytes that were left.
        remaining: usize,
    },
    /// A length or count prefix exceeded its declared maximum.
    #[error("length {len} exceeds the maximum {max}")]
    LengthExceeded {
        /// Length found on the wire.
        len: u64,
        /// Declared maximum.
        max: usize,
    },
    /// A string field was not valid UTF-8.
    #[error("invalid UTF-8 in a string field")]
    InvalidUtf8,
    /// A boolean byte was neither 0 nor 1.
    #[error("invalid boolean byte {0:#04x}")]
    InvalidBool(u8),
    /// An `Option` tag was neither 0 nor 1.
    #[error("invalid option tag {0:#04x}")]
    InvalidOptionTag(u8),
    /// A varint did not fit its target type or was longer than 10 bytes.
    #[error("varint overflow")]
    VarintOverflow,
    /// A varint had a redundant trailing group (non-canonical encoding).
    #[error("non-canonical varint")]
    NonCanonicalVarint,
    /// Nesting exceeded the reader's depth limit.
    #[error("nesting depth exceeds {max}")]
    DepthExceeded {
        /// The limit that was hit.
        max: u16,
    },
    /// Bytes were left after a complete value.
    #[error("{count} trailing bytes after a complete value")]
    TrailingBytes {
        /// Number of unread bytes.
        count: usize,
    },
    /// The schema version is neither the current one nor its predecessor (B1).
    #[error("message type {ty:#06x}: unsupported schema version {got} (current {current})")]
    UnsupportedVersion {
        /// Message type id.
        ty: u16,
        /// Version found on the wire.
        got: u8,
        /// Version this reader implements.
        current: u8,
    },
    /// The message type id is not known to the receiver.
    #[error("unknown message type {0:#06x}")]
    UnknownMessageType(u16),
    /// A message body exceeded its type's maximum encoded length.
    #[error("message of {len} bytes exceeds the maximum {max}")]
    MessageTooLarge {
        /// Body length.
        len: usize,
        /// Maximum for the type.
        max: usize,
    },
    /// A float field was NaN or infinite (contracts §5.13).
    #[error("non-finite float")]
    NonFinite,
    /// An id was outside its valid range.
    #[error(transparent)]
    InvalidId(#[from] crate::id::IdError),
    /// An enum discriminant or other field had a value outside its domain.
    #[error("invalid value for {what}")]
    InvalidValue {
        /// Name of the field or type.
        what: &'static str,
    },
}

/// Errors produced while encoding. Encoding our own values fails only on caps.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EncodeError {
    /// The writer's capacity limit would be exceeded.
    #[error("encoded size {needed} exceeds the writer limit {max}")]
    CapacityExceeded {
        /// Total bytes needed.
        needed: usize,
        /// Writer limit.
        max: usize,
    },
    /// A variable-length field exceeded its declared maximum.
    #[error("length {len} exceeds the maximum {max}")]
    LengthExceeded {
        /// Actual length.
        len: usize,
        /// Declared maximum.
        max: usize,
    },
    /// A value cannot be represented on the wire (for example a non-finite float).
    #[error("invalid value for {what}")]
    InvalidValue {
        /// Name of the field or type.
        what: &'static str,
    },
}

/// A bounded container was given more elements or bytes than its maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("length {len} exceeds the maximum {max}")]
pub struct LengthError {
    /// Actual length.
    pub len: usize,
    /// Maximum.
    pub max: usize,
}

impl From<LengthError> for EncodeError {
    fn from(e: LengthError) -> Self {
        EncodeError::LengthExceeded {
            len: e.len,
            max: e.max,
        }
    }
}

impl From<LengthError> for DecodeError {
    fn from(e: LengthError) -> Self {
        DecodeError::LengthExceeded {
            len: u64::try_from(e.len).unwrap_or(u64::MAX),
            max: e.max,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Message type and schema version (B1)
// ---------------------------------------------------------------------------------------------------------------

/// Message type id (`type u16`, contracts §3.3 B1). The registry of ranges lives in `vn-proto`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageType(u16);

impl MessageType {
    /// Wraps a raw type id.
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }
    /// The raw type id.
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl fmt::Debug for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageType({:#06x})", self.0)
    }
}

/// Schema version of a message type (`ver u8`, contracts §3.3 B1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion(u8);

impl SchemaVersion {
    /// Wraps a raw version.
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }
    /// The raw version.
    pub const fn get(self) -> u8 {
        self.0
    }
    /// The previous version N−1, if any. Version 0 has no predecessor.
    pub const fn previous(self) -> Option<Self> {
        match self.0.checked_sub(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
    /// B1: a reader at version `self` (N) accepts N and N−1, nothing else.
    pub const fn accepts(self, got: SchemaVersion) -> bool {
        if got.0 == self.0 {
            return true;
        }
        match self.0.checked_sub(1) {
            Some(prev) => got.0 == prev,
            None => false,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------------------------

/// A cursor over untrusted bytes. All reads are bounds-checked and return [`DecodeError`] instead of panicking.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: u16,
    max_depth: u16,
}

impl<'a> Reader<'a> {
    /// A reader over `buf` with the default depth limit [`MAX_DEPTH`].
    pub const fn new(buf: &'a [u8]) -> Self {
        Self::with_max_depth(buf, MAX_DEPTH)
    }

    /// A reader with a custom depth limit (capped at [`MAX_DEPTH`]).
    pub const fn with_max_depth(buf: &'a [u8], max_depth: u16) -> Self {
        let max_depth = if max_depth > MAX_DEPTH {
            MAX_DEPTH
        } else {
            max_depth
        };
        Self {
            buf,
            pos: 0,
            depth: 0,
            max_depth,
        }
    }

    /// Bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Bytes consumed so far.
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// True when every byte was consumed.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Current nesting depth.
    pub const fn depth(&self) -> u16 {
        self.depth
    }

    /// Fails with [`DecodeError::TrailingBytes`] unless every byte was consumed.
    pub fn finish(&self) -> Result<(), DecodeError> {
        match self.remaining() {
            0 => Ok(()),
            count => Err(DecodeError::TrailingBytes { count }),
        }
    }

    /// Borrows the next `len` bytes.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let eof = DecodeError::UnexpectedEof {
            needed: len,
            remaining: self.remaining(),
        };
        let end = self.pos.checked_add(len).ok_or(eof.clone())?;
        let s = self.buf.get(self.pos..end).ok_or(eof)?;
        self.pos = end;
        Ok(s)
    }

    /// Reads a fixed-size byte array.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let s = self.read_slice(N)?;
        <[u8; N]>::try_from(s).map_err(|_| DecodeError::UnexpectedEof {
            needed: N,
            remaining: 0,
        })
    }

    /// Reads a `u8`.
    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_le_bytes(self.read_array::<1>()?))
    }
    /// Reads a little-endian `u16`.
    pub fn read_u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.read_array()?))
    }
    /// Reads a little-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.read_array()?))
    }
    /// Reads a little-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.read_array()?))
    }
    /// Reads an `i8`.
    pub fn read_i8(&mut self) -> Result<i8, DecodeError> {
        Ok(i8::from_le_bytes(self.read_array()?))
    }
    /// Reads a little-endian `i16`.
    pub fn read_i16(&mut self) -> Result<i16, DecodeError> {
        Ok(i16::from_le_bytes(self.read_array()?))
    }
    /// Reads a little-endian `i32`.
    pub fn read_i32(&mut self) -> Result<i32, DecodeError> {
        Ok(i32::from_le_bytes(self.read_array()?))
    }
    /// Reads a little-endian `i64`.
    pub fn read_i64(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from_le_bytes(self.read_array()?))
    }

    /// Reads a strict boolean (`0` or `1`).
    pub fn read_bool(&mut self) -> Result<bool, DecodeError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(DecodeError::InvalidBool(b)),
        }
    }

    /// Reads an `f32` without a finiteness check. Prefer [`Reader::read_f32_finite`] for network input.
    pub fn read_f32_raw(&mut self) -> Result<f32, DecodeError> {
        Ok(f32::from_le_bytes(self.read_array()?))
    }
    /// Reads a finite `f32` (contracts §5.13).
    pub fn read_f32_finite(&mut self) -> Result<f32, DecodeError> {
        let v = self.read_f32_raw()?;
        if v.is_finite() {
            Ok(v)
        } else {
            Err(DecodeError::NonFinite)
        }
    }
    /// Reads an `f64` without a finiteness check.
    pub fn read_f64_raw(&mut self) -> Result<f64, DecodeError> {
        Ok(f64::from_le_bytes(self.read_array()?))
    }
    /// Reads a finite `f64` (contracts §5.13).
    pub fn read_f64_finite(&mut self) -> Result<f64, DecodeError> {
        let v = self.read_f64_raw()?;
        if v.is_finite() {
            Ok(v)
        } else {
            Err(DecodeError::NonFinite)
        }
    }

    /// Reads a canonical unsigned LEB128 varint of at most 10 bytes.
    pub fn read_varint_u64(&mut self) -> Result<u64, DecodeError> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        for index in 0..MAX_VARINT_LEN {
            let byte = self.read_u8()?;
            let payload = u64::from(byte & 0x7F);
            // The 10th byte may carry only bit 63.
            if index == MAX_VARINT_LEN.saturating_sub(1) && byte > 0x01 {
                return Err(DecodeError::VarintOverflow);
            }
            result |= payload.wrapping_shl(shift);
            if byte & 0x80 == 0 {
                if index > 0 && byte == 0 {
                    return Err(DecodeError::NonCanonicalVarint);
                }
                return Ok(result);
            }
            shift = shift.wrapping_add(7);
        }
        Err(DecodeError::VarintOverflow)
    }

    /// Reads a canonical varint that must fit a `u32`.
    pub fn read_varint_u32(&mut self) -> Result<u32, DecodeError> {
        u32::try_from(self.read_varint_u64()?).map_err(|_| DecodeError::VarintOverflow)
    }

    /// Reads a varint length or count and checks it against `max`.
    pub fn read_len(&mut self, max: usize) -> Result<usize, DecodeError> {
        let len = self.read_varint_u64()?;
        match usize::try_from(len) {
            Ok(n) if n <= max => Ok(n),
            _ => Err(DecodeError::LengthExceeded { len, max }),
        }
    }

    /// Reads a varint element count for a sequence of at most `max_items` elements.
    ///
    /// Callers must pre-allocate at most `min(count, self.remaining())` elements.
    pub fn read_seq_len(&mut self, max_items: usize) -> Result<usize, DecodeError> {
        self.read_len(max_items)
    }

    /// Reads a varint-length-prefixed byte string of at most `max` bytes (borrowed, no allocation).
    pub fn read_bytes(&mut self, max: usize) -> Result<&'a [u8], DecodeError> {
        let len = self.read_len(max)?;
        self.read_slice(len)
    }

    /// Reads a varint-length-prefixed UTF-8 string of at most `max` bytes (borrowed, no allocation).
    pub fn read_str(&mut self, max: usize) -> Result<&'a str, DecodeError> {
        let bytes = self.read_bytes(max)?;
        core::str::from_utf8(bytes).map_err(|_| DecodeError::InvalidUtf8)
    }

    /// Runs `f` one nesting level deeper; fails with [`DecodeError::DepthExceeded`] at the limit.
    ///
    /// Every decoder of a composite that can contain itself (directly or through a sequence) MUST use this.
    pub fn nested<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<T, DecodeError> {
        if self.depth >= self.max_depth {
            return Err(DecodeError::DepthExceeded {
                max: self.max_depth,
            });
        }
        self.depth = self.depth.saturating_add(1);
        let out = f(self);
        self.depth = self.depth.saturating_sub(1);
        out
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------------------------

/// An append-only encoder with a hard size limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writer {
    buf: Vec<u8>,
    max: usize,
}

impl Writer {
    /// A writer that refuses to grow beyond `max` bytes.
    pub const fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            max,
        }
    }

    /// A writer with pre-allocated capacity `min(capacity, max)`.
    pub fn with_capacity(max: usize, capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity.min(max)),
            max,
        }
    }

    /// Bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    /// True when nothing was written.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    /// The size limit.
    pub const fn limit(&self) -> usize {
        self.max
    }
    /// The encoded bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
    /// Consumes the writer and returns the encoded bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    fn reserve(&self, n: usize) -> Result<(), EncodeError> {
        let needed = self
            .buf
            .len()
            .checked_add(n)
            .ok_or(EncodeError::CapacityExceeded {
                needed: usize::MAX,
                max: self.max,
            })?;
        if needed > self.max {
            return Err(EncodeError::CapacityExceeded {
                needed,
                max: self.max,
            });
        }
        Ok(())
    }

    /// Appends raw bytes (no length prefix).
    pub fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.reserve(bytes.len())?;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Writes a `u8`.
    pub fn write_u8(&mut self, v: u8) -> Result<(), EncodeError> {
        self.write_raw(&[v])
    }
    /// Writes a little-endian `u16`.
    pub fn write_u16(&mut self, v: u16) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes a little-endian `u32`.
    pub fn write_u32(&mut self, v: u32) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes a little-endian `u64`.
    pub fn write_u64(&mut self, v: u64) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes an `i8`.
    pub fn write_i8(&mut self, v: i8) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes a little-endian `i16`.
    pub fn write_i16(&mut self, v: i16) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes a little-endian `i32`.
    pub fn write_i32(&mut self, v: i32) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes a little-endian `i64`.
    pub fn write_i64(&mut self, v: i64) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes a boolean as `0` or `1`.
    pub fn write_bool(&mut self, v: bool) -> Result<(), EncodeError> {
        self.write_u8(u8::from(v))
    }
    /// Writes an `f32` (any bit pattern).
    pub fn write_f32_raw(&mut self, v: f32) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes a finite `f32`; refuses NaN and infinities.
    pub fn write_f32_finite(&mut self, v: f32) -> Result<(), EncodeError> {
        if !v.is_finite() {
            return Err(EncodeError::InvalidValue { what: "f32" });
        }
        self.write_f32_raw(v)
    }
    /// Writes an `f64` (any bit pattern).
    pub fn write_f64_raw(&mut self, v: f64) -> Result<(), EncodeError> {
        self.write_raw(&v.to_le_bytes())
    }
    /// Writes a finite `f64`; refuses NaN and infinities.
    pub fn write_f64_finite(&mut self, v: f64) -> Result<(), EncodeError> {
        if !v.is_finite() {
            return Err(EncodeError::InvalidValue { what: "f64" });
        }
        self.write_f64_raw(v)
    }

    /// Writes a canonical unsigned LEB128 varint.
    pub fn write_varint_u64(&mut self, mut v: u64) -> Result<(), EncodeError> {
        let mut tmp = [0u8; MAX_VARINT_LEN];
        let mut n = 0usize;
        for slot in tmp.iter_mut() {
            let low = u8::try_from(v & 0x7F).unwrap_or(0);
            v >>= 7;
            n = n.saturating_add(1);
            if v == 0 {
                *slot = low;
                break;
            }
            *slot = low | 0x80;
        }
        let bytes = tmp
            .get(..n)
            .ok_or(EncodeError::InvalidValue { what: "varint" })?;
        self.write_raw(bytes)
    }

    /// Writes a length or count, refusing values above `max`.
    pub fn write_len(&mut self, len: usize, max: usize) -> Result<(), EncodeError> {
        if len > max {
            return Err(EncodeError::LengthExceeded { len, max });
        }
        self.write_varint_u64(
            u64::try_from(len).map_err(|_| EncodeError::LengthExceeded { len, max })?,
        )
    }

    /// Writes a sequence element count, refusing counts above `max_items`.
    pub fn write_seq_len(&mut self, count: usize, max_items: usize) -> Result<(), EncodeError> {
        self.write_len(count, max_items)
    }

    /// Writes a varint-length-prefixed byte string of at most `max` bytes.
    pub fn write_bytes(&mut self, bytes: &[u8], max: usize) -> Result<(), EncodeError> {
        self.write_len(bytes.len(), max)?;
        self.write_raw(bytes)
    }

    /// Writes a varint-length-prefixed UTF-8 string of at most `max` bytes.
    pub fn write_str(&mut self, s: &str, max: usize) -> Result<(), EncodeError> {
        self.write_bytes(s.as_bytes(), max)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Traits
// ---------------------------------------------------------------------------------------------------------------

/// A value with a canonical binary encoding.
pub trait Encode {
    /// Appends the encoding of `self` to `w`.
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError>;
}

/// A value that can be decoded from untrusted bytes. Implementations MUST NOT panic and MUST validate every field.
pub trait Decode<'de>: Sized {
    /// Decodes one value from `r`.
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError>;
}

/// A [`Decode`] type that borrows nothing from its input.
pub trait DecodeOwned: for<'de> Decode<'de> {}
impl<T> DecodeOwned for T where T: for<'de> Decode<'de> {}

/// A message schema (contracts §3.3 B1): a type id, a current version and a size cap.
///
/// Readers accept the current version N and its predecessor N−1; [`decode_versioned`] enforces that before
/// [`Versioned::decode_body`] runs, so `decode_body` only has to handle those two versions.
pub trait Versioned: Encode + Sized {
    /// Message type id.
    const TYPE: MessageType;
    /// Current schema version N (the version [`Encode::encode`] writes).
    const VERSION: SchemaVersion;
    /// Hard cap on the encoded body length; larger bodies are refused before decoding.
    const MAX_ENCODED_LEN: usize;
    /// Decodes a body written at `version` (N or N−1).
    fn decode_body(version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError>;
}

/// Encodes `value` into a new buffer of at most `max` bytes.
pub fn encode_to_vec<T: Encode + ?Sized>(value: &T, max: usize) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new(max);
    value.encode(&mut w)?;
    Ok(w.into_vec())
}

/// Decodes exactly one `T` from `buf`, refusing trailing bytes.
pub fn decode_exact<'de, T: Decode<'de>>(buf: &'de [u8]) -> Result<T, DecodeError> {
    let mut r = Reader::new(buf);
    let v = T::decode(&mut r)?;
    r.finish()?;
    Ok(v)
}

/// Encodes a versioned message body at its current version.
pub fn encode_versioned<T: Versioned>(msg: &T) -> Result<Vec<u8>, EncodeError> {
    encode_to_vec(msg, T::MAX_ENCODED_LEN)
}

/// Decodes a versioned message body: size cap, B1 version window, body, no trailing bytes.
pub fn decode_versioned<T: Versioned>(
    version: SchemaVersion,
    body: &[u8],
) -> Result<T, DecodeError> {
    if body.len() > T::MAX_ENCODED_LEN {
        return Err(DecodeError::MessageTooLarge {
            len: body.len(),
            max: T::MAX_ENCODED_LEN,
        });
    }
    if !T::VERSION.accepts(version) {
        return Err(DecodeError::UnsupportedVersion {
            ty: T::TYPE.get(),
            got: version.get(),
            current: T::VERSION.get(),
        });
    }
    let mut r = Reader::new(body);
    let v = T::decode_body(version, &mut r)?;
    r.finish()?;
    Ok(v)
}

// ---------------------------------------------------------------------------------------------------------------
// Primitive impls
// ---------------------------------------------------------------------------------------------------------------

macro_rules! impl_int {
    ($($t:ty => $w:ident, $r:ident;)*) => {$(
        impl Encode for $t {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> { w.$w(*self) }
        }
        impl<'de> Decode<'de> for $t {
            fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> { r.$r() }
        }
    )*};
}

impl_int! {
    u8 => write_u8, read_u8;
    u16 => write_u16, read_u16;
    u32 => write_u32, read_u32;
    u64 => write_u64, read_u64;
    i8 => write_i8, read_i8;
    i16 => write_i16, read_i16;
    i32 => write_i32, read_i32;
    i64 => write_i64, read_i64;
    bool => write_bool, read_bool;
}

/// `f32` fields are finite on the wire in both directions (contracts §5.13). Use the `*_raw` reader and writer
/// methods for an explicit `@vn allow-nonfinite` field.
impl Encode for f32 {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_f32_finite(*self)
    }
}
impl<'de> Decode<'de> for f32 {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        r.read_f32_finite()
    }
}
/// `f64` fields are finite on the wire in both directions (contracts §5.13).
impl Encode for f64 {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_f64_finite(*self)
    }
}
impl<'de> Decode<'de> for f64 {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        r.read_f64_finite()
    }
}

impl<const N: usize> Encode for [u8; N] {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_raw(self)
    }
}
impl<'de, const N: usize> Decode<'de> for [u8; N] {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        r.read_array()
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            None => w.write_u8(0),
            Some(v) => {
                w.write_u8(1)?;
                v.encode(w)
            }
        }
    }
}
impl<'de, T: Decode<'de>> Decode<'de> for Option<T> {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(None),
            1 => r.nested(|r| T::decode(r).map(Some)),
            tag => Err(DecodeError::InvalidOptionTag(tag)),
        }
    }
}

impl<T: Encode + ?Sized> Encode for &T {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        (**self).encode(w)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Bounded containers
// ---------------------------------------------------------------------------------------------------------------

/// A byte string of at most `MAX` bytes, encoded with a varint length prefix.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BoundedBytes<const MAX: usize>(Vec<u8>);

impl<const MAX: usize> BoundedBytes<MAX> {
    /// The maximum length in bytes.
    pub const MAX_LEN: usize = MAX;

    /// An empty value.
    pub const fn empty() -> Self {
        Self(Vec::new())
    }
    /// Wraps `bytes` if it is at most `MAX` bytes long.
    pub fn new(bytes: Vec<u8>) -> Result<Self, LengthError> {
        if bytes.len() > MAX {
            return Err(LengthError {
                len: bytes.len(),
                max: MAX,
            });
        }
        Ok(Self(bytes))
    }
    /// Copies `bytes` if it is at most `MAX` bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, LengthError> {
        if bytes.len() > MAX {
            return Err(LengthError {
                len: bytes.len(),
                max: MAX,
            });
        }
        Ok(Self(bytes.to_vec()))
    }
    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    /// Consumes the value.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl<const MAX: usize> Deref for BoundedBytes<MAX> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl<const MAX: usize> AsRef<[u8]> for BoundedBytes<MAX> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl<const MAX: usize> TryFrom<Vec<u8>> for BoundedBytes<MAX> {
    type Error = LengthError;
    fn try_from(v: Vec<u8>) -> Result<Self, LengthError> {
        Self::new(v)
    }
}
impl<const MAX: usize> TryFrom<&[u8]> for BoundedBytes<MAX> {
    type Error = LengthError;
    fn try_from(v: &[u8]) -> Result<Self, LengthError> {
        Self::from_slice(v)
    }
}
/// Prints only the length: payloads may be large or sensitive.
impl<const MAX: usize> fmt::Debug for BoundedBytes<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BoundedBytes<{MAX}>(len = {})", self.0.len())
    }
}
impl<const MAX: usize> Encode for BoundedBytes<MAX> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_bytes(&self.0, MAX)
    }
}
impl<'de, const MAX: usize> Decode<'de> for BoundedBytes<MAX> {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_bytes(MAX)?.to_vec()))
    }
}

/// A UTF-8 string of at most `MAX` **bytes**, encoded with a varint length prefix.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BoundedString<const MAX: usize>(String);

impl<const MAX: usize> BoundedString<MAX> {
    /// The maximum length in bytes.
    pub const MAX_LEN: usize = MAX;

    /// An empty string.
    pub const fn empty() -> Self {
        Self(String::new())
    }
    /// Wraps `s` if it is at most `MAX` bytes long.
    pub fn new(s: String) -> Result<Self, LengthError> {
        if s.len() > MAX {
            return Err(LengthError {
                len: s.len(),
                max: MAX,
            });
        }
        Ok(Self(s))
    }
    /// Copies `s` if it is at most `MAX` bytes long.
    pub fn from_str_bounded(s: &str) -> Result<Self, LengthError> {
        if s.len() > MAX {
            return Err(LengthError {
                len: s.len(),
                max: MAX,
            });
        }
        Ok(Self(s.to_owned()))
    }
    /// The string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Consumes the value.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl<const MAX: usize> Deref for BoundedString<MAX> {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}
impl<const MAX: usize> AsRef<str> for BoundedString<MAX> {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
impl<const MAX: usize> TryFrom<String> for BoundedString<MAX> {
    type Error = LengthError;
    fn try_from(s: String) -> Result<Self, LengthError> {
        Self::new(s)
    }
}
impl<const MAX: usize> TryFrom<&str> for BoundedString<MAX> {
    type Error = LengthError;
    fn try_from(s: &str) -> Result<Self, LengthError> {
        Self::from_str_bounded(s)
    }
}
impl<const MAX: usize> fmt::Debug for BoundedString<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}
impl<const MAX: usize> fmt::Display for BoundedString<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}
impl<const MAX: usize> Encode for BoundedString<MAX> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_str(&self.0, MAX)
    }
}
impl<'de, const MAX: usize> Decode<'de> for BoundedString<MAX> {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_str(MAX)?.to_owned()))
    }
}

/// A sequence of at most `MAX` elements, encoded as a varint count followed by the elements.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedVec<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> Default for BoundedVec<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX: usize> BoundedVec<T, MAX> {
    /// The maximum number of elements.
    pub const MAX_LEN: usize = MAX;

    /// An empty sequence.
    pub const fn empty() -> Self {
        Self(Vec::new())
    }
    /// Wraps `items` if there are at most `MAX` of them.
    pub fn new(items: Vec<T>) -> Result<Self, LengthError> {
        if items.len() > MAX {
            return Err(LengthError {
                len: items.len(),
                max: MAX,
            });
        }
        Ok(Self(items))
    }
    /// Appends `item`, or returns it back if the sequence is full.
    pub fn try_push(&mut self, item: T) -> Result<(), T> {
        if self.0.len() >= MAX {
            return Err(item);
        }
        self.0.push(item);
        Ok(())
    }
    /// The elements.
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }
    /// Consumes the value.
    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MAX: usize> Deref for BoundedVec<T, MAX> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}
impl<T, const MAX: usize> TryFrom<Vec<T>> for BoundedVec<T, MAX> {
    type Error = LengthError;
    fn try_from(v: Vec<T>) -> Result<Self, LengthError> {
        Self::new(v)
    }
}
impl<'a, T, const MAX: usize> IntoIterator for &'a BoundedVec<T, MAX> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}
impl<T, const MAX: usize> IntoIterator for BoundedVec<T, MAX> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}
impl<T: Encode, const MAX: usize> Encode for BoundedVec<T, MAX> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_seq_len(self.0.len(), MAX)?;
        for item in &self.0 {
            item.encode(w)?;
        }
        Ok(())
    }
}
impl<'de, T: Decode<'de>, const MAX: usize> Decode<'de> for BoundedVec<T, MAX> {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        r.nested(|r| {
            let count = r.read_seq_len(MAX)?;
            // Never pre-allocate more elements than there are input bytes left.
            let mut items = Vec::with_capacity(count.min(r.remaining()));
            for _ in 0..count {
                items.push(T::decode(r)?);
            }
            Ok(Self(items))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint_bytes(v: u64) -> Vec<u8> {
        let mut w = Writer::new(16);
        w.write_varint_u64(v).unwrap();
        w.into_vec()
    }

    #[test]
    fn varint_known_vectors() {
        assert_eq!(varint_bytes(0), [0x00]);
        assert_eq!(varint_bytes(1), [0x01]);
        assert_eq!(varint_bytes(127), [0x7F]);
        assert_eq!(varint_bytes(128), [0x80, 0x01]);
        assert_eq!(varint_bytes(300), [0xAC, 0x02]);
        assert_eq!(varint_bytes(u64::MAX).len(), MAX_VARINT_LEN);
        assert_eq!(*varint_bytes(u64::MAX).last().unwrap(), 0x01);
    }

    #[test]
    fn varint_rejects_non_canonical_and_overflow() {
        assert_eq!(
            Reader::new(&[0x80, 0x00]).read_varint_u64(),
            Err(DecodeError::NonCanonicalVarint)
        );
        let mut eleven = vec![0xFF; 10];
        eleven.push(0x01);
        assert_eq!(
            Reader::new(&eleven).read_varint_u64(),
            Err(DecodeError::VarintOverflow)
        );
        let mut ten_big = vec![0xFF; 9];
        ten_big.push(0x02);
        assert_eq!(
            Reader::new(&ten_big).read_varint_u64(),
            Err(DecodeError::VarintOverflow)
        );
        assert!(matches!(
            Reader::new(&[0x80]).read_varint_u64(),
            Err(DecodeError::UnexpectedEof { .. })
        ));
    }

    #[test]
    fn varint_u32_overflow() {
        let bytes = varint_bytes(u64::from(u32::MAX) + 1);
        assert_eq!(
            Reader::new(&bytes).read_varint_u32(),
            Err(DecodeError::VarintOverflow)
        );
    }

    #[test]
    fn hostile_length_prefix_does_not_allocate() {
        // Claims u64::MAX bytes; must fail on the declared max before anything else.
        let mut w = Writer::new(16);
        w.write_varint_u64(u64::MAX).unwrap();
        let buf = w.into_vec();
        assert!(matches!(
            Reader::new(&buf).read_bytes(1024),
            Err(DecodeError::LengthExceeded { .. })
        ));
        // Claims 1000 bytes with max 4096 but only 2 present.
        let mut w = Writer::new(16);
        w.write_varint_u64(1000).unwrap();
        w.write_raw(&[1, 2]).unwrap();
        let buf = w.into_vec();
        assert!(matches!(
            Reader::new(&buf).read_bytes(4096),
            Err(DecodeError::UnexpectedEof { needed: 1000, .. })
        ));
    }

    #[test]
    fn bounded_vec_of_huge_count_fails_cleanly() {
        type V = BoundedVec<u64, 1_000_000>;
        let mut w = Writer::new(16);
        w.write_varint_u64(999_999).unwrap();
        let buf = w.into_vec();
        assert!(matches!(
            decode_exact::<V>(&buf),
            Err(DecodeError::UnexpectedEof { .. })
        ));
    }

    #[test]
    fn strict_bool_and_option() {
        assert_eq!(
            Reader::new(&[2]).read_bool(),
            Err(DecodeError::InvalidBool(2))
        );
        assert_eq!(
            decode_exact::<Option<u8>>(&[7]),
            Err(DecodeError::InvalidOptionTag(7))
        );
        assert_eq!(decode_exact::<Option<u8>>(&[1, 9]), Ok(Some(9)));
        assert_eq!(decode_exact::<Option<u8>>(&[0]), Ok(None));
    }

    #[test]
    fn floats_must_be_finite() {
        let nan = f32::NAN.to_le_bytes();
        assert_eq!(decode_exact::<f32>(&nan), Err(DecodeError::NonFinite));
        let inf = f64::INFINITY.to_le_bytes();
        assert_eq!(decode_exact::<f64>(&inf), Err(DecodeError::NonFinite));
        let mut w = Writer::new(8);
        assert!(f32::NAN.encode(&mut w).is_err());
        assert!(w.is_empty());
    }

    #[test]
    fn utf8_checked() {
        let mut w = Writer::new(8);
        w.write_bytes(&[0xFF, 0xFE], 8).unwrap();
        assert_eq!(
            Reader::new(w.as_slice()).read_str(8),
            Err(DecodeError::InvalidUtf8)
        );
    }

    #[test]
    fn depth_limit_enforced() {
        // Option<Option<...>> 70 levels deep: tag 1 repeated.
        type Deep = Option<Option<Option<Option<u8>>>>;
        let mut r = Reader::with_max_depth(&[1, 1, 1, 1, 5], 2);
        assert_eq!(
            Deep::decode(&mut r),
            Err(DecodeError::DepthExceeded { max: 2 })
        );
        let mut r = Reader::new(&[1, 1, 1, 1, 5]);
        assert_eq!(Deep::decode(&mut r), Ok(Some(Some(Some(Some(5))))));
        // Depth is restored after nested returns.
        assert_eq!(r.depth(), 0);
        // A custom limit above MAX_DEPTH is capped.
        assert_eq!(Reader::with_max_depth(&[], 1000).max_depth, MAX_DEPTH);
    }

    #[test]
    fn writer_limit_enforced() {
        let mut w = Writer::new(3);
        w.write_u16(1).unwrap();
        assert_eq!(
            w.write_u16(2),
            Err(EncodeError::CapacityExceeded { needed: 4, max: 3 })
        );
        assert_eq!(w.len(), 2);
        let mut w = Writer::new(64);
        assert_eq!(
            w.write_bytes(&[0; 10], 9),
            Err(EncodeError::LengthExceeded { len: 10, max: 9 })
        );
    }

    #[test]
    fn trailing_bytes_rejected() {
        assert_eq!(
            decode_exact::<u8>(&[1, 2]),
            Err(DecodeError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn schema_version_window() {
        let n = SchemaVersion::new(3);
        assert!(n.accepts(SchemaVersion::new(3)));
        assert!(n.accepts(SchemaVersion::new(2)));
        assert!(!n.accepts(SchemaVersion::new(1)));
        assert!(!n.accepts(SchemaVersion::new(4)));
        let zero = SchemaVersion::new(0);
        assert!(zero.accepts(SchemaVersion::new(0)));
        assert!(!zero.accepts(SchemaVersion::new(255)));
        assert_eq!(zero.previous(), None);
    }

    #[derive(Debug, PartialEq)]
    struct Ping {
        seq: u32,
        note: BoundedString<8>,
    }
    impl Encode for Ping {
        fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
            self.seq.encode(w)?;
            self.note.encode(w)
        }
    }
    impl Versioned for Ping {
        const TYPE: MessageType = MessageType::new(0x7F01);
        const VERSION: SchemaVersion = SchemaVersion::new(2);
        const MAX_ENCODED_LEN: usize = 16;
        fn decode_body(version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
            let seq = r.read_u32()?;
            // Version 1 had no note.
            let note = if version.get() >= 2 {
                BoundedString::decode(r)?
            } else {
                BoundedString::empty()
            };
            Ok(Self { seq, note })
        }
    }

    #[test]
    fn versioned_round_trip_and_window() {
        let msg = Ping {
            seq: 7,
            note: BoundedString::try_from("hi").unwrap(),
        };
        let body = encode_versioned(&msg).unwrap();
        assert_eq!(
            decode_versioned::<Ping>(SchemaVersion::new(2), &body),
            Ok(msg)
        );
        // N−1 body.
        let v1 = 9u32.to_le_bytes();
        assert_eq!(
            decode_versioned::<Ping>(SchemaVersion::new(1), &v1)
                .unwrap()
                .seq,
            9
        );
        // N+1 and N−2 refused.
        assert!(matches!(
            decode_versioned::<Ping>(SchemaVersion::new(3), &body),
            Err(DecodeError::UnsupportedVersion {
                got: 3,
                current: 2,
                ..
            })
        ));
        assert!(matches!(
            decode_versioned::<Ping>(SchemaVersion::new(0), &body),
            Err(DecodeError::UnsupportedVersion { .. })
        ));
        // Oversized body refused before decoding.
        assert!(matches!(
            decode_versioned::<Ping>(SchemaVersion::new(2), &[0u8; 17]),
            Err(DecodeError::MessageTooLarge { len: 17, max: 16 })
        ));
    }

    #[test]
    fn bounded_containers_enforce_max() {
        assert!(BoundedBytes::<2>::new(vec![1, 2, 3]).is_err());
        assert!(BoundedString::<2>::try_from("abc").is_err());
        let mut v: BoundedVec<u8, 1> = BoundedVec::empty();
        assert!(v.try_push(1).is_ok());
        assert_eq!(v.try_push(2), Err(2));
        // Decoding an over-long byte string against a small max fails.
        let buf = encode_to_vec(&BoundedBytes::<8>::new(vec![0; 5]).unwrap(), 64).unwrap();
        assert!(matches!(
            decode_exact::<BoundedBytes<4>>(&buf),
            Err(DecodeError::LengthExceeded { len: 5, max: 4 })
        ));
        assert_eq!(
            format!("{:?}", BoundedBytes::<8>::new(vec![1, 2]).unwrap()),
            "BoundedBytes<8>(len = 2)"
        );
    }
}
