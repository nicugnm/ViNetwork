// SPDX-License-Identifier: MIT OR Apache-2.0
//! The canonical encoding of plugin arguments and results (vn-plugin wire v1).
//!
//! Schema-directed (no tags, no field names), little-endian, no padding; the generated C codecs in
//! `vn_plugin.h`, the generated Rust bindings and the host's schema codec all implement exactly this:
//!
//! | WIT | Encoding |
//! |---|---|
//! | `bool` | 1 byte, 0 or 1 (anything else is malformed) |
//! | `u8`..`u64`, `s8`..`s64` | 1, 2, 4, 8 bytes, two's complement |
//! | `f32`, `f64` | IEEE 754 bits, 4 or 8 bytes |
//! | `char` | `u32` Unicode scalar value (no surrogates) |
//! | `string`, `list<u8>` | `u32` byte length, then the bytes (strings are valid UTF-8) |
//! | `list<T>` | `u32` element count, then the elements |
//! | `option<T>` | 1 byte 0 (none) or 1 (some), then `T` |
//! | `result<T, E>` | 1 byte 0 (ok) or 1 (err), then the payload if the case has one |
//! | `tuple<..>`, `record` | the members in order |
//! | `variant` | `u32` case index, then the payload if the case has one |
//! | `enum` | `u32` case index |
//! | `flags` | `u64` bit mask (at most 64 flags; unknown bits are malformed) |
//! | `own<R>`, `borrow<R>` | `u32` handle |
//!
//! A function's arguments are its parameters in order; its result is its result type (nothing for none). A
//! decoder consumes the whole input: trailing bytes are malformed. Lists of non-byte elements hold at most
//! [`MAX_ELEMS`] elements and never more than the remaining input can encode, so a decoder's allocations are
//! bounded by its input. Messages are capped at [`MAX_MESSAGE`].

/// Maximum elements of one encoded list (ADR-0006 §8 caps 65,536 values per value [INVENTED]).
pub const MAX_ELEMS: usize = 65_536;
/// Maximum bytes of one encoded argument list or result (ADR-0006 §8: 16 MiB per value [INVENTED]).
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// Why bytes did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The input ended early.
    Eof,
    /// Bytes were left over.
    Trailing,
    /// A `bool` byte other than 0 or 1.
    BadBool,
    /// A `char` that is not a Unicode scalar value.
    BadChar,
    /// A string that is not UTF-8.
    BadUtf8,
    /// An option, result, variant or enum tag out of range, or unknown flag bits.
    BadTag,
    /// A list longer than [`MAX_ELEMS`] or than the remaining input.
    TooMany,
    /// More than [`MAX_MESSAGE`] bytes, or a length that does not fit.
    TooLarge,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            WireError::Eof => "input ended early",
            WireError::Trailing => "trailing bytes",
            WireError::BadBool => "bool is not 0 or 1",
            WireError::BadChar => "not a Unicode scalar value",
            WireError::BadUtf8 => "invalid UTF-8",
            WireError::BadTag => "tag out of range",
            WireError::TooMany => "list too long",
            WireError::TooLarge => "message too large",
        })
    }
}

impl std::error::Error for WireError {}

/// An encoder with a size cap; a write past the cap poisons it and [`Writer::finish`] fails.
#[derive(Clone, Debug)]
pub struct Writer {
    buf: Vec<u8>,
    limit: usize,
    overflow: bool,
}

impl Default for Writer {
    fn default() -> Self {
        Writer::new()
    }
}

impl Writer {
    /// A writer capped at [`MAX_MESSAGE`].
    pub fn new() -> Writer {
        Writer::with_limit(MAX_MESSAGE)
    }

    /// A writer capped at `limit` bytes.
    pub fn with_limit(limit: usize) -> Writer {
        Writer {
            buf: Vec::new(),
            limit,
            overflow: false,
        }
    }

    /// Bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// True if nothing was written.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Appends raw bytes (no length prefix).
    pub fn raw(&mut self, b: &[u8]) {
        if self.overflow {
            return;
        }
        if b.len() > self.limit.saturating_sub(self.buf.len()) {
            self.overflow = true;
            return;
        }
        self.buf.extend_from_slice(b);
    }

    /// `u8`.
    pub fn u8(&mut self, v: u8) {
        self.raw(&[v]);
    }
    /// `u16`.
    pub fn u16(&mut self, v: u16) {
        self.raw(&v.to_le_bytes());
    }
    /// `u32`.
    pub fn u32(&mut self, v: u32) {
        self.raw(&v.to_le_bytes());
    }
    /// `u64`.
    pub fn u64(&mut self, v: u64) {
        self.raw(&v.to_le_bytes());
    }
    /// `s8`.
    pub fn i8(&mut self, v: i8) {
        self.raw(&v.to_le_bytes());
    }
    /// `s16`.
    pub fn i16(&mut self, v: i16) {
        self.raw(&v.to_le_bytes());
    }
    /// `s32`.
    pub fn i32(&mut self, v: i32) {
        self.raw(&v.to_le_bytes());
    }
    /// `s64`.
    pub fn i64(&mut self, v: i64) {
        self.raw(&v.to_le_bytes());
    }
    /// `f32`.
    pub fn f32(&mut self, v: f32) {
        self.raw(&v.to_bits().to_le_bytes());
    }
    /// `f64`.
    pub fn f64(&mut self, v: f64) {
        self.raw(&v.to_bits().to_le_bytes());
    }
    /// `bool`.
    pub fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    /// `char`.
    pub fn char(&mut self, v: char) {
        self.u32(u32::from(v));
    }
    /// A `u32` length or count.
    pub fn len_prefix(&mut self, n: usize) {
        match u32::try_from(n) {
            Ok(n) => self.u32(n),
            Err(_) => self.overflow = true,
        }
    }
    /// `string`.
    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    /// `list<u8>`.
    pub fn bytes(&mut self, b: &[u8]) {
        self.len_prefix(b.len());
        self.raw(b);
    }

    /// The encoded bytes, or [`WireError::TooLarge`] if the cap was hit.
    pub fn finish(self) -> Result<Vec<u8>, WireError> {
        if self.overflow {
            Err(WireError::TooLarge)
        } else {
            Ok(self.buf)
        }
    }
}

/// A decoder over borrowed bytes.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Reads `buf` from the start.
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    /// Bytes not read yet.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Fails with [`WireError::Trailing`] unless everything was read.
    pub fn finish(&self) -> Result<(), WireError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(WireError::Trailing)
        }
    }

    /// The next `n` raw bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Eof)?;
        let s = self.buf.get(self.pos..end).ok_or(WireError::Eof)?;
        self.pos = end;
        Ok(s)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    /// `u8`.
    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(u8::from_le_bytes(self.array()?))
    }
    /// `u16`.
    pub fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    /// `u32`.
    pub fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    /// `u64`.
    pub fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    /// `s8`.
    pub fn i8(&mut self) -> Result<i8, WireError> {
        Ok(i8::from_le_bytes(self.array()?))
    }
    /// `s16`.
    pub fn i16(&mut self) -> Result<i16, WireError> {
        Ok(i16::from_le_bytes(self.array()?))
    }
    /// `s32`.
    pub fn i32(&mut self) -> Result<i32, WireError> {
        Ok(i32::from_le_bytes(self.array()?))
    }
    /// `s64`.
    pub fn i64(&mut self) -> Result<i64, WireError> {
        Ok(i64::from_le_bytes(self.array()?))
    }
    /// `f32`.
    pub fn f32(&mut self) -> Result<f32, WireError> {
        Ok(f32::from_bits(self.u32()?))
    }
    /// `f64`.
    pub fn f64(&mut self) -> Result<f64, WireError> {
        Ok(f64::from_bits(self.u64()?))
    }
    /// `bool` (only 0 or 1).
    pub fn bool(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::BadBool),
        }
    }
    /// `char`.
    pub fn char(&mut self) -> Result<char, WireError> {
        char::from_u32(self.u32()?).ok_or(WireError::BadChar)
    }
    /// A one-byte tag below `n` (options and results).
    pub fn tag8(&mut self, n: u8) -> Result<u8, WireError> {
        let t = self.u8()?;
        if t < n { Ok(t) } else { Err(WireError::BadTag) }
    }
    /// A `u32` case index below `n` (variants and enums).
    pub fn tag32(&mut self, n: u32) -> Result<u32, WireError> {
        let t = self.u32()?;
        if t < n { Ok(t) } else { Err(WireError::BadTag) }
    }
    /// `list<u8>`, borrowed.
    pub fn bytes(&mut self) -> Result<&'a [u8], WireError> {
        let n = self.u32()?;
        let n = usize::try_from(n).map_err(|_| WireError::TooLarge)?;
        if n > MAX_MESSAGE {
            return Err(WireError::TooLarge);
        }
        self.take(n)
    }
    /// `string`, borrowed and checked as UTF-8.
    pub fn str(&mut self) -> Result<&'a str, WireError> {
        let b = self.bytes()?;
        core::str::from_utf8(b).map_err(|_| WireError::BadUtf8)
    }
    /// A list count of elements that each encode to at least `min_elem` bytes.
    pub fn count(&mut self, min_elem: usize) -> Result<usize, WireError> {
        let n = usize::try_from(self.u32()?).map_err(|_| WireError::TooMany)?;
        if n > MAX_ELEMS {
            return Err(WireError::TooMany);
        }
        if self
            .remaining()
            .checked_div(min_elem)
            .is_some_and(|max| n > max)
        {
            return Err(WireError::TooMany);
        }
        Ok(n)
    }
}

/// A Rust type with a canonical encoding.
pub trait Wire: Sized {
    /// The smallest encoding of a value of this type (used to bound list counts).
    const MIN: usize;
    /// Appends the encoding.
    fn encode(&self, w: &mut Writer);
    /// Reads one value.
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError>;

    /// Appends `list<Self>`: a `u32` count, then the elements. `u8` overrides it with the byte form (same bytes).
    fn encode_list(items: &[Self], w: &mut Writer) {
        w.len_prefix(items.len());
        for x in items {
            x.encode(w);
        }
    }

    /// Reads `list<Self>`: at most [`MAX_ELEMS`] elements, never more than the input can hold. `u8` overrides it:
    /// `list<u8>` is the byte form, bounded by [`MAX_MESSAGE`] like the C, C++ and host codecs.
    fn decode_list(r: &mut Reader<'_>) -> Result<Vec<Self>, WireError> {
        let n = r.count(Self::MIN)?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(Self::decode(r)?);
        }
        Ok(v)
    }
}

/// Encodes one value.
pub fn to_bytes<T: Wire>(v: &T) -> Result<Vec<u8>, WireError> {
    let mut w = Writer::new();
    v.encode(&mut w);
    w.finish()
}

/// Decodes one value that must span all of `b`.
pub fn from_bytes<T: Wire>(b: &[u8]) -> Result<T, WireError> {
    let mut r = Reader::new(b);
    let v = T::decode(&mut r)?;
    r.finish()?;
    Ok(v)
}

macro_rules! prim {
    ($t:ty, $min:expr, $w:ident, $r:ident) => {
        impl Wire for $t {
            const MIN: usize = $min;
            fn encode(&self, w: &mut Writer) {
                w.$w(*self);
            }
            fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
                r.$r()
            }
        }
    };
}

prim!(bool, 1, bool, bool);
prim!(u16, 2, u16, u16);
prim!(u32, 4, u32, u32);
prim!(u64, 8, u64, u64);
prim!(i8, 1, i8, i8);
prim!(i16, 2, i16, i16);
prim!(i32, 4, i32, i32);
prim!(i64, 8, i64, i64);
prim!(f32, 4, f32, f32);
prim!(f64, 8, f64, f64);
prim!(char, 4, char, char);

impl Wire for u8 {
    const MIN: usize = 1;
    fn encode(&self, w: &mut Writer) {
        w.u8(*self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        r.u8()
    }
    fn encode_list(items: &[u8], w: &mut Writer) {
        w.bytes(items);
    }
    fn decode_list(r: &mut Reader<'_>) -> Result<Vec<u8>, WireError> {
        Ok(r.bytes()?.to_vec())
    }
}

impl Wire for String {
    const MIN: usize = 4;
    fn encode(&self, w: &mut Writer) {
        w.str(self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(r.str()?.to_owned())
    }
}

impl Wire for () {
    const MIN: usize = 0;
    fn encode(&self, _: &mut Writer) {}
    fn decode(_: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(())
    }
}

/// `list<T>` (for `list<u8>` the byte form: a `u32` length, then the bytes, up to [`MAX_MESSAGE`]).
impl<T: Wire> Wire for Vec<T> {
    const MIN: usize = 4;
    fn encode(&self, w: &mut Writer) {
        T::encode_list(self, w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        T::decode_list(r)
    }
}

impl<T: Wire> Wire for Option<T> {
    const MIN: usize = 1;
    fn encode(&self, w: &mut Writer) {
        match self {
            None => w.u8(0),
            Some(x) => {
                w.u8(1);
                x.encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        match r.tag8(2)? {
            0 => Ok(None),
            _ => Ok(Some(T::decode(r)?)),
        }
    }
}

/// `result<T, E>`; `result<_, E>` is `Result<(), E>` and `result<T>` is `Result<T, ()>`.
impl<T: Wire, E: Wire> Wire for Result<T, E> {
    const MIN: usize = 1;
    fn encode(&self, w: &mut Writer) {
        match self {
            Ok(x) => {
                w.u8(0);
                x.encode(w);
            }
            Err(e) => {
                w.u8(1);
                e.encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        match r.tag8(2)? {
            0 => Ok(Ok(T::decode(r)?)),
            _ => Ok(Err(E::decode(r)?)),
        }
    }
}

macro_rules! tuple {
    ($($n:ident),+) => {
        impl<$($n: Wire),+> Wire for ($($n,)+) {
            const MIN: usize = 0 $(+ $n::MIN)+;
            #[allow(non_snake_case)]
            fn encode(&self, w: &mut Writer) {
                let ($($n,)+) = self;
                $($n.encode(w);)+
            }
            fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
                Ok(($($n::decode(r)?,)+))
            }
        }
    };
}

tuple!(A);
tuple!(A, B);
tuple!(A, B, C);
tuple!(A, B, C, D);
tuple!(A, B, C, D, E);
tuple!(A, B, C, D, E, F);
tuple!(A, B, C, D, E, F, G);
tuple!(A, B, C, D, E, F, G, H);

/// A node-local resource handle (`own<R>` / `borrow<R>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Handle(pub u32);

impl Wire for Handle {
    const MIN: usize = 4;
    fn encode(&self, w: &mut Writer) {
        w.u32(self.0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Handle(r.u32()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn primitives_are_little_endian_and_unpadded() {
        let v: (u8, u16, u32, u64, i8, bool) = (1, 0x0203, 0x0405_0607, 8, -1, true);
        assert_eq!(
            to_bytes(&v).unwrap(),
            vec![1, 3, 2, 7, 6, 5, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0xFF, 1]
        );
    }

    #[test]
    fn strings_options_and_results_have_the_documented_form() {
        assert_eq!(
            to_bytes(&"hé".to_string()).unwrap(),
            vec![3, 0, 0, 0, b'h', 0xC3, 0xA9]
        );
        assert_eq!(to_bytes(&Some(7u8)).unwrap(), vec![1, 7]);
        assert_eq!(to_bytes(&None::<u8>).unwrap(), vec![0]);
        assert_eq!(to_bytes(&Ok::<u8, u8>(5)).unwrap(), vec![0, 5]);
        assert_eq!(to_bytes(&Err::<(), u8>(9)).unwrap(), vec![1, 9]);
        assert_eq!(
            to_bytes(&vec![1u16, 2]).unwrap(),
            vec![2, 0, 0, 0, 1, 0, 2, 0]
        );
    }

    #[test]
    fn malformed_inputs_are_errors_not_panics() {
        assert_eq!(from_bytes::<bool>(&[2]), Err(WireError::BadBool));
        assert_eq!(from_bytes::<u8>(&[1, 2]), Err(WireError::Trailing));
        assert_eq!(from_bytes::<u32>(&[1, 2]), Err(WireError::Eof));
        assert_eq!(
            from_bytes::<char>(&[0, 0xD8, 0, 0]),
            Err(WireError::BadChar)
        );
        assert_eq!(
            from_bytes::<String>(&[1, 0, 0, 0, 0xFF]),
            Err(WireError::BadUtf8)
        );
        assert_eq!(from_bytes::<Option<u8>>(&[2, 0]), Err(WireError::BadTag));
        // A count the input cannot hold is refused before any allocation.
        assert_eq!(
            from_bytes::<Vec<u64>>(&[0xFF, 0xFF, 0, 0, 1]),
            Err(WireError::TooMany)
        );
        assert_eq!(
            from_bytes::<Vec<()>>(&[0, 0, 2, 0]),
            Err(WireError::TooMany)
        );
        assert_eq!(
            from_bytes::<String>(&[0xFF, 0xFF, 0xFF, 0xFF]),
            Err(WireError::TooLarge)
        );
    }

    #[test]
    fn byte_lists_are_bounded_by_the_message_cap_not_the_element_cap() {
        // `list<u8>` is the byte form on every side (host schema codec, C, C++): a list longer than MAX_ELEMS
        // decodes, and its encoding equals `Writer::bytes`.
        let big = vec![7u8; MAX_ELEMS + 1];
        let b = to_bytes(&big).unwrap();
        let mut w = Writer::new();
        w.bytes(&big);
        assert_eq!(b, w.finish().unwrap());
        assert_eq!(from_bytes::<Vec<u8>>(&b).unwrap(), big);
        // Other element types keep the element cap.
        let many = vec![0u16; MAX_ELEMS + 1];
        assert_eq!(
            from_bytes::<Vec<u16>>(&to_bytes(&many).unwrap()),
            Err(WireError::TooMany)
        );
        // Nested byte lists use the byte form too.
        let nested = vec![vec![1u8, 2], vec![]];
        assert_eq!(
            to_bytes(&nested).unwrap(),
            vec![2, 0, 0, 0, 2, 0, 0, 0, 1, 2, 0, 0, 0, 0]
        );
        assert_eq!(
            from_bytes::<Vec<Vec<u8>>>(&to_bytes(&nested).unwrap()).unwrap(),
            nested
        );
    }

    #[test]
    fn writer_cap_poisons() {
        let mut w = Writer::with_limit(3);
        w.u32(1);
        assert_eq!(w.finish(), Err(WireError::TooLarge));
    }

    proptest! {
        #[test]
        fn round_trip(v in proptest::collection::vec((any::<u32>(), ".{0,8}", any::<Option<i64>>()), 0..20)) {
            let b = to_bytes(&v).unwrap();
            prop_assert_eq!(from_bytes::<Vec<(u32, String, Option<i64>)>>(&b).unwrap(), v);
        }

        #[test]
        fn arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = from_bytes::<Vec<(String, Option<Vec<u8>>, Result<char, bool>)>>(&b);
        }
    }
}
