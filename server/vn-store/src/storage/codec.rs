// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded encodings used by the storage layer.
//!
//! - openraft's own types (entries, votes, log ids, memberships) implement `serde`; they are stored as **postcard**
//!   bytes inside a tagged envelope, with a size cap checked before decoding and trailing bytes refused.
//! - Application commands and responses are `vn-types` codec schemas (contracts §3.3 B1). `serde_via_codec!`
//!   gives them a `serde` implementation that is just their codec bytes, so openraft can carry them while the
//!   schema stays the bounded, fuzzable `vn-types` encoding.

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::error::StorageError;

/// Encodes `value` with postcard, refusing results above `max` bytes.
pub fn to_postcard<T: Serialize + ?Sized>(value: &T, max: usize) -> Result<Vec<u8>, StorageError> {
    let bytes = postcard::to_allocvec(value).map_err(|e| StorageError::Encode(e.to_string()))?;
    if bytes.len() > max {
        return Err(StorageError::TooLarge {
            len: bytes.len(),
            max,
        });
    }
    Ok(bytes)
}

/// Decodes exactly one postcard value of at most `max` bytes (trailing bytes are an error).
pub fn from_postcard<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, StorageError> {
    if bytes.len() > max {
        return Err(StorageError::TooLarge {
            len: bytes.len(),
            max,
        });
    }
    let (value, rest) =
        postcard::take_from_bytes::<T>(bytes).map_err(|e| StorageError::Decode(e.to_string()))?;
    if !rest.is_empty() {
        return Err(StorageError::Decode(format!(
            "{} trailing bytes",
            rest.len()
        )));
    }
    Ok(value)
}

/// Implements `serde::Serialize`/`Deserialize` for a `vn-types` codec type as one byte string holding its
/// canonical encoding (at most `$max` bytes). Deserialisation runs the bounded, validating decoder.
#[macro_export]
#[doc(hidden)]
macro_rules! serde_via_codec {
    ($ty:ty, $max:expr) => {
        impl ::serde::Serialize for $ty {
            fn serialize<S: ::serde::Serializer>(
                &self,
                s: S,
            ) -> ::core::result::Result<S::Ok, S::Error> {
                let bytes = ::vn_types::codec::encode_to_vec(self, $max)
                    .map_err(::serde::ser::Error::custom)?;
                s.serialize_bytes(&bytes)
            }
        }
        impl<'de> ::serde::Deserialize<'de> for $ty {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                d: D,
            ) -> ::core::result::Result<Self, D::Error> {
                struct V;
                impl<'de> ::serde::de::Visitor<'de> for V {
                    type Value = $ty;
                    fn expecting(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                        f.write_str(concat!("the codec bytes of ", stringify!($ty)))
                    }
                    fn visit_bytes<E: ::serde::de::Error>(
                        self,
                        v: &[u8],
                    ) -> ::core::result::Result<$ty, E> {
                        if v.len() > $max {
                            return Err(E::custom("codec value above its cap"));
                        }
                        ::vn_types::codec::decode_exact::<$ty>(v).map_err(E::custom)
                    }
                    fn visit_byte_buf<E: ::serde::de::Error>(
                        self,
                        v: ::std::vec::Vec<u8>,
                    ) -> ::core::result::Result<$ty, E> {
                        self.visit_bytes(&v)
                    }
                    fn visit_seq<A: ::serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> ::core::result::Result<$ty, A::Error> {
                        // Formats without a byte-string type (e.g. JSON) send a sequence of numbers.
                        let mut buf = ::std::vec::Vec::new();
                        while let Some(b) = seq.next_element::<u8>()? {
                            if buf.len() >= $max {
                                return Err(::serde::de::Error::custom(
                                    "codec value above its cap",
                                ));
                            }
                            buf.push(b);
                        }
                        self.visit_bytes(&buf)
                    }
                }
                d.deserialize_bytes(V)
            }
        }
    };
}
