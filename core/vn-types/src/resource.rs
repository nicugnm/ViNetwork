// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resource identity (contracts rev 3 §2.5 "Resource ref" row; P9 namespaces; ADR-0008 §D7).
//!
//! - [`ResourceId`] is the stable name of a resource, the same across versions; it is the KV namespace (P9) and the
//!   scope of lease keys (P4).
//! - [`ResourceRef`] is the immutable reference `name@semver` + bundle SHA-256 written by `vn build`.
//!
//! The name grammar `^[a-z][a-z0-9_-]{0,63}$` is `[INVENTED]` here, pending the manifest schema in
//! `spec/runtime.md` (runtime-architect); it is deliberately strict so loosening it later is non-breaking.

use core::fmt;

use crate::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

/// A resource name failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid resource name: {reason}")]
pub struct InvalidResourceName {
    /// What was wrong.
    pub reason: &'static str,
}

/// The stable identity of a resource: its validated name (`[INVENTED]` grammar, see the module docs).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceId(String);

impl ResourceId {
    /// Maximum name length in bytes (`[INVENTED]`).
    pub const MAX_LEN: usize = 64;

    /// Validates a resource name.
    pub fn new(name: &str) -> Result<Self, InvalidResourceName> {
        Self::validate(name)?;
        Ok(Self(name.to_owned()))
    }

    fn validate(name: &str) -> Result<(), InvalidResourceName> {
        let bytes = name.as_bytes();
        let Some((&first, rest)) = bytes.split_first() else {
            return Err(InvalidResourceName { reason: "empty" });
        };
        if bytes.len() > Self::MAX_LEN {
            return Err(InvalidResourceName {
                reason: "longer than 64 bytes",
            });
        }
        if !first.is_ascii_lowercase() {
            return Err(InvalidResourceName {
                reason: "must start with a-z",
            });
        }
        if !rest
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
        {
            return Err(InvalidResourceName {
                reason: "only a-z, 0-9, '-' and '_' are allowed",
            });
        }
        Ok(())
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ResourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ResourceId({})", self.0)
    }
}
impl fmt::Display for ResourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl core::str::FromStr for ResourceId {
    type Err = InvalidResourceName;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}
impl Encode for ResourceId {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_str(&self.0, Self::MAX_LEN)
    }
}
impl<'de> Decode<'de> for ResourceId {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let s = r.read_str(Self::MAX_LEN)?;
        Self::new(s).map_err(|_| DecodeError::InvalidValue { what: "ResourceId" })
    }
}

/// A resource version `major.minor.patch` (pre-release and build metadata are not carried: `[INVENTED]` until
/// `spec/runtime.md` fixes the manifest schema).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceVersion {
    /// Major version.
    pub major: u32,
    /// Minor version.
    pub minor: u32,
    /// Patch version.
    pub patch: u32,
}

impl fmt::Display for ResourceVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}
impl Encode for ResourceVersion {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u32(self.major)?;
        w.write_u32(self.minor)?;
        w.write_u32(self.patch)
    }
}
impl<'de> Decode<'de> for ResourceVersion {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            major: r.read_u32()?,
            minor: r.read_u32()?,
            patch: r.read_u32()?,
        })
    }
}

/// SHA-256 digest of a resource bundle (contracts §2.5).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BundleDigest(pub [u8; 32]);

impl fmt::Debug for BundleDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
impl fmt::Display for BundleDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}
impl Encode for BundleDigest {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_raw(&self.0)
    }
}
impl<'de> Decode<'de> for BundleDigest {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_array()?))
    }
}

/// An immutable resource reference: `name@semver` + bundle SHA-256 (contracts §2.5), written by `vn build`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceRef {
    /// Stable resource identity.
    pub id: ResourceId,
    /// Version.
    pub version: ResourceVersion,
    /// Bundle digest.
    pub bundle: BundleDigest,
}

impl fmt::Display for ResourceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{} ({})", self.id, self.version, self.bundle)
    }
}
impl Encode for ResourceRef {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.id.encode(w)?;
        self.version.encode(w)?;
        self.bundle.encode(w)
    }
}
impl<'de> Decode<'de> for ResourceRef {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            id: ResourceId::decode(r)?,
            version: ResourceVersion::decode(r)?,
            bundle: BundleDigest::decode(r)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{decode_exact, encode_to_vec};

    #[test]
    fn names() {
        assert!(ResourceId::new("my-gamemode_2").is_ok());
        assert!(ResourceId::new("").is_err());
        assert!(ResourceId::new("2fast").is_err());
        assert!(ResourceId::new("Upper").is_err());
        assert!(ResourceId::new("has space").is_err());
        assert!(ResourceId::new("dot.name").is_err());
        assert!(ResourceId::new(&"a".repeat(64)).is_ok());
        assert!(ResourceId::new(&"a".repeat(65)).is_err());
        let parsed: ResourceId = "chat".parse().unwrap();
        assert_eq!(parsed.to_string(), "chat");
    }

    #[test]
    fn reference_round_trip() {
        let r = ResourceRef {
            id: ResourceId::new("races").unwrap(),
            version: ResourceVersion {
                major: 1,
                minor: 4,
                patch: 2,
            },
            bundle: BundleDigest([0xAB; 32]),
        };
        assert!(r.to_string().starts_with("races@1.4.2 (sha256:abab"));
        let enc = encode_to_vec(&r, 256).unwrap();
        assert_eq!(decode_exact::<ResourceRef>(&enc), Ok(r));
        // A bad name on the wire is refused.
        let mut w = Writer::new(64);
        w.write_str("Bad Name", 64).unwrap();
        assert!(decode_exact::<ResourceId>(w.as_slice()).is_err());
    }
}
