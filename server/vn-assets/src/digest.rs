// SPDX-License-Identifier: MIT OR Apache-2.0
//! Content addresses: SHA-256 digests (contracts §2.5 "bundle SHA-256"; ADR-0002 §D9 "content-addressed").
//!
//! The text form is `sha256:<64 lower-case hex>`, the same form `vn_types::BundleDigest` displays and the resource
//! manifest uses. Parsing is strict: upper-case hex, other algorithms, short or long strings are refused, so one blob
//! has exactly one name and a name can never contain a path separator.

use std::fmt;

use sha2::{Digest as _, Sha256};

use crate::codec::{hex_decode_32, hex_encode};

/// The algorithm prefix of the text form.
pub const PREFIX: &str = "sha256:";

/// A SHA-256 digest naming a blob or a manifest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// The digest of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Parses `sha256:<64 lower-case hex>`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::from_hex(s.strip_prefix(PREFIX)?)
    }

    /// Parses exactly 64 lower-case hex characters (the URL and file-name form).
    pub fn from_hex(hex: &str) -> Option<Self> {
        hex_decode_32(hex).map(Self)
    }

    /// The 64-character lower-case hex form (URLs, file names, ETags).
    pub fn hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// True when `bytes` hash to this digest.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        Self::of(bytes) == *self
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", self.hex())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl From<vn_types::BundleDigest> for Digest {
    fn from(d: vn_types::BundleDigest) -> Self {
        Self(d.0)
    }
}

impl From<Digest> for vn_types::BundleDigest {
    fn from(d: Digest) -> Self {
        Self(d.0)
    }
}

/// An incremental SHA-256 (streamed verification).
#[derive(Debug, Clone, Default)]
pub struct Hasher(Sha256);

impl Hasher {
    /// A fresh hasher.
    pub fn new() -> Self {
        Self(Sha256::new())
    }
    /// Feeds bytes.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    /// The digest.
    pub fn finish(self) -> Digest {
        Digest(self.0.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // FIPS 180-2 / NIST CSRC example vectors [CONFIRMED]: SHA-256("") and SHA-256("abc").
        assert_eq!(
            Digest::of(b"").hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Digest::of(b"abc").to_string(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut h = Hasher::new();
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(h.finish(), Digest::of(b"abc"));
    }

    #[test]
    fn strict_parsing() {
        let d = Digest::of(b"x");
        assert_eq!(Digest::parse(&d.to_string()), Some(d));
        assert_eq!(Digest::from_hex(&d.hex()), Some(d));
        let upper = d.hex().to_ascii_uppercase();
        assert_eq!(Digest::from_hex(&upper), None);
        assert_eq!(Digest::parse(&d.hex()), None, "prefix required");
        assert_eq!(Digest::parse(&format!("sha512:{}", d.hex())), None);
        assert_eq!(Digest::from_hex(&d.hex()[..63]), None);
        assert_eq!(Digest::from_hex(&format!("{}0", d.hex())), None);
        assert_eq!(Digest::from_hex("../../../../etc/passwd"), None);
        let bd: vn_types::BundleDigest = d.into();
        assert_eq!(bd.to_string(), d.to_string());
        assert_eq!(Digest::from(bd), d);
        assert!(d.matches(b"x"));
        assert!(!d.matches(b"y"));
    }
}
