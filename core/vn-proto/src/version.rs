// SPDX-License-Identifier: MIT OR Apache-2.0
//! Protocol id, netcode version string, minor version and feature negotiation (ADR-0002 rev 4 §D8).
//!
//! `protocol_id = 0x564E4554_0001_0000` ("VNET", major 1) is bound into every AEAD's associated data by netcode
//! (F1), so a client of another major can never complete a handshake. The minor version and a `u64` feature set
//! are negotiated in `Hello`/`Welcome` ([`crate::control`]).

/// The ViNetwork netcode protocol id: ASCII "VNET", major 1, reserved 0 (ADR-0002 §D8).
pub const PROTOCOL_ID: u64 = 0x564E_4554_0001_0000;

/// Protocol major version carried in bits 16..32 of [`PROTOCOL_ID`].
pub const PROTOCOL_MAJOR: u16 = 1;

/// Current protocol minor version (negotiated in `Hello`/`Welcome`). v1 is a draft until the first public release.
pub const PROTOCOL_MINOR: u16 = 0;

/// netcode 1.03 version info: `"NETCODE 1.03"` plus a NUL terminator, 13 bytes [CONFIRMED](
/// https://github.com/mas-bandwidth/netcode STANDARD.md, 2026-11-29).
pub const NETCODE_VERSION_INFO: [u8; 13] = *b"NETCODE 1.03\0";

/// Extracts the major version from a protocol id of the ViNetwork family, or `None` for a foreign id.
pub const fn protocol_major(protocol_id: u64) -> Option<u16> {
    if protocol_id >> 32 != 0x564E_4554 {
        return None;
    }
    Some(((protocol_id >> 16) & 0xFFFF) as u16)
}

/// A negotiated feature bit set (ADR-0002 §D8). Bits are assigned in `spec/net.md`; none are assigned in v1.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FeatureSet(u64);

impl FeatureSet {
    /// No features.
    pub const EMPTY: Self = Self(0);

    /// Wraps raw bits.
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Raw bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// True when every bit of `other` is set here.
    pub const fn contains(self, other: FeatureSet) -> bool {
        self.0 & other.0 == other.0
    }

    /// The features both sides support.
    pub const fn intersect(self, other: FeatureSet) -> FeatureSet {
        FeatureSet(self.0 & other.0)
    }
}

/// Picks the minor version both sides speak: the lower of the two.
pub const fn negotiate_minor(client: u16, server: u16) -> u16 {
    if client < server { client } else { server }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_id_spells_vnet_major_1() {
        assert_eq!(&PROTOCOL_ID.to_be_bytes()[..4], b"VNET");
        assert_eq!(protocol_major(PROTOCOL_ID), Some(PROTOCOL_MAJOR));
        assert_eq!(protocol_major(0x1234_5678_0001_0000), None);
    }

    #[test]
    fn version_info_is_13_bytes_nul_terminated() {
        assert_eq!(NETCODE_VERSION_INFO.len(), 13);
        assert_eq!(NETCODE_VERSION_INFO[12], 0);
    }

    #[test]
    fn negotiation() {
        assert_eq!(negotiate_minor(3, 1), 1);
        let a = FeatureSet::from_bits(0b1011);
        let b = FeatureSet::from_bits(0b0110);
        assert_eq!(a.intersect(b).bits(), 0b0010);
        assert!(a.contains(FeatureSet::from_bits(0b0011)));
    }
}
