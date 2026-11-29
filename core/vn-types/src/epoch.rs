// SPDX-License-Identifier: MIT OR Apache-2.0
//! Epochs and fencing tokens (contracts rev 3 §2.6, §3.3 B7, §3.4 A3/A4, §5.3 P4; ADR-0008 §D4, §D7).
//!
//! | Epoch | Width | Issued by | Changes when |
//! |---|---|---|---|
//! | [`LeaseEpoch`] | u32 | cell manager | every cell or partition lease grant |
//! | [`AuthorityEpoch`] | u32 per entity | accepting Cell of a transfer pair, or `Resolve` | every authority transfer |
//! | [`OwnershipEpoch`] | u16 per entity | authority Cell | OwnershipGrant/Revoke only |
//! | [`FenceEpoch`] | u64 per key | lease authority | every grant of a fenced lease key |
//!
//! "Highest epoch wins" is **never** a rule (A3). The helpers here classify an incoming epoch against the last known
//! one ([`EpochRelation`]); the receiver-side rules that act on the classification (pair continuity, the gap rule
//! with its bounds check, Resolve) live in `vn-repl` and `vn-bus`.
//!
//! [`OwnershipEpoch`] is only 16 bits wide and may wrap over an entity's lifetime, so it deliberately has no `Ord`;
//! it offers equality and RFC 1982 serial-number comparison instead (`[INVENTED]` wrap rule: §2.6 gives only the
//! width).

use core::fmt;

use crate::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use crate::id::CellId;
use crate::resource::ResourceId;
use crate::time::Tick;

/// An epoch counter cannot advance further.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EpochError {
    /// The counter is at its maximum.
    #[error("{kind} exhausted")]
    Exhausted {
        /// Name of the epoch type.
        kind: &'static str,
    },
}

/// How an incoming epoch relates to the last one a receiver knows (contracts §3.4 A3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EpochRelation {
    /// Strictly older than the last known epoch: never accepted.
    Older,
    /// Equal to the last known epoch: a duplicate, never accepted as a change.
    Duplicate,
    /// Exactly `last_known + 1`: the continuous case.
    Successor,
    /// More than one ahead: a **gap** (A3), accepted only after the bounds check or a forwarding fetch.
    Ahead {
        /// `incoming − last_known` (≥ 2).
        by: u64,
    },
}

macro_rules! ordered_epoch {
    ($(#[$meta:meta])* $name:ident, $ty:ty, $kind:literal, $write:ident, $read:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        #[repr(transparent)]
        pub struct $name($ty);

        impl $name {
            /// The initial epoch (0).
            pub const ZERO: Self = Self(0);

            /// Wraps a raw epoch.
            pub const fn new(raw: $ty) -> Self {
                Self(raw)
            }
            /// The raw epoch.
            pub const fn get(self) -> $ty {
                self.0
            }
            /// `self + 1`, or an error when exhausted (never wraps).
            pub const fn checked_next(self) -> Result<Self, EpochError> {
                match self.0.checked_add(1) {
                    Some(v) => Ok(Self(v)),
                    None => Err(EpochError::Exhausted { kind: $kind }),
                }
            }
            /// Classifies `self` (incoming) against `last_known`.
            pub const fn relation_to(self, last_known: Self) -> EpochRelation {
                if self.0 < last_known.0 {
                    EpochRelation::Older
                } else if self.0 == last_known.0 {
                    EpochRelation::Duplicate
                } else {
                    // Cannot wrap: self > last_known here.
                    let by = self.0.wrapping_sub(last_known.0) as u64;
                    if by == 1 { EpochRelation::Successor } else { EpochRelation::Ahead { by } }
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($kind, "({})"), self.0)
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
                w.$write(self.0)
            }
        }
        impl<'de> Decode<'de> for $name {
            fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
                Ok(Self(r.$read()?))
            }
        }
        #[cfg(feature = "serde")]
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                serde::Serialize::serialize(&self.0, s)
            }
        }
        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                <$ty as serde::Deserialize>::deserialize(d).map(Self)
            }
        }
    };
}

ordered_epoch!(
    /// Cell or partition lease epoch (u32, contracts §2.6): incremented by the cell manager at every grant; a
    /// re-grant after a cell-manager restart is `lease_epoch + 1` (A4).
    LeaseEpoch,
    u32,
    "LeaseEpoch",
    write_u32,
    read_u32
);
ordered_epoch!(
    /// Per-entity authority epoch (u32, contracts §2.6, A3). Pair continuity: an Offer carries *k*, the accepting
    /// Cell issues exactly *k* + 1 ([`AuthorityEpoch::pair_successor`]); a `Resolve` jumps to `max seen + 2`
    /// ([`AuthorityEpoch::resolve_after`]).
    AuthorityEpoch,
    u32,
    "AuthorityEpoch",
    write_u32,
    read_u32
);
ordered_epoch!(
    /// Fenced-lease epoch (u64 per key, contracts §2.6, P4): incremented at every grant of the key. Targets reject
    /// epochs below the highest seen per key ([`EpochFloor`]).
    FenceEpoch,
    u64,
    "FenceEpoch",
    write_u64,
    read_u64
);

impl AuthorityEpoch {
    /// The epoch the accepting Cell issues for an Offer carrying `self` (A3 pair continuity: exactly *k* + 1).
    pub const fn pair_successor(self) -> Result<Self, EpochError> {
        self.checked_next()
    }
    /// True if `self` is exactly the pair successor of `offered` (the only Accept/Have epoch a source accepts).
    pub const fn is_pair_successor_of(self, offered: AuthorityEpoch) -> bool {
        match offered.0.checked_add(1) {
            Some(v) => v == self.0,
            None => false,
        }
    }
    /// The epoch of a `Resolve` after the sweep saw `max_seen` (A4: `max seen + 2`).
    pub const fn resolve_after(max_seen: AuthorityEpoch) -> Result<Self, EpochError> {
        match max_seen.0.checked_add(2) {
            Some(v) => Ok(Self(v)),
            None => Err(EpochError::Exhausted {
                kind: "AuthorityEpoch",
            }),
        }
    }
}

/// Per-entity ownership epoch (u16, contracts §2.6): changes only on OwnershipGrant/Revoke by the authority Cell.
///
/// No `Ord`: the counter may wrap. Receivers compare for equality (an OWNER update must carry the current epoch)
/// or use [`OwnershipEpoch::is_newer_than`] (RFC 1982 serial arithmetic).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct OwnershipEpoch(u16);

impl OwnershipEpoch {
    /// The initial epoch.
    pub const ZERO: OwnershipEpoch = OwnershipEpoch(0);

    /// Wraps a raw epoch.
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }
    /// The raw epoch.
    pub const fn get(self) -> u16 {
        self.0
    }
    /// The next epoch, wrapping from 65535 to 0.
    pub const fn wrapping_next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
    /// RFC 1982 serial-number "greater than": true if `self` is ahead of `other` by 1..=32767.
    pub const fn is_newer_than(self, other: OwnershipEpoch) -> bool {
        let d = self.0.wrapping_sub(other.0);
        d != 0 && d < 0x8000
    }
}

impl fmt::Debug for OwnershipEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OwnershipEpoch({})", self.0)
    }
}
impl Encode for OwnershipEpoch {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u16(self.0)
    }
}
impl<'de> Decode<'de> for OwnershipEpoch {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_u16()?))
    }
}

/// An incoming epoch was below the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("stale epoch {got:?}: floor is {floor:?}")]
pub struct StaleEpoch<E: fmt::Debug> {
    /// The rejected epoch.
    pub got: E,
    /// The highest epoch admitted so far.
    pub floor: E,
}

/// The highest epoch admitted so far for one key (ADR-0008 §D4 checkpoint fence floors, §D7 KV fence floors;
/// contracts F6 "reject fencing epochs below the highest seen per key").
///
/// [`EpochFloor::admit`] accepts an epoch `≥` the floor and raises the floor to it in the same step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EpochFloor<E> {
    highest: Option<E>,
}

impl<E: Copy + Ord + fmt::Debug> EpochFloor<E> {
    /// A floor that admits anything.
    pub const fn new() -> Self {
        Self { highest: None }
    }
    /// A floor starting at `floor` (e.g. restored from the store).
    pub const fn starting_at(floor: E) -> Self {
        Self {
            highest: Some(floor),
        }
    }
    /// The highest epoch admitted so far.
    pub const fn highest(&self) -> Option<E> {
        self.highest
    }
    /// Checks `epoch` against the floor without raising it.
    pub fn check(&self, epoch: E) -> Result<(), StaleEpoch<E>> {
        match self.highest {
            Some(floor) if epoch < floor => Err(StaleEpoch { got: epoch, floor }),
            _ => Ok(()),
        }
    }
    /// Admits `epoch` if it is `≥` the floor and raises the floor to it.
    pub fn admit(&mut self, epoch: E) -> Result<(), StaleEpoch<E>> {
        self.check(epoch)?;
        self.highest = Some(epoch);
        Ok(())
    }
}

/// `(cell, lease_epoch)`: the fencing token every authority-bearing bus message carries (contracts §3.3 B7, A3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CellLeaseToken {
    /// The Cell.
    pub cell: CellId,
    /// The lease epoch of the sender's lease on that Cell.
    pub lease_epoch: LeaseEpoch,
}

impl Encode for CellLeaseToken {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.cell.encode(w)?;
        self.lease_epoch.encode(w)
    }
}
impl<'de> Decode<'de> for CellLeaseToken {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            cell: CellId::decode(r)?,
            lease_epoch: LeaseEpoch::decode(r)?,
        })
    }
}

/// `(lease_epoch, tick)` of a checkpoint batch, ordered lexicographically (ADR-0008 §D4: a write applies only if
/// this pair exceeds the stored one).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckpointStamp {
    /// Lease epoch of the writing Cell (compared first).
    pub lease_epoch: LeaseEpoch,
    /// Tick of the batch.
    pub tick: Tick,
}

impl Encode for CheckpointStamp {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.lease_epoch.encode(w)?;
        self.tick.encode(w)
    }
}
impl<'de> Decode<'de> for CheckpointStamp {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            lease_epoch: LeaseEpoch::decode(r)?,
            tick: Tick::decode(r)?,
        })
    }
}

/// A fenced-lease key (contracts §2.5): UTF-8, 1..=128 bytes, scoped to one resource.
///
/// Non-empty is `[INVENTED]` (the contract gives only the 128 B cap).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseKey(String);

impl LeaseKey {
    /// Maximum length in bytes (contracts §2.5).
    pub const MAX_LEN: usize = 128;

    /// Validates a key.
    pub fn new(key: &str) -> Result<Self, crate::codec::LengthError> {
        if key.is_empty() || key.len() > Self::MAX_LEN {
            return Err(crate::codec::LengthError {
                len: key.len(),
                max: Self::MAX_LEN,
            });
        }
        Ok(Self(key.to_owned()))
    }
    /// The key.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LeaseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LeaseKey({:?})", self.0)
    }
}
impl Encode for LeaseKey {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_str(&self.0, Self::MAX_LEN)
    }
}
impl<'de> Decode<'de> for LeaseKey {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let s = r.read_str(Self::MAX_LEN)?;
        Ok(Self::new(s)?)
    }
}

/// A fenced lease `Lease{key, epoch}` (contracts §5.3 P4) of one resource: the token a fenced operation presents.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FencedLease {
    /// The resource whose namespace the key belongs to.
    pub resource: ResourceId,
    /// The lease key.
    pub key: LeaseKey,
    /// The grant's epoch.
    pub epoch: FenceEpoch,
}

impl Encode for FencedLease {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.resource.encode(w)?;
        self.key.encode(w)?;
        self.epoch.encode(w)
    }
}
impl<'de> Decode<'de> for FencedLease {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            resource: ResourceId::decode(r)?,
            key: LeaseKey::decode(r)?,
            epoch: FenceEpoch::decode(r)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{decode_exact, encode_to_vec};

    #[test]
    fn relation_classification() {
        let k = AuthorityEpoch::new(10);
        assert_eq!(AuthorityEpoch::new(9).relation_to(k), EpochRelation::Older);
        assert_eq!(
            AuthorityEpoch::new(10).relation_to(k),
            EpochRelation::Duplicate
        );
        assert_eq!(
            AuthorityEpoch::new(11).relation_to(k),
            EpochRelation::Successor
        );
        assert_eq!(
            AuthorityEpoch::new(14).relation_to(k),
            EpochRelation::Ahead { by: 4 }
        );
        assert_eq!(
            FenceEpoch::new(u64::MAX).relation_to(FenceEpoch::ZERO),
            EpochRelation::Ahead { by: u64::MAX }
        );
    }

    #[test]
    fn pair_continuity_and_resolve() {
        let k = AuthorityEpoch::new(41);
        let accepted = k.pair_successor().unwrap();
        assert_eq!(accepted.get(), 42);
        assert!(accepted.is_pair_successor_of(k));
        assert!(!AuthorityEpoch::new(43).is_pair_successor_of(k));
        assert!(!AuthorityEpoch::new(0).is_pair_successor_of(AuthorityEpoch::new(u32::MAX)));
        assert_eq!(AuthorityEpoch::resolve_after(k).unwrap().get(), 43);
        assert!(AuthorityEpoch::resolve_after(AuthorityEpoch::new(u32::MAX - 1)).is_err());
        assert!(AuthorityEpoch::new(u32::MAX).checked_next().is_err());
        assert_eq!(
            LeaseEpoch::new(4).checked_next().unwrap(),
            LeaseEpoch::new(5)
        );
    }

    #[test]
    fn ownership_serial_arithmetic() {
        let a = OwnershipEpoch::new(65535);
        let b = a.wrapping_next();
        assert_eq!(b.get(), 0);
        assert!(b.is_newer_than(a));
        assert!(!a.is_newer_than(b));
        assert!(!a.is_newer_than(a));
        assert!(OwnershipEpoch::new(100).is_newer_than(OwnershipEpoch::new(99)));
        assert!(!OwnershipEpoch::new(0x8000).is_newer_than(OwnershipEpoch::new(0)));
    }

    #[test]
    fn floors() {
        let mut f: EpochFloor<FenceEpoch> = EpochFloor::new();
        assert!(f.admit(FenceEpoch::new(5)).is_ok());
        assert!(
            f.admit(FenceEpoch::new(5)).is_ok(),
            "equal epochs are admitted (≥ floor)"
        );
        assert_eq!(
            f.admit(FenceEpoch::new(4)),
            Err(StaleEpoch {
                got: FenceEpoch::new(4),
                floor: FenceEpoch::new(5)
            })
        );
        assert!(f.admit(FenceEpoch::new(9)).is_ok());
        assert_eq!(f.highest(), Some(FenceEpoch::new(9)));
        assert!(f.check(FenceEpoch::new(8)).is_err());
        let f = EpochFloor::starting_at(LeaseEpoch::new(3));
        assert!(f.check(LeaseEpoch::new(2)).is_err());
    }

    #[test]
    fn checkpoint_stamp_order() {
        let a = CheckpointStamp {
            lease_epoch: LeaseEpoch::new(2),
            tick: Tick::new(900),
        };
        let b = CheckpointStamp {
            lease_epoch: LeaseEpoch::new(3),
            tick: Tick::new(10),
        };
        assert!(b > a, "lease epoch dominates the tick");
        let c = CheckpointStamp {
            tick: Tick::new(901),
            ..a
        };
        assert!(c > a);
        assert_eq!(
            decode_exact::<CheckpointStamp>(&encode_to_vec(&b, 16).unwrap()),
            Ok(b)
        );
    }

    #[test]
    fn lease_keys() {
        assert!(LeaseKey::new("").is_err());
        assert!(LeaseKey::new(&"k".repeat(129)).is_err());
        let k = LeaseKey::new(&"é".repeat(64)).unwrap();
        assert_eq!(k.as_str().len(), 128);
        let lease = FencedLease {
            resource: ResourceId::new("heist-core").unwrap(),
            key: k,
            epoch: FenceEpoch::new(77),
        };
        let enc = encode_to_vec(&lease, 512).unwrap();
        assert_eq!(decode_exact::<FencedLease>(&enc), Ok(lease));
        // An empty key on the wire is refused.
        let mut w = Writer::new(16);
        w.write_str("", 128).unwrap();
        assert!(decode_exact::<LeaseKey>(w.as_slice()).is_err());
    }

    #[test]
    fn cell_lease_token_round_trip() {
        let t = CellLeaseToken {
            cell: CellId::new(12),
            lease_epoch: LeaseEpoch::new(3),
        };
        assert_eq!(
            decode_exact::<CellLeaseToken>(&encode_to_vec(&t, 8).unwrap()),
            Ok(t)
        );
    }
}
