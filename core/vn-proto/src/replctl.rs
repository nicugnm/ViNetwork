// SPDX-License-Identifier: MIT OR Apache-2.0
//! Replication CONTROL messages (S→C on CONTROL; ADR-0002 rev 4 §D5 "CONTROL messages", ADR-0003 rev 4 §D9, §D12;
//! ids in [`crate::registry::REPLICATION_CONTROL`]).
//!
//! These tell a client which entities are in its view and which it simulates. The entity's state itself travels on
//! SNAPSHOT (records against acked baselines, [`crate::snapshot`]). A client never sends these: the gateway refuses
//! any `0x01xx` type from a client ([`crate::registry::client_may_send`]).
//!
//! | Type | Message | Body |
//! |---|---|---|
//! | `0x0101` | [`Spawn`] | `slot u16 (pack12) ‖ wire_id u64 ‖ archetype u32 ‖ flags u8` |
//! | `0x0102` | [`Despawn`] | `slot u16` |
//! | `0x0103` | [`OwnershipGrant`] | `slot u16 ‖ ownership_epoch u16` |
//! | `0x0104` | [`OwnershipRevoke`] | `slot u16 ‖ ownership_epoch u16` |
//! | `0x0105` | [`Correction`] | `slot u16 ‖ ownership_epoch u16 ‖ owner_seq u16 ‖ record (len u16 ‖ ≤ 32 B)` |
//! | `0x0106` | Teleport | reserved (M2) |
//!
//! Layouts are `[INVENTED]` (little-endian, B1 envelope), to be recorded in `spec/net.md`. `wire_id` is the gateway's
//! keyed permutation of the EntityId (never the EntityId itself, ADR-0003 §D9 leak minimisation). A Correction's
//! `record` is a `vn-repl` kinematic keyframe record (mask `0xFF`, every field present).

use vn_types::codec::{
    DecodeError, EncodeError, MessageType, Reader, SchemaVersion, Versioned, Writer,
};
use vn_types::{BoundedBytes, ClientSlot, Decode, Encode};

/// Replication CONTROL type ids.
pub mod types {
    use vn_types::codec::MessageType;
    /// [`super::Spawn`].
    pub const SPAWN: MessageType = MessageType::new(0x0101);
    /// [`super::Despawn`].
    pub const DESPAWN: MessageType = MessageType::new(0x0102);
    /// [`super::OwnershipGrant`].
    pub const OWNERSHIP_GRANT: MessageType = MessageType::new(0x0103);
    /// [`super::OwnershipRevoke`].
    pub const OWNERSHIP_REVOKE: MessageType = MessageType::new(0x0104);
    /// [`super::Correction`].
    pub const CORRECTION: MessageType = MessageType::new(0x0105);
    /// Teleport (reserved, M2).
    pub const TELEPORT: MessageType = MessageType::new(0x0106);
}

/// Spawn flag: the client's own (player) entity.
pub const SPAWN_FLAG_SELF: u8 = 0x01;
/// Spawn flag: the client simulates (owns) the entity.
pub const SPAWN_FLAG_OWNED: u8 = 0x02;
/// Spawn flag: far-tier proxy (state comes on PROXY, not SNAPSHOT).
pub const SPAWN_FLAG_PROXY: u8 = 0x04;
const SPAWN_FLAGS_KNOWN: u8 = SPAWN_FLAG_SELF | SPAWN_FLAG_OWNED | SPAWN_FLAG_PROXY;

/// Largest Correction record (a full kinematic record is 152 bits with its header; 32 B leaves room).
pub const MAX_CORRECTION_RECORD: usize = 32;

/// `Spawn{slot, wire_id, archetype, flags}`: an entity entered the client's view at `slot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Spawn {
    /// Slot and generation in this client's view.
    pub slot: ClientSlot,
    /// Keyed permutation of the EntityId.
    pub wire_id: u64,
    /// Archetype (adapter-defined model class).
    pub archetype: u32,
    /// [`SPAWN_FLAG_SELF`], [`SPAWN_FLAG_OWNED`], [`SPAWN_FLAG_PROXY`]; other bits must be zero.
    pub flags: u8,
}

impl Encode for Spawn {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.slot.encode(w)?;
        w.write_u64(self.wire_id)?;
        w.write_u32(self.archetype)?;
        w.write_u8(self.flags)
    }
}

impl Versioned for Spawn {
    const TYPE: MessageType = types::SPAWN;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 2 + 8 + 4 + 1;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let slot = ClientSlot::decode(r)?;
        let wire_id = r.read_u64()?;
        let archetype = r.read_u32()?;
        let flags = r.read_u8()?;
        if flags & !SPAWN_FLAGS_KNOWN != 0 {
            return Err(DecodeError::InvalidValue {
                what: "Spawn.flags",
            });
        }
        Ok(Self {
            slot,
            wire_id,
            archetype,
            flags,
        })
    }
}

/// `Despawn{slot}`: the entity left the view; the slot's generation is retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Despawn {
    /// Slot and generation.
    pub slot: ClientSlot,
}

impl Encode for Despawn {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.slot.encode(w)
    }
}

impl Versioned for Despawn {
    const TYPE: MessageType = types::DESPAWN;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 2;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            slot: ClientSlot::decode(r)?,
        })
    }
}

macro_rules! ownership_msg {
    ($(#[$m:meta])* $name:ident, $ty:expr) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name {
            /// Slot and generation.
            pub slot: ClientSlot,
            /// Ownership epoch (OWNER records must carry it, ADR-0003 §D8).
            pub ownership_epoch: u16,
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
                self.slot.encode(w)?;
                w.write_u16(self.ownership_epoch)
            }
        }

        impl Versioned for $name {
            const TYPE: MessageType = $ty;
            const VERSION: SchemaVersion = SchemaVersion::new(1);
            const MAX_ENCODED_LEN: usize = 4;
            fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
                Ok(Self {
                    slot: ClientSlot::decode(r)?,
                    ownership_epoch: r.read_u16()?,
                })
            }
        }
    };
}

ownership_msg!(
    /// `OwnershipGrant{slot, epoch}`: the client now simulates the entity and sends OWNER records for it.
    OwnershipGrant,
    types::OWNERSHIP_GRANT
);
ownership_msg!(
    /// `OwnershipRevoke{slot, epoch}`: the client stops simulating the entity (records with this epoch are refused).
    OwnershipRevoke,
    types::OWNERSHIP_REVOKE
);

/// `Correction{slot, epoch, owner_seq, record}`: the authority refused the client's movement (V8) and pins its owned
/// entity to `record` (ADR-0003 §D8).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Correction {
    /// Slot and generation.
    pub slot: ClientSlot,
    /// Ownership epoch.
    pub ownership_epoch: u16,
    /// The last owner sequence the authority applied.
    pub owner_seq: u16,
    /// `vn-repl` kinematic keyframe record (byte-padded bits).
    pub record: BoundedBytes<MAX_CORRECTION_RECORD>,
}

impl Encode for Correction {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.slot.encode(w)?;
        w.write_u16(self.ownership_epoch)?;
        w.write_u16(self.owner_seq)?;
        let len = u16::try_from(self.record.len()).map_err(|_| EncodeError::LengthExceeded {
            len: self.record.len(),
            max: MAX_CORRECTION_RECORD,
        })?;
        w.write_u16(len)?;
        w.write_raw(self.record.as_slice())
    }
}

impl Versioned for Correction {
    const TYPE: MessageType = types::CORRECTION;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 2 + 2 + 2 + 2 + MAX_CORRECTION_RECORD;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let slot = ClientSlot::decode(r)?;
        let ownership_epoch = r.read_u16()?;
        let owner_seq = r.read_u16()?;
        let len = usize::from(r.read_u16()?);
        if len > MAX_CORRECTION_RECORD {
            return Err(DecodeError::InvalidValue {
                what: "Correction.record length",
            });
        }
        let record = BoundedBytes::from_slice(r.read_slice(len)?).map_err(|_| {
            DecodeError::InvalidValue {
                what: "Correction.record length",
            }
        })?;
        Ok(Self {
            slot,
            ownership_epoch,
            owner_seq,
            record,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{decode_message, open_envelope, seal_envelope};
    use proptest::prelude::*;

    fn slot(s: u16, g: u8) -> ClientSlot {
        ClientSlot::new(s, g).unwrap()
    }

    #[test]
    fn round_trips() {
        let sp = Spawn {
            slot: slot(511, 7),
            wire_id: 0x0102_0304_0506_0708,
            archetype: 9,
            flags: SPAWN_FLAG_SELF | SPAWN_FLAG_OWNED,
        };
        let b = seal_envelope(&sp).unwrap();
        assert_eq!(b.len(), 3 + Spawn::MAX_ENCODED_LEN);
        assert_eq!(&b[..3], &[0x01, 0x01, 1]);
        assert_eq!(
            decode_message::<Spawn>(&open_envelope(&b).unwrap()).unwrap(),
            sp
        );
        let d = Despawn { slot: slot(3, 1) };
        let b = seal_envelope(&d).unwrap();
        assert_eq!(
            decode_message::<Despawn>(&open_envelope(&b).unwrap()).unwrap(),
            d
        );
        let g = OwnershipGrant {
            slot: slot(4, 2),
            ownership_epoch: 77,
        };
        let b = seal_envelope(&g).unwrap();
        assert_eq!(
            decode_message::<OwnershipGrant>(&open_envelope(&b).unwrap()).unwrap(),
            g
        );
        assert!(decode_message::<OwnershipRevoke>(&open_envelope(&b).unwrap()).is_err());
        let c = Correction {
            slot: slot(4, 2),
            ownership_epoch: 77,
            owner_seq: 1000,
            record: BoundedBytes::from_slice(&[0xAB; 19]).unwrap(),
        };
        let b = seal_envelope(&c).unwrap();
        assert_eq!(
            decode_message::<Correction>(&open_envelope(&b).unwrap()).unwrap(),
            c
        );
    }

    #[test]
    fn strict_decoding() {
        let sp = Spawn {
            slot: slot(1, 0),
            wire_id: 1,
            archetype: 1,
            flags: 0,
        };
        let mut b = seal_envelope(&sp).unwrap();
        let last = b.len() - 1;
        b[last] = 0x08; // unknown flag
        assert!(decode_message::<Spawn>(&open_envelope(&b).unwrap()).is_err());
        let mut b = seal_envelope(&Despawn { slot: slot(1, 0) }).unwrap();
        b[4] = 0xF0; // top bits of pack12 set
        assert!(decode_message::<Despawn>(&open_envelope(&b).unwrap()).is_err());
        // Correction record length above the cap.
        let mut b = seal_envelope(&Correction {
            slot: slot(1, 0),
            ownership_epoch: 0,
            owner_seq: 0,
            record: BoundedBytes::from_slice(&[]).unwrap(),
        })
        .unwrap();
        b[9] = 33;
        b.extend_from_slice(&[0; 33]);
        assert!(decode_message::<Correction>(&open_envelope(&b).unwrap()).is_err());
    }

    proptest! {
        #[test]
        fn decoders_never_panic(data in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Ok(env) = open_envelope(&data) {
                let _ = decode_message::<Spawn>(&env);
                let _ = decode_message::<Despawn>(&env);
                let _ = decode_message::<OwnershipGrant>(&env);
                let _ = decode_message::<OwnershipRevoke>(&env);
                let _ = decode_message::<Correction>(&env);
            }
        }
    }
}
