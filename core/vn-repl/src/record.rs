// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-entity records: what an authority Cell holds, checkpoints and ships in an Offer (ADR-0003 §D7 `state@n`,
//! ADR-0008 §D4 `components`).
//!
//! Records travel on the bus and into the framework store, so they have bounded encodings and decoders that validate
//! every field (finite floats, bounded component counts and widths).

use vn_types::{
    AuthorityEpoch, BoundedVec, Decode, DecodeError, Encode, EncodeError, EntityId, OwnershipEpoch,
    Reader, SessionId, Tick, Vec3, Writer,
};

use crate::schema::{Kinematics, MAX_COMPONENT_FIELDS, MAX_COMPONENTS};

/// One component value: quantized fields plus a change version (STATE channel per-key version, ADR-0002 §D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentValue {
    /// Component schema id.
    pub id: u16,
    /// Monotonic change version (wraps; compared by the receiver per key).
    pub version: u32,
    /// Quantized field values (checked against the schema by the writer).
    pub values: BoundedVec<u32, MAX_COMPONENT_FIELDS>,
    /// The session whose owner update last wrote it (contracts Q1 attribution; ADR-0001 I2).
    pub last_writer: Option<SessionId>,
}

impl Encode for ComponentValue {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u16(self.id)?;
        w.write_u32(self.version)?;
        w.write_seq_len(self.values.len(), MAX_COMPONENT_FIELDS)?;
        for v in self.values.iter() {
            w.write_varint_u64(u64::from(*v))?;
        }
        self.last_writer.encode(w)
    }
}

impl<'de> Decode<'de> for ComponentValue {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let id = r.read_u16()?;
        let version = r.read_u32()?;
        let n = r.read_seq_len(MAX_COMPONENT_FIELDS)?;
        let mut values = Vec::with_capacity(n.min(r.remaining()));
        for _ in 0..n {
            values.push(r.read_varint_u32()?);
        }
        let values = BoundedVec::new(values)?;
        let last_writer = Option::<SessionId>::decode(r)?;
        Ok(Self {
            id,
            version,
            values,
            last_writer,
        })
    }
}

/// Kinematics on the bus: finite floats only.
impl Encode for Kinematics {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.pos.encode(w)?;
        self.vel.encode(w)?;
        w.write_f32_finite(self.yaw)?;
        w.write_u8(self.flags)
    }
}

impl<'de> Decode<'de> for Kinematics {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            pos: Vec3::decode(r)?,
            vel: Vec3::decode(r)?,
            yaw: r.read_f32_finite()?,
            flags: r.read_u8()?,
        })
    }
}

/// The replicated record of one entity as its authority Cell holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct EntityRecord {
    /// The entity.
    pub id: EntityId,
    /// Archetype (opaque to the framework; adapter/mock data).
    pub archetype: u32,
    /// Kinematic component.
    pub kin: Kinematics,
    /// Authority epoch (A3).
    pub authority_epoch: AuthorityEpoch,
    /// Ownership epoch (§2.6).
    pub ownership_epoch: OwnershipEpoch,
    /// The simulation owner (a client session), if any.
    pub owner: Option<SessionId>,
    /// The last applied owner sequence number.
    pub owner_seq: u16,
    /// Last writer of the kinematic component (Q1).
    pub kin_writer: Option<SessionId>,
    /// Rich components, ascending by id.
    pub components: BoundedVec<ComponentValue, MAX_COMPONENTS>,
    /// Tick of first creation (checkpoint C6 "fresh id" evidence).
    pub spawned_at: Tick,
}

impl EntityRecord {
    /// A fresh record at authority epoch 0, unowned, without components.
    pub fn new(id: EntityId, archetype: u32, kin: Kinematics, spawned_at: Tick) -> Self {
        Self {
            id,
            archetype,
            kin,
            authority_epoch: AuthorityEpoch::ZERO,
            ownership_epoch: OwnershipEpoch::ZERO,
            owner: None,
            owner_seq: 0,
            kin_writer: None,
            components: BoundedVec::empty(),
            spawned_at,
        }
    }

    /// Sessions recorded as last writers of any component (Q1 attribution), deduplicated.
    pub fn last_writers(&self) -> Vec<SessionId> {
        let mut v: Vec<SessionId> = self
            .kin_writer
            .into_iter()
            .chain(self.components.iter().filter_map(|c| c.last_writer))
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Upper bound of the encoded size (used for bus and checkpoint caps).
    pub const MAX_ENCODED_LEN: usize = 8
        + 4
        + 29
        + 4
        + 2
        + 9
        + 2
        + 9
        + 10
        + MAX_COMPONENTS * (2 + 4 + 10 + MAX_COMPONENT_FIELDS * 5 + 9)
        + 8;
}

impl Encode for EntityRecord {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.id.encode(w)?;
        w.write_u32(self.archetype)?;
        self.kin.encode(w)?;
        self.authority_epoch.encode(w)?;
        self.ownership_epoch.encode(w)?;
        self.owner.encode(w)?;
        w.write_u16(self.owner_seq)?;
        self.kin_writer.encode(w)?;
        self.components.encode(w)?;
        self.spawned_at.encode(w)
    }
}

impl<'de> Decode<'de> for EntityRecord {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let rec = Self {
            id: EntityId::decode(r)?,
            archetype: r.read_u32()?,
            kin: Kinematics::decode(r)?,
            authority_epoch: AuthorityEpoch::decode(r)?,
            ownership_epoch: OwnershipEpoch::decode(r)?,
            owner: Option::<SessionId>::decode(r)?,
            owner_seq: r.read_u16()?,
            kin_writer: Option::<SessionId>::decode(r)?,
            components: BoundedVec::decode(r)?,
            spawned_at: Tick::decode(r)?,
        };
        // Components must be strictly ascending by id (canonical form; also rejects duplicates).
        let ascending = rec
            .components
            .windows(2)
            .all(|w| matches!((w.first(), w.get(1)), (Some(a), Some(b)) if a.id < b.id));
        if !ascending {
            return Err(DecodeError::InvalidValue {
                what: "EntityRecord.components order",
            });
        }
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vn_types::codec::{decode_exact, encode_to_vec};

    pub(crate) fn sample(id: u64) -> EntityRecord {
        let mut r = EntityRecord::new(
            EntityId::new(id).unwrap(),
            7,
            Kinematics {
                pos: Vec3::new(1.0, 2.0, 3.0),
                vel: Vec3::new(0.5, 0.0, 0.0),
                yaw: 1.5,
                flags: 1,
            },
            Tick::new(10),
        );
        r.owner = Some(SessionId::new(42).unwrap());
        r.kin_writer = r.owner;
        r.components = BoundedVec::new(vec![ComponentValue {
            id: 3,
            version: 9,
            values: BoundedVec::new(vec![1, 2, 300]).unwrap(),
            last_writer: Some(SessionId::new(43).unwrap()),
        }])
        .unwrap();
        r
    }

    #[test]
    fn round_trip_and_writers() {
        let r = sample(5);
        let bytes = encode_to_vec(&r, EntityRecord::MAX_ENCODED_LEN).unwrap();
        assert_eq!(decode_exact::<EntityRecord>(&bytes).unwrap(), r);
        assert_eq!(
            r.last_writers(),
            vec![SessionId::new(42).unwrap(), SessionId::new(43).unwrap()]
        );
    }

    #[test]
    fn rejects_unordered_components_and_nan() {
        let mut r = sample(5);
        let c = r.components[0].clone();
        r.components = BoundedVec::new(vec![c.clone(), c]).unwrap();
        let bytes = encode_to_vec(&r, EntityRecord::MAX_ENCODED_LEN).unwrap();
        assert!(decode_exact::<EntityRecord>(&bytes).is_err());
        let mut r = sample(5);
        r.kin.yaw = f32::NAN;
        assert!(encode_to_vec(&r, EntityRecord::MAX_ENCODED_LEN).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig { rng_seed: proptest::test_runner::RngSeed::Fixed(0xd4b72205), ..ProptestConfig::default() })]
        #[test]
        fn prop_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = decode_exact::<EntityRecord>(&bytes);
        }
    }
}
