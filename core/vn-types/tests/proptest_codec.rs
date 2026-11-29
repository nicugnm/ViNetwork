// SPDX-License-Identifier: MIT OR Apache-2.0
//! Property tests for the bounded codec (threat model FZ-1 oracle: no panic on any input; decode∘encode round-trips).

use proptest::prelude::*;
use vn_types::codec::{MAX_DEPTH, Reader, Writer, decode_exact, encode_to_vec};
use vn_types::{
    AuthorityEpoch, BoundedBytes, BoundedString, BoundedVec, CellLeaseToken, CheckpointStamp,
    ClientSlot, Decode, DecodeError, Encode, EntityId, EntityIdBlock, FencedLease, LeaseEpoch,
    RoleSet, SpaceRef, Tick, Vec3,
};

/// A composite type exercising nesting, options, bounded containers and validated ids.
#[derive(Debug, Clone, PartialEq)]
struct Sample {
    entity: EntityId,
    epoch: AuthorityEpoch,
    tick: Tick,
    pos: Vec3,
    tags: BoundedVec<BoundedString<16>, 8>,
    blob: BoundedBytes<64>,
    parent: Option<EntityId>,
    flag: bool,
}

impl Encode for Sample {
    fn encode(&self, w: &mut Writer) -> Result<(), vn_types::EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.tick.encode(w)?;
        self.pos.encode(w)?;
        self.tags.encode(w)?;
        self.blob.encode(w)?;
        self.parent.encode(w)?;
        self.flag.encode(w)
    }
}

impl<'de> Decode<'de> for Sample {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: Decode::decode(r)?,
            epoch: Decode::decode(r)?,
            tick: Decode::decode(r)?,
            pos: Decode::decode(r)?,
            tags: Decode::decode(r)?,
            blob: Decode::decode(r)?,
            parent: Decode::decode(r)?,
            flag: Decode::decode(r)?,
        })
    }
}

fn entity_id() -> impl Strategy<Value = EntityId> {
    (1u64..(1u64 << 53)).prop_map(|v| EntityId::new(v).unwrap())
}

fn finite() -> impl Strategy<Value = f32> {
    -1.0e7f32..1.0e7f32
}

fn sample() -> impl Strategy<Value = Sample> {
    (
        entity_id(),
        any::<u32>(),
        any::<u64>(),
        (finite(), finite(), finite()),
        prop::collection::vec("[a-z]{0,16}", 0..=8),
        prop::collection::vec(any::<u8>(), 0..=64),
        prop::option::of(entity_id()),
        any::<bool>(),
    )
        .prop_map(
            |(entity, epoch, tick, (x, y, z), tags, blob, parent, flag)| Sample {
                entity,
                epoch: AuthorityEpoch::new(epoch),
                tick: Tick::new(tick),
                pos: Vec3::new(x, y, z),
                tags: BoundedVec::new(
                    tags.into_iter()
                        .map(|t| BoundedString::new(t).unwrap())
                        .collect(),
                )
                .unwrap(),
                blob: BoundedBytes::new(blob).unwrap(),
                parent,
                flag,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn varint_round_trip(v in any::<u64>()) {
        let mut w = Writer::new(16);
        w.write_varint_u64(v).unwrap();
        let bytes = w.into_vec();
        prop_assert!(bytes.len() <= 10);
        let mut r = Reader::new(&bytes);
        prop_assert_eq!(r.read_varint_u64().unwrap(), v);
        prop_assert!(r.is_empty());
    }

    #[test]
    fn varint_decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..16)) {
        let mut r = Reader::new(&bytes);
        if let Ok(v) = r.read_varint_u64() {
            // Canonical: re-encoding gives back exactly the consumed prefix.
            let mut w = Writer::new(16);
            w.write_varint_u64(v).unwrap();
            prop_assert_eq!(w.as_slice(), &bytes[..r.position()]);
        }
    }

    #[test]
    fn composite_round_trip(s in sample()) {
        let bytes = encode_to_vec(&s, 4096).unwrap();
        prop_assert_eq!(decode_exact::<Sample>(&bytes).unwrap(), s);
    }

    #[test]
    fn composite_decode_of_garbage_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_exact::<Sample>(&bytes);
        let _ = decode_exact::<FencedLease>(&bytes);
        let _ = decode_exact::<SpaceRef>(&bytes);
        let _ = decode_exact::<EntityIdBlock>(&bytes);
        let _ = decode_exact::<ClientSlot>(&bytes);
        let _ = decode_exact::<RoleSet>(&bytes);
        let _ = decode_exact::<BoundedVec<BoundedVec<BoundedBytes<8>, 4>, 4>>(&bytes);
    }

    #[test]
    fn truncation_is_an_error_not_a_panic(s in sample(), cut in 0usize..200) {
        let bytes = encode_to_vec(&s, 4096).unwrap();
        let cut = cut.min(bytes.len().saturating_sub(1));
        prop_assert!(decode_exact::<Sample>(&bytes[..cut]).is_err());
    }

    #[test]
    fn small_value_round_trips(cell in any::<u32>(), le in any::<u32>(), tick in any::<u64>()) {
        let t = CellLeaseToken { cell: vn_types::CellId::new(cell), lease_epoch: LeaseEpoch::new(le) };
        prop_assert_eq!(decode_exact::<CellLeaseToken>(&encode_to_vec(&t, 8).unwrap()).unwrap(), t);
        let s = CheckpointStamp { lease_epoch: LeaseEpoch::new(le), tick: Tick::new(tick) };
        prop_assert_eq!(decode_exact::<CheckpointStamp>(&encode_to_vec(&s, 12).unwrap()).unwrap(), s);
    }
}

#[test]
fn deeply_nested_input_hits_the_depth_limit() {
    // Option<Option<...>> nested 100 levels: decoding must stop at MAX_DEPTH with an error.
    fn decode_chain(r: &mut Reader<'_>, levels: usize) -> Result<(), DecodeError> {
        if levels == 0 {
            return Ok(());
        }
        match r.read_u8()? {
            1 => r.nested(|r| decode_chain(r, levels - 1)),
            _ => Ok(()),
        }
    }
    let bytes = vec![1u8; 100];
    let mut r = Reader::new(&bytes);
    assert_eq!(
        decode_chain(&mut r, 100),
        Err(DecodeError::DepthExceeded { max: MAX_DEPTH })
    );
}
