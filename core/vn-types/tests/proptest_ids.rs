// SPDX-License-Identifier: MIT OR Apache-2.0
//! Property tests for ids, epochs and ticks (contracts §2.5, §2.6).

use core::time::Duration;

use proptest::prelude::*;
use vn_types::{
    AuthorityEpoch, ClientSlot, ENTITY_ID_BLOCK_COUNT, EntityId, EntityIdAllocator, EntityIdBlock,
    EntityIdBlockIndex, EpochFloor, EpochRelation, FenceEpoch, ID53_LIMIT, NodeId, OwnershipEpoch,
    PlayerId, SessionId, SpaceId, Tick, TickSpan, WireTick,
};

proptest! {
    #![proptest_config(ProptestConfig { cases: 1024, ..ProptestConfig::default() })]

    #[test]
    fn id53_constructors_accept_exactly_the_valid_range(v in any::<u64>()) {
        let valid = (1..ID53_LIMIT).contains(&v);
        prop_assert_eq!(EntityId::new(v).is_ok(), valid);
        prop_assert_eq!(PlayerId::new(v).is_ok(), valid);
        prop_assert_eq!(SessionId::new(v).is_ok(), valid);
        prop_assert_eq!(SpaceId::new(v).is_ok(), valid);
        if valid {
            prop_assert_eq!(EntityId::new(v).unwrap().get(), v);
            // Survives a double round trip (Luau / TypeScript numbers).
            prop_assert_eq!(v as f64 as u64, v);
        }
    }

    #[test]
    fn client_slot_pack_round_trip(slot in 0u16..512, generation in 0u8..8) {
        let s = ClientSlot::new(slot, generation).unwrap();
        prop_assert!(s.pack12() < 0x1000);
        prop_assert_eq!(ClientSlot::from_pack12(s.pack12()).unwrap(), s);
    }

    #[test]
    fn client_slot_unpack_never_panics(raw in any::<u16>()) {
        let r = ClientSlot::from_pack12(raw);
        prop_assert_eq!(r.is_ok(), raw < 0x1000);
    }

    #[test]
    fn every_issued_id_is_in_its_block(index in 0u64..ENTITY_ID_BLOCK_COUNT, take in 1usize..64, node in any::<u32>()) {
        let block = EntityIdBlock {
            index: EntityIdBlockIndex::new(index).unwrap(),
            node: NodeId::new(node),
            grant_tick: Tick::new(10),
        };
        let mut alloc = EntityIdAllocator::new(block);
        let mut last = 0u64;
        for _ in 0..take {
            let id = alloc.issue(Tick::new(10)).unwrap();
            prop_assert!(block.contains(id));
            prop_assert!(id.get() > last, "ids strictly increase");
            prop_assert!(block.admits_unseen(id, NodeId::new(node), Tick::new(11)));
            last = id.get();
        }
    }

    #[test]
    fn epoch_relation_is_consistent_with_order(a in any::<u32>(), b in any::<u32>()) {
        let (a, b) = (AuthorityEpoch::new(a), AuthorityEpoch::new(b));
        match a.relation_to(b) {
            EpochRelation::Older => prop_assert!(a < b),
            EpochRelation::Duplicate => prop_assert_eq!(a, b),
            EpochRelation::Successor => prop_assert!(a.is_pair_successor_of(b)),
            EpochRelation::Ahead { by } => {
                prop_assert!(by >= 2);
                prop_assert_eq!(u64::from(a.get()) - u64::from(b.get()), by);
            }
        }
    }

    #[test]
    fn ownership_serial_order_is_antisymmetric(a in any::<u16>(), b in any::<u16>()) {
        let (a, b) = (OwnershipEpoch::new(a), OwnershipEpoch::new(b));
        prop_assert!(!(a.is_newer_than(b) && b.is_newer_than(a)));
        prop_assert!(a.wrapping_next().is_newer_than(a));
    }

    #[test]
    fn floor_never_goes_backwards(seq in prop::collection::vec(any::<u64>(), 1..64)) {
        let mut floor: EpochFloor<FenceEpoch> = EpochFloor::new();
        let mut max_admitted: Option<u64> = None;
        for raw in seq {
            let admitted = floor.admit(FenceEpoch::new(raw)).is_ok();
            prop_assert_eq!(admitted, max_admitted.is_none_or(|m| raw >= m));
            if admitted {
                max_admitted = Some(raw);
            }
            prop_assert_eq!(floor.highest().map(FenceEpoch::get), max_admitted);
        }
    }

    #[test]
    fn tick_from_elapsed_matches_definition(nanos in 0u64..(1u64 << 62)) {
        let t = Tick::from_elapsed(Duration::from_nanos(nanos));
        let expected = (u128::from(nanos) * 30 / 1_000_000_000) as u64;
        prop_assert_eq!(t.get(), expected);
        prop_assert!(t.start_offset() <= Duration::from_nanos(nanos));
        prop_assert_eq!(Tick::from_elapsed(t.start_offset()), t);
    }

    #[test]
    fn wire_tick_extends_within_half_range(reference in (1u64 << 31)..(u64::MAX >> 1), delta in -(1i64 << 30)..(1i64 << 30)) {
        let truth = Tick::new(reference.checked_add_signed(delta).unwrap());
        let extended = truth.to_wire().extend(Tick::new(reference));
        prop_assert_eq!(extended, Some(truth));
    }

    #[test]
    fn wire_tick_extend_never_panics(raw in any::<u32>(), reference in any::<u64>()) {
        if let Some(t) = WireTick::new(raw).extend(Tick::new(reference)) {
            prop_assert_eq!(t.to_wire(), WireTick::new(raw));
        }
    }

    #[test]
    fn tick_span_duration_round_trip(ticks in 0u64..(1u64 << 40)) {
        let span = TickSpan::from_ticks(ticks);
        prop_assert_eq!(TickSpan::from_duration_ceil(span.as_duration()).get() <= ticks + 1, true);
        prop_assert!(TickSpan::from_duration_ceil(span.as_duration()).get() >= ticks);
    }
}
