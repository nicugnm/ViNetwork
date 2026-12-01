// SPDX-License-Identifier: MIT OR Apache-2.0
//! Property tests of the ConsensusLog state machine: whatever the command sequence, lease epochs never decrease,
//! EntityId blocks and decision ids are strictly increasing and never reused, a snapshot restores the identical
//! state, and hostile command bytes never panic.

mod common;

use std::collections::BTreeMap;

use common::*;
use openraft::LogId;
use openraft::type_config::alias::{LeaderIdOf, LogIdOf};
use openraft::vote::RaftLeaderId;
use proptest::prelude::*;
use vn_cell_manager::CmConfig;
use vn_cell_manager::state::{CmCommand, CmResponse, ConsensusState, Floors};
use vn_cell_manager::storage::StateMachineCore;
use vn_types::codec::{decode_exact, encode_to_vec};
use vn_types::{AuthorityEpoch, CellId, EntityId, LeaseEpoch, NodeId, Tick, UnixMillis};

fn arb_cmd() -> impl Strategy<Value = CmCommand> {
    let node = (1u32..6).prop_map(NodeId::new);
    let cell = (1u32..5).prop_map(CellId::new);
    let tick = (0u64..10_000).prop_map(Tick::new);
    prop_oneof![
        Just(CmCommand::EnrollNode {
            roles: worker(),
            tick: Tick::ZERO
        }),
        Just(CmCommand::EnrollNode {
            roles: services(),
            tick: Tick::ZERO
        }),
        (1u32..5).prop_map(|c| CmCommand::DefineCell { def: cell_def(c) }),
        (cell.clone(), node.clone(), 0u32..6, tick.clone()).prop_map(|(cell, node, e, tick)| {
            CmCommand::GrantCell {
                cell,
                node,
                expect: LeaseEpoch::new(e),
                tick,
            }
        }),
        (cell.clone(), 0u32..6, tick.clone()).prop_map(|(cell, e, tick)| CmCommand::ReleaseCell {
            cell,
            lease_epoch: LeaseEpoch::new(e),
            tick
        }),
        (node.clone(), tick.clone()).prop_map(|(node, tick)| CmCommand::ExpireNode { node, tick }),
        (node.clone(), tick.clone()).prop_map(|(node, tick)| CmCommand::DenyNode { node, tick }),
        (node.clone(), tick.clone())
            .prop_map(|(node, tick)| CmCommand::GrantIdBlock { node, tick }),
        (cell.clone(), 0u32..6, 0u32..100, tick.clone()).prop_map(|(winner, l, ep, tick)| {
            CmCommand::RecordResolve {
                entity: EntityId::new(5).unwrap(),
                epoch: AuthorityEpoch::new(ep),
                winner,
                winner_lease_epoch: LeaseEpoch::new(l),
                tick,
            }
        }),
        tick.clone().prop_map(|tick| CmCommand::FenceAll { tick }),
        (0u64..50, 0u64..50, 0u32..20, 0u32..20).prop_map(|(b, d, n, l)| {
            CmCommand::AdvanceFloors {
                floors: Floors {
                    entity_block: b,
                    decision: d,
                    node: n,
                    lease_epoch: l,
                },
            }
        }),
        tick.prop_map(|before| CmCommand::Prune { before }),
        (0u16..20, node, 0u32..4).prop_map(|(partition, node, e)| CmCommand::GrantPartition {
            partition,
            node,
            expect: LeaseEpoch::new(e)
        }),
        // The fenced-lease journal (P4): grants (all or one, sometimes a wrong P), conditional appends, trims, restores.
        (
            prop_oneof![Just(4u16), Just(5u16)],
            proptest::option::of(0u16..6)
        )
            .prop_map(|(partitions, only)| CmCommand::FenceGrant { partitions, only }),
        (
            0u16..5,
            0u32..6,
            proptest::collection::vec(any::<u8>(), 0..40)
        )
            .prop_map(|(partition, e, record)| CmCommand::FenceAppend {
                partition,
                lease_epoch: LeaseEpoch::new(e),
                record,
            }),
        (0u16..5, 0u32..6, proptest::collection::vec(0u64..20, 0..6)).prop_map(
            |(partition, e, drop)| CmCommand::FenceTrim {
                partition,
                lease_epoch: LeaseEpoch::new(e),
                drop,
            }
        ),
        (0u16..5, proptest::collection::vec(any::<u8>(), 0..40)).prop_map(|(partition, record)| {
            CmCommand::FenceRestore {
                partitions: 4,
                partition,
                record,
            }
        }),
    ]
}

fn log_id(i: u64) -> LogIdOf<CmConfig> {
    LogId::new(LeaderIdOf::<CmConfig>::new(1, 1).to_committed(), i)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn epochs_blocks_and_decisions_only_move_forward(cmds in proptest::collection::vec(arb_cmd(), 1..80)) {
        let mut s = ConsensusState::new();
        s.apply_command(&CmCommand::InitWorld { world: WORLD, t0: UnixMillis::new(1), service_partitions: 16 });
        let mut epochs: BTreeMap<CellId, LeaseEpoch> = BTreeMap::new();
        let mut last_block: Option<u64> = None;
        let mut last_decision = 0u64;
        let mut last_node = 0u32;
        let mut map_version = s.map_version();
        let mut fence_epochs: BTreeMap<usize, LeaseEpoch> = BTreeMap::new();
        for (i, cmd) in cmds.iter().enumerate() {
            let resp = s.apply(&log_id(i as u64 + 2), cmd);
            match resp {
                CmResponse::Block(b) => {
                    prop_assert!(last_block.is_none_or(|l| b.index.get() > l), "block {} after {:?}", b.index.get(), last_block);
                    last_block = Some(b.index.get());
                }
                CmResponse::Decision(id) => {
                    prop_assert!(id > last_decision);
                    last_decision = id;
                }
                CmResponse::Node(n) => {
                    prop_assert!(n.get() > last_node);
                    last_node = n.get();
                }
                _ => {}
            }
            for (c, l) in s.cells() {
                if let Some(prev) = epochs.insert(*c, l.lease_epoch) {
                    prop_assert!(l.lease_epoch >= prev, "cell {c:?} epoch went back");
                }
                // A held lease always has a holder that is enrolled and not deny-listed.
                if l.state.is_held() {
                    let h = l.holder.unwrap();
                    prop_assert!(s.node(h).is_some_and(|r| !r.denied));
                }
            }
            // Authority partition epochs never go back; an append commits only at the current epoch.
            for (p, fp) in s.fence_partitions().enumerate() {
                if let Some(prev) = fence_epochs.insert(p, fp.lease_epoch) {
                    prop_assert!(fp.lease_epoch >= prev, "fence partition {p} epoch went back");
                }
            }
            if let (CmCommand::FenceAppend { partition, lease_epoch, .. }, CmResponse::FenceSeq(_)) = (cmd, &resp) {
                prop_assert_eq!(s.fence_partition(*partition).map(|p| p.lease_epoch), Some(*lease_epoch));
                prop_assert!(*lease_epoch > LeaseEpoch::ZERO);
            }
            prop_assert!(s.map_version() >= map_version);
            map_version = s.map_version();
        }
        // The snapshot (logical record stream) restores the identical state.
        let bytes = s.encode_state().unwrap();
        let mut restored = ConsensusState::new();
        restored.restore_state(&bytes).unwrap();
        prop_assert!(restored == s, "snapshot round trip changed the state");
    }

    #[test]
    fn hostile_command_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        let mut s = ConsensusState::new();
        s.apply_command(&CmCommand::InitWorld { world: WORLD, t0: UnixMillis::new(1), service_partitions: 4 });
        if let Ok(cmd) = decode_exact::<CmCommand>(&bytes) {
            let _ = s.apply_command(&cmd);
            // Whatever decodes re-encodes to the same bytes (canonical codec).
            prop_assert_eq!(encode_to_vec(&cmd, 1 << 16).unwrap(), bytes);
        }
    }

    #[test]
    fn hostile_snapshots_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let mut s = ConsensusState::new();
        let _ = s.restore_state(&bytes);
    }

    #[test]
    fn command_codec_round_trips(cmd in arb_cmd()) {
        let bytes = encode_to_vec(&cmd, 1 << 16).unwrap();
        prop_assert_eq!(decode_exact::<CmCommand>(&bytes).unwrap(), cmd);
    }
}

#[test]
fn commands_before_init_are_refused() {
    let mut s = ConsensusState::new();
    let r = s.apply_command(&CmCommand::GrantIdBlock {
        node: NodeId::new(1),
        tick: Tick::ZERO,
    });
    assert!(matches!(r, CmResponse::Refused(_)));
    assert_eq!(s.id_high_water(), None);
}
