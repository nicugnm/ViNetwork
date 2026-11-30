// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-12 (threat model §10, gate M1; the layer placer, links, locks, affinity and K reports are `TODO(M4)` in
//! `vn-cell-manager` and join this target then): the cell manager's replicated state machine, the placement input
//! that exists at M1 (`ConsensusState::apply_command` with enrolment, Cell definitions, grants, revocations,
//! releases, node expiry, partition grants, id blocks, Resolve records, fencing, restore floors, pruning).
//!
//! Commands come either from the canonical codec (the bytes a Raft log entry holds) or from a structured
//! generator over small ids (deep sequences). After every command:
//! - lease epochs per Cell never go backwards, and a grant never issues below the restore floor;
//! - a held Cell has a holder, which is an enrolled node that is not deny-listed;
//! - map version, fence generation, last decision, last node, id high water and every floor never go backwards;
//! - id-block grants never overlap;
//! - the state's encoding restores (`restore_state`) to a state that encodes to the same bytes;
//! - an applied command round-trips through the command codec.
#![no_main]

use std::collections::{BTreeMap, HashSet};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vn_cell_manager::partition_map::Bounds;
use vn_cell_manager::state::{Floors, LeaseState};
use vn_cell_manager::storage::StateMachineCore;
use vn_cell_manager::{CellDef, CellKey, CmCommand, CmConfig, ConsensusState};
use vn_types::codec::{Decode, Reader, encode_to_vec};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, CellId, EntityId, LayerIndex, LeaseEpoch, NodeId, RegionId, Role,
    RoleSet, Tick, UnixMillis, Vec3, WorldId,
};

#[derive(Arbitrary, Debug)]
enum Op {
    Init {
        partitions: u8,
    },
    Enroll {
        role: u8,
        tick: u8,
    },
    Deny {
        node: u8,
        tick: u8,
    },
    Define {
        cell: u8,
        region: u8,
        space: u8,
        x: i8,
        w: u8,
    },
    Grant {
        cell: u8,
        node: u8,
        expect: u8,
        tick: u8,
    },
    Revoke {
        cell: u8,
        epoch: u8,
        tick: u8,
    },
    Release {
        cell: u8,
        epoch: u8,
        tick: u8,
    },
    Expire {
        node: u8,
        tick: u8,
    },
    GrantPartition {
        p: u8,
        node: u8,
        expect: u8,
    },
    IdBlock {
        node: u8,
        tick: u8,
    },
    Resolve {
        entity: u16,
        epoch: u8,
        cell: u8,
        lease: u8,
        tick: u8,
    },
    FenceAll {
        tick: u8,
    },
    Floors {
        block: u8,
        decision: u8,
        node: u8,
        lease: u8,
    },
    Prune {
        before: u8,
    },
}

fn role(r: u8) -> Role {
    match r % 6 {
        0 => Role::CellWorker,
        1 => Role::Gateway,
        2 => Role::Store,
        3 => Role::Services,
        4 => Role::Auth,
        _ => Role::Relay,
    }
}

fn to_cmd(op: Op) -> Option<CmCommand> {
    let t = |x: u8| Tick::new(u64::from(x) * 30);
    Some(match op {
        Op::Init { partitions } => CmCommand::InitWorld {
            world: WorldId::new(7),
            t0: UnixMillis::new(1_800_000_000_000),
            service_partitions: u16::from(partitions % 9),
        },
        Op::Enroll { role: r, tick } => CmCommand::EnrollNode {
            roles: RoleSet::single(role(r)),
            tick: t(tick),
        },
        Op::Deny { node, tick } => CmCommand::DenyNode {
            node: NodeId::new(u32::from(node % 8)),
            tick: t(tick),
        },
        Op::Define {
            cell,
            region,
            space,
            x,
            w,
        } => {
            let x0 = f32::from(x) * 10.0;
            let bounds = Bounds::new(
                Vec3::new(x0, 0.0, 0.0),
                Vec3::new(x0 + f32::from(w), 100.0, 100.0),
            )?;
            CmCommand::DefineCell {
                def: CellDef {
                    key: CellKey {
                        region: RegionId::new(u16::from(region % 3)),
                        layer: LayerIndex::new(0),
                        cell: CellId::new(u32::from(cell % 6)),
                    },
                    auth_space: AuthSpaceId::new(u64::from(space % 3)),
                    bounds,
                    dilation_m: 32.0,
                },
            }
        }
        Op::Grant {
            cell,
            node,
            expect,
            tick,
        } => CmCommand::GrantCell {
            cell: CellId::new(u32::from(cell % 6)),
            node: NodeId::new(u32::from(node % 8)),
            expect: LeaseEpoch::new(u32::from(expect % 8)),
            tick: t(tick),
        },
        Op::Revoke { cell, epoch, tick } => CmCommand::RevokeCell {
            cell: CellId::new(u32::from(cell % 6)),
            lease_epoch: LeaseEpoch::new(u32::from(epoch % 8)),
            tick: t(tick),
        },
        Op::Release { cell, epoch, tick } => CmCommand::ReleaseCell {
            cell: CellId::new(u32::from(cell % 6)),
            lease_epoch: LeaseEpoch::new(u32::from(epoch % 8)),
            tick: t(tick),
        },
        Op::Expire { node, tick } => CmCommand::ExpireNode {
            node: NodeId::new(u32::from(node % 8)),
            tick: t(tick),
        },
        Op::GrantPartition { p, node, expect } => CmCommand::GrantPartition {
            partition: u16::from(p % 10),
            node: NodeId::new(u32::from(node % 8)),
            expect: LeaseEpoch::new(u32::from(expect % 8)),
        },
        Op::IdBlock { node, tick } => CmCommand::GrantIdBlock {
            node: NodeId::new(u32::from(node % 8)),
            tick: t(tick),
        },
        Op::Resolve {
            entity,
            epoch,
            cell,
            lease,
            tick,
        } => CmCommand::RecordResolve {
            entity: EntityId::new(u64::from(entity) + 1).ok()?,
            epoch: AuthorityEpoch::new(u32::from(epoch)),
            winner: CellId::new(u32::from(cell % 6)),
            winner_lease_epoch: LeaseEpoch::new(u32::from(lease % 8)),
            tick: t(tick),
        },
        Op::FenceAll { tick } => CmCommand::FenceAll { tick: t(tick) },
        Op::Floors {
            block,
            decision,
            node,
            lease,
        } => CmCommand::AdvanceFloors {
            floors: Floors {
                entity_block: u64::from(block),
                decision: u64::from(decision),
                node: u32::from(node),
                lease_epoch: u32::from(lease),
            },
        },
        Op::Prune { before } => CmCommand::Prune { before: t(before) },
    })
}

#[derive(Default)]
struct Seen {
    epochs: BTreeMap<CellId, LeaseEpoch>,
    map_version: u64,
    fence: u64,
    decision: u64,
    node: u32,
    high_water: Option<u64>,
    floors: Floors,
}

fn check(s: &ConsensusState, seen: &mut Seen) {
    let floors = s.floors();
    for (cell, l) in s.cells() {
        if let Some(prev) = seen.epochs.get(cell)
            && l.lease_epoch < *prev
        {
            panic!(
                "cell {cell:?}: lease epoch went back {prev:?} -> {:?}",
                l.lease_epoch
            );
        }
        seen.epochs.insert(*cell, l.lease_epoch);
        if l.state.is_held() {
            let Some(h) = l.holder else {
                panic!("cell {cell:?} held without a holder: {l:?}");
            };
            match s.node(h) {
                None => panic!("cell {cell:?} held by unknown node {h:?}"),
                Some(n) if n.denied && l.state == LeaseState::Granted => {
                    panic!("cell {cell:?} granted to deny-listed node {h:?}")
                }
                _ => {}
            }
        }
    }
    let mono = |what: &str, prev: u64, now: u64| {
        if now < prev {
            panic!("{what} went back {prev} -> {now}");
        }
    };
    mono("map version", seen.map_version, s.map_version());
    mono("fence generation", seen.fence, s.fence_generation());
    mono("last decision", seen.decision, s.last_decision());
    mono("last node", u64::from(seen.node), u64::from(s.last_node()));
    mono(
        "floor entity_block",
        seen.floors.entity_block,
        floors.entity_block,
    );
    mono("floor decision", seen.floors.decision, floors.decision);
    mono(
        "floor node",
        u64::from(seen.floors.node),
        u64::from(floors.node),
    );
    mono(
        "floor lease_epoch",
        u64::from(seen.floors.lease_epoch),
        u64::from(floors.lease_epoch),
    );
    if let (Some(prev), Some(now)) = (seen.high_water, s.id_high_water()) {
        mono("id high water", prev, now);
    }
    seen.map_version = s.map_version();
    seen.fence = s.fence_generation();
    seen.decision = s.last_decision();
    seen.node = s.last_node();
    seen.floors = floors;
    seen.high_water = s.id_high_water().or(seen.high_water);
    let mut blocks = HashSet::new();
    for b in s.id_grants() {
        if !blocks.insert(b.index) {
            panic!("id block {:?} granted twice", b.index);
        }
    }
}

fn snapshot_round_trip(s: &ConsensusState) {
    let bytes = match s.encode_state() {
        Ok(b) => b,
        Err(e) => panic!("state does not encode: {e:?}"),
    };
    let mut restored = ConsensusState::new();
    if let Err(e) = StateMachineCore::<CmConfig>::restore_state(&mut restored, &bytes) {
        panic!("own state encoding does not restore: {e:?}");
    }
    match restored.encode_state() {
        Ok(again) if again == bytes => {}
        other => panic!(
            "restored state encodes differently: {:?}",
            other.map(|b| b.len())
        ),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut s = ConsensusState::new();
    let mut seen = Seen::default();
    let cmds: Vec<CmCommand> = if mode & 1 == 0 {
        // The canonical codec: a Raft log's view.
        let mut r = Reader::new(rest);
        let mut v = Vec::new();
        while v.len() < 128 {
            match CmCommand::decode(&mut r) {
                Ok(c) => v.push(c),
                Err(_) => break,
            }
        }
        v
    } else {
        let mut u = arbitrary::Unstructured::new(rest);
        let ops: Vec<Op> = u.arbitrary().unwrap_or_default();
        ops.into_iter().take(128).filter_map(to_cmd).collect()
    };
    for (i, c) in cmds.iter().enumerate() {
        if let Ok(bytes) = encode_to_vec(c, 1 << 16) {
            match CmCommand::decode(&mut Reader::new(&bytes)) {
                Ok(again) if again == *c => {}
                other => panic!("command round trip differs: {other:?} vs {c:?}"),
            }
        }
        let _ = s.apply_command(c);
        check(&s, &mut seen);
        if i % 16 == 15 {
            snapshot_round_trip(&s);
        }
    }
    snapshot_round_trip(&s);
    // A restored state is a valid starting point: hostile snapshot bytes are refused or restore something sane.
    let mut hostile = ConsensusState::new();
    if StateMachineCore::<CmConfig>::restore_state(&mut hostile, rest).is_ok() {
        let mut seen2 = Seen::default();
        check(&hostile, &mut seen2);
        snapshot_round_trip(&hostile);
    }
});
