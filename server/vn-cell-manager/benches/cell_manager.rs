// SPDX-License-Identifier: MIT OR Apache-2.0
//! Criterion benches for cell-manager hot paths: Resolve verification (receivers, ≈675 checks/s at 50k), the
//! ConsensusLog apply of grants (≤1,000 appends/s at 50k, §5.4), snapshot encoding, and the cold-start planner.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use vn_cell_manager::cold_start::{Candidate, CandidateKind, LinkKind, plan};
use vn_cell_manager::partition_map::Bounds;
use vn_cell_manager::resolve::{DecisionSigner, Resolve, ResolveVerifier};
use vn_cell_manager::state::{CellDef, CellKey, CmCommand, ConsensusState};
use vn_cell_manager::storage::StateMachineCore;
use vn_types::{
    AuthSpaceId, AuthorityEpoch, CellId, EntityId, LayerIndex, LeaseEpoch, NodeId, RegionId, Role,
    RoleSet, Tick, UnixMillis, Vec3, WorldId,
};

const WORLD: WorldId = WorldId::new(9);

fn bench_resolve(c: &mut Criterion) {
    let signer = DecisionSigner::from_secret(&[3; 32], WORLD);
    let r = Resolve {
        entity: EntityId::new(42).unwrap(),
        epoch: AuthorityEpoch::new(12),
        winner: CellId::new(9),
        winner_lease_epoch: LeaseEpoch::new(3),
        decision_id: 1,
    };
    c.bench_function("resolve_sign", |b| {
        b.iter(|| signer.sign_resolve(black_box(r)).unwrap())
    });
    let mut id = 0u64;
    let mut v = ResolveVerifier::new(signer.verifying_key(), WORLD);
    let signed: Vec<_> = (1..=4096u64)
        .map(|d| {
            signer
                .sign_resolve(Resolve {
                    decision_id: d,
                    ..r
                })
                .unwrap()
        })
        .collect();
    c.bench_function("resolve_accept", |b| {
        b.iter(|| {
            let s = &signed[(id % 4096) as usize];
            id += 1;
            // Every iteration after the first 4096 is a replay; the signature check dominates either way.
            let _ = v.accept(black_box(s), r.entity, r.winner, r.winner_lease_epoch, None);
        })
    });
}

fn state_with_cells(n: u32) -> ConsensusState {
    let mut s = ConsensusState::new();
    s.apply_command(&CmCommand::InitWorld {
        world: WORLD,
        t0: UnixMillis::new(1),
        service_partitions: 1024,
    });
    s.apply_command(&CmCommand::EnrollNode {
        roles: RoleSet::single(Role::CellWorker),
        tick: Tick::ZERO,
    });
    for cell in 1..=n {
        s.apply_command(&CmCommand::DefineCell {
            def: CellDef {
                key: CellKey {
                    region: RegionId::new(1),
                    layer: LayerIndex::BASE,
                    cell: CellId::new(cell),
                },
                auth_space: AuthSpaceId::new(1),
                bounds: Bounds::new(Vec3::new(0.0, 0.0, 0.0), Vec3::new(1.0, 1.0, 1.0)).unwrap(),
                dilation_m: 10.0,
            },
        });
        s.apply_command(&CmCommand::GrantCell {
            cell: CellId::new(cell),
            node: NodeId::new(1),
            expect: LeaseEpoch::ZERO,
            tick: Tick::ZERO,
        });
    }
    s
}

fn bench_consensus(c: &mut Criterion) {
    let mut s = state_with_cells(1000);
    c.bench_function("apply_grant_id_block", |b| {
        b.iter(|| {
            s.apply_command(black_box(&CmCommand::GrantIdBlock {
                node: NodeId::new(1),
                tick: Tick::ZERO,
            }))
        })
    });
    let s = state_with_cells(1000);
    c.bench_function("snapshot_encode_1000_cells", |b| {
        b.iter(|| s.encode_state().unwrap().len())
    });
    c.bench_function("partition_map_1000_cells", |b| {
        b.iter(|| s.partition_map().cells.len())
    });
}

fn bench_cold_start(c: &mut Criterion) {
    // 10,000 entities, each a completed handoff (offer copy + linked target record) plus 2,000 plain records.
    let leases = (1..=64)
        .map(|c| (CellId::new(c), LeaseEpoch::new(5)))
        .collect();
    let mut cands = Vec::new();
    for i in 0..10_000u64 {
        let (a, b) = (
            CellId::new((i % 63 + 1) as u32),
            CellId::new((i % 63 + 2) as u32),
        );
        let entity = EntityId::new(i + 1).unwrap();
        let digest = [(i % 251) as u8; 32];
        cands.push(Candidate {
            entity,
            cell: a,
            lease_epoch: LeaseEpoch::new(4),
            batch_tick: Tick::new(200),
            epoch: AuthorityEpoch::new(5),
            kind: CandidateKind::OfferCopy { target: b, digest },
        });
        cands.push(Candidate {
            entity,
            cell: b,
            lease_epoch: LeaseEpoch::new(4),
            batch_tick: Tick::new(100),
            epoch: AuthorityEpoch::new(6),
            kind: CandidateKind::Record {
                link: LinkKind::Offer {
                    source: a,
                    epoch: AuthorityEpoch::new(5),
                    digest,
                },
            },
        });
    }
    let lookup = |_: u64| None;
    c.bench_function("cold_start_plan_10k_handoffs", |b| {
        b.iter(|| plan(&leases, black_box(&cands), &lookup).decisions.len())
    });
}

fn bench_report_verify(c: &mut Criterion) {
    // A4 "never a bare report": the cost the cell manager pays per signed Offer a C4 report relies on (lease
    // history lookup + Ed25519 verification), the dominant sweep cost.
    use vn_repl::OfferSigner;
    use vn_repl::authority::ed25519::{Ed25519Signer, verify};
    let signer = Ed25519Signer::from_secret(NodeId::new(4), [5; 32]);
    let public = signer.public();
    let header = vn_repl::OfferHeader {
        entity: EntityId::new(42).unwrap(),
        epoch: AuthorityEpoch::new(3),
        source: vn_types::CellLeaseToken {
            cell: CellId::new(1),
            lease_epoch: LeaseEpoch::new(2),
        },
        target: vn_types::CellLeaseToken {
            cell: CellId::new(2),
            lease_epoch: LeaseEpoch::new(1),
        },
        decision: None,
        attempt: 1,
    };
    let offer = header.sign(&signer);
    c.bench_function("report_offer_verify", |b| {
        b.iter(|| {
            let o = black_box(&offer);
            verify(&public, &o.header.digest(), &o.signature)
        })
    });
    let _ = signer.node();
}

criterion_group!(
    benches,
    bench_resolve,
    bench_consensus,
    bench_cold_start,
    bench_report_verify
);
criterion_main!(benches);
