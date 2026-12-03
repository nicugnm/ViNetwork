// SPDX-License-Identifier: MIT OR Apache-2.0
//! The production store's share of ADR-0003 revisions 4.2/4.3: the C6 liveness step (rev 4.3 §9.1, N1-1: a record
//! that is not carried and whose proof's source lease is dead is skipped, not refused), the write gate (rev 4.2 §2.3,
//! H6-12b: a fenced Cell's replacement writes nothing before `CheckpointOpen`) and kept fenced-lease batches (rev 4.3
//! §9.2: kept until `SweepClosed`). Real Ed25519 signatures through `CertLinks`.

use std::sync::Arc;

use vn_bus::PeerKeys;
use vn_repl::Kinematics;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_store::checkpoint::{
    Aabb, CheckpointBatch, CheckpointCore, CheckpointEntity, EntityRecord, InboundLink, LeaseView,
    Lineage, OfferHeader, SignedOffer, StoreCommand, StoreResponse, encode_batch,
};
use vn_store::partition::{Store, StoreOptions};
use vn_store::storage::{Engine, MemEngine, TagKey};
use vn_store::{CertLinks, CheckpointError};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedVec, CellId, CellLeaseToken, EntityId,
    EntityIdBlock, EntityIdBlockIndex, LeaseEpoch, NodeId, Tick, Vec3,
};

const CELL: CellId = CellId::new(10);
const OTHER: CellId = CellId::new(11);
const SPACE: AuthSpaceId = AuthSpaceId::new(5);
const WRITER: NodeId = NodeId::new(3);
const NEIGHBOUR: NodeId = NodeId::new(4);
const CM: NodeId = NodeId::new(1);

struct Keys {
    neighbour: Ed25519Signer,
    links: CertLinks,
}

fn keys() -> Keys {
    let writer = Ed25519Signer::from_secret(WRITER, [3; 32]);
    let neighbour = Ed25519Signer::from_secret(NEIGHBOUR, [4; 32]);
    let cm = Ed25519Signer::from_secret(CM, [1; 32]);
    let peers = PeerKeys::new();
    assert!(peers.insert(WRITER, writer.public()));
    assert!(peers.insert(NEIGHBOUR, neighbour.public()));
    assert!(peers.insert(CM, cm.public()));
    Keys {
        neighbour,
        links: CertLinks::new(peers, CM),
    }
}

fn eid(v: u64) -> EntityId {
    EntityId::new(v).unwrap()
}

fn lease(epoch: u32) -> LeaseView {
    LeaseView {
        holder: WRITER,
        lease_epoch: LeaseEpoch::new(epoch),
        auth_space: SPACE,
        bounds: Aabb::new(Vec3::new(0.0, 0.0, -100.0), Vec3::new(100.0, 100.0, 500.0)).unwrap(),
        dilation_m: 10.0,
    }
}

fn record(id: u64, epoch: u32, x: f32) -> EntityRecord {
    let mut r = EntityRecord::new(
        eid(id),
        1,
        Kinematics {
            pos: Vec3::new(x, 50.0, 0.0),
            ..Default::default()
        },
        Tick::new(100),
    );
    r.authority_epoch = AuthorityEpoch::new(epoch);
    r
}

fn fresh(id: u64, x: f32) -> CheckpointEntity {
    CheckpointEntity {
        record: record(id, 0, x),
        inbound: InboundLink::Fresh,
        lineage: Lineage::empty(),
    }
}

/// OTHER's (lease 1, NEIGHBOUR) Offer of `id` at `k` to CELL, signed by `signer`.
fn offer(signer: &Ed25519Signer, id: u64, k: u32) -> SignedOffer {
    OfferHeader {
        entity: eid(id),
        epoch: AuthorityEpoch::new(k),
        source: CellLeaseToken {
            cell: OTHER,
            lease_epoch: LeaseEpoch::new(1),
        },
        target: CellLeaseToken {
            cell: CELL,
            lease_epoch: LeaseEpoch::new(1),
        },
        decision: None,
        attempt: 1,
    }
    .sign(signer)
}

fn arriving(id: u64, k: u32, o: SignedOffer) -> CheckpointEntity {
    CheckpointEntity {
        record: record(id, k + 1, 40.0),
        inbound: InboundLink::Offer(o),
        lineage: BoundedVec::new(vec![o]).unwrap(),
    }
}

fn batch(epoch: u32, tick: u64, entities: Vec<CheckpointEntity>) -> CheckpointBatch {
    CheckpointBatch {
        cell: CELL,
        auth_space: SPACE,
        lease_epoch: LeaseEpoch::new(epoch),
        tick: Tick::new(tick),
        writer: WRITER,
        entities: BoundedVec::new(entities).unwrap(),
        offer_copies: BoundedVec::empty(),
        tombstones: BoundedVec::empty(),
    }
}

fn follow(store: &Store, epoch: u32) {
    store.view().set_lease(CELL, Some(lease(epoch)));
    store.view().set_lease(
        OTHER,
        Some(LeaseView {
            holder: NEIGHBOUR,
            lease_epoch: LeaseEpoch::new(1),
            ..lease(1)
        }),
    );
    store.view().add_id_block(EntityIdBlock {
        index: EntityIdBlockIndex::FIRST,
        node: WRITER,
        grant_tick: Tick::ZERO,
    });
}

async fn mem_store() -> Store {
    let log: Arc<dyn Engine> = Arc::new(MemEngine::new());
    let sms: Vec<Arc<dyn Engine>> = (0..4)
        .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
        .collect();
    let mut opts = StoreOptions::new(NodeId::new(2));
    opts.partitions = 4;
    Store::open_engines(log, sms, TagKey::insecure_test_key(), opts)
        .await
        .unwrap()
}

fn now() -> Tick {
    Tick::new(300)
}

/// Rev 4.3 §9.1 (N1-1) in the production store: OTHER is fenced (`CellFenced{OTHER, 1}` raised its continuity) while
/// CELL holds an arrival on OTHER's lease-1 Offer. CELL's next batch is applied **without** that record and names it
/// in the answer; the rest is stored. A record with a wrong signature under the same dead lease is still a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n1_1_production_store_skips_a_dead_proof_record() {
    let k = keys();
    let store = mem_store().await;
    follow(&store, 1);
    store
        .write_batch(
            WRITER,
            &batch(1, 200, vec![fresh(1, 20.0)]),
            &k.links,
            now(),
        )
        .await
        .unwrap();
    let o = offer(&k.neighbour, 70_000, 4);
    store.view().fenced(OTHER, LeaseEpoch::new(1));
    let b2 = batch(1, 250, vec![fresh(1, 21.0), arriving(70_000, 4, o)]);
    let w = store
        .write_batch_skipping(WRITER, &b2, &k.links, now())
        .await
        .expect("applied, not refused");
    assert_eq!(
        w.skipped,
        vec![eid(70_000)],
        "the dead-proof record is named"
    );
    let (_, stored) = store.latest(CELL);
    let stored = stored.unwrap();
    assert_eq!(stored.tick, Tick::new(250), "the rest is committed");
    assert!(
        stored.entity(eid(70_000)).is_none(),
        "the skipped record is not stored"
    );
    assert!(stored.entity(eid(1)).is_some());
    assert_eq!(store.dead_proof_skipped(), 1);
    // An invalid proof is a refusal whatever its lease (step 1 before liveness).
    let forged = Ed25519Signer::from_secret(NEIGHBOUR, [9; 32]);
    let bad = offer(&forged, 70_001, 4);
    let b3 = batch(1, 260, vec![fresh(1, 22.0), arriving(70_001, 4, bad)]);
    assert!(matches!(
        store.write_batch(WRITER, &b3, &k.links, now()).await,
        Err(CheckpointError::Rejected(_))
    ));
}

/// Rev 4.2 §2.3 (H6-12b) and rev 4.3 §9.2 in the production store: the cell manager's fenced read pins lease 1 and
/// gates later leases; the replacement (lease 2) is refused `Recovering` until `CheckpointOpen{CELL, 2}`; its first
/// batch keeps lease 1's batch readable by lease, until `SweepClosed{CELL, 1}`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h6_12_gate_and_kept_batches_in_the_production_store() {
    let k = keys();
    let store = mem_store().await;
    follow(&store, 1);
    let b1 = batch(1, 200, vec![fresh(1, 20.0)]);
    store
        .write_batch(WRITER, &b1, &k.links, now())
        .await
        .unwrap();
    let (_, read) = store
        .latest_at(CELL, LeaseEpoch::new(1), true)
        .await
        .unwrap();
    assert_eq!(read.as_deref(), Some(&b1), "the sweep's fenced read");
    follow(&store, 2);
    let early = batch(2, 210, vec![]);
    assert_eq!(
        store.write_batch(WRITER, &early, &k.links, now()).await,
        Err(CheckpointError::Recovering),
        "the replacement writes nothing before its sweep result"
    );
    assert_eq!(store.latest(CELL).1.as_deref(), Some(&b1));
    store.open_lease(CELL, LeaseEpoch::new(2)).await.unwrap();
    store
        .write_batch(WRITER, &early, &k.links, now())
        .await
        .unwrap();
    assert_eq!(store.latest(CELL).1.as_deref(), Some(&early));
    let (_, kept) = store
        .latest_at(CELL, LeaseEpoch::new(1), false)
        .await
        .unwrap();
    assert_eq!(kept.as_deref(), Some(&b1), "lease 1's batch is kept");
    store.close_lease(CELL, LeaseEpoch::new(1)).await.unwrap();
    let (_, gone) = store
        .latest_at(CELL, LeaseEpoch::new(1), false)
        .await
        .unwrap();
    assert!(gone.is_none(), "closed: the kept batch went");
}

/// The replicated core: a Cell fenced twice before its first sweep closed keeps both batches; closing one keeps the
/// other; the state (format 3) survives an encode/decode round trip.
#[test]
fn a_cell_fenced_twice_keeps_both_batches_and_the_state_round_trips() {
    let w = |b: &CheckpointBatch, prev| StoreCommand::Write {
        writer: WRITER,
        prev,
        batch: BoundedBytes::new(encode_batch(b).unwrap()).unwrap(),
    };
    let mut core = CheckpointCore::new();
    let b1 = batch(1, 100, vec![fresh(1, 10.0)]);
    let b2 = batch(2, 200, vec![fresh(1, 11.0)]);
    let b3 = batch(3, 300, vec![]);
    assert!(matches!(
        core.apply_command(1, &w(&b1, None)),
        StoreResponse::Ack { .. }
    ));
    let fence = |l| StoreCommand::Fence {
        cell: CELL,
        lease_epoch: LeaseEpoch::new(l),
    };
    let open = |l| StoreCommand::Open {
        cell: CELL,
        lease_epoch: LeaseEpoch::new(l),
    };
    assert_eq!(core.apply_command(2, &fence(1)), StoreResponse::Ok);
    assert_eq!(
        core.apply_command(3, &w(&b2, Some(b1.stamp()))),
        StoreResponse::Recovering
    );
    assert_eq!(core.apply_command(4, &open(2)), StoreResponse::Ok);
    assert!(matches!(
        core.apply_command(5, &w(&b2, Some(b1.stamp()))),
        StoreResponse::Ack { .. }
    ));
    assert_eq!(core.apply_command(6, &fence(2)), StoreResponse::Ok);
    assert_eq!(core.apply_command(7, &open(3)), StoreResponse::Ok);
    assert!(matches!(
        core.apply_command(8, &w(&b3, Some(b2.stamp()))),
        StoreResponse::Ack { .. }
    ));
    let at = |c: &CheckpointCore, l: u32| {
        c.latest_at(CELL, LeaseEpoch::new(l))
            .map(|s| s.batch.lease_epoch.get())
    };
    assert_eq!(
        (at(&core, 1), at(&core, 2), at(&core, 3)),
        (Some(1), Some(2), Some(3))
    );
    let bytes = vn_types::codec::encode_to_vec(&core, 1 << 24).unwrap();
    let back: CheckpointCore = vn_types::codec::decode_exact(&bytes).unwrap();
    assert_eq!(back, core, "format 3 round trip");
    let close = |l| StoreCommand::Close {
        cell: CELL,
        lease_epoch: LeaseEpoch::new(l),
    };
    assert_eq!(core.apply_command(9, &close(1)), StoreResponse::Ok);
    assert_eq!((at(&core, 1), at(&core, 2)), (None, Some(2)));
    assert_eq!(core.apply_command(10, &close(2)), StoreResponse::Ok);
    assert_eq!(at(&core, 2), None);
    assert_eq!(at(&core, 3), Some(3));
}
