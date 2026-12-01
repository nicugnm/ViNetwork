// SPDX-License-Identifier: MIT OR Apache-2.0
//! Checkpoint storage on the one batch schema (`vn_repl::CheckpointBatch`): write-time validation (C6, T-44
//! poisoned batches, FZ-27), fence floors (ADR-0008 §D4), restart persistence, framework records, codec properties
//! and corruption detection. Signatures are real Ed25519 (certificate-key style) through `CertLinks`.

use std::sync::Arc;

use proptest::prelude::*;
use vn_bus::PeerKeys;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_repl::{Kinematics, OfferSigner, ResolveBody};
use vn_store::checkpoint::{
    Aabb, CheckpointBatch, CheckpointCore, CheckpointEntity, EntityRecord, InboundLink, LeaseView,
    Lineage, OfferCopy, OfferHeader, Rejection, SignedOffer, StoreCommand, StoreResponse,
    Tombstone, decode_batch, encode_batch,
};
use vn_store::partition::{Store, StoreOptions};
use vn_store::records::{IdentityLink, LockRecord, RecordOutcome};
use vn_store::scrub::scrub_engine;
use vn_store::storage::raft_log::LOG_TABLE;
use vn_store::storage::{DataLayout, Engine, MemEngine, TagKey};
use vn_store::{CertLinks, CheckpointError, StoreError};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedString, BoundedVec, CellId, CellLeaseToken,
    EntityId, EntityIdBlock, EntityIdBlockIndex, LeaseEpoch, NodeId, PlayerId, SessionId, Tick,
    UnixMillis, Vec3,
};

const CELL: CellId = CellId::new(10);
const OTHER: CellId = CellId::new(11);
const SPACE: AuthSpaceId = AuthSpaceId::new(5);
const WRITER: NodeId = NodeId::new(3);
const NEIGHBOUR: NodeId = NodeId::new(4);
const CM: NodeId = NodeId::new(1);

struct Keys {
    writer: Ed25519Signer,
    neighbour: Ed25519Signer,
    cm: Ed25519Signer,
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
        writer,
        neighbour,
        cm,
        links: CertLinks::new(peers, CM),
    }
}

fn eid(v: u64) -> EntityId {
    EntityId::new(v).unwrap()
}

fn bounds() -> Aabb {
    Aabb::new(Vec3::new(0.0, 0.0, -100.0), Vec3::new(100.0, 100.0, 500.0)).unwrap()
}

fn lease(epoch: u32) -> LeaseView {
    LeaseView {
        holder: WRITER,
        lease_epoch: LeaseEpoch::new(epoch),
        auth_space: SPACE,
        bounds: bounds(),
        dilation_m: 10.0,
    }
}

fn record(id: u64, epoch: u32, x: f32, spawned: u64) -> EntityRecord {
    let mut r = EntityRecord::new(
        eid(id),
        1,
        Kinematics {
            pos: Vec3::new(x, 50.0, 0.0),
            ..Default::default()
        },
        Tick::new(spawned),
    );
    r.authority_epoch = AuthorityEpoch::new(epoch);
    r
}

fn fresh(id: u64, x: f32) -> CheckpointEntity {
    CheckpointEntity {
        record: record(id, 0, x, 100),
        inbound: InboundLink::Fresh,
        lineage: Lineage::empty(),
    }
}

fn linked(id: u64, epoch: u32, x: f32, offer: SignedOffer) -> CheckpointEntity {
    CheckpointEntity {
        record: record(id, epoch, x, 100),
        inbound: InboundLink::Offer(offer),
        lineage: BoundedVec::new(vec![offer]).unwrap(),
    }
}

/// The neighbour Cell's (OTHER, epoch 1, held by NEIGHBOUR) Offer of `id` at `k` to `target`.
fn offer(k: &Keys, id: u64, epoch: u32, target: CellId) -> SignedOffer {
    OfferHeader {
        entity: eid(id),
        epoch: AuthorityEpoch::new(epoch),
        source: CellLeaseToken {
            cell: OTHER,
            lease_epoch: LeaseEpoch::new(1),
        },
        target: CellLeaseToken {
            cell: target,
            lease_epoch: LeaseEpoch::new(1),
        },
        decision: None,
        attempt: 1,
    }
    .sign(&k.neighbour)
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

/// Ids of block 0 belong to WRITER, block 1 to NEIGHBOUR, both granted at tick 0; OTHER is held by NEIGHBOUR.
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
    store.view().add_id_block(EntityIdBlock {
        index: EntityIdBlockIndex::new(1).unwrap(),
        node: NEIGHBOUR,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_batches_are_acknowledged_and_recovered() {
    let k = keys();
    let store = mem_store().await;
    follow(&store, 1);
    let o = offer(&k, 70_000, 4, CELL);
    let b1 = batch(
        1,
        150,
        vec![fresh(1, 10.0), fresh(2, 20.0), linked(70_000, 5, 30.0, o)],
    );
    let ack = store
        .write_batch(WRITER, &b1, &k.links, now())
        .await
        .unwrap();
    assert_eq!(ack.stamp, b1.stamp());
    // Carried entities need no link; one despawned entity becomes a tombstone.
    let mut b2 = batch(
        1,
        300,
        vec![
            b1.entities.as_slice()[0].clone(),
            b1.entities.as_slice()[2].clone(),
        ],
    );
    b2.tombstones = BoundedVec::new(vec![Tombstone {
        entity: eid(2),
        authority_epoch: AuthorityEpoch::ZERO,
        tick: Tick::new(290),
    }])
    .unwrap();
    store
        .write_batch(WRITER, &b2, &k.links, now())
        .await
        .unwrap();
    let r = store.recover(CELL, LeaseEpoch::new(2)).await.unwrap();
    assert_eq!(r.floor, LeaseEpoch::new(2));
    assert_eq!(r.batch.as_ref(), Some(&b2));
    let (floor, latest) = store.latest(CELL);
    assert_eq!(floor, Some(LeaseEpoch::new(2)));
    assert_eq!(latest.as_deref(), Some(&b2));
    store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zombie_write_after_recover_is_fenced() {
    let k = keys();
    let store = mem_store().await;
    follow(&store, 1);
    let b1 = batch(1, 150, vec![fresh(1, 10.0)]);
    store
        .write_batch(WRITER, &b1, &k.links, now())
        .await
        .unwrap();
    // The cm fenced the Cell and re-granted it at epoch 2; the successor recovered.
    store.recover(CELL, LeaseEpoch::new(2)).await.unwrap();
    // The zombie still believes it holds epoch 1 and the store's view lags: the floor fences it.
    let late = batch(1, 290, vec![fresh(1, 12.0)]);
    let err = store
        .write_batch(WRITER, &late, &k.links, now())
        .await
        .unwrap_err();
    assert!(
        matches!(err, CheckpointError::Rejected(Rejection::Fenced { floor }) if floor == LeaseEpoch::new(2)),
        "got {err:?}"
    );
    // Once the view follows the new lease, the old epoch is not the holder's at all.
    store.view().set_lease(CELL, Some(lease(2)));
    let err = store
        .write_batch(WRITER, &late, &k.links, now())
        .await
        .unwrap_err();
    assert_eq!(err, CheckpointError::Rejected(Rejection::NotHolder));
    store.shutdown().await.unwrap();
}

#[test]
fn apply_time_floor_and_stamp_are_deterministic() {
    let mut core = CheckpointCore::new();
    let b1 = batch(3, 100, vec![]);
    let w = |b: &CheckpointBatch, prev| StoreCommand::Write {
        writer: WRITER,
        prev,
        batch: BoundedBytes::new(encode_batch(b).unwrap()).unwrap(),
    };
    assert!(matches!(
        core.apply_command(1, &w(&b1, None)),
        StoreResponse::Ack { .. }
    ));
    assert!(matches!(
        core.apply_command(2, &w(&b1, Some(b1.stamp()))),
        StoreResponse::Stale { .. }
    ));
    let b2 = batch(3, 200, vec![]);
    assert_eq!(
        core.apply_command(3, &w(&b2, None)),
        StoreResponse::Conflict
    );
    assert!(matches!(
        core.apply_command(4, &StoreCommand::Recover { cell: CELL, lease_epoch: LeaseEpoch::new(4) }),
        StoreResponse::Recovered { floor, .. } if floor == LeaseEpoch::new(4)
    ));
    let b3 = batch(3, 900, vec![]);
    assert_eq!(
        core.apply_command(5, &w(&b3, Some(b1.stamp()))),
        StoreResponse::Fenced {
            floor: LeaseEpoch::new(4)
        }
    );
    assert!(matches!(
        core.apply_command(6, &StoreCommand::Recover { cell: CELL, lease_epoch: LeaseEpoch::new(1) }),
        StoreResponse::Recovered { floor, .. } if floor == LeaseEpoch::new(4)
    ));
    let junk = StoreCommand::Write {
        writer: WRITER,
        prev: None,
        batch: BoundedBytes::from_slice(&[1, 2, 3]).unwrap(),
    };
    assert_eq!(core.apply_command(7, &junk), StoreResponse::Undecodable);
}

/// FZ-27 / ADR-0008 §D10: foreign EntityIds, out-of-bounds positions, inflated epochs, foreign tombstones, forged
/// links and Offer copies are refused at write time and capture nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poisoned_batches_are_refused_and_capture_nothing() {
    let k = keys();
    let store = mem_store().await;
    follow(&store, 1);
    let good = batch(1, 150, vec![fresh(1, 10.0)]);
    store
        .write_batch(WRITER, &good, &k.links, now())
        .await
        .unwrap();

    let o = offer(&k, 70_000, 4, CELL);
    let mut cases: Vec<(&str, CheckpointBatch, NodeId)> = Vec::new();
    // A fresh claim on an id from another node's block.
    cases.push((
        "foreign id",
        batch(1, 200, vec![fresh(1, 10.0), fresh(65_600, 1.0)]),
        WRITER,
    ));
    // Out of the dilated bounds.
    cases.push((
        "out of bounds",
        batch(1, 200, vec![fresh(1, 500.0)]),
        WRITER,
    ));
    // Inflated epoch: the link proves 5, the record claims 9.
    cases.push((
        "inflated epoch",
        batch(1, 200, vec![fresh(1, 10.0), linked(70_000, 9, 30.0, o)]),
        WRITER,
    ));
    // A link the neighbour never signed (signature of the writer's own key).
    let mut forged = o;
    forged.signature = k.writer.sign(&o.header.digest());
    cases.push((
        "forged signature",
        batch(1, 200, vec![linked(70_000, 5, 30.0, forged)]),
        WRITER,
    ));
    // An Offer naming another target.
    cases.push((
        "wrong target",
        batch(
            1,
            200,
            vec![linked(
                70_000,
                5,
                30.0,
                offer(&k, 70_000, 4, CellId::new(99)),
            )],
        ),
        WRITER,
    ));
    // A tombstone for an entity the Cell never held.
    let mut tomb = batch(1, 200, vec![fresh(1, 10.0)]);
    tomb.tombstones = BoundedVec::new(vec![Tombstone {
        entity: eid(77),
        authority_epoch: AuthorityEpoch::ZERO,
        tick: Tick::new(190),
    }])
    .unwrap();
    cases.push(("foreign tombstone", tomb, WRITER));
    // An Offer copy of an Offer this Cell never sent.
    let mut copy = batch(1, 200, vec![fresh(1, 10.0)]);
    copy.offer_copies = BoundedVec::new(vec![OfferCopy {
        offer: o,
        record: record(70_000, 4, 30.0, 100),
        inbound: InboundLink::Fresh,
        lineage: Lineage::empty(),
        commit: None,
    }])
    .unwrap();
    cases.push(("foreign offer copy", copy, WRITER));
    // A Resolve the cm never signed.
    let resolve = vn_repl::Resolve {
        body: ResolveBody {
            entity: eid(70_000),
            epoch: AuthorityEpoch::new(9),
            winner: CellLeaseToken {
                cell: CELL,
                lease_epoch: LeaseEpoch::new(1),
            },
            decision: vn_repl::DecisionId(5),
        },
        signature: k.writer.sign(&vn_repl::Digest32([0; 32])),
    };
    let mut res = batch(1, 200, vec![fresh(1, 10.0)]);
    res.entities = BoundedVec::new(vec![
        fresh(1, 10.0),
        CheckpointEntity {
            record: record(70_000, 9, 30.0, 100),
            inbound: InboundLink::Resolve(resolve),
            lineage: Lineage::empty(),
        },
    ])
    .unwrap();
    cases.push(("unsigned resolve", res, WRITER));
    // Another node writing for the Cell, a wrong space, a future tick.
    let mut other_writer = batch(1, 200, vec![fresh(1, 10.0)]);
    other_writer.writer = NEIGHBOUR;
    cases.push(("wrong writer", other_writer, NEIGHBOUR));
    let mut space = batch(1, 200, vec![fresh(1, 10.0)]);
    space.auth_space = AuthSpaceId::new(6);
    cases.push(("wrong space", space, WRITER));
    cases.push(("future tick", batch(1, 9_000, vec![fresh(1, 10.0)]), WRITER));

    for (what, b, writer) in cases {
        let err = store.write_batch(writer, &b, &k.links, now()).await;
        assert!(
            matches!(err, Err(CheckpointError::Rejected(_))),
            "{what}: got {err:?}"
        );
    }
    // Nothing was captured: the stored batch is still the good one.
    assert_eq!(store.latest(CELL).1.as_deref(), Some(&good));
    // A properly signed Resolve is accepted.
    let body = ResolveBody {
        entity: eid(70_000),
        epoch: AuthorityEpoch::new(9),
        winner: CellLeaseToken {
            cell: CELL,
            lease_epoch: LeaseEpoch::new(1),
        },
        decision: vn_repl::DecisionId(6),
    };
    let signed = vn_repl::Resolve {
        body,
        signature: k.cm.sign(&body.digest()),
    };
    let ok = batch(
        1,
        210,
        vec![
            fresh(1, 10.0),
            CheckpointEntity {
                record: record(70_000, 9, 30.0, 100),
                inbound: InboundLink::Resolve(signed),
                lineage: Lineage::empty(),
            },
        ],
    );
    store
        .write_batch(WRITER, &ok, &k.links, now())
        .await
        .unwrap();
    store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoints_and_records_survive_a_restart_on_redb() {
    let k = keys();
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    let mut opts = StoreOptions::new(NodeId::new(2));
    opts.partitions = 4;
    let b1 = batch(1, 150, vec![fresh(1, 10.0)]);
    let player = PlayerId::new(42).unwrap();
    let link = IdentityLink {
        account: 7,
        player,
        audit: BoundedBytes::from_slice(&[1, 2]).unwrap(),
    };
    {
        let store = Store::open(&layout, TagKey::insecure_test_key(), opts)
            .await
            .unwrap();
        follow(&store, 1);
        store
            .write_batch(WRITER, &b1, &k.links, now())
            .await
            .unwrap();
        let rec = vn_bus::msg::SessionRecord {
            session: SessionId::new(9).unwrap(),
            player,
            gateway: NodeId::new(20),
            state: vn_bus::msg::SessionState::Active,
            version: 3,
        };
        assert_eq!(
            store.put_session(&rec).await.unwrap(),
            RecordOutcome::Applied
        );
        assert_eq!(store.put_session(&rec).await.unwrap(), RecordOutcome::Stale);
        assert_eq!(
            store.put_identity([8; 32], link.clone()).await.unwrap(),
            RecordOutcome::Applied
        );
        let lock = LockRecord {
            version: 1,
            kind: BoundedString::try_from("linger").unwrap(),
            payload: BoundedBytes::from_slice(b"cell 10").unwrap(),
            until: UnixMillis::new(1_900_000_000_000),
        };
        assert_eq!(
            store.put_lock(player, lock).await.unwrap(),
            RecordOutcome::Applied
        );
        store.persist_all().await.unwrap();
        store.shutdown().await.unwrap();
    }
    let store = Store::open(&layout, TagKey::insecure_test_key(), opts)
        .await
        .unwrap();
    let latest = store.latest_batches();
    assert_eq!(
        latest.len(),
        1,
        "the acknowledged checkpoint must survive the restart"
    );
    assert_eq!(*latest[0].stored.batch, b1);
    assert_eq!(store.sessions_of(player).len(), 1);
    assert_eq!(store.identity(&[8; 32]), Some(link.clone()));
    let other = IdentityLink { account: 8, ..link };
    assert_eq!(
        store.put_identity([8; 32], other).await.unwrap(),
        RecordOutcome::Conflict
    );
    assert_eq!(store.lock(player).map(|l| l.version), Some(1));
    assert_eq!(
        store.clear_lock(player, 1).await.unwrap(),
        RecordOutcome::Applied
    );
    let r = store.recover(CELL, LeaseEpoch::new(2)).await.unwrap();
    assert_eq!(r.batch, Some(b1));
    store.shutdown().await.unwrap();
    let err = Store::open(&layout, TagKey::from_bytes([9; 32]), opts)
        .await
        .unwrap_err();
    assert!(
        matches!(err, StoreError::Storage(_) | StoreError::Raft(_)),
        "got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupted_log_records_are_detected() {
    let k = keys();
    let log = Arc::new(MemEngine::new());
    let sms: Vec<Arc<dyn Engine>> = (0..4)
        .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
        .collect();
    let mut opts = StoreOptions::new(NodeId::new(2));
    opts.partitions = 4;
    let store = Store::open_engines(log.clone(), sms, TagKey::insecure_test_key(), opts)
        .await
        .unwrap();
    follow(&store, 1);
    let b1 = batch(1, 150, vec![fresh(1, 10.0)]);
    store
        .write_batch(WRITER, &b1, &k.links, now())
        .await
        .unwrap();
    store.shutdown().await.unwrap();

    let clean = scrub_engine(log.as_ref(), &TagKey::insecure_test_key()).unwrap();
    assert!(clean.is_clean() && clean.verified > 0, "{clean:?}");
    let keys = log.keys(LOG_TABLE);
    assert!(!keys.is_empty());
    assert!(log.corrupt_value(LOG_TABLE, &keys[0], 10));
    let dirty = scrub_engine(log.as_ref(), &TagKey::insecure_test_key()).unwrap();
    assert_eq!(dirty.corrupted.len(), 1, "{dirty:?}");
    assert_eq!(dirty.corrupted[0].2, "record tag mismatch");
}

fn arb_link() -> impl Strategy<Value = InboundLink> {
    prop_oneof![
        Just(InboundLink::Fresh),
        any::<u64>().prop_map(|d| InboundLink::Decision(vn_repl::DecisionId(d))),
        (1u64..1000, any::<u32>(), any::<u32>(), any::<u32>()).prop_map(|(e, ep, c, l)| {
            InboundLink::Offer(SignedOffer {
                header: OfferHeader {
                    entity: eid(e),
                    epoch: AuthorityEpoch::new(ep),
                    source: CellLeaseToken {
                        cell: CellId::new(c),
                        lease_epoch: LeaseEpoch::new(l),
                    },
                    target: CellLeaseToken {
                        cell: CELL,
                        lease_epoch: LeaseEpoch::new(1),
                    },
                    decision: None,
                    attempt: c,
                },
                signer: NodeId::new(c),
                signature: vn_repl::Signature64([7; 64]),
            })
        }),
    ]
}

fn arb_batch() -> impl Strategy<Value = CheckpointBatch> {
    let ent = (1u64..(1 << 53), any::<u32>(), -1e6f32..1e6, arb_link()).prop_map(
        |(e, ep, x, inbound)| {
            let mut r = record(e, 0, x, 1);
            r.authority_epoch = AuthorityEpoch::new(ep);
            CheckpointEntity {
                record: r,
                inbound,
                lineage: Lineage::empty(),
            }
        },
    );
    (
        any::<u32>(),
        any::<u64>(),
        proptest::collection::vec(ent, 0..8),
        1u64..(1 << 53),
        any::<u32>(),
    )
        .prop_map(|(le, tick, entities, t, te)| CheckpointBatch {
            cell: CELL,
            auth_space: SPACE,
            lease_epoch: LeaseEpoch::new(le),
            tick: Tick::new(tick),
            writer: WRITER,
            entities: BoundedVec::new(entities).unwrap(),
            offer_copies: BoundedVec::empty(),
            tombstones: BoundedVec::new(vec![Tombstone {
                entity: eid(t),
                authority_epoch: AuthorityEpoch::new(te),
                tick: Tick::new(tick),
            }])
            .unwrap(),
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn batch_codec_round_trips(b in arb_batch()) {
        let bytes = encode_batch(&b).unwrap();
        prop_assert_eq!(decode_batch(&bytes).unwrap(), b);
    }

    #[test]
    fn batch_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_batch(&bytes);
    }

    #[test]
    fn truncated_batches_are_errors(b in arb_batch(), cut in 0usize..64) {
        let bytes = encode_batch(&b).unwrap();
        let cut = cut.min(bytes.len().saturating_sub(1));
        prop_assert!(decode_batch(&bytes[..cut]).is_err());
    }
}

/// T4code-2: vn-server enrols the store under a fresh NodeId on every start. The partitions' Raft voter id must be
/// the replica id persisted in the data directory, so a restart under another NodeId still leads every partition and
/// keeps every acknowledged checkpoint (before the fix the second open timed out as a Learner of its own group).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_under_a_new_node_id_keeps_leading_on_redb() {
    let k = keys();
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    let b1 = batch(1, 150, vec![fresh(1, 10.0)]);
    let first_replica = {
        let mut opts = StoreOptions::new(NodeId::new(2));
        opts.partitions = 4;
        let store = Store::open(&layout, TagKey::insecure_test_key(), opts)
            .await
            .unwrap();
        follow(&store, 1);
        store
            .write_batch(WRITER, &b1, &k.links, now())
            .await
            .unwrap();
        let r = store.replica_id();
        assert_ne!(r, 2, "the voter id is not the per-spawn NodeId");
        store.shutdown().await.unwrap();
        r
    };
    let mut expected = b1;
    for node in [8u32, 9] {
        let mut opts = StoreOptions::new(NodeId::new(node));
        opts.partitions = 4;
        let store = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            Store::open(&layout, TagKey::insecure_test_key(), opts),
        )
        .await
        .expect("the store opens without a leader timeout")
        .unwrap();
        assert_eq!(store.node(), NodeId::new(node));
        assert_eq!(
            store.replica_id(),
            first_replica,
            "the replica id is stable"
        );
        let latest = store.latest_batches();
        assert_eq!(latest.len(), 1, "the acknowledged checkpoint survives");
        assert_eq!(*latest[0].stored.batch, expected);
        // The partitions lead: new writes are acknowledged.
        follow(&store, 2);
        let b2 = batch(2, 200 + u64::from(node), vec![fresh(1, 11.0)]);
        store
            .write_batch(WRITER, &b2, &k.links, now())
            .await
            .unwrap();
        expected = b2;
        store.shutdown().await.unwrap();
    }
}

/// T4code-2 on shared engines (the dev profile's in-memory store and tests): same engines, another NodeId.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_under_a_new_node_id_keeps_leading_on_mem_engines() {
    let log: Arc<dyn Engine> = Arc::new(MemEngine::new());
    let sms: Vec<Arc<dyn Engine>> = (0..4)
        .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
        .collect();
    let open = |node: u32| {
        let mut opts = StoreOptions::new(NodeId::new(node));
        opts.partitions = 4;
        Store::open_engines(log.clone(), sms.clone(), TagKey::insecure_test_key(), opts)
    };
    let a = open(2).await.unwrap();
    let r = a.replica_id();
    a.shutdown().await.unwrap();
    let b = tokio::time::timeout(std::time::Duration::from_secs(20), open(17))
        .await
        .expect("no leader timeout")
        .unwrap();
    assert_eq!(b.replica_id(), r);
    b.shutdown().await.unwrap();
}

/// Store durability after recovery: a store partition killed without a planned stop (no durable point of its
/// state machine, no durable `committed` index) and reopened must serve every acknowledged checkpoint as soon as
/// `open` returns. The cell manager's sweep asks `CheckpointLatest` right after a store restart; before the fix
/// `open` returned once a leader was elected while the last entries were still being re-applied, so the latest batch
/// of a Cell read as an older one or as missing (the sweep then restores stale or no entities).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_killed_partition_serves_every_acknowledged_checkpoint_as_soon_as_it_reopens() {
    use vn_store::partition::{Partition, raft_config};
    let k = keys();
    let log = Arc::new(MemEngine::new());
    let sms: Vec<Arc<MemEngine>> = (0..4).map(|_| Arc::new(MemEngine::new())).collect();
    let mut opts = StoreOptions::new(NodeId::new(2));
    opts.partitions = 4;
    let store = Store::open_engines(
        log.clone() as Arc<dyn Engine>,
        sms.iter().map(|e| e.clone() as Arc<dyn Engine>).collect(),
        TagKey::insecure_test_key(),
        opts,
    )
    .await
    .unwrap();
    let replica = store.replica_id();
    let p = store.partition_of(CELL).unwrap().id();
    follow(&store, 1);
    let mut last = None;
    for i in 0..40u64 {
        let b = batch(1, 100 + i, vec![fresh(1 + i % 3, 10.0 + i as f32)]);
        store
            .write_batch(WRITER, &b, &k.links, Tick::new(200))
            .await
            .unwrap();
        last = Some(b);
    }
    let last = last.unwrap();
    // kill -9: only what was made durable survives (the acknowledged log appends).
    let log2: Arc<dyn Engine> = Arc::new(log.crash());
    let sm2: Arc<dyn Engine> = Arc::new(sms[usize::from(p)].crash());
    store.shutdown().await.unwrap();
    let part = Partition::open(
        p,
        replica,
        log2,
        sm2,
        TagKey::insecure_test_key(),
        raft_config("vn-store").unwrap(),
    )
    .await
    .unwrap();
    let served = part.read(|core| {
        core.cell(CELL)
            .and_then(|c| c.latest.as_ref().map(|l| l.batch.tick))
    });
    assert_eq!(
        served,
        Some(last.tick),
        "the last acknowledged checkpoint is served as soon as the partition reopens"
    );
    part.shutdown().await.unwrap();
}
