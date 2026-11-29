// SPDX-License-Identifier: MIT OR Apache-2.0
//! Checkpoint storage: write-time validation (C6, T-44 poisoned batches), fence floors (ADR-0008 §D4), restart
//! persistence, codec properties and corruption detection.

use std::sync::Arc;

use proptest::prelude::*;
use vn_store::checkpoint::{
    Aabb, CheckpointBatch, CheckpointCore, EntityRecord, InboundLink, LeaseView, LinkVerifier,
    OfferCopy, OfferTerms, Rejection, SignedOffer, StoreCommand, StoreResponse, Tombstone,
};
use vn_store::partition::{ControlView, Store, StoreOptions};
use vn_store::scrub::scrub_engine;
use vn_store::storage::raft_log::LOG_TABLE;
use vn_store::storage::{DataLayout, Engine, MemEngine, TagKey};
use vn_store::{CheckpointError, StoreError};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedVec, CellId, CellLeaseToken, EntityId,
    EntityIdBlock, EntityIdBlockIndex, LeaseEpoch, NodeId, Tick, TickSpan, Vec3,
};

const CELL: CellId = CellId::new(10);
const OTHER: CellId = CellId::new(11);
const SPACE: AuthSpaceId = AuthSpaceId::new(5);
const WRITER: NodeId = NodeId::new(3);
const STRANGER: NodeId = NodeId::new(4);

/// Test link verifier: an Offer is "signed" when its signature starts with the digest; decisions are a fixed set.
struct Links {
    decisions: Vec<(EntityId, u64, CellId, AuthorityEpoch)>,
}

impl LinkVerifier for Links {
    fn offer_signed(&self, offer: &SignedOffer) -> bool {
        offer.signature[..32] == offer.terms.digest()
    }
    fn decision(&self, entity: EntityId, id: u64, into: CellId, epoch: AuthorityEpoch) -> bool {
        self.decisions.contains(&(entity, id, into, epoch))
    }
    fn resolve(&self, entity: EntityId, id: u64, winner: CellId, epoch: AuthorityEpoch) -> bool {
        self.decisions.contains(&(entity, id, winner, epoch))
    }
}

fn links() -> Links {
    Links { decisions: vec![] }
}

fn sign(terms: OfferTerms) -> SignedOffer {
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&terms.digest());
    SignedOffer { terms, signature }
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

fn rec(id: u64, epoch: u32, x: f32, link: InboundLink) -> EntityRecord {
    EntityRecord {
        entity: eid(id),
        authority_epoch: AuthorityEpoch::new(epoch),
        position: Vec3::new(x, 50.0, 0.0),
        link,
        components: BoundedBytes::from_slice(b"state").unwrap(),
    }
}

fn batch(epoch: u32, tick: u64, entities: Vec<EntityRecord>) -> CheckpointBatch {
    CheckpointBatch {
        cell: CELL,
        auth_space: SPACE,
        lease_epoch: LeaseEpoch::new(epoch),
        tick: Tick::new(tick),
        entities: BoundedVec::new(entities).unwrap(),
        offer_copies: BoundedVec::empty(),
        tombstones: BoundedVec::empty(),
    }
}

/// Ids 1..=65535 are block 0, granted to WRITER at tick 0.
fn writer_block(view: &ControlView) {
    view.add_id_block(EntityIdBlock {
        index: EntityIdBlockIndex::FIRST,
        node: WRITER,
        grant_tick: Tick::ZERO,
    });
    view.add_id_block(EntityIdBlock {
        index: EntityIdBlockIndex::new(1).unwrap(),
        node: STRANGER,
        grant_tick: Tick::ZERO,
    });
}

async fn mem_store() -> Store {
    let log: Arc<dyn Engine> = Arc::new(MemEngine::new());
    let sms: Vec<Arc<dyn Engine>> = (0..4)
        .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
        .collect();
    let mut opts = StoreOptions::new(NodeId::new(1));
    opts.partitions = 4;
    Store::open_engines(log, sms, TagKey::insecure_test_key(), opts)
        .await
        .unwrap()
}

fn now() -> Tick {
    Tick::new(30 * 600)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_batches_are_acknowledged_and_recovered() {
    let store = mem_store().await;
    store.view().set_lease(CELL, Some(lease(1)));
    writer_block(store.view());
    let b1 = batch(
        1,
        150,
        vec![
            rec(1, 0, 10.0, InboundLink::Fresh),
            rec(2, 0, 20.0, InboundLink::Fresh),
        ],
    );
    let ack = store
        .write_checkpoint(WRITER, &b1.to_bytes().unwrap(), &links(), now())
        .await
        .unwrap();
    assert_eq!(ack.stamp, b1.stamp());
    let b2 = batch(
        1,
        300,
        vec![
            rec(1, 0, 11.0, InboundLink::Held),
            rec(2, 0, 21.0, InboundLink::Held),
        ],
    );
    store
        .write_checkpoint(WRITER, &b2.to_bytes().unwrap(), &links(), now())
        .await
        .unwrap();

    let r = store.recover(CELL, LeaseEpoch::new(2)).await.unwrap();
    assert_eq!(r.floor, LeaseEpoch::new(2));
    assert_eq!(r.batch.as_ref(), Some(&b2));
    store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zombie_write_after_recover_is_fenced() {
    let store = mem_store().await;
    store.view().set_lease(CELL, Some(lease(1)));
    writer_block(store.view());
    let b1 = batch(1, 150, vec![rec(1, 0, 10.0, InboundLink::Fresh)]);
    store
        .write_checkpoint(WRITER, &b1.to_bytes().unwrap(), &links(), now())
        .await
        .unwrap();
    // The cm fenced the Cell and re-granted it at epoch 2; the successor recovered.
    store.recover(CELL, LeaseEpoch::new(2)).await.unwrap();
    // The zombie still believes it holds epoch 1 and the store's view lags: the apply-time floor fences it.
    let late = batch(1, 9_000, vec![rec(1, 0, 12.0, InboundLink::Held)]);
    let err = store
        .write_checkpoint(
            WRITER,
            &late.to_bytes().unwrap(),
            &links(),
            Tick::new(9_000),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, CheckpointError::Rejected(Rejection::Fenced { floor }) if floor == LeaseEpoch::new(2)),
        "got {err:?}"
    );
    // Once the view follows the new lease, the old holder is not the holder at all.
    store.view().set_lease(
        CELL,
        Some(LeaseView {
            lease_epoch: LeaseEpoch::new(2),
            ..lease(2)
        }),
    );
    let err = store
        .write_checkpoint(
            WRITER,
            &late.to_bytes().unwrap(),
            &links(),
            Tick::new(9_000),
        )
        .await
        .unwrap_err();
    assert_eq!(err, CheckpointError::Rejected(Rejection::NotHolder));
    // The successor's recovery point is untouched.
    let r = store.recover(CELL, LeaseEpoch::new(2)).await.unwrap();
    assert_eq!(r.batch, Some(b1));
    store.shutdown().await.unwrap();
}

#[test]
fn apply_time_floor_and_stamp_are_deterministic() {
    let mut core = CheckpointCore::new();
    let b1 = batch(3, 100, vec![]);
    let w = |b: &CheckpointBatch, prev| StoreCommand::Write {
        writer: WRITER,
        prev,
        batch: BoundedBytes::new(b.to_bytes().unwrap()).unwrap(),
    };
    assert!(matches!(
        core.apply_command(1, &w(&b1, None)),
        StoreResponse::Ack { .. }
    ));
    // Same stamp again: stale.
    assert!(matches!(
        core.apply_command(2, &w(&b1, Some(b1.stamp()))),
        StoreResponse::Stale { .. }
    ));
    // Validated against an outdated stored batch: conflict.
    let b2 = batch(3, 200, vec![]);
    assert_eq!(
        core.apply_command(3, &w(&b2, None)),
        StoreResponse::Conflict
    );
    // Recover raises the floor to 4; a write at 3 is fenced even with a newer tick.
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
    // A lower recover never lowers the floor.
    assert!(matches!(
        core.apply_command(6, &StoreCommand::Recover { cell: CELL, lease_epoch: LeaseEpoch::new(1) }),
        StoreResponse::Recovered { floor, .. } if floor == LeaseEpoch::new(4)
    ));
    // Garbage in a command is refused, never a panic.
    let junk = StoreCommand::Write {
        writer: WRITER,
        prev: None,
        batch: BoundedBytes::from_slice(&[1, 2, 3]).unwrap(),
    };
    assert_eq!(core.apply_command(7, &junk), StoreResponse::Undecodable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poisoned_batches_are_refused_and_capture_nothing() {
    let store = mem_store().await;
    store.view().set_lease(CELL, Some(lease(1)));
    writer_block(store.view());
    let good = batch(
        1,
        150,
        vec![
            rec(1, 0, 10.0, InboundLink::Fresh),
            rec(
                2,
                3,
                20.0,
                InboundLink::Offer(sign(OfferTerms {
                    entity: eid(2),
                    epoch: AuthorityEpoch::new(2),
                    source: CellLeaseToken {
                        cell: OTHER,
                        lease_epoch: LeaseEpoch::new(7),
                    },
                    target: CELL,
                    decision_id: 0,
                })),
            ),
        ],
    );
    store
        .write_checkpoint(WRITER, &good.to_bytes().unwrap(), &links(), now())
        .await
        .unwrap();

    let mut tick = 300;
    let mut attempt = |b: CheckpointBatch| {
        tick += 150;
        let mut b = b;
        b.tick = Tick::new(tick);
        b
    };
    let foreign_offer = sign(OfferTerms {
        entity: eid(9),
        epoch: AuthorityEpoch::new(4),
        source: CellLeaseToken {
            cell: OTHER,
            lease_epoch: LeaseEpoch::new(7),
        },
        target: CELL,
        decision_id: 0,
    });
    let cases: Vec<(&str, CheckpointBatch, Rejection)> = vec![
        // A foreign EntityId: from a block granted to another node.
        (
            "foreign id",
            attempt(batch(1, 0, vec![rec(65_537, 0, 10.0, InboundLink::Fresh)])),
            Rejection::ForeignId(eid(65_537)),
        ),
        // An id never granted at all.
        (
            "ungranted id",
            attempt(batch(1, 0, vec![rec(9 << 16, 0, 10.0, InboundLink::Fresh)])),
            Rejection::ForeignId(eid(9 << 16)),
        ),
        // Out of the dilated bounds (100 + 10 m).
        (
            "out of bounds",
            attempt(batch(1, 0, vec![rec(1, 0, 111.0, InboundLink::Held)])),
            Rejection::OutOfBounds(eid(1)),
        ),
        // Inflated epoch on a held entity.
        (
            "inflated held",
            attempt(batch(1, 0, vec![rec(1, 6, 10.0, InboundLink::Held)])),
            Rejection::NotHeld(eid(1)),
        ),
        // Claiming an entity as held that this Cell never held.
        (
            "unheld",
            attempt(batch(1, 0, vec![rec(9, 4, 10.0, InboundLink::Held)])),
            Rejection::NotHeld(eid(9)),
        ),
        // An Offer link with an epoch jump (must be exactly k + 1).
        (
            "epoch jump",
            attempt(batch(
                1,
                0,
                vec![rec(9, 9, 10.0, InboundLink::Offer(foreign_offer))],
            )),
            Rejection::EpochMismatch(eid(9)),
        ),
        // A forged Offer signature ("+1 with correct previous" without a valid link).
        (
            "forged link",
            attempt(batch(
                1,
                0,
                vec![rec(
                    9,
                    5,
                    10.0,
                    InboundLink::Offer(SignedOffer {
                        signature: [7; 64],
                        ..foreign_offer
                    }),
                )],
            )),
            Rejection::InvalidLink(eid(9)),
        ),
        // An unknown decision id.
        (
            "unknown decision",
            attempt(batch(
                1,
                0,
                vec![rec(9, 5, 10.0, InboundLink::Decision { decision_id: 77 })],
            )),
            Rejection::InvalidLink(eid(9)),
        ),
        // A duplicate record.
        (
            "duplicate",
            attempt(batch(
                1,
                0,
                vec![
                    rec(1, 0, 10.0, InboundLink::Held),
                    rec(1, 0, 10.0, InboundLink::Held),
                ],
            )),
            Rejection::Duplicate(eid(1)),
        ),
    ];
    for (name, b, want) in cases {
        let err = store
            .write_checkpoint(WRITER, &b.to_bytes().unwrap(), &links(), now())
            .await
            .unwrap_err();
        assert_eq!(err, CheckpointError::Rejected(want), "case {name}");
    }
    // A foreign tombstone (entity 9 was never held here).
    let mut tomb = attempt(batch(
        1,
        0,
        vec![
            rec(1, 0, 10.0, InboundLink::Held),
            rec(2, 3, 20.0, InboundLink::Held),
        ],
    ));
    tomb.tombstones = BoundedVec::new(vec![Tombstone {
        entity: eid(9),
        authority_epoch: AuthorityEpoch::new(4),
        tick: tomb.tick,
    }])
    .unwrap();
    assert_eq!(
        store
            .write_checkpoint(WRITER, &tomb.to_bytes().unwrap(), &links(), now())
            .await
            .unwrap_err(),
        CheckpointError::Rejected(Rejection::ForeignTombstone(eid(9)))
    );
    // A planted Offer copy for an entity this Cell never held, signed with its own key, no inbound proof.
    let mut planted = attempt(batch(
        1,
        0,
        vec![
            rec(1, 0, 10.0, InboundLink::Held),
            rec(2, 3, 20.0, InboundLink::Held),
        ],
    ));
    let own = sign(OfferTerms {
        entity: eid(9),
        epoch: AuthorityEpoch::new(4),
        source: CellLeaseToken {
            cell: CELL,
            lease_epoch: LeaseEpoch::new(1),
        },
        target: OTHER,
        decision_id: 0,
    });
    planted.offer_copies = BoundedVec::new(vec![OfferCopy {
        offer: own,
        inbound: InboundLink::Held,
        state: BoundedBytes::empty(),
    }])
    .unwrap();
    assert_eq!(
        store
            .write_checkpoint(WRITER, &planted.to_bytes().unwrap(), &links(), now())
            .await
            .unwrap_err(),
        CheckpointError::Rejected(Rejection::ForeignOffer(eid(9)))
    );
    // Another node writing for this Cell.
    let b = attempt(batch(1, 0, vec![rec(1, 0, 10.0, InboundLink::Held)]));
    assert_eq!(
        store
            .write_checkpoint(STRANGER, &b.to_bytes().unwrap(), &links(), now())
            .await
            .unwrap_err(),
        CheckpointError::Rejected(Rejection::NotHolder)
    );
    // Bytes that do not decode.
    assert_eq!(
        store
            .write_checkpoint(WRITER, &[0xff; 40], &links(), now())
            .await
            .unwrap_err(),
        CheckpointError::Undecodable
    );
    // A tick from the future.
    let mut future = batch(
        1,
        0,
        vec![
            rec(1, 0, 10.0, InboundLink::Held),
            rec(2, 3, 20.0, InboundLink::Held),
        ],
    );
    future.tick = now().saturating_add(TickSpan::from_secs(60));
    assert_eq!(
        store
            .write_checkpoint(WRITER, &future.to_bytes().unwrap(), &links(), now())
            .await
            .unwrap_err(),
        CheckpointError::Rejected(Rejection::FutureTick)
    );

    // Nothing was captured: the stored batch is still the good one.
    let latest = store.latest_batches();
    assert_eq!(latest.len(), 1);
    assert_eq!(*latest[0].stored.batch, good);

    // A legitimate handoff out (Offer copy with proof) and a despawn tombstone are accepted.
    let mut next = attempt(batch(1, 0, vec![rec(1, 0, 10.0, InboundLink::Held)]));
    let out = sign(OfferTerms {
        entity: eid(2),
        epoch: AuthorityEpoch::new(3),
        source: CellLeaseToken {
            cell: CELL,
            lease_epoch: LeaseEpoch::new(1),
        },
        target: OTHER,
        decision_id: 0,
    });
    next.offer_copies = BoundedVec::new(vec![OfferCopy {
        offer: out,
        inbound: InboundLink::Held,
        state: BoundedBytes::empty(),
    }])
    .unwrap();
    store
        .write_checkpoint(WRITER, &next.to_bytes().unwrap(), &links(), now())
        .await
        .unwrap();
    let mut gone = attempt(batch(1, 0, vec![]));
    gone.tombstones = BoundedVec::new(vec![Tombstone {
        entity: eid(1),
        authority_epoch: AuthorityEpoch::ZERO,
        tick: gone.tick,
    }])
    .unwrap();
    gone.offer_copies = next.offer_copies.clone();
    store
        .write_checkpoint(WRITER, &gone.to_bytes().unwrap(), &links(), now())
        .await
        .unwrap();
    store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoints_survive_a_restart_on_redb() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    let mut opts = StoreOptions::new(NodeId::new(1));
    opts.partitions = 4;
    let b1 = batch(1, 150, vec![rec(1, 0, 10.0, InboundLink::Fresh)]);
    {
        let store = Store::open(&layout, TagKey::insecure_test_key(), opts)
            .await
            .unwrap();
        store.view().set_lease(CELL, Some(lease(1)));
        writer_block(store.view());
        store
            .write_checkpoint(WRITER, &b1.to_bytes().unwrap(), &links(), now())
            .await
            .unwrap();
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
    let r = store.recover(CELL, LeaseEpoch::new(2)).await.unwrap();
    assert_eq!(r.batch, Some(b1));
    store.shutdown().await.unwrap();
    // A wrong tag key (another world's secrets) is corruption, never silently read.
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
    let log = Arc::new(MemEngine::new());
    let sms: Vec<Arc<dyn Engine>> = (0..4)
        .map(|_| Arc::new(MemEngine::new()) as Arc<dyn Engine>)
        .collect();
    let mut opts = StoreOptions::new(NodeId::new(1));
    opts.partitions = 4;
    let store = Store::open_engines(log.clone(), sms, TagKey::insecure_test_key(), opts)
        .await
        .unwrap();
    store.view().set_lease(CELL, Some(lease(1)));
    writer_block(store.view());
    let b1 = batch(1, 150, vec![rec(1, 0, 10.0, InboundLink::Fresh)]);
    store
        .write_checkpoint(WRITER, &b1.to_bytes().unwrap(), &links(), now())
        .await
        .unwrap();
    store.shutdown().await.unwrap();

    let clean = scrub_engine(log.as_ref(), &TagKey::insecure_test_key()).unwrap();
    assert!(clean.is_clean() && clean.verified > 0, "{clean:?}");
    let keys = log.keys(LOG_TABLE);
    assert!(!keys.is_empty());
    // Flip one payload byte of one log record (bit rot or a forged write).
    assert!(log.corrupt_value(LOG_TABLE, &keys[0], 10));
    let dirty = scrub_engine(log.as_ref(), &TagKey::insecure_test_key()).unwrap();
    assert_eq!(dirty.corrupted.len(), 1, "{dirty:?}");
    assert_eq!(dirty.corrupted[0].2, "record tag mismatch");
}

fn arb_link() -> impl Strategy<Value = InboundLink> {
    prop_oneof![
        Just(InboundLink::Held),
        Just(InboundLink::Fresh),
        any::<u64>().prop_map(|d| InboundLink::Decision { decision_id: d }),
        any::<u64>().prop_map(|d| InboundLink::Resolve { decision_id: d }),
        (1u64..1000, any::<u32>(), any::<u32>(), any::<u32>()).prop_map(|(e, k, c, l)| {
            InboundLink::Offer(sign(OfferTerms {
                entity: eid(e),
                epoch: AuthorityEpoch::new(k),
                source: CellLeaseToken {
                    cell: CellId::new(c),
                    lease_epoch: LeaseEpoch::new(l),
                },
                target: CELL,
                decision_id: 0,
            }))
        }),
    ]
}

fn arb_batch() -> impl Strategy<Value = CheckpointBatch> {
    let rec = (
        1u64..(1 << 53),
        any::<u32>(),
        -1e6f32..1e6,
        arb_link(),
        proptest::collection::vec(any::<u8>(), 0..64),
    )
        .prop_map(|(e, ep, x, link, c)| EntityRecord {
            entity: eid(e),
            authority_epoch: AuthorityEpoch::new(ep),
            position: Vec3::new(x, -x, x / 2.0),
            link,
            components: BoundedBytes::new(c).unwrap(),
        });
    (
        any::<u32>(),
        any::<u64>(),
        proptest::collection::vec(rec, 0..8),
        1u64..(1 << 53),
        any::<u32>(),
    )
        .prop_map(|(le, tick, entities, t, te)| CheckpointBatch {
            cell: CELL,
            auth_space: SPACE,
            lease_epoch: LeaseEpoch::new(le),
            tick: Tick::new(tick),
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
        let bytes = b.to_bytes().unwrap();
        prop_assert_eq!(CheckpointBatch::from_bytes(&bytes).unwrap(), b);
    }

    #[test]
    fn batch_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = CheckpointBatch::from_bytes(&bytes);
    }

    #[test]
    fn truncated_batches_are_errors(b in arb_batch(), cut in 0usize..64) {
        let bytes = b.to_bytes().unwrap();
        let cut = cut.min(bytes.len().saturating_sub(1));
        prop_assert!(CheckpointBatch::from_bytes(&bytes[..cut]).is_err());
    }
}
