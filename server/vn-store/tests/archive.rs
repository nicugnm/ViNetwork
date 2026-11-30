// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vnbak/1` backups end to end at the store (ADR-0008 §D6; threat model T-45): an exact cut of every partition, a
//! signed archive, a reader that refuses planted, altered, truncated, reordered and padded archives before decoding
//! anything, and a restore into a fresh store that brings every Cell's latest batch and every identity link back
//! with ids and epochs advanced past anything issued since the cut (a lease from before the restore can never write
//! again), sessions invalidated and placement locks dropped.

use std::sync::Arc;

use vn_bus::PeerKeys;
use vn_repl::Kinematics;
use vn_repl::authority::ed25519::Ed25519Signer;
use vn_store::archive::{
    ArchiveError, ArchiveInput, BackupPublicKey, BackupSigningKey, CmPart, ReadLimits,
    read_archive, write_archive,
};
use vn_store::backup::{AGE_MARGIN_SECS, Counter, HighWaterMarks, IssueCaps};
use vn_store::checkpoint::{
    Aabb, CheckpointBatch, CheckpointEntity, EntityRecord, InboundLink, LeaseView, Lineage,
    StoreCommand,
};
use vn_store::partition::{Store, StoreOptions};
use vn_store::records::{IdentityLink, LockRecord, RecordCommand, SessionEntry, SessionState};
use vn_store::storage::{Engine, MemEngine, TagKey};
use vn_store::{CertLinks, CheckpointError, RestoreError, RestorePlan};
use vn_types::{
    AuthSpaceId, BoundedBytes, BoundedString, BoundedVec, CellId, EntityId, EntityIdBlock,
    EntityIdBlockIndex, LeaseEpoch, NodeId, PlayerId, SessionId, Tick, UnixMillis, Vec3, WorldId,
};

const WORLD: WorldId = WorldId::new(0x0bac_0001);
const CELL: CellId = CellId::new(10);
const SPACE: AuthSpaceId = AuthSpaceId::new(5);
const WRITER: NodeId = NodeId::new(3);
const CM: NodeId = NodeId::new(1);
const EPOCH: u32 = 3;
const SNAPSHOT_MS: u64 = 1_800_000_000_000;

fn links() -> CertLinks {
    let peers = PeerKeys::new();
    assert!(peers.insert(WRITER, Ed25519Signer::from_secret(WRITER, [3; 32]).public()));
    assert!(peers.insert(CM, Ed25519Signer::from_secret(CM, [1; 32]).public()));
    CertLinks::new(peers, CM)
}

fn entity(id: u64, x: f32) -> CheckpointEntity {
    CheckpointEntity {
        record: EntityRecord::new(
            EntityId::new(id).unwrap(),
            1,
            Kinematics {
                pos: Vec3::new(x, 50.0, 0.0),
                ..Default::default()
            },
            Tick::new(100),
        ),
        inbound: InboundLink::Fresh,
        lineage: Lineage::empty(),
    }
}

fn batch(epoch: u32, tick: u64, ids: &[u64]) -> CheckpointBatch {
    CheckpointBatch {
        cell: CELL,
        auth_space: SPACE,
        lease_epoch: LeaseEpoch::new(epoch),
        tick: Tick::new(tick),
        writer: WRITER,
        entities: BoundedVec::new(ids.iter().map(|i| entity(*i, 10.0 + *i as f32)).collect())
            .unwrap(),
        offer_copies: BoundedVec::empty(),
        tombstones: BoundedVec::empty(),
    }
}

fn follow(store: &Store, epoch: u32) {
    store.view().set_lease(
        CELL,
        Some(LeaseView {
            holder: WRITER,
            lease_epoch: LeaseEpoch::new(epoch),
            auth_space: SPACE,
            bounds: Aabb::new(Vec3::new(0.0, 0.0, -100.0), Vec3::new(100.0, 100.0, 500.0)).unwrap(),
            dilation_m: 10.0,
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

fn player() -> PlayerId {
    PlayerId::new(4242).unwrap()
}

/// A live store with one Cell checkpointed at lease epoch 3, an identity link, a session and a placement lock.
async fn populated() -> (Store, CheckpointBatch) {
    let store = mem_store().await;
    follow(&store, EPOCH);
    let l = links();
    store
        .write_batch(WRITER, &batch(EPOCH, 150, &[1, 2]), &l, Tick::new(300))
        .await
        .unwrap();
    let last = batch(EPOCH, 210, &[1, 2, 3]);
    store
        .write_batch(WRITER, &last, &l, Tick::new(300))
        .await
        .unwrap();
    let link = IdentityLink {
        account: 77,
        player: player(),
        audit: BoundedBytes::new(vec![9; 8]).unwrap(),
    };
    store.put_identity([7; 32], link).await.unwrap();
    store
        .put_lock(
            player(),
            LockRecord {
                version: 1,
                kind: BoundedString::try_from("linger").unwrap(),
                payload: BoundedBytes::new(vec![1, 2, 3]).unwrap(),
                until: UnixMillis::new(SNAPSHOT_MS + 30_000),
            },
        )
        .await
        .unwrap();
    store
        .partition_of(CELL)
        .unwrap()
        .propose(StoreCommand::Record(RecordCommand::PutSession(
            SessionEntry {
                session: SessionId::new(900).unwrap(),
                player: player(),
                gateway: NodeId::new(8),
                state: SessionState::Active,
                version: 1,
                updated: UnixMillis::new(SNAPSHOT_MS),
            },
        )))
        .await
        .unwrap();
    (store, last)
}

fn cm_part(tick: u64) -> CmPart {
    let mut marks = HighWaterMarks::new();
    marks.set(Counter::NodeId, 12);
    marks.set(Counter::DecisionId, 40);
    marks.set(Counter::LeaseEpoch, u64::from(EPOCH));
    CmPart {
        image: b"opaque cell-manager image".to_vec(),
        tick: Tick::new(tick),
        marks,
    }
}

/// A signed archive of `store` (the cell manager's image is opaque here).
fn archive_of(store: &Store, key: &BackupSigningKey) -> Vec<u8> {
    let cut = store.backup_cut(Tick::new(400)).unwrap();
    let cm = cm_part(410);
    let extra = vec![("privacy/erasures.log".to_owned(), b"".to_vec())];
    let mut out = Vec::new();
    let summary = write_archive(
        &mut out,
        &ArchiveInput {
            world: WORLD,
            snapshot_time: UnixMillis::new(SNAPSHOT_MS),
            store: &cut,
            cm: &cm,
            extra: &extra,
        },
        key,
    )
    .unwrap();
    assert_eq!(summary.bytes, out.len() as u64);
    assert_eq!(summary.snapshot_unix_ms, SNAPSHOT_MS);
    assert_eq!(summary.manifest.skew_ticks, 10);
    out
}

fn plan(now_ms: u64) -> RestorePlan {
    RestorePlan {
        world: WORLD,
        now: UnixMillis::new(now_ms),
        caps: IssueCaps::default(),
        live: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_restores_every_checkpoint_with_ids_and_epochs_advanced() {
    let (live, last) = populated().await;
    let key = BackupSigningKey::from_seed(&[42; 32]);
    let bytes = archive_of(&live, &key);
    let contents = read_archive(bytes.as_slice(), &[key.public()], &ReadLimits::default()).unwrap();
    assert_eq!(contents.cm_image, b"opaque cell-manager image");
    assert_eq!(contents.partitions.len(), 4);
    assert_eq!(contents.extra.len(), 1);
    let marks = contents.manifest.high_water_marks().unwrap();
    assert_eq!(marks.get(Counter::LeaseEpoch), u64::from(EPOCH));
    assert_eq!(
        marks.get(Counter::NodeId),
        12,
        "the cell manager's marks are merged"
    );
    assert_eq!(
        marks.get(Counter::SessionId),
        900,
        "the store's session mark"
    );
    assert_eq!(marks.get(Counter::CellId), u64::from(CELL.get()));

    // Restored a day later into a fresh store.
    let age_ms = 86_400_000;
    let fresh = mem_store().await;
    let report = fresh
        .restore_from_backup(&contents, &plan(SNAPSHOT_MS + age_ms))
        .await
        .unwrap();
    assert_eq!(report.cells, 1);
    assert_eq!(report.identities, 1);
    assert_eq!(report.sessions_dropped, 1);
    assert_eq!(report.locks_dropped, 1);
    // Every advanced mark is above the cut by at least cap × (age + 24 h) × 2.
    let margin = (age_ms / 1000 + AGE_MARGIN_SECS) * 2;
    for c in Counter::ALL {
        assert!(
            report.marks.get(c) >= marks.get(c) + IssueCaps::default().get(c) * margin,
            "{c:?} not advanced"
        );
    }
    // The latest batch is back, with its fence floor advanced past any lease epoch issued since the cut.
    let (floor, restored) = fresh.latest(CELL);
    assert_eq!(restored.as_deref(), Some(&last));
    let floor = floor.unwrap();
    assert!(u64::from(floor.get()) >= u64::from(EPOCH) + margin);
    // A writer of the pre-restore world (any lease epoch up to the cut's plus the cap since) is fenced.
    follow(&fresh, EPOCH + 1);
    assert!(matches!(
        fresh
            .write_batch(
                WRITER,
                &batch(EPOCH + 1, 900, &[1, 2, 3]),
                &links(),
                Tick::new(950)
            )
            .await,
        Err(CheckpointError::Fenced { .. }) | Err(CheckpointError::Rejected(_))
    ));
    // The next holder (granted at ≥ the advanced lease-epoch mark) recovers the batch and writes.
    let next = u32::try_from(report.marks.get(Counter::LeaseEpoch) + 1).unwrap();
    let rec = fresh.recover(CELL, LeaseEpoch::new(next)).await.unwrap();
    assert_eq!(rec.batch.as_ref(), Some(&last));
    follow(&fresh, next);
    fresh
        .write_batch(
            WRITER,
            &batch(next, 1000, &[1, 2, 3]),
            &links(),
            Tick::new(1000),
        )
        .await
        .unwrap();
    // Identity links survive (PlayerId continuity); sessions and locks do not.
    assert_eq!(fresh.identity(&[7; 32]).map(|l| l.player), Some(player()));
    assert!(fresh.sessions_of(player()).is_empty());
    assert!(fresh.lock(player()).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn planted_altered_truncated_or_padded_archives_are_refused() {
    let (live, _) = populated().await;
    let key = BackupSigningKey::from_seed(&[42; 32]);
    let good = archive_of(&live, &key);
    let trusted = [key.public()];
    let limits = ReadLimits::default();
    read_archive(good.as_slice(), &trusted, &limits).unwrap();

    // T-45: an archive signed by anyone else (a planted one) is refused before anything is parsed.
    let attacker = BackupSigningKey::from_seed(&[66; 32]);
    let planted = archive_of(&live, &attacker);
    assert!(matches!(
        read_archive(planted.as_slice(), &trusted, &limits),
        Err(ArchiveError::Untrusted)
    ));
    assert!(matches!(
        read_archive(good.as_slice(), &[], &limits),
        Err(ArchiveError::Untrusted)
    ));
    // An altered manifest (e.g. a later snapshot time to shrink S6's advancement) fails the signature.
    let mut m = good.clone();
    let at = find(&m, b"\"snapshot_unix_ms\"").unwrap() + 22;
    m[at] ^= 1;
    assert!(matches!(
        read_archive(m.as_slice(), &trusted, &limits),
        Err(ArchiveError::Untrusted) | Err(ArchiveError::Malformed(_))
    ));
    // An altered member fails its SHA-256.
    let mut c = good.clone();
    let at = find(&c, b"opaque cell-manager image").unwrap();
    c[at] ^= 0x20;
    assert!(matches!(
        read_archive(c.as_slice(), &trusted, &limits),
        Err(ArchiveError::MemberMismatch(_))
    ));
    // Truncated anywhere: refused.
    for cut in [100, 512, good.len() / 2, good.len() - 1024, good.len() - 1] {
        assert!(
            read_archive(&good[..cut], &trusted, &limits).is_err(),
            "truncated at {cut}"
        );
    }
    // Data after the end-of-archive marker: refused; zero record padding (other tools) is fine.
    let mut padded = good.clone();
    padded.extend_from_slice(&[0; 8192]);
    read_archive(padded.as_slice(), &trusted, &limits).unwrap();
    padded.push(1);
    assert!(matches!(
        read_archive(padded.as_slice(), &trusted, &limits),
        Err(ArchiveError::Malformed(_))
    ));
    // Size limits hold before any allocation.
    let small = ReadLimits {
        max_member_bytes: 16,
        max_total_bytes: 1 << 30,
    };
    assert!(matches!(
        read_archive(good.as_slice(), &trusted, &small),
        Err(ArchiveError::Limit(_))
    ));
    // Random bytes never panic.
    for seed in 0u8..32 {
        let junk: Vec<u8> = (0..4096u32)
            .map(|i| (i as u8).wrapping_mul(seed | 1))
            .collect();
        assert!(read_archive(junk.as_slice(), &trusted, &limits).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_refuses_a_live_store_another_world_and_a_future_snapshot() {
    let (live, _) = populated().await;
    let key = BackupSigningKey::from_seed(&[42; 32]);
    let bytes = archive_of(&live, &key);
    let contents = read_archive(bytes.as_slice(), &[key.public()], &ReadLimits::default()).unwrap();
    // Only into a fresh data directory.
    assert!(matches!(
        live.restore_from_backup(&contents, &plan(SNAPSHOT_MS + 1000))
            .await,
        Err(RestoreError::Refused(_))
    ));
    let fresh = mem_store().await;
    let mut other = plan(SNAPSHOT_MS + 1000);
    other.world = WorldId::new(0x0bad);
    assert!(matches!(
        fresh.restore_from_backup(&contents, &other).await,
        Err(RestoreError::Refused(_))
    ));
    // A snapshot after now (clock or tampering, R8-4) is refused and nothing is written.
    assert!(matches!(
        fresh
            .restore_from_backup(&contents, &plan(SNAPSHOT_MS - 1))
            .await,
        Err(RestoreError::Advance(_))
    ));
    assert!(fresh.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_whose_images_are_too_far_apart_is_refused() {
    let (live, _) = populated().await;
    let key = BackupSigningKey::from_seed(&[42; 32]);
    let cut = live.backup_cut(Tick::new(400)).unwrap();
    // The cell manager's image taken 2 s (60 ticks) of cluster time away from the store's cut.
    let cm = cm_part(460);
    let r = write_archive(
        Vec::new(),
        &ArchiveInput {
            world: WORLD,
            snapshot_time: UnixMillis::new(SNAPSHOT_MS),
            store: &cut,
            cm: &cm,
            extra: &[],
        },
        &key,
    );
    assert!(matches!(r, Err(ArchiveError::Skew(60))));
    // A member name outside the allow-list is refused at write time.
    let cm = cm_part(400);
    let r = write_archive(
        Vec::new(),
        &ArchiveInput {
            world: WORLD,
            snapshot_time: UnixMillis::new(SNAPSHOT_MS),
            store: &cut,
            cm: &cm,
            extra: &[("secrets/ca/key.pem".to_owned(), vec![1])],
        },
        &key,
    );
    assert!(matches!(r, Err(ArchiveError::Manifest(_))));
}

#[test]
fn the_backup_key_is_created_once_private_and_reloaded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("backup-signing.key");
    let a = BackupSigningKey::load_or_create(&path).unwrap();
    let b = BackupSigningKey::load_or_create(&path).unwrap();
    assert_eq!(a.public(), b.public());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let hex = a.public().to_hex();
    assert_eq!(BackupPublicKey::from_hex(&hex), Some(a.public()));
    std::fs::write(&path, "not a key").unwrap();
    assert!(BackupSigningKey::load(&path).is_err());
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
