// SPDX-License-Identifier: MIT OR Apache-2.0
//! Backup/restore monotonicity (contracts S6; ADR-0008 §D6): after a restore every id high-water mark and epoch
//! floor is above anything issued before the cut, anything issued after it at no more than the enforced cap, and
//! anything any surviving live copy recorded.

use proptest::prelude::*;
use vn_store::backup::{
    AGE_MARGIN_SECS, BackupManifest, Counter, HighWaterMarks, IssueCaps, RestoreError,
    advance_fence_epoch, advance_for_restore, advance_lease_epoch, margin_secs,
};
use vn_types::{FenceEpoch, LeaseEpoch, UnixMillis, WorldId};

const DAY_MS: u64 = 86_400_000;

fn arb_counter() -> impl Strategy<Value = Counter> {
    prop::sample::select(Counter::ALL.to_vec())
}

fn arb_marks() -> impl Strategy<Value = HighWaterMarks> {
    // Realistic marks: below 2^30 (a near-exhausted counter is tested separately).
    proptest::collection::vec((arb_counter(), 0u32..(1 << 30)), 0..9).prop_map(|v| {
        let mut m = HighWaterMarks::new();
        for (c, x) in v {
            m.set(c, u64::from(x).min(c.max_value()));
        }
        m
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Issuance after the cut at ≤ cap for ≤ age seconds, and any live copy, stay strictly below the restored mark.
    #[test]
    fn restored_marks_exceed_everything_issued(
        manifest in arb_marks(),
        live in proptest::collection::vec(arb_marks(), 0..3),
        snapshot_ms in 1_600_000_000_000u64..1_900_000_000_000,
        age_ms in 0u64..(366 * DAY_MS),
        issued_fraction in 0.0f64..=1.0,
    ) {
        let snapshot = UnixMillis::new(snapshot_ms);
        let now = UnixMillis::new(snapshot_ms + age_ms);
        let caps = IssueCaps::default();
        let restored = advance_for_restore(&manifest, &live, snapshot, now, &caps).unwrap();
        for c in Counter::ALL {
            // The most an issuer could have issued after the cut (it enforces the cap).
            let age_s = age_ms.div_ceil(1000);
            let issued_after = ((caps.get(c) * age_s) as f64 * issued_fraction) as u64;
            let before = live.iter().map(|l| l.get(c)).fold(manifest.get(c), u64::max);
            let highest_issued = before + issued_after;
            prop_assert!(restored.get(c) > highest_issued || (age_s == 0 && restored.get(c) > before),
                "{c:?}: restored {} not above issued {}", restored.get(c), highest_issued);
            prop_assert!(restored.get(c) >= manifest.get(c));
            for l in &live { prop_assert!(restored.get(c) >= l.get(c)); }
            prop_assert!(restored.get(c) <= c.max_value());
        }
    }

    /// Restoring twice (an older backup after a newer restore) never goes backwards: the live marks carry over.
    #[test]
    fn restore_chain_is_monotonic(
        first in arb_marks(),
        second in arb_marks(),
        t1 in 1_600_000_000_000u64..1_700_000_000_000,
        gap in 0u64..(30 * DAY_MS),
    ) {
        let caps = IssueCaps::default();
        let now1 = UnixMillis::new(t1 + DAY_MS);
        let r1 = advance_for_restore(&first, &[], UnixMillis::new(t1), now1, &caps).unwrap();
        // Later, an older backup (`second`, cut before t1) is restored with the live directory of the first restore.
        let now2 = UnixMillis::new(t1 + DAY_MS + gap);
        let r2 = advance_for_restore(&second, std::slice::from_ref(&r1), UnixMillis::new(t1.saturating_sub(DAY_MS)), now2, &caps).unwrap();
        for c in Counter::ALL {
            prop_assert!(r2.get(c) > r1.get(c), "{c:?} went backwards: {} → {}", r1.get(c), r2.get(c));
        }
    }

    #[test]
    fn per_lease_and_per_key_epochs_advance(stored in any::<u16>(), live in any::<u16>(), age_s in 0u64..(30 * 86_400)) {
        let caps = IssueCaps::default();
        let snap = UnixMillis::new(1_700_000_000_000);
        let now = UnixMillis::new(1_700_000_000_000 + age_s * 1000);
        let l = advance_lease_epoch(LeaseEpoch::new(stored.into()), Some(LeaseEpoch::new(live.into())), snap, now, &caps).unwrap();
        prop_assert!(l.get() > u32::from(stored.max(live)) + u32::try_from(age_s).unwrap());
        let f = advance_fence_epoch(FenceEpoch::new(stored.into()), None, snap, now, &caps).unwrap();
        prop_assert!(f.get() > u64::from(stored) + 10 * age_s);
    }

    #[test]
    fn manifest_codec_round_trips(marks in arb_marks(), world in any::<u64>(), t in any::<u64>(), p in any::<u16>()) {
        let m = BackupManifest { world: WorldId::new(world), snapshot_time: UnixMillis::new(t), partitions: p, marks };
        prop_assert_eq!(BackupManifest::from_bytes(&m.to_bytes().unwrap()).unwrap(), m);
    }

    #[test]
    fn manifest_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = BackupManifest::from_bytes(&bytes);
    }
}

#[test]
fn future_snapshots_are_refused() {
    let caps = IssueCaps::default();
    let snap = UnixMillis::new(2_000);
    let now = UnixMillis::new(1_000);
    assert_eq!(
        advance_for_restore(&HighWaterMarks::new(), &[], snap, now, &caps),
        Err(RestoreError::FutureSnapshot {
            snapshot: snap,
            now
        })
    );
}

#[test]
fn margin_matches_the_adr_formula() {
    // (age + 24 h) × 2, age rounded up to whole seconds.
    assert_eq!(
        margin_secs(UnixMillis::new(0), UnixMillis::new(0)).unwrap(),
        2 * AGE_MARGIN_SECS
    );
    assert_eq!(
        margin_secs(UnixMillis::new(0), UnixMillis::new(1)).unwrap(),
        2 * (AGE_MARGIN_SECS + 1)
    );
    // A 7-day-old backup advances EntityId blocks by 50/s × 8 days × 2 = 69,120,000 blocks: ≈0.05% of 2^37.
    let caps = IssueCaps::default();
    let r = advance_for_restore(
        &HighWaterMarks::new(),
        &[],
        UnixMillis::new(0),
        UnixMillis::new(7 * DAY_MS),
        &caps,
    )
    .unwrap();
    assert_eq!(r.get(Counter::EntityIdBlock), 50 * 8 * 86_400 * 2);
    let share = r.get(Counter::EntityIdBlock) as f64 / Counter::EntityIdBlock.max_value() as f64;
    assert!(share < 0.0006, "share {share}");
}

#[test]
fn exhausted_id_spaces_are_errors_not_wraps() {
    let mut m = HighWaterMarks::new();
    m.set(Counter::CellId, u64::from(u32::MAX) - 5);
    let caps = IssueCaps::default();
    assert_eq!(
        advance_for_restore(&m, &[], UnixMillis::new(0), UnixMillis::new(1), &caps),
        Err(RestoreError::Exhausted(Counter::CellId))
    );
}
