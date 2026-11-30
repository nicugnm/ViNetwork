// SPDX-License-Identifier: MIT OR Apache-2.0
//! The cell manager's part of a backup (ADR-0008 §D6): an exact image with its id high-water marks and epoch maxima,
//! and a restore into a fresh data directory that advances every floor, brings every granted Cell back fenced (so the
//! next start sweeps it and recovers it from the restored checkpoints) and resumes the cluster timeline beyond the cut.

mod common;

use common::*;
use vn_cell_manager::CmError;
use vn_cell_manager::state::LeaseState;
use vn_types::{CellId, LeaseEpoch, WorldId};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_image_is_fenced_above_its_floors_on_a_later_timeline() {
    let host = clock();
    let cm = Engines::new().open(host.clone()).await;
    let n = cm.enroll_node(worker()).await.unwrap();
    cm.define_cell(cell_def(1)).await.unwrap();
    cm.define_cell(cell_def(2)).await.unwrap();
    cm.heartbeat(n, 1).unwrap();
    let granted = cm.grant_cell(CellId::new(1), n).await.unwrap();
    host.advance(secs(40));
    cm.maintain_clock_mark().await.unwrap();
    let image = cm.backup_image().unwrap();
    assert_eq!(image.marks.node_id, n.get());
    assert_eq!(image.marks.lease_epoch, granted.lease_epoch.get());
    assert_eq!(image.marks.cell_id, 2);
    assert_eq!(image.marks.auth_space_id, 100);
    assert!(image.tick.get() >= 40 * 30);

    // The advanced marks a restore computes (here by hand: + cap × margin per counter).
    let mut advanced = image.marks;
    advanced.lease_epoch += 172_800;
    advanced.node_id += 172_800;
    advanced.entity_id_block += 8_640_000;
    advanced.decision_id += 345_600_000;
    let floors = advanced.floors_above();

    // A fresh data directory of the same world, on another host clock.
    let later = clock();
    let engines = Engines::new();
    let fresh = engines.open(later.clone()).await;
    let report = fresh
        .restore_image(&image.state, floors, image.tick)
        .await
        .unwrap();
    assert_eq!((report.fenced, report.vacant), (1, 1));
    assert_eq!(report.floors, floors);
    assert!(report.resume >= image.tick);
    fresh.read(|s| {
        let c1 = s.cell(CellId::new(1)).unwrap();
        assert_eq!(
            c1.state,
            LeaseState::Expired,
            "a granted Cell comes back fenced"
        );
        assert_eq!(c1.holder, None);
        assert_eq!(c1.lease_epoch, granted.lease_epoch);
        assert_eq!(c1.def, cell_def(1));
        assert_eq!(s.cell(CellId::new(2)).unwrap().state, LeaseState::Vacant);
    });
    // A second restore into the same directory is refused.
    assert!(matches!(
        fresh.restore_image(&image.state, floors, image.tick).await,
        Err(CmError::Refused(_))
    ));
    drop(fresh);

    // The restored world starts: its timeline resumes beyond the cut, and every id and epoch it issues is above
    // the advanced floors (nothing issued before the restore, even after the cut, can be issued again).
    let restored = engines.crash().open(later.clone()).await;
    assert!(restored.now_tick() >= report.resume);
    let w = restored.enroll_node(worker()).await.unwrap();
    assert!(w.get() >= floors.node);
    restored.heartbeat(w, 1).unwrap();
    let g1 = restored.grant_cell(CellId::new(1), w).await.unwrap();
    let g2 = restored.grant_cell(CellId::new(2), w).await.unwrap();
    for g in [g1, g2] {
        assert!(
            g.lease_epoch >= LeaseEpoch::new(floors.lease_epoch),
            "{g:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_of_another_world_or_garbage_is_refused() {
    let clock = clock();
    let cm = Engines::new().open(clock.clone()).await;
    cm.define_cell(cell_def(1)).await.unwrap();
    let image = cm.backup_image().unwrap();
    let floors = image.marks.floors_above();

    // Another world's data directory.
    let other = {
        let mut o = options();
        o.world = WorldId::new(0x0bad);
        let e = Engines::new();
        vn_cell_manager::manager::CellManager::open_engines(
            e.log.clone(),
            e.sm.clone(),
            vn_cell_manager::storage::TagKey::insecure_test_key(),
            signer(),
            o,
            clock.clone(),
        )
        .await
        .unwrap()
    };
    assert!(matches!(
        other.restore_image(&image.state, floors, image.tick).await,
        Err(CmError::WorldMismatch { .. })
    ));
    // Garbage and truncated images never panic and change nothing.
    let fresh = Engines::new().open(clock.clone()).await;
    for bad in [
        &b""[..],
        &image.state[..image.state.len() / 2],
        &[0xff; 64][..],
    ] {
        assert!(fresh.restore_image(bad, floors, image.tick).await.is_err());
    }
    assert!(fresh.read(|s| s.cells().next().is_none()));
}
