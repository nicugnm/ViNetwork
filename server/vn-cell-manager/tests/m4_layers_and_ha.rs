// SPDX-License-Identifier: MIT OR Apache-2.0
//! Milestone M4 integration tests:
//! 1. Three-voter HA `CellManager` ConsensusLog over `vn-bus` with leader kill & failover.
//! 2. 50,000-player scale simulation driving `LayerManager` (L2/L3/L5/L6/L7/L8) + `AutoSplitController`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use vn_bus::msg::{Aabb, RaftGroupKind};
use vn_bus::testing::{RecordingSink, StaticViews};
use vn_bus::{AuthzViews, Bus, BusConfig, PeerIdentity, inproc};
use vn_cell_manager::autosplit::{
    AutoSplitController, CellLoadSample, CellTopologyAction, SplitMergePolicy,
};
use vn_cell_manager::layers::{
    LayerLock, LayerManager, LayerTransition, LayeringPolicy, MomentClass, PlacementReason,
    PlacementRequest,
};
use vn_cell_manager::partition_map::Bounds;
use vn_cell_manager::resolve::DecisionSigner;
use vn_cell_manager::state::ConsensusState;
use vn_cell_manager::{CellDef, CellKey, CellManager, CellManagerOptions, CmConfig, SystemClock};
use vn_storage::{Engine, MemEngine, RaftBusDispatcher, SmStore, TagKey};
use vn_types::{
    AuthSpaceId, CellId, LayerGroupId, LayerIndex, NodeId, PlayerId, RegionId, Role, RoleSet, Vec3,
    WorldId,
};

const WORLD: WorldId = WorldId::new(0x4d34_0001);

struct CmReplica {
    bus: Bus,
    cm: CellManager,
    stop: tokio::sync::watch::Sender<bool>,
}

async fn spawn_cm_replica(id: u64, bootstrap: bool) -> CmReplica {
    let pid = PeerIdentity::for_roles(
        WORLD,
        NodeId::new(id as u32),
        RoleSet::single(Role::CellManager),
    )
    .unwrap();
    let views = Arc::new(StaticViews::new());
    let bus = Bus::new(
        pid,
        BusConfig::default(),
        AuthzViews::from_one(views),
        Arc::new(RecordingSink::new()),
    );
    let mut inbox = bus.take_inbox().unwrap();
    let log_engine: Arc<dyn Engine> = Arc::new(MemEngine::new());
    let sm_engine: Arc<dyn Engine> = Arc::new(MemEngine::new());
    let tag_key = TagKey::from_bytes([0x33; 32]);
    let signer = DecisionSigner::from_secret(&[0x44; 32], WORLD);
    let mut opts = CellManagerOptions::new(WORLD);
    opts.raft_node = id;

    let cm = CellManager::open_engines_on_bus(
        log_engine,
        sm_engine,
        tag_key,
        signer,
        opts,
        Arc::new(SystemClock),
        bus.clone(),
        bootstrap,
    )
    .await
    .expect("open cm on bus");

    let mut disp = RaftBusDispatcher::<CmConfig, SmStore<CmConfig, ConsensusState>>::new(
        RaftGroupKind::ConsensusLog,
    );
    disp.register(0, cm.raft_handle());
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                maybe = inbox.recv() => {
                    let Some(m) = maybe else { break; };
                    let _ = disp.handle(m).await;
                }
            }
        }
    });

    CmReplica {
        bus,
        cm,
        stop: stop_tx,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_voter_ha_cell_manager_replicates_and_fails_over() {
    let r1 = spawn_cm_replica(1, true).await;
    let r2 = spawn_cm_replica(2, false).await;
    let r3 = spawn_cm_replica(3, false).await;

    inproc::connect(&r1.bus, &r2.bus).unwrap();
    inproc::connect(&r1.bus, &r3.bus).unwrap();
    inproc::connect(&r2.bus, &r3.bus).unwrap();

    // Add voters 2 and 3 as learners, then promote all 3 to voting quorum.
    r1.cm.add_learner(2, "node-2").await.expect("add learner 2");
    r1.cm.add_learner(3, "node-3").await.expect("add learner 3");
    r1.cm
        .change_membership(BTreeSet::from([1, 2, 3]), false)
        .await
        .expect("promote 3 voters");

    // Define cell 100 on leader 1 and verify replication to all 3 voters.
    let cell1 = CellDef {
        key: CellKey {
            region: RegionId::new(1),
            layer: LayerIndex::BASE,
            cell: CellId::new(100),
        },
        auth_space: AuthSpaceId::new(1),
        bounds: Bounds::new(Vec3::new(0.0, 0.0, -50.0), Vec3::new(1000.0, 1000.0, 500.0))
            .expect("bounds"),
        dilation_m: 150.0,
    };
    r1.cm.define_cell(cell1).await.expect("define cell 100");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if r2.cm.partition_map().cell(CellId::new(100)).is_some()
            && r3.cm.partition_map().cell(CellId::new(100)).is_some()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "cell 100 failed to replicate to voters 2 and 3"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Kill leader 1 (stop its dispatcher + shut down its Raft instance).
    let _ = r1.stop.send(true);
    r1.cm.shutdown().await.expect("shutdown voter 1");
    drop(r1.bus);

    let survivors = [r2, r3];
    // Trigger election on remaining 2 voters (quorum 2/3) and wait for a new leader.
    let _ = survivors[0].cm.raft_handle().trigger().elect(true).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let new_leader_idx = loop {
        let mut found = None;
        for (i, rep) in survivors.iter().enumerate() {
            if let Some(lid) = rep.cm.current_leader().await
                && lid != 1
            {
                let target_idx = if lid == 2 { 0 } else { 1 };
                if i == target_idx {
                    found = Some(target_idx);
                    break;
                }
            }
        }
        if let Some(idx) = found {
            break idx;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "remaining 2 voters failed to elect a new leader"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // Propose a new cell definition through the newly elected leader (retry briefly while leader lease settles).
    let cell2 = CellDef {
        key: CellKey {
            region: RegionId::new(1),
            layer: LayerIndex::new(1),
            cell: CellId::new(101),
        },
        auth_space: AuthSpaceId::new(2),
        bounds: Bounds::new(Vec3::new(0.0, 0.0, -50.0), Vec3::new(1000.0, 1000.0, 500.0))
            .expect("bounds"),
        dilation_m: 150.0,
    };
    let write_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match survivors[new_leader_idx].cm.define_cell(cell2).await {
            Ok(()) => break,
            Err(_) if tokio::time::Instant::now() < write_deadline => {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(e) => panic!("define_cell on new leader failed: {e}"),
        }
    }

    // Both surviving voters observe both cell 100 and cell 101.
    let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if survivors.iter().all(|rep| {
            let m = rep.cm.partition_map();
            m.cell(CellId::new(100)).is_some() && m.cell(CellId::new(101)).is_some()
        }) {
            break;
        }
        assert!(tokio::time::Instant::now() < sync_deadline);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    for rep in survivors {
        let _ = rep.stop.send(true);
        rep.cm.shutdown().await.expect("shutdown survivor");
    }
}

#[test]
fn fifty_thousand_player_scale_layering_and_autosplit_simulation() {
    let policy = LayeringPolicy {
        open_sustain_s: 10,
        close_sustain_s: 10,
        min_lifetime_s: 20,
        group_change_gap_s: 10,
        ..LayeringPolicy::default()
    };
    let mut mgr = LayerManager::new(policy.clone());
    let downtown = LayerGroupId::new(1);
    let suburbs = LayerGroupId::new(2);
    mgr.register_group(downtown, 0);
    mgr.register_group(suburbs, 0);

    // 1. Ramp 50,000 players: 35,000 into downtown hotspot, 15,000 into suburbs.
    let mut now_s = 0_u64;
    let mut dt_placed = 0_u32;
    let mut sub_placed = 0_u32;

    for wave in 0..50_u32 {
        let dt_open = mgr.open_layer_count(downtown) as u32;
        let dt_hotspot_n = (dt_placed / dt_open.max(1)) / 4;
        let dt_p75 = policy.pressure(dt_hotspot_n, 128);
        mgr.step_pressure(downtown, dt_p75, dt_p75, now_s);

        let sub_open = mgr.open_layer_count(suburbs) as u32;
        let sub_hotspot_n = (sub_placed / sub_open.max(1)) / 8;
        let sub_p75 = policy.pressure(sub_hotspot_n, 128);
        mgr.step_pressure(suburbs, sub_p75, sub_p75, now_s);

        for j in 0..700_u32 {
            let pid = PlayerId::new(u64::from(wave * 1000 + j + 1)).unwrap();
            let role = if j % 20 == 0 {
                Some("medic".to_owned())
            } else {
                None
            };
            let speed = if j % 15 == 0 { 32.0 } else { 4.0 };
            let req = PlacementRequest {
                player: Some(pid),
                component_size: 1,
                moment: Some(MomentClass::S0Hidden),
                role_tag: role.clone(),
                speed_mps: speed,
                ..Default::default()
            };
            let dec = mgr.place_component(downtown, &req, now_s);
            mgr.adjust_population(downtown, dec.layer, 1, role.as_deref());
            dt_placed += 1;
        }
        for j in 0..300_u32 {
            let pid = PlayerId::new(u64::from(wave * 1000 + 700 + j + 1)).unwrap();
            let req = PlacementRequest {
                player: Some(pid),
                component_size: 1,
                moment: Some(MomentClass::S0Hidden),
                ..Default::default()
            };
            let dec = mgr.place_component(suburbs, &req, now_s);
            mgr.adjust_population(suburbs, dec.layer, 1, None);
            sub_placed += 1;
        }
        now_s += 10;
    }

    assert_eq!(dt_placed, 35_000);
    assert_eq!(sub_placed, 15_000);
    assert!(
        mgr.open_layer_count(downtown) > 1
            && mgr.open_layer_count(downtown) <= usize::from(policy.l_max),
        "downtown should scale dynamically within 2..=l_max, got {}",
        mgr.open_layer_count(downtown)
    );
    let sum_dt: u32 = (0..policy.l_max)
        .map(|i| mgr.layer_population(downtown, LayerIndex::new(i)))
        .sum();
    let sum_sub: u32 = (0..policy.l_max)
        .map(|i| mgr.layer_population(suburbs, LayerIndex::new(i)))
        .sum();
    assert_eq!(
        sum_dt + sum_sub,
        50_000,
        "all 50,000 players accounted for without queueing"
    );

    // 2. Verify L3 priority invariants on the loaded metro group.
    let target_l1 = LayerIndex::new(1);
    let dec_hl = mgr.place_component(
        downtown,
        &PlacementRequest {
            component_size: 4,
            hard_link_layer: Some(target_l1),
            lock: Some(LayerLock {
                layer: LayerIndex::BASE,
                expires_s: now_s + 600,
                pause_when_offline: true,
            }),
            speed_mps: 40.0,
            ..Default::default()
        },
        now_s,
    );
    assert_eq!(dec_hl.reason, PlacementReason::HardLink);
    assert_eq!(dec_hl.layer, target_l1);

    let dec_lock = mgr.place_component(
        downtown,
        &PlacementRequest {
            component_size: 1,
            lock: Some(LayerLock {
                layer: target_l1,
                expires_s: now_s + 600,
                pause_when_offline: true,
            }),
            speed_mps: 40.0,
            ..Default::default()
        },
        now_s,
    );
    assert_eq!(dec_lock.reason, PlacementReason::Lock);
    assert_eq!(dec_lock.layer, target_l1);

    // 3. AutoSplitController splits a 2,000-entity hotspot Cell and merges back off-peak.
    let mut split_ctrl = AutoSplitController::new(SplitMergePolicy::default());
    let space = AuthSpaceId::new(1);
    let cell_aabb = Aabb::new(
        Vec3::new(0.0, 0.0, -100.0),
        Vec3::new(1024.0, 1024.0, 500.0),
    )
    .unwrap();
    let sample = CellLoadSample {
        cell: CellId::new(1),
        auth_space: space,
        bounds: cell_aabb,
        entities: 2_000,
        tick_p99_us: 14_000,
    };
    assert!(split_ctrl.evaluate(&[sample], 0).is_empty());
    let splits = split_ctrl.evaluate(&[sample], 15);
    assert_eq!(splits.len(), 1);
    let CellTopologyAction::Split { left, right, .. } = splits[0] else {
        panic!("expected Split");
    };
    let quiet = [
        CellLoadSample {
            cell: CellId::new(2),
            auth_space: space,
            bounds: left,
            entities: 30,
            tick_p99_us: 1_000,
        },
        CellLoadSample {
            cell: CellId::new(3),
            auth_space: space,
            bounds: right,
            entities: 40,
            tick_p99_us: 1_200,
        },
    ];
    assert!(split_ctrl.evaluate(&quiet, 20).is_empty());
    let merges = split_ctrl.evaluate(&quiet, 80);
    assert_eq!(
        merges,
        vec![CellTopologyAction::Merge {
            keep: CellId::new(2),
            remove: CellId::new(3),
            auth_space: space,
            combined: cell_aabb,
        }]
    );

    // 4. Off-peak drain: empty all non-base layers and drain back to LayerIndex::BASE.
    for i in 1..policy.l_max {
        let layer = LayerIndex::new(i);
        let pop = mgr.layer_population(downtown, layer);
        if pop > 0 {
            mgr.adjust_population(downtown, layer, -(pop as i32), None);
        }
    }
    now_s += 30;
    let mut closed_total = 0_usize;
    for _ in 0..40 {
        let evs = mgr.step_pressure(downtown, 0.1, 0.1, now_s);
        for ev in evs {
            if matches!(ev, LayerTransition::Closed { .. }) {
                closed_total += 1;
            }
        }
        now_s += 10;
    }
    assert!(
        closed_total >= 1,
        "expected draining layers to close off-peak"
    );
    assert_eq!(
        mgr.open_layer_count(downtown),
        1,
        "off-peak downtown should consolidate back to base layer 0"
    );
}
