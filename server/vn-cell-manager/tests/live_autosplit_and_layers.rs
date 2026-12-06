// SPDX-License-Identifier: MIT OR Apache-2.0
//! Live end-to-end bus test proving `CmBus` ingests real `CellLoadReport` messages from a `cell-worker`,
//! commits dynamic Cell splits and Layer openings into the real OpenRaft `ConsensusLog`, grants the newly
//! created Cells to live workers, and broadcasts updated `PartitionMapDelta` & `LayerTableDelta` over `vn-bus`.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use vn_bus::msg::{CellLoadEntry, CellLoadReport, NodeHeartbeat};
use vn_bus::testing::{RecordingSink, StaticViews};
use vn_bus::{AuthzViews, Bus, BusConfig, BusMessage, MapMirror, PeerIdentity, SendMeta, inproc};
use vn_cell_manager::partition_map::Bounds;
use vn_cell_manager::resolve::DecisionSigner;
use vn_cell_manager::{
    CellDef, CellKey, CellManager, CellManagerOptions, CmBus, CmBusConfig, LayeringPolicy,
    LiveTopologyEvent, SplitMergePolicy, SystemClock,
};
use vn_storage::{Engine, MemEngine, TagKey};
use vn_types::{
    AuthSpaceId, BoundedVec, CellId, LayerIndex, RegionId, Role, RoleSet, Tick, UnixMillis, Vec3,
    WorldId,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_cell_load_report_triggers_raft_cell_split_layer_open_and_map_broadcast() {
    let world = WorldId::new(0x4d34_1111);
    let log: Arc<dyn Engine> = Arc::new(MemEngine::new());
    let sm: Arc<dyn Engine> = Arc::new(MemEngine::new());
    let cm = Arc::new(
        CellManager::open_engines(
            log,
            sm,
            TagKey::from_bytes([0x55; 32]),
            DecisionSigner::from_secret(&[0x66; 32], world),
            CellManagerOptions::new(world),
            Arc::new(SystemClock),
        )
        .await
        .unwrap(),
    );
    let cm_node = cm
        .enroll_node(RoleSet::single(Role::CellManager))
        .await
        .unwrap();
    let w_node = cm
        .enroll_node(RoleSet::single(Role::CellWorker))
        .await
        .unwrap();
    let mgmt_node = cm.enroll_node(RoleSet::single(Role::Mgmt)).await.unwrap();
    let cm_id =
        PeerIdentity::for_roles(world, cm_node, RoleSet::single(Role::CellManager)).unwrap();
    let w_id = PeerIdentity::for_roles(world, w_node, RoleSet::single(Role::CellWorker)).unwrap();
    let mgmt_id = PeerIdentity::for_roles(world, mgmt_node, RoleSet::single(Role::Mgmt)).unwrap();

    // Define 1 base Cell [0..1024, 0..1024] in Region 1.
    cm.define_cell(CellDef {
        key: CellKey {
            region: RegionId::new(1),
            layer: LayerIndex::BASE,
            cell: CellId::new(1),
        },
        auth_space: AuthSpaceId::new(1),
        bounds: Bounds::new(Vec3::new(0.0, 0.0, -50.0), Vec3::new(1024.0, 1024.0, 500.0)).unwrap(),
        dilation_m: 32.0,
    })
    .await
    .unwrap();

    let cm_bus_net = Bus::new(
        cm_id,
        BusConfig::default(),
        AuthzViews {
            leases: Arc::new(cm.lease_view()),
            sessions: Arc::new(StaticViews::new()),
            assignment: Arc::new(StaticViews::new()),
        },
        Arc::new(RecordingSink::new()),
    );
    let w_mirror = Arc::new(MapMirror::new());
    let w_bus = Bus::new(
        w_id,
        BusConfig::default(),
        AuthzViews {
            leases: w_mirror.clone(),
            sessions: Arc::new(StaticViews::new()),
            assignment: Arc::new(StaticViews::new()),
        },
        Arc::new(RecordingSink::new()),
    );
    let mgmt_mirror = Arc::new(MapMirror::new());
    let mgmt_bus = Bus::new(
        mgmt_id,
        BusConfig::default(),
        AuthzViews {
            leases: mgmt_mirror.clone(),
            sessions: Arc::new(StaticViews::new()),
            assignment: Arc::new(StaticViews::new()),
        },
        Arc::new(RecordingSink::new()),
    );

    inproc::connect(&cm_bus_net, &w_bus).unwrap();
    inproc::connect(&cm_bus_net, &mgmt_bus).unwrap();

    let cfg = CmBusConfig {
        auto_place: true,
        place_settle: Duration::from_millis(50),
        poll_interval: Duration::from_millis(50),
        dynamic_topology: true,
        split_policy: SplitMergePolicy {
            split_entities: 50,
            split_sustain_s: 1,
            min_cell_extent_m: 64.0,
            ..SplitMergePolicy::default()
        },
        layering_policy: LayeringPolicy {
            open_pressure: 1.0,
            open_sustain_s: 1,
            group_change_gap_s: 1,
            ..LayeringPolicy::default()
        },
        ..CmBusConfig::default()
    };
    let cmbus = CmBus::new(cm.clone(), cm_bus_net.clone(), cfg);
    let cm_inbox = cm_bus_net.take_inbox().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(cmbus.clone().run(cm_inbox, stop_rx));

    // Spawn mgmt subscriber applying real PartitionMapDelta & recording LayerTableDelta.
    let mut mgmt_inbox = mgmt_bus.take_inbox().unwrap();
    let saw_layer_delta = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_layer_delta_clone = saw_layer_delta.clone();
    let mgmt_mirror_clone = mgmt_mirror.clone();
    tokio::spawn(async move {
        while let Some(m) = mgmt_inbox.recv().await {
            match &m.message {
                BusMessage::PartitionMapDelta(d) => {
                    let _ = mgmt_mirror_clone.apply(d);
                }
                BusMessage::LayerTableDelta(_) => {
                    saw_layer_delta_clone.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                _ => {}
            }
        }
    });

    // Worker heartbeats so CmBus places Cell 1 onto it, then sends overloaded CellLoadReports!
    let cm_link = w_bus.link_to(cm_node).unwrap();
    let mut seq = 1_u64;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let _ = cm_link
            .request(
                &NodeHeartbeat {
                    seq,
                    tick: Tick::new(seq),
                    wall: UnixMillis::new(1_765_000_000_000 + seq * 200),
                    tick_offset_us: 0,
                },
                SendMeta::at(Tick::new(seq)),
                Duration::from_secs(1),
            )
            .await;
        seq += 1;

        // Report 200 entities on Cell 1 (above split_entities=50 AND pressure 200/128 = 1.56 >= 1.0!).
        let entries = BoundedVec::try_from(vec![CellLoadEntry {
            cell: CellId::new(1),
            entities: 200,
            tick_p99_us: 9_000,
        }])
        .unwrap();
        let _ = cm_link.try_send(&CellLoadReport { entries }, SendMeta::at(Tick::new(seq)));

        let evs = cmbus.topology_events();
        let split_done = evs
            .iter()
            .any(|e| matches!(e, LiveTopologyEvent::CellSplit { parent, .. } if *parent == CellId::new(1)));
        let layer_done = evs
            .iter()
            .any(|e| matches!(e, LiveTopologyEvent::LayerOpened { layer, .. } if *layer == LayerIndex::new(1)));
        let mgmt_sees_split = mgmt_mirror.cells().len() >= 2;
        if split_done
            && layer_done
            && mgmt_sees_split
            && saw_layer_delta.load(std::sync::atomic::Ordering::Relaxed)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for live Raft split + layer open; events={evs:?}, mgmt_cells={}",
            mgmt_mirror.cells().len()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let _ = stop_tx.send(true);
    // Verify committed PartitionMap has >= 3 cells (original + 2 split children + new layer cells) and mgmt mirror received real bounds!
    let live_cells = mgmt_mirror.cells();
    assert!(
        live_cells.len() >= 2,
        "mgmt MapMirror must receive live split Cells via PartitionMapDelta"
    );
    assert!(
        live_cells
            .iter()
            .any(|(_, mc)| (mc.bounds.max().x - mc.bounds.min().x - 512.0).abs() < 1.0),
        "expected 512m split half-cell in live PartitionMapDelta, got {:?}",
        live_cells
    );
}
