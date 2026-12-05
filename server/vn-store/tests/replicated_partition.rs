// SPDX-License-Identifier: MIT OR Apache-2.0
//! 3-voter replicated `vn-store` partition test over `vn-bus` (M3 WP-2):
//! proves `CheckpointCore` commands replicate across 3 distinct store voters, survive leader loss with automatic
//! failover, and route callers via `StoreLeaderRouter` + `StoreRedirect`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use vn_bus::msg::RaftGroupKind;
use vn_bus::testing::{RecordingSink, StaticViews};
use vn_bus::{AuthzViews, Bus, BusConfig, PeerIdentity, inproc};
use vn_store::checkpoint::StoreCommand;
use vn_store::partition::{Partition, StoreLeaderRouter, raft_config};
use vn_store::storage::{
    Engine, GroupCommitConfig, LogWriter, MemEngine, RaftBusDispatcher, SmStore, TagKey,
};
use vn_store::{StoreConfig, checkpoint::CheckpointCore};
use vn_types::{CellId, LeaseEpoch, NodeId, Role, RoleSet, WorldId};

const WORLD: WorldId = WorldId::new(0x0102_0304_0506_0708);

struct StoreReplica {
    bus: Bus,
    part: Partition,
    stop: tokio::sync::watch::Sender<bool>,
}

async fn spawn_replica(id: u64, bootstrap: bool) -> StoreReplica {
    let pid = PeerIdentity::for_roles(WORLD, NodeId::new(id as u32), RoleSet::single(Role::Store))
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
    let writer = LogWriter::spawn(log_engine, GroupCommitConfig::default());
    let tag_key = TagKey::from_bytes([0x33; 32]);
    let cfg = raft_config("vn-store-3v").unwrap();
    let part = Partition::open_on_bus(
        0,
        id,
        writer,
        sm_engine,
        tag_key,
        cfg,
        bus.clone(),
        bootstrap,
    )
    .await
    .unwrap();

    let mut disp = RaftBusDispatcher::<StoreConfig, SmStore<StoreConfig, CheckpointCore>>::new(
        RaftGroupKind::StorePartition,
    );
    disp.register(0, part.raft_handle());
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

    StoreReplica {
        bus,
        part,
        stop: stop_tx,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_voter_store_partition_replicates_fences_and_survives_leader_loss() {
    let r1 = spawn_replica(1, true).await;
    let r2 = spawn_replica(2, false).await;
    let r3 = spawn_replica(3, false).await;

    inproc::connect(&r1.bus, &r2.bus).unwrap();
    inproc::connect(&r1.bus, &r3.bus).unwrap();
    inproc::connect(&r2.bus, &r3.bus).unwrap();

    r1.part.add_learner(2, true).await.unwrap();
    r1.part.add_learner(3, true).await.unwrap();
    r1.part
        .change_membership(BTreeSet::from([1, 2, 3]))
        .await
        .unwrap();

    // Leader hint routing table tracks leader & term from StoreRedirect.
    let router = StoreLeaderRouter::new();
    let hint1 = r1.part.redirect_hint().await;
    assert_eq!(hint1.leader, Some(NodeId::new(1)));
    router.apply_redirect(&hint1);
    assert_eq!(router.leader_for(0), Some(NodeId::new(1)));

    // Propose a Fence command on leader r1 and verify it replicates to r2 and r3.
    let cell = CellId::new(42);
    r1.part
        .propose(StoreCommand::Fence {
            cell,
            lease_epoch: LeaseEpoch::new(5),
        })
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let f2 = r2.part.read(|c| c.cell(cell).and_then(|x| x.floor));
        let f3 = r3.part.read(|c| c.cell(cell).and_then(|x| x.floor));
        if f2 == Some(LeaseEpoch::new(6)) && f3 == Some(LeaseEpoch::new(6)) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "floors did not replicate: {f2:?} {f3:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Kill leader r1 -> {r2, r3} elects a new leader, updates StoreLeaderRouter, and accepts new Fence!
    let _ = r1.stop.send(true);
    r1.part.shutdown().await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let new_leader_id = 'wait: loop {
        for r in [&r2, &r3] {
            if let Some(l) = r.part.current_leader().await
                && l != 1
            {
                let target = if l == 2 { &r2 } else { &r3 };
                if target
                    .part
                    .propose(StoreCommand::Fence {
                        cell,
                        lease_epoch: LeaseEpoch::new(7),
                    })
                    .await
                    .is_ok()
                {
                    break 'wait l;
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "new leader failed to commit"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };

    let leader = if new_leader_id == 2 { &r2 } else { &r3 };
    let hint2 = leader.part.redirect_hint().await;
    assert_eq!(hint2.leader, Some(NodeId::new(new_leader_id as u32)));
    router.apply_redirect(&hint2);
    assert_eq!(
        router.leader_for(0),
        Some(NodeId::new(new_leader_id as u32))
    );
    assert_eq!(
        leader.part.read(|c| c.cell(cell).and_then(|x| x.floor)),
        Some(LeaseEpoch::new(8))
    );

    for r in [r2, r3] {
        let _ = r.stop.send(true);
        let _ = r.part.shutdown().await;
    }
}
