// SPDX-License-Identifier: MIT OR Apache-2.0
//! P4 "a stale entity copy never acts" through the runtime (contracts §5.3 P4: "on `entity.arrived{reason:
//! "recovered"}` the runtime re-checks an entity lease before scripts run and despawns a stale copy"; §6 M2 exit "P4
//! stale copy"), in a real Luau sim executor with the lease authority in process: `Executor::arrive_recovered` asks
//! the authority through `AuthorityRecheck` before any handler runs, delivers the hook to a copy in the lease's
//! active Space, and runs nothing on a copy restored into another Space (the embedder despawns it).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::capability::Approval;
use vn_runtime_core::executor::{Executor, ExecutorConfig, LoadRequest, RecoveredArrival};
use vn_runtime_core::fakes::ApiFakes;
use vn_runtime_core::host::ManualClock;
use vn_runtime_core::manifest::Manifest;
use vn_runtime_core::provenance::PublisherId;
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_luau::LuauFactory;
use vn_services::PartitionId;
use vn_services::fence::{
    Actor, Answer, AuthorityConfig, Holder, LeaseAuthority, Mutation, Op, ScopedKey,
};
use vn_services::fence_host::{AuthorityRecheck, LocalAuthority, MemJournal, MonotonicClock};
use vn_types::{EntityId, LeaseEpoch, LeaseKey, NodeId, ResourceId, SpaceId, SpaceKind, SpaceRef};

const MANIFEST: &str = r#"
[resource]
name = "acme-heist"
version = "1.0.0"
api = "0.2"
[sides.sim]
entry = "main.luau"
"#;

const MAIN: &str = r#"
local vn = require("@vn/sim")
vn.on("entity.arrived", function(ev)
    vn.log.info("arrived " .. tostring(ev.entity) .. " " .. tostring(ev.reason))
end)
"#;

/// The in-process authority answers at once, so the arrival future is ready on its first poll.
fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the in-process authority answers at once"),
    }
}

fn executor() -> Executor {
    let clock = Rc::new(ManualClock::new(1_800_000_000_000));
    let fakes = ApiFakes::new();
    let exec = Executor::new(
        ExecutorConfig {
            side: Side::Sim,
            node: NodeId::new(5),
            profile: Profile::Dev,
            host_api: vn_runtime_core::HOST_API,
            operator: PublisherId("operator".into()),
            call_id_seed: 7,
            fuel: Some(100_000_000),
            natives: Vec::new(),
        },
        Box::new(LuauFactory::new()),
        fakes.hosts(),
        clock,
        fakes.entities.clone(),
    );
    exec.load(LoadRequest {
        manifest: Manifest::parse(MANIFEST).unwrap(),
        bundle: Bundle::new([("main.luau", MAIN)]).unwrap(),
        approval: Approval::default(),
        provenance: None,
        config: BTreeMap::new(),
        events: Vec::new(),
    })
    .unwrap();
    exec
}

fn arrivals(exec: &Executor, entity: EntityId) -> Vec<String> {
    let prefix = format!("arrived {} ", entity.get());
    exec.logs()
        .into_iter()
        .map(|(_, _, m)| m)
        .filter(|m| m.starts_with(&prefix))
        .collect()
}

#[test]
fn p4_a_recovered_stale_copy_runs_no_script_and_the_live_copy_does() {
    let exec = executor();
    let journal = Arc::new(MemJournal::new());
    let authority = Arc::new(LocalAuthority::new(
        LeaseAuthority::new(AuthorityConfig {
            partitions: 2,
            ..AuthorityConfig::default()
        }),
        journal.clone(),
        Arc::new(MonotonicClock::new(1_000)),
    ));
    for p in 0..2 {
        journal.set_holder(PartitionId(p), LeaseEpoch::new(1));
        assert!(authority.grant_partition(PartitionId(p), LeaseEpoch::new(1)));
    }
    let ped = EntityId::new(31).unwrap();
    let live = SpaceRef::new(SpaceId::new(2).unwrap(), SpaceKind::Instance).unwrap();
    let elsewhere = SpaceRef::new(SpaceId::new(5).unwrap(), SpaceKind::Instance).unwrap();
    // A courier job: an entity lease on the ped, active in Space 2.
    let granted = authority.mutate_now(Mutation {
        call: [1; 16],
        key: ScopedKey {
            resource: ResourceId::new("acme-heist").unwrap(),
            key: LeaseKey::new("courier/route-4").unwrap(),
        },
        actor: Actor {
            entity: ped,
            space: live,
        },
        op: Op::Acquire {
            holder: Holder::Entity {
                anchor: ped,
                group: vec![ped],
            },
            ttl: Duration::from_secs(60),
            cooldown: Duration::ZERO,
        },
    });
    assert!(matches!(granted, Answer::Granted(_)), "{granted:?}");
    exec.set_lease_recheck(Rc::new(AuthorityRecheck(authority.clone())));

    // A Cell crash restores an older copy of the ped into Space 5 while its lease is active in Space 2: stale, and
    // no handler of any resource runs on it.
    assert_eq!(
        run(exec.arrive_recovered(ped, elsewhere)),
        RecoveredArrival::Stale
    );
    assert!(
        arrivals(&exec, ped).is_empty(),
        "a handler ran on the stale copy: {:?}",
        exec.logs()
    );
    // The copy in the lease's active Space gets `entity.arrived{recovered}`.
    assert_eq!(
        run(exec.arrive_recovered(ped, live)),
        RecoveredArrival::Delivered
    );
    let seen = arrivals(&exec, ped);
    assert_eq!(seen.len(), 1, "{:?}", exec.logs());
    assert!(seen[0].contains("recovered"), "{seen:?}");
    // An entity no lease names is delivered wherever it is restored.
    let other = EntityId::new(77).unwrap();
    assert_eq!(
        run(exec.arrive_recovered(other, elsewhere)),
        RecoveredArrival::Delivered
    );
    assert_eq!(arrivals(&exec, other).len(), 1);
}

/// Without a re-check host (a world that grants no `leases`), a recovered arrival is delivered at once.
#[test]
fn without_a_recheck_host_a_recovered_arrival_is_delivered() {
    let exec = executor();
    let e = EntityId::new(9).unwrap();
    assert_eq!(
        run(exec.arrive_recovered(e, SpaceRef::BASE)),
        RecoveredArrival::Delivered
    );
    assert_eq!(arrivals(&exec, e).len(), 1, "{:?}", exec.logs());
}

/// Regression (wave 4b): while the authority did not serve the partition holding an entity's lease (a failover:
/// the partition lost and not yet re-granted), the re-check answered "no lease" and the runtime ran
/// `entity.arrived{recovered}` on a stale copy, so it could act. The re-check now fails closed: no handler runs
/// (`Unavailable`, the embedder keeps the copy recovering), and once the partition is re-granted and rebuilt from
/// the journal the same copy is found stale.
#[test]
fn p4_a_recovered_copy_runs_nothing_while_the_authority_cannot_see_every_lease() {
    let exec = executor();
    let journal = Arc::new(MemJournal::new());
    let authority = Arc::new(LocalAuthority::new(
        LeaseAuthority::new(AuthorityConfig {
            partitions: 2,
            ..AuthorityConfig::default()
        }),
        journal.clone(),
        Arc::new(MonotonicClock::new(1_000)),
    ));
    for p in 0..2 {
        journal.set_holder(PartitionId(p), LeaseEpoch::new(1));
        assert!(authority.grant_partition(PartitionId(p), LeaseEpoch::new(1)));
    }
    let ped = EntityId::new(31).unwrap();
    let live = SpaceRef::new(SpaceId::new(2).unwrap(), SpaceKind::Instance).unwrap();
    let elsewhere = SpaceRef::new(SpaceId::new(5).unwrap(), SpaceKind::Instance).unwrap();
    let key = ScopedKey {
        resource: ResourceId::new("acme-heist").unwrap(),
        key: LeaseKey::new("courier/route-4").unwrap(),
    };
    let granted = authority.mutate_now(Mutation {
        call: [1; 16],
        key: key.clone(),
        actor: Actor {
            entity: ped,
            space: live,
        },
        op: Op::Acquire {
            holder: Holder::Entity {
                anchor: ped,
                group: vec![ped],
            },
            ttl: Duration::from_secs(60),
            cooldown: Duration::ZERO,
        },
    });
    assert!(matches!(granted, Answer::Granted(_)), "{granted:?}");
    exec.set_lease_recheck(Rc::new(AuthorityRecheck(authority.clone())));

    // The authority loses the lease's partition (revoked, or this node self-fenced) before a Cell crash restores an
    // older copy of the ped into Space 5.
    let p = authority.with(|a, _| a.partition_of(&key));
    authority.with(|a, _| a.on_partition_lost(p));
    assert_eq!(
        run(exec.arrive_recovered(ped, elsewhere)),
        RecoveredArrival::Unavailable
    );
    assert!(
        arrivals(&exec, ped).is_empty(),
        "a handler ran on a copy the authority could not vouch for: {:?}",
        exec.logs()
    );
    // The cell manager re-grants the partition at the next epoch; the authority rebuilds it from the journal and
    // the restored copy is now known to be stale.
    journal.set_holder(p, LeaseEpoch::new(2));
    assert!(authority.grant_partition(p, LeaseEpoch::new(2)));
    assert_eq!(
        run(exec.arrive_recovered(ped, elsewhere)),
        RecoveredArrival::Stale
    );
    assert!(arrivals(&exec, ped).is_empty(), "{:?}", exec.logs());
    assert_eq!(
        run(exec.arrive_recovered(ped, live)),
        RecoveredArrival::Delivered
    );
    assert_eq!(arrivals(&exec, ped).len(), 1);
}
