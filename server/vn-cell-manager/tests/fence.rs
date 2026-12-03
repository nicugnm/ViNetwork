// SPDX-License-Identifier: MIT OR Apache-2.0
//! The P4 fenced-lease authority hosted by the cell manager (contracts §5.3 P4, §5.4; wave 5 H2 NEEDS "host the P4
//! authority" and "remote lease access"), end to end over the in-process bus: the real
//! `vn_services::fence::LeaseAuthority` behind the reference adapters of `common/fence_bridge.rs`, its journal in the
//! ConsensusLog, and the bus clients that sim/service executors, the store and egress use.

mod common;
#[path = "common/fence_bridge.rs"]
mod fence_bridge;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use vn_bus::authz::DenyAll;
use vn_bus::msg::{
    CallId, FenceCheck, FenceVerdict, HolderComponent, LeaseMutate, LeaseOp, LeaseOutcome,
    ScopedLeaseKey,
};
use vn_bus::testing::RecordingSink;
use vn_bus::{AuthzViews, Bus, BusConfig, PeerIdentity, SecurityEventKind, SendMeta, inproc};
use vn_cell_manager::manager::CellManager;
use vn_cell_manager::session::ManualClock;
use vn_cell_manager::{Assignments, CmBus, CmBusConfig, CmError};
use vn_services::fence::{
    Actor, Admission, Answer, AuthorityConfig, GRANTS_PER_INCARNATION, Holder, HolderCheck,
    JournalRecord, LeaseAuthority, Mutation, Op, ScopedKey,
};
use vn_services::fence_host::{AuthorityClient, AuthorityRecheck, admit_fenced, recheck_verdict};
use vn_types::{
    BoundedVec, EntityId, FenceEpoch, FencedLease, LeaseKey, NodeId, ResourceId, Role, RoleSet,
    SpaceId, SpaceKind, SpaceRef,
};

use common::{Engines, WORLD, clock};
use fence_bridge::{BusAuthorityClient, CmFence};

const P: u16 = 16;
const CM: NodeId = NodeId::new(1);
const SIM: NodeId = NodeId::new(20);
const STORE: NodeId = NodeId::new(22);
const OUTSIDER: NodeId = NodeId::new(23);

fn cfg() -> AuthorityConfig {
    AuthorityConfig {
        partitions: P,
        ..AuthorityConfig::default()
    }
}

fn res() -> ResourceId {
    ResourceId::new("acme-heist").unwrap()
}

fn key(k: &str) -> ScopedKey {
    ScopedKey {
        resource: res(),
        key: LeaseKey::new(k).unwrap(),
    }
}

fn e(n: u64) -> EntityId {
    EntityId::new(n).unwrap()
}

fn instance(n: u64) -> SpaceRef {
    SpaceRef::new(SpaceId::new(n).unwrap(), SpaceKind::Instance).unwrap()
}

fn actor(n: u64, space: SpaceRef) -> Actor {
    Actor {
        entity: e(n),
        space,
    }
}

static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A fresh UUIDv7 CallId (P3) with a current timestamp.
fn call() -> [u8; 16] {
    let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut rand = [0u8; 10];
    rand[2..].copy_from_slice(&n.to_be_bytes());
    *CallId::from_parts(ms, rand).as_bytes()
}

fn acquire(k: &ScopedKey, who: Actor, holder: Holder, ttl_s: u64, cooldown_s: u64) -> Mutation {
    Mutation {
        call: call(),
        key: k.clone(),
        actor: who,
        op: Op::Acquire {
            holder,
            ttl: Duration::from_secs(ttl_s),
            cooldown: Duration::from_secs(cooldown_s),
        },
    }
}

fn fenced(k: &ScopedKey, who: Actor, op: Op) -> Mutation {
    Mutation {
        call: call(),
        key: k.clone(),
        actor: who,
        op,
    }
}

fn entity_holder(anchor: u64, group: &[u64]) -> Holder {
    Holder::Entity {
        anchor: e(anchor),
        group: group.iter().map(|n| e(*n)).collect(),
    }
}

fn granted(a: Answer) -> FencedLease {
    match a {
        Answer::Granted(l) => l,
        other => panic!("expected a grant, got {other:?}"),
    }
}

/// A key of `res()` in partition `p` (P = 16).
fn key_in_partition(p: u16, salt: &str) -> ScopedKey {
    let probe = LeaseAuthority::new(cfg());
    (0..10_000)
        .map(|i| key(&format!("{salt}/{i}")))
        .find(|k| probe.partition_of(k).0 == p)
        .unwrap()
}

struct Node {
    bus: Bus,
    sink: Arc<RecordingSink>,
}

fn node(node: NodeId, role: Role, views: AuthzViews) -> Node {
    let sink = Arc::new(RecordingSink::new());
    let id = PeerIdentity::for_roles(WORLD, node, RoleSet::single(role)).unwrap();
    Node {
        bus: Bus::new(id, BusConfig::default(), views, sink.clone()),
        sink,
    }
}

fn open_views() -> AuthzViews {
    AuthzViews {
        leases: Arc::new(DenyAll),
        sessions: Arc::new(DenyAll),
        assignment: Arc::new(DenyAll),
    }
}

/// A cell manager with its bus endpoint and the hosted authority; a sim worker and a services node hosting
/// `acme-heist`, a store (fence checks), and a sim worker that hosts nothing.
struct Fx {
    clock: Arc<ManualClock>,
    cm: Arc<CellManager>,
    cmb: Arc<CmBus>,
    cm_node: Node,
    sim: Node,
    store: Node,
    outsider: Node,
    stop: watch::Sender<bool>,
}

impl Fx {
    async fn start(engines: &Engines, clock: Arc<ManualClock>, install: bool) -> Self {
        Self::start_with(engines, clock, install, |_| {}).await
    }

    /// [`Fx::start`] with the cell manager's bus configuration changed by `tweak`.
    async fn start_with(
        engines: &Engines,
        clock: Arc<ManualClock>,
        install: bool,
        tweak: impl FnOnce(&mut CmBusConfig),
    ) -> Self {
        let cm = Arc::new(engines.open(clock.clone()).await);
        let assignments = Arc::new(Assignments::new());
        assert!(assignments.host(SIM, res()));
        let cm_node = node(
            CM,
            Role::CellManager,
            AuthzViews {
                leases: Arc::new(cm.lease_view()),
                sessions: Arc::new(DenyAll),
                assignment: assignments,
            },
        );
        let sim = node(SIM, Role::CellWorker, open_views());
        let store = node(STORE, Role::Store, open_views());
        let outsider = node(OUTSIDER, Role::CellWorker, open_views());
        for n in [&sim, &store, &outsider] {
            inproc::connect(&cm_node.bus, &n.bus).unwrap();
        }
        let mut bus_cfg = CmBusConfig {
            auto_place: false,
            fence_upkeep: Duration::from_millis(50),
            fence_compact_every: Duration::ZERO,
            ..CmBusConfig::default()
        };
        tweak(&mut bus_cfg);
        let cmb = CmBus::new(cm.clone(), cm_node.bus.clone(), bus_cfg);
        if install {
            cmb.install_fence(Box::new(CmFence::new(cfg())));
        }
        let (stop, stop_rx) = watch::channel(false);
        tokio::spawn(cmb.clone().run(cm_node.bus.take_inbox().unwrap(), stop_rx));
        let fx = Self {
            clock,
            cm,
            cmb,
            cm_node,
            sim,
            store,
            outsider,
            stop,
        };
        if install {
            fx.wait("authority serves every partition", || fx.cmb.fence_ready())
                .await;
        }
        fx
    }

    fn client(&self, n: &Node) -> Arc<BusAuthorityClient> {
        let mut c = BusAuthorityClient::new(n.bus.clone(), CM);
        c.call_deadline = Duration::from_secs(5);
        c.attempt = Duration::from_millis(500);
        c.read_timeout = Duration::from_secs(1);
        Arc::new(c)
    }

    async fn wait(&self, what: &str, f: impl Fn() -> bool) {
        for _ in 0..500 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never: {what}");
    }

    async fn stop(self) {
        let _ = self.stop.send(true);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The whole P4 surface over the bus: acquire, view, admission with every verdict, renew, a holder in another
/// Space, release and cooldown, expiry; the grant is journaled in the ConsensusLog before it is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_over_the_bus_admits_exactly_its_holder_in_its_active_space() {
    let engines = Engines::new();
    let fx = Fx::start(&engines, clock(), true).await;
    let sim = fx.client(&fx.sim);
    let store = fx.client(&fx.store);
    let k = key("vault/7");
    let space = instance(5);

    let lease = granted(
        sim.mutate(acquire(
            &k,
            actor(3, space),
            entity_holder(3, &[3, 4]),
            30,
            60,
        ))
        .await,
    );
    // Epoch = partition lease epoch × 2^21 + 1 (the first grant of this partition incarnation).
    let p = LeaseAuthority::new(cfg()).partition_of(&k).0;
    let (pe, journal) = fx.cm.fence_journal(p).unwrap();
    assert_eq!(
        lease.epoch.get(),
        u64::from(pe.get()) * GRANTS_PER_INCARNATION + 1
    );
    assert_eq!(journal.len(), 1, "the grant is in the ConsensusLog");

    let view = sim.view(k.clone()).await.unwrap().unwrap();
    assert_eq!(
        (view.lease.clone(), view.active_space),
        (lease.clone(), space)
    );
    assert_eq!(view.holder, entity_holder(3, &[3, 4]));

    // Admission as the receiving host (store) asks it, every verdict.
    let check = |l: FencedLease, a: Actor| {
        let store = store.clone();
        async move { store.admit(l, a).await }
    };
    assert_eq!(
        check(lease.clone(), actor(3, space)).await,
        Admission::Admitted
    );
    assert_eq!(
        check(lease.clone(), actor(4, space)).await,
        Admission::Admitted
    );
    assert_eq!(
        check(lease.clone(), actor(3, instance(6))).await,
        Admission::WrongSpace
    );
    assert_eq!(
        check(lease.clone(), actor(9, space)).await,
        Admission::NotMember
    );
    let mut forged = lease.clone();
    forged.epoch = FenceEpoch::new(lease.epoch.get() + 1);
    assert_eq!(check(forged, actor(3, space)).await, Admission::Stale);
    assert!(admit_fenced(&*store, lease.clone(), e(4), space).await);
    assert!(!admit_fenced(&*store, lease.clone(), e(4), SpaceRef::BASE).await);

    // Another acquirer is denied while it is held; the holder renews.
    assert!(matches!(
        sim.mutate(acquire(&k, actor(8, space), entity_holder(8, &[8]), 30, 0))
            .await,
        Answer::Denied { .. }
    ));
    assert_eq!(
        sim.mutate(fenced(
            &k,
            actor(3, space),
            Op::Renew { epoch: lease.epoch }
        ))
        .await,
        Answer::Renewed
    );
    // The other half of a split holder can neither renew nor release.
    assert_eq!(
        sim.mutate(fenced(
            &k,
            actor(4, instance(6)),
            Op::Release { epoch: lease.epoch }
        ))
        .await,
        Answer::Stale
    );
    // Release, then the 60 s cooldown.
    assert_eq!(
        sim.mutate(fenced(
            &k,
            actor(3, space),
            Op::Release { epoch: lease.epoch }
        ))
        .await,
        Answer::Released
    );
    assert_eq!(
        check(lease.clone(), actor(3, space)).await,
        Admission::Stale
    );
    assert!(sim.view(k.clone()).await.unwrap().is_none());
    assert!(matches!(
        sim.mutate(acquire(&k, actor(3, space), entity_holder(3, &[3]), 30, 0))
            .await,
        Answer::Denied { retry_after } if retry_after > Duration::from_secs(50)
    ));

    // Expiry on the cell manager's clock: a 5 s lease is stale after 6 s.
    let k2 = key("door/1");
    let l2 = granted(
        sim.mutate(acquire(&k2, actor(3, space), entity_holder(3, &[3]), 5, 0))
            .await,
    );
    fx.clock.advance(Duration::from_secs(6));
    // W6code-12: never admitted after the deadline; reported ended (`Stale`) once the expiry is journaled, which the
    // first check (or the upkeep pass) starts: `Unavailable` until then.
    let mut verdict = check(l2.clone(), actor(3, space)).await;
    for _ in 0..200 {
        if verdict == Admission::Stale {
            break;
        }
        assert_eq!(verdict, Admission::Unavailable);
        tokio::time::sleep(Duration::from_millis(10)).await;
        verdict = check(l2.clone(), actor(3, space)).await;
    }
    assert_eq!(verdict, Admission::Stale);
    assert!(
        fx.cmb
            .stats()
            .fence_appends
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 3
    );
    fx.stop().await;
}

/// A retry of a mutation (the same CallId, e.g. after its answer was lost) gets the same answer, never a second
/// grant (P3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retried_acquire_gets_the_same_lease_back() {
    let engines = Engines::new();
    let fx = Fx::start(&engines, clock(), true).await;
    let sim = fx.client(&fx.sim);
    let m = acquire(
        &key("crate/1"),
        actor(3, SpaceRef::BASE),
        entity_holder(3, &[3]),
        30,
        0,
    );
    let first = granted(sim.mutate(m.clone()).await);
    let again = granted(sim.mutate(m).await);
    assert_eq!(first, again);
    let (_, journal) = fx
        .cm
        .fence_journal(LeaseAuthority::new(cfg()).partition_of(&key("crate/1")).0)
        .unwrap();
    assert_eq!(journal.len(), 1, "one grant journaled");
    fx.stop().await;
}

/// A cell-manager crash keeps every journaled lease (§5.4: grants are in the ConsensusLog) and the restarted
/// authority mints epochs above every epoch of the previous process, also for keys that never had a grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_cell_manager_keeps_journaled_leases_and_mints_higher_epochs() {
    let engines = Engines::new();
    let clock = clock();
    let fx = Fx::start(&engines, clock.clone(), true).await;
    let sim = fx.client(&fx.sim);
    let k = key("vault/7");
    let lease = granted(
        sim.mutate(acquire(
            &k,
            actor(3, SpaceRef::BASE),
            entity_holder(3, &[3]),
            600,
            0,
        ))
        .await,
    );
    fx.stop().await;

    let crashed = engines.crash();
    let fx = Fx::start(&crashed, clock, true).await;
    let sim = fx.client(&fx.sim);
    let store = fx.client(&fx.store);
    let view = sim.view(k.clone()).await.unwrap().unwrap();
    assert_eq!(view.lease, lease, "the journaled lease survives");
    assert_eq!(
        store.admit(lease.clone(), actor(3, SpaceRef::BASE)).await,
        Admission::Admitted
    );
    // A key in the same partition: its first grant after the restart is above the old lease's epoch.
    let p = LeaseAuthority::new(cfg()).partition_of(&k).0;
    let k2 = key_in_partition(p, "same-partition");
    let l2 = granted(
        sim.mutate(acquire(
            &k2,
            actor(5, SpaceRef::BASE),
            entity_holder(5, &[5]),
            60,
            0,
        ))
        .await,
    );
    assert!(l2.epoch > lease.epoch, "{l2:?} vs {lease:?}");
    fx.stop().await;
}

/// The journal is a conditional append (H2 NEEDS: "append only if the partition lease epoch still matches"): an
/// authority whose partition was re-granted behind its back cannot commit, answers `Unavailable`, and the cell
/// manager re-grants the partition, rebuilt from its journal, at a higher epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_append_under_a_superseded_partition_epoch_is_refused_and_the_partition_comes_back() {
    let engines = Engines::new();
    let fx = Fx::start(&engines, clock(), true).await;
    let sim = fx.client(&fx.sim);
    let k = key_in_partition(3, "door");
    let old = granted(
        sim.mutate(acquire(
            &k,
            actor(3, SpaceRef::BASE),
            entity_holder(3, &[3]),
            600,
            0,
        ))
        .await,
    );
    // Direct log level: a write at the old partition epoch after a re-grant is refused.
    let (e0, _) = fx.cm.fence_journal(3).unwrap();
    let e1 = fx.cm.fence_grant(P, 3).await.unwrap();
    assert!(e1 > e0);
    assert!(matches!(
        fx.cm.fence_append(3, e0, vec![1, 2, 3]).await,
        Err(CmError::Refused(
            vn_cell_manager::state::Refusal::EpochMismatch
        ))
    ));
    // Through the authority: its next write in partition 3 is refused; the call is answered Unavailable.
    let k2 = key_in_partition(3, "window");
    assert_eq!(
        sim.mutate(acquire(
            &k2,
            actor(5, SpaceRef::BASE),
            entity_holder(5, &[5]),
            60,
            0
        ))
        .await,
        Answer::Unavailable
    );
    // Upkeep re-grants partition 3 from its journal: the old lease is still there, new grants mint higher.
    fx.wait("partition 3 re-granted", || {
        fx.cm.fence_journal(3).is_some_and(|(e, _)| e > e1) && fx.cmb.fence_ready()
    })
    .await;
    assert_eq!(sim.view(k.clone()).await.unwrap().unwrap().lease, old);
    let l2 = granted(
        sim.mutate(acquire(
            &k2,
            actor(5, SpaceRef::BASE),
            entity_holder(5, &[5]),
            60,
            0,
        ))
        .await,
    );
    assert!(l2.epoch > old.epoch);
    fx.stop().await;
}

/// TD5 at the cell manager: lease calls name a resource's namespace and only a host of that resource may use
/// it; a cell worker may not ask fence admissions (it receives no fenced operation). Refusals are security
/// events at the cell manager and `Unavailable` (fail closed) at the caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lease_calls_are_bound_to_the_resources_the_sender_hosts() {
    let engines = Engines::new();
    let fx = Fx::start(&engines, clock(), true).await;
    let outsider = {
        let mut c = BusAuthorityClient::new(fx.outsider.bus.clone(), CM);
        c.call_deadline = Duration::from_secs(1);
        c.attempt = Duration::from_millis(300);
        c.read_timeout = Duration::from_millis(500);
        Arc::new(c)
    };
    let k = key("vault/7");
    assert_eq!(
        outsider
            .mutate(acquire(
                &k,
                actor(3, SpaceRef::BASE),
                entity_holder(3, &[3]),
                30,
                0
            ))
            .await,
        Answer::Unavailable
    );
    assert_eq!(outsider.view(k.clone()).await, Err(Answer::Unavailable));
    fx.wait("assignment denials recorded", || {
        fx.cm_node.sink.count(SecurityEventKind::AssignmentDenied) >= 2
    })
    .await;
    // The legitimate host can take the key: the outsider's attempts changed nothing.
    let sim = fx.client(&fx.sim);
    let lease = granted(
        sim.mutate(acquire(
            &k,
            actor(3, SpaceRef::BASE),
            entity_holder(3, &[3]),
            30,
            0,
        ))
        .await,
    );
    // A cell worker asking a fence admission is refused by role (sender side already).
    let link = fx.sim.bus.link_to(CM).unwrap();
    let r = link
        .request(
            &FenceCheck {
                lease,
                actor: e(3),
                space: SpaceRef::BASE,
            },
            SendMeta::default(),
            Duration::from_secs(1),
        )
        .await;
    assert!(r.is_err(), "{r:?}");
    fx.stop().await;
}

/// Without an authority (not installed yet, or its process not ready) every request fails closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_authority_every_lease_request_is_unavailable() {
    let engines = Engines::new();
    let fx = Fx::start(&engines, clock(), false).await;
    let sim = fx.client(&fx.sim);
    let store = fx.client(&fx.store);
    let k = key("vault/7");
    assert_eq!(
        sim.mutate(acquire(
            &k,
            actor(3, SpaceRef::BASE),
            entity_holder(3, &[3]),
            30,
            0
        ))
        .await,
        Answer::Unavailable
    );
    assert_eq!(sim.view(k.clone()).await, Err(Answer::Unavailable));
    let lease = FencedLease {
        resource: res(),
        key: k.key.clone(),
        epoch: FenceEpoch::new(1),
    };
    assert_eq!(
        store.admit(lease, actor(3, SpaceRef::BASE)).await,
        Admission::Unavailable
    );
    assert_eq!(
        sim.holder_check(e(3), SpaceRef::BASE).await,
        HolderCheck::Unavailable
    );
    assert_eq!(
        format!(
            "{:?}",
            recheck_verdict(&sim.holder_check(e(3), SpaceRef::BASE).await)
        ),
        "Unavailable",
        "a recovered copy keeps recovering"
    );
    let _recheck = AuthorityRecheck(sim.clone() as Arc<dyn AuthorityClient>);
    fx.stop().await;
}

/// The placer's hook: the active Space moves only with the whole holder component; a recovered copy of the
/// anchor in the old Space is stale, in the new one live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_active_space_moves_only_with_the_whole_holder_component() {
    let engines = Engines::new();
    let fx = Fx::start(&engines, clock(), true).await;
    let sim = fx.client(&fx.sim);
    let store = fx.client(&fx.store);
    let k = key("car/42");
    let lease = granted(
        sim.mutate(acquire(
            &k,
            actor(3, SpaceRef::BASE),
            entity_holder(3, &[3, 4]),
            60,
            0,
        ))
        .await,
    );
    let to = instance(9);
    fx.cmb.placer_moved(&[e(3)], to); // part of the component only: nothing moves
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        store.admit(lease.clone(), actor(3, SpaceRef::BASE)).await,
        Admission::Admitted
    );
    fx.cmb.placer_moved(&[e(3), e(4)], to);
    fx.wait("move journaled", || {
        fx.cm
            .fence_journal(LeaseAuthority::new(cfg()).partition_of(&k).0)
            .is_some_and(|(_, j)| j.len() == 2)
    })
    .await;
    assert_eq!(
        store.admit(lease.clone(), actor(4, to)).await,
        Admission::Admitted
    );
    assert_eq!(
        store.admit(lease.clone(), actor(3, SpaceRef::BASE)).await,
        Admission::WrongSpace
    );
    assert!(matches!(
        sim.holder_check(e(3), SpaceRef::BASE).await,
        HolderCheck::Stale(_)
    ));
    assert!(matches!(
        sim.holder_check(e(3), to).await,
        HolderCheck::Live(_)
    ));
    assert_eq!(
        sim.holder_check(e(4), SpaceRef::BASE).await,
        HolderCheck::NoLease
    );
    fx.stop().await;
}

/// Compaction keeps the journal bounded and the state the same: 400 acquire/release cycles of one key leave a
/// short journal, and a restarted cell manager serves exactly the last lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_compaction_bounds_the_journal_and_keeps_the_state() {
    let engines = Engines::new();
    let clock = clock();
    let fx = Fx::start(&engines, clock.clone(), true).await;
    let sim = fx.client(&fx.sim);
    let k = key("crate/9");
    let p = LeaseAuthority::new(cfg()).partition_of(&k).0;
    let mut last = None;
    for i in 0..200u64 {
        let l = granted(
            sim.mutate(acquire(
                &k,
                actor(3, SpaceRef::BASE),
                entity_holder(3, &[3]),
                600,
                0,
            ))
            .await,
        );
        if i < 199 {
            assert_eq!(
                sim.mutate(fenced(
                    &k,
                    actor(3, SpaceRef::BASE),
                    Op::Release { epoch: l.epoch }
                ))
                .await,
                Answer::Released
            );
        }
        last = Some(l);
    }
    let last = last.unwrap();
    fx.wait("compacted", || {
        fx.cmb
            .stats()
            .fence_compactions
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    let left = fx.cm.fence_journal(p).unwrap().1.len();
    assert!(left < 399, "399 records written, {left} kept");
    fx.stop().await;
    let fx = Fx::start(&engines.crash(), clock, true).await;
    let sim = fx.client(&fx.sim);
    assert_eq!(sim.view(k.clone()).await.unwrap().unwrap().lease, last);
    fx.stop().await;
}

/// A backup restored into a fresh cell manager keeps live leases, and every epoch minted after the restore exceeds
/// every epoch minted before it (the restore floor lies above every authority partition epoch, ADR-0008 §D6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_backup_keeps_leases_and_mints_above_every_earlier_epoch() {
    let engines = Engines::new();
    let clock = clock();
    let fx = Fx::start(&engines, clock.clone(), true).await;
    let sim = fx.client(&fx.sim);
    let k = key("vault/7");
    let lease = granted(
        sim.mutate(acquire(
            &k,
            actor(3, SpaceRef::BASE),
            entity_holder(3, &[3]),
            3600,
            0,
        ))
        .await,
    );
    let image = fx.cm.backup_image().unwrap();
    fx.stop().await;

    let fresh = Engines::new();
    {
        let cm = fresh.open(clock.clone()).await;
        let report = cm
            .restore_image(&image.state, image.marks.floors_above(), image.tick)
            .await
            .unwrap();
        assert_eq!(report.fence_records, 1);
        cm.shutdown().await.unwrap();
    }
    let fx = Fx::start(&fresh, clock, true).await;
    let sim = fx.client(&fx.sim);
    assert_eq!(sim.view(k.clone()).await.unwrap().unwrap().lease, lease);
    let k2 = key_in_partition(LeaseAuthority::new(cfg()).partition_of(&k).0, "after");
    let l2 = granted(
        sim.mutate(acquire(
            &k2,
            actor(5, SpaceRef::BASE),
            entity_holder(5, &[5]),
            60,
            0,
        ))
        .await,
    );
    assert!(l2.epoch > lease.epoch);
    fx.stop().await;
}

/// The raw wire: a `LeaseMutate` whose holder has 64 members is carried and refused by the authority (not the bus),
/// and the answer names the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wire_answer_names_the_call() {
    let engines = Engines::new();
    let fx = Fx::start(&engines, clock(), true).await;
    let link = fx.sim.bus.link_to(CM).unwrap();
    let id = CallId::new(call()).unwrap();
    let members: Vec<EntityId> = (1..=64).map(e).collect();
    let m = LeaseMutate {
        call: id,
        key: ScopedLeaseKey {
            resource: res(),
            key: LeaseKey::new("big").unwrap(),
        },
        actor: e(100), // not a member
        space: SpaceRef::BASE,
        op: LeaseOp::Acquire {
            holder: HolderComponent::Scene {
                members: BoundedVec::new(members).unwrap(),
            },
            ttl_ms: 10_000,
            cooldown_ms: 0,
        },
    };
    let a = link
        .request(&m, SendMeta::default(), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!((a.call, a.outcome), (id, LeaseOutcome::Refused));
    let check = FenceCheck {
        lease: FencedLease {
            resource: res(),
            key: LeaseKey::new("big").unwrap(),
            epoch: FenceEpoch::new(1),
        },
        actor: e(1),
        space: SpaceRef::BASE,
    };
    let v = fx
        .store
        .bus
        .link_to(CM)
        .unwrap()
        .request(&check, SendMeta::default(), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(v.verdict, FenceVerdict::Stale);
    fx.stop().await;
}

/// The fenced-lease journal records of partition `p` that decode.
fn journal_records(fx: &Fx, p: u16) -> Vec<JournalRecord> {
    fx.cm
        .fence_journal(p)
        .map(|(_, r)| {
            r.into_iter()
                .filter_map(|(_, b)| JournalRecord::decode_from(&b).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Polls `check` (every 10 ms, at most `limit`) until it answers `want`; panics with the last answer otherwise.
async fn until_verdict<F, Fut>(limit: Duration, want: Admission, check: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Admission>,
{
    let start = std::time::Instant::now();
    loop {
        let got = check().await;
        if got == want {
            return;
        }
        assert!(
            got == Admission::Unavailable && start.elapsed() < limit,
            "wanted {want:?}, got {got:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// W6code-12 regression (b), end to end: a lease left to expire is journaled as expired in the ConsensusLog and does
/// not come back after a cell-manager restart. Before the fix an expiry changed the authority's memory only, so the
/// restarted authority replayed the grant with a full new TTL: the holder was admitted again after it had been
/// refused as stale, its view came back, and another acquirer was denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_lease_does_not_come_back_after_a_cell_manager_restart() {
    let engines = Engines::new();
    let clock = clock();
    let fx = Fx::start(&engines, clock.clone(), true).await;
    let sim = fx.client(&fx.sim);
    let store = fx.client(&fx.store);
    let k = key("door/3");
    let p = LeaseAuthority::new(cfg()).partition_of(&k).0;
    let lease = granted(
        sim.mutate(acquire(
            &k,
            actor(3, SpaceRef::BASE),
            entity_holder(3, &[3]),
            5,
            0,
        ))
        .await,
    );
    clock.advance(Duration::from_secs(6));
    until_verdict(Duration::from_secs(5), Admission::Stale, || {
        store.admit(lease.clone(), actor(3, SpaceRef::BASE))
    })
    .await;
    fx.stop().await;

    let fx = Fx::start(&engines.crash(), clock, true).await;
    let sim = fx.client(&fx.sim);
    let store = fx.client(&fx.store);
    assert_eq!(
        store.admit(lease.clone(), actor(3, SpaceRef::BASE)).await,
        Admission::Stale,
        "the expired lease came back after the restart"
    );
    assert!(sim.view(k.clone()).await.unwrap().is_none());
    assert!(
        journal_records(&fx, p)
            .iter()
            .any(|r| matches!(r, JournalRecord::Expired { epoch, .. } if *epoch == lease.epoch)),
        "the expiry is in the ConsensusLog"
    );
    let l2 = granted(
        sim.mutate(acquire(
            &k,
            actor(8, SpaceRef::BASE),
            entity_holder(8, &[8]),
            30,
            0,
        ))
        .await,
    );
    assert!(l2.epoch > lease.epoch);
    fx.stop().await;
}

/// W6code-12 regression (a), end to end: keys acquired and left to expire leave the ConsensusLog. Before the fix
/// compaction dropped a key only after a release, so each such key kept its grant record for ever (at 16,384 records
/// a partition refuses every append, which the authority took as a lost partition).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_left_to_expire_are_compacted_out_of_the_journal() {
    let engines = Engines::new();
    let clock = clock();
    let fx = Fx::start(&engines, clock.clone(), true).await;
    let sim = fx.client(&fx.sim);
    let p = 5u16;
    let probe = LeaseAuthority::new(cfg());
    let keys: Vec<ScopedKey> = (0..20_000)
        .map(|i| key(&format!("crate/{i}")))
        .filter(|k| probe.partition_of(k).0 == p)
        .take(300)
        .collect();
    assert_eq!(keys.len(), 300);
    for (i, k) in keys.iter().enumerate() {
        let n = 1_000 + u64::try_from(i).unwrap();
        granted(
            sim.mutate(acquire(
                k,
                actor(n, SpaceRef::BASE),
                entity_holder(n, &[n]),
                1,
                0,
            ))
            .await,
        );
    }
    // A live lease in the same partition stays.
    let live_key = key_in_partition(p, "live");
    let live = granted(
        sim.mutate(acquire(
            &live_key,
            actor(7, SpaceRef::BASE),
            entity_holder(7, &[7]),
            600,
            0,
        ))
        .await,
    );
    assert!(fx.cm.fence_journal(p).unwrap().1.len() >= 301);
    clock.advance(Duration::from_secs(2));
    let start = std::time::Instant::now();
    loop {
        let left = journal_records(&fx, p);
        if left.len() == 1 {
            assert!(
                matches!(&left[0], JournalRecord::Granted { key, epoch, .. } if *key == live_key && *epoch == live.epoch),
                "{left:?}"
            );
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{} records left; expected only the live grant",
            left.len()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    fx.stop().await;
    // The compacted journal rebuilds the same state after a restart.
    let fx = Fx::start(&engines.crash(), clock, true).await;
    let store = fx.client(&fx.store);
    assert_eq!(
        store.admit(live.clone(), actor(7, SpaceRef::BASE)).await,
        Admission::Admitted
    );
    let sim = fx.client(&fx.sim);
    granted(
        sim.mutate(acquire(
            &keys[0],
            actor(9, SpaceRef::BASE),
            entity_holder(9, &[9]),
            30,
            0,
        ))
        .await,
    );
    fx.stop().await;
}

/// W6code-12 (a): a full partition journal is not a lost partition. With periodic compaction off, keys of one
/// partition are acquired (64-member holders, ≈600 B per grant) and left to expire, batch after batch, until the
/// partition's journal reaches its byte cap; the append that hits the cap compacts the partition (the expired keys)
/// and is retried under the same partition epoch, so every acquire is granted and the partition keeps its epoch.
/// Before the fix the refused append dropped the partition: the caller got `Unavailable`, and the re-granted
/// partition refused the next append the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_partition_journal_is_compacted_and_the_append_retried() {
    use vn_cell_manager::state::MAX_FENCE_PARTITION_BYTES;
    let engines = Engines::new();
    let clock = clock();
    let fx = Fx::start_with(&engines, clock.clone(), true, |c| {
        c.fence_compact_every = Duration::from_secs(3600);
    })
    .await;
    let sim = fx.client(&fx.sim);
    let p = 9u16;
    let probe = LeaseAuthority::new(cfg());
    let mut keys = (0u64..)
        .map(|i| key(&format!("big/{i}")))
        .filter(|k| probe.partition_of(k).0 == p);
    let members: Vec<u64> = (1..=64).collect();
    let bytes = |fx: &Fx| {
        fx.cm
            .read(|s| s.fence_partition(p).map(|fp| fp.bytes()))
            .unwrap()
    };
    let epoch0 = fx.cm.fence_journal(p).unwrap().0;
    let (mut acquired, mut peak) = (0usize, 0usize);
    // Batches of 400 (below the per-resource quota), each left to expire before the next: about 250 KB per batch,
    // so the fifth batch crosses the 1 MiB cap.
    for _batch in 0..6 {
        for _ in 0..400 {
            let k = keys.next().unwrap();
            let a = sim
                .mutate(acquire(
                    &k,
                    actor(1, SpaceRef::BASE),
                    entity_holder(1, &members),
                    1,
                    0,
                ))
                .await;
            assert!(
                matches!(a, Answer::Granted(_)),
                "acquire #{acquired} at {} journal bytes: {a:?}",
                bytes(&fx)
            );
            acquired += 1;
            peak = peak.max(bytes(&fx));
        }
        clock.advance(Duration::from_secs(2));
        let start = std::time::Instant::now();
        while journal_records(&fx, p)
            .iter()
            .filter(|r| matches!(r, JournalRecord::Expired { .. }))
            .count()
            < journal_records(&fx, p)
                .iter()
                .filter(|r| matches!(r, JournalRecord::Granted { .. }))
                .count()
        {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "expiries not journaled"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    assert!(
        peak + 2 * 1024 > MAX_FENCE_PARTITION_BYTES,
        "the journal never came near its cap: peak {peak}"
    );
    assert!(
        bytes(&fx) < peak,
        "the full journal was compacted: {} now, peak {peak}",
        bytes(&fx)
    );
    assert_eq!(
        fx.cm.fence_journal(p).unwrap().0,
        epoch0,
        "the partition was never dropped and re-granted"
    );
    assert_eq!(
        fx.cmb
            .stats()
            .fence_appends_refused
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    fx.stop().await;
}
