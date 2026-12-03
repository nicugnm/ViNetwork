// SPDX-License-Identifier: MIT OR Apache-2.0
//! Keyed-service host: registration, routing by the partition map, partition leases from the cell manager,
//! one turn per key, at-least-once dedupe, deadlines, self-fence and I1 containment.

use std::sync::Arc;
use std::time::{Duration, Instant};

use vn_services::{
    Assignment, CallId, CallerContext, CallerKind, Callers, ECHO_SERVICE, EchoService, HostConfig,
    LeaseError, MapUpdate, MethodSpec, PartitionId, PartitionLease, PartitionMap, RegistryError,
    Route, ServiceCall, ServiceError, ServiceHost, ServiceName, ServiceRegistry, ServiceSpec,
    Submitted, partition_of,
};
use vn_types::{LeaseEpoch, NodeId, Role};

const NODE: NodeId = NodeId::new(5);
const P: u16 = 8;

fn echo() -> ServiceName {
    ServiceName::new(ECHO_SERVICE).unwrap()
}

fn caller(kind: CallerKind) -> CallerContext {
    CallerContext {
        kind,
        node: NodeId::new(77),
        resource: Some("tests".into()),
        player: None,
        session: None,
        entity: None,
        space: None,
    }
}

fn host() -> ServiceHost {
    let mut reg = ServiceRegistry::new();
    reg.register(Arc::new(EchoService::with_fault_method(P).unwrap()))
        .unwrap();
    ServiceHost::new(HostConfig::new(NODE), reg)
}

fn grant_all(h: &mut ServiceHost, epoch: u32, now: Instant) {
    for p in 0..P {
        h.on_grant(
            &PartitionLease {
                service: echo(),
                partition: PartitionId(p),
                holder: NODE,
                lease_epoch: LeaseEpoch::new(epoch),
            },
            Role::CellManager,
            now,
        )
        .unwrap();
    }
}

fn id(n: u8) -> CallId {
    CallId::v7(1_800_000_000_000, [n; 10])
}

fn call(n: u8, method: &str, key: &[u8], args: &[u8], epoch: u32, now: Instant) -> ServiceCall {
    ServiceCall {
        call_id: id(n),
        service: echo(),
        method: method.into(),
        key: key.to_vec(),
        args: args.to_vec(),
        caller: caller(CallerKind::Sim),
        partition: partition_of(&echo(), key, P),
        lease_epoch: LeaseEpoch::new(epoch),
        deadline: now + Duration::from_secs(20),
        fence: None,
        receipt: None,
        attempt: 0,
        idem: None,
    }
}

#[test]
fn registration_rules() {
    let mut reg = ServiceRegistry::new();
    assert!(reg.register(Arc::new(EchoService::new().unwrap())).is_ok());
    assert_eq!(
        reg.register(Arc::new(EchoService::new().unwrap())),
        Err(RegistryError::Duplicate)
    );
    struct Bad(ServiceSpec);
    impl vn_services::ServiceFactory for Bad {
        fn spec(&self) -> &ServiceSpec {
            &self.0
        }
        fn activate(&self, _: &[u8]) -> Box<dyn vn_services::Activation> {
            unreachable!()
        }
    }
    let name = ServiceName::new("acme/x").unwrap();
    let m = |n: &str, callers: Callers| MethodSpec {
        name: n.into(),
        callers,
        mutating: false,
    };
    let all = Callers::of(&[CallerKind::Sim]);
    assert_eq!(
        reg.register(Arc::new(Bad(ServiceSpec::new(name.clone(), vec![])))),
        Err(RegistryError::Methods)
    );
    assert_eq!(
        reg.register(Arc::new(Bad(ServiceSpec::new(
            name.clone(),
            vec![m("a", all), m("a", all)]
        )))),
        Err(RegistryError::Methods)
    );
    assert_eq!(
        reg.register(Arc::new(Bad(ServiceSpec::new(
            name.clone(),
            vec![m("a", Callers::default())]
        )))),
        Err(RegistryError::Methods)
    );
    let mut zero = ServiceSpec::new(name.clone(), vec![m("a", all)]);
    zero.partitions = 0;
    assert_eq!(
        reg.register(Arc::new(Bad(zero))),
        Err(RegistryError::NoPartitions)
    );
    let mut big = ServiceSpec::new(name, vec![m("a", all)]);
    big.max_args = 10 * 1024 * 1024;
    assert_eq!(reg.register(Arc::new(Bad(big))), Err(RegistryError::Limits));
    assert_eq!(reg.names(), vec![echo()]);
}

#[test]
fn routing_by_the_partition_map_reaches_the_holder() {
    let t = Instant::now();
    let mut map = PartitionMap::new();
    let other = NodeId::new(6);
    let assign = (0..P)
        .map(|p| {
            let holder = if p % 2 == 0 { NODE } else { other };
            (
                echo(),
                PartitionId(p),
                Assignment {
                    holder,
                    lease_epoch: LeaseEpoch::new(1),
                },
            )
        })
        .collect();
    map.apply(&MapUpdate {
        version: 1,
        services: vec![(echo(), P)],
        assign,
        release: vec![],
    })
    .unwrap();
    let mut h = host();
    // This node holds the even partitions.
    for p in (0..P).step_by(2) {
        h.on_grant(
            &PartitionLease {
                service: echo(),
                partition: PartitionId(p),
                holder: NODE,
                lease_epoch: LeaseEpoch::new(1),
            },
            Role::CellManager,
            t,
        )
        .unwrap();
    }
    let mut local = 0;
    let mut remote = 0;
    for k in 0..64u8 {
        let key = [k];
        match map.route(NODE, &echo(), &key) {
            Route::Local {
                partition,
                lease_epoch,
            } => {
                local += 1;
                let mut c = call(k, "echo", &key, b"hi", 1, t);
                c.partition = partition;
                c.lease_epoch = lease_epoch;
                assert_eq!(h.submit(c, t), Submitted::Queued);
            }
            Route::Remote {
                node, partition, ..
            } => {
                remote += 1;
                assert_eq!(node, other);
                // Sent here by mistake: refused with NotHolder (retryable after a map refresh).
                let mut c = call(k, "echo", &key, b"hi", 1, t);
                c.partition = partition;
                assert_eq!(
                    h.submit(c, t),
                    Submitted::Done(Err(ServiceError::NotHolder { partition }))
                );
            }
            r => panic!("{r:?}"),
        }
    }
    assert!(local > 16 && remote > 16, "{local} {remote}");
    assert_eq!(h.run(t, 1000), local);
    let done = h.take_completions();
    assert_eq!(done.len(), local);
    assert!(done.iter().all(|c| c.result == Ok(b"hi".to_vec())));
}

#[test]
fn one_activation_per_key_and_ordered_turns() {
    let t = Instant::now();
    let mut h = host();
    grant_all(&mut h, 1, t);
    for n in 0..5u8 {
        assert_eq!(
            h.submit(call(n, "count", b"player:1", b"", 1, t), t),
            Submitted::Queued
        );
    }
    for n in 5..8u8 {
        assert_eq!(
            h.submit(call(n, "count", b"player:2", b"", 1, t), t),
            Submitted::Queued
        );
    }
    assert_eq!(h.activations(), 2);
    assert_eq!(h.run(t, 100), 8);
    let done = h.take_completions();
    let counts = |range: std::ops::Range<u8>| -> Vec<u64> {
        range
            .map(|n| {
                let c = done.iter().find(|c| c.call_id == id(n)).unwrap();
                u64::from_le_bytes(c.result.clone().unwrap().try_into().unwrap())
            })
            .collect()
    };
    // Per key: strictly sequential, in arrival order.
    assert_eq!(counts(0..5), vec![1, 2, 3, 4, 5]);
    assert_eq!(counts(5..8), vec![1, 2, 3]);
    // Round-robin between keys: the first two turns serve both keys.
    assert_eq!(done[0].call_id, id(0));
    assert_eq!(done[1].call_id, id(5));
}

#[test]
fn at_least_once_retries_are_deduplicated() {
    let t = Instant::now();
    let mut h = host();
    grant_all(&mut h, 1, t);
    let c = call(1, "count", b"k", b"", 1, t);
    assert_eq!(h.submit(c.clone(), t), Submitted::Queued);
    assert_eq!(
        h.submit(c.clone(), t),
        Submitted::InFlight,
        "retry while queued attaches"
    );
    assert_eq!(h.run(t, 10), 1);
    let first = h.take_completions();
    assert_eq!(first.len(), 1);
    // Retry after completion: the cached result, no second turn (P3).
    assert_eq!(h.submit(c, t), Submitted::Done(first[0].result.clone()));
    assert_eq!(h.run(t, 10), 0);
    assert_eq!(h.stats().turns, 1);
    assert_eq!(h.stats().dedupe_hits, 2);
}

/// P3 "never twice" (wave 4b, tightened by the runtime-architect ruling of wave 5): a full dedupe table refuses new
/// calls instead of evicting a remembered result (before wave 5 the oldest result was evicted, so a retry of it
/// could only be refused by the watermark); results leave only by their TTL, which raises the watermark, and a call
/// behind it is refused; a retry (attempt ≥1) of a CallId the host does not know is refused, never run.
#[test]
fn a_full_table_refuses_new_calls_and_unknown_retries_are_never_run() {
    let t = Instant::now();
    let mut cfg = HostConfig::new(NODE);
    cfg.dedupe_capacity = 3;
    cfg.dedupe_ttl = Duration::from_secs(600);
    let mut reg = ServiceRegistry::new();
    reg.register(Arc::new(EchoService::with_fault_method(P).unwrap()))
        .unwrap();
    let mut h = ServiceHost::new(cfg, reg);
    grant_all(&mut h, 1, t);
    let at = |n: u8, key: &[u8]| {
        let mut c = call(n, "count", key, b"", 1, t);
        c.call_id = CallId::v7(1_800_000_000_000 + u64::from(n), [n; 10]);
        c
    };
    let (a, b, c) = (at(1, b"a"), at(2, b"b"), at(3, b"c"));
    for x in [&a, &b] {
        assert_eq!(h.submit(x.clone(), t), Submitted::Queued);
        assert_eq!(h.run(t, 10), 1);
    }
    assert_eq!(h.take_completions().len(), 2);
    // Two remembered results and one slot for the running call: a third new call is refused (retry later), nothing
    // is evicted.
    assert_eq!(
        h.submit(c.clone(), t),
        Submitted::Done(Err(ServiceError::Overloaded))
    );
    assert_eq!(h.dedupe_state(), (2, 0));
    // Remembered calls still get their cached result.
    assert!(matches!(h.submit(a.clone(), t), Submitted::Done(Ok(_))));
    assert_eq!(h.stats().turns, 2);
    // A retry of a call this host never saw (its first attempt may have run before a restart): refused.
    let mut retry = at(4, b"d");
    retry.attempt = 1;
    assert_eq!(
        h.submit(retry, t),
        Submitted::Done(Err(ServiceError::UnknownRetry))
    );
    // After the TTL the results leave and raise the watermark: a late retry of `a` is refused, not run again.
    let later = t + Duration::from_secs(601);
    h.tick(later);
    assert_eq!(h.dedupe_state(), (0, 1_800_000_000_002));
    let mut late = a;
    late.deadline = later + Duration::from_secs(20);
    assert_eq!(
        h.submit(late, later),
        Submitted::Done(Err(ServiceError::BehindDedupeWatermark))
    );
    assert_eq!(h.run(later, 10), 0);
    assert_eq!(h.stats().turns, 2);
}

#[test]
fn methods_declare_allowed_callers_and_caps_apply() {
    let t = Instant::now();
    let mut h = host();
    grant_all(&mut h, 1, t);
    let mut c = call(1, "count", b"k", b"", 1, t);
    c.caller = caller(CallerKind::Client);
    assert_eq!(
        h.submit(c, t),
        Submitted::Done(Err(ServiceError::CallerNotAllowed))
    );
    let mut c = call(2, "echo", b"k", b"", 1, t);
    c.caller = caller(CallerKind::Client);
    assert_eq!(h.submit(c, t), Submitted::Queued, "echo allows clients");
    assert_eq!(
        h.submit(call(3, "nope", b"k", b"", 1, t), t),
        Submitted::Done(Err(ServiceError::UnknownMethod))
    );
    assert_eq!(
        h.submit(call(4, "echo", b"k", &vec![0u8; 5000], 1, t), t),
        Submitted::Done(Err(ServiceError::TooLarge))
    );
    let mut c = call(5, "echo", b"k", b"", 1, t);
    c.partition = PartitionId((c.partition.0 + 1) % P);
    assert_eq!(
        h.submit(c, t),
        Submitted::Done(Err(ServiceError::WrongPartition))
    );
    let mut c = call(6, "echo", b"k", b"", 1, t);
    c.service = ServiceName::new("acme/none").unwrap();
    assert_eq!(
        h.submit(c, t),
        Submitted::Done(Err(ServiceError::UnknownService))
    );
    // Mailbox bound (64 per key).
    let mut overloaded = 0;
    for n in 10..90u8 {
        if h.submit(call(n, "echo", b"busy", b"", 1, t), t)
            == Submitted::Done(Err(ServiceError::Overloaded))
        {
            overloaded += 1;
        }
    }
    assert_eq!(overloaded, 80 - 64);
}

#[test]
fn leases_epochs_revocation_and_self_fence() {
    let t = Instant::now();
    let mut h = host();
    let lease = |p: u16, e: u32| PartitionLease {
        service: echo(),
        partition: PartitionId(p),
        holder: NODE,
        lease_epoch: LeaseEpoch::new(e),
    };
    // Only the cell manager grants (B11).
    assert_eq!(
        h.on_grant(&lease(0, 1), Role::Services, t),
        Err(LeaseError::WrongIssuer)
    );
    // Outside the service's P.
    assert_eq!(
        h.on_grant(&lease(P, 1), Role::CellManager, t),
        Err(LeaseError::WrongHolder)
    );
    grant_all(&mut h, 3, t);
    // A call routed with an older epoch: refused (B7).
    assert_eq!(
        h.submit(call(1, "echo", b"k", b"", 2, t), t),
        Submitted::Done(Err(ServiceError::StaleLease))
    );
    // Queued calls of a revoked partition are answered NotHolder.
    let c = call(2, "count", b"k", b"", 3, t);
    let part = c.partition;
    assert_eq!(h.submit(c, t), Submitted::Queued);
    h.on_revoke(&echo(), part, LeaseEpoch::new(3), Role::CellManager);
    assert_eq!(h.run(t, 10), 0);
    let done = h.take_completions();
    assert_eq!(
        done[0].result,
        Err(ServiceError::NotHolder { partition: part })
    );
    // Self-fence after 4 s without a heartbeat ack: every lease drops, queued calls answered.
    let c = call(3, "count", b"other-key", b"", 3, t);
    let q = h.submit(c, t);
    assert!(matches!(
        q,
        Submitted::Queued | Submitted::Done(Err(ServiceError::NotHolder { .. }))
    ));
    h.on_heartbeat_ack(t + Duration::from_secs(1));
    h.tick(t + Duration::from_millis(4900));
    assert!(!h.leases().is_empty());
    h.tick(t + Duration::from_secs(5));
    assert!(h.leases().is_empty());
    assert!(h.leases().fenced());
    assert_eq!(
        h.submit(
            call(4, "echo", b"k2", b"", 3, t),
            t + Duration::from_secs(5)
        ),
        Submitted::Done(Err(ServiceError::NotHolder {
            partition: partition_of(&echo(), b"k2", P)
        }))
    );
}

#[test]
fn deadline_passed_means_no_turn_commits() {
    let t = Instant::now();
    let mut h = host();
    grant_all(&mut h, 1, t);
    let mut c = call(1, "count", b"k", b"", 1, t);
    c.deadline = t + Duration::from_millis(100);
    assert_eq!(h.submit(c, t), Submitted::Queued);
    assert_eq!(h.run(t + Duration::from_millis(200), 10), 0);
    let done = h.take_completions();
    assert_eq!(done[0].result, Err(ServiceError::DeadlineExceeded));
    // The counter did not move.
    assert_eq!(
        h.submit(call(2, "count", b"k", b"", 1, t), t),
        Submitted::Queued
    );
    h.run(t, 10);
    assert_eq!(
        h.take_completions()[0].result,
        Ok(1u64.to_le_bytes().to_vec())
    );
}

#[test]
fn a_panicking_turn_is_contained_and_the_activation_restarts() {
    let t = Instant::now();
    let mut h = host();
    grant_all(&mut h, 1, t);
    assert_eq!(
        h.submit(call(1, "count", b"k", b"", 1, t), t),
        Submitted::Queued
    );
    let mut f = call(2, "fault", b"k", b"", 1, t);
    f.caller = caller(CallerKind::Mgmt);
    assert_eq!(h.submit(f.clone(), t), Submitted::Queued);
    assert_eq!(
        h.submit(call(3, "count", b"other", b"", 1, t), t),
        Submitted::Queued
    );
    assert_eq!(h.run(t, 10), 3);
    let done = h.take_completions();
    assert_eq!(
        done.iter().find(|c| c.call_id == id(2)).unwrap().result,
        Err(ServiceError::Faulted)
    );
    assert_eq!(h.stats().faults, 1);
    // Other keys were unaffected.
    assert_eq!(
        done.iter().find(|c| c.call_id == id(3)).unwrap().result,
        Ok(1u64.to_le_bytes().to_vec())
    );
    // The faulted key's activation was discarded: its state restarts (in-memory counter back to 1).
    assert_eq!(
        h.submit(call(4, "count", b"k", b"", 1, t), t),
        Submitted::Queued
    );
    h.run(t, 10);
    assert_eq!(
        h.take_completions()[0].result,
        Ok(1u64.to_le_bytes().to_vec())
    );
    // A faulted call is not cached: its retry (same CallId) runs again (and faults again here).
    assert_eq!(h.submit(f, t), Submitted::Queued);
    // The fault method is mgmt-only.
    let mut g = call(5, "fault", b"k", b"", 1, t);
    g.caller = caller(CallerKind::Sim);
    assert_eq!(
        h.submit(g, t),
        Submitted::Done(Err(ServiceError::CallerNotAllowed))
    );
}
