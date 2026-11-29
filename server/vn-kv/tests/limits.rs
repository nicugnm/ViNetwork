// SPDX-License-Identifier: MIT OR Apache-2.0
//! P9 limits and semantics through the service: sizes, quotas, rates, pending cap, owner switch, disk pressure,
//! CAS, fences (P4), dedupe (P3), durability on ack, corruption detection.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use vn_kv::{
    IfVersion, KvCore, KvError, KvLimits, KvSwitch, NoLeaseAuthority, Outcome, Quota,
    limits::RateSpec,
};
use vn_storage::{Engine, MemEngine, TagKey};
use vn_types::{FenceEpoch, FencedLease, LeaseKey};

#[tokio::test]
async fn key_and_value_sizes() {
    let s = service();
    let a = p("shop");
    let ok = s
        .svc
        .write(&a, set("shop", &[b'k'; 256], &vec![7u8; 16 * 1024], T0))
        .await;
    assert!(matches!(ok, Ok(Outcome::Set { .. })), "{ok:?}");
    for w in [
        set("shop", &[b'k'; 257], b"v", T0),
        set("shop", b"", b"v", T0),
        set("shop", b"k", &vec![0u8; 16 * 1024 + 1], T0),
    ] {
        assert!(matches!(s.svc.write(&a, w).await, Err(KvError::Invalid(_))));
    }
    assert!(matches!(
        s.svc.get(&a, &r("shop"), &[b'k'; 257]).await,
        Err(KvError::Invalid(_))
    ));
    assert!(matches!(
        s.svc.list(&a, &r("shop"), &[b'k'; 257], None, 10).await,
        Err(KvError::Invalid(_))
    ));
}

#[tokio::test]
async fn key_and_byte_quotas() {
    let limits = KvLimits {
        quota_keys: 10,
        quota_bytes: 10 * (64 + 2 + 100),
        ..test_limits()
    };
    let s = service_with(limits, Arc::new(NoLeaseAuthority));
    let a = p("shop");
    for i in 0..10u8 {
        s.svc
            .write(&a, set("shop", &[b'k', i], &[0; 100], T0))
            .await
            .unwrap();
    }
    let u = s.svc.usage(&r("shop"));
    assert_eq!((u.keys, u.bytes), (10, 10 * (64 + 2 + 100)));
    assert_eq!(
        s.svc.write(&a, set("shop", b"kx", b"", T0)).await,
        Err(KvError::QuotaExceeded(Quota::Keys))
    );
    // Overwrite with a larger value: bytes quota.
    assert_eq!(
        s.svc
            .write(&a, set("shop", &[b'k', 0], &[0; 101], T0))
            .await,
        Err(KvError::QuotaExceeded(Quota::Bytes))
    );
    // Shrinking is always allowed; deleting frees a key.
    s.svc
        .write(&a, set("shop", &[b'k', 0], &[0; 10], T0))
        .await
        .unwrap();
    s.svc.write(&a, del("shop", &[b'k', 1], T0)).await.unwrap();
    s.svc.write(&a, set("shop", b"kx", b"", T0)).await.unwrap();
    // Other resources are unaffected by one resource's quota.
    s.svc
        .write(&p("bank"), set("bank", b"k", &[0; 100], T0))
        .await
        .unwrap();
}

#[tokio::test]
async fn world_quota_is_shared() {
    let limits = KvLimits {
        world_bytes: 2 * (64 + 1 + 1000),
        ..test_limits()
    };
    let s = service_with(limits, Arc::new(NoLeaseAuthority));
    s.svc
        .write(&p("a"), set("a", b"k", &[0; 1000], T0))
        .await
        .unwrap();
    s.svc
        .write(&p("b"), set("b", b"k", &[0; 1000], T0))
        .await
        .unwrap();
    assert_eq!(
        s.svc.write(&p("c"), set("c", b"k", &[0; 1], T0)).await,
        Err(KvError::QuotaExceeded(Quota::World))
    );
}

#[tokio::test]
async fn write_read_and_list_rates() {
    let s = service();
    let a = p("shop");
    // P9: 200 writes/s with a 2 s burst (400).
    for i in 0..400u32 {
        s.svc
            .write(&a, set("shop", &i.to_le_bytes(), b"v", T0))
            .await
            .unwrap();
    }
    let e = s
        .svc
        .write(&a, set("shop", b"x", b"v", T0))
        .await
        .unwrap_err();
    assert_eq!(e, KvError::RateLimited { retry_after_ms: 5 });
    // Another resource has its own bucket.
    s.svc
        .write(&p("bank"), set("bank", b"x", b"v", T0))
        .await
        .unwrap();
    s.clock.advance_ms(5);
    s.svc
        .write(&a, set("shop", b"x", b"v", T0 + 5))
        .await
        .unwrap();
    // Reads: burst 2,000.
    for _ in 0..2000 {
        s.svc.get(&a, &r("shop"), b"x").await.unwrap();
    }
    assert!(matches!(
        s.svc.get(&a, &r("shop"), b"x").await,
        Err(KvError::RateLimited { .. })
    ));
    // Lists: burst 40.
    for _ in 0..40 {
        s.svc.list(&a, &r("shop"), b"", None, 100).await.unwrap();
    }
    assert!(matches!(
        s.svc.list(&a, &r("shop"), b"", None, 100).await,
        Err(KvError::RateLimited { .. })
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn pending_cap_refuses_at_once() {
    let limits = KvLimits {
        max_pending: 4,
        commit_window: Duration::from_millis(300),
        writes: RateSpec {
            per_s: 1000,
            burst: 1000,
        },
        ..KvLimits::default()
    };
    let s = Arc::new(service_with(limits, Arc::new(NoLeaseAuthority)));
    let mut handles = Vec::new();
    for i in 0..6u8 {
        let s = s.clone();
        handles.push(tokio::spawn(async move {
            s.svc.write(&p("shop"), set("shop", &[i], b"v", T0)).await
        }));
    }
    let mut ok = 0;
    let mut limited = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => ok += 1,
            Err(KvError::RateLimited { .. }) => limited += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    // At least 4 fit; the window is long enough that the 5th and 6th find the flow full.
    assert!(ok >= 4 && limited >= 1, "ok {ok} limited {limited}");
    assert_eq!(ok + limited, 6);
}

#[tokio::test]
async fn owner_switch_keeps_data() {
    let s = service();
    let a = p("shop");
    s.svc.write(&a, set("shop", b"k", b"v", T0)).await.unwrap();
    s.svc.set_switch(KvSwitch {
        world_disabled: false,
        disabled: [r("shop")].into_iter().collect(),
    });
    assert_eq!(
        s.svc.get(&a, &r("shop"), b"k").await,
        Err(KvError::KvDisabled)
    );
    assert_eq!(
        s.svc.write(&a, set("shop", b"k", b"w", T0)).await,
        Err(KvError::KvDisabled)
    );
    assert_eq!(
        s.svc.list(&a, &r("shop"), b"", None, 10).await,
        Err(KvError::KvDisabled)
    );
    s.svc
        .write(&p("bank"), set("bank", b"k", b"v", T0))
        .await
        .unwrap();
    // Admin export still works: data is kept until purge.
    assert_eq!(s.svc.admin_export(&r("shop")).await.unwrap().len(), 1);
    s.svc.set_switch(KvSwitch {
        world_disabled: true,
        disabled: Default::default(),
    });
    assert_eq!(
        s.svc.get(&p("bank"), &r("bank"), b"k").await,
        Err(KvError::KvDisabled)
    );
    s.svc.set_switch(KvSwitch::default());
    assert_eq!(
        s.svc
            .get(&a, &r("shop"), b"k")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"v"
    );
    assert_eq!(s.svc.admin_purge(&r("shop")).await.unwrap(), 1);
    assert_eq!(s.svc.get(&a, &r("shop"), b"k").await.unwrap(), None);
    assert_eq!(s.svc.usage(&r("shop")).keys, 0);
}

#[tokio::test]
async fn store_full_refuses_sets_not_deletes() {
    let s = service();
    let a = p("shop");
    s.svc.write(&a, set("shop", b"k", b"v", T0)).await.unwrap();
    s.svc.set_store_full(true);
    assert_eq!(
        s.svc.write(&a, set("shop", b"j", b"v", T0)).await,
        Err(KvError::StoreFull)
    );
    assert!(s.svc.write(&a, del("shop", b"k", T0)).await.is_ok());
}

#[tokio::test]
async fn compare_and_set() {
    let s = service();
    let a = p("shop");
    let Outcome::Set { version: v1 } = s
        .svc
        .write(&a, cas(set("shop", b"k", b"1", T0), IfVersion::Absent))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        s.svc
            .write(&a, cas(set("shop", b"k", b"2", T0), IfVersion::Absent))
            .await,
        Err(KvError::CasMismatch { current: Some(v1) })
    );
    let Outcome::Set { version: v2 } = s
        .svc
        .write(&a, cas(set("shop", b"k", b"2", T0), IfVersion::Is(v1)))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(v2 > v1);
    assert_eq!(
        s.svc
            .write(&a, cas(set("shop", b"k", b"3", T0), IfVersion::Is(v1)))
            .await,
        Err(KvError::CasMismatch { current: Some(v2) })
    );
    assert_eq!(
        s.svc
            .write(&a, cas(del("shop", b"k", T0), IfVersion::Is(v1)))
            .await,
        Err(KvError::CasMismatch { current: Some(v2) })
    );
    s.svc
        .write(&a, cas(del("shop", b"k", T0), IfVersion::Is(v2)))
        .await
        .unwrap();
    assert_eq!(
        s.svc
            .write(&a, cas(set("shop", b"k", b"4", T0), IfVersion::Is(v2)))
            .await,
        Err(KvError::CasMismatch { current: None })
    );
    let e = s.svc.get(&a, &r("shop"), b"k").await.unwrap();
    assert_eq!(e, None);
}

fn fenced(mut w: vn_kv::WriteRequest, res: &str, epoch: u64) -> vn_kv::WriteRequest {
    w.fence = Some(FencedLease {
        resource: r(res),
        key: LeaseKey::new("vault").unwrap(),
        epoch: FenceEpoch::new(epoch),
    });
    w
}

#[tokio::test]
async fn fenced_writes_reject_stale_epochs_atomically() {
    let s = service();
    let a = p("shop");
    // No lease authority wired: every fenced write is refused.
    assert_eq!(
        s.svc
            .write(&a, fenced(set("shop", b"k", b"v", T0), "shop", 1))
            .await,
        Err(KvError::StaleLease { floor: 0 })
    );
    let s = service_with(test_limits(), Arc::new(AdmitAll));
    s.svc
        .write(&a, fenced(set("shop", b"k", b"5", T0), "shop", 5))
        .await
        .unwrap();
    assert_eq!(
        s.svc
            .write(&a, fenced(set("shop", b"k", b"4", T0), "shop", 4))
            .await,
        Err(KvError::StaleLease { floor: 5 })
    );
    assert_eq!(
        s.svc
            .get(&a, &r("shop"), b"k")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"5"
    );
    s.svc
        .write(&a, fenced(set("shop", b"k", b"5b", T0), "shop", 5))
        .await
        .unwrap();
    s.svc
        .write(&a, fenced(set("shop", b"k", b"6", T0), "shop", 6))
        .await
        .unwrap();
    assert_eq!(
        s.svc
            .write(&a, fenced(set("shop", b"k", b"5c", T0), "shop", 5))
            .await,
        Err(KvError::StaleLease { floor: 6 })
    );
    // A CAS failure does not raise the floor.
    let w = cas(
        fenced(set("shop", b"k", b"9", T0), "shop", 9),
        IfVersion::Absent,
    );
    assert!(matches!(
        s.svc.write(&a, w).await,
        Err(KvError::CasMismatch { .. })
    ));
    s.svc
        .write(&a, fenced(set("shop", b"k", b"7", T0), "shop", 7))
        .await
        .unwrap();
    // Another resource's lease is refused even by an admitting authority.
    assert_eq!(
        s.svc
            .write(&a, fenced(set("shop", b"k", b"x", T0), "bank", 100))
            .await,
        Err(KvError::StaleLease { floor: 0 })
    );
}

#[tokio::test]
async fn retries_are_deduplicated_and_never_applied_twice() {
    let s = service();
    let a = p("shop");
    let w = set("shop", b"k", b"v", T0);
    let first = s.svc.write(&a, w.clone()).await.unwrap();
    let usage = s.svc.usage(&r("shop"));
    let again = s.svc.write(&a, w.clone()).await.unwrap();
    assert_eq!(first, again);
    assert_eq!(s.svc.usage(&r("shop")), usage);
    // An intervening write, then the retry: still the original outcome, the newer value stays.
    s.svc
        .write(&a, set("shop", b"k", b"newer", T0))
        .await
        .unwrap();
    assert_eq!(s.svc.write(&a, w.clone()).await.unwrap(), first);
    assert_eq!(
        s.svc
            .get(&a, &r("shop"), b"k")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"newer"
    );
    // The same CallId with a different request is refused.
    let mut other = w.clone();
    other.write = vn_kv::KvWrite::Set {
        key: b"k".to_vec(),
        value: b"other".to_vec(),
    };
    assert!(matches!(
        s.svc.write(&a, other).await,
        Err(KvError::Invalid(_))
    ));
    // CallIds older than 24 h or from the future are refused.
    assert_eq!(
        s.svc
            .write(&a, set("shop", b"o", b"v", T0 - 86_400_001))
            .await,
        Err(KvError::Expired)
    );
    assert!(matches!(
        s.svc.write(&a, set("shop", b"f", b"v", T0 + 301_000)).await,
        Err(KvError::Invalid(_))
    ));
}

#[tokio::test]
async fn eviction_watermark_refuses_instead_of_reapplying() {
    let limits = KvLimits {
        dedupe_entries: 3,
        ..test_limits()
    };
    let s = service_with(limits, Arc::new(NoLeaseAuthority));
    let a = p("shop");
    let calls: Vec<_> = (0..4)
        .map(|i| set("shop", &[b'k', i], b"v", T0 - 1000 + u64::from(i)))
        .collect();
    for c in &calls {
        s.svc.write(&a, c.clone()).await.unwrap();
    }
    // The oldest was evicted: its retry is refused `Expired`, not applied again.
    assert_eq!(
        s.svc.write(&a, calls[0].clone()).await,
        Err(KvError::Expired)
    );
    // The newest is still deduplicated.
    assert!(s.svc.write(&a, calls[3].clone()).await.is_ok());
    assert_eq!(s.svc.usage(&r("shop")).keys, 4);
}

#[tokio::test]
async fn durable_on_ack_across_a_crash() {
    let engine = Arc::new(MemEngine::new());
    let s = service_on(engine.clone(), test_limits(), Arc::new(AdmitAll));
    let a = p("shop");
    let w = set("shop", b"k", b"v", T0);
    let out = s.svc.write(&a, w.clone()).await.unwrap();
    s.svc
        .write(&a, fenced(set("shop", b"f", b"x", T0), "shop", 9))
        .await
        .unwrap();
    let usage = s.svc.usage(&r("shop"));
    s.svc.shutdown();
    // Kill: only durable state survives.
    let crashed = Arc::new(engine.crash());
    let s2 = service_on(crashed, test_limits(), Arc::new(AdmitAll));
    assert_eq!(
        s2.svc
            .get(&a, &r("shop"), b"k")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"v"
    );
    assert_eq!(s2.svc.usage(&r("shop")), usage);
    // Dedupe and fence floors survive the restart.
    assert_eq!(s2.svc.write(&a, w).await.unwrap(), out);
    assert_eq!(
        s2.svc
            .write(&a, fenced(set("shop", b"f", b"y", T0), "shop", 8))
            .await,
        Err(KvError::StaleLease { floor: 9 })
    );
    // Versions never go backwards after a restart.
    let Outcome::Set { version: before } = out else {
        panic!()
    };
    let Outcome::Set { version: after } =
        s2.svc.write(&a, set("shop", b"n", b"v", T0)).await.unwrap()
    else {
        panic!()
    };
    assert!(after > before + 1);
}

#[tokio::test]
async fn fsync_failure_fail_stops_kv() {
    let engine = Arc::new(MemEngine::new());
    let s = service_on(engine.clone(), test_limits(), Arc::new(NoLeaseAuthority));
    let a = p("shop");
    s.svc.write(&a, set("shop", b"k", b"v", T0)).await.unwrap();
    engine.fail_next_sync();
    assert!(matches!(
        s.svc.write(&a, set("shop", b"j", b"v", T0)).await,
        Err(KvError::Unavailable(_))
    ));
    assert!(matches!(
        s.svc.write(&a, set("shop", b"i", b"v", T0)).await,
        Err(KvError::Unavailable(_))
    ));
    // The unacknowledged write is not visible after a restart either.
    let s2 = service_on(
        Arc::new(engine.crash()),
        test_limits(),
        Arc::new(NoLeaseAuthority),
    );
    assert_eq!(s2.svc.get(&a, &r("shop"), b"j").await.unwrap(), None);
    assert!(s2.svc.get(&a, &r("shop"), b"k").await.unwrap().is_some());
}

#[tokio::test]
async fn bit_flips_are_detected_never_served() {
    let engine = Arc::new(MemEngine::new());
    let s = service_on(engine.clone(), test_limits(), Arc::new(NoLeaseAuthority));
    let a = p("shop");
    s.svc
        .write(&a, set("shop", b"k", b"value", T0))
        .await
        .unwrap();
    let skey = vn_kv::layout::data_key(&r("shop"), b"k");
    let len = engine
        .get(vn_kv::layout::DATA, &skey)
        .unwrap()
        .unwrap()
        .len();
    for byte in 0..len {
        assert!(engine.corrupt_value(vn_kv::layout::DATA, &skey, byte));
        assert!(
            matches!(
                s.svc.get(&a, &r("shop"), b"k").await,
                Err(KvError::Unavailable(_))
            ),
            "flip at {byte} undetected"
        );
        assert!(engine.corrupt_value(vn_kv::layout::DATA, &skey, byte)); // flip back
        s.clock.advance_ms(1);
    }
    // Opening KV on a store whose usage record was tampered with fails closed.
    let ukey = vn_kv::layout::usage_key(&r("shop"));
    assert!(engine.corrupt_value(vn_kv::layout::META, &ukey, 7));
    assert!(KvCore::open(engine.clone(), TagKey::insecure_test_key(), test_limits()).is_err());
    // A different tag key cannot read the store.
    assert!(engine.corrupt_value(vn_kv::layout::META, &ukey, 7));
    assert!(KvCore::open(engine, TagKey::from_bytes([9; 32]), test_limits()).is_err());
}

#[tokio::test]
async fn priority_writes_share_the_group_commit() {
    let s = service();
    let mut b = vn_storage::WriteBatch::new();
    b.put(
        vn_storage::Table::new("checkpoints"),
        b"c1".to_vec(),
        b"batch".to_vec(),
    );
    s.svc
        .submit_priority(vn_kv::Lane::Checkpoint, b)
        .await
        .unwrap();
    assert_eq!(
        s.engine
            .get(vn_storage::Table::new("checkpoints"), b"c1")
            .unwrap(),
        Some(b"batch".to_vec())
    );
}

#[tokio::test]
async fn import_export_round_trip_respects_quota() {
    let s = service();
    let a = p("shop");
    for i in 0..5u8 {
        s.svc
            .write(&a, set("shop", &[i], &[i; 3], T0))
            .await
            .unwrap();
    }
    let exported = s.svc.admin_export(&r("shop")).await.unwrap();
    let text = vn_kv::jsonl::export(&exported);
    let pairs = vn_kv::jsonl::parse(&text, &KvLimits::default()).unwrap();
    assert_eq!(s.svc.admin_import(&r("copy"), pairs).await.unwrap(), 5);
    assert_eq!(s.svc.admin_export(&r("copy")).await.unwrap().len(), 5);
    let small = service_with(
        KvLimits {
            quota_keys: 2,
            ..test_limits()
        },
        Arc::new(NoLeaseAuthority),
    );
    let pairs = vn_kv::jsonl::parse(&text, &KvLimits::default()).unwrap();
    assert_eq!(
        small.svc.admin_import(&r("copy"), pairs).await,
        Err(KvError::QuotaExceeded(Quota::Keys))
    );
    assert_eq!(
        small.svc.admin_export(&r("copy")).await.unwrap().len(),
        0,
        "a failed import applies nothing"
    );
}

#[tokio::test]
async fn dedupe_entries_expire() {
    let s = service();
    let a = p("shop");
    let w = set("shop", b"k", b"v", T0);
    s.svc.write(&a, w.clone()).await.unwrap();
    s.clock.advance_ms(86_400_001);
    assert_eq!(s.svc.expire().await.unwrap(), 1);
    // After the horizon the retry is refused by age, never re-applied.
    assert_eq!(s.svc.write(&a, w).await, Err(KvError::Expired));
}
