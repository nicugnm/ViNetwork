// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers for vn-kv tests.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use vn_bus::msg::CallId;
use vn_kv::service::BoxFuture;
use vn_kv::{
    FenceAdmission, IfVersion, KvLimits, KvPrincipal, KvService, KvWrite, ManualClock,
    NoLeaseAuthority, WriteRequest,
};
use vn_storage::{MemEngine, TagKey};
use vn_types::{FencedLease, ResourceId};

/// 2026-11-29T00:00:00Z.
pub const T0: u64 = 1_764_374_400_000;

pub fn r(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

pub fn p(s: &str) -> KvPrincipal {
    KvPrincipal::new(r(s))
}

static NEXT: AtomicU64 = AtomicU64::new(1);

/// A fresh CallId stamped at `ms`.
pub fn cid_at(ms: u64) -> CallId {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    // from_parts keeps only 4 bits of rand[0] and 6 of rand[2]; bytes 3..10 survive whole.
    let mut rand = [0u8; 10];
    rand[3..10].copy_from_slice(&n.to_le_bytes()[..7]);
    CallId::from_parts(ms, rand)
}

pub fn set(ns: &str, key: &[u8], value: &[u8], at: u64) -> WriteRequest {
    WriteRequest {
        namespace: r(ns),
        write: KvWrite::Set {
            key: key.to_vec(),
            value: value.to_vec(),
        },
        if_version: None,
        fence: None,
        call_id: cid_at(at),
    }
}

pub fn del(ns: &str, key: &[u8], at: u64) -> WriteRequest {
    WriteRequest {
        namespace: r(ns),
        write: KvWrite::Delete { key: key.to_vec() },
        if_version: None,
        fence: None,
        call_id: cid_at(at),
    }
}

pub fn cas(mut w: WriteRequest, v: IfVersion) -> WriteRequest {
    w.if_version = Some(v);
    w
}

pub struct AdmitAll;
impl FenceAdmission for AdmitAll {
    fn admit<'a>(&'a self, _p: &'a KvPrincipal, _l: &'a FencedLease) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

pub fn test_limits() -> KvLimits {
    KvLimits {
        commit_window: Duration::ZERO,
        ..KvLimits::default()
    }
}

pub struct Svc {
    pub svc: KvService,
    pub clock: Arc<ManualClock>,
    pub engine: Arc<MemEngine>,
}

pub fn service_with(limits: KvLimits, fence: Arc<dyn FenceAdmission>) -> Svc {
    let engine = Arc::new(MemEngine::new());
    service_on(engine, limits, fence)
}

pub fn service_on(engine: Arc<MemEngine>, limits: KvLimits, fence: Arc<dyn FenceAdmission>) -> Svc {
    let clock = Arc::new(ManualClock::new(T0));
    let svc = KvService::open(
        engine.clone(),
        TagKey::insecure_test_key(),
        limits,
        clock.clone(),
        fence,
    )
    .unwrap();
    Svc { svc, clock, engine }
}

pub fn service() -> Svc {
    service_with(test_limits(), Arc::new(NoLeaseAuthority))
}
