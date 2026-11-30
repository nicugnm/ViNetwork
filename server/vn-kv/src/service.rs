// SPDX-License-Identifier: MIT OR Apache-2.0
//! The KV service: admission, the owner switch, access control and the group committer (contracts §5.3 P9;
//! ADR-0008 §D2, §D7).
//!
//! Request path, in order, every refusal immediate (nothing queues without bound):
//!
//! 1. **owner switch**: world `[kv] enabled = false` or resource `kv = false` → `KvDisabled` (data is kept);
//! 2. **access**: the bound principal's own namespace, or an operator `kv:<resource>/<prefix>:r|rw` grant
//!    covering the key or listed prefix → otherwise `Denied` (P9: no cross-resource access without a grant);
//! 3. **validation**: key 1..=256 B, value ≤16 KiB;
//! 4. **rate**: per-resource token buckets for writes, reads and lists → `RateLimited{retryAfterMs}`;
//! 5. **disk**: `StoreFull` refuses sets (deletes still free space);
//! 6. **fence** (P4): the lease must be the caller's and the lease authority must admit it, requested here by the
//!    receiving host for the TD5-bound actor;
//! 7. **pending cap**: ≤64 queued writes per resource → `RateLimited`.
//!
//! Writes then wait in the [`crate::fair::FairQueue`] below the priority lanes; one committer thread takes a batch
//! every commit window (2 ms) and commits it durably through [`crate::core::KvCore::apply`], then answers each
//! caller ("durable on ack"). The commit runs on a dedicated thread because it fsyncs.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::Instant;

use tokio::sync::oneshot;
use vn_bus::msg::Actor;
use vn_storage::{Engine, TagKey, WriteBatch, WriteOp};
use vn_types::{EntityId, FencedLease, ResourceId, SpaceRef};

use crate::clock::Clock;
use crate::core::{Entry, KvCore, KvReader, KvWrite, Page, Usage, WriteRequest};
use crate::dedupe::Outcome;
use crate::error::KvError;
use crate::fair::{Cost, FairQueue, Lane};
use crate::grant::{KvGrants, Mode};
use crate::limits::KvLimits;
use crate::rate::TokenBucket;

/// The caller as bound by the receiving bus (TD5): the resource the sender hosts, the acting player or entity and the
/// actor's Space (from the sender's caller context, bound to its assignment).
///
/// A fenced write (P4) is admitted for an **entity** in a **Space** (member of the lease's holder component, in its
/// active Space); a principal without both is refused by the admission (`vn_services::fence_host::admit_fenced` is
/// the reference mapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvPrincipal {
    /// The calling resource.
    pub resource: ResourceId,
    /// Acting player or entity (fenced writes).
    pub actor: Option<Actor>,
    /// The acting entity's Space (fenced writes).
    pub space: Option<SpaceRef>,
}

impl KvPrincipal {
    /// A principal without an actor.
    pub fn new(resource: ResourceId) -> Self {
        Self {
            resource,
            actor: None,
            space: None,
        }
    }

    /// A principal acting through `entity` in `space` (fenced writes).
    pub fn acting(resource: ResourceId, entity: EntityId, space: SpaceRef) -> Self {
        Self {
            resource,
            actor: Some(Actor::Entity(entity)),
            space: Some(space),
        }
    }
}

/// A boxed future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The lease authority's admission check for fenced writes (P4).
pub trait FenceAdmission: Send + Sync + 'static {
    /// Admits `lease` for `principal`.
    fn admit<'a>(
        &'a self,
        principal: &'a KvPrincipal,
        lease: &'a FencedLease,
    ) -> BoxFuture<'a, bool>;
}

/// Refuses every fenced write. The embedder passes an admission backed by the lease authority instead
/// (`vn_services::fence_host::admit_fenced` for the principal's acting entity and Space).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoLeaseAuthority;

impl FenceAdmission for NoLeaseAuthority {
    fn admit<'a>(&'a self, _p: &'a KvPrincipal, _l: &'a FencedLease) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
}

/// The owner switch (ADR-0008 §D7 "Owner switch").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvSwitch {
    /// `[kv] enabled = false` in world config.
    pub world_disabled: bool,
    /// Resources with `kv = false`.
    pub disabled: BTreeSet<ResourceId>,
}

impl KvSwitch {
    /// True if `ns` may be used.
    pub fn enabled(&self, ns: &ResourceId) -> bool {
        !self.world_disabled && !self.disabled.contains(ns)
    }
}

enum AdminOp {
    Purge(ResourceId),
    Import(ResourceId, Vec<(Vec<u8>, Vec<u8>)>),
    Expire(usize),
}

enum Job {
    Write {
        req: WriteRequest,
        reply: oneshot::Sender<Result<Outcome, KvError>>,
        enqueued: Instant,
    },
    Priority {
        batch: WriteBatch,
        reply: oneshot::Sender<Result<(), KvError>>,
    },
    Admin {
        op: AdminOp,
        reply: oneshot::Sender<Result<u64, KvError>>,
    },
}

impl Cost for Job {
    fn cost(&self) -> usize {
        match self {
            Job::Write { req, .. } => req.cost(),
            Job::Priority { batch, .. } => batch.bytes().max(1),
            Job::Admin { .. } => 1,
        }
    }
}

#[derive(Debug)]
struct Buckets {
    writes: TokenBucket,
    reads: TokenBucket,
    lists: TokenBucket,
}

/// Counters for metrics (ADR-0008 §D2 telemetry).
#[derive(Debug, Default)]
pub struct KvStats {
    /// Batches committed.
    pub batches: AtomicU64,
    /// Writes answered.
    pub writes: AtomicU64,
    /// Refusals at admission (rate, pending, quota, access, switch).
    pub refusals: AtomicU64,
    /// Sum of write queueing + commit latency in microseconds.
    pub write_latency_us: AtomicU64,
}

struct Inner {
    core: Mutex<KvCore>,
    reader: KvReader,
    limits: KvLimits,
    clock: Arc<dyn Clock>,
    queue: Mutex<FairQueue<ResourceId, Job>>,
    wake: Condvar,
    stop: AtomicBool,
    switch: RwLock<KvSwitch>,
    grants: RwLock<KvGrants>,
    buckets: Mutex<HashMap<ResourceId, Buckets>>,
    store_full: AtomicBool,
    fence: Arc<dyn FenceAdmission>,
    stats: KvStats,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The per-resource KV service.
pub struct KvService {
    inner: Arc<Inner>,
    committer: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for KvService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvService").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Write,
    Read,
    List,
}

impl KvService {
    /// Opens KV on `engine` and starts the committer thread.
    pub fn open(
        engine: Arc<dyn Engine>,
        tag: TagKey,
        limits: KvLimits,
        clock: Arc<dyn Clock>,
        fence: Arc<dyn FenceAdmission>,
    ) -> Result<Self, KvError> {
        let core = KvCore::open(engine, tag, limits.clone())?;
        let reader = core.reader();
        let inner = Arc::new(Inner {
            core: Mutex::new(core),
            reader,
            queue: Mutex::new(FairQueue::new(limits.lane_cap, limits.max_pending)),
            limits,
            clock,
            wake: Condvar::new(),
            stop: AtomicBool::new(false),
            switch: RwLock::new(KvSwitch::default()),
            grants: RwLock::new(KvGrants::new()),
            buckets: Mutex::new(HashMap::new()),
            store_full: AtomicBool::new(false),
            fence,
            stats: KvStats::default(),
        });
        let worker = inner.clone();
        let handle = std::thread::Builder::new()
            .name("vn-kv-commit".into())
            .spawn(move || committer(&worker))
            .map_err(|e| KvError::Unavailable(format!("committer thread: {e}")))?;
        Ok(Self {
            inner,
            committer: Mutex::new(Some(handle)),
        })
    }

    /// Replaces the owner switch.
    pub fn set_switch(&self, switch: KvSwitch) {
        *self
            .inner
            .switch
            .write()
            .unwrap_or_else(PoisonError::into_inner) = switch;
    }

    /// Replaces the cross-resource grants (from the signed world config).
    pub fn set_grants(&self, grants: KvGrants) {
        *self
            .inner
            .grants
            .write()
            .unwrap_or_else(PoisonError::into_inner) = grants;
    }

    /// Sets the disk-pressure flag (fed by the store child's free-space monitor, ADR-0008 §D2).
    pub fn set_store_full(&self, full: bool) {
        self.inner.store_full.store(full, Ordering::SeqCst);
    }

    /// Metrics counters.
    pub fn stats(&self) -> &KvStats {
        &self.inner.stats
    }

    /// A namespace's usage (quota telemetry).
    pub fn usage(&self, ns: &ResourceId) -> Usage {
        lock(&self.inner.core).usage(ns)
    }

    fn refuse<T>(&self, p: &KvPrincipal, ns: &ResourceId, e: KvError) -> Result<T, KvError> {
        self.inner.stats.refusals.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(resource = %p.resource, namespace = %ns, error = %e, "kv call refused");
        Err(e)
    }

    fn check(
        &self,
        p: &KvPrincipal,
        ns: &ResourceId,
        key: &[u8],
        mode: Mode,
        kind: Kind,
    ) -> Result<(), KvError> {
        if !self
            .inner
            .switch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .enabled(ns)
        {
            return self.refuse(p, ns, KvError::KvDisabled);
        }
        let grants = self
            .inner
            .grants
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let allowed = match kind {
            Kind::List => grants.allows_list(&p.resource, ns, key),
            Kind::Read | Kind::Write => grants.allows_key(&p.resource, ns, key, mode),
        };
        drop(grants);
        if !allowed {
            tracing::warn!(target: "vn::security", family = "sbx", event = "capability_denied",
                resource = %p.resource, namespace = %ns, "kv access outside the namespace without a grant");
            return self.refuse(p, ns, KvError::Denied);
        }
        let now = self.inner.clock.mono_ms();
        let l = &self.inner.limits;
        let mut buckets = lock(&self.inner.buckets);
        let b = buckets
            .entry(p.resource.clone())
            .or_insert_with(|| Buckets {
                writes: TokenBucket::new(l.writes, now),
                reads: TokenBucket::new(l.reads, now),
                lists: TokenBucket::new(l.lists, now),
            });
        let bucket = match kind {
            Kind::Write => &mut b.writes,
            Kind::Read => &mut b.reads,
            Kind::List => &mut b.lists,
        };
        if let Err(retry_after_ms) = bucket.take(now) {
            drop(buckets);
            return self.refuse(p, ns, KvError::RateLimited { retry_after_ms });
        }
        Ok(())
    }

    fn give_back_write(&self, p: &KvPrincipal) {
        if let Some(b) = lock(&self.inner.buckets).get_mut(&p.resource) {
            b.writes.give_back();
        }
    }

    /// `kv.get` (P9).
    pub async fn get(
        &self,
        p: &KvPrincipal,
        ns: &ResourceId,
        key: &[u8],
    ) -> Result<Option<Entry>, KvError> {
        if key.is_empty() || key.len() > self.inner.limits.max_key {
            return self.refuse(p, ns, KvError::Invalid("key length"));
        }
        self.check(p, ns, key, Mode::Read, Kind::Read)?;
        let reader = self.inner.reader.clone();
        let (ns, key) = (ns.clone(), key.to_vec());
        tokio::task::spawn_blocking(move || reader.get(&ns, &key))
            .await
            .map_err(|e| KvError::Unavailable(e.to_string()))?
    }

    /// `kv.list(prefix, {cursor, limit})` (P9).
    pub async fn list(
        &self,
        p: &KvPrincipal,
        ns: &ResourceId,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<Page, KvError> {
        if prefix.len() > self.inner.limits.max_key {
            return self.refuse(p, ns, KvError::Invalid("prefix too long"));
        }
        self.check(p, ns, prefix, Mode::Read, Kind::List)?;
        let reader = self.inner.reader.clone();
        let (ns, prefix, cursor) = (ns.clone(), prefix.to_vec(), cursor.map(<[u8]>::to_vec));
        tokio::task::spawn_blocking(move || reader.list(&ns, &prefix, cursor.as_deref(), limit))
            .await
            .map_err(|e| KvError::Unavailable(e.to_string()))?
    }

    /// `kv.set` / `kv.delete` / CAS (P9). Resolves once the write is durable.
    pub async fn write(&self, p: &KvPrincipal, req: WriteRequest) -> Result<Outcome, KvError> {
        let ns = req.namespace.clone();
        let l = &self.inner.limits;
        let key = req.write.key();
        if key.is_empty() || key.len() > l.max_key {
            return self.refuse(p, &ns, KvError::Invalid("key length"));
        }
        if let KvWrite::Set { value, .. } = &req.write
            && value.len() > l.max_value
        {
            return self.refuse(p, &ns, KvError::Invalid("value too large"));
        }
        self.check(p, &ns, key, Mode::ReadWrite, Kind::Write)?;
        if matches!(req.write, KvWrite::Set { .. }) && self.inner.store_full.load(Ordering::SeqCst)
        {
            return self.refuse(p, &ns, KvError::StoreFull);
        }
        if let Some(lease) = &req.fence
            && (lease.resource != p.resource || !self.inner.fence.admit(p, lease).await)
        {
            return self.refuse(p, &ns, KvError::StaleLease { floor: 0 });
        }
        let (tx, rx) = oneshot::channel();
        let job = Job::Write {
            req,
            reply: tx,
            enqueued: Instant::now(),
        };
        let pushed = lock(&self.inner.queue).push_kv(ns.clone(), job);
        if pushed.is_err() {
            self.give_back_write(p);
            let retry = u64::try_from(l.commit_window.as_millis())
                .unwrap_or(1)
                .max(1);
            return self.refuse(
                p,
                &ns,
                KvError::RateLimited {
                    retry_after_ms: retry,
                },
            );
        }
        self.inner.wake.notify_one();
        rx.await
            .map_err(|_| KvError::Unavailable("kv committer stopped".into()))?
    }

    /// Submits a priority write (control, checkpoint or meta records) to the same group commit, ahead of KV.
    pub async fn submit_priority(&self, lane: Lane, batch: WriteBatch) -> Result<(), KvError> {
        let (tx, rx) = oneshot::channel();
        lock(&self.inner.queue)
            .push_priority(lane, Job::Priority { batch, reply: tx })
            .map_err(|_| KvError::RateLimited { retry_after_ms: 1 })?;
        self.inner.wake.notify_one();
        rx.await
            .map_err(|_| KvError::Unavailable("kv committer stopped".into()))?
    }

    async fn admin(&self, op: AdminOp) -> Result<u64, KvError> {
        let (tx, rx) = oneshot::channel();
        lock(&self.inner.queue)
            .push_priority(Lane::Control, Job::Admin { op, reply: tx })
            .map_err(|_| KvError::RateLimited { retry_after_ms: 1 })?;
        self.inner.wake.notify_one();
        rx.await
            .map_err(|_| KvError::Unavailable("kv committer stopped".into()))?
    }

    /// `vn admin kv purge <resource>` (bypasses the switch; data is otherwise kept when KV is disabled).
    pub async fn admin_purge(&self, ns: &ResourceId) -> Result<u64, KvError> {
        self.admin(AdminOp::Purge(ns.clone())).await
    }

    /// `vn admin kv import <resource>`.
    pub async fn admin_import(
        &self,
        ns: &ResourceId,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<u64, KvError> {
        self.admin(AdminOp::Import(ns.clone(), entries)).await
    }

    /// `vn admin kv export <resource>`.
    pub async fn admin_export(&self, ns: &ResourceId) -> Result<Vec<(Vec<u8>, Entry)>, KvError> {
        let reader = self.inner.reader.clone();
        let ns = ns.clone();
        tokio::task::spawn_blocking(move || reader.export(&ns))
            .await
            .map_err(|e| KvError::Unavailable(e.to_string()))?
    }

    /// Prunes expired dedupe entries (run about every 60 s).
    pub async fn expire(&self) -> Result<u64, KvError> {
        self.admin(AdminOp::Expire(10_000)).await
    }

    /// Stops the committer after it drained the queue.
    pub fn shutdown(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        self.inner.wake.notify_all();
        if let Some(h) = lock(&self.committer).take()
            && h.join().is_err()
        {
            tracing::error!("kv committer panicked");
        }
    }
}

impl Drop for KvService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn merge(into: &mut WriteBatch, from: WriteBatch) {
    for op in from.into_ops() {
        match op {
            WriteOp::Put { table, key, value } => {
                into.put(table, key, value);
            }
            WriteOp::Delete { table, key } => {
                into.delete(table, key);
            }
            WriteOp::DeleteRange { table, start, end } => {
                into.delete_range(table, start, end);
            }
        }
    }
}

fn committer(inner: &Inner) {
    loop {
        {
            let mut q = lock(&inner.queue);
            while q.is_empty() && !inner.stop.load(Ordering::SeqCst) {
                q = inner.wake.wait(q).unwrap_or_else(PoisonError::into_inner);
            }
            if q.is_empty() {
                return;
            }
        }
        if !inner.limits.commit_window.is_zero() {
            std::thread::sleep(inner.limits.commit_window);
        }
        let batch = lock(&inner.queue).pop_batch(inner.limits.batch_bytes);
        let mut extra = WriteBatch::new();
        let mut priority_replies = Vec::new();
        let mut core = lock(&inner.core);
        for (_, job) in batch.priority {
            match job {
                Job::Priority { batch, reply } => {
                    merge(&mut extra, batch);
                    priority_replies.push(reply);
                }
                Job::Admin { op, reply } => {
                    let r = match op {
                        AdminOp::Purge(ns) => core.purge(&ns),
                        AdminOp::Import(ns, e) => core.import(&ns, &e).map(|n| n as u64),
                        AdminOp::Expire(max) => {
                            core.expire(inner.clock.unix_ms(), max).map(|n| n as u64)
                        }
                    };
                    let _ = reply.send(r);
                }
                Job::Write { reply, .. } => {
                    let _ = reply.send(Err(KvError::Unavailable("misrouted write".into())));
                }
            }
        }
        let mut writes = Vec::with_capacity(batch.kv.len());
        let mut replies = Vec::with_capacity(batch.kv.len());
        for (_, job) in batch.kv {
            if let Job::Write {
                req,
                reply,
                enqueued,
            } = job
            {
                writes.push(req);
                replies.push((reply, enqueued));
            }
        }
        let applied = core.apply(extra, &writes, inner.clock.unix_ms());
        drop(core);
        inner.stats.batches.fetch_add(1, Ordering::Relaxed);
        for reply in priority_replies {
            let _ = reply.send(applied.commit.clone());
        }
        for ((reply, enqueued), result) in replies.into_iter().zip(applied.results) {
            let us = u64::try_from(enqueued.elapsed().as_micros()).unwrap_or(u64::MAX);
            inner
                .stats
                .write_latency_us
                .fetch_add(us, Ordering::Relaxed);
            inner.stats.writes.fetch_add(1, Ordering::Relaxed);
            let _ = reply.send(result);
        }
    }
}
