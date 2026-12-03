// SPDX-License-Identifier: MIT OR Apache-2.0
//! Durable **owner** idempotency keys of service calls (contracts revision 4.4 §5.3 P3; ADR-0004 revision 4.3 item 1):
//! the services node claims a call's owner key (`ServiceCall.idem`, `vn.durableKey(...)`) in the store's table
//! ([`vn_store::idem::IdemTable`], `data/store/idem/`) as the **last** check before the call's turn, and releases it
//! when the call ends "not run" before its turn started. CallId-keyed calls take no record here (W6secu-1 /
//! W6code-11: the wave-5 lane claimed every call's CallId in one world-wide table, which filled under ordinary load and
//! then refused every service call).
//!
//! ```text
//! services: ScriptServices ── IdemClient::claim ──lane: IdemClaim{id, resource, scope, key, quota, horizon}──► store
//!                          ── IdemClient::release ─lane: IdemRelease{resource, scope, key} ───────────────────► store
//!                          ◄── IdemAnswer{id, fresh | seen | full | failed} ──
//! ```
//!
//! **Group commit.** The store side ([`serve`]) collects what arrives within [`BATCH_WINDOW`] (≤ [`BATCH_MAX`]
//! records), orders it round-robin by calling resource, applies it with **one** `sync_data`
//! ([`vn_store::idem::IdemTable::apply_batch`]) and only then answers. Releases are applied in lane order, so a release
//! sent after a claim lands after it.
//!
//! The lane is a `crate::lane` pair the supervisor passes to `store` and `services` (child layout, `[INVENTED]`
//! interim like the auth lanes; `spec/net.md` N-A1 "Not a bus type yet"); the one-process layout calls the table
//! directly ([`IdemClient::local`]). Without a store (it restarted) a claim fails and the call is answered "not run,
//! retry", which the caller retries under the same CallId and attempt.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use vn_store::idem::{Claim, ClaimReq, IdemError, IdemTable, Op, Outcome};

use crate::lane::{Lane, LaneMsg, LaneTx};

/// Largest scope or resource (bytes).
pub const MAX_SCOPE: usize = 256;
/// Largest owner key (bytes; `vn:types/core.idem-key` is ≤ 64).
pub const MAX_KEY: usize = 64;
/// Claims in flight per services node `[INVENTED]`.
pub const MAX_PENDING: usize = 4096;
/// The group-commit window `[INVENTED]` (contracts P3 revision 4.4: ≤ 2 ms or 256 records).
pub const BATCH_WINDOW: Duration = Duration::from_millis(2);
/// Records per group commit.
pub const BATCH_MAX: usize = vn_store::idem::BATCH_MAX;

/// The outcome of a claim on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdemOutcome {
    /// First claim: run.
    Fresh,
    /// Claimed before (may have run): never run again (`duplicate`).
    Seen,
    /// The calling resource's table (or the world's) is full: refuse the new call.
    Full,
    /// Not durable (I/O error, no table, bad request): not run; the caller may retry.
    Failed,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wall_ms() -> u64 {
    vn_types::UnixMillis::now().get()
}

/// One queued operation (owned).
#[derive(Debug, Clone)]
enum Queued {
    Claim {
        id: Option<u64>,
        resource: String,
        scope: String,
        key: Vec<u8>,
        quota: u64,
        horizon_ms: u64,
    },
    Release {
        resource: String,
        scope: String,
        key: Vec<u8>,
    },
}

impl Queued {
    fn resource(&self) -> &str {
        match self {
            Queued::Claim { resource, .. } | Queued::Release { resource, .. } => resource,
        }
    }
    fn valid(&self) -> bool {
        let (r, s, k) = match self {
            Queued::Claim {
                resource,
                scope,
                key,
                ..
            }
            | Queued::Release {
                resource,
                scope,
                key,
            } => (resource, scope, key),
        };
        r.len() <= MAX_SCOPE && s.len() <= MAX_SCOPE && !k.is_empty() && k.len() <= MAX_KEY
    }
}

/// Round-robin by calling resource, keeping each resource's own order (contracts P3: a hostile resource's burst does
/// not push another resource's claims to the end of a batch). Releases keep their place relative to their resource's
/// claims.
fn round_robin(ops: Vec<Queued>) -> Vec<Queued> {
    let mut by: BTreeMap<String, VecDeque<Queued>> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for o in ops {
        let r = o.resource().to_owned();
        if !by.contains_key(&r) {
            order.push(r.clone());
        }
        by.entry(r).or_default().push_back(o);
    }
    let mut out = Vec::new();
    loop {
        let mut any = false;
        for r in &order {
            if let Some(o) = by.get_mut(r).and_then(VecDeque::pop_front) {
                out.push(o);
                any = true;
            }
        }
        if !any {
            return out;
        }
    }
}

fn outcome(r: &Result<Outcome, IdemError>) -> IdemOutcome {
    match r {
        Ok(Outcome::Claim(Claim::Fresh)) => IdemOutcome::Fresh,
        Ok(Outcome::Claim(Claim::Seen { .. })) => IdemOutcome::Seen,
        Ok(Outcome::Released(_)) => IdemOutcome::Fresh,
        Err(IdemError::Full | IdemError::WorldFull) => IdemOutcome::Full,
        Err(IdemError::Bad(_) | IdemError::Io(_)) => IdemOutcome::Failed,
    }
}

/// Applies a batch on the table (blocking: one fsync) and returns `(claim id, outcome)` for every claim with an id.
fn apply(table: &Mutex<IdemTable>, ops: Vec<Queued>) -> Vec<(Option<u64>, IdemOutcome)> {
    let ops = round_robin(ops);
    let mut answers: Vec<(Option<u64>, IdemOutcome)> = Vec::with_capacity(ops.len());
    let mut valid: Vec<&Queued> = Vec::with_capacity(ops.len());
    for o in &ops {
        if o.valid() {
            valid.push(o);
        } else if let Queued::Claim { id, .. } = o {
            answers.push((*id, IdemOutcome::Failed));
        }
    }
    let batch: Vec<Op<'_>> = valid
        .iter()
        .map(|o| match o {
            Queued::Claim {
                resource,
                scope,
                key,
                quota,
                horizon_ms,
                ..
            } => Op::Claim(ClaimReq {
                resource,
                target: scope,
                key,
                quota: usize::try_from(*quota).unwrap_or(usize::MAX),
                horizon_ms: *horizon_ms,
            }),
            Queued::Release {
                resource,
                scope,
                key,
            } => Op::Release {
                resource,
                target: scope,
                key,
            },
        })
        .collect();
    let results = lock(table).apply_batch(&batch, wall_ms());
    for (o, r) in valid.iter().zip(results.iter()) {
        if let Queued::Claim { id, resource, .. } = o {
            let out = outcome(r);
            if let Err(IdemError::WorldFull) = r {
                tracing::warn!(target: "vn::security", r#type = "svc.idem_full", action = "refuse", rule = "P3", resource = %resource, "the world's owner-key table is full: owner-keyed calls are refused");
            }
            answers.push((*id, out));
        }
    }
    answers
}

/// The store's side: answers claims and applies releases on `lane` from `table` until the lane closes (call on a tokio
/// runtime). Group-commits what arrives within [`BATCH_WINDOW`] (≤ [`BATCH_MAX`] records).
pub async fn serve(lane: Lane, table: Arc<Mutex<IdemTable>>) {
    let Lane { tx, mut rx, .. } = lane;
    let to_queued = |m: LaneMsg| match m {
        LaneMsg::IdemClaim {
            id,
            resource,
            scope,
            key,
            quota,
            horizon_ms,
        } => Some(Queued::Claim {
            id: Some(id),
            resource,
            scope,
            key,
            quota,
            horizon_ms,
        }),
        LaneMsg::IdemRelease {
            resource,
            scope,
            key,
        } => Some(Queued::Release {
            resource,
            scope,
            key,
        }),
        _ => {
            tracing::debug!("idem lane: unexpected message from services ignored");
            None
        }
    };
    while let Some(first) = rx.recv().await {
        let mut ops: Vec<Queued> = to_queued(first).into_iter().collect();
        let window = tokio::time::sleep(BATCH_WINDOW);
        tokio::pin!(window);
        while ops.len() < BATCH_MAX {
            tokio::select! {
                m = rx.recv() => match m {
                    Some(m) => ops.extend(to_queued(m)),
                    None => break,
                },
                () = &mut window => break,
            }
        }
        if ops.is_empty() {
            continue;
        }
        let t = table.clone();
        let answers = tokio::task::spawn_blocking(move || apply(&t, ops))
            .await
            .unwrap_or_default();
        for (id, outcome) in answers {
            if let Some(id) = id {
                let _ = tx.send(&LaneMsg::IdemAnswer { id, outcome });
            }
        }
    }
}

/// Claims on a table directly (blocking: one fsync; the one-process layout).
pub fn claim_local(
    table: &Mutex<IdemTable>,
    resource: &str,
    scope: &str,
    key: &[u8],
    quota: u64,
    horizon_ms: u64,
) -> IdemOutcome {
    let op = Queued::Claim {
        id: Some(0),
        resource: resource.to_owned(),
        scope: scope.to_owned(),
        key: key.to_vec(),
        quota,
        horizon_ms,
    };
    apply(table, vec![op])
        .into_iter()
        .next()
        .map_or(IdemOutcome::Failed, |(_, o)| o)
}

#[derive(Default)]
struct Remote {
    lane: Option<(u64, LaneTx)>,
    pending: HashMap<u64, oneshot::Sender<IdemOutcome>>,
}

#[derive(Clone)]
enum Backend {
    Local(Arc<Mutex<IdemTable>>),
    Remote(Arc<Mutex<Remote>>),
}

/// The services node's side.
#[derive(Clone)]
pub struct IdemClient {
    backend: Backend,
    next: Arc<AtomicU64>,
}

impl core::fmt::Debug for IdemClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdemClient").finish_non_exhaustive()
    }
}

impl IdemClient {
    /// The one-process layout: the store's table in this process.
    pub fn local(table: Arc<Mutex<IdemTable>>) -> Self {
        Self {
            backend: Backend::Local(table),
            next: Arc::new(AtomicU64::new(1)),
        }
    }

    /// The child layout: claims over the lane the supervisor passes ([`IdemClient::attach`]).
    pub fn remote() -> Self {
        Self {
            backend: Backend::Remote(Arc::new(Mutex::new(Remote::default()))),
            next: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Uses `lane` to the (new) store from now on (call on a tokio runtime); claims on the old one fail.
    pub fn attach(&self, lane: Lane) {
        let Backend::Remote(remote) = &self.backend else {
            return;
        };
        let Lane { tx, mut rx, .. } = lane;
        let generation = self.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut g = lock(remote);
            g.lane = Some((generation, tx));
            for (_, w) in g.pending.drain() {
                let _ = w.send(IdemOutcome::Failed);
            }
        }
        let remote = remote.clone();
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if let LaneMsg::IdemAnswer { id, outcome } = m
                    && let Some(w) = lock(&remote).pending.remove(&id)
                {
                    let _ = w.send(outcome);
                }
            }
            let mut g = lock(&remote);
            if g.lane.as_ref().is_some_and(|(n, _)| *n == generation) {
                g.lane = None;
                for (_, w) in g.pending.drain() {
                    let _ = w.send(IdemOutcome::Failed);
                }
            }
        });
    }

    /// Claims `key` of `resource` at `scope` with that resource's `quota` and `horizon_ms`; the answer arrives on the
    /// returned receiver (never blocks the caller).
    pub fn claim(
        &self,
        resource: &str,
        scope: &str,
        key: &[u8],
        quota: u64,
        horizon_ms: u64,
    ) -> oneshot::Receiver<IdemOutcome> {
        let (tx, rx) = oneshot::channel();
        if resource.len() > MAX_SCOPE
            || scope.len() > MAX_SCOPE
            || key.is_empty()
            || key.len() > MAX_KEY
        {
            let _ = tx.send(IdemOutcome::Failed);
            return rx;
        }
        match &self.backend {
            Backend::Local(t) => {
                let (t, resource, scope, key) = (
                    t.clone(),
                    resource.to_owned(),
                    scope.to_owned(),
                    key.to_vec(),
                );
                let run = move || claim_local(&t, &resource, &scope, &key, quota, horizon_ms);
                match tokio::runtime::Handle::try_current() {
                    Ok(h) => {
                        h.spawn_blocking(move || {
                            let _ = tx.send(run());
                        });
                    }
                    Err(_) => {
                        let _ = tx.send(run());
                    }
                }
            }
            Backend::Remote(r) => {
                let id = self.next.fetch_add(1, Ordering::Relaxed);
                let mut g = lock(r);
                let sent = match &g.lane {
                    Some((_, lane)) if g.pending.len() < MAX_PENDING => lane
                        .send(&LaneMsg::IdemClaim {
                            id,
                            resource: resource.to_owned(),
                            scope: scope.to_owned(),
                            key: key.to_vec(),
                            quota,
                            horizon_ms,
                        })
                        .is_ok(),
                    _ => false,
                };
                if sent {
                    g.pending.insert(id, tx);
                } else {
                    let _ = tx.send(IdemOutcome::Failed);
                }
            }
        }
        rx
    }

    /// Releases the claim of a call answered "not run" before its turn started (not awaited; lane order puts it after
    /// the claim).
    pub fn release(&self, resource: &str, scope: &str, key: &[u8]) {
        if key.is_empty() || key.len() > MAX_KEY {
            return;
        }
        match &self.backend {
            Backend::Local(t) => {
                let op = Queued::Release {
                    resource: resource.to_owned(),
                    scope: scope.to_owned(),
                    key: key.to_vec(),
                };
                let t = t.clone();
                match tokio::runtime::Handle::try_current() {
                    Ok(h) => {
                        h.spawn_blocking(move || apply(&t, vec![op]));
                    }
                    Err(_) => {
                        apply(&t, vec![op]);
                    }
                }
            }
            Backend::Remote(r) => {
                let g = lock(r);
                if let Some((_, lane)) = &g.lane {
                    let _ = lane.send(&LaneMsg::IdemRelease {
                        resource: resource.to_owned(),
                        scope: scope.to_owned(),
                        key: key.to_vec(),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: u64 = vn_store::idem::DEFAULT_QUOTA as u64;
    const H: u64 = vn_store::idem::DEFAULT_HORIZON_MS;

    async fn ask(c: &IdemClient, resource: &str, key: &[u8]) -> IdemOutcome {
        tokio::time::timeout(
            Duration::from_secs(5),
            c.claim(resource, "shop/orders", key, Q, H),
        )
        .await
        .unwrap()
        .unwrap()
    }

    /// P3 across services-node restarts: an owner key claimed through one services node is still claimed when a
    /// restarted node (a new client on a new lane) presents it again: the call is refused, never run twice. Without a
    /// store lane a claim fails ("not run": retried) instead of running unguarded.
    #[tokio::test]
    async fn owner_keys_claimed_before_a_services_node_restart_are_refused_after_it() {
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(IdemTable::open(d.path(), wall_ms()).unwrap()));
        let first = IdemClient::remote();
        assert_eq!(
            ask(&first, "ui", b"k1").await,
            IdemOutcome::Failed,
            "no lane yet"
        );
        let (s, c) = crate::lane::mem_pair();
        tokio::spawn(serve(s, table.clone()));
        first.attach(c);
        assert_eq!(ask(&first, "ui", b"k1").await, IdemOutcome::Fresh);
        assert_eq!(ask(&first, "ui", b"k1").await, IdemOutcome::Seen);
        // Another calling resource with the same key is another key.
        assert_eq!(ask(&first, "other", b"k1").await, IdemOutcome::Fresh);
        // The services node is killed: its client and lane end. The restarted node gets a new lane.
        drop(first);
        let second = IdemClient::remote();
        let (s, c) = crate::lane::mem_pair();
        tokio::spawn(serve(s, table.clone()));
        second.attach(c);
        assert_eq!(
            ask(&second, "ui", b"k1").await,
            IdemOutcome::Seen,
            "a call that may have run before the restart is never run again"
        );
        assert_eq!(ask(&second, "ui", b"k2").await, IdemOutcome::Fresh);
        // A release over the lane lands after its claim: a retry of the released call runs.
        second.release("ui", "shop/orders", b"k2");
        let mut released = false;
        for _ in 0..100 {
            if ask(&second, "ui", b"k2").await == IdemOutcome::Fresh {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(released, "the released key was claimable again");
        // The store restarts too: the table is reopened from disk.
        drop(table);
        let table = Arc::new(Mutex::new(IdemTable::open(d.path(), wall_ms()).unwrap()));
        let local = IdemClient::local(table);
        assert_eq!(ask(&local, "ui", b"k1").await, IdemOutcome::Seen);
        assert_eq!(ask(&local, "ui", b"k3").await, IdemOutcome::Fresh);
    }

    /// Group commit: many claims sent at once are applied in a few batches, and a hostile resource's burst is
    /// interleaved with another resource's claims.
    #[tokio::test]
    async fn claims_sent_together_are_group_committed() {
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(IdemTable::open(d.path(), wall_ms()).unwrap()));
        let client = IdemClient::remote();
        let (s, c) = crate::lane::mem_pair();
        tokio::spawn(serve(s, table.clone()));
        client.attach(c);
        let mut rxs = Vec::new();
        for i in 0..300u32 {
            let r = if i % 10 == 0 { "honest" } else { "hostile" };
            rxs.push(client.claim(r, "shop/orders", &i.to_le_bytes(), Q, H));
        }
        for rx in rxs {
            let o = tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(o, IdemOutcome::Fresh);
        }
        assert_eq!(lock(&table).len(), 300);
        let order = round_robin(vec![
            Queued::Release {
                resource: "a".into(),
                scope: "s".into(),
                key: vec![1],
            },
            Queued::Release {
                resource: "a".into(),
                scope: "s".into(),
                key: vec![2],
            },
            Queued::Release {
                resource: "b".into(),
                scope: "s".into(),
                key: vec![3],
            },
        ]);
        let resources: Vec<&str> = order.iter().map(Queued::resource).collect();
        assert_eq!(resources, vec!["a", "b", "a"]);
    }

    #[tokio::test]
    async fn a_full_resource_refuses_its_new_calls() {
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(IdemTable::open(d.path(), wall_ms()).unwrap()));
        let c = IdemClient::local(table);
        let ask_q = |key: &'static [u8]| c.claim("tiny", "shop/orders", key, 1, H);
        assert_eq!(ask_q(b"a").await.unwrap(), IdemOutcome::Fresh);
        assert_eq!(ask_q(b"b").await.unwrap(), IdemOutcome::Full);
        assert_eq!(ask_q(b"a").await.unwrap(), IdemOutcome::Seen);
        // Another resource is not refused.
        assert_eq!(ask(&c, "big", b"b").await, IdemOutcome::Fresh);
    }
}
