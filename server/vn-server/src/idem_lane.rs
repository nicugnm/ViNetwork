// SPDX-License-Identifier: MIT OR Apache-2.0
//! Durable idempotency keys of service calls across services-node restarts (contracts §5.3 P3; runtime-architect
//! ruling 5, wave 5): the services node claims each new call's key in the store's table
//! ([`vn_store::idem::IdemTable`], `data/store/idem/`) **before** the call runs, so a call that may have run before a
//! services-node crash is refused rather than run again, and a full table refuses new calls instead of evicting.
//!
//! ```text
//! services: Node::call ── IdemClient::claim ──lane: IdemClaim{id, scope, key}──► store: serve(lane, table)
//!                                           ◄── IdemAnswer{id, fresh | seen | full | failed} ──
//! ```
//!
//! The lane is a `crate::lane` pair the supervisor passes to `store` and `services` (child layout, `[INVENTED]`
//! interim like the auth lanes; NEEDS network-architect for a catalogue type); the one-process layout calls the
//! table directly ([`IdemClient::local`]). Without a store (it restarted) a claim fails and the call is answered "not
//! run, retry", which the caller retries under the same CallId and attempt.
//!
//! **Keys.** `scope` = the service name, `key` = the CallId (16 bytes). Owner idempotency keys (`opts.idem`,
//! `vn.durableKey`) use the same table once `ServiceCall` carries them (NEEDS vn-bus owner).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use vn_store::idem::{Claim, IdemError, IdemTable};

use crate::lane::{Lane, LaneMsg, LaneTx};

/// Largest scope (bytes).
pub const MAX_SCOPE: usize = 256;
/// Largest key (bytes; `vn:services` keys are ≤ 256).
pub const MAX_KEY: usize = 256;
/// Claims in flight per services node `[INVENTED]`.
pub const MAX_PENDING: usize = 4096;

/// The outcome of a claim on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdemOutcome {
    /// First claim: run.
    Fresh,
    /// Claimed before (may have run): never run again.
    Seen,
    /// The table is full: refuse the new call.
    Full,
    /// Not durable (I/O error, no table): not run; the caller may retry.
    Failed,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wall_ms() -> u64 {
    vn_types::UnixMillis::now().get()
}

/// Claims on a table (blocking: one fsync).
pub fn claim_local(table: &Mutex<IdemTable>, scope: &[u8], key: &[u8]) -> IdemOutcome {
    if scope.len() > MAX_SCOPE || key.len() > MAX_KEY {
        return IdemOutcome::Failed;
    }
    match lock(table).claim(scope, key, wall_ms()) {
        Ok(Claim::Fresh) => IdemOutcome::Fresh,
        Ok(Claim::Seen { .. }) => IdemOutcome::Seen,
        Err(IdemError::Full) => {
            tracing::warn!(target: "vn::security", r#type = "svc.idem_full", action = "refuse", "idempotency-key table full: new service calls are refused (P3)");
            IdemOutcome::Full
        }
        Err(IdemError::Io(e)) => {
            tracing::error!(error = %e, "idempotency log not written: the call is not run");
            IdemOutcome::Failed
        }
    }
}

/// The store's side: answers claims on `lane` from `table` until the lane closes (call on a tokio runtime).
pub async fn serve(lane: Lane, table: Arc<Mutex<IdemTable>>) {
    let Lane { tx, mut rx, .. } = lane;
    while let Some(m) = rx.recv().await {
        let LaneMsg::IdemClaim { id, scope, key } = m else {
            tracing::debug!("idem lane: unexpected message from services ignored");
            continue;
        };
        let t = table.clone();
        let outcome = tokio::task::spawn_blocking(move || claim_local(&t, scope.as_bytes(), &key))
            .await
            .unwrap_or(IdemOutcome::Failed);
        let _ = tx.send(&LaneMsg::IdemAnswer { id, outcome });
    }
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

    /// Claims `key` in `scope`; the answer arrives on the returned receiver (never blocks the caller).
    pub fn claim(&self, scope: &str, key: &[u8]) -> oneshot::Receiver<IdemOutcome> {
        let (tx, rx) = oneshot::channel();
        if scope.len() > MAX_SCOPE || key.len() > MAX_KEY {
            let _ = tx.send(IdemOutcome::Failed);
            return rx;
        }
        match &self.backend {
            Backend::Local(t) => {
                let (t, scope, key) = (t.clone(), scope.to_owned(), key.to_vec());
                match tokio::runtime::Handle::try_current() {
                    Ok(h) => {
                        h.spawn_blocking(move || {
                            let _ = tx.send(claim_local(&t, scope.as_bytes(), &key));
                        });
                    }
                    Err(_) => {
                        let _ = tx.send(claim_local(&t, scope.as_bytes(), &key));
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
                            scope: scope.to_owned(),
                            key: key.to_vec(),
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
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    async fn ask(c: &IdemClient, key: &[u8]) -> IdemOutcome {
        tokio::time::timeout(Duration::from_secs(5), c.claim("shop/orders", key))
            .await
            .unwrap()
            .unwrap()
    }

    /// Item 5 (RA ruling 5, P3 across services-node restarts): a key claimed through one services node is still
    /// claimed when a restarted node (a new client on a new lane) presents it again: the call is refused, never
    /// run twice. Without a store lane a claim fails ("not run": retried) instead of running unguarded.
    #[tokio::test]
    async fn keys_claimed_before_a_services_node_restart_are_refused_after_it() {
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(IdemTable::open(d.path(), wall_ms()).unwrap()));
        let first = IdemClient::remote();
        assert_eq!(
            ask(&first, b"call-1").await,
            IdemOutcome::Failed,
            "no lane yet"
        );
        let (s, c) = crate::lane::mem_pair();
        tokio::spawn(serve(s, table.clone()));
        first.attach(c);
        assert_eq!(ask(&first, b"call-1").await, IdemOutcome::Fresh);
        assert_eq!(ask(&first, b"call-1").await, IdemOutcome::Seen);
        // The services node is killed: its client and lane end. The restarted node gets a new lane.
        drop(first);
        let second = IdemClient::remote();
        let (s, c) = crate::lane::mem_pair();
        tokio::spawn(serve(s, table.clone()));
        second.attach(c);
        assert_eq!(
            ask(&second, b"call-1").await,
            IdemOutcome::Seen,
            "a call that may have run before the restart is never run again"
        );
        assert_eq!(ask(&second, b"call-2").await, IdemOutcome::Fresh);
        // The store restarts too: the table is reopened from disk.
        drop(table);
        let table = Arc::new(Mutex::new(IdemTable::open(d.path(), wall_ms()).unwrap()));
        let local = IdemClient::local(table);
        assert_eq!(ask(&local, b"call-2").await, IdemOutcome::Seen);
        assert_eq!(ask(&local, b"call-3").await, IdemOutcome::Fresh);
    }

    #[tokio::test]
    async fn a_full_table_refuses_new_calls() {
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(
            IdemTable::open_with(d.path(), wall_ms(), 1).unwrap(),
        ));
        let c = IdemClient::local(table);
        assert_eq!(ask(&c, b"a").await, IdemOutcome::Fresh);
        assert_eq!(ask(&c, b"b").await, IdemOutcome::Full);
        assert_eq!(ask(&c, b"a").await, IdemOutcome::Seen);
    }
}
