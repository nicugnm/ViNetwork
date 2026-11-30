// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `auth` side of `front` (contracts rev 3 §3.1: `front` terminates HTTPS and "forwards parsed requests";
//! ADR-0002 §D2.6, §D3; J2 "everything answers at login over HTTPS; nothing waits in-world").
//!
//! `front` (edge domain, `vn-front`) parses and size-caps HTTPS requests and forwards them; it never decides
//! anything. This module is what it forwards to, and it re-validates everything ([`crate::join::JoinService`]
//! bounds every field again): a compromised `front` can only replay what it saw, and every proof is single-use.
//!
//! | `front` route | here | answer |
//! |---|---|---|
//! | `POST /v1/join/nonce` | [`FrontApi::join_nonce`] | a single-use join nonce (J1) |
//! | `POST /v1/join` | [`FrontApi::begin_join`] | admitted, denied, or **pending** with a join id and progress |
//! | `POST /v1/join/poll` | [`FrontApi::poll_join`] | the same, after waiting up to the poll budget |
//! | `POST /v1/resume/nonce` | [`FrontApi::resume_nonce`] | a single-use resume nonce (T5) |
//! | `POST /v1/resume` | [`FrontApi::resume`] | resumed (fresh token, next ticket) or refused |
//!
//! **Deferral at login (J3, J4).** A join that the owner hook defers, or that waits on the wait-list, does not hold
//! an HTTP request for minutes: [`FrontApi::begin_join`] waits at most `wait` (2 s by default `[INVENTED]`), then
//! answers *pending* with a random 128-bit join id and the current [`JoinProgress`] (the deferral message or the
//! wait-list position). The client long-polls [`FrontApi::poll_join`] (≤20 s per poll `[INVENTED]`, below
//! `front`'s 30 s idle limit) until the join is admitted or denied. The join keeps running in `auth` meanwhile.
//! The id is a bearer secret for the outcome (it carries the connect token), as unguessable as a token.
//!
//! Bounds: at most [`FrontApiConfig::max_pending`] joins in flight (beyond: `unavailable`); a finished outcome
//! nobody collects within [`FrontApiConfig::result_ttl`] is dropped and, if it was admitted, its session is ended
//! at once so the slot frees.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use vn_types::UnixMillis;

use crate::hook::JoinProgress;
use crate::join::{Denial, JoinOutcome, JoinRequest, JoinService, ResumeOutcome, ResumeRequest};
use crate::keys::os_random;
use crate::nonce::{AuthNonce, NonceError};

/// Join id length (128-bit, random).
pub const JOIN_ID_BYTES: usize = 16;
/// Default wait of `begin_join` before answering *pending* `[INVENTED]`.
pub const DEFAULT_JOIN_WAIT: Duration = Duration::from_secs(2);
/// Longest wait of one poll `[INVENTED]` (below `front`'s 30 s idle limit, ADR-0002 §D2.6).
pub const MAX_POLL_WAIT: Duration = Duration::from_secs(20);
/// Suggested client poll interval when a poll returns at once `[INVENTED]`.
pub const POLL_AFTER: Duration = Duration::from_secs(1);

/// A pending join's id (bearer secret for its outcome).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct JoinId(pub [u8; JOIN_ID_BYTES]);

impl core::fmt::Debug for JoinId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("JoinId(…)")
    }
}

/// Limits of the pending-join registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrontApiConfig {
    /// Joins in flight at once `[INVENTED]` (wait-list bound plus headroom by default).
    pub max_pending: usize,
    /// How long a finished outcome waits for its poll `[INVENTED]`.
    pub result_ttl: Duration,
}

impl Default for FrontApiConfig {
    fn default() -> Self {
        Self {
            max_pending: crate::capacity::DEFAULT_MAX_WAITLIST.saturating_add(2_048),
            result_ttl: Duration::from_secs(60),
        }
    }
}

/// The answer to `/join` or `/join/poll`.
#[derive(Debug)]
pub enum FrontJoinReply {
    /// Finished: admitted or denied.
    Done(JoinOutcome),
    /// Still running: poll with `id`.
    Pending {
        /// The join id.
        id: JoinId,
        /// What the client shows meanwhile (deferral message or wait-list position).
        progress: JoinProgress,
    },
    /// No such join (unknown, already collected, or dropped after its result TTL).
    UnknownJoin,
}

struct Entry {
    progress: watch::Receiver<JoinProgress>,
    done: watch::Receiver<bool>,
    outcome: Mutex<Option<JoinOutcome>>,
    finished_at: Mutex<Option<UnixMillis>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What `front` forwards to (the integrator puts a bus endpoint or, in the dev profile, a direct call between).
pub struct FrontApi {
    svc: Arc<JoinService>,
    cfg: FrontApiConfig,
    pending: Mutex<HashMap<JoinId, Arc<Entry>>>,
}

impl core::fmt::Debug for FrontApi {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrontApi")
            .field("pending", &lock(&self.pending).len())
            .finish_non_exhaustive()
    }
}

impl FrontApi {
    /// The front API over `svc`.
    pub fn new(svc: Arc<JoinService>, cfg: FrontApiConfig) -> Self {
        Self {
            svc,
            cfg,
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// The join service.
    pub fn service(&self) -> &Arc<JoinService> {
        &self.svc
    }

    /// Joins in flight or waiting for their poll.
    pub fn pending_len(&self) -> usize {
        lock(&self.pending).len()
    }

    /// `POST /v1/join/nonce`.
    pub fn join_nonce(&self) -> Result<AuthNonce, NonceError> {
        self.svc.nonce()
    }

    /// `POST /v1/resume/nonce`.
    pub fn resume_nonce(&self) -> Result<AuthNonce, NonceError> {
        self.svc.resume_nonce()
    }

    /// `POST /v1/resume`.
    pub fn resume(&self, req: ResumeRequest) -> ResumeOutcome {
        self.svc.resume(req)
    }

    /// `POST /v1/join`: starts the join and waits at most `wait` for it (must run inside a Tokio runtime).
    pub async fn begin_join(&self, req: JoinRequest, wait: Duration) -> FrontJoinReply {
        let mut raw = [0u8; JOIN_ID_BYTES];
        if os_random(&mut raw).is_err() {
            return FrontJoinReply::Done(JoinOutcome::Denied(Denial::Unavailable));
        }
        let id = JoinId(raw);
        let (ptx, prx) = watch::channel(JoinProgress::Checking);
        let (dtx, drx) = watch::channel(false);
        let entry = Arc::new(Entry {
            progress: prx,
            done: drx,
            outcome: Mutex::new(None),
            finished_at: Mutex::new(None),
        });
        {
            let mut p = lock(&self.pending);
            if p.len() >= self.cfg.max_pending {
                drop(p);
                tracing::warn!("auth: too many joins in flight; refusing");
                return FrontJoinReply::Done(JoinOutcome::Denied(Denial::Unavailable));
            }
            p.insert(id, entry.clone());
        }
        let svc = self.svc.clone();
        let task_entry = entry.clone();
        tokio::spawn(async move {
            // Keep the progress sender alive until `done` is set, so a poller never sees a closed progress channel
            // before the outcome.
            let ptx = Arc::new(ptx);
            let outcome = svc.join(req, Some(ptx.clone())).await;
            *lock(&task_entry.outcome) = Some(outcome);
            *lock(&task_entry.finished_at) = Some(svc.now());
            dtx.send_replace(true);
            drop(ptx);
        });
        self.wait_on(id, &entry, wait.min(MAX_POLL_WAIT)).await
    }

    /// `POST /v1/join/poll`: waits at most `wait` (capped at [`MAX_POLL_WAIT`]) for the join to finish or its
    /// progress to change.
    pub async fn poll_join(&self, id: JoinId, wait: Duration) -> FrontJoinReply {
        let Some(entry) = lock(&self.pending).get(&id).cloned() else {
            return FrontJoinReply::UnknownJoin;
        };
        self.wait_on(id, &entry, wait.min(MAX_POLL_WAIT)).await
    }

    async fn wait_on(&self, id: JoinId, entry: &Arc<Entry>, wait: Duration) -> FrontJoinReply {
        let mut done = entry.done.clone();
        let mut progress = entry.progress.clone();
        progress.mark_unchanged();
        if !*done.borrow() {
            let _ = tokio::time::timeout(wait, async {
                tokio::select! {
                    r = done.wait_for(|d| *d) => { let _ = r; }
                    r = progress.changed() => { let _ = r; }
                }
            })
            .await;
        }
        if *entry.done.borrow() {
            let outcome = lock(&entry.outcome).take();
            lock(&self.pending).remove(&id);
            return match outcome {
                Some(o) => FrontJoinReply::Done(o),
                // Another poll of the same id collected it first.
                None => FrontJoinReply::UnknownJoin,
            };
        }
        let current = entry.progress.borrow().clone();
        FrontJoinReply::Pending {
            id,
            progress: current,
        }
    }

    /// Housekeeping (about once per second, next to [`JoinService::tick`]): drops finished outcomes nobody
    /// collected within the result TTL and ends their sessions.
    pub fn tick(&self) -> usize {
        let now = self.svc.now();
        let ttl = self.cfg.result_ttl;
        let stale: Vec<(JoinId, Arc<Entry>)> = {
            let mut p = lock(&self.pending);
            let ids: Vec<JoinId> = p
                .iter()
                .filter(|(_, e)| {
                    lock(&e.finished_at).is_some_and(|at| now.saturating_since(at) >= ttl)
                })
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter()
                .filter_map(|id| p.remove(&id).map(|e| (id, e)))
                .collect()
        };
        let n = stale.len();
        for (_, e) in stale {
            if let Some(JoinOutcome::Admitted(g)) = lock(&e.outcome).take() {
                tracing::info!(
                    session = g.session.get(),
                    "auth: join outcome never collected; session ended"
                );
                self.svc.session_ended(g.session);
            }
        }
        n
    }
}
