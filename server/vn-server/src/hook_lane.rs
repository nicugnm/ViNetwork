// SPDX-License-Identifier: MIT OR Apache-2.0
//! The owner's J3/J4 login hooks across processes (contracts §5.20 J3, J4; ADR-0004 rev 4.2 §d.4.1): `auth` (core)
//! asks the services node (script) over a lane (`crate::lane`, `[INVENTED]` interim like the other auth lanes, NEEDS
//! network-architect for catalogue types).
//!
//! ```text
//! auth: JoinService ── LaneHooks ──lane: Hook{id, call}──► serve(lane, ScriptHooks) ──► HookHost (service executor)
//!                     ◄── HookReply{id, deferred | decision | rank | error} ──
//! ```
//!
//! - `auth`'s [`LaneHooks`] implements `ConnectionHook` and `WaitlistHook`. Calls in flight are bounded
//!   ([`MAX_PENDING`]); without a lane (no services node yet, or it restarted) a call fails at once and
//!   `JoinService`'s fail policy decides. A new lane (a restarted `auth` or services child) replaces the old one; the
//!   calls of the old one fail.
//! - The services side ([`serve`]) runs each call through the local [`crate::hooks::ScriptHooks`] with a
//!   `PendingJoin` whose deferrals (`join:defer` / `join:update`, J3) travel back as `Deferred` replies before the
//!   decision; `auth` applies them to its own `PendingJoin` (newest wins, invalid text → its default).
//! - Deadlines (20 s decision, 5 min deferral) stay with `JoinService`: it drops the call's future, and the pending
//!   entry goes with it.
//! - Both ends treat the other as untrusted input: texts are cut ([`crate::lane::short_text`]), claims re-checked,
//!   unknown ids ignored. Card messages are refused (as `auth` refuses them until the card schema exists).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};
use vn_auth::hook::{
    ConnectionHook, HookDecision, HookError, HookRequest, JoinProgress, Message, PendingJoin,
};
use vn_types::{PlayerId, UnixMillis};

use crate::lane::{Lane, LaneMsg, LaneTx, short_text};

/// Hook calls in flight on one `auth` at most `[INVENTED]` (`crate::hooks::HOOK_QUEUE`).
pub const MAX_PENDING: usize = crate::hooks::HOOK_QUEUE;
/// Claims per call at most `[INVENTED]`.
pub const MAX_CLAIMS: usize = 32;

/// A hook call (auth → services).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "k")]
pub enum HookCall {
    /// `connection.request` (J3).
    Request {
        /// The player.
        player: u64,
        /// Identity claims `(key, value)`.
        claims: Vec<(String, String)>,
        /// The client build.
        build: String,
    },
    /// `connection.waitlist` (J4).
    Waitlist {
        /// The player.
        player: u64,
        /// When it joined the wait-list (Unix ms).
        since_ms: u64,
    },
}

/// A hook reply (services → auth).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "k")]
pub enum HookReply {
    /// The handler deferred the join (or updated its message); not final.
    Deferred {
        /// The message text (empty: `auth`'s default).
        text: String,
    },
    /// Accept.
    Accept,
    /// Deny with a text.
    Deny {
        /// The text.
        text: String,
    },
    /// A wait-list rank.
    Rank {
        /// The rank.
        rank: i32,
    },
    /// The hook failed (no handler, a fault, a card message): the fail policy decides.
    Error {
        /// Why.
        text: String,
    },
    /// No hook is configured on the services node (no resource there holds `connection.hook`): `auth` runs the
    /// join as without a hook (J3) and a full world answers `world_full` (J4). Grants nothing an `Accept` would not.
    NotConfigured,
}

enum Waiter {
    Request(
        oneshot::Sender<Result<HookDecision, HookError>>,
        PendingJoin,
    ),
    Waitlist(oneshot::Sender<Result<i32, HookError>>),
}

#[derive(Default)]
struct Inner {
    lane: Option<(u64, LaneTx)>,
    pending: HashMap<u64, (u64, Waiter)>,
}

/// `auth`'s end: the owner hooks served by the services node over a lane.
///
/// **Configured** (R0-5, contracts J3): fixed by `auth`'s `[connection]` at construction. Not configured: `auth`
/// never asks the lane and every call answers `NotConfigured` at once (the join runs without step 4, whether or not a
/// services node is up). Configured: no lane, a closed lane and a `NotConfigured` answer from the services node are
/// all failures of the configured hook (the fail policy decides).
#[derive(Clone, Default)]
pub struct LaneHooks {
    inner: Arc<Mutex<Inner>>,
    next: Arc<AtomicU64>,
    configured: bool,
}

impl core::fmt::Debug for LaneHooks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LaneHooks").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes a pending call when its future is dropped (`JoinService`'s deadlines).
struct Forget(Arc<Mutex<Inner>>, u64);

impl Drop for Forget {
    fn drop(&mut self) {
        lock(&self.0).pending.remove(&self.1);
    }
}

impl LaneHooks {
    /// No lane yet (every call of a configured hook fails until [`LaneHooks::attach`]); `configured` from
    /// `[connection]` ([`crate::hooks::ConnectionSection::configured`]).
    pub fn new(configured: bool) -> Self {
        Self {
            configured,
            ..Self::default()
        }
    }

    /// As the owner hooks `crate::front` passes to `JoinService`.
    pub fn owner_hooks(&self) -> crate::front::OwnerHooks {
        crate::front::OwnerHooks {
            request: Some(Arc::new(self.clone())),
            waitlist: Some(Arc::new(self.clone())),
        }
    }

    /// Uses `lane` to the (new) services node from now on and reads its replies (call on a tokio runtime). Calls
    /// waiting on the previous lane fail.
    pub fn attach(&self, lane: Lane) {
        let Lane { tx, mut rx, .. } = lane;
        let generation = self.next.fetch_add(1, Ordering::Relaxed);
        let old: Vec<Waiter> = {
            let mut g = lock(&self.inner);
            g.lane = Some((generation, tx));
            let ids: Vec<u64> = g.pending.keys().copied().collect();
            ids.into_iter()
                .filter_map(|id| g.pending.remove(&id).map(|(_, w)| w))
                .collect()
        };
        for w in old {
            fail(w, "the services node changed");
        }
        let inner = self.inner.clone();
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                let LaneMsg::HookReply { id, reply } = m else {
                    tracing::debug!("hook lane: unexpected message from services ignored");
                    continue;
                };
                let mut g = lock(&inner);
                match reply {
                    HookReply::Deferred { text } => {
                        if let Some((_, Waiter::Request(_, join))) = g.pending.get(&id) {
                            join.update(Message::Text(short_text(&text)));
                        }
                    }
                    final_reply => {
                        if let Some((_, w)) = g.pending.remove(&id) {
                            drop(g);
                            answer(w, final_reply);
                        }
                    }
                }
            }
            // The services side went away: fail what waits on this lane (a newer lane keeps its own calls).
            let mut g = lock(&inner);
            if g.lane.as_ref().is_some_and(|(gen_, _)| *gen_ == generation) {
                g.lane = None;
            }
            tracing::info!("hook lane to the services node closed");
        });
    }

    fn submit(&self, call: HookCall, waiter: Waiter) -> Result<Forget, Waiter> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut g = lock(&self.inner);
        let Some((generation, tx)) = g.lane.clone() else {
            return Err(waiter);
        };
        if g.pending.len() >= MAX_PENDING {
            return Err(waiter);
        }
        if tx.send(&LaneMsg::Hook { id, call }).is_err() {
            return Err(waiter);
        }
        g.pending.insert(id, (generation, waiter));
        Ok(Forget(self.inner.clone(), id))
    }
}

fn fail(w: Waiter, why: &str) {
    match w {
        Waiter::Request(tx, _) => {
            let _ = tx.send(Err(HookError::Failed(why.to_owned())));
        }
        Waiter::Waitlist(tx) => {
            let _ = tx.send(Err(HookError::Failed(why.to_owned())));
        }
    }
}

fn answer(w: Waiter, r: HookReply) {
    match (w, r) {
        (Waiter::Request(tx, _), HookReply::Accept) => {
            let _ = tx.send(Ok(HookDecision::Accept));
        }
        (Waiter::Request(tx, _), HookReply::Deny { text }) => {
            let _ = tx.send(Ok(HookDecision::Deny(Message::Text(short_text(&text)))));
        }
        (Waiter::Waitlist(tx), HookReply::Rank { rank }) => {
            let _ = tx.send(Ok(rank));
        }
        // R0-5: only a configured hook asks the lane, so "not configured" there is the named handler missing (not
        // loaded, never registered): a failure under the fail policy, never an admission without step 4.
        (w, HookReply::NotConfigured) => fail(
            w,
            "the configured connection hook has no handler on the services node",
        ),
        (w, HookReply::Error { text }) => fail(w, &short_text(&text)),
        (w, _) => fail(w, "the services node answered the wrong kind of reply"),
    }
}

impl ConnectionHook for LaneHooks {
    fn on_request(
        &self,
        req: HookRequest,
        join: PendingJoin,
    ) -> vn_auth::identity::BoxFuture<'static, Result<HookDecision, HookError>> {
        if !self.configured {
            return Box::pin(core::future::ready(Err(HookError::NotConfigured)));
        }
        let (tx, rx) = oneshot::channel();
        let call = HookCall::Request {
            player: req.player.get(),
            claims: req.claims.into_iter().map(|c| (c.key, c.value)).collect(),
            build: req.build,
        };
        let queued = self.submit(call, Waiter::Request(tx, join));
        Box::pin(async move {
            let _forget = match queued {
                Ok(f) => f,
                Err(_) => {
                    return Err(HookError::Failed(
                        "no services node serves the connection hooks".into(),
                    ));
                }
            };
            rx.await.map_err(|_| HookError::Aborted)?
        })
    }
}

impl vn_auth::WaitlistHook for LaneHooks {
    fn on_waitlist(
        &self,
        player: PlayerId,
        since: UnixMillis,
    ) -> vn_auth::identity::BoxFuture<'static, Result<i32, HookError>> {
        if !self.configured {
            return Box::pin(core::future::ready(Err(HookError::NotConfigured)));
        }
        let (tx, rx) = oneshot::channel();
        let call = HookCall::Waitlist {
            player: player.get(),
            since_ms: since.get(),
        };
        let queued = self.submit(call, Waiter::Waitlist(tx));
        Box::pin(async move {
            let _forget = match queued {
                Ok(f) => f,
                Err(_) => {
                    return Err(HookError::Failed(
                        "no services node serves the wait-list hook".into(),
                    ));
                }
            };
            rx.await.map_err(|_| HookError::Aborted)?
        })
    }
}

/// The services side: answers `auth`'s hook calls on `lane` through `hooks` (the services node's executor) until
/// the lane closes (call on a tokio runtime).
pub async fn serve(lane: Lane, hooks: crate::hooks::ScriptHooks) {
    use vn_auth::WaitlistHook as _;
    let Lane { tx, mut rx, .. } = lane;
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING));
    while let Some(m) = rx.recv().await {
        let LaneMsg::Hook { id, call } = m else {
            tracing::debug!("hook lane: unexpected message from auth ignored");
            continue;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            let _ = tx.send(&LaneMsg::HookReply {
                id,
                reply: HookReply::Error {
                    text: "too many hook calls".into(),
                },
            });
            continue;
        };
        let (tx, hooks) = (tx.clone(), hooks.clone());
        tokio::spawn(async move {
            let reply = match call {
                HookCall::Request {
                    player,
                    claims,
                    build,
                } => request(&tx, id, &hooks, player, claims, build).await,
                HookCall::Waitlist { player, since_ms } => match PlayerId::new(player) {
                    Ok(p) => match hooks.on_waitlist(p, UnixMillis::new(since_ms)).await {
                        Ok(rank) => HookReply::Rank { rank },
                        Err(HookError::NotConfigured) => HookReply::NotConfigured,
                        Err(e) => HookReply::Error {
                            text: e.to_string(),
                        },
                    },
                    Err(_) => HookReply::Error {
                        text: "player 0".into(),
                    },
                },
            };
            let _ = tx.send(&LaneMsg::HookReply { id, reply });
            drop(permit);
        });
    }
}

async fn request(
    tx: &LaneTx,
    id: u64,
    hooks: &crate::hooks::ScriptHooks,
    player: u64,
    claims: Vec<(String, String)>,
    build: String,
) -> HookReply {
    let Ok(player) = PlayerId::new(player) else {
        return HookReply::Error {
            text: "player 0".into(),
        };
    };
    let mut checked = Vec::new();
    for (k, v) in claims.into_iter().take(MAX_CLAIMS) {
        match vn_auth::identity::Claim::new(&k, &v) {
            Ok(c) => checked.push(c),
            Err(_) => {
                return HookReply::Error {
                    text: "invalid claim".into(),
                };
            }
        }
    }
    let (ptx, mut prx) = watch::channel(JoinProgress::Checking);
    let join = PendingJoin::new(Arc::new(ptx));
    // Deferrals travel to auth as they happen (newest wins there too).
    let fwd = {
        let tx = tx.clone();
        tokio::spawn(async move {
            while prx.changed().await.is_ok() {
                let progress = prx.borrow_and_update().clone();
                if let JoinProgress::Deferred(m) = progress {
                    let text = match m {
                        Message::Text(t) => t,
                        Message::Card(_) => String::new(),
                    };
                    let _ = tx.send(&LaneMsg::HookReply {
                        id,
                        reply: HookReply::Deferred { text },
                    });
                }
            }
        })
    };
    let r = hooks
        .on_request(
            HookRequest {
                player,
                claims: checked,
                ip: None,
                build,
            },
            join,
        )
        .await;
    fwd.abort();
    match r {
        Ok(HookDecision::Accept) => HookReply::Accept,
        Ok(HookDecision::Deny(Message::Text(text))) => HookReply::Deny { text },
        Ok(HookDecision::Deny(Message::Card(_))) => HookReply::Error {
            text: "card messages are not supported yet".into(),
        },
        Err(HookError::NotConfigured) => HookReply::NotConfigured,
        Err(e) => HookReply::Error {
            text: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn req(player: u64, build: &str) -> HookRequest {
        HookRequest {
            player: PlayerId::new(player).unwrap(),
            claims: Vec::new(),
            ip: None,
            build: build.into(),
        }
    }

    /// Wave 5 (I2, item 4): the child layout's `auth` reaches the services node's hooks over a lane: accept, deny,
    /// a deferral that reaches auth's pending join before the decision, the wait-list rank; without a lane a call
    /// fails at once (the fail policy decides) instead of hanging.
    #[tokio::test]
    async fn auths_hooks_reach_the_services_executor_over_a_lane() {
        let auth = LaneHooks::new(true);
        // No lane: an immediate failure.
        let r = tokio::time::timeout(
            Duration::from_secs(2),
            auth.on_request(req(5, "1"), crate::hooks::tests::pending()),
        )
        .await
        .unwrap();
        assert!(r.is_err(), "{r:?}");

        let (script, host) = crate::hooks::channel();
        let (thread, stop) = crate::hooks::tests::service(host);
        let (a, s) = crate::lane::mem_pair();
        auth.attach(a);
        tokio::spawn(serve(s, script));
        let ask = |p, b: &'static str| {
            let h = auth.clone();
            async move {
                tokio::time::timeout(
                    Duration::from_secs(10),
                    h.on_request(req(p, b), crate::hooks::tests::pending()),
                )
                .await
                .unwrap()
            }
        };
        assert_eq!(ask(5, "1").await, Ok(HookDecision::Accept));
        assert_eq!(
            ask(13, "1").await,
            Ok(HookDecision::Deny(Message::Text(
                "banned by the owner".into()
            )))
        );
        let (ptx, prx) = watch::channel(JoinProgress::Checking);
        let r = tokio::time::timeout(
            Duration::from_secs(10),
            auth.on_request(req(5, "defer"), PendingJoin::new(Arc::new(ptx))),
        )
        .await
        .unwrap();
        assert_eq!(r, Ok(HookDecision::Accept));
        assert_eq!(
            *prx.borrow(),
            JoinProgress::Deferred(Message::Text("almost there".into())),
            "the deferral crossed the lane before the decision"
        );
        use vn_auth::WaitlistHook as _;
        let rank = tokio::time::timeout(
            Duration::from_secs(10),
            auth.on_waitlist(
                PlayerId::new(7).unwrap(),
                UnixMillis::new(1_800_000_000_000),
            ),
        )
        .await
        .unwrap();
        assert_eq!(rank, Ok(0));
        let _ = stop.send(());
        thread.join().unwrap();
    }

    /// R0-5 (contracts J3 "Configured", replacing wave 5's P1 rule): `auth` decides from its `[connection]`, never
    /// from the services node. With no handler named, every call is "not configured" at once, also with no services
    /// node at all (its child down: joins are still admitted; before R0-5 they failed with `retry`). With a handler
    /// named, a services node that answers "not configured" (the handler is not there) is a failure under the fail
    /// policy, as is a script side that never answers.
    #[tokio::test]
    async fn auth_decides_configured_from_its_config_not_from_the_services_node() {
        use vn_auth::WaitlistHook as _;
        // Not configured, no lane (the services child is down): admitted without step 4.
        let auth = LaneHooks::new(false);
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            auth.on_request(req(5, "1"), crate::hooks::tests::pending()),
        )
        .await
        .unwrap();
        assert_eq!(r, Err(HookError::NotConfigured));
        let rank = tokio::time::timeout(
            Duration::from_secs(5),
            auth.on_waitlist(PlayerId::new(7).unwrap(), UnixMillis::new(1)),
        )
        .await
        .unwrap();
        assert_eq!(rank, Err(HookError::NotConfigured));

        // Configured, and the services node says "not configured": the named handler is missing, a failure.
        let auth = LaneHooks::new(true);
        let (script, _host) = crate::hooks::channel_with(crate::hooks::never());
        let (a, s) = crate::lane::mem_pair();
        auth.attach(a);
        tokio::spawn(serve(s, script));
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            auth.on_request(req(5, "1"), crate::hooks::tests::pending()),
        )
        .await
        .unwrap();
        assert!(matches!(r, Err(HookError::Failed(_))), "{r:?}");
        let rank = tokio::time::timeout(
            Duration::from_secs(5),
            auth.on_waitlist(PlayerId::new(7).unwrap(), UnixMillis::new(1)),
        )
        .await
        .unwrap();
        assert!(matches!(rank, Err(HookError::Failed(_))), "{rank:?}");
        // Configured and no lane (the services child down or restarting): a failure (`retry` under fail = closed).
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            LaneHooks::new(true).on_request(req(5, "1"), crate::hooks::tests::pending()),
        )
        .await
        .unwrap();
        assert!(matches!(r, Err(HookError::Failed(_))), "{r:?}");

        // Configured, but the script side is gone (its host dropped): a failure, never "not configured".
        let auth = LaneHooks::new(true);
        let (script, host) = crate::hooks::channel_with(crate::hooks::always());
        drop(host);
        let (a, s) = crate::lane::mem_pair();
        auth.attach(a);
        tokio::spawn(serve(s, script));
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            auth.on_request(req(5, "1"), crate::hooks::tests::pending()),
        )
        .await
        .unwrap();
        assert!(
            matches!(r, Err(HookError::Failed(_) | HookError::Aborted)),
            "{r:?}"
        );
    }
}
