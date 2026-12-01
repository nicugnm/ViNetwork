// SPDX-License-Identifier: MIT OR Apache-2.0
//! The owner's J3/J4 login hooks bound to scripts (contracts §5.20 J3, J4, J5; §5.5 hook registry
//! `connection.request`, `connection.waitlist`: one service or plugin handler per world).
//!
//! `auth` runs `vn_auth::JoinService`, which asks a [`vn_auth::hook::ConnectionHook`] (accept / deny / defer) and a
//! [`vn_auth::WaitlistHook`] (the rank of a deferred join in a full world). Scripts run only in script-domain
//! children (ADR-0001 I5), never in `auth`, so the binding is a bounded call queue:
//!
//! ```text
//! auth: JoinService ── ScriptHooks (ConnectionHook + WaitlistHook) ──bounded queue──► HookHost::serve(&executor)
//!                                                                                    (the service executor's thread)
//! ```
//!
//! [`HookHost::serve`] delivers each queued call through the generated dispatch (`vn:connect/hooks#on-request`,
//! `#on-waitlist`) to the handlers resources registered with `connection.onRequest` / `connection.onWaitlist`
//! (capability `connection.hook`, granted by the operator); the answer future resolves as the executor pumps.
//! `JoinService` enforces the rest of J3: the 20 s decision deadline, the 5 min deferral bound, message validation
//! and the fail policy (a failed, panicking or silent hook denies with a retry message unless `fail = open`).
//!
//! **Mapping.** `accept` → `HookDecision::Accept`; `deny(text)` / `deny(card)` → `HookDecision::Deny` (cards are
//! refused by `auth` until the card schema exists); no handler, an undecodable answer or a full queue → `HookError`
//! (the fail policy decides). A rank answer is an `i32`; anything else is an error and the join keeps its order.
//!
//! **Not yet:** `defer{message}` from a script needs the runtime to pass the `pending-join` handle (the generated
//! dispatcher passes `nil` today) and the `pending-join.defer/update` host functions (NEEDS runtime). The queue's
//! other end runs where the service executor runs; vn-server starts no service executor yet (the integration that
//! wires service scripts into vn-server does), so no world binds these hooks to scripts yet: `crate::front` builds
//! `JoinService` without hooks. The binding and its behaviour are tested here against a real Luau service executor.

use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use vn_auth::hook::{ConnectionHook, HookDecision, HookError, HookRequest, Message, PendingJoin};
use vn_runtime_core::executor::Executor;
use vn_runtime_core::vn_api;
use vn_runtime_core::vn_api::support::HostFuture;
use vn_types::{PlayerId, UnixMillis};

/// Calls queued for the script side at most `[INVENTED]` (`JoinService` caps pending joins itself).
pub const HOOK_QUEUE: usize = 256;

enum Call {
    Request {
        player: PlayerId,
        claims: Vec<(String, String)>,
        build: String,
        reply: oneshot::Sender<HostFuture<Option<vn_api::connect::hooks::Decision>>>,
    },
    Waitlist {
        player: PlayerId,
        since: UnixMillis,
        reply: oneshot::Sender<HostFuture<Option<i32>>>,
    },
}

/// `auth`'s end: the world's `connection.request` / `connection.waitlist` handlers in scripts.
#[derive(Clone)]
pub struct ScriptHooks {
    tx: mpsc::Sender<Call>,
}

impl core::fmt::Debug for ScriptHooks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScriptHooks").finish_non_exhaustive()
    }
}

/// The script side's end: drained on the service executor's thread.
pub struct HookHost {
    rx: mpsc::Receiver<Call>,
}

impl core::fmt::Debug for HookHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookHost").finish_non_exhaustive()
    }
}

/// A connected pair (bounded by [`HOOK_QUEUE`]).
pub fn channel() -> (ScriptHooks, HookHost) {
    let (tx, rx) = mpsc::channel(HOOK_QUEUE);
    (ScriptHooks { tx }, HookHost { rx })
}

impl ScriptHooks {
    /// As the owner hooks `crate::front` passes to `JoinService`.
    pub fn owner_hooks(&self) -> crate::front::OwnerHooks {
        crate::front::OwnerHooks {
            request: Some(Arc::new(self.clone())),
            waitlist: Some(Arc::new(self.clone())),
        }
    }
}

fn decision(d: vn_api::connect::hooks::Decision) -> HookDecision {
    use vn_api::connect::hooks::{Decision, Message as M};
    match d {
        Decision::Accept => HookDecision::Accept,
        Decision::Deny(M::Text(t)) => HookDecision::Deny(Message::Text(t)),
        Decision::Deny(M::Card(c)) => HookDecision::Deny(Message::Card(c)),
    }
}

impl ConnectionHook for ScriptHooks {
    fn on_request(
        &self,
        req: HookRequest,
        _join: PendingJoin,
    ) -> vn_auth::identity::BoxFuture<'static, Result<HookDecision, HookError>> {
        let (reply, answer) = oneshot::channel();
        let call = Call::Request {
            player: req.player,
            claims: req.claims.into_iter().map(|c| (c.key, c.value)).collect(),
            build: req.build,
            reply,
        };
        let queued = self.tx.try_send(call);
        Box::pin(async move {
            if queued.is_err() {
                return Err(HookError::Failed("the script hook queue is full".into()));
            }
            let fut = answer.await.map_err(|_| HookError::Aborted)?;
            match fut.await {
                Some(d) => Ok(decision(d)),
                None => Err(HookError::Failed(
                    "no connection.request handler answered".into(),
                )),
            }
        })
    }
}

impl vn_auth::WaitlistHook for ScriptHooks {
    fn on_waitlist(
        &self,
        player: PlayerId,
        since: UnixMillis,
    ) -> vn_auth::identity::BoxFuture<'static, Result<i32, String>> {
        let (reply, answer) = oneshot::channel();
        let queued = self.tx.try_send(Call::Waitlist {
            player,
            since,
            reply,
        });
        Box::pin(async move {
            if queued.is_err() {
                return Err("the script hook queue is full".into());
            }
            let fut = answer
                .await
                .map_err(|_| "the script side went away".to_owned())?;
            fut.await
                .ok_or_else(|| "no connection.waitlist handler answered".to_owned())
        })
    }
}

impl HookHost {
    /// Delivers every queued call to `exec`'s handlers (on the executor's thread, before [`Executor::pump`]).
    /// Returns how many were delivered.
    pub fn serve(&mut self, exec: &Executor) -> usize {
        use vn_api::connect::hooks::{Dispatch as _, PendingJoin as Handle};
        use vn_api::connect::identity_provider::Claim;
        let mut n = 0;
        while let Ok(call) = self.rx.try_recv() {
            n += 1;
            match call {
                Call::Request {
                    player,
                    claims,
                    build,
                    reply,
                } => {
                    let claims = claims
                        .into_iter()
                        .map(|(key, value)| Claim { key, value })
                        .collect();
                    let fut = exec.deliver().on_request(
                        vn_api::types::core::PlayerId(player.get()),
                        claims,
                        build,
                        &Handle { rep: 0 },
                    );
                    let _ = reply.send(fut);
                }
                Call::Waitlist {
                    player,
                    since,
                    reply,
                } => {
                    let since = i64::try_from(since.get()).unwrap_or(i64::MAX);
                    let fut = exec.deliver().on_waitlist(
                        vn_api::types::core::PlayerId(player.get()),
                        vn_api::types::core::TimeMs(since),
                    );
                    let _ = reply.send(fut);
                }
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::rc::Rc;
    use std::time::Duration;

    use vn_auth::WaitlistHook as _;
    use vn_auth::identity::Claim;
    use vn_runtime_core::bundle::Bundle;
    use vn_runtime_core::capability::{Approval, Capability};
    use vn_runtime_core::executor::{ExecutorConfig, LoadRequest};
    use vn_runtime_core::host::{Hosts, ManualClock, NoEntities};
    use vn_runtime_core::manifest::Manifest;
    use vn_runtime_core::provenance::PublisherId;
    use vn_runtime_core::side::{Profile, Side};
    use vn_types::NodeId;

    use super::*;

    const GATE: &str = r#"
local vn = require("@vn/service")
vn.connection.onRequest(function(player, claims, build, join)
    if player == 13 then
        return { tag = "deny", val = { tag = "text", val = "banned by the owner" } }
    end
    if build ~= "1" then
        return { tag = "deny", val = { tag = "text", val = "update your client to build 1" } }
    end
    for _, c in claims do
        if c.key == "tier" and c.value == "vip" then
            return { tag = "accept" }
        end
    end
    return { tag = "accept" }
end)
vn.connection.onWaitlist(function(player, since)
    if player == 7 then
        return 0
    end
    return 100
end)
"#;

    /// A service executor with the `gate` resource (granted `connection.hook`) on its own thread, serving `host`.
    fn service(mut host: HookHost) -> (std::thread::JoinHandle<()>, std::sync::mpsc::Sender<()>) {
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            let exec = Executor::new(
                ExecutorConfig {
                    side: Side::Service,
                    node: NodeId::new(9),
                    profile: Profile::Dev,
                    host_api: vn_runtime_core::HOST_API,
                    operator: PublisherId("operator".into()),
                    call_id_seed: 3,
                    fuel: None,
                    natives: Vec::new(),
                },
                Box::new(vn_runtime_luau::LuauFactory::new()),
                Hosts::default(),
                Rc::new(ManualClock::new(1_800_000_000_000)),
                Rc::new(NoEntities),
            );
            let manifest = Manifest::parse(
                "[resource]\nname = \"gate\"\nversion = \"1.0.0\"\napi = \"0.1\"\n[capabilities]\nrequest = \
                 [\"connection.hook\"]\n[sides.service.gate]\nentry = \"gate.luau\"\nplacement = \"singleton\"\n",
            )
            .unwrap();
            let mut approval = Approval::default();
            approval.capabilities.insert(Capability::ConnectionHook);
            exec.load(LoadRequest {
                manifest,
                bundle: Bundle::new([("gate.luau", GATE)]).unwrap(),
                approval,
                provenance: None,
                config: BTreeMap::new(),
                events: Vec::new(),
            })
            .unwrap();
            let _ = ready_tx.send(());
            loop {
                exec.begin_scope();
                exec.begin_tick();
                host.serve(&exec);
                exec.pump();
                let _ = exec.end_scope(false);
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        (h, stop_tx)
    }

    fn req(player: u64, build: &str, claims: Vec<Claim>) -> HookRequest {
        HookRequest {
            player: PlayerId::new(player).unwrap(),
            claims,
            ip: None,
            build: build.into(),
        }
    }

    fn pending() -> PendingJoin {
        let (tx, _rx) = tokio::sync::watch::channel(vn_auth::hook::JoinProgress::Checking);
        PendingJoin::new(Arc::new(tx))
    }

    #[tokio::test]
    async fn connection_and_waitlist_hooks_reach_the_scripts_handlers() {
        let (hooks, host) = channel();
        let (thread, stop) = service(host);
        let ask = |p, b: &str, c| {
            let h = hooks.clone();
            let r = req(p, b, c);
            async move {
                tokio::time::timeout(Duration::from_secs(10), h.on_request(r, pending()))
                    .await
                    .unwrap()
            }
        };
        assert_eq!(ask(5, "1", vec![]).await, Ok(HookDecision::Accept));
        assert_eq!(
            ask(13, "1", vec![]).await,
            Ok(HookDecision::Deny(Message::Text(
                "banned by the owner".into()
            )))
        );
        assert_eq!(
            ask(6, "0", vec![]).await,
            Ok(HookDecision::Deny(Message::Text(
                "update your client to build 1".into()
            ))),
            "the client build reaches the handler"
        );
        let vip = Claim::new("tier", "vip").unwrap();
        assert_eq!(ask(8, "1", vec![vip]).await, Ok(HookDecision::Accept));
        let since = UnixMillis::new(1_800_000_000_000);
        let rank = |p| {
            let h = hooks.clone();
            async move {
                tokio::time::timeout(
                    Duration::from_secs(10),
                    h.on_waitlist(PlayerId::new(p).unwrap(), since),
                )
                .await
                .unwrap()
            }
        };
        assert_eq!(rank(7).await, Ok(0));
        assert_eq!(rank(9).await, Ok(100));
        let _ = stop.send(());
        thread.join().unwrap();
        // The script side is gone: the hook fails (JoinService's fail policy decides), it never hangs.
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            hooks.on_request(req(5, "1", vec![]), pending()),
        )
        .await
        .unwrap();
        assert!(r.is_err(), "{r:?}");
    }
}
