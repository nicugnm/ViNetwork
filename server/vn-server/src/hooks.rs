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
//! **Configured or not (J3: "a *configured* hook that fails ... denies").** The hooks are configured when the world's
//! current resources include one with a service side that is approved for `connection.hook` (the only grant under
//! which `connection.onRequest` / `onWaitlist` exist, [`configured_in`]), read from the resource hub at every call
//! ([`presence`]: reloads count). Without one no handler can exist, and the bridge answers
//! `HookError::NotConfigured` at once: `JoinService` runs the join without step 4 (and a full world answers
//! `world_full`, J4). With one, everything else — the resource not started yet or failed to start, a handler that
//! throws or never registered, a full queue, the script side gone — is a failure of a configured hook and meets the
//! fail policy. In the child layout the services child decides and answers "not configured" over the hook lane (a
//! world whose resources could not be read counts as configured); while no services child is reachable `auth`
//! cannot know, and the call fails (fail policy). Plugin connection hooks (M3) are not wired yet; when they are,
//! they count as configured too.
//!
//! **Where it runs (wave 5).** The one-process layout builds `JoinService` with [`ScriptHooks::owner_hooks`] and the
//! services node serves the [`HookHost`] from its executor's loop (`crate::roles::services::run_blocking`). In the
//! child layout `auth` builds it with `crate::hook_lane::LaneHooks`, which reach the services child's
//! [`ScriptHooks`] over a lane the supervisor passes to both (`crate::hook_lane`).
//!
//! **Deferral (J3, ADR-0004 rev 4.2 §d.4.1).** The handler gets a live `pending-join` handle
//! (`Executor::deliver_join_request`); its `join:defer(m)` / `join:update(m)` reach `auth`'s
//! [`vn_auth::hook::PendingJoin`] through [`JoinBridge`] (newest message wins; a non-message argument shows `auth`'s
//! default text). A call after the handle died is ignored and logged once (`auth.hook_error`, rule J3). Releasing
//! the reservation on deferral and re-running capacity on accept are `auth`'s (`JoinService`). The binding and its
//! behaviour are tested here against a real Luau service executor.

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
        join: PendingJoin,
        reply: oneshot::Sender<HostFuture<Option<vn_api::connect::hooks::Decision>>>,
    },
    Waitlist {
        player: PlayerId,
        since: UnixMillis,
        reply: oneshot::Sender<HostFuture<Option<i32>>>,
    },
}

/// `[connection]` of `world.toml` (contracts J3 "Configured", rev 4.4; ADR-0004 revision 4.3 item 4; ruling R0-5):
///
/// ```toml
/// [connection]
/// hook = "<resource>" | "plugin:<id>" | "none"   # the one handler of connection.request / connection.waitlist
/// fail = "closed" | "open"                       # a failed configured hook denies with retry (closed) or admits
/// ```
///
/// `auth` decides "configured" from this section alone, never from a script child's answer: a named handler is
/// required (start and reload refuse it absent, without a service side or without the `connection.hook` approval;
/// at run time its absence is a hook failure under `fail`), only the named resource's service side keeps the
/// `connection.hook` approval (no other resource can register the hooks), and with no handler `auth` never asks the
/// hook lane and logs `auth.hook_unconfigured`. A missing key while a loaded resource requests `connection.hook`
/// refuses the start.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionSection {
    /// The handler.
    #[serde(default)]
    pub hook: Option<String>,
    /// The fail policy (default `closed`).
    #[serde(default)]
    pub fail: Option<String>,
}

/// Who handles `connection.request` / `connection.waitlist` ([`ConnectionSection::target`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookTarget {
    /// No key: no handler (refused at start while a loaded resource requests `connection.hook`).
    Unset,
    /// `hook = "none"`: no handler, explicitly.
    None,
    /// A resource's service side (its manifest name).
    Resource(String),
    /// A native plugin (`plugin:<id>`; the plugin path is `TODO(M3)`: every call is a hook failure until wired).
    Plugin(String),
}

impl ConnectionSection {
    /// The handler named.
    pub fn target(&self) -> HookTarget {
        match self.hook.as_deref().map(str::trim) {
            None => HookTarget::Unset,
            Some("none") => HookTarget::None,
            Some(h) => match h.strip_prefix("plugin:") {
                Some(id) => HookTarget::Plugin(id.to_owned()),
                None => HookTarget::Resource(h.to_owned()),
            },
        }
    }

    /// True if a handler is named: `auth` asks it, and its absence is a failure under the fail policy.
    pub fn configured(&self) -> bool {
        matches!(
            self.target(),
            HookTarget::Resource(_) | HookTarget::Plugin(_)
        )
    }

    /// `fail = "open"`.
    pub fn fail_open(&self) -> bool {
        self.fail.as_deref().map(str::trim) == Some("open")
    }

    /// The section's own rules (no resources needed): `fail` is `closed` or `open`, `hook` is not empty, and
    /// `plugin:<id>` is refused at config time until M3 wires plugin connection hooks (CA-rulings wave 8).
    pub fn check(&self, _plugins: &[String]) -> Result<(), String> {
        match self.fail.as_deref().map(str::trim) {
            None | Some("closed" | "open") => {}
            Some(other) => {
                return Err(format!(
                    "[connection] fail = {other:?}: must be \"closed\" or \"open\" (contracts J3)"
                ));
            }
        }
        match self.target() {
            HookTarget::Resource(r) if r.is_empty() => Err("[connection] hook is empty".to_owned()),
            HookTarget::Plugin(id) => Err(format!(
                "[connection] hook = \"plugin:{id}\": native plugin connection hooks are not yet implemented (M3); \
                 use a service-side resource or \"none\""
            )),
            _ => Ok(()),
        }
    }
}

/// The resource rules of `[connection]` at every load (start and reload, R0-5): a named resource is loaded, has a
/// service side and is approved for `connection.hook`; a missing key while a loaded resource requests
/// `connection.hook` is refused. Then only the named resource keeps the `connection.hook` approval, so no other
/// resource can register the hooks.
pub fn apply_connection(
    conn: &ConnectionSection,
    res: &mut crate::resources::WorldResources,
) -> Result<(), String> {
    use vn_runtime_core::capability::Capability;
    let requesters: Vec<String> = res
        .resources
        .iter()
        .filter(|r| {
            r.manifest
                .request
                .capabilities
                .contains(&Capability::ConnectionHook)
        })
        .map(|r| r.name().as_str().to_owned())
        .collect();
    let named = match conn.target() {
        HookTarget::Unset if !requesters.is_empty() => {
            return Err(format!(
                "{} request connection.hook but [connection] hook is missing: name the handler (hook = \"{}\") or \
                 set hook = \"none\" (contracts J3)",
                requesters.join(", "),
                requesters.first().map(String::as_str).unwrap_or_default()
            ));
        }
        HookTarget::Resource(name) => {
            let Some(r) = res.resources.iter().find(|r| r.name().as_str() == name) else {
                return Err(format!(
                    "[connection] hook = {name:?}: no loaded resource has that name (contracts J3)"
                ));
            };
            if r.manifest.services.is_empty() {
                return Err(format!(
                    "[connection] hook = {name:?}: the resource has no service side (connection.onRequest runs on the \
                     service side only)"
                ));
            }
            if !res
                .approvals
                .get(r.name())
                .is_some_and(|a| a.capabilities.contains(&Capability::ConnectionHook))
            {
                return Err(format!(
                    "[connection] hook = {name:?} is not approved for connection.hook (add it to [resources.grants] \
                     {name})"
                ));
            }
            Some(name)
        }
        _ => None,
    };
    for (id, a) in &mut res.approvals {
        if named.as_deref() != Some(id.as_str())
            && a.capabilities.remove(&Capability::ConnectionHook)
        {
            tracing::info!(resource = %id, "connection.hook withheld: [connection] hook names another handler (J3)");
        }
    }
    Ok(())
}

/// `auth.hook_unconfigured` (info, audit; rule J3): no connection hook, every identity is admitted without step 4.
/// Logged at `auth`'s start and at every reload.
pub fn log_unconfigured(conn: &ConnectionSection, when: &str) {
    if !conn.configured() {
        tracing::info!(target: "vn::security", r#type = "auth.hook_unconfigured", action = "admit", rule = "J3", hook = conn.hook.as_deref().unwrap_or("(unset)"), when, "no connection hook is configured: every identity is admitted without an owner hook");
    }
}

/// Whether the hooks are configured now (see the module docs): `false` only when no handler can exist.
pub type Presence = Arc<dyn Fn() -> bool + Send + Sync>;

/// True if `res` has a resource whose service side may register `connection.onRequest` / `onWaitlist` (approved for
/// `connection.hook`; the runtime binds them only on the service side under that grant).
pub fn configured_in(res: &crate::resources::WorldResources) -> bool {
    res.resources.iter().any(|r| {
        !r.manifest.services.is_empty()
            && res.approvals.get(r.name()).is_some_and(|a| {
                a.capabilities
                    .contains(&vn_runtime_core::capability::Capability::ConnectionHook)
            })
    })
}

/// [`configured_in`] the hub's current generation, at every call (a reload that adds or removes the hook resource
/// takes effect for the next join).
pub fn presence(hub: Arc<crate::scripts::ResourceHub>) -> Presence {
    Arc::new(move || configured_in(&hub.current().1))
}

/// What `[connection]` says, fixed for the run (R0-5: `auth` decides from its config, not from the script side).
pub fn configured_by(conn: &ConnectionSection) -> Presence {
    if conn.configured() { always() } else { never() }
}

/// A world without resources: never configured.
pub fn never() -> Presence {
    Arc::new(|| false)
}

/// Unknown (the world has resources but they could not be read, so the hook resource may be among them): always
/// configured, every failure meets the fail policy.
pub fn always() -> Presence {
    Arc::new(|| true)
}

/// `auth`'s end: the world's `connection.request` / `connection.waitlist` handlers in scripts.
#[derive(Clone)]
pub struct ScriptHooks {
    tx: mpsc::Sender<Call>,
    presence: Presence,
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

/// A connected pair (bounded by [`HOOK_QUEUE`]) whose hooks always count as configured (every failure meets the
/// fail policy); the live world uses [`channel_with`] and [`presence`].
pub fn channel() -> (ScriptHooks, HookHost) {
    channel_with(always())
}

/// A connected pair whose hooks are configured while `presence` says so.
pub fn channel_with(presence: Presence) -> (ScriptHooks, HookHost) {
    let (tx, rx) = mpsc::channel(HOOK_QUEUE);
    (ScriptHooks { tx, presence }, HookHost { rx })
}

impl ScriptHooks {
    /// True while a handler can exist (see the module docs).
    pub fn configured(&self) -> bool {
        (self.presence)()
    }

    /// As the owner hooks `crate::front` passes to `JoinService`.
    pub fn owner_hooks(&self) -> crate::front::OwnerHooks {
        crate::front::OwnerHooks {
            request: Some(Arc::new(self.clone())),
            waitlist: Some(Arc::new(self.clone())),
        }
    }
}

/// `auth`'s pending join behind a script's live `pending-join` handle (J3 deferral).
struct JoinBridge(PendingJoin);

/// A script's message as `auth`'s: `None` (not a `message`) becomes the empty text, for which `auth` shows its
/// default deferral text and logs the substitution.
fn message(m: Option<vn_api::connect::hooks::Message>) -> Message {
    use vn_api::connect::hooks::Message as M;
    match m {
        Some(M::Text(t)) => Message::Text(t),
        Some(M::Card(c)) => Message::Card(c),
        None => Message::Text(String::new()),
    }
}

impl vn_runtime_core::join::PendingJoinHost for JoinBridge {
    fn defer(&self, m: Option<vn_api::connect::hooks::Message>) {
        self.0.defer(message(m));
    }
    fn update(&self, m: Option<vn_api::connect::hooks::Message>) {
        self.0.update(message(m));
    }
    fn ignored(&self, method: vn_runtime_core::join::JoinMethod) {
        tracing::warn!(target: "vn::security", r#type = "auth.hook_error", action = "ignore", rule = "J3", method = ?method, "a connection hook used its pending-join handle after the decision or deadline");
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
        join: PendingJoin,
    ) -> vn_auth::identity::BoxFuture<'static, Result<HookDecision, HookError>> {
        if !self.configured() {
            // No resource can register `connection.onRequest`: no hook (J3), not a failed one.
            return Box::pin(core::future::ready(Err(HookError::NotConfigured)));
        }
        let (reply, answer) = oneshot::channel();
        let call = Call::Request {
            player: req.player,
            claims: req.claims.into_iter().map(|c| (c.key, c.value)).collect(),
            build: req.build,
            join,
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
    ) -> vn_auth::identity::BoxFuture<'static, Result<i32, HookError>> {
        if !self.configured() {
            // No resource can register `connection.onWaitlist`: a full world answers `world_full` (J4).
            return Box::pin(core::future::ready(Err(HookError::NotConfigured)));
        }
        let (reply, answer) = oneshot::channel();
        let queued = self.tx.try_send(Call::Waitlist {
            player,
            since,
            reply,
        });
        Box::pin(async move {
            if queued.is_err() {
                return Err(HookError::Failed("the script hook queue is full".into()));
            }
            let fut = answer.await.map_err(|_| HookError::Aborted)?;
            fut.await
                .ok_or_else(|| HookError::Failed("no connection.waitlist handler answered".into()))
        })
    }
}

impl HookHost {
    /// Delivers every queued call to `exec`'s handlers (on the executor's thread, before [`Executor::pump`]).
    /// Returns how many were delivered.
    pub fn serve(&mut self, exec: &Executor) -> usize {
        use vn_api::connect::hooks::Dispatch as _;
        let mut n = 0;
        while let Ok(call) = self.rx.try_recv() {
            n += 1;
            match call {
                Call::Request {
                    player,
                    claims,
                    build,
                    join,
                    reply,
                } => {
                    // The handler gets a live `pending-join` handle bound to auth's pending join (J3).
                    let fut = exec.deliver_join_request(
                        player,
                        claims,
                        build,
                        Arc::new(JoinBridge(join)),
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
pub(crate) mod tests {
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
    if build == "defer" then
        join:defer({ tag = "text", val = "checking your whitelist" })
        join:update({ tag = "text", val = "almost there" })
        return { tag = "accept" }
    end
    if build == "defer-bad" then
        join:defer(42)
        return { tag = "deny", val = { tag = "text", val = "not today" } }
    end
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
    pub(crate) fn service(
        host: HookHost,
    ) -> (std::thread::JoinHandle<()>, std::sync::mpsc::Sender<()>) {
        service_with(host, GATE)
    }

    /// As [`service`] with `script` as the `gate` resource's service code.
    pub(crate) fn service_with(
        mut host: HookHost,
        script: &'static str,
    ) -> (std::thread::JoinHandle<()>, std::sync::mpsc::Sender<()>) {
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
                "[resource]\nname = \"gate\"\nversion = \"1.0.0\"\napi = \"0.2\"\n[capabilities]\nrequest = \
                 [\"connection.hook\"]\n[sides.service.gate]\nentry = \"gate.luau\"\nplacement = \"singleton\"\n",
            )
            .unwrap();
            let mut approval = Approval::default();
            approval.capabilities.insert(Capability::ConnectionHook);
            exec.load(LoadRequest {
                manifest,
                bundle: Bundle::new([("gate.luau", script)]).unwrap(),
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

    pub(crate) fn pending() -> PendingJoin {
        let (tx, _rx) = tokio::sync::watch::channel(vn_auth::hook::JoinProgress::Checking);
        PendingJoin::new(Arc::new(tx))
    }

    /// J3 deferral (ADR-0004 rev 4.2 §d.4.1): the handler's live `pending-join` handle reaches auth's pending join;
    /// before the bridge the handle was `rep 0` (not live) and `join:defer` reached nothing.
    #[tokio::test]
    async fn a_script_deferral_reaches_auths_pending_join_and_the_newest_message_wins() {
        use vn_auth::hook::JoinProgress;
        let (hooks, host) = channel();
        let (thread, stop) = service(host);
        let (tx, rx) = tokio::sync::watch::channel(JoinProgress::Checking);
        let r = tokio::time::timeout(
            Duration::from_secs(10),
            hooks.on_request(req(5, "defer", vec![]), PendingJoin::new(Arc::new(tx))),
        )
        .await
        .unwrap();
        assert_eq!(r, Ok(HookDecision::Accept));
        assert_eq!(
            *rx.borrow(),
            JoinProgress::Deferred(Message::Text("almost there".into())),
            "defer then update: the newest message wins"
        );
        // A non-message argument: auth shows its default text.
        let (tx, rx) = tokio::sync::watch::channel(JoinProgress::Checking);
        let r = tokio::time::timeout(
            Duration::from_secs(10),
            hooks.on_request(req(6, "defer-bad", vec![]), PendingJoin::new(Arc::new(tx))),
        )
        .await
        .unwrap();
        assert_eq!(r, Ok(HookDecision::Deny(Message::Text("not today".into()))));
        match &*rx.borrow() {
            JoinProgress::Deferred(Message::Text(t)) => {
                assert!(!t.is_empty(), "default text shown")
            }
            other => panic!("expected a deferral with the default text, got {other:?}"),
        }
        let _ = stop.send(());
        thread.join().unwrap();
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
        assert_ne!(r, Err(HookError::NotConfigured), "a configured hook failed");
    }

    /// A `connection.hook` resource whose code registers no handler (or whose handler throws).
    const SILENT: &str = r#"
local vn = require("@vn/service")
vn.connection.onRequest(function(player, claims, build, join)
    if build == "boom" then
        error("owner bug")
    end
    return nil
end)
"#;

    /// P1 (wave 5, QA5-exit): with no `connection.hook` resource in the world the bridge answers "not configured" at
    /// once (`JoinService` then joins as without a hook) and queues nothing; with one, a handler that answers
    /// nothing or throws is a failure of a configured hook (the fail policy decides), never "not configured".
    /// Before the fix every join of a world without hook resources failed closed ("no handler answered").
    #[tokio::test]
    async fn without_a_hook_resource_the_bridge_is_not_configured_and_with_one_a_silent_handler_fails()
     {
        let (hooks, mut host) = channel_with(never());
        let r = hooks.on_request(req(5, "1", vec![]), pending()).await;
        assert_eq!(r, Err(HookError::NotConfigured));
        let rank = hooks
            .on_waitlist(
                PlayerId::new(5).unwrap(),
                UnixMillis::new(1_800_000_000_000),
            )
            .await;
        assert_eq!(rank, Err(HookError::NotConfigured));
        assert!(host.rx.try_recv().is_err(), "nothing was queued");

        let (hooks, host) = channel_with(always());
        let (thread, stop) = service_with(host, SILENT);
        for build in ["1", "boom"] {
            let r = tokio::time::timeout(
                Duration::from_secs(10),
                hooks.on_request(req(5, build, vec![]), pending()),
            )
            .await
            .unwrap();
            assert!(matches!(r, Err(HookError::Failed(_))), "{build}: {r:?}");
        }
        // The resource registered no wait-list handler: a failure (ranked last by auth), not "not configured".
        let rank = tokio::time::timeout(
            Duration::from_secs(10),
            hooks.on_waitlist(
                PlayerId::new(5).unwrap(),
                UnixMillis::new(1_800_000_000_000),
            ),
        )
        .await
        .unwrap();
        assert!(matches!(rank, Err(HookError::Failed(_))), "{rank:?}");
        let _ = stop.send(());
        thread.join().unwrap();
    }

    fn built(name: &str, manifest: &str) -> crate::resources::BuiltResource {
        crate::resources::BuiltResource {
            dir: std::path::PathBuf::from(name),
            manifest: Manifest::parse(manifest).unwrap(),
            manifest_text: manifest.as_bytes().to_vec(),
            digest: [0; 32],
            sides: BTreeMap::new(),
            events_json: None,
            events: Vec::new(),
            signed: false,
            schema_json: None,
            services_json: None,
        }
    }

    /// The hooks are configured only by a resource with a service side AND the `connection.hook` approval.
    #[test]
    fn a_hook_is_configured_by_a_service_side_resource_approved_for_connection_hook() {
        use crate::resources::WorldResources;
        use vn_types::ResourceId;
        let service = "[resource]\nname = \"gate\"\nversion = \"1.0.0\"\napi = \"0.2\"\n\
                       [sides.service.gate]\nentry = \"gate.luau\"\nplacement = \"singleton\"\n";
        let sim = "[resource]\nname = \"gate\"\nversion = \"1.0.0\"\napi = \"0.2\"\n\
                   [sides.sim]\nentry = \"main.luau\"\n";
        let granted = || {
            let mut a = Approval::default();
            a.capabilities.insert(Capability::ConnectionHook);
            a
        };
        let world = |manifest: &str, approval: Approval| {
            let mut res = WorldResources::default();
            res.resources.push(built("gate", manifest));
            res.approvals
                .insert(ResourceId::new("gate").unwrap(), approval);
            res
        };
        assert!(!configured_in(&WorldResources::default()), "no resources");
        assert!(configured_in(&world(service, granted())));
        assert!(
            !configured_in(&world(service, Approval::default())),
            "not approved"
        );
        assert!(
            !configured_in(&world(sim, granted())),
            "no service side: the hook cannot be registered"
        );
    }

    fn conn(hook: Option<&str>, fail: Option<&str>) -> ConnectionSection {
        ConnectionSection {
            hook: hook.map(str::to_owned),
            fail: fail.map(str::to_owned),
        }
    }

    /// R0-5 (contracts J3 "Configured"): the resource rules of `[connection]` at every load. A named handler must be
    /// loaded, have a service side and be approved; a missing key while a resource requests `connection.hook`
    /// refuses; only the named resource keeps the `connection.hook` approval (a second resource cannot register the
    /// hooks); `hook = "none"` withholds it from every resource.
    #[test]
    fn the_connection_section_names_the_one_handler_and_refuses_what_cannot_serve() {
        use crate::resources::WorldResources;
        use vn_types::ResourceId;
        let service = |name: &str| {
            format!(
                "[resource]\nname = \"{name}\"\nversion = \"1.0.0\"\napi = \"0.2\"\n[capabilities]\n\
                 request = [\"connection.hook\"]\n[sides.service.{name}]\nentry = \"gate.luau\"\n\
                 placement = \"singleton\"\n"
            )
        };
        let sim = "[resource]\nname = \"walker\"\nversion = \"1.0.0\"\napi = \"0.2\"\n\
                   [sides.sim]\nentry = \"main.luau\"\n";
        let granted = || {
            let mut a = Approval::default();
            a.capabilities.insert(Capability::ConnectionHook);
            a
        };
        let world = || {
            let mut res = WorldResources::default();
            for (n, m) in [
                ("gate", service("gate")),
                ("other", service("other")),
                ("walker", sim.to_owned()),
            ] {
                res.resources.push(built(n, &m));
                res.approvals.insert(ResourceId::new(n).unwrap(), granted());
            }
            res
        };
        let hook_of = |res: &WorldResources, n: &str| {
            res.approvals[&ResourceId::new(n).unwrap()]
                .capabilities
                .contains(&Capability::ConnectionHook)
        };
        // Named and able: only it keeps the approval.
        let mut res = world();
        apply_connection(&conn(Some("gate"), None), &mut res).unwrap();
        assert!(hook_of(&res, "gate"));
        assert!(
            !hook_of(&res, "other"),
            "a second resource cannot register the hooks"
        );
        assert!(!hook_of(&res, "walker"));
        // Named but not loaded, without a service side, or not approved: refused.
        let e = apply_connection(&conn(Some("gaet"), None), &mut world()).unwrap_err();
        assert!(e.contains("no loaded resource"), "{e}");
        let e = apply_connection(&conn(Some("walker"), None), &mut world()).unwrap_err();
        assert!(e.contains("no service side"), "{e}");
        let mut res = world();
        res.approvals
            .insert(ResourceId::new("gate").unwrap(), Approval::default());
        let e = apply_connection(&conn(Some("gate"), None), &mut res).unwrap_err();
        assert!(e.contains("not approved"), "{e}");
        // No key while resources request connection.hook: refused; "none": nobody keeps the approval.
        let e = apply_connection(&conn(None, None), &mut world()).unwrap_err();
        assert!(e.contains("hook is missing"), "{e}");
        let mut res = world();
        apply_connection(&conn(Some("none"), None), &mut res).unwrap();
        assert!(!hook_of(&res, "gate") && !hook_of(&res, "other"));
        // No key and no requester: fine.
        let mut quiet = WorldResources::default();
        quiet.resources.push(built("walker", sim));
        apply_connection(&conn(None, None), &mut quiet).unwrap();
    }

    /// R0-5: the section's own rules, and what "configured" means for `auth`.
    #[test]
    fn the_connection_section_parses_its_target_and_fail_policy() {
        assert_eq!(conn(None, None).target(), HookTarget::Unset);
        assert_eq!(conn(Some("none"), None).target(), HookTarget::None);
        assert_eq!(
            conn(Some("gate"), None).target(),
            HookTarget::Resource("gate".into())
        );
        assert_eq!(
            conn(Some("plugin:acme-gate"), None).target(),
            HookTarget::Plugin("acme-gate".into())
        );
        assert!(conn(Some("gate"), None).configured());
        assert!(!conn(Some("none"), None).configured() && !conn(None, None).configured());
        assert!(conn(Some("gate"), Some("open")).fail_open());
        assert!(
            !conn(Some("gate"), Some("closed")).fail_open()
                && !conn(Some("gate"), None).fail_open()
        );
        assert!(conn(Some("gate"), Some("maybe")).check(&[]).is_err());
        assert!(conn(Some(""), None).check(&[]).is_err());
        assert!(conn(Some("plugin:acme-gate"), None).check(&[]).is_err());
        // Wave 8 (CA-rulings): `plugin:<id>` connection hooks are refused at config time until M3 even when approved.
        assert!(
            conn(Some("plugin:acme-gate"), None)
                .check(&["acme-gate".into()])
                .is_err()
        );
        assert!(conn(Some("gate"), Some("open")).check(&[]).is_ok());
    }
}
