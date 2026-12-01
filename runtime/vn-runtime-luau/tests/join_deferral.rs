// SPDX-License-Identifier: MIT OR Apache-2.0
//! J3 deferral on the production Luau host (ADR-0004 revision 4.2 §d.4.1, contracts §5.20 J3): the connection hook
//! gets a live `pending-join` handle (`join:defer(m)`, `join:update(m)`), runs as its own task per join (deferred
//! joins never wait for each other), answers after it waited, and every call after the decision, the deadline or a
//! failure is ignored and reported once. The deadlines themselves are the embedder's (it drops the answer); here the
//! drop is simulated and the hook's task must never resume.

mod common;

use core::task::Poll;
use core::time::Duration;
use std::sync::{Arc, Mutex};

use common::*;
use vn_runtime_core::capability::Capability;
use vn_runtime_core::idl::HostFuture;
use vn_runtime_core::join::{Decision, JoinMethod, Message, PendingJoinHost};
use vn_runtime_core::manifest::Manifest;
use vn_runtime_core::side::Side;
use vn_types::PlayerId;

const GATE: &str = r#"
local vn = require("@vn/service")
local stored = nil
vn.connection.onRequest(function(player, claims, build, join)
    if build == "defer-accept" then
        join:defer({ tag = "text", val = "checking your whitelist" })
        vn.sleep(30000)
        join:update({ tag = "text", val = "almost there" })
        return { tag = "accept" }
    elseif build == "store" then
        stored = join
        return { tag = "deny", val = { tag = "text", val = "no" } }
    elseif build == "late" then
        stored:update({ tag = "text", val = "too late" })
        stored:defer({ tag = "text", val = "too late again" })
        return { tag = "accept" }
    elseif build == "invalid" then
        join:defer(42)
        join:update({ tag = "card", val = "{}" })
        join:update({ tag = "text" })
        return { tag = "accept" }
    elseif build == "slow" then
        join:defer({ tag = "text", val = "slow" })
        vn.sleep(400000)
        vn.log.info("slow resumed")
        join:update({ tag = "text", val = "after the deadline" })
        return { tag = "accept" }
    elseif build == "throw" then
        stored = join
        join:defer({ tag = "text", val = "about to fail" })
        error("boom")
    elseif build == "handle" then
        vn.log.info(type(join) .. " " .. type(join.defer) .. " " .. type(join.update) .. " " .. type(join.close))
        join:close()
        join:dispose()
        join:update({ tag = "text", val = "still live after close" })
        return { tag = "accept" }
    end
    return { tag = "accept" }
end)
"#;

/// Records what reached the embedder's pending join.
#[derive(Default)]
struct Rec(Mutex<Vec<String>>);

impl Rec {
    fn calls(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

fn show(m: Option<Message>) -> String {
    match m {
        None => "none".into(),
        Some(Message::Text(t)) => t,
        Some(Message::Card(c)) => format!("card:{c}"),
    }
}

impl PendingJoinHost for Rec {
    fn defer(&self, m: Option<Message>) {
        self.0.lock().unwrap().push(format!("defer {}", show(m)));
    }
    fn update(&self, m: Option<Message>) {
        self.0.lock().unwrap().push(format!("update {}", show(m)));
    }
    fn ignored(&self, method: JoinMethod) {
        self.0
            .lock()
            .unwrap()
            .push(format!("ignored {}", method.as_str()));
    }
}

/// A service executor with the `gate` resource, requesting and granted `connection.hook` when `grant` (the dev
/// profile grants what a manifest requests, so the ungranted variant does not request it).
fn gate(grant: bool) -> Harness {
    let h = harness_with(
        Opts {
            side: Side::Service,
            ..Opts::default()
        },
        None,
    );
    let caps = if grant {
        "[capabilities]\nrequest = [\"connection.hook\"]\n"
    } else {
        ""
    };
    let m = Manifest::parse(&format!(
        "[resource]\nname = \"gate\"\nversion = \"1.0.0\"\napi = \"1.0\"\n{caps}[sides.service.gate]\nentry = \
         \"gate.luau\"\nplacement = \"singleton\"\n"
    ))
    .unwrap();
    let mut req = request(m, &[("gate.luau", GATE)]);
    if grant {
        req.approval.capabilities.insert(Capability::ConnectionHook);
    }
    h.exec.load(req).unwrap();
    h.step(Duration::from_millis(5));
    h
}

fn ask(h: &Harness, build: &str, host: &Arc<Rec>) -> HostFuture<Option<Decision>> {
    let host: Arc<dyn PendingJoinHost> = host.clone();
    h.exec
        .deliver_join_request(PlayerId::new(5).unwrap(), Vec::new(), build.into(), host)
}

fn poll<T>(fut: &mut HostFuture<T>) -> Poll<T> {
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    fut.as_mut().poll(&mut cx)
}

/// Advances the clock by `total` in steps of `step`, pumping the executor.
fn run_for(h: &Harness, total: Duration, step: Duration) {
    let mut t = Duration::ZERO;
    while t < total {
        h.step(step);
        t += step;
    }
}

#[test]
fn a_deferred_join_gets_a_live_handle_and_is_answered_after_it_waited() {
    let h = gate(true);
    let rec = Arc::new(Rec::default());
    let mut answer = ask(&h, "defer-accept", &rec);
    h.step(Duration::from_millis(5));
    assert!(poll(&mut answer).is_pending(), "{:#?}", h.logs());
    assert_eq!(rec.calls(), ["defer checking your whitelist"]);
    assert_eq!(h.exec.live_joins(), 1);
    // The hook waits 30 s: longer than the 20 s service-call deadline, which does not apply to hook entries.
    run_for(&h, Duration::from_secs(31), Duration::from_secs(1));
    assert_eq!(poll(&mut answer), Poll::Ready(Some(Decision::Accept)));
    assert_eq!(
        rec.calls(),
        ["defer checking your whitelist", "update almost there"]
    );
    assert_eq!(h.exec.live_joins(), 0, "the handle ends with the answer");
    h.assert_clean();
}

#[test]
fn calls_after_the_decision_are_ignored_and_reported_once() {
    let h = gate(true);
    let first = Arc::new(Rec::default());
    let mut decided = ask(&h, "store", &first);
    h.step(Duration::from_millis(5));
    assert_eq!(
        poll(&mut decided),
        Poll::Ready(Some(Decision::Deny(Message::Text("no".into()))))
    );
    // A later join's hook calls the stored handle of the decided join: ignored, reported once to its host.
    let second = Arc::new(Rec::default());
    let mut later = ask(&h, "late", &second);
    h.step(Duration::from_millis(5));
    assert_eq!(poll(&mut later), Poll::Ready(Some(Decision::Accept)));
    assert_eq!(
        first.calls(),
        ["ignored update"],
        "reported once, never delivered"
    );
    assert!(second.calls().is_empty());
    assert!(
        h.logs()
            .iter()
            .any(|l| l.contains("join.update after the decision")),
        "{:#?}",
        h.logs()
    );
}

#[test]
fn invalid_messages_reach_the_host_as_none_and_never_fail_the_hook() {
    let h = gate(true);
    let rec = Arc::new(Rec::default());
    let mut answer = ask(&h, "invalid", &rec);
    h.step(Duration::from_millis(5));
    assert_eq!(poll(&mut answer), Poll::Ready(Some(Decision::Accept)));
    // A number and a text case without its value are not messages; a card is (the host checks its schema).
    assert_eq!(rec.calls(), ["defer none", "update card:{}", "update none"]);
    assert!(
        h.logs()
            .iter()
            .any(|l| l.contains("the default text is shown")),
        "{:#?}",
        h.logs()
    );
}

#[test]
fn a_dropped_answer_ends_the_handle_and_the_hook_never_resumes() {
    let h = gate(true);
    let rec = Arc::new(Rec::default());
    let mut answer = ask(&h, "slow", &rec);
    h.step(Duration::from_millis(5));
    assert!(poll(&mut answer).is_pending());
    assert_eq!(rec.calls(), ["defer slow"]);
    // The embedder's 5 min deferral deadline passed: it drops the answer.
    drop(answer);
    assert_eq!(h.exec.live_joins(), 0);
    run_for(&h, Duration::from_secs(420), Duration::from_secs(10));
    assert_eq!(rec.calls(), ["defer slow"], "nothing after the deadline");
    assert!(
        !h.infos("gate").iter().any(|l| l == "slow resumed"),
        "the abandoned hook resumed: {:#?}",
        h.logs()
    );
}

#[test]
fn concurrent_deferred_joins_do_not_wait_for_each_other() {
    let h = gate(true);
    let a = Arc::new(Rec::default());
    let b = Arc::new(Rec::default());
    let mut fa = ask(&h, "defer-accept", &a);
    h.step(Duration::from_secs(10));
    let mut fb = ask(&h, "defer-accept", &b);
    h.step(Duration::from_millis(5));
    // Both are deferred at once: the second did not wait for the first to finish.
    assert_eq!(a.calls(), ["defer checking your whitelist"]);
    assert_eq!(b.calls(), ["defer checking your whitelist"]);
    assert_eq!(h.exec.live_joins(), 2);
    run_for(&h, Duration::from_secs(21), Duration::from_secs(1));
    assert_eq!(poll(&mut fa), Poll::Ready(Some(Decision::Accept)));
    assert!(poll(&mut fb).is_pending(), "b started 10 s later");
    run_for(&h, Duration::from_secs(10), Duration::from_secs(1));
    assert_eq!(poll(&mut fb), Poll::Ready(Some(Decision::Accept)));
    assert_eq!(b.calls().len(), 2);
}

#[test]
fn a_failing_hook_answers_nothing_and_its_handle_ends() {
    let h = gate(true);
    let rec = Arc::new(Rec::default());
    let mut answer = ask(&h, "throw", &rec);
    h.step(Duration::from_millis(5));
    assert_eq!(
        poll(&mut answer),
        Poll::Ready(None),
        "the embedder's fail policy decides"
    );
    assert_eq!(rec.calls(), ["defer about to fail"]);
    // The stored handle of the failed hook is dead for later hooks.
    let next = Arc::new(Rec::default());
    let mut later = ask(&h, "late", &next);
    h.step(Duration::from_millis(5));
    assert_eq!(poll(&mut later), Poll::Ready(Some(Decision::Accept)));
    assert_eq!(rec.calls(), ["defer about to fail", "ignored update"]);
}

#[test]
fn the_handle_is_a_live_object_and_close_is_a_no_op() {
    let h = gate(true);
    let rec = Arc::new(Rec::default());
    let mut answer = ask(&h, "handle", &rec);
    h.step(Duration::from_millis(5));
    assert_eq!(poll(&mut answer), Poll::Ready(Some(Decision::Accept)));
    assert_eq!(
        h.infos("gate"),
        ["table function function function"],
        "{:#?}",
        h.logs()
    );
    assert_eq!(rec.calls(), ["update still live after close"]);
}

#[test]
fn without_the_connection_hook_grant_no_handler_answers() {
    let h = gate(false);
    let rec = Arc::new(Rec::default());
    let mut answer = ask(&h, "defer-accept", &rec);
    run_for(&h, Duration::from_secs(31), Duration::from_secs(1));
    // `vn.connection` is absent without the grant, so no handler exists; the embedder's deadline ends the request.
    assert!(
        !matches!(poll(&mut answer), Poll::Ready(Some(_))),
        "an ungranted resource decided a join"
    );
    drop(answer);
    assert!(rec.calls().is_empty());
    assert_eq!(h.exec.live_joins(), 0);
}
