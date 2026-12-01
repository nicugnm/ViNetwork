// SPDX-License-Identifier: MIT OR Apache-2.0
//! J3 deferral (ADR-0004 revision 4.2 §d.4.1, contracts §5.20 J3): the live `pending-join` handle that
//! `vn:connect/hooks#on-request` hands to the world's connection hook, and its `defer` / `update` host calls.
//!
//! The embedder (vn-server, bridging `auth`'s `vn_auth::hook::PendingJoin`) implements [`PendingJoinHost`] and asks
//! for a decision with [`crate::executor::Executor::deliver_join_request`] on the service executor's thread. Scripts
//! see the generated surface unchanged: TS `join.defer(m)` / `join.update(m)`, Luau `join:defer(m)` /
//! `join:update(m)` (the generated glue builds the object from the handle, `prelude.resource`).
//!
//! - **Handle.** A `borrow`, never `nil`, live from the delivery until the handler's answer is collected, or until
//!   the caller drops the answer future (its 20 s / 5 min deadline passed), or the VM restarts (the answer then
//!   resolves to `None`). Calls on a handle that is no longer live are ignored, logged to the resource's log, and
//!   reported once per handle to [`PendingJoinHost::ignored`] (the embedder logs `auth.hook_error`, rule J3).
//!   `close()` / `dispose()` do nothing.
//! - **Calls.** `defer` and `update` reach the host in call order (the host keeps the newest message); neither
//!   yields or returns anything. An argument that is not a `message` reaches the host as `None`: the host shows its
//!   default text and logs it (never refused).
//! - **Hook entry.** Each request is one dispatch on the hook resource's service VM: its own task (coroutine), not
//!   a service activation, so concurrent deferred joins never wait for each other, and no 20 s service-call deadline
//!   applies to the hook itself (the embedder enforces 20 s undeferred / 5 min deferred from the hook's start by
//!   dropping the answer; the runtime then never resumes that task). The CPU budget applies per resumption. A
//!   request is delivered once and never re-run (at most once).
//!
//! `[INVENTED]`: [`MAX_LIVE_JOINS`].

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::idl::HostFuture;

pub use vn_api::connect::hooks::{Decision, Message};

/// Pending-join handles an executor keeps at once (`[INVENTED]`; `front` caps in-flight joins at the wait-list
/// bound + 2,048). A request beyond it resolves to `None` at once (the embedder's fail policy decides).
pub const MAX_LIVE_JOINS: usize = 4096;

/// Which `pending-join` method a script called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinMethod {
    /// `join.defer(m)`.
    Defer,
    /// `join.update(m)`.
    Update,
}

impl JoinMethod {
    /// The WIT method name.
    pub const fn as_str(self) -> &'static str {
        match self {
            JoinMethod::Defer => "defer",
            JoinMethod::Update => "update",
        }
    }
}

/// The embedder's pending join behind one `pending-join` handle (contracts §5.20 J3). Called on the executor's
/// thread, only while the handle is live (except [`PendingJoinHost::ignored`]).
pub trait PendingJoinHost: Send + Sync {
    /// `join.defer(m)`: the join becomes deferred with `message` (`None`: the argument was not a `message`; show the
    /// default text and log it). The deadline becomes 5 min from the hook's start.
    fn defer(&self, message: Option<Message>);
    /// `join.update(m)`: the same effect as [`PendingJoinHost::defer`]; the newest message wins.
    fn update(&self, message: Option<Message>);
    /// A script called `method` after the handle stopped being live (decision collected, deadline passed, VM
    /// restarted): the call was ignored. Called once per handle; log it (`auth.hook_error`, rule J3).
    fn ignored(&self, method: JoinMethod) {
        let _ = method;
    }
}

struct Entry {
    host: Arc<dyn PendingJoinHost>,
    live: Arc<AtomicBool>,
    reported: bool,
}

/// What a script call on a handle does.
pub(crate) enum JoinAction {
    /// Live: call the host.
    Live(Arc<dyn PendingJoinHost>),
    /// No longer live; `Some` the first time (report it to the host once).
    Dead(Option<Arc<dyn PendingJoinHost>>),
    /// Not a handle this executor issued (or one it already forgot).
    Unknown,
}

/// The executor's handle table.
#[derive(Default)]
pub(crate) struct JoinTable {
    last: u32,
    entries: BTreeMap<u32, Entry>,
}

impl JoinTable {
    /// Issues a live handle backed by `host`; `None` when [`MAX_LIVE_JOINS`] handles are live.
    pub(crate) fn open(
        &mut self,
        host: Arc<dyn PendingJoinHost>,
    ) -> Option<(u32, Arc<AtomicBool>)> {
        if self.entries.len() >= MAX_LIVE_JOINS {
            // Forget handles that are no longer live; a later call on one of them is then `Unknown` (still ignored).
            self.entries.retain(|_, e| e.live.load(Ordering::Acquire));
            if self.entries.len() >= MAX_LIVE_JOINS {
                return None;
            }
        }
        // Fewer than MAX_LIVE_JOINS entries exist, so a free nonzero representation is found within that many steps.
        let mut rep = self.last;
        for _ in 0..=MAX_LIVE_JOINS {
            rep = rep.wrapping_add(1);
            if rep != 0 && !self.entries.contains_key(&rep) {
                break;
            }
        }
        if rep == 0 || self.entries.contains_key(&rep) {
            return None;
        }
        self.last = rep;
        let live = Arc::new(AtomicBool::new(true));
        self.entries.insert(
            rep,
            Entry {
                host,
                live: live.clone(),
                reported: false,
            },
        );
        Some((rep, live))
    }

    /// The action for a script call on handle `rep`.
    pub(crate) fn call(&mut self, rep: u32) -> JoinAction {
        let Some(e) = self.entries.get_mut(&rep) else {
            return JoinAction::Unknown;
        };
        if e.live.load(Ordering::Acquire) {
            return JoinAction::Live(e.host.clone());
        }
        if e.reported {
            return JoinAction::Dead(None);
        }
        e.reported = true;
        JoinAction::Dead(Some(e.host.clone()))
    }

    /// Live handles.
    pub(crate) fn live(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.live.load(Ordering::Acquire))
            .count()
    }
}

/// The answer of one join request: the handler's decision (`None`: no handler answered, it failed, or its VM
/// restarted). The handle stops being live when this resolves or is dropped.
pub(crate) struct JoinAnswer {
    pub(crate) inner: HostFuture<Option<Decision>>,
    pub(crate) live: Arc<AtomicBool>,
}

impl Future for JoinAnswer {
    type Output = Option<Decision>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Decision>> {
        let this = self.get_mut();
        let r = this.inner.as_mut().poll(cx);
        if r.is_ready() {
            this.live.store(false, Ordering::Release);
        }
        r
    }
}

impl Drop for JoinAnswer {
    fn drop(&mut self) {
        self.live.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Rec(Mutex<Vec<String>>);

    impl PendingJoinHost for Rec {
        fn defer(&self, _m: Option<Message>) {
            self.0.lock().unwrap().push("defer".into());
        }
        fn update(&self, _m: Option<Message>) {
            self.0.lock().unwrap().push("update".into());
        }
        fn ignored(&self, m: JoinMethod) {
            self.0
                .lock()
                .unwrap()
                .push(format!("ignored {}", m.as_str()));
        }
    }

    #[test]
    fn handles_are_live_until_their_answer_ends_and_report_late_calls_once() {
        let mut t = JoinTable::default();
        let host: Arc<dyn PendingJoinHost> = Arc::new(Rec::default());
        let (rep, live) = t.open(host).unwrap();
        assert_ne!(rep, 0);
        assert!(matches!(t.call(rep), JoinAction::Live(_)));
        let answer = JoinAnswer {
            inner: crate::calls::ready(None),
            live,
        };
        drop(answer);
        assert!(matches!(t.call(rep), JoinAction::Dead(Some(_))));
        assert!(matches!(t.call(rep), JoinAction::Dead(None)));
        assert!(matches!(t.call(rep.wrapping_add(7)), JoinAction::Unknown));
        assert_eq!(t.live(), 0);
    }

    #[test]
    fn the_table_is_bounded_and_forgets_dead_handles_first() {
        let mut t = JoinTable::default();
        let mut lives = Vec::new();
        for _ in 0..MAX_LIVE_JOINS {
            let (_, l) = t.open(Arc::new(Rec::default())).unwrap();
            lives.push(l);
        }
        assert!(
            t.open(Arc::new(Rec::default())).is_none(),
            "full of live handles"
        );
        lives[0].store(false, Ordering::Release);
        let (rep, _) = t.open(Arc::new(Rec::default())).unwrap();
        assert!(matches!(t.call(rep), JoinAction::Live(_)));
        assert_eq!(t.live(), MAX_LIVE_JOINS);
    }
}
