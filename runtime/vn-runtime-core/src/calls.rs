// SPDX-License-Identifier: MIT OR Apache-2.0
//! Async host calls: the futures the generated host traits return (`async func` → `HostFuture`, ADR-0006 §5).
//!
//! A VM starts an async call through `vn_api::bind::call`, which returns `Reply::Pending(future)`. The executor keeps
//! the future in a [`HostCalls`] pool keyed by the call's [`PendingId`], polls it once at once and again whenever its
//! waker fires (from any thread: hosts may complete on I/O threads), and turns the result into a completion for the
//! scheduler, which resumes the waiting task (or settles the TypeScript promise) and applies the SR5 deadline. A
//! call whose deadline passed or whose VM is gone is dropped, which cancels the host future.
//!
//! Embedders with callback-style backends use [`oneshot`]: return the future to the binding, complete the
//! [`HostCompleter`] later from anywhere.
//!
//! **Completion encoding** (between this pool and the VM, through the scheduler's `Result<Value, VnError>`): a
//! finished call is `Ok(Value::Array([Bool(ok), value]))` (`ok == false`: the WIT error value); `Err(VnError)` is a
//! runtime failure (timeout, cancelled). [`decode`] reverses it.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Wake;

use crate::error::VnError;
use crate::host::CompletionSink;
use crate::idl::{HostFuture, Val, val_to_value};
use crate::scheduler::PendingId;
use crate::value::Value;

/// The outcome of a generated async host call: `Ok(value)` or `Err(the WIT error value)`.
pub type CallOutcome = Result<Val, Val>;

/// A pending future of a host call.
type Pending = HostFuture<CallOutcome>;

#[derive(Debug, Default)]
struct ReadyQueue(Mutex<VecDeque<PendingId>>);

impl ReadyQueue {
    fn push(&self, id: PendingId) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(id);
    }
    fn drain(&self) -> Vec<PendingId> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }
}

struct CallWaker {
    id: PendingId,
    ready: Arc<ReadyQueue>,
}

impl Wake for CallWaker {
    fn wake(self: Arc<Self>) {
        self.ready.push(self.id);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.push(self.id);
    }
}

/// Encodes a finished call for the scheduler (see the module docs).
pub fn encode(outcome: CallOutcome) -> Value {
    match outcome {
        Ok(v) => Value::Array(vec![Value::Bool(true), val_to_value(&v)]),
        Err(e) => Value::Array(vec![Value::Bool(false), val_to_value(&e)]),
    }
}

/// How a delivered completion reads in the VM: `(ok, value)`; runtime failures are `(false, Err(e))`.
#[derive(Debug, Clone, PartialEq)]
pub enum Decoded {
    /// The call finished: `ok` and its value (the WIT error value when `!ok`).
    Finished(bool, Value),
    /// The runtime failed it (deadline, cancelled, host gone).
    Failed(VnError),
}

/// Decodes a scheduler completion of [`encode`] (a plain value, e.g. a sleep's `nil`, is a success).
pub fn decode(r: Result<Value, VnError>) -> Decoded {
    match r {
        Ok(Value::Array(mut items))
            if items.len() == 2 && matches!(items.first(), Some(Value::Bool(_))) =>
        {
            let v = items.pop().unwrap_or_default();
            let ok = matches!(items.pop(), Some(Value::Bool(true)));
            Decoded::Finished(ok, v)
        }
        Ok(other) => Decoded::Finished(true, other),
        Err(e) => Decoded::Failed(e),
    }
}

/// The executor's pool of pending host futures.
#[derive(Default)]
pub struct HostCalls {
    futures: RefCell<BTreeMap<PendingId, Pending>>,
    ready: Arc<ReadyQueue>,
}

impl core::fmt::Debug for HostCalls {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HostCalls")
            .field("pending", &self.futures.borrow().len())
            .finish()
    }
}

impl HostCalls {
    /// An empty pool.
    pub fn new() -> Self {
        Self::default()
    }

    /// Polls one call. With `contain`, a panicking host future is caught and dropped and `true` is returned (the
    /// caller taints the VM that started it); without, the panic propagates to the entry's own containment.
    fn poll_one(
        &self,
        id: PendingId,
        mut fut: Pending,
        sink: &dyn CompletionSink,
        contain: bool,
    ) -> bool {
        let waker = Waker::from(Arc::new(CallWaker {
            id,
            ready: self.ready.clone(),
        }));
        let mut cx = Context::from_waker(&waker);
        let polled = if contain {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fut.as_mut().poll(&mut cx)
            })) {
                Ok(p) => p,
                Err(_) => {
                    // Dropping a future that panicked may panic again: contained as well.
                    let _ =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(fut)));
                    return true;
                }
            }
        } else {
            fut.as_mut().poll(&mut cx)
        };
        match polled {
            Poll::Ready(outcome) => sink.push(id, Ok(encode(outcome))),
            Poll::Pending => {
                self.futures.borrow_mut().insert(id, fut);
            }
        }
        false
    }

    /// Starts a call: polls it once now (a ready host completes at once) and keeps it otherwise. This first poll
    /// runs inside the calling entry, so a panic there is the entry's (the binding taints the VM).
    pub fn start(&self, id: PendingId, fut: HostFuture<CallOutcome>, sink: &dyn CompletionSink) {
        self.poll_one(id, fut, sink, false);
    }

    /// Polls every call whose waker fired; finished calls go to `sink`. Returns the calls whose host future
    /// panicked (outside any entry, ADR-0001 I1): they are dropped here and the caller taints their VMs (A6).
    pub fn poll(&self, sink: &dyn CompletionSink) -> Vec<PendingId> {
        let mut faulted = Vec::new();
        for id in self.ready.drain() {
            let fut = self.futures.borrow_mut().remove(&id);
            if let Some(fut) = fut
                && self.poll_one(id, fut, sink, true)
            {
                faulted.push(id);
            }
        }
        faulted
    }

    /// Drops (cancels) every call for which `keep` is false (deadline passed, VM gone).
    pub fn retain(&self, keep: impl Fn(PendingId) -> bool) {
        self.futures.borrow_mut().retain(|id, _| keep(*id));
    }

    /// Calls in flight.
    pub fn len(&self) -> usize {
        self.futures.borrow().len()
    }

    /// Whether no call is in flight.
    pub fn is_empty(&self) -> bool {
        self.futures.borrow().is_empty()
    }
}

// ------------------------------------------------------------------------------------------------------------------
// One-shot completion for callback-style hosts
// ------------------------------------------------------------------------------------------------------------------

struct Slot<T> {
    value: Option<T>,
    waker: Option<Waker>,
}

/// Completes the [`oneshot`] future it was created with, once, from any thread. Dropping it without completing
/// leaves the caller to its deadline (SR5).
pub struct HostCompleter<T> {
    slot: Arc<Mutex<Slot<T>>>,
}

impl<T> core::fmt::Debug for HostCompleter<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HostCompleter")
    }
}

impl<T> HostCompleter<T> {
    /// True once the future this completes was dropped: nobody waits for the value any more (the caller gave up,
    /// for example a service turn cancelled at its deadline). Never becomes false again.
    pub fn is_abandoned(&self) -> bool {
        Arc::strong_count(&self.slot) < 2
    }

    /// Delivers the result.
    pub fn complete(self, value: T) {
        let waker = {
            let mut s = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
            s.value = Some(value);
            s.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

struct OneShot<T> {
    slot: Arc<Mutex<Slot<T>>>,
}

impl<T> Future for OneShot<T> {
    type Output = T;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let mut s = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        match s.value.take() {
            Some(v) => Poll::Ready(v),
            None => {
                s.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

/// A host future and the completer that resolves it (for hosts that answer from callbacks or other threads).
pub fn oneshot<T: Send + 'static>() -> (HostFuture<T>, HostCompleter<T>) {
    let slot = Arc::new(Mutex::new(Slot {
        value: None,
        waker: None,
    }));
    (
        Box::pin(OneShot { slot: slot.clone() }),
        HostCompleter { slot },
    )
}

/// A host future that is already resolved.
pub fn ready<T: Send + 'static>(value: T) -> HostFuture<T> {
    Box::pin(core::future::ready(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::CompletionQueue;

    #[test]
    fn ready_calls_complete_at_once_and_pending_ones_when_woken() {
        let pool = HostCalls::new();
        let q = CompletionQueue::new();
        pool.start(PendingId(1), ready(Ok(Val::Num(1.0))), &q);
        let (fut, done) = oneshot::<CallOutcome>();
        pool.start(PendingId(2), fut, &q);
        let got = q.drain();
        assert_eq!(got.len(), 1);
        assert_eq!(
            decode(got[0].1.clone()),
            Decoded::Finished(true, Value::Number(1.0))
        );
        assert_eq!(pool.len(), 1);
        // completed from another thread
        std::thread::spawn(move || done.complete(Err(Val::Str("conflict".into()))))
            .join()
            .unwrap();
        pool.poll(&q);
        let got = q.drain();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, PendingId(2));
        assert_eq!(
            decode(got[0].1.clone()),
            Decoded::Finished(false, Value::str("conflict"))
        );
        assert!(pool.is_empty());
    }

    /// Pending on the first poll, panics on the second (a host continuation that faults after the entry ended).
    struct PanicsLater(bool);
    impl Future for PanicsLater {
        type Output = CallOutcome;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<CallOutcome> {
            if self.0 {
                panic!("host continuation fault (test)");
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    #[test]
    fn a_panicking_host_continuation_is_contained_dropped_and_reported() {
        let pool = HostCalls::new();
        let q = CompletionQueue::new();
        pool.start(PendingId(3), Box::pin(PanicsLater(false)), &q);
        let (fut, done) = oneshot::<CallOutcome>();
        pool.start(PendingId(4), fut, &q);
        done.complete(Ok(Val::Nil));
        assert_eq!(pool.len(), 2);
        // The panic does not unwind out of `poll`: the call is dropped and reported, the other completes.
        let faulted = pool.poll(&q);
        assert_eq!(faulted, vec![PendingId(3)]);
        assert!(pool.is_empty());
        let got = q.drain();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, PendingId(4));
    }

    #[test]
    fn retained_out_calls_are_dropped() {
        let pool = HostCalls::new();
        let q = CompletionQueue::new();
        let (fut, done) = oneshot::<CallOutcome>();
        pool.start(PendingId(7), fut, &q);
        pool.retain(|_| false);
        done.complete(Ok(Val::Nil));
        pool.poll(&q);
        assert!(q.drain().is_empty(), "a cancelled call never completes");
        assert_eq!(decode(Ok(Value::Nil)), Decoded::Finished(true, Value::Nil));
    }
}
