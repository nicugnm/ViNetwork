// SPDX-License-Identifier: MIT OR Apache-2.0
//! The result of one plugin call: a one-shot cell usable from async code ([`Future`]) and from threads
//! ([`CallHandle::wait`]). The host always resolves it: with the plugin's validated result, an error, or a timeout
//! at the call's deadline.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use vn_plugin::abi::Status;

/// Why a call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No such plugin.
    UnknownPlugin,
    /// No such interface or function on the plugin.
    UnknownFunction,
    /// The caller lacks the `plugin:<id>/<service>[#<method>]` grant, or a framework caller asked for a
    /// non-framework interface (logged as a security event).
    Denied,
    /// The plugin was refused at load (hash, ABI, id, schema or table mismatch).
    Refused(String),
    /// The plugin's worker crash-looped; calls are refused until the operator resets it.
    Faulted,
    /// The plugin is starting or restarting, or the host is shutting down.
    Unavailable,
    /// The arguments failed the IDL validators (ADR-0006 §8).
    InvalidArgs(String),
    /// A `fenced` or `receipt=` function whose fence or receipt was not admitted.
    Gate(String),
    /// Too many calls in flight for this plugin.
    Busy,
    /// The deadline passed.
    Timeout,
    /// The plugin answered with an error status.
    Plugin,
    /// The plugin's result failed decoding or the IDL validators (logged as a security event).
    MalformedResult(String),
    /// The worker died during the call (after its retries).
    Crashed,
}

/// A failed call: the `vn_status` a script sees, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallError {
    /// The status.
    pub status: Status,
    /// The reason.
    pub failure: Failure,
}

impl CallError {
    /// An error with the status that belongs to `failure` (the plugin's own status for [`Failure::Plugin`]).
    pub fn new(failure: Failure) -> CallError {
        let status = match &failure {
            Failure::UnknownPlugin | Failure::UnknownFunction => Status::NOT_FOUND,
            Failure::Denied | Failure::Gate(_) => Status::DENIED,
            Failure::Refused(_) | Failure::Unavailable | Failure::Crashed => Status::UNAVAILABLE,
            Failure::Faulted => Status::FAULTED,
            Failure::InvalidArgs(_) | Failure::MalformedResult(_) => Status::INVALID,
            Failure::Busy => Status::LIMIT,
            Failure::Timeout => Status::TIMEOUT,
            Failure::Plugin => Status::INTERNAL,
        };
        CallError { status, failure }
    }

    /// The plugin's own error status.
    pub fn plugin(status: Status) -> CallError {
        CallError {
            status: status.normalized(),
            failure: Failure::Plugin,
        }
    }
}

impl core::fmt::Display for CallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {:?}", self.status, self.failure)
    }
}

impl std::error::Error for CallError {}

/// The canonical result bytes, or why there are none.
pub type CallResult = Result<Vec<u8>, CallError>;

#[derive(Default)]
struct State {
    /// Set by the first completion and never cleared: a value that was already taken by the caller must not make
    /// room for a second completion (the first completion wins for the life of the handle).
    resolved: bool,
    value: Option<CallResult>,
    waker: Option<Waker>,
}

#[derive(Default)]
struct Cell {
    state: Mutex<State>,
    cv: Condvar,
}

fn lock(c: &Cell) -> MutexGuard<'_, State> {
    c.state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The pending result of a call.
#[derive(Clone)]
pub struct CallHandle {
    cell: Arc<Cell>,
}

impl core::fmt::Debug for CallHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallHandle")
            .field("ready", &lock(&self.cell).value.is_some())
            .finish()
    }
}

/// The host's side of a [`CallHandle`]: the first completion wins.
#[derive(Clone)]
pub(crate) struct Completer {
    cell: Arc<Cell>,
}

impl core::fmt::Debug for Completer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Completer")
    }
}

impl Completer {
    pub(crate) fn complete(&self, v: CallResult) {
        let waker = {
            let mut s = lock(&self.cell);
            if s.resolved {
                return;
            }
            s.resolved = true;
            s.value = Some(v);
            s.waker.take()
        };
        self.cell.cv.notify_all();
        if let Some(w) = waker {
            w.wake();
        }
    }
}

pub(crate) fn pair() -> (CallHandle, Completer) {
    let cell = Arc::new(Cell::default());
    (
        CallHandle {
            cell: Arc::clone(&cell),
        },
        Completer { cell },
    )
}

/// A handle that is already resolved.
pub(crate) fn ready(v: CallResult) -> CallHandle {
    let (h, c) = pair();
    c.complete(v);
    h
}

impl CallHandle {
    /// Blocks until the call resolves.
    pub fn wait(self) -> CallResult {
        let mut s = lock(&self.cell);
        loop {
            if let Some(v) = s.value.take() {
                return v;
            }
            s = self.cell.cv.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Blocks for at most `d`; `None` if the call is still pending.
    pub fn wait_timeout(&self, d: Duration) -> Option<CallResult> {
        let end = Instant::now().checked_add(d);
        let mut s = lock(&self.cell);
        loop {
            if let Some(v) = s.value.take() {
                return Some(v);
            }
            let left = end?.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            s = self
                .cell
                .cv
                .wait_timeout(s, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The result if the call has resolved.
    pub fn try_take(&self) -> Option<CallResult> {
        lock(&self.cell).value.take()
    }
}

impl Future for CallHandle {
    type Output = CallResult;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<CallResult> {
        let mut s = lock(&self.cell);
        match s.value.take() {
            Some(v) => Poll::Ready(v),
            None => {
                s.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_completion_wins_and_waiters_wake() {
        let (h, c) = pair();
        assert!(h.wait_timeout(Duration::from_millis(5)).is_none());
        let c2 = c.clone();
        let t = std::thread::spawn(move || c2.complete(Ok(vec![1])));
        assert_eq!(h.clone().wait(), Ok(vec![1]));
        t.join().unwrap();
        c.complete(Err(CallError::new(Failure::Timeout)));
        assert!(h.try_take().is_none());
        assert_eq!(ready(Ok(vec![])).wait(), Ok(vec![]));
        assert_eq!(CallError::new(Failure::Denied).status, Status::DENIED);
        assert_eq!(CallError::plugin(Status(-99)).status, Status::INTERNAL);
    }
}
