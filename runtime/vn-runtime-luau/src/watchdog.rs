// SPDX-License-Identifier: MIT OR Apache-2.0
//! The CPU watchdog (ADR-0004 §h: "a 1 ms watchdog sets the flag the Luau interrupt checks") and the overrun
//! escalation (contracts §5.10, T4code-24).
//!
//! One process-wide thread keeps the entry deadlines of every VM in a time-ordered map and, when a deadline passes,
//! stores the entry's sequence number into that VM's flag. The Luau interrupt (installed per VM) only compares two
//! integers, so the hot path never reads the clock. A stale registration can never kill a later entry: the flag holds
//! the *sequence* of the entry that expired, and every entry has a new sequence.
//!
//! The deadlines here are wall-clock instants. On Linux the VM's interrupt confirms an expiry against the thread's
//! CPU clock before it kills, and a preempted entry is re-registered for the CPU time it has left under a new
//! sequence (`vm::Budget`); the overrun report below stays a wall-clock "still running" signal.
//!
//! Luau calls the interrupt at function calls and loop back-edges, never inside a C builtin, so an entry stuck in one
//! long builtin (a quadratic plain `string.find`, `string.rep` of hundreds of megabytes) cannot be stopped in its
//! thread. When an entry is still running at [`UNENFORCEABLE_FACTOR`] times its deadline, the watchdog thread calls
//! the process's overrun hook ([`set_overrun_hook`]) with an [`Overrun`]: the executor thread is blocked, so only
//! the process can act (a server script child exits and its supervisor restarts it; contracts §5.10 "an
//! unenforceable deadline escalates to an executor restart"). Without a hook the overrun is counted
//! ([`overruns`]) and the entry is killed at its next interrupt.
//!
//! If the thread cannot be spawned the VMs fall back to reading the clock in the interrupt (slower, same rule).

use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::Instant;

pub use vn_runtime_core::executor::UNENFORCEABLE_FACTOR;

/// The per-VM flag the watchdog sets: the sequence number of the entry whose deadline passed.
#[derive(Debug, Default)]
pub(crate) struct ExpiryFlag(AtomicU64);

impl ExpiryFlag {
    /// Whether the entry with sequence `seq` has expired.
    pub(crate) fn expired(&self, seq: u64) -> bool {
        self.0.load(Ordering::Acquire) == seq
    }
    fn fire(&self, seq: u64) {
        self.0.store(seq, Ordering::Release);
    }
}

/// Which VM an entry runs in (for the overrun report).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OverrunInfo {
    pub(crate) resource: String,
    pub(crate) unit: String,
}

/// An entry still running at [`UNENFORCEABLE_FACTOR`] times its deadline, reported from the watchdog thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overrun {
    /// The resource.
    pub resource: String,
    /// The unit (`sim`, `client`, `service:<name>`).
    pub unit: String,
    /// The entry's deadline.
    pub deadline: Duration,
    /// How long it has been running.
    pub running_for: Duration,
}

type Hook = Arc<dyn Fn(&Overrun) + Send + Sync>;

fn hook_slot() -> &'static Mutex<Option<Hook>> {
    static HOOK: OnceLock<Mutex<Option<Hook>>> = OnceLock::new();
    HOOK.get_or_init(|| Mutex::new(None))
}

static OVERRUNS: AtomicU64 = AtomicU64::new(0);

/// Installs the process-wide overrun hook (contracts §5.10). It runs on the watchdog thread while the executor
/// thread is stuck in a builtin, so it must not touch the executor; a server script child should log and exit
/// (`std::process::exit`), leaving recovery to its supervisor. Replaces any earlier hook.
pub fn set_overrun_hook(f: impl Fn(&Overrun) + Send + Sync + 'static) {
    *hook_slot().lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
}

/// Removes the overrun hook.
pub fn clear_overrun_hook() {
    *hook_slot().lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// Overruns seen by this process.
pub fn overruns() -> u64 {
    OVERRUNS.load(Ordering::Relaxed)
}

/// A registration handle (cancel it when the entry ends).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Token(Instant, u64);

struct Reg {
    flag: Arc<ExpiryFlag>,
    seq: u64,
    /// `(who, deadline, timer base, entry start)` when the entry escalates past its deadline.
    overrun: Option<(Arc<OverrunInfo>, Duration, Instant, Instant)>,
}

#[derive(Default)]
struct State {
    next: u64,
    regs: BTreeMap<Token, Reg>,
    /// Overrun checks, keyed by their time and the registration number: `(who, deadline, entry start)`.
    escalate: BTreeMap<Token, (Arc<OverrunInfo>, Duration, Instant)>,
}

/// The process-wide watchdog.
pub(crate) struct Watchdog {
    state: Mutex<State>,
    wake: Condvar,
}

impl Watchdog {
    /// The shared watchdog, started on first use; `None` if its thread could not be spawned.
    pub(crate) fn global() -> Option<&'static Arc<Watchdog>> {
        static GLOBAL: OnceLock<Option<Arc<Watchdog>>> = OnceLock::new();
        GLOBAL
            .get_or_init(|| {
                let dog = Arc::new(Watchdog {
                    state: Mutex::new(State::default()),
                    wake: Condvar::new(),
                });
                let runner = dog.clone();
                std::thread::Builder::new()
                    .name("vn-luau-watchdog".into())
                    .spawn(move || runner.run())
                    .ok()
                    .map(|_| dog)
            })
            .as_ref()
    }

    /// Arms `flag` to receive `seq` at `at`; with `overrun`, also reports the entry if it is still running at
    /// `UNENFORCEABLE_FACTOR` times `deadline` after `at - deadline`. The timer is per registration: a re-armed
    /// (preempted) entry keeps running interrupts and is not stuck in a builtin, and the VM's wall-clock backstop
    /// bounds its re-arms (`vm::WALL_BACKSTOP_FACTOR`). The report's `running_for` counts from `entry_started` (the
    /// entry's real start; `at - deadline` when `None`).
    pub(crate) fn register(
        &self,
        at: Instant,
        deadline: Duration,
        entry_started: Option<Instant>,
        flag: Arc<ExpiryFlag>,
        seq: u64,
        overrun: Option<Arc<OverrunInfo>>,
    ) -> Token {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.next = st.next.wrapping_add(1);
        let token = Token(at, st.next);
        let earliest = st.regs.keys().next().is_none_or(|first| token < *first);
        let started = at.checked_sub(deadline).unwrap_or(at);
        let entry = entry_started.unwrap_or(started);
        st.regs.insert(
            token,
            Reg {
                flag,
                seq,
                overrun: overrun.map(|o| (o, deadline, started, entry)),
            },
        );
        drop(st);
        if earliest {
            self.wake.notify_one();
        }
        token
    }

    /// Disarms a registration (the entry ended).
    pub(crate) fn cancel(&self, token: Token) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.regs.remove(&token);
        st.escalate.retain(|k, _| k.1 != token.1);
    }

    fn run(&self) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let now = Instant::now();
            while let Some((&token, _)) = st.regs.iter().next() {
                if token.0 > now {
                    break;
                }
                if let Some(reg) = st.regs.remove(&token) {
                    reg.flag.fire(reg.seq);
                    if let Some((who, deadline, started, entry)) = reg.overrun {
                        let at = started
                            .checked_add(deadline.saturating_mul(UNENFORCEABLE_FACTOR))
                            .unwrap_or(token.0);
                        st.escalate
                            .insert(Token(at, token.1), (who, deadline, entry));
                    }
                }
            }
            let mut due = Vec::new();
            while let Some((&token, _)) = st.escalate.iter().next() {
                if token.0 > now {
                    break;
                }
                if let Some(e) = st.escalate.remove(&token) {
                    due.push(e);
                }
            }
            if !due.is_empty() {
                drop(st);
                let hook = hook_slot()
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                for (who, deadline, started) in due {
                    OVERRUNS.fetch_add(1, Ordering::Relaxed);
                    if let Some(h) = &hook {
                        h(&Overrun {
                            resource: who.resource.clone(),
                            unit: who.unit.clone(),
                            deadline,
                            running_for: started.elapsed(),
                        });
                    }
                }
                st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            let next = match (st.regs.keys().next(), st.escalate.keys().next()) {
                (Some(a), Some(b)) => Some(a.0.min(b.0)),
                (Some(a), None) => Some(a.0),
                (None, Some(b)) => Some(b.0),
                (None, None) => None,
            };
            st = match next {
                Some(at) => {
                    let wait = at.saturating_duration_since(now);
                    self.wake
                        .wait_timeout(st, wait)
                        .map(|(g, _)| g)
                        .unwrap_or_else(|e| e.into_inner().0)
                }
                None => self.wake.wait(st).unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fires_only_the_registered_sequence() {
        let dog = Watchdog::global().expect("watchdog thread");
        let flag = Arc::new(ExpiryFlag::default());
        let t = dog.register(
            Instant::now() + Duration::from_millis(1),
            Duration::from_millis(1),
            None,
            flag.clone(),
            7,
            None,
        );
        let start = Instant::now();
        while !flag.expired(7) && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(flag.expired(7));
        assert!(!flag.expired(8));
        dog.cancel(t);
        let t2 = dog.register(
            Instant::now() + Duration::from_secs(3600),
            Duration::from_secs(3600),
            None,
            flag.clone(),
            9,
            None,
        );
        dog.cancel(t2);
        std::thread::sleep(Duration::from_millis(5));
        assert!(!flag.expired(9), "a cancelled registration never fires");
    }
}
