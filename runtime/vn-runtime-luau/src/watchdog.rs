// SPDX-License-Identifier: MIT OR Apache-2.0
//! The CPU watchdog (ADR-0004 §h: "a 1 ms watchdog sets the flag the Luau interrupt checks").
//!
//! One process-wide thread keeps the entry deadlines of every VM in a time-ordered map and, when a deadline passes,
//! stores the entry's sequence number into that VM's flag. The Luau interrupt (installed per VM) only compares two
//! integers, so the hot path never reads the clock. A stale registration can never kill a later entry: the flag holds
//! the *sequence* of the entry that expired, and every entry has a new sequence.
//!
//! If the thread cannot be spawned the VMs fall back to reading the clock in the interrupt (slower, same rule).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::Instant;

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

/// A registration handle (cancel it when the entry ends).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Token(Instant, u64);

#[derive(Default)]
struct State {
    next: u64,
    regs: BTreeMap<Token, (Arc<ExpiryFlag>, u64)>,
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

    /// Arms `flag` to receive `seq` at `at`.
    pub(crate) fn register(&self, at: Instant, flag: Arc<ExpiryFlag>, seq: u64) -> Token {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.next = st.next.wrapping_add(1);
        let token = Token(at, st.next);
        let earliest = st.regs.keys().next().is_none_or(|first| token < *first);
        st.regs.insert(token, (flag, seq));
        drop(st);
        if earliest {
            self.wake.notify_one();
        }
        token
    }

    /// Disarms a registration (the entry ended in time).
    pub(crate) fn cancel(&self, token: Token) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.regs.remove(&token);
    }

    fn run(&self) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let now = Instant::now();
            while let Some((&token, _)) = st.regs.iter().next() {
                if token.0 > now {
                    break;
                }
                if let Some((flag, seq)) = st.regs.remove(&token) {
                    flag.fire(seq);
                }
            }
            st = match st.regs.keys().next().map(|t| t.0) {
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
    use core::time::Duration;

    #[test]
    fn fires_only_the_registered_sequence() {
        let dog = Watchdog::global().expect("watchdog thread");
        let flag = Arc::new(ExpiryFlag::default());
        let t = dog.register(Instant::now() + Duration::from_millis(1), flag.clone(), 7);
        let start = Instant::now();
        while !flag.expired(7) && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(flag.expired(7));
        assert!(!flag.expired(8));
        dog.cancel(t);
        let t2 = dog.register(Instant::now() + Duration::from_secs(3600), flag.clone(), 9);
        dog.cancel(t2);
        std::thread::sleep(Duration::from_millis(5));
        assert!(!flag.expired(9), "a cancelled registration never fires");
    }
}
