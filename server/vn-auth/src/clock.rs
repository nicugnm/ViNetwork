// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wall clock (UTC) for tokens, tickets, nonces, ID-token checks and records. Hook deadlines use Tokio's monotonic
//! time instead.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use vn_types::UnixMillis;

/// Wall clock (UTC).
pub trait Clock: Send + Sync {
    /// Now.
    fn now(&self) -> UnixMillis;
}

/// The system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixMillis {
        UnixMillis::now()
    }
}

/// A settable clock (tests, simulations).
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// A clock at `t`.
    pub fn new(t: UnixMillis) -> Self {
        Self(AtomicU64::new(t.get()))
    }
    /// Sets the time.
    pub fn set(&self, t: UnixMillis) {
        self.0.store(t.get(), Ordering::SeqCst);
    }
    /// Advances the time.
    pub fn advance(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let _ = self.0.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
            Some(v.saturating_add(ms))
        });
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UnixMillis {
        UnixMillis::new(self.0.load(Ordering::SeqCst))
    }
}
