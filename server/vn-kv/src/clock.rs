// SPDX-License-Identifier: MIT OR Apache-2.0
//! Time sources: monotonic milliseconds for rate limits, wall-clock milliseconds for CallId ages (P3).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// A clock.
pub trait Clock: Send + Sync + 'static {
    /// Monotonic milliseconds since an arbitrary origin.
    fn mono_ms(&self) -> u64;
    /// Wall-clock milliseconds since the Unix epoch.
    fn unix_ms(&self) -> u64;
}

/// The host clock.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn mono_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
    fn unix_ms(&self) -> u64 {
        vn_types::UnixMillis::now().get()
    }
}

/// A manually advanced clock for deterministic tests.
#[derive(Debug, Default)]
pub struct ManualClock {
    mono: AtomicU64,
    unix: AtomicU64,
}

impl ManualClock {
    /// A clock at wall time `unix_ms`.
    pub fn new(unix_ms: u64) -> Self {
        Self {
            mono: AtomicU64::new(0),
            unix: AtomicU64::new(unix_ms),
        }
    }
    /// Advances both clocks.
    pub fn advance_ms(&self, ms: u64) {
        self.mono.fetch_add(ms, Ordering::SeqCst);
        self.unix.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn mono_ms(&self) -> u64 {
        self.mono.load(Ordering::SeqCst)
    }
    fn unix_ms(&self) -> u64 {
        self.unix.load(Ordering::SeqCst)
    }
}
