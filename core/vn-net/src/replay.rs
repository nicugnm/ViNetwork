// SPDX-License-Identifier: MIT OR Apache-2.0
//! Replay protection (netcode 1.03 "Replay Protection"; ADR-0002 rev 4 F1).
//!
//! The reference rejects already-received sequences **before** decrypting ([`ReplayWindow::already_received`])
//! and advances only **after** a successful decrypt ([`ReplayWindow::advance`]), so forged packets cannot move
//! the window. Applies to keep-alive, payload and disconnect packets on both sides.

/// Default window: 256 entries per client (netcode guidance).
pub const DEFAULT_REPLAY_WINDOW: usize = 256;

const EMPTY: u64 = u64::MAX;

/// A sliding replay window.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    most_recent: u64,
    received: Box<[u64]>,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_WINDOW)
    }
}

impl ReplayWindow {
    /// A window of `size` entries (at least 1).
    pub fn new(size: usize) -> Self {
        Self {
            most_recent: 0,
            received: vec![EMPTY; size.max(1)].into_boxed_slice(),
        }
    }

    fn size(&self) -> u64 {
        self.received.len() as u64
    }

    fn index(&self, seq: u64) -> usize {
        seq.checked_rem(self.size()).unwrap_or(0) as usize
    }

    /// The pre-decrypt test: `true` means "drop" (too old or already seen). `u64::MAX` is always refused.
    pub fn already_received(&self, seq: u64) -> bool {
        if seq == EMPTY {
            return true;
        }
        if seq.saturating_add(self.size()) <= self.most_recent {
            return true;
        }
        match self.received.get(self.index(seq)) {
            Some(&EMPTY) => false,
            Some(&stored) => stored >= seq,
            None => true,
        }
    }

    /// The post-decrypt update.
    pub fn advance(&mut self, seq: u64) {
        if seq == EMPTY {
            return;
        }
        if seq > self.most_recent {
            self.most_recent = seq;
        }
        let i = self.index(seq);
        if let Some(slot) = self.received.get_mut(i) {
            *slot = seq;
        }
    }

    /// Highest sequence accepted so far.
    pub fn most_recent(&self) -> u64 {
        self.most_recent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rejects_duplicates_and_old() {
        let mut w = ReplayWindow::new(256);
        assert!(!w.already_received(0));
        w.advance(0);
        assert!(w.already_received(0));
        assert!(!w.already_received(1));
        w.advance(1000);
        assert!(w.already_received(1000));
        assert!(w.already_received(744), "1000 - 256 is outside the window");
        assert!(!w.already_received(745));
        w.advance(745);
        assert!(w.already_received(745));
        assert!(w.already_received(u64::MAX));
    }

    #[test]
    fn decrypt_failure_does_not_advance() {
        // Model of the server: only `advance` after a successful decrypt.
        let w = ReplayWindow::new(16);
        for forged in [5u64, 1_000_000, u64::MAX - 1] {
            assert!(!w.already_received(forged));
            // decrypt fails → no advance
        }
        assert_eq!(w.most_recent(), 0);
    }

    proptest! {
        /// No sequence is ever accepted twice, regardless of order.
        #[test]
        fn never_accepts_twice(seqs in proptest::collection::vec(0u64..2000, 0..500)) {
            let mut w = ReplayWindow::new(64);
            let mut accepted = std::collections::HashSet::new();
            for s in seqs {
                if !w.already_received(s) {
                    prop_assert!(accepted.insert(s), "sequence {} accepted twice", s);
                    w.advance(s);
                }
            }
        }

        /// In-order delivery is always accepted.
        #[test]
        fn in_order_accepted(start in 0u64..1_000_000, n in 1usize..300) {
            let mut w = ReplayWindow::new(256);
            for s in start..start + n as u64 {
                prop_assert!(!w.already_received(s));
                w.advance(s);
            }
        }
    }
}
