// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sequence numbers and ack bitfields (ADR-0002 rev 4 §D5 VNP header `ack u16 | ack_bits u32`, §D7).
//!
//! The VNP packet sequence **is** the netcode packet sequence (u64, never on the wire twice); the VNP header
//! carries its low 16 bits. `ack` names the most recent packet received, and bit *i* of `ack_bits` says that
//! packet `ack − 1 − i` was received, so one header acknowledges a window of 33 packets.
//!
//! [`SequenceBuffer`] is the fixed-capacity ring both sides use for per-packet state; nothing here allocates per
//! packet after construction.

/// True when 16-bit sequence `a` is newer than `b` under wrap-around.
pub const fn seq16_newer(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000
}

/// Signed distance `a − b` of two 16-bit sequences under wrap-around, in `[-32768, 32767]`.
pub const fn seq16_distance(a: u16, b: u16) -> i16 {
    a.wrapping_sub(b) as i16
}

/// Reconstructs the full 64-bit sequence whose low 16 bits are `low`, as the closest value ≤ `reference`.
/// Returns `None` when no such non-negative value exists.
pub const fn widen_seq16(low: u16, reference: u64) -> Option<u64> {
    let back = (reference as u16).wrapping_sub(low) as u64;
    reference.checked_sub(back)
}

/// Receiver side: records received packet sequences and produces `(ack, ack_bits)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AckTracker {
    latest: Option<u64>,
    bits: u32,
}

impl AckTracker {
    /// An empty tracker.
    pub const fn new() -> Self {
        Self {
            latest: None,
            bits: 0,
        }
    }

    /// Records an authenticated packet sequence. Returns `false` if it was already recorded or is older than the
    /// 33-packet window (the replay window, not this tracker, decides acceptance).
    pub fn record(&mut self, seq: u64) -> bool {
        match self.latest {
            None => {
                self.latest = Some(seq);
                self.bits = 0;
                true
            }
            Some(latest) if seq > latest => {
                let shift = seq.saturating_sub(latest);
                // Shift the old `latest` into the bit field as bit (shift − 1).
                self.bits = if shift >= 33 {
                    0
                } else {
                    let s = shift as u32;
                    self.bits
                        .checked_shl(s)
                        .unwrap_or(0)
                        .wrapping_add(1u32.wrapping_shl(s.saturating_sub(1)))
                };
                self.latest = Some(seq);
                true
            }
            Some(latest) => {
                let back = latest.saturating_sub(seq);
                if back == 0 || back > 32 {
                    return false;
                }
                let bit = 1u32.wrapping_shl((back as u32).saturating_sub(1));
                if self.bits & bit != 0 {
                    return false;
                }
                self.bits |= bit;
                true
            }
        }
    }

    /// The header fields, or `None` before any packet was received.
    pub fn header(&self) -> Option<(u16, u32)> {
        self.latest.map(|l| (l as u16, self.bits))
    }

    /// The most recent sequence received.
    pub const fn latest(&self) -> Option<u64> {
        self.latest
    }

    /// True when `seq` is recorded (within the window).
    pub fn contains(&self, seq: u64) -> bool {
        match self.latest {
            None => false,
            Some(l) if seq == l => true,
            Some(l) if seq > l => false,
            Some(l) => {
                let back = l.saturating_sub(seq);
                back <= 32 && self.bits & 1u32.wrapping_shl((back as u32).saturating_sub(1)) != 0
            }
        }
    }
}

/// Expands an ack header into the full sequences it acknowledges, newest first, relative to `latest_sent`.
/// Values that would refer to packets never sent (above `latest_sent`) cannot be produced.
pub fn acked_sequences(ack: u16, ack_bits: u32, latest_sent: u64) -> impl Iterator<Item = u64> {
    let base = widen_seq16(ack, latest_sent);
    let head = base.into_iter();
    let tail = (0u32..32).filter_map(move |i| {
        let b = base?;
        if ack_bits & 1u32.wrapping_shl(i) == 0 {
            return None;
        }
        b.checked_sub(u64::from(i).saturating_add(1))
    });
    head.chain(tail)
}

/// A fixed-capacity ring of per-sequence entries keyed by the full 64-bit sequence.
#[derive(Debug, Clone)]
pub struct SequenceBuffer<T> {
    entries: Vec<Option<(u64, T)>>,
}

impl<T> SequenceBuffer<T> {
    /// A ring with `capacity` slots (at least 1).
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let mut entries = Vec::with_capacity(capacity);
        entries.resize_with(capacity, || None);
        Self { entries }
    }

    /// Number of slots.
    pub fn capacity(&self) -> usize {
        self.entries.len()
    }

    fn index(&self, seq: u64) -> usize {
        let cap = self.entries.len().max(1) as u64;
        seq.checked_rem(cap).unwrap_or(0) as usize
    }

    /// Inserts `value` for `seq`, returning the entry it displaced (an older sequence sharing the slot).
    pub fn insert(&mut self, seq: u64, value: T) -> Option<(u64, T)> {
        let i = self.index(seq);
        self.entries
            .get_mut(i)
            .and_then(|slot| slot.replace((seq, value)))
    }

    /// The entry for exactly `seq`.
    pub fn get(&self, seq: u64) -> Option<&T> {
        match self.entries.get(self.index(seq)) {
            Some(Some((s, v))) if *s == seq => Some(v),
            _ => None,
        }
    }

    /// Mutable access to the entry for exactly `seq`.
    pub fn get_mut(&mut self, seq: u64) -> Option<&mut T> {
        let i = self.index(seq);
        match self.entries.get_mut(i) {
            Some(Some((s, v))) if *s == seq => Some(v),
            _ => None,
        }
    }

    /// Removes and returns the entry for exactly `seq`.
    pub fn remove(&mut self, seq: u64) -> Option<T> {
        let i = self.index(seq);
        let slot = self.entries.get_mut(i)?;
        match slot {
            Some((s, _)) if *s == seq => slot.take().map(|(_, v)| v),
            _ => None,
        }
    }

    /// Iterates over the stored entries in slot order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)> {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref().map(|(s, v)| (*s, v)))
    }

    /// Removes every entry matching `pred` and returns them.
    pub fn drain_where(&mut self, mut pred: impl FnMut(u64, &T) -> bool) -> Vec<(u64, T)> {
        let mut out = Vec::new();
        for slot in &mut self.entries {
            if let Some((s, v)) = slot
                && pred(*s, v)
                && let Some(e) = slot.take()
            {
                out.push(e);
            }
        }
        out
    }

    /// Removes every entry.
    pub fn clear(&mut self) {
        for slot in &mut self.entries {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn wraparound_comparisons() {
        assert!(seq16_newer(1, 0));
        assert!(seq16_newer(0, 65535));
        assert!(!seq16_newer(65535, 0));
        assert!(!seq16_newer(5, 5));
        assert_eq!(seq16_distance(2, 65534), 4);
        assert_eq!(widen_seq16(0xFFFF, 0x1_0002), Some(0xFFFF));
        assert_eq!(widen_seq16(5, 3), None);
        assert_eq!(widen_seq16(3, 3), Some(3));
    }

    #[test]
    fn tracker_window() {
        let mut t = AckTracker::new();
        assert!(t.header().is_none());
        assert!(t.record(10));
        assert!(t.record(12));
        assert!(!t.record(12));
        assert!(t.record(11));
        assert!(!t.record(11));
        let (ack, bits) = t.header().unwrap();
        assert_eq!(ack, 12);
        assert_eq!(bits & 0b11, 0b11);
        let acked: Vec<u64> = acked_sequences(ack, bits, 12).collect();
        assert_eq!(acked, vec![12, 11, 10]);
        assert!(t.record(100));
        assert_eq!(t.header().unwrap().1, 0);
        assert!(!t.record(50));
    }

    #[test]
    fn sequence_buffer_slots() {
        let mut b = SequenceBuffer::with_capacity(4);
        assert!(b.insert(1, 'a').is_none());
        assert_eq!(b.insert(5, 'b'), Some((1, 'a')));
        assert_eq!(b.get(5), Some(&'b'));
        assert_eq!(b.get(1), None);
        assert_eq!(b.remove(5), Some('b'));
        assert_eq!(b.remove(5), None);
    }

    proptest! {
        /// Every recorded sequence within 32 of the latest is reported by the header (model check).
        #[test]
        fn tracker_matches_model(seqs in proptest::collection::vec(0u64..200, 1..100)) {
            let mut t = AckTracker::new();
            let mut seen = std::collections::BTreeSet::new();
            for s in seqs {
                let latest = t.latest();
                let accepted = t.record(s);
                let model = match latest {
                    None => true,
                    Some(l) if s > l => true,
                    Some(l) => l - s <= 32 && l != s && !seen.contains(&s),
                };
                prop_assert_eq!(accepted, model);
                if accepted { seen.insert(s); }
            }
            let latest = t.latest().unwrap();
            let (ack, bits) = t.header().unwrap();
            let acked: std::collections::BTreeSet<u64> = acked_sequences(ack, bits, latest).collect();
            let expected: std::collections::BTreeSet<u64> = seen.iter().copied().filter(|s| latest - s <= 32).collect();
            prop_assert_eq!(acked, expected);
        }

        #[test]
        fn acked_never_exceeds_latest(ack in any::<u16>(), bits in any::<u32>(), latest in any::<u64>()) {
            for s in acked_sequences(ack, bits, latest) {
                prop_assert!(s <= latest);
            }
        }
    }
}
