// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reconciliation for entities this client simulates (owner-client physics, ADR-0003 §D7-§D8).
//!
//! The game (through the adapter) is the predictor: it simulates the owned entity locally and the core sends owner
//! updates `{ownership_epoch, owner_seq, transform}` at `up_hz`. The server validates each update; a rejected one is
//! answered with `Correction{epoch, seq, server_state}`. Because game physics cannot be replayed, the core **rebases**:
//! the error `server_state(seq) − sent_state(seq)` is added to the current local state, so motion since `seq` is kept.
//! Small errors blend in over [`BLEND_US`]; large ones (> [`SNAP_DISTANCE_M`]) or unknown sequences snap. History
//! entries after `seq` are rebased too, so a burst of corrections does not double-apply. Corrections for another
//! ownership epoch are stale and ignored (contracts §2.6: `ownership_epoch` changes only on grant/revoke).
//!
//! All thresholds are `[INVENTED]` client defaults.

use std::collections::VecDeque;

use vn_types::Vec3;

use crate::math::{Transform, add, length, scale, sub};

/// Owner-update history kept for rebasing (≈3 s at 20 Hz).
pub const HISTORY: usize = 64;
/// Errors below this are noise and ignored (m) [INVENTED].
pub const IGNORE_DISTANCE_M: f32 = 0.05;
/// Errors above this snap instead of blending (m) [INVENTED].
pub const SNAP_DISTANCE_M: f32 = 4.0;
/// Blend duration for small corrections (µs) [INVENTED].
pub const BLEND_US: u32 = 150_000;

/// `a` is newer than `b` in wrapping u16 sequence space.
pub fn seq_newer(a: u16, b: u16) -> bool {
    let d = a.wrapping_sub(b);
    d != 0 && d < 0x8000
}

/// What a correction asks the core to do now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CorrectionAction {
    /// Stale epoch, duplicate or below noise: nothing.
    Ignore,
    /// Place the entity at this transform immediately.
    Snap(Transform),
    /// A blend started; [`OwnedState::frame_adjust`] applies it over the next frames.
    Blend,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Blend {
    remaining: Vec3,
    remaining_us: u32,
}

/// Ownership and reconciliation state of one owned entity.
#[derive(Debug, Clone)]
pub struct OwnedState {
    epoch: u16,
    next_seq: u16,
    history: VecDeque<(u16, Transform)>,
    blend: Option<Blend>,
    last_corrected: Option<u16>,
    /// Corrections applied (blend or snap).
    pub corrections: u64,
    /// Corrections that snapped.
    pub snaps: u64,
}

impl OwnedState {
    /// Ownership granted at `epoch`.
    pub fn new(epoch: u16) -> Self {
        Self {
            epoch,
            next_seq: 1,
            history: VecDeque::with_capacity(HISTORY),
            blend: None,
            last_corrected: None,
            corrections: 0,
            snaps: 0,
        }
    }

    /// Current ownership epoch.
    pub fn epoch(&self) -> u16 {
        self.epoch
    }

    /// A re-grant (same or new epoch). A new epoch drops history and any blend.
    pub fn regrant(&mut self, epoch: u16) {
        if epoch != self.epoch {
            *self = Self::new(epoch);
        }
    }

    /// Record an owner update about to be sent; returns its `owner_seq`.
    pub fn record_sent(&mut self, t: Transform) -> u16 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.history.len() >= HISTORY {
            self.history.pop_front();
        }
        self.history.push_back((seq, t));
        seq
    }

    /// Entries in the rebase history.
    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    /// True while a blend is in progress.
    pub fn blending(&self) -> bool {
        self.blend.is_some()
    }

    /// Handle `Correction{epoch, seq, server}` given the entity's `current` local transform.
    pub fn on_correction(
        &mut self,
        epoch: u16,
        seq: u16,
        server: Transform,
        current: Transform,
    ) -> CorrectionAction {
        if epoch != self.epoch || !server.is_finite() {
            return CorrectionAction::Ignore;
        }
        if self.last_corrected.is_some_and(|l| !seq_newer(seq, l)) {
            return CorrectionAction::Ignore; // duplicate or older than one already applied
        }
        self.last_corrected = Some(seq);
        let sent = self
            .history
            .iter()
            .find(|(s, _)| *s == seq)
            .map(|(_, t)| *t);
        let Some(sent) = sent else {
            // Too old to rebase (or never sent): adopt the server state outright.
            self.history.clear();
            self.blend = None;
            self.corrections = self.corrections.saturating_add(1);
            self.snaps = self.snaps.saturating_add(1);
            return CorrectionAction::Snap(server);
        };
        let error = sub(server.position, sent.position);
        // Drop history up to `seq`, rebase what came after.
        self.history.retain(|(s, _)| seq_newer(*s, seq));
        for (_, t) in self.history.iter_mut() {
            t.position = add(t.position, error);
        }
        let dist = length(error);
        if !dist.is_finite() || dist < IGNORE_DISTANCE_M {
            return CorrectionAction::Ignore;
        }
        self.corrections = self.corrections.saturating_add(1);
        // Any unfinished blend is folded in, so the total offset is applied exactly once.
        let pending = self.blend.take().map_or(Vec3::ZERO, |b| b.remaining);
        let total = add(error, pending);
        if dist > SNAP_DISTANCE_M {
            self.snaps = self.snaps.saturating_add(1);
            return CorrectionAction::Snap(Transform {
                position: add(current.position, total),
                ..current
            });
        }
        self.blend = Some(Blend {
            remaining: total,
            remaining_us: BLEND_US,
        });
        CorrectionAction::Blend
    }

    /// Per-frame blend step: returns the transform to set this frame, if a blend is in progress.
    pub fn frame_adjust(&mut self, dt_us: u32, current: Transform) -> Option<Transform> {
        let b = self.blend?;
        let step_us = dt_us.min(b.remaining_us);
        let frac = if b.remaining_us == 0 {
            1.0
        } else {
            step_us as f32 / b.remaining_us as f32
        };
        let delta = scale(b.remaining, frac);
        let remaining_us = b.remaining_us.saturating_sub(step_us);
        self.blend = if remaining_us == 0 {
            None
        } else {
            Some(Blend {
                remaining: sub(b.remaining, delta),
                remaining_us,
            })
        };
        // History entries not yet acknowledged were sent before this frame's delta; they were already rebased by the
        // full error in `on_correction`, so nothing to do here.
        Some(Transform {
            position: add(current.position, delta),
            ..current
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn at(x: f32) -> Transform {
        Transform::at(Vec3::new(x, 0.0, 0.0))
    }

    #[test]
    fn sequence_wraps() {
        assert!(seq_newer(1, 0));
        assert!(seq_newer(0, 65535));
        assert!(!seq_newer(65535, 0));
        assert!(!seq_newer(5, 5));
    }

    #[test]
    fn small_error_blends_to_the_full_offset() {
        let mut o = OwnedState::new(1);
        let s1 = o.record_sent(at(10.0));
        let _s2 = o.record_sent(at(11.0));
        // Server says the entity was at 9.0 at s1 (error −1 m); now locally at 12.0.
        assert_eq!(
            o.on_correction(1, s1, at(9.0), at(12.0)),
            CorrectionAction::Blend
        );
        assert_eq!(o.history_len(), 1, "history up to s1 dropped");
        let mut cur = at(12.0);
        let mut frames = 0;
        while let Some(t) = o.frame_adjust(16_667, cur) {
            cur = t;
            frames += 1;
            assert!(frames < 100);
        }
        assert!((cur.position.x - 11.0).abs() < 1e-4, "{}", cur.position.x);
        assert!(frames >= 8, "blended over ~150 ms: {frames}");
        assert_eq!(o.corrections, 1);
        assert_eq!(o.snaps, 0);
    }

    #[test]
    fn large_error_snaps_with_rebase() {
        let mut o = OwnedState::new(3);
        let s = o.record_sent(at(100.0));
        match o.on_correction(3, s, at(0.0), at(105.0)) {
            CorrectionAction::Snap(t) => assert!((t.position.x - 5.0).abs() < 1e-4),
            other => panic!("expected snap, got {other:?}"),
        }
        assert_eq!(o.snaps, 1);
    }

    #[test]
    fn unknown_seq_adopts_server_state() {
        let mut o = OwnedState::new(1);
        o.record_sent(at(0.0));
        assert_eq!(
            o.on_correction(1, 999, at(7.0), at(1.0)),
            CorrectionAction::Snap(at(7.0))
        );
    }

    #[test]
    fn stale_epoch_duplicates_and_noise_are_ignored() {
        let mut o = OwnedState::new(2);
        let s = o.record_sent(at(1.0));
        assert_eq!(
            o.on_correction(1, s, at(0.0), at(1.0)),
            CorrectionAction::Ignore
        );
        assert_eq!(
            o.on_correction(2, s, at(1.01), at(1.0)),
            CorrectionAction::Ignore
        );
        assert_eq!(
            o.on_correction(2, s, at(0.0), at(1.0)),
            CorrectionAction::Ignore,
            "duplicate seq"
        );
        let mut nan = at(0.0);
        nan.position.y = f32::NAN;
        let s2 = o.record_sent(at(1.0));
        assert_eq!(
            o.on_correction(2, s2, nan, at(1.0)),
            CorrectionAction::Ignore
        );
        o.regrant(5);
        assert_eq!(o.epoch(), 5);
        assert_eq!(o.history_len(), 0);
    }

    #[test]
    fn history_is_bounded() {
        let mut o = OwnedState::new(1);
        for i in 0..(HISTORY as u32 * 3) {
            o.record_sent(at(i as f32));
        }
        assert_eq!(o.history_len(), HISTORY);
    }

    proptest! {
        #[test]
        // Frame times are >= 1 ms so that 1,000 frames always cover BLEND_US (150 ms); with 1 µs frames the loop
        // below would stop after 1 ms and the property would fail for a test-harness reason, not a code defect.
        fn blend_applies_exactly_the_error(err in -3.9f32..3.9, dts in proptest::collection::vec(1_000u32..60_000, 1..50)) {
            prop_assume!(err.abs() > IGNORE_DISTANCE_M);
            let mut o = OwnedState::new(1);
            let s = o.record_sent(at(50.0));
            prop_assert_eq!(o.on_correction(1, s, at(50.0 + err), at(60.0)), CorrectionAction::Blend);
            let mut cur = at(60.0);
            for dt in dts.iter().cycle().take(1000) {
                match o.frame_adjust(*dt, cur) {
                    Some(t) => cur = t,
                    None => break,
                }
            }
            prop_assert!(!o.blending());
            prop_assert!((cur.position.x - (60.0 + err)).abs() < 1e-3);
        }

        #[test]
        fn corrections_never_panic(epoch in any::<u16>(), seq in any::<u16>(), x in any::<f32>(), n in 0usize..100) {
            let mut o = OwnedState::new(epoch);
            for i in 0..n { o.record_sent(at(i as f32)); }
            let _ = o.on_correction(epoch, seq, at(x), at(0.0));
            let _ = o.frame_adjust(16_000, at(0.0));
        }
    }
}
