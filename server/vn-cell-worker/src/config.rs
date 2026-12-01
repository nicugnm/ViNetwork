// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cell-worker configuration. Every number is an `[INVENTED]` default from the cited section; worlds override them in
//! `cluster.toml` / `validation.toml` (owners may tighten validation, never loosen it without `unsafe_overrides`).

use vn_repl::{BatchRules, KinematicQuant, MovementLimits, ViewConfig};
use vn_spatial::GhostPolicy;
use vn_types::TickSpan;

/// Worker parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkerConfig {
    /// Checkpoint interval C (contracts C1: 5 s).
    pub checkpoint_interval: TickSpan,
    /// Re-send an unacknowledged checkpoint after this long (store stalls, ADR-0003 §D13).
    pub checkpoint_retry: TickSpan,
    /// RTJ retention (contracts C3: ≥ C + TTL + sweep + margin = 12 s).
    pub rtj_retention: TickSpan,
    /// Forwarding-entry lifetime (ADR-0003 §D7: 60 s).
    pub forwarding_ttl: TickSpan,
    /// Tombstone lifetime (contracts C3: 3C).
    pub tombstone_ttl: TickSpan,
    /// Query after this long without Accept (ADR-0003 §D7: 500 ms).
    pub offer_query_after: TickSpan,
    /// Escalate to the cell manager after this long (ADR-0003 §D7: 1 s).
    pub offer_escalate_after: TickSpan,
    /// Owner updates buffered while OFFERING at most this long (ADR-0003 §D7: 2 s).
    pub offer_buffer_max: TickSpan,
    /// Wait before re-offering after a refusal. `[INVENTED]` 250 ms.
    pub offer_retry_after: TickSpan,
    /// A `Refused` (or `Defer`) counts only this long after its Offer was made (ADR-0003 rev 4.2, H6-1: 8 s =
    /// 240 ticks, below `rtj_retention`); later answers are dropped and the source keeps querying and escalating.
    pub offer_refuse_window: TickSpan,
    /// An ARRIVING target repeats its `Accept` this often until the Commit arrives (H6-2: 8 ticks).
    pub accept_repeat: TickSpan,
    /// A handed-off entity is published as removed this long after its Commit, so the target's announcement
    /// reaches common subscribers first (vn-it W3code-5 ladder regression after H6-2) `[INVENTED]` 16 ticks.
    pub departure_grace: TickSpan,
    /// A planned drain waits this long at most for its transfers in flight to settle before its final checkpoint
    /// (ADR-0003 §D3 rev 4.2: a settled drain migrates at the same continuity, an unsettled one is swept). `[INVENTED]`
    /// 2 s (above `offer_escalate_after`; an honest handoff settles in a few ticks).
    pub drain_settle_max: TickSpan,
    /// Ghosts not refreshed for this long are dropped. `[INVENTED]` 1 s.
    pub ghost_ttl: TickSpan,
    /// Node heartbeat period (contracts §5.4: 1 s).
    pub heartbeat: TickSpan,
    /// Inbox bound per worker (contracts B3 bounded queues). `[INVENTED]`.
    pub max_inbox: usize,
    /// Owner updates buffered per OFFERING entity. `[INVENTED]`.
    pub max_offer_buffer: usize,
    /// Most entities one Cell holds (memory bound). `[INVENTED]`.
    pub max_entities_per_cell: usize,
    /// Ghost and hysteresis margins (ADR-0003 §D6).
    pub ghost: GhostPolicy,
    /// A3 receiver view parameters.
    pub view: ViewConfig,
    /// Movement limits (one class in M1; per archetype class from M2).
    pub movement: MovementLimits,
    /// Kinematic quantization of the world.
    pub quant: KinematicQuant,
    /// C6 batch rules (the worker self-checks positions against them before writing).
    pub batch_rules: BatchRules,
}

impl WorkerConfig {
    /// Defaults for a world whose playable area starts at `(origin_x, origin_y)` (quantization origin).
    pub fn new(origin_x: f32, origin_y: f32) -> Result<Self, vn_repl::schema::QuantError> {
        Ok(Self {
            checkpoint_interval: TickSpan::from_secs(5),
            checkpoint_retry: TickSpan::from_secs(10),
            rtj_retention: TickSpan::from_secs(12),
            forwarding_ttl: TickSpan::from_secs(60),
            tombstone_ttl: TickSpan::from_secs(15),
            offer_query_after: TickSpan::from_ticks(15),
            offer_escalate_after: TickSpan::from_secs(1),
            offer_buffer_max: TickSpan::from_secs(2),
            offer_retry_after: TickSpan::from_ticks(8),
            offer_refuse_window: TickSpan::from_ticks(240),
            accept_repeat: TickSpan::from_ticks(8),
            departure_grace: TickSpan::from_ticks(16),
            drain_settle_max: TickSpan::from_secs(2),
            ghost_ttl: TickSpan::from_secs(1),
            heartbeat: TickSpan::from_secs(1),
            max_inbox: 1 << 16,
            max_offer_buffer: 64,
            max_entities_per_cell: 8192,
            ghost: GhostPolicy::default(),
            view: ViewConfig::default(),
            movement: MovementLimits::for_speed(70.0),
            quant: KinematicQuant::standard(origin_x, origin_y)?,
            batch_rules: BatchRules {
                fresh_max_age: TickSpan::from_secs(120),
                ..BatchRules::default()
            },
        })
    }
}
