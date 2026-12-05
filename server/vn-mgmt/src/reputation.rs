// SPDX-License-Identifier: MIT OR Apache-2.0
//! Player reputation from validated play and F-7 probation fault budget (ADR-0007 §D13, contracts T6/Q6/F-7/TMR-7).
//!
//! - Reputation accrues ONLY from server-validated play checkpoints with a strict per-UTC-day cap (never raw session
//!   duration; contracts T6).
//! - Attributed faults (rate-limit trips, invalid proofs, kicks, protocol violations) demote reputation and burn
//!   the probation fault budget, routing joiners to `vn-relay`'s probation pool (`RelayPoolSplit`).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use vn_types::PlayerId;

/// Relay admission pool assignment fed to `vn-auth` / `vn-relay` (`RelayPoolSplit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolAssignment {
    /// Established player eligible for the normal relay pool.
    Normal,
    /// New or demoted player routed to the isolated probation pool (F-7).
    Probation,
}

/// Attributed fault kinds that penalize reputation and consume the probation fault budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultKind {
    /// Rate-limit trip on join/action path.
    RateLimitTrip,
    /// Invalid handshake or PoP proof.
    InvalidProof,
    /// Administrative kick.
    AdminKick,
    /// Protocol framing or state violation.
    ProtocolViolation,
}

/// Tunable reputation & probation fault budget policy (`[INVENTED]` defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationPolicy {
    /// Maximum validated-play points credited per player per UTC day (T6 anti-farming cap).
    pub daily_play_cap: u32,
    /// Reputation score required to graduate from `Probation` into `Normal`.
    pub normal_threshold: u32,
    /// Maximum reputation score.
    pub max_score: u32,
    /// Initial probation fault budget per player (F-7).
    pub initial_fault_budget: u32,
}

impl Default for ReputationPolicy {
    fn default() -> Self {
        Self {
            daily_play_cap: 100,
            normal_threshold: 150,
            max_score: 1_000,
            initial_fault_budget: 20,
        }
    }
}

impl ReputationPolicy {
    /// Reputation penalty and fault-budget cost for `kind`.
    pub const fn fault_cost(kind: FaultKind) -> (u32, u32) {
        match kind {
            FaultKind::RateLimitTrip => (25, 2),
            FaultKind::InvalidProof => (40, 4),
            FaultKind::AdminKick => (100, 8),
            FaultKind::ProtocolViolation => (150, 10),
        }
    }
}

/// Per-player reputation and probation budget state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlayerReputation {
    /// Current reputation score (`0..=max_score`).
    pub score: u32,
    /// Remaining probation fault budget (`0` forces `Probation` until recovered).
    pub fault_budget: u32,
    /// Last UTC day (`unix_s / 86_400`) where validated play was credited.
    pub last_credit_day: u64,
    /// Points already credited during `last_credit_day`.
    pub credited_today: u32,
}

/// Authoritative reputation ledger tracking validated play and attributed faults.
#[derive(Debug, Clone)]
pub struct ReputationLedger {
    policy: ReputationPolicy,
    players: HashMap<PlayerId, PlayerReputation>,
}

impl ReputationLedger {
    /// Creates a new ledger under `policy`.
    pub fn new(policy: ReputationPolicy) -> Self {
        Self {
            policy,
            players: HashMap::new(),
        }
    }

    /// Active policy.
    pub const fn policy(&self) -> ReputationPolicy {
        self.policy
    }

    fn entry(&mut self, player: PlayerId) -> &mut PlayerReputation {
        let init_budget = self.policy.initial_fault_budget;
        self.players.entry(player).or_insert(PlayerReputation {
            score: 0,
            fault_budget: init_budget,
            last_credit_day: 0,
            credited_today: 0,
        })
    }

    /// Credits server-validated play points for `player` at `unix_s`, strictly bounded by `daily_play_cap`.
    /// Returns the actual points added.
    pub fn credit_validated_play(&mut self, player: PlayerId, points: u32, unix_s: u64) -> u32 {
        let day = unix_s / 86_400;
        let cap = self.policy.daily_play_cap;
        let max_score = self.policy.max_score;
        let init_budget = self.policy.initial_fault_budget;
        let rec = self.entry(player);
        if rec.last_credit_day != day {
            rec.last_credit_day = day;
            rec.credited_today = 0;
            // Gradual daily fault-budget regeneration (+2/day up to initial_fault_budget).
            rec.fault_budget = rec.fault_budget.saturating_add(2).min(init_budget);
        }
        let room = cap.saturating_sub(rec.credited_today);
        let applied = points.min(room);
        rec.credited_today = rec.credited_today.saturating_add(applied);
        rec.score = rec.score.saturating_add(applied).min(max_score);
        applied
    }

    /// Records an attributed fault, demoting reputation and deducting from the probation fault budget.
    pub fn record_fault(&mut self, player: PlayerId, kind: FaultKind) -> PoolAssignment {
        let (rep_penalty, budget_cost) = ReputationPolicy::fault_cost(kind);
        let rec = self.entry(player);
        rec.score = rec.score.saturating_sub(rep_penalty);
        rec.fault_budget = rec.fault_budget.saturating_sub(budget_cost);
        self.pool_for(player)
    }

    /// Computes whether `player` belongs in the `Normal` or `Probation` relay pool.
    pub fn pool_for(&self, player: PlayerId) -> PoolAssignment {
        match self.players.get(&player) {
            Some(rec) if rec.score >= self.policy.normal_threshold && rec.fault_budget > 0 => {
                PoolAssignment::Normal
            }
            _ => PoolAssignment::Probation,
        }
    }

    /// Snapshot of a player's current reputation state.
    pub fn get(&self, player: PlayerId) -> Option<PlayerReputation> {
        self.players.get(&player).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daily_cap_and_fault_demotion_govern_probation_pool() {
        let mut ledger = ReputationLedger::new(ReputationPolicy::default());
        let p = PlayerId::new(10).unwrap();
        assert_eq!(ledger.pool_for(p), PoolAssignment::Probation);

        // Day 1: trying to farm 500 points is capped at 100/day -> still Probation (< 150).
        assert_eq!(ledger.credit_validated_play(p, 500, 86_400), 100);
        assert_eq!(ledger.pool_for(p), PoolAssignment::Probation);

        // Day 2: +60 validated play -> score 160 >= 150 -> graduates to Normal.
        assert_eq!(ledger.credit_validated_play(p, 60, 2 * 86_400), 60);
        assert_eq!(ledger.pool_for(p), PoolAssignment::Normal);

        // Admin kick (-100) demotes back to Probation immediately.
        assert_eq!(
            ledger.record_fault(p, FaultKind::AdminKick),
            PoolAssignment::Probation
        );
    }
}
