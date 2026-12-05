// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-relay ticket key derivation (F-3), attack-mode per-prefix admission scaling, and probation relay-subset waves
//! (ADR-0002 §D2.3, §D10; threat model F-3, Attacks C, E′, F, G, I, J).

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::link::RelayId;
use crate::ticket::RouteTicketKey;

/// Derives a per-relay route-ticket encryption key `k_rt(relay_id)` from the world's epoch master key (F-3: a
/// compromised relay can neither forge nor decrypt route tickets of any other relay).
pub fn derive_relay_ticket_key(epoch_master: &[u8; 32], relay: RelayId) -> RouteTicketKey {
    let mut h = Sha256::new();
    h.update(b"vn-relay/route-ticket/v1\0");
    h.update(epoch_master);
    h.update(relay.0.to_le_bytes());
    let out: [u8; 32] = h.finalize().into();
    RouteTicketKey::new(&out)
}

/// Derives a per-relay REBIND-sketch key `k_rb(relay_id)` from `k_epoch` so attackers cannot correlate REBIND
/// sketch buckets across distinct relays.
pub fn derive_relay_rebind_key(k_epoch: &[u8; 32], relay: RelayId) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vn-relay/rebind-sketch/v1\0");
    h.update(k_epoch);
    h.update(relay.0.to_le_bytes());
    h.finalize().into()
}

/// Relay defense posture (ADR-0002 §D10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefensePosture {
    /// Normal operation: standard per-source and per-prefix budgets.
    Normal,
    /// Attack mode: strict allow-map enforcement, reduced unauthenticated budgets, probation pool isolation.
    AttackMode,
}

/// Computes the per-prefix unauthenticated packet budget scaled by `live_sessions` in that prefix (ADR-0002 §D10).
///
/// Under `AttackMode`, prefixes with zero live sessions get only a minimal floor (`base_floor`), while prefixes
/// carrying legitimate live sessions scale linearly up to `cap` so residential NATs behind CGNAT stay reachable.
pub fn prefix_budget(
    posture: DefensePosture,
    live_sessions_in_prefix: u32,
    normal_budget: u32,
    attack_floor: u32,
    per_live_session: u32,
    cap: u32,
) -> u32 {
    match posture {
        DefensePosture::Normal => normal_budget.min(cap),
        DefensePosture::AttackMode => {
            let scaled = attack_floor
                .saturating_add(live_sessions_in_prefix.saturating_mul(per_live_session));
            scaled.min(cap)
        }
    }
}

/// Relay pool partition separating established players from unproven / probation accounts (ADR-0002 §D2.3; F-7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPoolSplit {
    /// Relays serving established / trusted sessions.
    pub steady: Vec<RelayId>,
    /// Isolated probation relays absorbing new or low-reputation joiners during an attack wave.
    pub probation: Vec<RelayId>,
}

impl RelayPoolSplit {
    /// Selects a deterministic `k`-relay subset for a client wave (ADR-0002 §D2.3 `RelaySet` waves: rotates away
    /// from any drained or under-attack relay without exposing the full fleet).
    pub fn select_wave(
        &self,
        is_probation: bool,
        account_seed: &[u8; 32],
        wave_epoch: u64,
        subset_size: usize,
        excluded: &HashSet<RelayId>,
    ) -> Vec<RelayId> {
        let pool = if is_probation && !self.probation.is_empty() {
            &self.probation
        } else {
            &self.steady
        };
        let mut ranked: Vec<([u8; 32], RelayId)> = pool
            .iter()
            .copied()
            .filter(|r| !excluded.contains(r))
            .map(|r| {
                let mut h = Sha256::new();
                h.update(b"vn-relay/wave/v1\0");
                h.update(account_seed);
                h.update(wave_epoch.to_le_bytes());
                h.update(r.0.to_le_bytes());
                let score: [u8; 32] = h.finalize().into();
                (score, r)
            })
            .collect();
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.0.cmp(&b.1.0)));
        ranked
            .into_iter()
            .take(subset_size)
            .map(|(_, id)| id)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ticket::RouteTicket;
    use vn_types::{NodeId, SessionId, WorldId};

    #[test]
    fn f3_per_relay_ticket_keys_isolate_relays() {
        let master = [0x42u8; 32];
        let k1 = derive_relay_ticket_key(&master, RelayId(1));
        let k2 = derive_relay_ticket_key(&master, RelayId(2));

        let ticket = RouteTicket {
            world_id: WorldId::new(1),
            gateway_id: NodeId::new(5),
            session_id: SessionId::new(100).unwrap(),
            conn_tag: 77,
            generation: 1,
            expiry_unix_s: 2_000_000_000,
        };
        let sealed = k1.seal_with_nonce(&ticket, [0x11; 24]);
        // Relay 1 opens its own ticket; Relay 2 MUST NOT open Relay 1's ticket (F-3).
        assert_eq!(k1.open(&sealed).unwrap(), ticket);
        assert!(k2.open(&sealed).is_err());

        assert_ne!(
            derive_relay_rebind_key(&master, RelayId(1)),
            derive_relay_rebind_key(&master, RelayId(2))
        );
    }

    #[test]
    fn attack_mode_scales_prefix_budget_and_isolates_probation_waves() {
        // Zero live sessions under attack -> floor only; 10 live sessions -> scales up for CGNAT.
        assert_eq!(
            prefix_budget(DefensePosture::AttackMode, 0, 1000, 10, 50, 5000),
            10
        );
        assert_eq!(
            prefix_budget(DefensePosture::AttackMode, 10, 1000, 10, 50, 5000),
            510
        );
        assert_eq!(
            prefix_budget(DefensePosture::Normal, 0, 1000, 10, 50, 5000),
            1000
        );

        let split = RelayPoolSplit {
            steady: (1..=6).map(RelayId).collect(),
            probation: (101..=103).map(RelayId).collect(),
        };
        let mut excluded = HashSet::new();
        excluded.insert(RelayId(2));

        let prob_wave = split.select_wave(true, &[0x55; 32], 1, 2, &excluded);
        assert_eq!(prob_wave.len(), 2);
        assert!(prob_wave.iter().all(|r| r.0 >= 101));

        let steady_wave = split.select_wave(false, &[0x55; 32], 1, 3, &excluded);
        assert_eq!(steady_wave.len(), 3);
        assert!(steady_wave.iter().all(|r| r.0 <= 6 && r.0 != 2));
    }
}
