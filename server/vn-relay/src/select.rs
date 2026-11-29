// SPDX-License-Identifier: MIT OR Apache-2.0
//! Gateway selection per token address (ADR-0002 rev 4 §D2.3; contracts T7).
//!
//! A request arriving on listener slot *j* goes to the gateway of **rank j mod n** among the group's *n* live
//! gateways, ranked by `HMAC-SHA-256(k_gw, nonce ‖ gateway_id)` (ascending digest = rank 0). With n ≥ 3 the three
//! token addresses reach three different gateways and retries of one address reach the same one; the key stops
//! nonce grinding. Relays hold only `k_gw = HKDF(k_epoch, "gw")`; `k_sel` stays in `auth`.
//!
//! The digest and the rank order are `vn_net::select`'s, so `auth`, gateways and relays share one definition.

use vn_net::crypto::Key;
use vn_net::select::{gateway_rank_digest, select_gateway};
use vn_types::NodeId;

/// `k_gw` (32 B), wiped on drop. Debug output never shows it.
#[derive(Clone)]
pub struct GatewaySelectKey(Key);

impl core::fmt::Debug for GatewaySelectKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GatewaySelectKey(..)")
    }
}

impl GatewaySelectKey {
    /// Wraps the key bytes.
    pub fn new(key: [u8; 32]) -> Self {
        Self(Key::from_bytes(key))
    }

    /// `HMAC-SHA-256(k_gw, nonce ‖ gateway_id_le)` ([`vn_net::select::gateway_rank_digest`], the definition `auth`
    /// shares).
    pub fn rank_digest(&self, nonce: &[u8; 24], gateway: NodeId) -> [u8; 32] {
        gateway_rank_digest(&self.0, nonce, gateway.get())
    }

    /// The gateway of rank `slot mod n` among `live` (any order; duplicates ignored), or `None` if empty
    /// ([`vn_net::select::select_gateway`]: rank 0 = smallest digest).
    pub fn select(&self, nonce: &[u8; 24], slot: u8, live: &[NodeId]) -> Option<NodeId> {
        select_gateway(&self.0, nonce, slot, live.iter().map(|g| g.get())).map(NodeId::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_slots_reach_three_gateways_and_retries_are_stable() {
        let k = GatewaySelectKey::new([7u8; 32]);
        let live: Vec<NodeId> = (1..=5).map(NodeId::new).collect();
        for n in 0..200u8 {
            let nonce = [n; 24];
            let picks: Vec<NodeId> = (0..3)
                .map(|j| k.select(&nonce, j, &live).unwrap())
                .collect();
            assert_ne!(picks[0], picks[1]);
            assert_ne!(picks[1], picks[2]);
            assert_ne!(picks[0], picks[2]);
            // Same address, same nonce: same gateway, regardless of the order of the live list.
            let mut rev = live.clone();
            rev.reverse();
            assert_eq!(k.select(&nonce, 1, &rev), Some(picks[1]));
        }
        assert_eq!(k.select(&[0; 24], 0, &[]), None);
        // n = 1: every slot reaches the only gateway.
        assert_eq!(
            k.select(&[0; 24], 2, &[NodeId::new(9)]),
            Some(NodeId::new(9))
        );
    }

    #[test]
    fn different_keys_rank_differently() {
        let a = GatewaySelectKey::new([1u8; 32]);
        let b = GatewaySelectKey::new([2u8; 32]);
        let live: Vec<NodeId> = (1..=8).map(NodeId::new).collect();
        let differs = (0..64u8)
            .filter(|n| a.select(&[*n; 24], 0, &live) != b.select(&[*n; 24], 0, &live))
            .count();
        assert!(differs > 32, "{differs}");
    }
}
