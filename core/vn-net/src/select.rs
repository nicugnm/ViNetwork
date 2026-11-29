// SPDX-License-Identifier: MIT OR Apache-2.0
//! Gateway selection per token address (ADR-0002 rev 4 §D2.3; contracts T7): the one definition `auth` (which
//! mints the token addresses) and relays (which steer each connection request) share.
//!
//! A request arriving on token address *j* goes to the gateway of **rank j mod n** among the group's *n* live
//! gateways, ranked by `HMAC-SHA-256(k_gw, nonce ‖ gateway_id u32 LE)` where `nonce` is the connect token's
//! 24-byte nonce (in the clear in the connection request). Rank 0 is the **smallest** digest (byte-wise, as an
//! unsigned big-endian number) `[INVENTED]` (the ADR fixes the HMAC, not the order). Ties cannot matter: equal
//! digests would need an HMAC collision, and duplicates in the live list are ignored. With n ≥ 3 the three token
//! addresses reach three different gateways, retries of one address reach the same one, and the key stops nonce
//! grinding. Relays and gateways hold only `k_gw = HKDF(k_epoch, "gw")`; `k_sel` stays in `auth`.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::crypto::Key;

/// Largest live-gateway list [`select_gateway`] ranks (larger lists are truncated to their first entries)
/// `[INVENTED]`: a gateway group is far smaller, and the bound keeps the per-request cost fixed.
pub const MAX_RANKED_GATEWAYS: usize = 256;

/// `HMAC-SHA-256(k_gw, nonce ‖ gateway_id LE)`: the rank digest of `gateway_id` for a token `nonce`.
pub fn gateway_rank_digest(k_gw: &Key, nonce: &[u8; 24], gateway_id: u32) -> [u8; 32] {
    // HMAC accepts keys of any length, so construction cannot fail; the fallback digest is never used.
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(k_gw.as_bytes()) else {
        return [0u8; 32];
    };
    mac.update(nonce);
    mac.update(&gateway_id.to_le_bytes());
    mac.finalize().into_bytes().into()
}

/// The gateway of rank `slot mod n` among `live` (any order; duplicates ignored; at most
/// [`MAX_RANKED_GATEWAYS`] considered), or `None` if `live` is empty.
pub fn select_gateway(
    k_gw: &Key,
    nonce: &[u8; 24],
    slot: u8,
    live: impl IntoIterator<Item = u32>,
) -> Option<u32> {
    let mut ranked: Vec<([u8; 32], u32)> = live
        .into_iter()
        .take(MAX_RANKED_GATEWAYS)
        .map(|g| (gateway_rank_digest(k_gw, nonce, g), g))
        .collect();
    ranked.sort_unstable();
    ranked.dedup_by_key(|(_, g)| *g);
    let idx = usize::from(slot).checked_rem(ranked.len())?;
    ranked.get(idx).map(|(_, g)| *g)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn known_answer() {
        // Fixed vector, computed independently with Python's `hmac` module (2026-11-29). Any change of the input
        // layout breaks it, and with it `auth` ↔ relay agreement.
        let k = Key::from_bytes([0x42; 32]);
        let d = gateway_rank_digest(&k, &[7u8; 24], 0x0102_0304);
        assert_eq!(hex(&d), KAT_DIGEST);
        // Little-endian id: a different byte order is a different digest.
        assert_ne!(d, gateway_rank_digest(&k, &[7u8; 24], 0x0403_0201));
    }

    /// `HMAC-SHA-256([0x42; 32], [7; 24] ‖ 04 03 02 01)`.
    const KAT_DIGEST: &str = "1732be5b9f67238b1cdb8f2fd8db20b834f998031d1f9aec248956f2c61f990f";

    #[test]
    fn three_slots_reach_three_gateways_and_retries_are_stable() {
        let k = Key::from_bytes([7u8; 32]);
        let live: Vec<u32> = (1..=5).collect();
        for n in 0..200u8 {
            let nonce = [n; 24];
            let picks: Vec<u32> = (0..3)
                .map(|j| select_gateway(&k, &nonce, j, live.iter().copied()).unwrap())
                .collect();
            assert_ne!(picks[0], picks[1]);
            assert_ne!(picks[1], picks[2]);
            assert_ne!(picks[0], picks[2]);
            let mut rev = live.clone();
            rev.reverse();
            rev.push(rev[0]);
            assert_eq!(
                select_gateway(&k, &nonce, 1, rev.iter().copied()),
                Some(picks[1])
            );
            // Rank 0 is the smallest digest.
            let min = live
                .iter()
                .min_by_key(|g| gateway_rank_digest(&k, &nonce, **g))
                .copied();
            assert_eq!(select_gateway(&k, &nonce, 0, live.iter().copied()), min);
        }
        assert_eq!(select_gateway(&k, &[0; 24], 0, []), None);
        assert_eq!(select_gateway(&k, &[0; 24], 2, [9]), Some(9));
    }

    #[test]
    fn bounded_input() {
        let k = Key::from_bytes([1u8; 32]);
        let many: Vec<u32> = (0..10_000).collect();
        let g = select_gateway(&k, &[3; 24], 255, many.iter().copied()).unwrap();
        assert!(usize::try_from(g).unwrap() < MAX_RANKED_GATEWAYS);
    }
}
