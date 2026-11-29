// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wire entity ids: a keyed permutation of EntityId (contracts §2.5 "gateways: keyed Feistel permutation";
//! ADR-0002 rev 4 §D5 `wire_id u64 < 2^53`; key "world lifetime", held by gateways).
//!
//! Construction `[INVENTED]` (for `spec/net.md`): a balanced 6-round Feistel network on 54 bits (two 27-bit halves)
//! with BLAKE3 keyed by the wire-id key as round function, restricted to `[1, 2^53)` by cycle walking. Clients see
//! stable, unlinkable-across-worlds ids that reveal neither allocation order nor block structure. Decoding a
//! client-supplied wire id is bounded: more than [`MAX_WALK`] steps is an error (probability ≈ 2^-64 for honest ids).

use vn_types::{EntityId, ID53_MAX, WireEntityId};

const HALF_BITS: u32 = 27;
const HALF_MASK: u64 = (1 << HALF_BITS) - 1;
const ROUNDS: u8 = 6;
/// Cycle-walking bound.
pub const MAX_WALK: u32 = 64;

/// The wire-id permutation under one key.
#[derive(Clone)]
pub struct WireIdPermutation {
    key: [u8; 32],
}

impl core::fmt::Debug for WireIdPermutation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WireIdPermutation(..)")
    }
}

/// A wire id that does not map back to a valid EntityId.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid wire entity id")]
pub struct InvalidWireId;

impl WireIdPermutation {
    /// The permutation under `key` (from the gateway's `secrets/`).
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    fn round(&self, r: u8, half: u64) -> u64 {
        let mut input = [0u8; 9];
        let (a, b) = input.split_at_mut(1);
        if let Some(x) = a.first_mut() {
            *x = r;
        }
        b.copy_from_slice(&half.to_le_bytes());
        let h = blake3::keyed_hash(&self.key, &input);
        let mut out = [0u8; 8];
        out.copy_from_slice(h.as_bytes().get(..8).unwrap_or(&[0u8; 8]));
        u64::from_le_bytes(out) & HALF_MASK
    }

    fn forward(&self, x: u64) -> u64 {
        let mut l = (x >> HALF_BITS) & HALF_MASK;
        let mut r = x & HALF_MASK;
        for i in 0..ROUNDS {
            let nl = r;
            let nr = l ^ self.round(i, r);
            l = nl;
            r = nr;
        }
        (l << HALF_BITS) | r
    }

    fn backward(&self, y: u64) -> u64 {
        let mut l = (y >> HALF_BITS) & HALF_MASK;
        let mut r = y & HALF_MASK;
        for i in (0..ROUNDS).rev() {
            let pr = l;
            let pl = r ^ self.round(i, l);
            l = pl;
            r = pr;
        }
        (l << HALF_BITS) | r
    }

    fn walk(&self, start: u64, step: impl Fn(&Self, u64) -> u64) -> Option<u64> {
        let mut v = start;
        for _ in 0..MAX_WALK {
            v = step(self, v);
            if (1..=ID53_MAX).contains(&v) {
                return Some(v);
            }
        }
        None
    }

    /// EntityId → wire id.
    pub fn to_wire(&self, e: EntityId) -> Option<WireEntityId> {
        self.walk(e.get(), Self::forward)
            .and_then(|v| WireEntityId::new(v).ok())
    }

    /// Wire id (from a client) → EntityId.
    pub fn from_wire(&self, w: WireEntityId) -> Result<EntityId, InvalidWireId> {
        self.walk(w.get(), Self::backward)
            .and_then(|v| EntityId::new(v).ok())
            .ok_or(InvalidWireId)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn roundtrip_small_and_large_ids() {
        let p = WireIdPermutation::new([7u8; 32]);
        for raw in [1u64, 2, 3, 65_536, 65_537, 1 << 40, ID53_MAX - 1, ID53_MAX] {
            let e = EntityId::new(raw).unwrap();
            let w = p.to_wire(e).unwrap();
            assert_eq!(p.from_wire(w), Ok(e));
        }
        // Consecutive ids do not look consecutive.
        let a = p.to_wire(EntityId::new(100).unwrap()).unwrap().get();
        let b = p.to_wire(EntityId::new(101).unwrap()).unwrap().get();
        assert!(a.abs_diff(b) > 1000);
        // Another world's key gives other ids.
        let q = WireIdPermutation::new([8u8; 32]);
        assert_ne!(q.to_wire(EntityId::new(100).unwrap()).unwrap().get(), a);
    }

    proptest! {
        #[test]
        fn bijective_on_samples(raw in 1u64..=ID53_MAX) {
            let p = WireIdPermutation::new([3u8; 32]);
            let e = EntityId::new(raw).unwrap();
            let w = p.to_wire(e).unwrap();
            prop_assert!(w.get() >= 1 && w.get() <= ID53_MAX);
            prop_assert_eq!(p.from_wire(w), Ok(e));
        }

        #[test]
        fn decoding_any_wire_id_never_panics(raw in 1u64..=ID53_MAX) {
            let p = WireIdPermutation::new([3u8; 32]);
            if let Ok(w) = WireEntityId::new(raw)
                && let Ok(e) = p.from_wire(w)
            {
                prop_assert_eq!(p.to_wire(e), Some(w));
            }
        }
    }
}
