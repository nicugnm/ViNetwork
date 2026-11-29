// SPDX-License-Identifier: MIT OR Apache-2.0
//! A fast hasher for maps keyed by framework-allocated ids (EntityId, CellId, SessionId).
//!
//! These keys are allocated by the cell manager or `auth`, never chosen by clients, so HashDoS resistance
//! (std's keyed SipHash) buys nothing on them while costing ≈20 ns per lookup on the interest and frame hot paths.
//! Maps keyed by anything a client controls (addresses, event types from the wire) keep the std hasher.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

use vn_types::EntityId;

/// Murmur3-finaliser hasher over the written integers.
#[derive(Debug, Default, Clone, Copy)]
pub struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        let mut z = self.0;
        z = (z ^ (z >> 33)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        z = (z ^ (z >> 33)).wrapping_mul(0xC4CE_B9FE_1A85_EC53);
        z ^ (z >> 33)
    }

    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*b);
        }
    }

    fn write_u64(&mut self, i: u64) {
        self.0 = self.0.rotate_left(29) ^ i;
    }

    fn write_u32(&mut self, i: u32) {
        self.write_u64(u64::from(i));
    }

    fn write_u16(&mut self, i: u16) {
        self.write_u64(u64::from(i));
    }

    fn write_usize(&mut self, i: usize) {
        self.write_u64(u64::try_from(i).unwrap_or(u64::MAX));
    }
}

/// `BuildHasher` for [`IdHasher`].
pub type IdBuild = BuildHasherDefault<IdHasher>;
/// A map keyed by EntityId.
pub type EntityMap<V> = HashMap<EntityId, V, IdBuild>;
/// A set of EntityIds.
pub type EntitySet = HashSet<EntityId, IdBuild>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spreads_sequential_ids() {
        let mut buckets = [0u32; 64];
        for i in 1..=64_000u64 {
            let mut h = IdHasher::default();
            std::hash::Hash::hash(&EntityId::new(i).unwrap(), &mut h);
            buckets[(h.finish() % 64) as usize] += 1;
        }
        assert!(
            buckets.iter().all(|b| (850..=1150).contains(b)),
            "{buckets:?}"
        );
    }
}
