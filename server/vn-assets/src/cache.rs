// SPDX-License-Identifier: MIT OR Apache-2.0
//! A byte-bounded LRU of **verified** bytes (blobs whose SHA-256 matched, manifests whose envelope verified).
//!
//! Only the [`crate::service`] inserts, and only after verification, so a cache hit is served without re-hashing.
//! Memory is bounded by `cap` bytes plus a small per-entry overhead; an item above `max_item` is never cached.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

use bytes::Bytes;

/// The LRU.
#[derive(Debug)]
pub struct ByteLru<K> {
    map: HashMap<K, (Bytes, u64)>,
    order: BTreeMap<u64, K>,
    bytes: u64,
    cap: u64,
    max_item: u64,
    tick: u64,
}

fn len_of(b: &Bytes) -> u64 {
    u64::try_from(b.len()).unwrap_or(u64::MAX)
}

impl<K: Clone + Eq + Hash> ByteLru<K> {
    /// An LRU holding at most `cap` bytes, items of at most `max_item` bytes.
    pub fn new(cap: u64, max_item: u64) -> Self {
        Self {
            map: HashMap::new(),
            order: BTreeMap::new(),
            bytes: 0,
            cap,
            max_item: max_item.min(cap),
            tick: 0,
        }
    }

    fn bump(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// The value of `k`, marking it most recently used.
    pub fn get(&mut self, k: &K) -> Option<Bytes> {
        let t = self.bump();
        let (v, old) = self.map.get_mut(k)?;
        let v = v.clone();
        let prev = std::mem::replace(old, t);
        if let Some(key) = self.order.remove(&prev) {
            self.order.insert(t, key);
        }
        Some(v)
    }

    /// Inserts `v` (a no-op when it is above `max_item`); evicts least recently used entries to fit.
    pub fn insert(&mut self, k: K, v: Bytes) -> bool {
        let n = len_of(&v);
        if n > self.max_item {
            return false;
        }
        self.remove(&k);
        while self.bytes.saturating_add(n) > self.cap {
            let Some((_, old)) = self.order.pop_first() else {
                break;
            };
            if let Some((b, _)) = self.map.remove(&old) {
                self.bytes = self.bytes.saturating_sub(len_of(&b));
            }
        }
        let t = self.bump();
        self.order.insert(t, k.clone());
        self.map.insert(k, (v, t));
        self.bytes = self.bytes.saturating_add(n);
        true
    }

    /// Removes `k`.
    pub fn remove(&mut self, k: &K) {
        if let Some((b, t)) = self.map.remove(k) {
            self.order.remove(&t);
            self.bytes = self.bytes.saturating_sub(len_of(&b));
        }
    }

    /// Bytes held.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn b(n: usize) -> Bytes {
        Bytes::from(vec![0u8; n])
    }

    #[test]
    fn evicts_least_recently_used() {
        let mut c = ByteLru::new(10, 10);
        assert!(c.insert(1, b(4)));
        assert!(c.insert(2, b(4)));
        assert!(c.get(&1).is_some());
        assert!(c.insert(3, b(4)));
        assert!(c.get(&2).is_none(), "2 was least recently used");
        assert!(c.get(&1).is_some());
        assert!(c.get(&3).is_some());
        assert_eq!(c.bytes(), 8);
        assert!(!c.insert(4, b(11)), "above max_item");
        assert_eq!(c.len(), 2);
        c.remove(&1);
        assert_eq!(c.bytes(), 4);
    }

    proptest! {
        #[test]
        fn never_exceeds_the_cap(ops in proptest::collection::vec((0u8..16, 0usize..40, any::<bool>()), 1..300)) {
            let mut c = ByteLru::new(100, 30);
            for (k, n, get) in ops {
                if get {
                    let _ = c.get(&k);
                } else {
                    c.insert(k, b(n));
                }
                prop_assert!(c.bytes() <= 100);
                let sum: u64 = c.map.values().map(|(v, _)| v.len() as u64).sum();
                prop_assert_eq!(sum, c.bytes());
                prop_assert_eq!(c.map.len(), c.order.len());
            }
        }
    }
}
