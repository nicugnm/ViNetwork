// SPDX-License-Identifier: MIT OR Apache-2.0
//! Storage layout of KV in the framework store's engine (ADR-0008 §D1, §D2, §D7) `[INVENTED]` layout.
//!
//! ```text
//! table vn-kv/data    [len u8][namespace][user key]        → envelope{ version u64 LE ‖ value }
//! table vn-kv/meta    "seq"                                → envelope{ last version u64 }
//!                     "u" [len u8][namespace]              → envelope{ bytes u64, keys u64, watermark_ms u64 }
//! table vn-kv/fence   [len u8][namespace][lease key]       → envelope{ floor u64 }
//! table vn-kv/dedupe  [len u8][namespace][CallId 16 B]     → envelope{ time_ms u64, digest [16], outcome }
//! ```
//!
//! - The **length prefix** makes namespaces prefix-free: a scan of `shop`'s range can never reach `shop2`'s keys,
//!   which is what keeps one resource from listing another's (P9 "no cross-resource reads").
//! - Every value is a record envelope (keyed BLAKE3 over domain, table, key and payload; `vn_storage::envelope`),
//!   verified on every read, so a value copied to another key or namespace, or forged by bytes a resource chose,
//!   fails as corruption (ADR-0008 §D2, K3).
//! - The envelope domain is the namespace's partition, `hash(resource) mod P_s` (ADR-0008 §D7 "a namespace lives in
//!   one partition").
//! - A key's version is a strictly increasing counter (`seq`) stamped at commit: the stand-in for "its commit log
//!   index" until KV commands ride the partition Raft logs (see the crate docs).

use vn_storage::Table;
use vn_types::ResourceId;

/// Data table.
pub const DATA: Table = Table::new("vn-kv/data");
/// Metadata table (version counter, usage).
pub const META: Table = Table::new("vn-kv/meta");
/// Fence floors.
pub const FENCE: Table = Table::new("vn-kv/fence");
/// Dedupe records.
pub const DEDUPE: Table = Table::new("vn-kv/dedupe");

/// Key of the version counter in [`META`].
pub const SEQ_KEY: &[u8] = b"seq";
/// Prefix of usage records in [`META`].
pub const USAGE_PREFIX: u8 = b'u';

/// Envelope domain base for KV partitions ("KV").
pub const DOMAIN_BASE: u64 = 0x4B56_0000;
/// Envelope domain of the global `seq` record.
pub const SEQ_DOMAIN: u64 = 0x4B56_FFFF;

/// `[len u8][namespace]`; resource names are ≤64 bytes, so the length fits a byte.
pub fn ns_prefix(ns: &ResourceId) -> Vec<u8> {
    let name = ns.as_str().as_bytes();
    let mut v = Vec::with_capacity(name.len().saturating_add(1));
    v.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
    v.extend_from_slice(name);
    v
}

/// `prefix ‖ suffix`.
pub fn join(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(prefix.len().saturating_add(suffix.len()));
    v.extend_from_slice(prefix);
    v.extend_from_slice(suffix);
    v
}

/// Storage key of a user key.
pub fn data_key(ns: &ResourceId, key: &[u8]) -> Vec<u8> {
    join(&ns_prefix(ns), key)
}

/// Storage key of a usage record.
pub fn usage_key(ns: &ResourceId) -> Vec<u8> {
    join(&[USAGE_PREFIX], &ns_prefix(ns))
}

/// The inclusive upper bound of every key `prefix ‖ s` with `s.len() ≤ max_suffix`: `prefix ‖ 0xFF × (max_suffix + 1)`.
pub fn range_end(prefix: &[u8], max_suffix: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(prefix.len().saturating_add(max_suffix).saturating_add(1));
    v.extend_from_slice(prefix);
    v.resize(
        prefix.len().saturating_add(max_suffix).saturating_add(1),
        0xFF,
    );
    v
}

/// The smallest key strictly greater than `key`: `key ‖ 0x00`.
pub fn successor(key: &[u8]) -> Vec<u8> {
    join(key, &[0])
}

/// The partition a namespace lives in.
pub fn partition_of(ns: &ResourceId, partitions: u16) -> u16 {
    let h = blake3::derive_key("vinetwork 2026-11 kv partition v1", ns.as_str().as_bytes());
    let mut eight = [0u8; 8];
    eight.copy_from_slice(h.get(..8).unwrap_or(&[0u8; 8]));
    let n = u64::from_le_bytes(eight);
    u16::try_from(n.checked_rem(u64::from(partitions.max(1))).unwrap_or(0)).unwrap_or(0)
}

/// The envelope domain of a namespace.
pub fn domain_of(ns: &ResourceId, partitions: u16) -> u64 {
    DOMAIN_BASE.saturating_add(u64::from(partition_of(ns, partitions)))
}

/// Reads a little-endian u64 at `at`.
pub fn read_u64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> ResourceId {
        ResourceId::new(s).unwrap()
    }

    #[test]
    fn namespaces_are_prefix_free() {
        let a = ns_prefix(&r("shop"));
        let b = ns_prefix(&r("shop2"));
        assert!(!b.starts_with(&a));
        let end = range_end(&a, 256);
        let longest_in_a = data_key(&r("shop"), &[0xFF; 256]);
        assert!(longest_in_a <= end);
        assert!(data_key(&r("shop2"), b"") > end);
        assert!(data_key(&r("shoq"), b"") > end);
    }

    #[test]
    fn partitions_are_stable_and_in_range() {
        for n in ["a", "shop", "bank", "x-y_z"] {
            let p = partition_of(&r(n), 16);
            assert!(p < 16);
            assert_eq!(p, partition_of(&r(n), 16));
        }
        assert_eq!(partition_of(&r("a"), 0), 0);
    }
}
