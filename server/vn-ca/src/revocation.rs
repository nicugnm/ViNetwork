// SPDX-License-Identifier: MIT OR Apache-2.0
//! The NodeId deny-list (contracts rev 3 §3.3 B11: "on exit the supervisor reports it and the cell manager
//! deny-lists the NodeId everywhere"; ADR-0001 rev 4 §4 I5 *Supervisor*; threat model T-35, RES-4).
//!
//! The `ca` owns the list it enforces (it never renews or re-enrolls a denied NodeId) and produces versioned
//! [`DenyListSnapshot`]s; the cell manager distributes them to every receiver, which refuses peers whose NodeId is
//! denied ([`crate::verify`]). NodeIds are never reused (§2.5), so an entry can be pruned once every certificate ever
//! issued for that NodeId has expired (its `horizon`): after that the certificates fail on expiry alone.
//!
//! Snapshots use the bounded `vn-types` codec (B1) so they can travel over the bus; signing them is the cell
//! manager's job (`TODO(M3)`: cm-signed distribution to every host, contracts B11; in a cluster of one the bus
//! `CertDenyList` message and [`crate::bus::CaPeerVerifier::merge`] carry it).

use std::collections::BTreeMap;

use vn_types::codec::{self, Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{NodeId, UnixMillis, WorldId};

/// Bound on deny entries kept at once `[INVENTED]`: at ≈20 children per host and per-spawn NodeIds this covers
/// thousands of restarts within one 24 h certificate horizon.
pub const MAX_DENY_ENTRIES: usize = 65_536;

/// Why a NodeId was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RevocationReason {
    /// The supervisor reported the child's exit (B11).
    ChildExit,
    /// An operator revoked it (`vn cluster ...`, runbook).
    Operator,
    /// Suspected compromise (runbook "node or child compromise", §5.19).
    Compromise,
    /// The node left the cluster (drain finished).
    Decommissioned,
}

impl RevocationReason {
    /// Log spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            RevocationReason::ChildExit => "child_exit",
            RevocationReason::Operator => "operator",
            RevocationReason::Compromise => "compromise",
            RevocationReason::Decommissioned => "decommissioned",
        }
    }
    const fn to_u8(self) -> u8 {
        match self {
            RevocationReason::ChildExit => 0,
            RevocationReason::Operator => 1,
            RevocationReason::Compromise => 2,
            RevocationReason::Decommissioned => 3,
        }
    }
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(RevocationReason::ChildExit),
            1 => Some(RevocationReason::Operator),
            2 => Some(RevocationReason::Compromise),
            3 => Some(RevocationReason::Decommissioned),
            _ => None,
        }
    }
}

/// One denied NodeId.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DenyEntry {
    /// The NodeId.
    pub node: NodeId,
    /// When it was denied (UTC).
    pub at: UnixMillis,
    /// Why.
    pub reason: RevocationReason,
    /// Latest `notAfter` of any certificate issued for this NodeId; the entry may be pruned after it.
    pub horizon: UnixMillis,
}

impl Encode for DenyEntry {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.node.encode(w)?;
        w.write_u64(self.at.get())?;
        w.write_u8(self.reason.to_u8())?;
        w.write_u64(self.horizon.get())
    }
}

impl<'de> Decode<'de> for DenyEntry {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let node = NodeId::decode(r)?;
        let at = UnixMillis::new(r.read_u64()?);
        let reason = RevocationReason::from_u8(r.read_u8()?).ok_or(DecodeError::InvalidValue {
            what: "RevocationReason",
        })?;
        let horizon = UnixMillis::new(r.read_u64()?);
        Ok(Self {
            node,
            at,
            reason,
            horizon,
        })
    }
}

/// The deny-list could not accept an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DenyError {
    /// The list is full even after pruning (fail closed: the caller must stop issuing).
    #[error("deny-list full ({MAX_DENY_ENTRIES} entries)")]
    Full,
    /// A snapshot belongs to another world.
    #[error("snapshot is for another world")]
    WrongWorld,
}

/// The deny-list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyList {
    world: WorldId,
    version: u64,
    entries: BTreeMap<NodeId, DenyEntry>,
    max: usize,
}

impl DenyList {
    /// An empty list for `world`.
    pub fn new(world: WorldId) -> Self {
        Self::with_capacity_limit(world, MAX_DENY_ENTRIES)
    }

    /// An empty list with a custom bound (tests).
    pub fn with_capacity_limit(world: WorldId, max: usize) -> Self {
        Self {
            world,
            version: 0,
            entries: BTreeMap::new(),
            max,
        }
    }

    /// The world.
    pub const fn world(&self) -> WorldId {
        self.world
    }
    /// Monotonic version, bumped by every change.
    pub const fn version(&self) -> u64 {
        self.version
    }
    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True if `node` is denied.
    pub fn is_denied(&self, node: NodeId) -> bool {
        self.entries.contains_key(&node)
    }

    /// The entry for `node`.
    pub fn get(&self, node: NodeId) -> Option<&DenyEntry> {
        self.entries.get(&node)
    }

    /// Denies `node`. Returns `Ok(true)` if newly denied; an existing entry keeps its first reason and time but its
    /// horizon only grows.
    pub fn deny(
        &mut self,
        node: NodeId,
        at: UnixMillis,
        reason: RevocationReason,
        horizon: UnixMillis,
    ) -> Result<bool, DenyError> {
        if let Some(e) = self.entries.get_mut(&node) {
            if horizon > e.horizon {
                e.horizon = horizon;
                self.version = self.version.saturating_add(1);
            }
            return Ok(false);
        }
        if self.entries.len() >= self.max {
            self.prune(at);
            if self.entries.len() >= self.max {
                return Err(DenyError::Full);
            }
        }
        self.entries.insert(
            node,
            DenyEntry {
                node,
                at,
                reason,
                horizon,
            },
        );
        self.version = self.version.saturating_add(1);
        Ok(true)
    }

    /// Removes entries whose horizon has passed (their certificates are expired anyway).
    pub fn prune(&mut self, now: UnixMillis) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.horizon >= now);
        let removed = before.saturating_sub(self.entries.len());
        if removed > 0 {
            self.version = self.version.saturating_add(1);
        }
        removed
    }

    /// A snapshot for distribution.
    pub fn snapshot(&self) -> DenyListSnapshot {
        DenyListSnapshot {
            world: self.world,
            version: self.version,
            entries: self.entries.values().copied().collect(),
        }
    }

    /// Merges a snapshot (union; horizons grow). Applying an older snapshot never removes entries.
    pub fn merge(&mut self, snap: &DenyListSnapshot) -> Result<usize, DenyError> {
        if snap.world != self.world {
            return Err(DenyError::WrongWorld);
        }
        let mut added = 0usize;
        for e in &snap.entries {
            if self.deny(e.node, e.at, e.reason, e.horizon)? {
                added = added.saturating_add(1);
            }
        }
        self.version = self.version.max(snap.version);
        Ok(added)
    }
}

/// A versioned copy of the deny-list for distribution (bus message body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyListSnapshot {
    /// The world.
    pub world: WorldId,
    /// The list version.
    pub version: u64,
    /// Entries in NodeId order.
    pub entries: Vec<DenyEntry>,
}

/// Encoded size bound of one entry.
const ENTRY_BYTES: usize = 4 + 8 + 1 + 8;

impl DenyListSnapshot {
    /// Largest encoding accepted.
    pub const MAX_BYTES: usize = 8 + 8 + 4 + MAX_DENY_ENTRIES * ENTRY_BYTES;

    /// Encodes with the bounded codec.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        codec::encode_to_vec(self, Self::MAX_BYTES)
    }

    /// Decodes; never panics, never allocates beyond the bound.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        codec::decode_exact(bytes)
    }
}

impl Encode for DenyListSnapshot {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.world.encode(w)?;
        w.write_u64(self.version)?;
        w.write_seq_len(self.entries.len(), MAX_DENY_ENTRIES)?;
        for e in &self.entries {
            e.encode(w)?;
        }
        Ok(())
    }
}

impl<'de> Decode<'de> for DenyListSnapshot {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let world = WorldId::decode(r)?;
        let version = r.read_u64()?;
        let n = r.read_seq_len(MAX_DENY_ENTRIES)?;
        // Bounded by the bytes actually present (read_seq_len) and by MAX_DENY_ENTRIES.
        let mut entries = Vec::with_capacity(n.min(r.remaining() / ENTRY_BYTES));
        let mut last: Option<NodeId> = None;
        for _ in 0..n {
            let e = DenyEntry::decode(r)?;
            if last.is_some_and(|l| l >= e.node) {
                return Err(DecodeError::InvalidValue {
                    what: "DenyListSnapshot order",
                });
            }
            last = Some(e.node);
            entries.push(e);
        }
        Ok(Self {
            world,
            version,
            entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const T0: UnixMillis = UnixMillis::new(1_000_000);

    #[test]
    fn deny_prune_and_version() {
        let mut d = DenyList::new(WorldId::new(1));
        assert_eq!(
            d.deny(
                NodeId::new(5),
                T0,
                RevocationReason::ChildExit,
                UnixMillis::new(2_000_000)
            ),
            Ok(true)
        );
        assert!(d.is_denied(NodeId::new(5)));
        let v = d.version();
        assert_eq!(
            d.deny(
                NodeId::new(5),
                T0,
                RevocationReason::Operator,
                UnixMillis::new(1_500_000)
            ),
            Ok(false)
        );
        assert_eq!(d.version(), v, "shorter horizon changes nothing");
        assert_eq!(
            d.get(NodeId::new(5)).unwrap().reason,
            RevocationReason::ChildExit
        );
        assert_eq!(
            d.prune(UnixMillis::new(2_000_000)),
            0,
            "kept through its horizon"
        );
        assert_eq!(d.prune(UnixMillis::new(2_000_001)), 1);
        assert!(!d.is_denied(NodeId::new(5)));
    }

    #[test]
    fn bounded_fail_closed() {
        let mut d = DenyList::with_capacity_limit(WorldId::new(1), 2);
        d.deny(NodeId::new(1), T0, RevocationReason::ChildExit, T0)
            .unwrap();
        d.deny(
            NodeId::new(2),
            T0,
            RevocationReason::ChildExit,
            UnixMillis::new(9_000_000),
        )
        .unwrap();
        // Node 1's horizon has passed at T0 + 1, so it is pruned to make room.
        assert_eq!(
            d.deny(
                NodeId::new(3),
                UnixMillis::new(1_000_001),
                RevocationReason::ChildExit,
                UnixMillis::new(9_000_000)
            ),
            Ok(true)
        );
        assert_eq!(
            d.deny(
                NodeId::new(4),
                UnixMillis::new(1_000_002),
                RevocationReason::ChildExit,
                UnixMillis::new(9_000_000)
            ),
            Err(DenyError::Full)
        );
    }

    #[test]
    fn snapshot_round_trip_and_merge() {
        let mut d = DenyList::new(WorldId::new(3));
        for n in [9u32, 2, 7] {
            d.deny(
                NodeId::new(n),
                T0,
                RevocationReason::ChildExit,
                UnixMillis::new(5_000_000),
            )
            .unwrap();
        }
        let snap = d.snapshot();
        let bytes = snap.to_bytes().unwrap();
        assert_eq!(DenyListSnapshot::from_bytes(&bytes).unwrap(), snap);
        let mut other = DenyList::new(WorldId::new(3));
        assert_eq!(other.merge(&snap), Ok(3));
        assert!(other.is_denied(NodeId::new(7)));
        assert_eq!(other.version(), snap.version.max(other.version()));
        let mut foreign = DenyList::new(WorldId::new(4));
        assert_eq!(foreign.merge(&snap), Err(DenyError::WrongWorld));
    }

    #[test]
    fn decoder_rejects_unsorted_and_garbage() {
        let snap = DenyListSnapshot {
            world: WorldId::new(1),
            version: 1,
            entries: vec![
                DenyEntry {
                    node: NodeId::new(2),
                    at: T0,
                    reason: RevocationReason::Operator,
                    horizon: T0,
                },
                DenyEntry {
                    node: NodeId::new(1),
                    at: T0,
                    reason: RevocationReason::Operator,
                    horizon: T0,
                },
            ],
        };
        let bytes = snap.to_bytes().unwrap();
        assert!(DenyListSnapshot::from_bytes(&bytes).is_err());
    }

    proptest! {
        #[test]
        fn prop_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = DenyListSnapshot::from_bytes(&bytes);
        }

        #[test]
        fn prop_round_trip(nodes in proptest::collection::btree_set(any::<u32>(), 0..64), version in any::<u64>()) {
            let entries: Vec<_> = nodes.iter().map(|&n| DenyEntry {
                node: NodeId::new(n), at: T0, reason: RevocationReason::ChildExit, horizon: UnixMillis::new(u64::from(n)),
            }).collect();
            let snap = DenyListSnapshot { world: WorldId::new(1), version, entries };
            let bytes = snap.to_bytes().unwrap();
            prop_assert_eq!(DenyListSnapshot::from_bytes(&bytes).unwrap(), snap);
        }
    }
}
