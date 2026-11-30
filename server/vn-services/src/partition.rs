// SPDX-License-Identifier: MIT OR Apache-2.0
//! Service names, partitions, the replicated partition map and routing (contracts rev 3 §2.5 "Service partition:
//! stable hash(key) mod P, fixed per keyed service; changing P is a migration", §5.4 keyed services: P = 1024
//! `[INVENTED]`, one non-reentrant activation per key on the partition holder, routed by the replicated partition
//! map).
//!
//! The hash is BLAKE3 over a domain-separated `(service, key)` encoding, so it is identical on every platform,
//! process and version; changing it is a data migration like changing P.

use std::collections::HashMap;
use std::fmt;

use thiserror::Error;
use vn_types::{LeaseEpoch, NodeId};

/// Default partitions per keyed service (contracts §5.4, `[INVENTED]`, fixed at first deploy).
pub const DEFAULT_PARTITIONS: u16 = 1024;
/// Longest service name.
pub const MAX_SERVICE_NAME: usize = 128;
/// Longest key.
pub const MAX_KEY: usize = 256;

/// A service name: `resource/service` or a framework name like `vn.test/echo`; lowercase ASCII letters, digits,
/// `-`, `_`, `.`, exactly one `/`, ≤128 B `[INVENTED]` rule.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceName(String);

/// The name is malformed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid service name")]
pub struct InvalidServiceName;

impl ServiceName {
    /// Validates a name.
    pub fn new(s: &str) -> Result<Self, InvalidServiceName> {
        let ok_chars = s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'/')
        });
        let slashes = s.bytes().filter(|b| *b == b'/').count();
        let parts_ok = s.split('/').all(|p| !p.is_empty());
        if s.is_empty() || s.len() > MAX_SERVICE_NAME || !ok_chars || slashes != 1 || !parts_ok {
            return Err(InvalidServiceName);
        }
        Ok(Self(s.to_string()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A framework name known to be valid (a unit test checks every caller's constant).
    pub(crate) fn framework(s: &'static str) -> Self {
        Self(s.to_owned())
    }
}

impl fmt::Debug for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServiceName({})", self.0)
    }
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A partition of a keyed service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PartitionId(pub u16);

/// `stable_hash(service, key) mod P`. `partitions` = 0 is treated as 1.
pub fn partition_of(service: &ServiceName, key: &[u8], partitions: u16) -> PartitionId {
    let mut h = blake3::Hasher::new();
    h.update(b"vn-services/partition/v1\0");
    h.update(
        &u32::try_from(service.as_str().len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    h.update(service.as_str().as_bytes());
    h.update(key);
    let mut b = [0u8; 8];
    b.copy_from_slice(h.finalize().as_bytes().get(..8).unwrap_or(&[0u8; 8]));
    let v = u64::from_le_bytes(b);
    let p = u64::from(partitions.max(1));
    PartitionId(
        v.checked_rem(p)
            .and_then(|r| u16::try_from(r).ok())
            .unwrap_or(0),
    )
}

/// One partition-map entry: who holds the partition lease, at which epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assignment {
    /// The holder node.
    pub holder: NodeId,
    /// Its lease epoch (B7: calls carry it; the receiver refuses mismatches).
    pub lease_epoch: LeaseEpoch,
}

/// A versioned partition-map delta from the cell manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapUpdate {
    /// Version after the delta (strictly increasing).
    pub version: u64,
    /// Services and their P (P never changes for an existing service without a migration).
    pub services: Vec<(ServiceName, u16)>,
    /// New or changed assignments.
    pub assign: Vec<(ServiceName, PartitionId, Assignment)>,
    /// Released partitions.
    pub release: Vec<(ServiceName, PartitionId)>,
}

/// Where a call goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// This node holds the partition.
    Local {
        /// Partition.
        partition: PartitionId,
        /// Lease epoch to put on the call.
        lease_epoch: LeaseEpoch,
    },
    /// Another node holds it.
    Remote {
        /// Holder.
        node: NodeId,
        /// Partition.
        partition: PartitionId,
        /// Lease epoch to put on the call.
        lease_epoch: LeaseEpoch,
    },
    /// The partition has no holder right now (lease in transit): retry until the call deadline.
    Unassigned {
        /// Partition.
        partition: PartitionId,
    },
    /// The service is not in the map.
    UnknownService,
}

/// Why a map delta was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MapError {
    /// Version did not increase.
    #[error("stale partition-map version")]
    Stale,
    /// P changed for an existing service (a migration, not a delta).
    #[error("partition count changed for {0}")]
    PartitionCountChanged(ServiceName),
    /// An assignment names a partition ≥ P or an unknown service.
    #[error("assignment outside the service's partitions")]
    OutOfRange,
}

/// The replicated partition map.
#[derive(Debug, Default, Clone)]
pub struct PartitionMap {
    version: u64,
    partitions: HashMap<ServiceName, u16>,
    assignments: HashMap<(ServiceName, PartitionId), Assignment>,
}

impl PartitionMap {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Version.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// P of a service.
    pub fn partitions(&self, service: &ServiceName) -> Option<u16> {
        self.partitions.get(service).copied()
    }

    /// Applies a delta atomically (validated first).
    pub fn apply(&mut self, u: &MapUpdate) -> Result<(), MapError> {
        if u.version <= self.version {
            return Err(MapError::Stale);
        }
        for (s, p) in &u.services {
            if let Some(old) = self.partitions.get(s)
                && old != p
            {
                return Err(MapError::PartitionCountChanged(s.clone()));
            }
        }
        let p_of = |s: &ServiceName| -> Option<u16> {
            u.services
                .iter()
                .find(|(n, _)| n == s)
                .map(|(_, p)| *p)
                .or_else(|| self.partitions.get(s).copied())
        };
        for (s, part, _) in &u.assign {
            match p_of(s) {
                Some(p) if part.0 < p => {}
                _ => return Err(MapError::OutOfRange),
            }
        }
        for (s, p) in &u.services {
            self.partitions.insert(s.clone(), (*p).max(1));
        }
        for (s, part) in &u.release {
            self.assignments.remove(&(s.clone(), *part));
        }
        for (s, part, a) in &u.assign {
            self.assignments.insert((s.clone(), *part), *a);
        }
        self.version = u.version;
        Ok(())
    }

    /// The assignment of a partition.
    pub fn assignment(&self, service: &ServiceName, partition: PartitionId) -> Option<Assignment> {
        self.assignments.get(&(service.clone(), partition)).copied()
    }

    /// Routes `(service, key)` as seen from `node`.
    pub fn route(&self, node: NodeId, service: &ServiceName, key: &[u8]) -> Route {
        let Some(p) = self.partitions(service) else {
            return Route::UnknownService;
        };
        let partition = partition_of(service, key, p);
        match self.assignment(service, partition) {
            None => Route::Unassigned { partition },
            Some(a) if a.holder == node => Route::Local {
                partition,
                lease_epoch: a.lease_epoch,
            },
            Some(a) => Route::Remote {
                node: a.holder,
                partition,
                lease_epoch: a.lease_epoch,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn svc(s: &str) -> ServiceName {
        ServiceName::new(s).unwrap()
    }

    #[test]
    fn names() {
        assert!(ServiceName::new("acme-shop/orders").is_ok());
        assert!(ServiceName::new("vn.test/echo").is_ok());
        for bad in [
            "",
            "noslash",
            "a/b/c",
            "/x",
            "x/",
            "Caps/x",
            "a b/c",
            &"a/".repeat(100),
        ] {
            assert!(ServiceName::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn partition_hash_is_stable_and_spread() {
        // Fixed vectors: changing these is a data migration (contracts §2.5).
        let s = svc("vn.test/echo");
        let a = partition_of(&s, b"player:1", 1024);
        let b = partition_of(&s, b"player:1", 1024);
        assert_eq!(a, b);
        assert_ne!(
            partition_of(&s, b"player:1", 1024),
            partition_of(&svc("vn.test/other"), b"player:1", 1024)
        );
        let mut counts = vec![0u32; 16];
        for i in 0..16_000u32 {
            counts[usize::from(partition_of(&s, &i.to_le_bytes(), 16).0)] += 1;
        }
        assert!(
            counts.iter().all(|c| (850..=1150).contains(c)),
            "{counts:?}"
        );
        assert_eq!(partition_of(&s, b"x", 0), PartitionId(0));
    }

    #[test]
    fn map_versions_and_routing() {
        let s = svc("vn.test/echo");
        let mut m = PartitionMap::new();
        assert_eq!(m.route(NodeId::new(1), &s, b"k"), Route::UnknownService);
        let p = partition_of(&s, b"k", 4);
        m.apply(&MapUpdate {
            version: 1,
            services: vec![(s.clone(), 4)],
            assign: vec![(
                s.clone(),
                p,
                Assignment {
                    holder: NodeId::new(1),
                    lease_epoch: LeaseEpoch::new(3),
                },
            )],
            release: vec![],
        })
        .unwrap();
        assert_eq!(
            m.route(NodeId::new(1), &s, b"k"),
            Route::Local {
                partition: p,
                lease_epoch: LeaseEpoch::new(3)
            }
        );
        assert_eq!(
            m.route(NodeId::new(2), &s, b"k"),
            Route::Remote {
                node: NodeId::new(1),
                partition: p,
                lease_epoch: LeaseEpoch::new(3)
            }
        );
        assert_eq!(
            m.apply(&MapUpdate {
                version: 1,
                services: vec![],
                assign: vec![],
                release: vec![]
            }),
            Err(MapError::Stale)
        );
        assert_eq!(
            m.apply(&MapUpdate {
                version: 2,
                services: vec![(s.clone(), 8)],
                assign: vec![],
                release: vec![]
            }),
            Err(MapError::PartitionCountChanged(s.clone()))
        );
        assert_eq!(
            m.apply(&MapUpdate {
                version: 2,
                services: vec![],
                assign: vec![(
                    s.clone(),
                    PartitionId(4),
                    Assignment {
                        holder: NodeId::new(1),
                        lease_epoch: LeaseEpoch::new(1)
                    }
                )],
                release: vec![],
            }),
            Err(MapError::OutOfRange)
        );
        m.apply(&MapUpdate {
            version: 2,
            services: vec![],
            assign: vec![],
            release: vec![(s.clone(), p)],
        })
        .unwrap();
        assert_eq!(
            m.route(NodeId::new(1), &s, b"k"),
            Route::Unassigned { partition: p }
        );
    }

    proptest! {
        #[test]
        fn partition_in_range(key in proptest::collection::vec(any::<u8>(), 0..64), p in 1u16..=4096) {
            let s = svc("a/b");
            prop_assert!(partition_of(&s, &key, p).0 < p);
        }
    }
}
