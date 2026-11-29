// SPDX-License-Identifier: MIT OR Apache-2.0
//! Partition leases held by this services node (contracts rev 3 §5.4: the cell manager is the single authority
//! for partition leases; node sessions: a 1 s heartbeat renews all of a node's leases, TTL 5 s, a node
//! unacknowledged for 4 s **fences itself**, reassignment ≥6 s after the last acknowledged heartbeat `[INVENTED]`;
//! B11: partitions only to `services`, grants only from `cell-manager`; §2.6 `lease_epoch` changes at every grant).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use thiserror::Error;
use vn_types::{LeaseEpoch, NodeId, Role};

use crate::partition::{PartitionId, ServiceName};

/// A partition lease grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionLease {
    /// Service.
    pub service: ServiceName,
    /// Partition.
    pub partition: PartitionId,
    /// Holder (must be this node).
    pub holder: NodeId,
    /// Lease epoch of this grant.
    pub lease_epoch: LeaseEpoch,
}

/// Why a grant was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LeaseError {
    /// Not sent by the cell manager (B11).
    #[error("partition leases come only from the cell manager")]
    WrongIssuer,
    /// Names another holder.
    #[error("grant names another holder")]
    WrongHolder,
    /// Not newer than the epoch already held.
    #[error("stale lease epoch")]
    Stale,
    /// The node is self-fenced and must re-establish its session first.
    #[error("node is fenced")]
    Fenced,
}

/// The node's leases and node session.
#[derive(Debug)]
pub struct LeaseTable {
    node: NodeId,
    held: HashMap<(ServiceName, PartitionId), LeaseEpoch>,
    highest: HashMap<(ServiceName, PartitionId), LeaseEpoch>,
    last_ack: Option<Instant>,
    fence_after: Duration,
    fenced: bool,
}

impl LeaseTable {
    /// No leases; self-fences `fence_after` (4 s) after the last acknowledged heartbeat.
    pub fn new(node: NodeId, fence_after: Duration) -> Self {
        Self {
            node,
            held: HashMap::new(),
            highest: HashMap::new(),
            last_ack: None,
            fence_after,
            fenced: false,
        }
    }

    /// This node.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// True while self-fenced.
    pub fn fenced(&self) -> bool {
        self.fenced
    }

    /// The cell manager acknowledged a heartbeat (renews every lease; ends a self-fence once the cm re-grants).
    pub fn heartbeat_ack(&mut self, now: Instant) {
        self.last_ack = Some(now);
        self.fenced = false;
    }

    /// A grant from `issuer`.
    pub fn grant(
        &mut self,
        lease: &PartitionLease,
        issuer: Role,
        now: Instant,
    ) -> Result<(), LeaseError> {
        if issuer != Role::CellManager {
            return Err(LeaseError::WrongIssuer);
        }
        if lease.holder != self.node {
            return Err(LeaseError::WrongHolder);
        }
        if self.fenced {
            return Err(LeaseError::Fenced);
        }
        let key = (lease.service.clone(), lease.partition);
        if self
            .highest
            .get(&key)
            .is_some_and(|h| lease.lease_epoch <= *h)
        {
            return Err(LeaseError::Stale);
        }
        self.highest.insert(key.clone(), lease.lease_epoch);
        self.held.insert(key, lease.lease_epoch);
        if self.last_ack.is_none() {
            // A grant implies a live session with the cell manager.
            self.last_ack = Some(now);
        }
        Ok(())
    }

    /// A revocation (planned migration or release). Returns true if the lease was held at that epoch.
    pub fn revoke(
        &mut self,
        service: &ServiceName,
        partition: PartitionId,
        lease_epoch: LeaseEpoch,
        issuer: Role,
    ) -> bool {
        if issuer != Role::CellManager {
            return false;
        }
        let key = (service.clone(), partition);
        if self.held.get(&key) == Some(&lease_epoch) {
            self.held.remove(&key);
            true
        } else {
            false
        }
    }

    /// The epoch held for a partition, if any.
    pub fn held(&self, service: &ServiceName, partition: PartitionId) -> Option<LeaseEpoch> {
        if self.fenced {
            return None;
        }
        self.held.get(&(service.clone(), partition)).copied()
    }

    /// Self-fences when the heartbeat ack is older than `fence_after`; returns every lease dropped.
    pub fn check(&mut self, now: Instant) -> Vec<(ServiceName, PartitionId)> {
        let expired = self
            .last_ack
            .is_some_and(|t| now.saturating_duration_since(t) >= self.fence_after);
        if expired && !self.held.is_empty() {
            self.fenced = true;
            tracing::warn!(target: "vn::services", node = self.node.get(), "node session unacknowledged: self-fencing");
            return self.held.drain().map(|(k, _)| k).collect();
        }
        if expired {
            self.fenced = true;
        }
        Vec::new()
    }

    /// Number of held leases.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// True if none held.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(p: u16, e: u32, holder: u32) -> PartitionLease {
        PartitionLease {
            service: ServiceName::new("vn.test/echo").unwrap(),
            partition: PartitionId(p),
            holder: NodeId::new(holder),
            lease_epoch: LeaseEpoch::new(e),
        }
    }

    #[test]
    fn grants_only_from_cm_for_this_node_and_newer() {
        let t = Instant::now();
        let mut l = LeaseTable::new(NodeId::new(7), Duration::from_secs(4));
        assert_eq!(
            l.grant(&lease(1, 1, 7), Role::Gateway, t),
            Err(LeaseError::WrongIssuer)
        );
        assert_eq!(
            l.grant(&lease(1, 1, 8), Role::CellManager, t),
            Err(LeaseError::WrongHolder)
        );
        assert_eq!(l.grant(&lease(1, 2, 7), Role::CellManager, t), Ok(()));
        assert_eq!(
            l.grant(&lease(1, 2, 7), Role::CellManager, t),
            Err(LeaseError::Stale)
        );
        assert_eq!(
            l.grant(&lease(1, 1, 7), Role::CellManager, t),
            Err(LeaseError::Stale)
        );
        let s = ServiceName::new("vn.test/echo").unwrap();
        assert_eq!(l.held(&s, PartitionId(1)), Some(LeaseEpoch::new(2)));
        assert!(!l.revoke(&s, PartitionId(1), LeaseEpoch::new(1), Role::CellManager));
        assert!(!l.revoke(&s, PartitionId(1), LeaseEpoch::new(2), Role::Gateway));
        assert!(l.revoke(&s, PartitionId(1), LeaseEpoch::new(2), Role::CellManager));
        assert!(l.is_empty());
    }

    #[test]
    fn self_fence_after_four_seconds_without_ack() {
        let t = Instant::now();
        let mut l = LeaseTable::new(NodeId::new(7), Duration::from_secs(4));
        l.grant(&lease(1, 1, 7), Role::CellManager, t).unwrap();
        l.grant(&lease(2, 1, 7), Role::CellManager, t).unwrap();
        l.heartbeat_ack(t + Duration::from_secs(1));
        assert!(l.check(t + Duration::from_millis(4900)).is_empty());
        let dropped = l.check(t + Duration::from_secs(5));
        assert_eq!(dropped.len(), 2);
        assert!(l.fenced());
        let s = ServiceName::new("vn.test/echo").unwrap();
        assert_eq!(l.held(&s, PartitionId(1)), None);
        assert_eq!(
            l.grant(&lease(1, 2, 7), Role::CellManager, t),
            Err(LeaseError::Fenced)
        );
        // After the session is back the cm re-grants at a higher epoch.
        l.heartbeat_ack(t + Duration::from_secs(9));
        assert_eq!(
            l.grant(
                &lease(1, 2, 7),
                Role::CellManager,
                t + Duration::from_secs(9)
            ),
            Ok(())
        );
    }
}
