// SPDX-License-Identifier: MIT OR Apache-2.0
//! The gateway's A3 verifier backed by the bus (contracts A3; ADR-0002 §D9 receiver table).
//!
//! The gateway's `AuthorityView` asks an [`AuthorityVerifier`] whether a link, Resolve or record is valid. The edge
//! checks every link with `vn-repl`'s signing scheme (Ed25519 over SHA-256 domain-tagged digests, the certificate
//! keys the bus authenticated) **before** it hands a frame to the gateway (`super::stream`), and records exactly the
//! signatures it verified in [`Accepted`]; this verifier accepts only those. The gateway's own (older) signing
//! inputs are never used, so there is one signing scheme.
//!
//! EntityId blocks come from the cell manager's `EntityIdBlockNotice` broadcast (A3 unseen-id rule).

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use vn_gateway::authority::{
    AuthorityChanged, AuthorityRecord, AuthorityVerifier, DecisionId, OfferLink, ResolveClaim,
};
use vn_types::{AuthorityEpoch, EntityId, EntityIdBlock, NodeId, Tick};

/// Verified signatures waiting for the gateway, and the granted id blocks. Bounded.
#[derive(Debug, Default)]
pub struct Accepted {
    offers: HashSet<(EntityId, u32, [u8; 64])>,
    resolves: HashSet<[u8; 64]>,
    records: HashSet<[u8; 64]>,
    blocks: VecDeque<EntityIdBlock>,
}

/// Most id blocks remembered (`[INVENTED]`; a block outlives its issue window + 2 s only for late spawns).
pub const MAX_ID_BLOCKS: usize = 65_536;
/// Most verified-but-unconsumed signatures (`[INVENTED]`; cleared after every frame).
const MAX_PENDING: usize = 65_536;

impl Accepted {
    /// A verified Offer link for `(entity, epoch)`.
    pub fn offer(&mut self, entity: EntityId, epoch: AuthorityEpoch, sig: [u8; 64]) {
        if self.offers.len() < MAX_PENDING {
            self.offers.insert((entity, epoch.get(), sig));
        }
    }
    /// A verified Resolve.
    pub fn resolve(&mut self, sig: [u8; 64]) {
        if self.resolves.len() < MAX_PENDING {
            self.resolves.insert(sig);
        }
    }
    /// A verified AuthorityRecord.
    pub fn record(&mut self, sig: [u8; 64]) {
        if self.records.len() < MAX_PENDING {
            self.records.insert(sig);
        }
    }
    /// A granted EntityId block.
    pub fn block(&mut self, b: EntityIdBlock) {
        if self.blocks.contains(&b) {
            return;
        }
        if self.blocks.len() >= MAX_ID_BLOCKS {
            self.blocks.pop_front();
        }
        self.blocks.push_back(b);
    }
    /// Drops verified signatures the gateway did not consume (after each frame).
    pub fn clear_pending(&mut self) {
        self.offers.clear();
        self.resolves.clear();
        self.records.clear();
    }
    /// Id blocks known.
    pub fn blocks(&self) -> usize {
        self.blocks.len()
    }
}

/// Shared between the edge's decoder and the gateway's verifier.
pub type SharedAccepted = Arc<Mutex<Accepted>>;

/// The verifier installed in the gateway.
#[derive(Debug, Clone)]
pub struct BusVerifier {
    accepted: SharedAccepted,
}

impl BusVerifier {
    /// A verifier over `accepted`.
    pub fn new(accepted: SharedAccepted) -> Self {
        Self { accepted }
    }
    fn with<R>(&self, f: impl FnOnce(&Accepted) -> R) -> R {
        f(&self.accepted.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl AuthorityVerifier for BusVerifier {
    fn offer_link_valid(&self, change: &AuthorityChanged, link: &OfferLink) -> bool {
        self.with(|a| {
            a.offers
                .contains(&(change.entity, change.epoch.get(), link.sig))
        })
    }
    fn decision_valid(&self, _decision: DecisionId) -> bool {
        // The signed decision stream is TODO(M2) (no Space changes or teleports in M1).
        false
    }
    fn resolve_valid(&self, resolve: &ResolveClaim) -> bool {
        self.with(|a| a.resolves.contains(&resolve.sig))
    }
    fn record_valid(&self, record: &AuthorityRecord) -> bool {
        self.with(|a| a.records.contains(&record.sig))
    }
    fn fresh_id_valid(&self, entity: EntityId, sender_node: NodeId, tick: Tick) -> bool {
        self.with(|a| {
            a.blocks
                .iter()
                .any(|b| b.admits_unseen(entity, sender_node, tick))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_types::{CellId, EntityIdBlockIndex, Vec3};

    #[test]
    fn accepts_only_what_the_edge_verified() {
        let acc: SharedAccepted = Arc::default();
        let v = BusVerifier::new(acc.clone());
        let e = EntityId::new(5).unwrap();
        let change = AuthorityChanged {
            entity: e,
            epoch: AuthorityEpoch::new(2),
            holder: CellId::new(2),
            previous: CellId::new(1),
            position: Vec3::ZERO,
            tick: Tick::new(1),
            link: vn_gateway::authority::AuthorityLink::Decision(DecisionId(1)),
        };
        let link = OfferLink {
            source_lease_epoch: vn_types::LeaseEpoch::new(1),
            decision: None,
            sig: [7; 64],
        };
        assert!(!v.offer_link_valid(&change, &link));
        acc.lock()
            .unwrap()
            .offer(e, AuthorityEpoch::new(2), [7; 64]);
        assert!(v.offer_link_valid(&change, &link));
        acc.lock().unwrap().clear_pending();
        assert!(!v.offer_link_valid(&change, &link));
        assert!(!v.decision_valid(DecisionId(1)));

        let node = NodeId::new(3);
        assert!(!v.fresh_id_valid(e, node, Tick::new(1)));
        acc.lock().unwrap().block(EntityIdBlock {
            index: EntityIdBlockIndex::FIRST,
            node,
            grant_tick: Tick::new(0),
        });
        assert!(v.fresh_id_valid(e, node, Tick::new(1)));
        assert!(!v.fresh_id_valid(e, NodeId::new(4), Tick::new(1)));
    }
}
