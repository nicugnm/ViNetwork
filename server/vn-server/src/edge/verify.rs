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

use vn_gateway::authority::{AuthorityVerifier, CommittedLink, Digest32, Signature64};
use vn_types::{EntityId, EntityIdBlock, NodeId, Tick};

/// Verified signatures waiting for the gateway, and the granted id blocks. Bounded.
#[derive(Debug, Default)]
pub struct Accepted {
    commits: HashSet<(EntityId, u32, [u8; 64])>,
    cm_sigs: HashSet<(Digest32, [u8; 64])>,
    blocks: VecDeque<EntityIdBlock>,
}

/// Most id blocks remembered (`[INVENTED]`; a block outlives its issue window + 2 s only for late spawns).
pub const MAX_ID_BLOCKS: usize = 65_536;
/// Most verified-but-unconsumed signatures (`[INVENTED]`; cleared after every frame).
const MAX_PENDING: usize = 65_536;

impl Accepted {
    /// A verified Commit link (H6-2).
    pub fn commit(&mut self, link: &CommittedLink) {
        if self.commits.len() < MAX_PENDING {
            self.commits
                .insert((link.header.entity, link.header.epoch.get(), link.commit.0));
        }
    }
    /// A verified cell-manager signature (`Resolve` or `AuthorityRecord`).
    pub fn cm(&mut self, digest: Digest32, sig: Signature64) {
        if self.cm_sigs.len() < MAX_PENDING {
            self.cm_sigs.insert((digest, sig.0));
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
        self.commits.clear();
        self.cm_sigs.clear();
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
    fn verify_commit(&self, link: &CommittedLink) -> bool {
        self.with(|a| {
            a.commits
                .contains(&(link.header.entity, link.header.epoch.get(), link.commit.0))
        })
    }
    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool {
        self.with(|a| a.cm_sigs.contains(&(*digest, signature.0)))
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
    use vn_gateway::authority::{DecisionId, OfferHeader};
    use vn_types::{AuthorityEpoch, CellId, CellLeaseToken, EntityIdBlockIndex, LeaseEpoch};

    #[test]
    fn accepts_only_what_the_edge_verified() {
        let acc: SharedAccepted = Arc::default();
        let v = BusVerifier::new(acc.clone());
        let e = EntityId::new(5).unwrap();
        let header = OfferHeader {
            entity: e,
            epoch: AuthorityEpoch::new(1),
            source: CellLeaseToken {
                cell: CellId::new(1),
                lease_epoch: LeaseEpoch::new(1),
            },
            target: CellLeaseToken {
                cell: CellId::new(2),
                lease_epoch: LeaseEpoch::new(1),
            },
            decision: None,
            attempt: 1,
        };
        let link = CommittedLink {
            header,
            signer: NodeId::new(1),
            commit: Signature64([7; 64]),
        };
        assert!(!v.verify_commit(&link));
        acc.lock().unwrap().commit(&link);
        assert!(v.verify_commit(&link));
        let d = Digest32([9; 32]);
        let s = Signature64([8; 64]);
        assert!(!v.verify_cm(&d, &s));
        acc.lock().unwrap().cm(d, s);
        assert!(v.verify_cm(&d, &s));
        acc.lock().unwrap().clear_pending();
        assert!(!v.verify_commit(&link));
        assert!(!v.verify_cm(&d, &s));
        assert!(!v.decision_binds(DecisionId::new(1), &header));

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
