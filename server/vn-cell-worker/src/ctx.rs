// SPDX-License-Identifier: MIT OR Apache-2.0
//! The worker's view of the cluster: partition map, lease history, EntityId grants and key ring. It implements the
//! A3 receiver context ([`AuthorityContext`]) and the C6 batch context ([`BatchContext`]) from the same data.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use vn_repl::{AuthorityContext, BatchContext, DecisionId, Digest32, Signature64, SignedOffer};
use vn_spatial::{Aabb, CellLease, PartitionMap, Vec2};
use vn_types::{
    AuthSpaceId, CellId, EntityId, EntityIdBlock, LeaseEpoch, NodeId, Tick, TickSpan, Vec3,
};

/// Verification keys from the signed membership (node certificate keys) and the cell manager's key.
///
/// Production binds these to the `ca`-issued child certificates (B6, B11); tests use keyed-hash doubles.
pub trait KeyRing: Send + Sync {
    /// Verifies a node's signature.
    fn verify_node(&self, node: NodeId, digest: &Digest32, sig: &Signature64) -> bool;
    /// Verifies a cell-manager signature.
    fn verify_cm(&self, digest: &Digest32, sig: &Signature64) -> bool;
}

/// Lease epochs remembered per Cell for verifying Offers signed under earlier leases.
const LEASE_HISTORY: usize = 8;
/// EntityId grants remembered. `[INVENTED]` bound.
const MAX_BLOCKS: usize = 4096;
/// Cells whose continuity is remembered. `[INVENTED]` bound (static Cells at 50k are a few thousand).
const MAX_CONTINUITY: usize = 1 << 20;
/// Grants are kept this long after their issue window closes (covers C6 fresh-id checks of late batches).
const BLOCK_KEEP: TickSpan = TickSpan::from_secs(180);

/// The worker's cluster view.
pub struct ClusterView {
    map: PartitionMap,
    history: BTreeMap<CellId, VecDeque<(LeaseEpoch, NodeId)>>,
    /// Per Cell, the `continuity_epoch` (ADR-0003 §D3 rev 4.2): from grants and map deltas, raised above a fenced
    /// lease by `CellFenced` at once (H6-11).
    continuity: BTreeMap<CellId, LeaseEpoch>,
    blocks: VecDeque<EntityIdBlock>,
    keys: Arc<dyn KeyRing>,
}

impl core::fmt::Debug for ClusterView {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterView")
            .field("map_version", &self.map.version())
            .field("blocks", &self.blocks.len())
            .finish_non_exhaustive()
    }
}

impl ClusterView {
    /// A view over `map` with `keys`.
    pub fn new(map: PartitionMap, keys: Arc<dyn KeyRing>) -> Self {
        let mut v = Self {
            map,
            history: BTreeMap::new(),
            continuity: BTreeMap::new(),
            blocks: VecDeque::new(),
            keys,
        };
        let leased: Vec<(CellId, CellLease)> = v
            .map
            .cells()
            .filter_map(|c| c.lease.map(|l| (c.id, l)))
            .collect();
        for (c, l) in leased {
            v.remember(c, l);
        }
        v
    }

    /// The partition map.
    pub fn map(&self) -> &PartitionMap {
        &self.map
    }

    fn remember(&mut self, cell: CellId, lease: CellLease) {
        let h = self.history.entry(cell).or_default();
        if h.back().is_some_and(|(e, _)| *e == lease.lease_epoch) {
            return;
        }
        if h.len() >= LEASE_HISTORY {
            h.pop_front();
        }
        h.push_back((lease.lease_epoch, lease.holder));
    }

    /// Inserts or updates a dynamically created Cell (from a live M4 split, merge, or dynamic Layer open).
    pub fn upsert_dynamic_cell(&mut self, cell: CellId, auth_space: AuthSpaceId, bounds: Aabb) {
        self.map.upsert_dynamic_cell(cell, auth_space, bounds);
    }

    /// Applies a partition-map lease delta. Backwards epochs are ignored (receivers apply monotonic versions).
    pub fn set_lease(&mut self, cell: CellId, lease: Option<CellLease>) {
        match lease {
            Some(l) => {
                if self.map.set_lease(cell, l).is_ok() {
                    self.remember(cell, l);
                }
            }
            None => {
                let _ = self.map.clear_lease(cell);
            }
        }
    }

    /// Records `cell`'s `continuity_epoch` from a grant or a map delta. It never goes below a value raised by a fence
    /// (a delta older than the `CellFenced` this worker applied cannot revive the fenced lease's signatures).
    pub fn set_continuity(&mut self, cell: CellId, continuity: Option<LeaseEpoch>) {
        let Some(c) = continuity else { return };
        if !self.continuity.contains_key(&cell) && self.continuity.len() >= MAX_CONTINUITY {
            return;
        }
        let e = self.continuity.entry(cell).or_insert(c);
        *e = (*e).max(c);
    }

    /// `CellFenced{cell, lease_epoch}`: every signature under `lease_epoch` or below is dead from now on (ADR-0003 §D7
    /// rev 4.2, H6-11), without waiting for the grant that follows the fence.
    pub fn fence(&mut self, cell: CellId, lease_epoch: LeaseEpoch) {
        self.set_continuity(
            cell,
            Some(LeaseEpoch::new(lease_epoch.get().saturating_add(1))),
        );
    }

    /// `cell`'s `continuity_epoch` as this worker knows it.
    pub fn continuity(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.continuity.get(&cell).copied()
    }

    /// The node that held `(cell, lease_epoch)`, from the remembered history.
    pub fn holder_at(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId> {
        self.history
            .get(&cell)
            .and_then(|h| h.iter().find(|(e, _)| *e == lease_epoch).map(|(_, n)| *n))
    }

    /// Records an EntityId grant (any node's; receivers use them for unseen-id checks).
    pub fn add_block(&mut self, b: EntityIdBlock, now: Tick) {
        if self.blocks.iter().any(|x| x.index == b.index) {
            return;
        }
        while self.blocks.front().is_some_and(|x| {
            now.checked_since(x.issue_deadline())
                .is_some_and(|d| d > BLOCK_KEEP)
        }) {
            self.blocks.pop_front();
        }
        if self.blocks.len() >= MAX_BLOCKS {
            self.blocks.pop_front();
        }
        self.blocks.push_back(b);
    }

    /// The key ring.
    pub fn keys(&self) -> &dyn KeyRing {
        &*self.keys
    }
}

fn v2(p: Vec3) -> Vec2 {
    Vec2::from_vec3(p)
}

impl AuthorityContext for ClusterView {
    fn current_lease(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.map.lease(cell).map(|l| l.lease_epoch)
    }
    fn lease_holder(&self, cell: CellId) -> Option<NodeId> {
        self.map.lease(cell).map(|l| l.holder)
    }
    fn in_bounds(&self, cell: CellId, pos: Vec3, margin: f32) -> bool {
        pos.is_finite() && self.map.in_dilated_bounds(cell, v2(pos), f64::from(margin))
    }
    fn verify_offer(&self, offer: &SignedOffer) -> bool {
        let src = offer.header.source;
        self.holder_at(src.cell, src.lease_epoch) == Some(offer.signer)
            && self
                .keys
                .verify_node(offer.signer, &offer.header.digest(), &offer.signature)
    }
    fn verify_decision(&self, _decision: DecisionId, _entity: EntityId, _holder: CellId) -> bool {
        // M1 has no Space changes or server teleports, so the cm decision stream is empty.
        // TODO(M2): verify against the cm's signed decision stream (contracts A3 (ii); ADR-0003 §D3).
        false
    }
    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool {
        self.keys.verify_cm(digest, signature)
    }
    fn verify_commit(&self, link: &vn_repl::CommittedLink) -> bool {
        // H6-2: the signer held the source lease and signed the Commit digest with its certificate key.
        let src = link.header.source;
        self.holder_at(src.cell, src.lease_epoch) == Some(link.signer)
            && self
                .keys
                .verify_node(link.signer, &link.header.commit_digest(), &link.commit)
    }
    fn id_block_admits(&self, entity: EntityId, node: NodeId, now: Tick) -> bool {
        self.blocks
            .iter()
            .any(|b| b.admits_unseen(entity, node, now))
    }
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.continuity(cell)
    }
}

impl BatchContext for ClusterView {
    fn lease_holder(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId> {
        self.holder_at(cell, lease_epoch)
    }
    fn in_bounds(&self, cell: CellId, pos: Vec3, margin: f32) -> bool {
        AuthorityContext::in_bounds(self, cell, pos, margin)
    }
    fn verify_offer(&self, offer: &SignedOffer) -> bool {
        AuthorityContext::verify_offer(self, offer)
    }
    fn verify_decision(&self, decision: DecisionId, entity: EntityId, cell: CellId) -> bool {
        AuthorityContext::verify_decision(self, decision, entity, cell)
    }
    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool {
        self.keys.verify_cm(digest, signature)
    }
    fn verify_commit(&self, link: &vn_repl::CommittedLink) -> bool {
        AuthorityContext::verify_commit(self, link)
    }
    fn id_block_admits(&self, entity: EntityId, node: NodeId, at: Tick) -> bool {
        self.blocks.iter().any(|b| {
            b.node == node && b.contains(entity) && at >= b.grant_tick && b.may_issue_at(at)
        })
    }
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.continuity(cell)
    }
}
