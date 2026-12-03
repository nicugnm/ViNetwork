// SPDX-License-Identifier: MIT OR Apache-2.0
//! Write-time validation of checkpoint batches (contracts C6; ADR-0008 §D4; threat model T-44, FZ-27).
//!
//! Batches are writer-chosen, so the store checks every record against the cell manager's lease table as it follows
//! it, before the batch is proposed to Raft. A failing batch is refused with a `repl` security event and captures
//! nothing, now or at the next cold start. Two layers, one definition each:
//!
//! 1. **Store checks** (this module): the authenticated writer is the current lease holder of the Cell at the
//!    batch's `lease_epoch`, in the right authority space; the epoch is not below the fence floor; the stamp
//!    `(lease_epoch, tick)` exceeds the stored one; the tick is not in the future.
//! 2. **C6 batch rules** — `vn_repl::validate_batch`, the reference implementation shared with the simulator:
//!    positions in the dilated leased bounds; every entity new to the Cell (or at a new epoch) proves its epoch by
//!    its inbound link (signed Offer at *k* naming this Cell, cm decision, Resolve, or a fresh id from the writer's
//!    block) and its lineage; Offer copies are this Cell's own; tombstones name only held entities.
//!
//! Signatures are checked by a [`LinkVerifier`]: the store child holds the peers' certificate keys
//! (`vn_bus::PeerKeys`, learned from mTLS) and the cell manager's key.

use std::collections::BTreeMap;

use vn_repl::checkpoint::{BatchContext, BatchError, BatchRules};
use vn_repl::{DecisionId, Digest32, Signature64};
use vn_types::{
    AuthSpaceId, CellId, EntityId, EntityIdBlock, LeaseEpoch, NodeId, Tick, TickSpan, Vec3,
};

use super::schema::{Aabb, CheckpointBatch, SignedOffer};

/// Largest forward clock skew accepted on a batch tick `[INVENTED]` (B8 drift budget, rounded up).
pub const MAX_FUTURE_SKEW: TickSpan = TickSpan::from_secs(1);

/// The store's view of one Cell lease (from the cell manager's partition map, B4).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LeaseView {
    /// Holder node.
    pub holder: NodeId,
    /// Current lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Authority space of the Cell.
    pub auth_space: AuthSpaceId,
    /// Leased bounds.
    pub bounds: Aabb,
    /// A3 dilation in metres (hysteresis H; 300 m in approach strips).
    pub dilation_m: f32,
}

/// EntityId block grants and lease history as the store follows them.
pub trait IdBlocks: Send + Sync {
    /// The grant of the block containing `entity`, if known.
    fn block_for(&self, entity: EntityId) -> Option<EntityIdBlock>;
}

impl IdBlocks for BTreeMap<u64, EntityIdBlock> {
    fn block_for(&self, entity: EntityId) -> Option<EntityIdBlock> {
        self.get(&vn_types::EntityIdBlockIndex::of(entity).get())
            .copied()
    }
}

/// Lease history: who held `(cell, lease_epoch)` (Offers in lineages were signed under earlier leases).
pub trait LeaseHistory: Send + Sync {
    /// The node that held `cell` at `lease_epoch`, if remembered.
    fn holder_at(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId>;
    /// `cell`'s `continuity_epoch` as the store follows it (ADR-0003 rev 4.2 §3.9 item 4; rev 4.3 §9.1): a transfer
    /// proof whose source lease is below it is dead, and a record that is not carried with such a proof is skipped.
    /// `None` if unknown (nothing is skipped).
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        let _ = cell;
        None
    }
}

/// Verifies signatures and decision links. Production: certificate keys of the peers (`vn_bus::PeerKeys`) and the
/// cell manager's key; decisions from the cm's signed decision stream.
pub trait LinkVerifier: Send + Sync {
    /// `sig` is `node`'s signature over `digest` (its certificate key).
    fn node_signed(&self, node: NodeId, digest: &Digest32, sig: &Signature64) -> bool;
    /// `sig` is the cell manager's signature over `digest`.
    fn cm_signed(&self, digest: &Digest32, sig: &Signature64) -> bool;
    /// `decision` moved `entity` into `cell` in the cm's signed decision stream.
    fn decision(&self, decision: DecisionId, entity: EntityId, cell: CellId) -> bool;
}

/// Why a batch was refused. Each maps to a `repl` security event (threat model §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    /// No lease is known for the Cell, or the writer is not its holder at that epoch (`stale_lease`).
    #[error("writer is not the current lease holder")]
    NotHolder,
    /// The batch names another authority space than the lease.
    #[error("authority space mismatch")]
    WrongAuthSpace,
    /// The batch names another writer than the authenticated sender.
    #[error("batch writer is not the sender")]
    WrongWriter,
    /// The lease epoch is below the Cell's fence floor (`stale_lease`).
    #[error("lease epoch below the fence floor {floor:?}")]
    Fenced {
        /// The floor.
        floor: LeaseEpoch,
    },
    /// The stamp does not exceed the stored one.
    #[error("stamp does not exceed the stored checkpoint")]
    StaleStamp,
    /// The batch tick lies in the future.
    #[error("batch tick in the future")]
    FutureTick,
    /// A C6 rule failed (`vn_repl::validate_batch`).
    #[error("C6: {0}")]
    Batch(BatchError),
}

impl Rejection {
    /// The `repl` security event name (threat model §9).
    pub const fn event(self) -> &'static str {
        match self {
            Self::NotHolder
            | Self::Fenced { .. }
            | Self::StaleStamp
            | Self::WrongAuthSpace
            | Self::WrongWriter
            | Self::FutureTick => "stale_lease",
            Self::Batch(BatchError::Bounds(_)) => "bounds_fail",
            Self::Batch(BatchError::NotHolder) => "stale_lease",
            Self::Batch(BatchError::Link(_)) => "pair_violation",
            Self::Batch(_) => "pair_violation",
        }
    }
    /// The catalogue type string (`repl.<event>`), as the bus answer carries it to the writer.
    pub fn event_type(self) -> &'static str {
        match self.event() {
            "bounds_fail" => "repl.bounds_fail",
            "stale_lease" => "repl.stale_lease",
            _ => "repl.pair_violation",
        }
    }
}

/// Everything validation needs besides the batch.
pub struct ValidationInput<'a> {
    /// The authenticated sender node (B4: from the link's certificate).
    pub writer: NodeId,
    /// The lease the store follows for the batch's Cell.
    pub lease: Option<&'a LeaseView>,
    /// The Cell's fence floor.
    pub floor: Option<LeaseEpoch>,
    /// The Cell's previous (latest stored) batch.
    pub prev: Option<&'a CheckpointBatch>,
    /// Id block grants.
    pub ids: &'a dyn IdBlocks,
    /// Lease history.
    pub history: &'a dyn LeaseHistory,
    /// Signature and decision verification.
    pub links: &'a dyn LinkVerifier,
    /// The store leader's current tick.
    pub now: Tick,
}

/// The [`BatchContext`] the store hands to `vn_repl::validate_batch`.
struct StoreCtx<'a> {
    input: &'a ValidationInput<'a>,
    lease: &'a LeaseView,
    cell: CellId,
}

impl BatchContext for StoreCtx<'_> {
    fn lease_holder(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId> {
        if cell == self.cell && lease_epoch == self.lease.lease_epoch {
            return Some(self.lease.holder);
        }
        self.input.history.holder_at(cell, lease_epoch)
    }
    fn in_bounds(&self, cell: CellId, pos: Vec3, margin: f32) -> bool {
        cell == self.cell && self.lease.bounds.dilated(margin).contains(pos)
    }
    fn verify_offer(&self, offer: &SignedOffer) -> bool {
        let src = offer.header.source;
        self.lease_holder(src.cell, src.lease_epoch) == Some(offer.signer)
            && self
                .input
                .links
                .node_signed(offer.signer, &offer.header.digest(), &offer.signature)
    }
    fn verify_decision(&self, decision: DecisionId, entity: EntityId, cell: CellId) -> bool {
        self.input.links.decision(decision, entity, cell)
    }
    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool {
        self.input.links.cm_signed(digest, signature)
    }
    fn verify_commit(&self, link: &vn_repl::CommittedLink) -> bool {
        // ADR-0003 rev 4.2 §2.3: the signer held the source lease and signed the Commit digest.
        let src = link.header.source;
        self.lease_holder(src.cell, src.lease_epoch) == Some(link.signer)
            && self
                .input
                .links
                .node_signed(link.signer, &link.header.commit_digest(), &link.commit)
    }
    fn id_block_admits(&self, entity: EntityId, node: NodeId, at: Tick) -> bool {
        self.input.ids.block_for(entity).is_some_and(|b| {
            b.node == node && b.contains(entity) && at >= b.grant_tick && b.may_issue_at(at)
        })
    }
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        self.input.history.continuity_epoch(cell)
    }
}

/// [`validate_batch`] followed by the C6 liveness step (ADR-0003 rev 4.3 §9.1, N1-1): `Ok(skipped)` lists every
/// record and Offer copy that is not carried and whose proof's source lease is dead in the store's lease table
/// (`vn_repl::checkpoint::dead_proofs`); the caller applies the batch without them. No security event for a skip.
pub fn validate_and_skip(
    batch: &CheckpointBatch,
    input: &ValidationInput<'_>,
) -> Result<Vec<EntityId>, Rejection> {
    validate_batch(batch, input)?;
    let Some(lease) = input.lease else {
        return Err(Rejection::NotHolder);
    };
    let ctx = StoreCtx {
        input,
        lease,
        cell: batch.cell,
    };
    let prev = input.prev.filter(|p| p.cell == batch.cell);
    Ok(vn_repl::checkpoint::dead_proofs(batch, prev, &ctx))
}

/// Validates `batch` (contracts C6). `Ok(())` means it may be proposed.
pub fn validate_batch(
    batch: &CheckpointBatch,
    input: &ValidationInput<'_>,
) -> Result<(), Rejection> {
    let lease = input.lease.ok_or(Rejection::NotHolder)?;
    if batch.writer != input.writer {
        return Err(Rejection::WrongWriter);
    }
    if lease.holder != input.writer || lease.lease_epoch != batch.lease_epoch {
        return Err(Rejection::NotHolder);
    }
    if lease.auth_space != batch.auth_space {
        return Err(Rejection::WrongAuthSpace);
    }
    if let Some(floor) = input.floor
        && batch.lease_epoch < floor
    {
        return Err(Rejection::Fenced { floor });
    }
    if let Some(prev) = input.prev
        && batch.stamp() <= prev.stamp()
    {
        return Err(Rejection::StaleStamp);
    }
    if batch.tick > input.now.saturating_add(MAX_FUTURE_SKEW) {
        return Err(Rejection::FutureTick);
    }
    let ctx = StoreCtx {
        input,
        lease,
        cell: batch.cell,
    };
    let dilation = if lease.dilation_m.is_finite() && lease.dilation_m > 0.0 {
        lease.dilation_m
    } else {
        BatchRules::default().dilation_m
    };
    let rules = BatchRules {
        dilation_m: dilation,
        offer_copy_dilation_m: dilation * 2.0,
        ..BatchRules::default()
    };
    // The previous batch only counts if it is the same Cell's (it always is: the store keys by Cell).
    let prev = input.prev.filter(|p| p.cell == batch.cell);
    let result = vn_repl::checkpoint::validate_batch(batch, prev, &ctx, &rules);
    if let Err(BatchError::OfferCopy(id)) = result
        && let Some(copy) = batch.offer_copies.iter().find(|c| c.record.id == id)
    {
        // W6code-16: name the failing condition, so a refusal of an honest Cell's copy can be attributed.
        let why = vn_repl::checkpoint::explain_offer_copy(batch, prev, &ctx, &rules, copy);
        tracing::warn!(
            cell = %batch.cell,
            lease = %batch.lease_epoch,
            entity = %id,
            why = why.unwrap_or("duplicate copy"),
            source = ?copy.offer.header.source,
            target = ?copy.offer.header.target,
            epoch = %copy.offer.header.epoch,
            pos = ?copy.record.kin.pos,
            bounds = ?lease.bounds,
            inbound = ?copy.inbound,
            "C6: Offer copy refused"
        );
    }
    result.map_err(Rejection::Batch)
}
