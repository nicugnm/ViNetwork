// SPDX-License-Identifier: MIT OR Apache-2.0
//! Messages the cell worker exchanges (sans-IO): the host's bus delivers [`Envelope`]s in and out.
//!
//! The worker never opens sockets (TD3); it consumes envelopes with [`crate::CellWorker::deliver`] and returns the
//! ones to send from [`crate::CellWorker::tick`]. The in-process bus moves these values (B5); the network bus
//! serialises them with `vn-proto` schemas. Bodies that cross trust boundaries already have bounded codecs in
//! `vn-repl` (Offer digests, `AuthorityChanged`, deltas, keyframes, checkpoint batches).
//! `// TODO(M1-integration): vn-proto type ids and codecs for the remaining bodies (contracts B1; ADR-0002 §D9).`
//!
//! Names follow ADR-0003 §D7 (`Offer`, `Accept`, `Have`, `Refused`, `Query`, `AuthorityChanged`, `Resolve`,
//! `AuthorityRecord`, `AuthorityFetch`, `CellFenced`) and ADR-0008 §D4 (`CheckpointWrite`, `CheckpointRecover`).
//! [`Message::ArrivalCheckpointed`] and [`Message::Sweep`] are `[INVENTED]` here: the ADRs require the behaviour
//! ("Offer copy kept until B's checkpoint has e"; "the winner gets Resolve", "replacements keep entities RECOVERING")
//! without naming the messages.

use std::sync::Arc;

use vn_repl::{
    AuthorityChanged, AuthorityFetch, AuthorityRecord, BatchError, CellDelta, CheckpointBatch,
    EntityRecord, Keyframe, Kinematics, LiveReport, Resolve, SignedOffer,
};
use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, CheckpointStamp, EntityId, EntityIdBlock, LeaseEpoch,
    NodeId, OwnershipEpoch, PlayerId, SessionId, Tick,
};

use crate::quarantine::QuarantineAction;

/// Where an envelope comes from or goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Endpoint {
    /// A Cell (resolved to its lease holder by the bus).
    Cell(CellId),
    /// A cell-worker node itself (heartbeats, worker-level control).
    Worker(NodeId),
    /// A gateway node.
    Gateway(NodeId),
    /// The cell manager.
    CellManager,
    /// The framework store.
    Store,
}

/// One message with its routing header. `lease` is the B7 fencing token of authority-bearing messages; the bus
/// authenticates it (mTLS identity + lease table) before delivery.
#[derive(Debug, Clone, PartialEq)]
pub struct Envelope {
    /// Sender.
    pub from: Endpoint,
    /// Receiver.
    pub to: Endpoint,
    /// `(cell, lease_epoch)` of a sending Cell.
    pub lease: Option<CellLeaseToken>,
    /// The body.
    pub body: Message,
}

/// An owner update as the gateway forwards it (ADR-0002 §D5 OWNER, decoded and IDL-validated at the gateway).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OwnerUpdate {
    /// The sending session (bound to the gateway, T12).
    pub session: SessionId,
    /// Its player (attached by the gateway; quarantine escalation is per player, Q2).
    pub player: PlayerId,
    /// The gateway the session is bound to (replies: Correction, revocations, kicks).
    pub gateway: NodeId,
    /// The entity.
    pub entity: EntityId,
    /// The ownership epoch the client holds.
    pub ownership_epoch: OwnershipEpoch,
    /// The client's sequence number (serial arithmetic).
    pub owner_seq: u16,
    /// The reported state.
    pub kin: Kinematics,
}

/// An Offer: the signed header plus the entity's state (ADR-0003 §D7 `Offer{e, k, unit, state@n, owner,
/// ownership_epoch, owner_seq, components, timers, links, attach, decision_id, sig_A}`).
///
/// `// TODO(M2): timers and links (contracts §5.2, P5); TODO(M4): attachment vectors (V2) and the unit (attachment
/// group) for multi-entity transfers (ADR-0003 §D6).`
#[derive(Debug, Clone, PartialEq)]
pub struct OfferMsg {
    /// The signed Offer (the target's inbound link).
    pub offer: SignedOffer,
    /// State at the Offer (owner, ownership epoch, owner_seq and components are in the record).
    pub record: EntityRecord,
    /// The source's server-derived velocity, so validation continues without a cold start.
    pub v_d: vn_types::Vec3,
    /// The server receive tick of the source's last accepted owner update (the movement clock continues from it).
    pub state_tick: Tick,
    /// The source's derived-velocity sample window (≤4 points), so the target's estimate continues.
    pub v_window: Vec<(vn_types::Vec3, Tick)>,
    /// The source's lineage (pair evidence that travels with the entity, ≤16 signed Offers).
    pub lineage: vn_repl::checkpoint::Lineage,
}

/// A ghost of an entity for a neighbour Cell (read-only copy; ADR-0003 §D4 "cells and ghosts").
#[derive(Debug, Clone, PartialEq)]
pub struct GhostMsg {
    /// The entity.
    pub entity: EntityId,
    /// Its authority epoch at the holder.
    pub epoch: AuthorityEpoch,
    /// Kinematic state.
    pub kin: Kinematics,
    /// Server-derived speed (m/s).
    pub speed: f32,
    /// The holder's tick.
    pub tick: Tick,
    /// The authority change this receiver has not been told about yet, if any (A3 third parties).
    pub changed: Option<AuthorityChanged>,
}

/// How a lease is granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantMode {
    /// A new Cell with no state (first start of a static Cell).
    Fresh,
    /// A replacement after fencing or a cold start: `CheckpointRecover`, then wait for the sweep (RECOVERING).
    Recover,
    /// A re-grant to the same holder whose fenced state is intact (A4 after a cm restart): resume, no rehydration.
    Resume,
}

/// A lease grant from the cell manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseGrant {
    /// The Cell.
    pub cell: CellId,
    /// The new lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// The holder node (this worker).
    pub holder: NodeId,
    /// Grant mode.
    pub mode: GrantMode,
}

/// One instruction of a sweep result (A4) for one Cell.
#[derive(Debug, Clone, PartialEq)]
pub enum SweepAction {
    /// Take authority of `record` at the Resolve's epoch and announce it with the Resolve.
    Activate {
        /// The state to restore.
        record: Box<EntityRecord>,
        /// The cm-signed Resolve.
        resolve: Resolve,
        /// Cells whose retained Offer copy this restore used: acknowledge them after the first committed
        /// checkpoint holding the entity (C3), so they release it then and not before.
        ack_to: Vec<CellId>,
    },
    /// Drop the entity (another Cell won), if held at an epoch ≤ `upto`. The RTJ is not touched.
    Drop {
        /// The entity.
        entity: EntityId,
        /// The highest verified epoch of the sweep; newer local state is kept.
        upto: AuthorityEpoch,
    },
    /// Release the retained Offer copy of the entity (its fenced target's fate is settled), if at an epoch ≤ `upto`.
    /// Ignored while the Cell still holds the entity OFFERING, so a cell manager sends a `Drop` for the same entity
    /// first.
    ReleaseCopy {
        /// The entity.
        entity: EntityId,
        /// The highest verified epoch of the sweep.
        upto: AuthorityEpoch,
    },
}

/// Why the store refused a checkpoint write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreRefusal {
    /// The writer is not the current lease holder or the fence floor is higher (zombie write).
    Fenced,
    /// `(lease_epoch, tick)` does not exceed the stored batch.
    Stale,
    /// C6 validation failed.
    Invalid(BatchError),
}

/// Every message the worker sends or receives.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    // --- gateway → Cell ------------------------------------------------------------------------------------
    /// An owner update (validated before it is applied).
    Owner(OwnerUpdate),
    /// Subscribe the sender to the Cell's stream.
    Subscribe,
    /// Unsubscribe.
    Unsubscribe,
    /// The subscriber detected a discontinuity.
    ResyncRequest,
    /// Link backpressure from the bus: stop popping frames for this subscriber until [`Message::LinkWritable`].
    LinkBlocked,
    /// The link drained.
    LinkWritable,

    // --- Cell → subscribers / gateway --------------------------------------------------------------------
    /// One tick of the Cell's stream.
    Delta(Arc<CellDelta>),
    /// A RESYNC keyframe.
    Keyframe(Arc<Keyframe>),
    /// Reject + snap back (movement validation).
    Correction {
        /// The session.
        session: SessionId,
        /// The entity.
        entity: EntityId,
        /// The authoritative state.
        kin: Kinematics,
    },
    /// Ownership granted.
    OwnershipGrant {
        /// The session.
        session: SessionId,
        /// The entity.
        entity: EntityId,
        /// The new ownership epoch.
        epoch: OwnershipEpoch,
    },
    /// Ownership revoked (5 movement failures per 60 s, or policy).
    OwnershipRevoke {
        /// The session.
        session: SessionId,
        /// The entity.
        entity: EntityId,
        /// The new ownership epoch.
        epoch: OwnershipEpoch,
    },
    /// Disconnect a session (10 movement failures per 60 s, or quarantine).
    Kick {
        /// The session.
        session: SessionId,
        /// Why (`validation.toml` rule or `quarantine`).
        reason: &'static str,
    },

    // --- Cell ↔ Cell (transfer machine, ghosts) ------------------------------------------------------------
    /// An Offer.
    Offer(Box<OfferMsg>),
    /// The target accepted at *k* + 1.
    Accept {
        /// The entity.
        entity: EntityId,
        /// *k* + 1.
        epoch: AuthorityEpoch,
    },
    /// The target already has the entity at *k* + 1 (answer to `Query`).
    Have {
        /// The entity.
        entity: EntityId,
        /// *k* + 1.
        epoch: AuthorityEpoch,
    },
    /// The target refuses the Offer at *k*.
    Refused {
        /// The entity.
        entity: EntityId,
        /// *k*.
        epoch: AuthorityEpoch,
    },
    /// The source asks about an unanswered Offer at *k*.
    Query {
        /// The entity.
        entity: EntityId,
        /// *k*.
        epoch: AuthorityEpoch,
    },
    /// An owner update the OFFERING source forwards on the same ordered link, with the tick the source received it
    /// (validation runs on the original server receive tick, so the extra hop is not mistaken for slow motion).
    Forwarded {
        /// The update.
        update: OwnerUpdate,
        /// The source's receive tick.
        received: Tick,
    },
    /// A ghost.
    Ghost(Box<GhostMsg>),
    /// The entity left the receiver's ghost strip.
    GhostDrop {
        /// The entity.
        entity: EntityId,
    },
    /// The target's checkpoint containing the entity committed (the source may release its Offer copy, C3).
    ArrivalCheckpointed {
        /// The entity.
        entity: EntityId,
        /// Its epoch in that checkpoint.
        epoch: AuthorityEpoch,
    },

    // --- worker/Cell → cell manager -------------------------------------------------------------------------
    /// Node heartbeat (renews all of the node's leases, contracts §5.4).
    Heartbeat {
        /// The node.
        node: NodeId,
        /// Its leased Cells and their lease epochs.
        cells: Vec<CellLeaseToken>,
    },
    /// A3 gap: ask the cm for the authority record.
    Fetch(AuthorityFetch),
    /// An Offer unanswered for 1 s (A4 escalation).
    Escalate {
        /// The Offer.
        offer: SignedOffer,
    },
    /// C4: RTJ entries and live holdings naming a fenced Cell.
    RtjReport {
        /// The fenced Cell.
        fenced: CellId,
        /// The reports.
        reports: Vec<LiveReport>,
    },
    /// A FAULTED Cell surrenders its lease at once (ADR-0003 §D7).
    LeaseSurrender {
        /// The Cell.
        cell: CellId,
        /// Its lease epoch.
        lease_epoch: LeaseEpoch,
    },
    /// Ask for a new EntityId block.
    IdBlockRequest {
        /// The node.
        node: NodeId,
    },
    /// A quarantine decision (Q1-Q4) for `auth`/gateways to enforce.
    Quarantine(QuarantineAction),

    // --- cell manager → worker/Cell --------------------------------------------------------------------------
    /// A lease grant.
    LeaseGrant(LeaseGrant),
    /// A lease revocation (planned migration or drain).
    LeaseRevoke {
        /// The Cell.
        cell: CellId,
        /// The revoked epoch.
        lease_epoch: LeaseEpoch,
    },
    /// Partition-map delta: the current lease of a Cell (or none).
    LeaseInfo {
        /// The Cell.
        cell: CellId,
        /// Its lease.
        lease: Option<vn_spatial::CellLease>,
    },
    /// `CellFenced{X, lease_epoch}`: return RTJ entries naming X within 500 ms (C4).
    ///
    /// `named` lists the entities of X's last committed batch, so workers also report live holdings of entities
    /// that left X through a chain the RTJ no longer shows (`[INVENTED]` field; closes the stale-batch case).
    CellFenced {
        /// The fenced Cell.
        cell: CellId,
        /// Its fenced lease epoch.
        lease_epoch: LeaseEpoch,
        /// Entities of its last committed batch.
        named: Vec<EntityId>,
    },
    /// Heartbeat acknowledgement (a node unacknowledged for 4 s fences itself, contracts §5.4).
    HeartbeatAck {
        /// The node.
        node: NodeId,
    },
    /// Answer to a fetch.
    Record(AuthorityRecord),
    /// An EntityId block granted to a node (broadcast, so receivers can check unseen spawns).
    IdBlock(EntityIdBlock),
    /// Sweep result for one Cell.
    Sweep {
        /// The Cell the actions are for.
        cell: CellId,
        /// The actions.
        actions: Vec<SweepAction>,
    },

    // --- Cell ↔ store ---------------------------------------------------------------------------------------
    /// `CheckpointWrite`.
    CheckpointWrite(Box<CheckpointBatch>),
    /// `CheckpointRecover{cell, lease_epoch}`: raise the fence floor and return the last batch.
    CheckpointRecover {
        /// The Cell.
        cell: CellId,
        /// The new lease epoch.
        lease_epoch: LeaseEpoch,
    },
    /// The write committed.
    CheckpointWritten {
        /// The Cell.
        cell: CellId,
        /// The committed stamp.
        stamp: CheckpointStamp,
    },
    /// The write was refused.
    CheckpointRefused {
        /// The Cell.
        cell: CellId,
        /// The refused stamp.
        stamp: CheckpointStamp,
        /// Why.
        reason: StoreRefusal,
    },
    /// Answer to `CheckpointRecover`.
    CheckpointRecovered {
        /// The Cell.
        cell: CellId,
        /// The lease epoch the floor was raised to.
        lease_epoch: LeaseEpoch,
        /// The last committed batch.
        batch: Option<Box<CheckpointBatch>>,
    },
}
