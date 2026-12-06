// SPDX-License-Identifier: MIT OR Apache-2.0
//! Messages the cell worker exchanges (sans-IO): the host's bus delivers [`Envelope`]s in and out.
//!
//! The worker never opens sockets (TD3); it consumes envelopes with [`crate::CellWorker::deliver`] and returns the
//! ones to send from [`crate::CellWorker::tick`]. The in-process bus moves these values (B5); the network bus
//! serialises them with `vn-proto` schemas. Bodies that cross trust boundaries already have bounded codecs in
//! `vn-repl` (Offer digests, `AuthorityChanged`, deltas, keyframes, checkpoint batches).
//! On the real bus [`crate::bus_binding`] maps every cluster message onto its `vn-bus` catalogue type (one
//! definition, `vn-repl`'s bodies); gateway-bound session messages are the edge integration's (`TODO(M1-edge)`).
//!
//! Names follow ADR-0003 §D7 (`Offer`, `Accept`, `Have`, `Refused`, `Query`, `AuthorityChanged`, `Resolve`,
//! `AuthorityRecord`, `AuthorityFetch`, `CellFenced`) and ADR-0008 §D4 (`CheckpointWrite`, `CheckpointRecover`).
//! [`Message::ArrivalCheckpointed`] and [`Message::Sweep`] are `[INVENTED]` here: the ADRs require the behaviour
//! ("Offer copy kept until B's checkpoint has e"; "the winner gets Resolve", "replacements keep entities RECOVERING")
//! without naming the messages.

use std::sync::Arc;

use vn_repl::{
    AuthorityFetch, AuthorityRecord, CellDelta, CheckpointBatch, Keyframe, Kinematics, LiveReport,
    Signature64, SignedOffer,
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

/// Which end of a transfer escalates (`AuthorityEscalate.side`, N-A4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EscalateSide {
    /// The OFFERING source (no answer for `offer_escalate_after`).
    Source,
    /// The ARRIVING target (no Commit for `offer_escalate_after`).
    Target,
}

/// The cell manager's relay answer (ADR-0003 rev 4.2 §3.9 item 3; N-A6 "Relay").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayVerdict {
    /// To the source: the target holds an arrival of that attempt (as `Have`: commit).
    Have,
    /// To the source: the target does not know that attempt (as `Refused`, valid whatever the Offer's age, §9.4).
    Refused,
    /// To the target: the source's Commit of that attempt.
    Commit(Signature64),
    /// To the target: the source never committed that attempt; discard the arrival.
    Discard,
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

/// An Offer: the signed header plus the entity's state. One definition: [`vn_repl::Offer`] (bus type `0x1001`).
pub type OfferMsg = vn_repl::Offer;

/// A ghost of an entity for a neighbour Cell. One definition: [`vn_bus::msg::Ghost`] (bus type `0x1102`).
pub type GhostMsg = vn_bus::msg::Ghost;

/// How a lease is granted (one definition: `vn_bus::msg::GrantMode`).
pub use vn_bus::msg::GrantMode;

/// A lease grant from the cell manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseGrant {
    /// The Cell.
    pub cell: CellId,
    /// The new lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// The holder node (this worker).
    pub holder: NodeId,
    /// The lease epoch since which the Cell's state is continuous (ADR-0003 §D3 rev 4.2).
    pub continuity_epoch: LeaseEpoch,
    /// Grant mode.
    pub mode: GrantMode,
}

/// One instruction of a sweep result (A4); one definition: [`vn_repl::SweepAction`] (bus `SweepResult`).
pub use vn_repl::SweepAction;

/// Why the store refused a checkpoint write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreRefusal {
    /// The writer is not the current lease holder or the fence floor is higher (zombie write).
    Fenced,
    /// `(lease_epoch, tick)` does not exceed the stored batch.
    Stale,
    /// The lease is not open yet (a fenced Cell's replacement before its sweep result; ADR-0003 rev 4.2 §2.3,
    /// H6-12b). Transient: written again at the next interval.
    Recovering,
    /// C6 validation failed; the `repl` event type the store raised.
    Invalid(vn_repl::ReplEventKind),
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
        /// The ownership epoch the correction applies to.
        ownership_epoch: OwnershipEpoch,
        /// The last owner sequence the authority applied.
        owner_seq: u16,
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
    /// The target accepted attempt `attempt` at *k* + 1 (repeated every `accept_repeat` while ARRIVING).
    ///
    /// Every transfer answer names the Offer's attempt (ADR-0003 rev 4.2, H6-1) and the receiving Cell's token `to`
    /// (H6-6): a Cell drops one addressed to another lease of itself (a replacement never answers for its
    /// predecessor).
    Accept {
        /// The entity.
        entity: EntityId,
        /// *k* + 1.
        epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        attempt: u32,
        /// The receiving Cell's token.
        to: CellLeaseToken,
    },
    /// The target already has the entity at *k* + 1 for that attempt (answer to `Query`).
    Have {
        /// The entity.
        entity: EntityId,
        /// *k* + 1.
        epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        attempt: u32,
        /// The receiving Cell's token.
        to: CellLeaseToken,
    },
    /// The target refuses attempt `attempt` at *k* (final for that attempt).
    Refused {
        /// The entity.
        entity: EntityId,
        /// *k*.
        epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        attempt: u32,
        /// The receiving Cell's token.
        to: CellLeaseToken,
    },
    /// The source asks about an unanswered attempt at *k* (every `offer_query_after` while OFFERING).
    Query {
        /// The entity.
        entity: EntityId,
        /// *k*.
        epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        attempt: u32,
        /// The receiving Cell's token (the Offer's target).
        to: CellLeaseToken,
    },
    /// The source's Commit of attempt `attempt` (H6-2): the target leaves ARRIVING with it.
    Commit {
        /// The entity.
        entity: EntityId,
        /// *k*.
        epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        attempt: u32,
        /// The Commit signature over the Offer header's commit digest.
        commit: Signature64,
        /// The receiving Cell's token (the Offer's target).
        to: CellLeaseToken,
    },
    /// The source holds the entity and will never commit attempt `attempt` (H6-2): an ARRIVING target discards it.
    Cancelled {
        /// The entity.
        entity: EntityId,
        /// *k*.
        epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        attempt: u32,
        /// The receiving Cell's token (the Offer's target).
        to: CellLeaseToken,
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
    /// An Offer unanswered for 1 s (A4 escalation): by its source (OFFERING) or by its target (ARRIVING without the
    /// Commit; ADR-0003 rev 4.2 §3.2 item 5). The cell manager relays (§3.9 item 3).
    Escalate {
        /// The Offer.
        offer: SignedOffer,
        /// Which end escalates.
        side: EscalateSide,
    },
    /// The acknowledgement of a sweep result (rev 4.3 §9.5, N1-5): echoes its `seq`; `nacks` are the current reports
    /// of entities whose action was not applied because the Cell's state differed from the action's `was`.
    SweepAck {
        /// The Cell (and lease) the result was for.
        cell: CellLeaseToken,
        /// The result's sequence number.
        seq: u32,
        /// Fresh reports for the actions not applied.
        nacks: Vec<LiveReport>,
    },
    /// C4: RTJ entries and live holdings naming a fenced Cell.
    RtjReport {
        /// The fenced Cell.
        fenced: CellId,
        /// Its fenced lease epoch (from `CellFenced`).
        lease_epoch: LeaseEpoch,
        /// The reports.
        reports: Vec<LiveReport>,
    },
    /// A FAULTED Cell surrenders its lease at once (ADR-0003 §D7); a drained one after its final checkpoint.
    LeaseSurrender {
        /// The Cell.
        cell: CellId,
        /// Its lease epoch.
        lease_epoch: LeaseEpoch,
        /// A planned release after a drain (`ReleaseReason::Released`), not a fault.
        planned: bool,
        /// The drain settled every transfer before its final checkpoint (`ReleaseReason::Migrated`): the successor
        /// restores it at the same continuity, with no sweep (ADR-0003 §D3 rev 4.2).
        settled: bool,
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
        /// Planned (migration or drain): checkpoint, then surrender. Otherwise the Cell is dropped at once.
        drain: bool,
    },
    /// Dynamic Cell topology update (M4 split, merge, or newly opened dynamic Layer Cell).
    CellDefined {
        /// The Cell.
        cell: CellId,
        /// Its authority space (high 32 bits carry the layer index).
        auth_space: vn_types::AuthSpaceId,
        /// 2D leaf box in world metres.
        bounds: vn_spatial::Aabb,
    },
    /// Partition-map delta: the current lease of a Cell (or none).
    LeaseInfo {
        /// The Cell.
        cell: CellId,
        /// Its lease.
        lease: Option<vn_spatial::CellLease>,
        /// Its `continuity_epoch` (ADR-0003 §D3 rev 4.2), when known.
        continuity: Option<LeaseEpoch>,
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
    /// Partition-map mirror sync state (ADR-0003 §D3 rev 4.4: a mirror gap older than 4 s counts as no heartbeat
    /// answer and self-fences every Cell).
    MapMirrorGap {
        /// True when a delta had a version gap; false once a delta applies cleanly.
        open: bool,
    },
    /// Answer to a fetch.
    Record(AuthorityRecord),
    /// An EntityId block granted to a node (broadcast, so receivers can check unseen spawns).
    IdBlock(EntityIdBlock),
    /// Sweep result for one Cell.
    Sweep {
        /// The Cell the actions are for.
        cell: CellId,
        /// Its sequence number per (cell, lease) (rev 4.3 §9.5): a repeated `seq` is acknowledged again, applied once.
        seq: u32,
        /// The actions.
        actions: Vec<SweepAction>,
    },
    /// The cell manager's relay answer for an escalated transfer (ADR-0003 rev 4.2 §3.9 item 3; rev 4.3 §9.4).
    Relay {
        /// The Cell the answer is for.
        cell: CellId,
        /// The entity.
        entity: EntityId,
        /// The Offer's *k*.
        epoch: AuthorityEpoch,
        /// The Offer's attempt.
        attempt: u32,
        /// What the other end signed or stated.
        verdict: RelayVerdict,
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
        /// Records and Offer copies the store left out for a dead proof (rev 4.3 §9.1, `Applied{skipped}`).
        skipped: Vec<EntityId>,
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
