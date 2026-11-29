// SPDX-License-Identifier: MIT OR Apache-2.0
//! Authority transfer, recovery and the cell-manager answer path (contracts §3.4 A3/A4, §3.5 C4; ADR-0003 §D7;
//! ADR-0002 §D9 receiver table rows 2, 4, 5, 7).
//!
//! The bus checks role, domain and the sender's current lease. Pair continuity, the +1 and gap rules, signatures and
//! "sender = current authority" are `vn-repl`'s (FZ-7); the canonical signing inputs live here.

use vn_types::{
    AuthorityEpoch, BoundedBytes, BoundedVec, CellId, CellLeaseToken, EncodeError, EntityId,
    LeaseEpoch, OwnershipEpoch, SessionId, Tick, Vec3,
};

use super::common::{
    AuthorityLink, DecisionId, Digest32, OfferLink, Signature, offer_digest, signing_input,
};
use crate::authz::{CELL_MANAGER, CELL_WORKER};
use vn_types::{Role, RoleSet};

/// Opaque component state in an Offer (`vn-repl` encodes it): ≤128 KiB `[INVENTED]`.
pub const OFFER_COMPONENTS_MAX: usize = 128 * 1024;
/// Opaque entity timers in an Offer: ≤16 KiB `[INVENTED]`.
pub const OFFER_TIMERS_MAX: usize = 16 * 1024;
/// Opaque engagement links in an Offer: ≤8 KiB `[INVENTED]`.
pub const OFFER_LINKS_MAX: usize = 8 * 1024;
/// Opaque attachment layers in an Offer: ≤1 KiB `[INVENTED]`.
pub const OFFER_ATTACH_MAX: usize = 1024;
/// Entities that move with the transferred one (its attachment group): ≤64 `[INVENTED]`.
pub const OFFER_UNIT_MAX: usize = 64;

wire_struct! {
    /// `Offer{e, k, unit, state@n, owner, ownership_epoch, owner_seq, components, timers, links, attach, decision_id,
    /// sig_A}` (ADR-0003 §D7). Sent by the source Cell A to the target Cell B on their ordered link.
    pub struct Offer {
        /// The entity.
        pub entity: EntityId,
        /// Its authority epoch *k* at the source.
        pub epoch: AuthorityEpoch,
        /// The source's fencing token; MUST equal the frame header's (checked by the bus).
        pub source: CellLeaseToken,
        /// The target Cell.
        pub target: CellId,
        /// The cell-manager decision this transfer executes (Space changes, teleports), if any.
        pub decision: Option<DecisionId>,
        /// Entities that move with it.
        pub unit: BoundedVec<EntityId, OFFER_UNIT_MAX>,
        /// Tick *n* of the state.
        pub state_tick: Tick,
        /// Position at *n* (target bounds and reachability checks).
        pub position: Vec3,
        /// Server-derived velocity (V8).
        pub velocity: Vec3,
        /// The owning session, if a client simulates it.
        pub owner: Option<SessionId>,
        /// Ownership epoch.
        pub ownership_epoch: OwnershipEpoch,
        /// Last applied owner sequence.
        pub owner_seq: u16,
        /// Components (opaque).
        pub components: BoundedBytes<OFFER_COMPONENTS_MAX>,
        /// Entity timers (opaque).
        pub timers: BoundedBytes<OFFER_TIMERS_MAX>,
        /// Engagement links (opaque).
        pub links: BoundedBytes<OFFER_LINKS_MAX>,
        /// Attachment layers per other group (opaque).
        pub attach: BoundedBytes<OFFER_ATTACH_MAX>,
        /// The source's signature (child certificate key) over [`Offer::digest`].
        pub sig: Signature,
    }
}

impl Offer {
    /// The digest the source signs (A3): (entity, *k*, source cell and lease_epoch, target cell, decision id).
    pub fn digest(&self) -> Digest32 {
        offer_digest(
            self.entity,
            self.epoch,
            self.source,
            self.target,
            self.decision,
        )
    }

    /// The decision link a third party receives in the target's `AuthorityChanged`.
    pub const fn link(&self) -> OfferLink {
        OfferLink {
            source_lease_epoch: self.source.lease_epoch,
            decision: self.decision,
            sig: self.sig,
        }
    }
}

bus_message!(Offer {
    ty: 0x1001,
    max: 160 * 1024,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 2; A3 pair continuity; ADR-0003 §D7",
});

wire_struct! {
    /// `Accept{e, k+1}`: the target took authority at exactly *k* + 1 (A3).
    pub struct Accept {
        /// The entity.
        pub entity: EntityId,
        /// The issued epoch (*k* + 1).
        pub epoch: AuthorityEpoch,
    }
}
bus_message!(Accept {
    ty: 0x1002,
    max: 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 2; A3",
});

wire_struct! {
    /// `Have(k+1)`: answer to a `Query`, counts as Accept (ADR-0003 §D7 timeouts).
    pub struct Have {
        /// The entity.
        pub entity: EntityId,
        /// The epoch the target holds.
        pub epoch: AuthorityEpoch,
    }
}
bus_message!(Have {
    ty: 0x1003,
    max: 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 2; ADR-0003 §D7",
});

wire_enum_u8! {
    /// Why a target refused an Offer.
    pub enum RefuseReason {
        /// Not admissible (bounds, deferred admission declined).
        NotAdmissible = 0,
        /// Pair check failed (wrong *k*, bad signature).
        PairCheck = 1,
        /// The target is draining or overloaded.
        Unavailable = 2,
    }
}

wire_struct! {
    /// `Refused{e, k}`: A returns to ACTIVE @k (ADR-0003 §D7).
    pub struct Refused {
        /// The entity.
        pub entity: EntityId,
        /// The offered epoch *k*.
        pub epoch: AuthorityEpoch,
        /// Why.
        pub reason: RefuseReason,
    }
}
bus_message!(Refused {
    ty: 0x1004,
    max: 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 2; ADR-0003 §D7",
});

wire_struct! {
    /// `Query{e, k}`: sent by A 500 ms after an unanswered Offer (ADR-0003 §D7).
    pub struct Query {
        /// The entity.
        pub entity: EntityId,
        /// The offered epoch *k*.
        pub epoch: AuthorityEpoch,
    }
}
bus_message!(Query {
    ty: 0x1005,
    max: 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 2; ADR-0003 §D7",
});

wire_struct! {
    /// `Defer`: not admissible yet (deferred admission, L7); A stays @k (ADR-0003 §D7).
    pub struct Defer {
        /// The entity.
        pub entity: EntityId,
        /// The offered epoch *k*.
        pub epoch: AuthorityEpoch,
        /// Suggested retry delay in ms.
        pub retry_after_ms: u16,
    }
}
bus_message!(Defer {
    ty: 0x1006,
    max: 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D7 deferred admission",
});

wire_struct! {
    /// `AuthorityChanged{entity, epoch, holder, previous, link}` (A3). Also the RESYNC keyframe entry and the
    /// authority section of a `CellDelta`. `holder` MUST be the sender's leased Cell (checked by the bus).
    pub struct AuthorityChanged {
        /// The entity.
        pub entity: EntityId,
        /// The new epoch.
        pub epoch: AuthorityEpoch,
        /// The new holder Cell (the sender).
        pub holder: CellId,
        /// The previous holder Cell.
        pub previous: CellId,
        /// The claimed position (A3 (i) bounds and reachability).
        pub position: Vec3,
        /// Tick of the change.
        pub tick: Tick,
        /// The decision link (A3 (ii)).
        pub link: AuthorityLink,
    }
}
bus_message!(AuthorityChanged {
    ty: 0x1007,
    max: 512,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: RoleSet::of(&[Role::Gateway, Role::CellWorker]),
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 4; A3 third parties",
});

wire_struct! {
    /// The signed part of a `Resolve`.
    pub struct ResolveBody {
        /// The entity.
        pub entity: EntityId,
        /// The resolved epoch (max verified + 2, A4).
        pub epoch: AuthorityEpoch,
        /// The winning Cell.
        pub winner: CellId,
        /// The winner's lease epoch.
        pub winner_lease_epoch: LeaseEpoch,
        /// The decision id (unseen by any receiver before).
        pub decision: DecisionId,
    }
}

impl ResolveBody {
    /// The bytes the cell manager signs.
    pub fn signing_input(&self) -> Result<Vec<u8>, EncodeError> {
        signing_input("resolve", self, 128)
    }
}

wire_struct! {
    /// `Resolve{entity, epoch, winner, winner lease_epoch, decision id}`, signed by the cell manager (A3, A4).
    pub struct Resolve {
        /// The signed body.
        pub body: ResolveBody,
        /// Cell-manager signature over [`ResolveBody::signing_input`].
        pub sig: Signature,
    }
}
bus_message!(Resolve {
    ty: 0x1008,
    max: 256,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 7; A3 Resolve; A4; B11 Resolve only from cell-manager",
});

wire_struct! {
    /// The receiver's last verified record, sent with a fetch.
    pub struct FetchAnchor {
        /// Last verified epoch.
        pub epoch: AuthorityEpoch,
        /// Last verified holder.
        pub holder: CellId,
    }
}

wire_struct! {
    /// `AuthorityFetch{e, anchor}`: a gap (A3) asks the cell manager for the authority record.
    pub struct AuthorityFetch {
        /// The entity.
        pub entity: EntityId,
        /// The receiver's last verified record, if any.
        pub anchor: Option<FetchAnchor>,
    }
}
bus_message!(AuthorityFetch {
    ty: 0x1009,
    max: 64,
    plane: Control,
    kind: request(AuthorityRecord),
    from: RoleSet::of(&[Role::Gateway, Role::CellWorker, Role::Store]),
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0002 §D9 gap rule; ADR-0003 §D7 cm fetch",
});

wire_struct! {
    /// The signed part of an `AuthorityRecord`.
    pub struct AuthorityRecordBody {
        /// The entity.
        pub entity: EntityId,
        /// Its epoch.
        pub epoch: AuthorityEpoch,
        /// Its holder Cell.
        pub holder: CellId,
        /// The holder's lease epoch (must be current at the receiver).
        pub holder_lease_epoch: LeaseEpoch,
        /// The decision id, if the record came from one.
        pub decision: Option<DecisionId>,
    }
}

impl AuthorityRecordBody {
    /// The bytes the cell manager signs.
    pub fn signing_input(&self) -> Result<Vec<u8>, EncodeError> {
        signing_input("authority-record", self, 128)
    }
}

wire_struct! {
    /// `AuthorityRecord{entity, epoch, holder, holder lease_epoch, decision id}`, signed by the cell manager; accepted
    /// only as the answer to the receiver's own fetch (the bus enforces "response only").
    pub struct AuthorityRecord {
        /// The signed body.
        pub body: AuthorityRecordBody,
        /// Cell-manager signature.
        pub sig: Signature,
    }
}
bus_message!(AuthorityRecord {
    ty: 0x100A,
    max: 256,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: RoleSet::of(&[Role::Gateway, Role::CellWorker, Role::Store]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0002 §D9 row 5; A3 AuthorityRecord; B11",
});

wire_struct! {
    /// `AuthorityQuery{e}`: only the cell manager may ask a Cell where an entity went (B11), so Byzantine Cells
    /// cannot scan.
    pub struct AuthorityQuery {
        /// The entity.
        pub entity: EntityId,
    }
}
bus_message!(AuthorityQuery {
    ty: 0x100B,
    max: 16,
    plane: Control,
    kind: request(AuthorityAnswer),
    from: CELL_MANAGER,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0002 §D9 row 5; B11 AuthorityQuery only from cell-manager",
});

/// A Cell's answer to an `AuthorityQuery` (ADR-0003 §D7 forwarding chain).
#[derive(Debug, Clone, PartialEq)]
pub enum AnswerKind {
    /// `Holder{e, epoch}`: this Cell holds it.
    Holder {
        /// The epoch held.
        epoch: AuthorityEpoch,
    },
    /// `Moved{e, k+1, Y, sig}`: it left for `to`.
    Moved {
        /// The epoch issued by `to` (*k* + 1).
        epoch: AuthorityEpoch,
        /// The target Cell.
        to: CellId,
        /// The signed Offer link.
        link: OfferLink,
    },
    /// This Cell has no record.
    Unknown,
}

impl vn_types::Encode for AnswerKind {
    fn encode(&self, w: &mut vn_types::Writer) -> Result<(), EncodeError> {
        match self {
            AnswerKind::Holder { epoch } => {
                w.write_u8(0)?;
                epoch.encode(w)
            }
            AnswerKind::Moved { epoch, to, link } => {
                w.write_u8(1)?;
                epoch.encode(w)?;
                to.encode(w)?;
                link.encode(w)
            }
            AnswerKind::Unknown => w.write_u8(2),
        }
    }
}
impl<'de> vn_types::Decode<'de> for AnswerKind {
    fn decode(r: &mut vn_types::Reader<'de>) -> Result<Self, vn_types::DecodeError> {
        match r.read_u8()? {
            0 => Ok(AnswerKind::Holder {
                epoch: AuthorityEpoch::decode(r)?,
            }),
            1 => Ok(AnswerKind::Moved {
                epoch: AuthorityEpoch::decode(r)?,
                to: CellId::decode(r)?,
                link: OfferLink::decode(r)?,
            }),
            2 => Ok(AnswerKind::Unknown),
            _ => Err(vn_types::DecodeError::InvalidValue { what: "AnswerKind" }),
        }
    }
}

wire_struct! {
    /// The answer to an `AuthorityQuery`, carrying the answering Cell's fencing token in the header.
    pub struct AuthorityAnswer {
        /// The entity.
        pub entity: EntityId,
        /// The answer.
        pub answer: AnswerKind,
    }
}
bus_message!(AuthorityAnswer {
    ty: 0x100C,
    max: 128,
    plane: Control,
    kind: response,
    from: CELL_WORKER,
    to: CELL_MANAGER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0003 §D7 Holder/Moved",
});

wire_struct! {
    /// `CellFenced{X, lease_epoch}`: broadcast by the cell manager; every worker returns its RTJ entries naming X
    /// within 500 ms (C4, ADR-0003 §D7).
    pub struct CellFenced {
        /// The fenced Cell.
        pub cell: CellId,
        /// Its fenced lease epoch.
        pub lease_epoch: LeaseEpoch,
    }
}
bus_message!(CellFenced {
    ty: 0x100D,
    max: 16,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: RoleSet::of(&[Role::CellWorker, Role::Gateway, Role::Store]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "C4; ADR-0003 §D7 recovery",
});

wire_enum_u8! {
    /// Direction of an RTJ entry relative to the returning Cell.
    pub enum RtjDirection {
        /// The entity left the returning Cell.
        Outgoing = 0,
        /// The entity arrived at the returning Cell.
        Incoming = 1,
    }
}

wire_struct! {
    /// One recent-transfer-journal entry naming the fenced Cell (C3, C4).
    pub struct RtjEntry {
        /// The entity.
        pub entity: EntityId,
        /// The epoch of the transfer (*k* + 1).
        pub epoch: AuthorityEpoch,
        /// The other Cell of the pair (the fenced one).
        pub peer: CellId,
        /// Direction.
        pub direction: RtjDirection,
        /// The retained Offer copy (outgoing entries).
        pub offer: Option<Offer>,
    }
}

/// RTJ entries per return message: ≤4,096 `[INVENTED]`.
pub const RTJ_RETURN_MAX_ENTRIES: usize = 4096;

wire_struct! {
    /// A worker's RTJ entries naming a fenced Cell, with Offer copies (C4).
    pub struct RtjReturn {
        /// The fenced Cell and its lease epoch.
        pub fenced: CellLeaseToken,
        /// The entries.
        pub entries: BoundedVec<RtjEntry, RTJ_RETURN_MAX_ENTRIES>,
    }
}
bus_message!(RtjReturn {
    ty: 0x100E,
    max: 8 * 1024 * 1024,
    plane: Control,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "C4; ADR-0003 §D7 recovery",
});
