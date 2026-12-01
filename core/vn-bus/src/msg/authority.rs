// SPDX-License-Identifier: MIT OR Apache-2.0
//! Authority transfer, recovery and the cell-manager answer path (contracts §3.4 A3/A4, §3.5 C4; ADR-0003 §D7;
//! ADR-0002 §D9 receiver table rows 2, 4, 5, 7).
//!
//! **One definition (wave 2).** [`Offer`], [`AuthorityChanged`], [`Resolve`], [`AuthorityFetch`] and
//! [`AuthorityRecord`] are `vn-repl`'s types (re-exported here); the bus declares their rules with
//! `bus_message!(foreign …)`, so the value a receiver decodes is the value `vn_repl::AuthorityView` checks. One
//! signing scheme: Ed25519 over the SHA-256 digests `OfferHeader::digest`, `ResolveBody::digest` and
//! `AuthorityRecordBody::digest`.
//!
//! The bus checks role, domain and the sender's current lease. Pair continuity, the +1 and gap rules, signatures and
//! "sender = current authority" are `vn-repl`'s (FZ-7).

use vn_types::{
    AuthorityEpoch, BoundedVec, CellId, CellLeaseToken, EntityId, LeaseEpoch, NodeId,
    OwnershipEpoch, PlayerId, SessionId, Tick,
};

use super::common::{Signature, SignedOffer};
use crate::authz::{CELL_MANAGER, CELL_WORKER};
use vn_types::{Role, RoleSet};

pub use vn_repl::authority::{
    AuthorityChanged, AuthorityFetch, AuthorityRecord, AuthorityRecordBody, FetchId,
    OFFER_ATTACH_MAX, OFFER_LINKS_MAX, OFFER_TIMERS_MAX, OFFER_UNIT_MAX, OFFER_V_WINDOW_MAX, Offer,
    Resolve, ResolveBody, VSample,
};
pub use vn_repl::checkpoint::{Lineage, MAX_LINEAGE};
pub use vn_repl::recovery::{LiveReport, LiveState, SWEEP_ACK_TO_MAX, SweepAction};
pub use vn_repl::schema::Kinematics;

bus_message!(foreign Offer {
    ty: 0x1001,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 2; A3 pair continuity; ADR-0003 §D7",
    addressed: required,
});

// ---- Transfer answers (ADR-0003 rev 4.2: H6-1 attempt ids, H6-6 receiver lease, H6-2 Commit/Cancelled) ----------
//
// Every answer names the Offer's **attempt** (a counter per source (cell, lease_epoch)), so an answer to an earlier
// attempt never acts on a later one, and the **receiving Cell's token** `to` (cell and lease epoch): the receiver
// drops a frame unless it holds exactly that token now (silently, counted: a replacement never answers for its
// predecessor). The token travels in the 57-byte frame header (`to_cell, to_lease_epoch`; rule column `addressed`).
// Schema version 2, no version-1 reader (clean break, brief §0).

wire_struct! {
    /// `Accept{e, k+1, n}`: the target took the Offer's attempt `n` (A3); repeated every `accept_repeat` while the
    /// target is ARRIVING (no Commit yet).
    pub struct Accept {
        /// The entity.
        pub entity: EntityId,
        /// The issued epoch (*k* + 1).
        pub epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        pub attempt: u32,
    }
}
bus_message!(Accept v2 breaking {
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
    clause: "ADR-0002 §D9 row 2; A3; ADR-0003 rev 4.2 H6-1/H6-6",
    addressed: required,
});

wire_struct! {
    /// `Have(k+1, n)`: answer to a `Query` for attempt `n`; counts as Accept (ADR-0003 §D7 timeouts).
    pub struct Have {
        /// The entity.
        pub entity: EntityId,
        /// The epoch the target holds (*k* + 1).
        pub epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        pub attempt: u32,
    }
}
bus_message!(Have v2 breaking {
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
    clause: "ADR-0002 §D9 row 2; ADR-0003 §D7; rev 4.2 H6-1/H6-6",
    addressed: required,
});

wire_enum_u8! {
    /// Why a target refused an Offer.
    pub enum RefuseReason {
        /// Not admissible (bounds, deferred admission declined).
        NotAdmissible = 0,
        /// Pair check failed (wrong *k*, bad signature, an attempt not above the highest seen).
        PairCheck = 1,
        /// The target is draining or overloaded.
        Unavailable = 2,
    }
}

wire_struct! {
    /// `Refused{e, k, n}`: final for attempt `n` (the target never accepts an attempt it refused); the source returns
    /// to ACTIVE @k only if it is still OFFERING exactly that attempt, within `offer_refuse_window`.
    pub struct Refused {
        /// The entity.
        pub entity: EntityId,
        /// The offered epoch *k*.
        pub epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        pub attempt: u32,
        /// Why.
        pub reason: RefuseReason,
    }
}
bus_message!(Refused v2 breaking {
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
    clause: "ADR-0002 §D9 row 2; ADR-0003 §D7; rev 4.2 H6-1/H6-6",
    addressed: required,
});

wire_struct! {
    /// `Query{e, k, n}`: sent by the source every `offer_query_after` while OFFERING attempt `n`.
    pub struct Query {
        /// The entity.
        pub entity: EntityId,
        /// The offered epoch *k*.
        pub epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        pub attempt: u32,
    }
}
bus_message!(Query v2 breaking {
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
    clause: "ADR-0002 §D9 row 2; ADR-0003 §D7; rev 4.2 H6-1/H6-6",
    addressed: required,
});

wire_struct! {
    /// `Defer{e, k, n}`: not admissible yet (deferred admission, L7); the source stays @k.
    pub struct Defer {
        /// The entity.
        pub entity: EntityId,
        /// The offered epoch *k*.
        pub epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        pub attempt: u32,
        /// Suggested retry delay in ms.
        pub retry_after_ms: u16,
    }
}
bus_message!(Defer v2 breaking {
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
    clause: "ADR-0003 §D7 deferred admission; rev 4.2 H6-1/H6-6",
    addressed: required,
});

wire_struct! {
    /// `Commit{e, k, n, commit}` (ADR-0003 rev 4.2, H6-2): the source's signature over the Offer header's commit
    /// digest, sent once it received Accept or Have for attempt `n` (and again on a repeated Accept). The target
    /// leaves ARRIVING only with it; the committed link is the "+1" evidence third parties accept.
    pub struct Commit {
        /// The entity.
        pub entity: EntityId,
        /// The offered epoch *k*.
        pub epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        pub attempt: u32,
        /// The Commit signature over `OfferHeader::commit_digest`.
        pub commit: Signature,
    }
}
bus_message!(Commit v2 breaking {
    ty: 0x1013,
    max: 112,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 rev 4.2 H6-2 (Commit); A3 pair continuity",
    addressed: required,
});

wire_struct! {
    /// `Cancelled{e, k, n}` (H6-2): the source holds the entity and did not commit attempt `n` (it was answered
    /// Refused, superseded, or its Offer ended by a sweep): an ARRIVING target discards it, without a tombstone.
    pub struct Cancelled {
        /// The entity.
        pub entity: EntityId,
        /// The offered epoch *k*.
        pub epoch: AuthorityEpoch,
        /// The Offer's attempt id.
        pub attempt: u32,
    }
}
bus_message!(Cancelled v2 breaking {
    ty: 0x1014,
    max: 48,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 rev 4.2 H6-2 (Cancelled)",
    addressed: required,
});

bus_message!(foreign AuthorityChanged {
    ty: 0x1007,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: RoleSet::of(&[Role::Gateway, Role::CellWorker]),
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 4; A3 third parties; holder = the sender's current lease (checked by the bus)",
});

bus_message!(foreign Resolve {
    ty: 0x1008,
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

bus_message!(foreign AuthorityFetch {
    ty: 0x1009,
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

bus_message!(foreign AuthorityRecord {
    ty: 0x100A,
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
        /// The source's signed Offer naming `to` (the forwarding entry's evidence).
        link: SignedOffer,
    },
    /// This Cell has no record.
    Unknown,
    /// `Offering{e, k, Y, sig}`: this Cell still holds the entity at `epoch` (*k*) but has offered it to `to` and no
    /// Accept has arrived yet. The target may already be ACTIVE at *k* + 1 and announcing it, so the cell manager
    /// also asks `to` and prefers a `Holder` at *k* + 1 there; otherwise this Cell is the holder at *k* (T4code-9).
    Offering {
        /// The epoch still held here (*k*).
        epoch: AuthorityEpoch,
        /// The Offer's target Cell.
        to: CellId,
        /// This Cell's signed Offer naming `to`.
        link: SignedOffer,
    },
    /// `Holder{e, k}` with the evidence it arrived by: this Cell holds the entity ACTIVE at `epoch`, received with the
    /// signed Offer `link` (its inbound link, naming this Cell). When the chain is broken at a fenced Cell whose
    /// forwarding entries died with it, the cell manager accepts such an answer only if `link` chains from that Cell
    /// (its source) and verifies against the lease history (T4code-9 follow-up: re-entry after a target kill).
    HolderVia {
        /// The epoch held (*k*).
        epoch: AuthorityEpoch,
        /// The inbound Offer (its target is this Cell, its epoch *k* − 1).
        link: SignedOffer,
    },
}

impl vn_types::Encode for AnswerKind {
    fn encode(&self, w: &mut vn_types::Writer) -> Result<(), vn_types::EncodeError> {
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
            AnswerKind::Offering { epoch, to, link } => {
                w.write_u8(3)?;
                epoch.encode(w)?;
                to.encode(w)?;
                link.encode(w)
            }
            AnswerKind::HolderVia { epoch, link } => {
                w.write_u8(4)?;
                epoch.encode(w)?;
                link.encode(w)
            }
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
                link: SignedOffer::decode(r)?,
            }),
            2 => Ok(AnswerKind::Unknown),
            3 => Ok(AnswerKind::Offering {
                epoch: AuthorityEpoch::decode(r)?,
                to: CellId::decode(r)?,
                link: SignedOffer::decode(r)?,
            }),
            4 => Ok(AnswerKind::HolderVia {
                epoch: AuthorityEpoch::decode(r)?,
                link: SignedOffer::decode(r)?,
            }),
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
    clause: "ADR-0003 §D7 Holder/Moved/Offering",
});

/// Entities named in one `CellFenced` (the fenced Cell's last committed batch): ≤65,536 `[INVENTED]`.
pub const CELL_FENCED_NAMED_MAX: usize = 65_536;

wire_struct! {
    /// `CellFenced{X, lease_epoch, named}`: broadcast by the cell manager; every worker returns its RTJ entries and
    /// live holdings naming X within 500 ms (C4, ADR-0003 §D7).
    ///
    /// `named` lists the entities of X's last committed batch (records, Offer copies, tombstones), so workers also
    /// report live holdings of entities that left X through a chain the RTJ no longer shows `[INVENTED field]`.
    pub struct CellFenced {
        /// The fenced Cell.
        pub cell: CellId,
        /// Its fenced lease epoch.
        pub lease_epoch: LeaseEpoch,
        /// Entities of its last committed batch.
        pub named: BoundedVec<EntityId, CELL_FENCED_NAMED_MAX>,
    }
}
bus_message!(CellFenced {
    ty: 0x100D,
    max: 16 + CELL_FENCED_NAMED_MAX * 8,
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

/// Live reports per RTJ return message: ≤4,096 `[INVENTED]`.
pub const RTJ_RETURN_MAX_ENTRIES: usize = 4096;

wire_struct! {
    /// A worker's RTJ entries and live holdings naming a fenced Cell, with Offer copies and lineage (C4). The
    /// cell manager verifies every signed Offer a report carries before it counts as evidence (A4).
    pub struct RtjReturn {
        /// The fenced Cell and its lease epoch.
        pub fenced: CellLeaseToken,
        /// The reports.
        pub reports: BoundedVec<LiveReport, RTJ_RETURN_MAX_ENTRIES>,
    }
}
bus_message!(RtjReturn v2 breaking {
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

wire_struct! {
    /// An Offer unanswered for 1 s: the source escalates to the cell manager (A4) and stays OFFERING.
    pub struct AuthorityEscalate {
        /// The unanswered Offer (its source MUST be the sender's leased Cell, checked by the bus).
        pub offer: SignedOffer,
    }
}
bus_message!(AuthorityEscalate {
    ty: 0x100F,
    max: 160,
    plane: Control,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_MANAGER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D7 timeouts: no answer in 1 s escalates to the cell manager (A4)",
});

/// Actions per sweep result: ≤4,096 `[INVENTED]`.
pub const SWEEP_RESULT_MAX_ACTIONS: usize = 4096;

wire_struct! {
    /// The A4 sweep's instructions for one Cell: Activate (with the cm-signed Resolve), Drop, ReleaseCopy. A
    /// replacement keeps its entities RECOVERING until its result arrives.
    pub struct SweepResult {
        /// The Cell the actions are for.
        pub cell: CellLeaseToken,
        /// The actions.
        pub actions: BoundedVec<SweepAction, SWEEP_RESULT_MAX_ACTIONS>,
    }
}
bus_message!(SweepResult {
    ty: 0x1010,
    max: 8 * 1024 * 1024,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "A4 sweep; ADR-0003 §D7 'the winner gets Resolve'; B11 only from cell-manager",
});

wire_struct! {
    /// An owner update the OFFERING source forwards to the target on the same ordered link, with the tick the
    /// source received it (validation runs on the original receive tick; ADR-0003 §D7 "later owner updates for e
    /// on the same ordered link").
    pub struct ForwardedOwner {
        /// The sending session (bound to `gateway`, T12; checked by the source).
        pub session: SessionId,
        /// Its player.
        pub player: PlayerId,
        /// The gateway the session is bound to.
        pub gateway: NodeId,
        /// The entity.
        pub entity: EntityId,
        /// The ownership epoch the client holds.
        pub ownership_epoch: OwnershipEpoch,
        /// The client's sequence number.
        pub owner_seq: u16,
        /// The reported state.
        pub kin: Kinematics,
        /// The source's receive tick.
        pub received: Tick,
    }
}
bus_message!(ForwardedOwner v2 breaking {
    ty: 0x1011,
    max: 128,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D7 owner updates forwarded on the ordered link",
    addressed: required,
});

wire_struct! {
    /// The target's committed checkpoint holds the entity: the source may release its Offer copy (C3).
    pub struct ArrivalCheckpointed {
        /// The entity.
        pub entity: EntityId,
        /// Its epoch in that checkpoint.
        pub epoch: AuthorityEpoch,
    }
}
bus_message!(ArrivalCheckpointed v2 breaking {
    ty: 0x1012,
    max: 16,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "C3 Offer copy kept until B's checkpoint has e",
    addressed: required,
});
