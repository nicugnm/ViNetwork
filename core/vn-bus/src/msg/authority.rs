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
use vn_repl::{CommittedLink, InboundLink};
use vn_types::{Role, RoleSet};

pub use vn_repl::authority::{
    AuthorityChanged, AuthorityFetch, AuthorityRecord, AuthorityRecordBody, FetchId,
    OFFER_ATTACH_MAX, OFFER_LINKS_MAX, OFFER_TIMERS_MAX, OFFER_UNIT_MAX, OFFER_V_WINDOW_MAX, Offer,
    Resolve, ResolveBody, VSample,
};
pub use vn_repl::checkpoint::{Lineage, MAX_LINEAGE};
pub use vn_repl::recovery::{
    LiveReport, LiveState, ReportedKind, ReportedState, SWEEP_ACK_TO_MAX, SweepAction,
};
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

/// A Cell's answer to an `AuthorityQuery` (ADR-0003 §D7 forwarding chain; rev 4.2 §2.2 and §3.4, H6-4: every holder
/// answer carries the **proof** of its epoch, and a `Moved` answer is the full committed link). Schema 3, no reader
/// of the earlier versions (the interim version 2 carried bare holders and an optional Commit).
#[derive(Debug, Clone, PartialEq)]
pub enum AnswerKind {
    /// `Holder{e, k, proof}`: this Cell holds the entity at `epoch`, established by `proof` (`Fresh`, the committed
    /// link it arrived by, a Resolve; an ARRIVING Cell answers with its uncommitted Offer, which the cell manager counts
    /// only with that Offer's Commit). A bare holder claim no longer exists (H6-4).
    Holder {
        /// The epoch held (*k*).
        epoch: AuthorityEpoch,
        /// How this Cell got *k*.
        proof: InboundLink,
    },
    /// `Moved{link}`: the entity left by this committed link (epoch *k* + 1 at `link.header.target`). An honest source
    /// answers `Moved` only with the Commit it signed (the cell manager relays it to an ARRIVING target, §3.9 item 3).
    Moved {
        /// The source's committed link.
        link: CommittedLink,
    },
    /// This Cell has no record.
    Unknown,
    /// `Offering{e, k, offer, proof}`: this Cell still holds the entity at `epoch` (*k*) but has offered it with
    /// `offer` and holds no Accept yet. The cell manager also asks the target and prefers a proven `Holder` at *k* + 1
    /// there; otherwise this Cell is the holder at *k* (T4code-9).
    Offering {
        /// The epoch still held here (*k*).
        epoch: AuthorityEpoch,
        /// This Cell's signed Offer.
        offer: SignedOffer,
        /// How this Cell got *k*.
        proof: InboundLink,
    },
}

impl AnswerKind {
    /// The epoch a `Moved` answer hands on (*k* + 1), if representable.
    pub fn moved_epoch(link: &CommittedLink) -> Option<AuthorityEpoch> {
        link.header.epoch.pair_successor().ok()
    }
}

impl vn_types::Encode for AnswerKind {
    fn encode(&self, w: &mut vn_types::Writer) -> Result<(), vn_types::EncodeError> {
        match self {
            AnswerKind::Holder { epoch, proof } => {
                w.write_u8(0)?;
                epoch.encode(w)?;
                proof.encode(w)
            }
            AnswerKind::Moved { link } => {
                w.write_u8(1)?;
                link.encode(w)
            }
            AnswerKind::Unknown => w.write_u8(2),
            AnswerKind::Offering {
                epoch,
                offer,
                proof,
            } => {
                w.write_u8(3)?;
                epoch.encode(w)?;
                offer.encode(w)?;
                proof.encode(w)
            }
        }
    }
}
impl<'de> vn_types::Decode<'de> for AnswerKind {
    fn decode(r: &mut vn_types::Reader<'de>) -> Result<Self, vn_types::DecodeError> {
        match r.read_u8()? {
            0 => Ok(AnswerKind::Holder {
                epoch: AuthorityEpoch::decode(r)?,
                proof: InboundLink::decode(r)?,
            }),
            1 => Ok(AnswerKind::Moved {
                link: CommittedLink::decode(r)?,
            }),
            2 => Ok(AnswerKind::Unknown),
            3 => Ok(AnswerKind::Offering {
                epoch: AuthorityEpoch::decode(r)?,
                offer: SignedOffer::decode(r)?,
                proof: InboundLink::decode(r)?,
            }),
            // 4 (`HolderVia`) was folded into `Holder` (rev 4.2 §2.2).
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
bus_message!(AuthorityAnswer v3 breaking {
    ty: 0x100C,
    max: 512,
    plane: Control,
    kind: response,
    from: CELL_WORKER,
    to: CELL_MANAGER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0003 §D7 Holder/Moved/Offering; rev 4.2 §3.4 H6-4 proofs in walk answers",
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

/// Which end of a transfer escalates (N-A4 `side u8`: 0 Source, 1 Target).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EscalateSide {
    /// The OFFERING source: no answer for 1 s.
    Source,
    /// The ARRIVING target: no Commit for 1 s (ADR-0003 rev 4.2 §3.2 item 5).
    Target,
}

impl vn_types::Encode for EscalateSide {
    fn encode(&self, w: &mut vn_types::Writer) -> Result<(), vn_types::EncodeError> {
        w.write_u8(match self {
            EscalateSide::Source => 0,
            EscalateSide::Target => 1,
        })
    }
}
impl<'de> vn_types::Decode<'de> for EscalateSide {
    fn decode(r: &mut vn_types::Reader<'de>) -> Result<Self, vn_types::DecodeError> {
        match r.read_u8()? {
            0 => Ok(EscalateSide::Source),
            1 => Ok(EscalateSide::Target),
            _ => Err(vn_types::DecodeError::InvalidValue {
                what: "EscalateSide",
            }),
        }
    }
}

wire_struct! {
    /// An Offer unanswered for 1 s: its source (OFFERING, no answer) or its target (ARRIVING, no Commit) escalates
    /// to the cell manager (A4; ADR-0003 rev 4.2 §3.2 item 5), which relays (§3.9 item 3, `AuthorityRelay`).
    pub struct AuthorityEscalate {
        /// The Offer (its source, or for `side = Target` its target, MUST be the sender's leased Cell; the bus checks).
        pub offer: SignedOffer,
        /// Which end escalates.
        pub side: EscalateSide,
    }
}
bus_message!(AuthorityEscalate v2 breaking {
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
    /// The A4 sweep's instructions for one Cell: Activate (with the cm-signed Resolve), Drop, ReleaseCopy, Discard,
    /// each compare-and-set on its `was`. A replacement keeps its entities RECOVERING until its result arrives. The
    /// cell manager re-sends a result until its `SweepAck` echoes `seq` (rev 4.3 §9.5, N1-5).
    pub struct SweepResult {
        /// The Cell the actions are for.
        pub cell: CellLeaseToken,
        /// Sequence number per (cell, lease_epoch).
        pub seq: u32,
        /// The actions.
        pub actions: BoundedVec<SweepAction, SWEEP_RESULT_MAX_ACTIONS>,
    }
}
bus_message!(SweepResult v2 breaking {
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
    /// The acknowledgement of a `SweepResult` (rev 4.3 §9.5, N1-5): echoes `seq`; `nacks` are fresh reports for the
    /// actions the Cell did not apply because its state differed from their `was` (the cm decides those again).
    pub struct SweepAck {
        /// The Cell (and lease) the result was for: the sender's leased Cell (the bus checks).
        pub cell: CellLeaseToken,
        /// The result's sequence number.
        pub seq: u32,
        /// Reports for the actions not applied.
        pub nacks: BoundedVec<LiveReport, RTJ_RETURN_MAX_ENTRIES>,
    }
}
bus_message!(SweepAck {
    ty: 0x1015,
    max: 8 * 1024 * 1024,
    plane: Control,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_MANAGER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "A4 sweep results always end (ADR-0003 rev 4.3 §9.5, N1-5)",
});

/// The cell manager's relay answer (N-A6 "Relay"; ADR-0003 rev 4.2 §3.9 item 3, rev 4.3 §9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayVerdict {
    /// To the source: the target holds an arrival of that attempt (as `Have`).
    Have,
    /// To the source: the target does not know that attempt (as `Refused`, whatever the Offer's age).
    Refused,
    /// To the target: the source's Commit of that attempt.
    Commit {
        /// The Commit signature.
        commit: Signature,
    },
    /// To the target: the source never committed that attempt.
    Discard,
}

impl vn_types::Encode for RelayVerdict {
    fn encode(&self, w: &mut vn_types::Writer) -> Result<(), vn_types::EncodeError> {
        match self {
            RelayVerdict::Have => w.write_u8(0),
            RelayVerdict::Refused => w.write_u8(1),
            RelayVerdict::Commit { commit } => {
                w.write_u8(2)?;
                commit.encode(w)
            }
            RelayVerdict::Discard => w.write_u8(3),
        }
    }
}
impl<'de> vn_types::Decode<'de> for RelayVerdict {
    fn decode(r: &mut vn_types::Reader<'de>) -> Result<Self, vn_types::DecodeError> {
        match r.read_u8()? {
            0 => Ok(RelayVerdict::Have),
            1 => Ok(RelayVerdict::Refused),
            2 => Ok(RelayVerdict::Commit {
                commit: Signature::decode(r)?,
            }),
            3 => Ok(RelayVerdict::Discard),
            _ => Err(vn_types::DecodeError::InvalidValue {
                what: "RelayVerdict",
            }),
        }
    }
}

wire_struct! {
    /// The cell manager's relay of an escalated transfer to one end (N-A6 "Relay"): what the other end signed or
    /// stated about exactly `(entity, epoch, attempt)`. The Cell acts only if it is still OFFERING (source) or
    /// ARRIVING (target) that attempt.
    pub struct AuthorityRelay {
        /// The receiving Cell and lease.
        pub cell: CellLeaseToken,
        /// The entity.
        pub entity: EntityId,
        /// The Offer's *k*.
        pub epoch: AuthorityEpoch,
        /// The Offer's attempt.
        pub attempt: u32,
        /// The verdict.
        pub verdict: RelayVerdict,
    }
}
bus_message!(AuthorityRelay {
    ty: 0x1016,
    max: 96,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 rev 4.2 §3.9 item 3 relay; B11 only from cell-manager",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{sample_signed_offer, sample_token};
    use vn_types::Versioned;
    use vn_types::codec::{decode_versioned, encode_versioned};

    /// ADR-0003 rev 4.2 §3.4 (H6-4): every `AuthorityAnswer` form round-trips at schema 3 within its cap; the interim
    /// schema 2 (bare holders, `HolderVia`) and the old tag 4 are refused, never misread.
    #[test]
    fn every_answer_form_round_trips_and_older_schemas_are_refused() {
        let token = sample_token(1, 2);
        let offer = sample_signed_offer(42, token, CellId::new(2));
        let link = CommittedLink {
            header: offer.header,
            signer: offer.signer,
            commit: offer.signature,
        };
        let forms = [
            AnswerKind::Holder {
                epoch: AuthorityEpoch::new(5),
                proof: InboundLink::Committed(link),
            },
            AnswerKind::Holder {
                epoch: AuthorityEpoch::new(5),
                proof: InboundLink::Offer(offer),
            },
            AnswerKind::Moved { link },
            AnswerKind::Unknown,
            AnswerKind::Offering {
                epoch: AuthorityEpoch::new(4),
                offer,
                proof: InboundLink::Offer(offer),
            },
        ];
        for answer in forms {
            let a = AuthorityAnswer {
                entity: offer.header.entity,
                answer,
            };
            let b = encode_versioned(&a).unwrap();
            assert!(b.len() <= AuthorityAnswer::MAX_ENCODED_LEN);
            assert_eq!(
                decode_versioned::<AuthorityAnswer>(AuthorityAnswer::VERSION, &b).unwrap(),
                a
            );
            for old in [1, 2] {
                assert!(
                    decode_versioned::<AuthorityAnswer>(vn_types::SchemaVersion::new(old), &b)
                        .is_err()
                );
            }
        }
        assert_eq!(AuthorityAnswer::VERSION.get(), 3);
        // Tag 4 (`HolderVia`) does not decode any more.
        let mut b = encode_versioned(&AuthorityAnswer {
            entity: offer.header.entity,
            answer: AnswerKind::Unknown,
        })
        .unwrap();
        if let Some(last) = b.last_mut() {
            *last = 4;
        }
        assert!(decode_versioned::<AuthorityAnswer>(AuthorityAnswer::VERSION, &b).is_err());
    }
}
