// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-repl: replication and authority core
//!
//! Shared by cell workers, gateways, the client core and the simulator. Pure logic, no I/O, no clocks: every
//! function takes the current [`vn_types::Tick`].
//!
//! | Module | Contents | Governing sections |
//! |---|---|---|
//! | [`bits`] | bounded bit packing | ADR-0002 §D5 |
//! | [`schema`] | component schemas, quantization, the kinematic component | ADR-0003 §D9, §D12 |
//! | [`record`] | per-entity records | ADR-0003 §D7 `state@n`; ADR-0008 §D4 |
//! | [`delta`] | kinematic deltas vs acked baselines, snapshot record header | ADR-0002 §D5; ADR-0003 §D12 |
//! | [`stream`] | per-(cell, tick) deltas, keyframes, RESYNC | ADR-0002 §D9; contracts B3 |
//! | [`priority`] | the priority accumulator | ADR-0003 §D9 |
//! | [`kinematics`] | server-derived velocity (EMA) | contracts V8; ADR-0003 §D8 |
//! | [`movement`] | movement validation, path budget, failure ladder | ADR-0003 §D8; threat model §6 |
//! | [`authority`] | A3 messages, Offer digests, the third-party +1/gap rule, Resolve, records | contracts A3/A4; ADR-0002 §D9 |
//! | [`checkpoint`] | checkpoint batches and C6 write-time validation | contracts C1-C6; ADR-0008 §D4 |
//! | [`recovery`] | reference sweep (one winner per entity from pair evidence), sweep actions | contracts A4, C4-C6; ADR-0003 §D7 |
//! | [`wire`] | versioned schemas (type ids) of the bodies `vn-bus` carries unchanged | contracts B1; ADR-0002 §D9 |
//! | [`walk`] | the cell manager's chain-walk rules: proofs in walk answers, refutation by the fetch's claim | contracts A3 gap rule; ADR-0003 §D7 rev 4.2 §3.4-§3.5 |
//!
//! Wire type ids for these messages belong to `vn-proto`'s registry; this crate provides the bounded bodies
//! (`Encode`/`Decode` with validating, panic-free decoders, ADR-0001 §4 I0).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]
#![warn(missing_docs)]

pub mod authority;
pub mod bits;
pub mod checkpoint;
pub mod delta;
pub mod equivocation;
pub mod kinematics;
pub mod movement;
pub mod priority;
pub mod record;
pub mod recovery;
pub mod schema;
pub mod settle;
pub mod stream;
pub mod walk;
pub mod wire;

pub use authority::{
    AuthorityChanged, AuthorityClaim, AuthorityContext, AuthorityFetch, AuthorityLink,
    AuthorityRecord, AuthorityRecordBody, AuthorityView, CommittedLink, DecisionId, Digest32,
    FetchId, OFFER_COMMIT_DOMAIN, Offer, OfferHeader, OfferRefusal, OfferSigner, Outcome,
    ReplEvent, ReplEventKind, Resolve, ResolveBody, Signature64, SignedOffer, VSample, Verdict,
    VerifiedRecord, ViewConfig, is_dead, link_alive, same_continuity, serves,
};
pub use checkpoint::{
    BatchContext, BatchError, BatchRules, CheckpointBatch, CheckpointEntity, InboundLink, Lineage,
    MAX_SKIPPED, OfferCopy, Tombstone, dead_proofs, strip_skipped, validate_batch,
};
pub use equivocation::{Artefact, Equivocation, EquivocationIndex, ProofKind};
pub use kinematics::{DerivedParams, DerivedVelocity};
pub use movement::{FailureLadder, LadderAction, MoveRule, MovementLimits, MovementValidator};
pub use priority::{PriorityAccumulator, PriorityFactors, tier_weight};
pub use record::{ComponentValue, EntityRecord};
pub use recovery::{
    LiveReport, LiveState, ReportedKind, ReportedState, SWEEP_REDECIDE_MAX, SweepAction,
    SweepDecision, SweepRun, SweepStep, Winner, sweep, sweep_with,
};
pub use schema::{KinematicQuant, Kinematics, QuantKin};
pub use settle::{KeptLease, Unsettled, UnsettledEntry, batch_settles, naming};
pub use stream::{
    CellDelta, EntityUpdate, Keyframe, KeyframeEntry, Outgoing, StreamMirror, StreamOutbox,
};
pub use walk::{ProofCheck, check_proof, commit_completes, commit_refutes, resolve_refutes};
