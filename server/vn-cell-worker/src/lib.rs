// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-cell-worker: the `cell-worker` role
//!
//! Authority for leased Cells (contracts §3.1, trust domain `script`): a 30 Hz tick hosting one or more Cells,
//! owner-update validation, the A3 handoff machine, the recent-transfer journal, checkpoints every C = 5 s, ghosts at
//! borders, attributed quarantine and EntityId block consumption.
//!
//! | Module | Contents | Governing sections |
//! |---|---|---|
//! | [`worker`] | [`CellWorker`]: inbox, per-Cell `catch_unwind`, leases, C4 reports, heartbeats, self-fence | ADR-0001 §4 I1; ADR-0003 §D3, §D13; contracts §5.4 |
//! | [`cell`] | one Cell: entities, Offer/Accept/Have/Refused/Query, ghosts, stream, checkpoints, sweep | contracts A1-A4, C1-C6; ADR-0003 §D7 |
//! | [`rtj`] | recent-transfer journal and forwarding entries | contracts C3-C4 |
//! | [`quarantine`] | attribution slot and Q1-Q4 | contracts §5.14; ADR-0001 §4 I2 |
//! | [`ids`] | EntityId block pool | contracts §2.5; ADR-0003 §D3 |
//! | [`ctx`] | cluster view (map, leases, grants, keys) as the A3/C6 context | contracts A3, C6 |
//! | [`meta`] | entity metadata on the Cell stream (archetype, owner, epochs, controller) | ADR-0002 §D9; contracts A2 |
//! | [`msg`] | sans-IO envelopes and messages | ADR-0002 §D9; ADR-0003 §D7; ADR-0008 §D4 |
//! | [`driver`] | real-time 30 Hz driver | ADR-0002 §D7 |
//! | [`bus_binding`] | the cluster seam: envelopes on the real `vn-bus`, certificate-key ring, async 30 Hz loop | contracts §3.3; ADR-0002 §D9 |
//! | `testkit` (feature) | in-memory bus, store and cell-manager fakes; cluster simulator | contracts C5 (chaos) |
//!
//! **Dependencies (B2):** only `core/*` crates and `vn-bus`. The store and the cell manager are reached through
//! messages ([`msg::Message::CheckpointWrite`], …) that [`bus_binding`] carries on the real bus, never by linking
//! their role crates.
//!
//! M1 scope: static Cells, base Space only, no scripts. Later work is marked `TODO(M2)` / `TODO(M3)` / `TODO(M4)`.
//!
//! ## Interpretations (flagged for review; the contracts leave these open)
//!
//! - **Movement failures** are rejected and logged per update, but counted on the failure ladder, and answered with
//!   a Correction, at most once per 500 ms correction round trip `[INVENTED]`. Otherwise one glitch becomes five
//!   failures, and repeated snap-backs poison the server's velocity estimate.
//! - A **Correction** carries the last accepted position and the **server-derived** velocity (V8: v_d is the
//!   server's truth), so a well-behaved client re-converges instead of locking out. It names the ownership epoch and
//!   the last applied `owner_seq`, and reaches the client through the session's gateway (bus `Correction`).
//! - Movement Δt comes from the owner's **send clock** (`owner_seq` at the client's rate, bounded by server time:
//!   `vn_repl::movement::SendClock`), never from the server receive tick, so a late tick or a burst delivered after
//!   a stall is not charged to the client (T4code-10, T4secu-2). A target continues the source's clock at handoff.
//! - **Revocation is temporary** `[INVENTED]` reading of "revoke": ownership the ladder revoked is held server-side
//!   for [`cell::REGRANT_AFTER`] (2 s), then re-granted to the same session at the next ownership epoch with a
//!   Correction; a kicked session or a quarantined entity is not re-granted.
//! - A **planned migration** (`CellLeaseRevoke{Migration|Drain}`, the cell manager's rebalancing) drains the Cell: no
//!   owner updates, Offers or handoffs, a final checkpoint, then the lease is released and the Cell is re-granted
//!   elsewhere, which restores it from that checkpoint through the A4 sweep.
//! - **C4 reports** include incoming RTJ entries naming the fenced Cell (`LiveState::Passed`) and RTJ entries of
//!   entities named by its last batch; `CellFenced` carries that `named` list `[INVENTED field]`.
//! - A target acknowledges an arrival (`ArrivalCheckpointed`) when its committed batch holds the entity as a record
//!   **or** as its own Offer copy (the entity passed through between checkpoints).
//! - Ghosts are sent every tick to every Cell within the ghost lead G; the rate is a tuning point (`TODO(N0)`).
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

pub mod bus_binding;
pub mod cell;
pub mod config;
pub mod ctx;
pub mod driver;
pub mod events;
pub mod hook;
pub mod ids;
pub mod meta;
pub mod msg;
pub mod quarantine;
pub mod rtj;
pub mod worker;

#[cfg(feature = "testkit")]
pub mod testkit;

pub use bus_binding::{
    BindingConfig, BindingStats, CertKeyRing, ClientScriptEvent, MAX_CLIENT_EVENTS,
    PlayerDirectory, SessionTable, WorkerBinding,
};
pub use cell::{Arriving, Cell, CellPhase, EntityState, Ghost, Hosted, Offering, TransferCounters};
pub use config::WorkerConfig;
pub use ctx::{ClusterView, KeyRing};
pub use events::SecurityEvent;
pub use hook::{NoHook, SimHook};
pub use msg::{
    Endpoint, Envelope, EscalateSide, GrantMode, LeaseGrant, Message, OwnerUpdate, RelayVerdict,
    SweepAction,
};
pub use quarantine::{AttributionSlot, FaultContext, QuarantineAction, QuarantineBook};
pub use worker::{Backpressure, CellWorker, SpawnError};
