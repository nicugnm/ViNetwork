// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-storage
//!
//! Storage layer of the framework store and the ConsensusLog (ADR-0008 §D1, §D2; contracts §3.6 S2, S4, S5).
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`engine`] | the `Engine` trait: tables, write batches, durability levels, fail-stop | ADR-0008 §D1, §D2 |
//! | [`redb_engine`] | redb `=5.0.0`, `ExclusiveWriter`, 2PC + quick-repair on durable commits | ADR-0008 §D1, K1-K5 |
//! | [`mem`] | in-memory engine with a durable/volatile split, for deterministic crash tests | ADR-0008 §D10 |
//! | [`faulty`] | fault-injecting redb `StorageBackend`: kill mid-write, torn 4 KiB pages, fsync failure | ADR-0008 §D10, K5 |
//! | [`envelope`] | record envelope with a keyed BLAKE3 tag, verified on every read | ADR-0008 §D2, K3, K11 |
//! | [`codec`] | bounded postcard framing for openraft types; `serde` through the `vn-types` codec | ADR-0008 §D2 |
//! | [`group_commit`] | the per-process log writer: one fsync per 2 ms / 4 MiB batch across every hosted group | ADR-0008 §D2, K9 |
//! | [`raft_log`] | openraft `RaftLogStorage` / `RaftLogReader` over an engine, many groups per log DB | ADR-0008 §D1, §D2, K9 |
//! | [`raft_sm`] | openraft `RaftStateMachine` over a deterministic in-memory core with durable snapshots | ADR-0008 §D2, §D5 |
//! | [`layout`] | the data directory layout (`data/raft/`, `data/store/`) | ADR-0008 §D1 |
//! | [`network`] | the M1 single-voter "network": every RPC is `Unreachable` | contracts §3.2 (one voter from M1) |
//!
//! # Location
//!
//! ADR-0008 §D1 hand-off 1: this crate is shared by `vn-store` and `vn-cell-manager` and sits in `core/` because
//! contracts §3.3 B2 forbids role-to-role dependencies. Both roles re-export it as `storage` so their public paths
//! (`vn_store::storage::…`, `vn_cell_manager::storage::…`) are unchanged.
//!
//! # Safety rules
//!
//! Every byte read back from disk is untrusted: decoders are bounded and never panic, records are tag-verified
//! before decoding, and the I0 deny list applies (ADR-0001 rev 4 §4 I0).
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

pub mod bus_network;
pub mod codec;
pub mod engine;
pub mod envelope;
pub mod error;
pub mod faulty;
pub mod group_commit;
pub mod layout;
pub mod mem;
pub mod network;
pub mod raft_log;
pub mod raft_sm;
pub mod redb_engine;

pub use bus_network::{BusRaftClient, BusRaftNetworkFactory, RaftBusDispatcher};
pub use engine::{Durability, Engine, EngineReleaseGuard, Order, Rows, Table, WriteBatch, WriteOp};
pub use envelope::{RecordKind, Scope, TagKey};
pub use error::StorageError;
pub use group_commit::{GroupCommitConfig, LogWriter, WriterStats};
pub use layout::DataLayout;
pub use mem::MemEngine;
pub use raft_log::LogStore;
pub use raft_sm::{DurablePolicy, SmStore, StateMachineCore};
pub use redb_engine::{EngineOptions, RedbEngine};
