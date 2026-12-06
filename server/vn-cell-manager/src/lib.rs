// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-cell-manager: the cell manager (`cell-manager` role, core domain)
//!
//! The single authority for cell, partition and fenced leases, node sessions, EntityId block grants, the partition
//! map and `Resolve` decisions (contracts §3.1, §3.4 A4/A5, §5.4; ADR-0003 §D3, §D7), on an openraft ConsensusLog
//! with **one voter from M1** (contracts §3.2; growth by `add_learner` then `change_membership`, exercised in M3).
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`state`] | the ConsensusLog state machine: leases, nodes, id blocks, decisions, partition map | ADR-0003 §D3; §5.4 |
//! | [`session`] | node sessions and heartbeats (in memory, never logged), clocks | §5.4; ADR-0003 §D3 |
//! | [`partition_map`] | the published partition map | ADR-0003 §D3 |
//! | [`resolve`] | signed `Resolve` / `AuthorityRecord`, the A3 acceptance tuple, A4 arbitration | §3.4 A3/A4 |
//! | [`cold_start`] | cold-start recovery from the lease table and validated batches; never highest epoch | C6; ADR-0008 §D4 |
//! | [`manager`] | the runtime: one-voter openraft group and the cell-manager API | §3.2; ADR-0003 §D3, §D13 |
//! | [`bus`] | the bus endpoint: lease/assignment views, heartbeats, id blocks, map publication, the A4 sweep, the A3 fetch chain walk | B4, B11, A3-A5, C4; ADR-0003 §D7 |
//! | [`fence`] | the hosted P4 fenced-lease authority: partitions, ConsensusLog journal, bus requests | §5.3 P4, §5.4 |
//! | [`surrender`] | lease surrenders owed to the log: recorded, applied once per Cell, retried until taken (W6code-2) | ADR-0001 I1; ADR-0003 §D3 |
//! | [`clocks`] | per-node tick offset (warn at 5 ms) and drift refusal (>1,000 ppm) | B8 |
//! | [`storage`] | re-export of `vn-storage`, the storage layer shared with `vn-store` | ADR-0008 §D1 |
//!
//! ## Safety rules
//!
//! Heartbeats, lease requests, checkpoint candidates and replayed log entries are inter-process data: bounded,
//! validated, never a panic (ADR-0001 rev 4 §4 I0 deny list below). "Highest epoch wins" is never a rule (A3).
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

// The shared storage layer (ADR-0008 §D1 hand-off 1: `core/vn-storage`, no Cargo edge between the two roles, B2).
pub use vn_storage as storage;

pub mod autosplit;
pub mod bus;
pub mod clocks;
pub mod cluster;
pub mod cold_start;
pub mod fence;
pub mod layers;
pub mod manager;
pub mod partition_map;
pub mod resolve;
pub mod security;
pub mod session;
pub mod state;
pub mod surrender;

pub use autosplit::{AutoSplitController, CellLoadSample, CellTopologyAction, SplitMergePolicy};
pub use bus::{Assignments, CmBus, CmBusConfig, CmLeaseView, LiveTopologyEvent};
pub use cluster::{
    ClusterError, ClusterNodeRecord, HostRecord, HostRegistry, MAX_CHILDREN_PER_HOST,
    SILENT_HOST_THRESHOLD,
};
pub use layers::{
    LayerLock, LayerManager, LayerState, LayerTransition, LayeringPolicy, MomentClass,
    PlacementDecision, PlacementReason, PlacementRequest,
};
pub use manager::{
    CellManager, CellManagerOptions, CmConfig, CmError, CmImage, CmRestoreReport, HeartbeatAck,
};
pub use partition_map::PartitionMap;
pub use resolve::{ResolveVerifier, SignedResolve};
pub use session::{Clock, ManualClock, SystemClock};
pub use state::{CellDef, CellKey, CmCommand, CmMarks, CmResponse, ConsensusState, Floors};
