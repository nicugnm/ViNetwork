// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-spatial: the spatial model of one world
//!
//! Everything here is built **from data** (contracts R5: the repo ships only `data/mockworld`); no GTA VI geography,
//! unit or engine fact is encoded. Positions are metres in the world frame the data uses.
//!
//! | Module | Contents | Governing sections |
//! |---|---|---|
//! | [`geom`] | points, boxes, validated simple polygons, half-open containment | contracts R1 |
//! | [`world`] | Regions (polygon + County label), layer groups, validation, point → Region | contracts §2.1 R1-R5, G1-G7; ADR-0003 §D1 |
//! | [`partition`] | static k-d Cells, partition key, partition map with leases and the layer table, point → Cell | contracts R2, §2.5; ADR-0003 §D1, §D3, §D4 |
//! | [`ghost`] | hysteresis H, ghost lead G, ghost targets, handoff target | ADR-0003 §D6; contracts A3 |
//! | [`interest`] | candidate grid, interest shape, tiers T0-T3, K cap, collision envelope, hysteresis | ADR-0003 §D9 |
//!
//! M1 scope: static Cells and layer groups with the **base Space only** (contracts §6). Layer Spaces, attachments
//! and dynamic split/merge are M4 (`TODO(M4)` markers in [`partition`] and [`interest`]).
//!
//! The crate is `unsafe`-free and panic-free on hostile input (ADR-0001 §4 I0): positions from the network are
//! checked for finiteness, map data is validated once in [`world::WorldMap::build`].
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

pub mod geom;
pub mod ghost;
pub mod interest;
pub mod partition;
pub mod world;

pub use geom::{Aabb, GeomError, Polygon, Vec2};
pub use ghost::{GhostPolicy, ghost_targets, handoff_target};
pub use interest::{
    Candidate, EntityGrid, InterestDiff, InterestPolicy, InterestSet, Member, Tier, Viewer,
};
pub use partition::{
    CellEntry, CellLease, CellPath, LayerEntry, LayerState, PartitionError, PartitionIds,
    PartitionKey, PartitionMap, SequentialIds,
};
pub use world::{
    CellSeedData, LayerGroup, LayerGroupData, MapError, Region, RegionData, WorldData, WorldMap,
};
