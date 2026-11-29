// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-mockworld: the synthetic world every test, bot and the mock adapter run on
//!
//! - [`map`]: the synthetic map `data/mockworld/regions.toml` (contracts rev 3 R5, G7; ADR-0003 rev 4 §D1): three
//!   synthetic counties, fourteen Regions (eight district-sized Regions in a dense metro island), six layer groups
//!   including the multi-Region `metro` group whose edges sit on water, bridge and tunnel chokepoints; roads, air and
//!   pedestrian corridors, spawn points and a venue. No GTA or Leonida data.
//! - [`validate`]: the CI validator rules (R1, G4, G7, V9, R3, "no four Regions meet on land", seam angles).
//! - [`kinematics`] + [`scenario`]: deterministic, seeded kinematics for peds, vehicles and aircraft with the
//!   ADR-0003 speed classes, and the scenarios walk, drive (70 m/s), fly (250 m/s), crowd and mixed.
//! - [`trace`]: scenario coverage (Region changes, internal borders vs group edges).
//! - [`rng`]: the portable generator behind the determinism guarantee.
//!
//! ## Determinism
//!
//! `MockWorld::new(map, scenario, n, seed)` followed by `k` steps always yields the same bits on any IEEE 754
//! platform: the generator is fixed (no `rand`), the simulation uses only `+ - * /` and `sqrt` (no libm
//! transcendental functions) and iteration order is fixed. Tests pin this (`tests/determinism.rs`).
//!
//! ## Facts
//!
//! Every number here is an [INVENTED] mock value or a contracts/ADR budget; none is a GTA VI fact. The real
//! movement model, map and interiors are [UNKNOWN] and belong behind the Game Adapter (AGENTS.md rule 2-3).
//!
//! ## Relation to `vn-spatial`
//!
//! Region polygons for the *server* (Cell bounds, partition) are `vn-spatial`'s job. Its public API was empty in
//! wave 1, so this crate carries its own minimal geometry ([`geom`]); a later wave can convert [`map::MockMap`]
//! into `vn-spatial` types.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![warn(missing_docs)]

pub mod geom;
pub mod kinematics;
pub mod map;
pub mod rng;
pub mod scenario;
pub mod trace;
pub mod validate;

pub use geom::{P2, V3};
pub use kinematics::{Agent, AgentKind, DT, Pose, SpeedClass, TICKS_PER_SECOND};
pub use map::{BUILTIN_MAP_TOML, MapError, MockMap};
pub use rng::Rng;
pub use scenario::{MAX_AGENTS, MockWorld, Scenario, ScenarioError};
pub use trace::{CrossingTracker, Crossings};
pub use validate::{ValidateOptions, ValidationReport, validate};
