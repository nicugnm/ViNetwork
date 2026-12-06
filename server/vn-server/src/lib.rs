// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-server: the single binary
//!
//! One binary (contracts §3.2); roles are libraries; it re-executes itself for its children (ADR-0001 rev 4 §4 I5).
//!
//! | Module | What | Governing sections |
//! |---|---|---|
//! | [`config`] | the world directory, `world.toml`, profiles and overrides | contracts §3.2, §5.7 *Secrets*; ADR-0008 §D1 |
//! | [`world`] | the shared static map, worker quantisation, default avatar placement | ADR-0003 §D3 |
//! | [`roles`] | `cm`, `store`, `auth`, `cell-worker`, `mgmt` runners | contracts §3.1 |
//! | [`edge`] | the gateway over `vn-net` UDP, bridged to the bus (stream decoder, A3 verifier bridge) | ADR-0002 §D2.7, §D9 |
//! | [`dev`] | the dev profile in one process over the in-process bus (serialize always, B5) | contracts §3.2 |
//! | [`stats`] | tick-duration histograms (M1 gate: tick p99 < 15 ms) | contracts §5.18 |
//! | [`ring`] | crash rings: attribution of uncatchable faults, read by `cm` (Q5) | ADR-0001 rev 4 §4 I3 |
//! | [`supervisor`], [`child`], [`control`] | the production layout: death table, enrollment relay, TD4 gate | ADR-0001 rev 4 §4 I5 |
//! | [`fence`] | P4 fenced leases: the cell manager's lease authority host and the bus client of executors and receiving hosts | contracts §5.3 P4, §5.4 |
//! | [`front`], [`front_child`] | the HTTPS `/join` front (`vn-front`) over `auth`'s `JoinService` and the identity providers (one process, or the `front` child over an auth lane) | contracts §3.1, §5.20 J1, T4, T5 |
//! | [`lane`] | auth lanes: session ends and live reports (gateway → `auth`), connect-token keys, `front` → `auth` requests | ADR-0001 I5; W3secu-1 |
//! | [`hooks`] | the owner's J3/J4 login hooks (`connection.request`, `connection.waitlist`) bound to a service executor's scripts | contracts §5.20 J3, J4 |
//! | [`backup`] | `vn admin backup` (signed `vnbak/1` archives) and the offline `vn-server restore` | ADR-0008 §D6; ADR-0012 D4 |
//! | [`receipts`] | P6 gateway receipts: the edge's signer, `auth`'s signed receipt key set, the attestation root | contracts §5.3 P6 |
//! | [`seclog`] | the security-event log of every process (`vn-seclog`: per-child files, the audit chain, the world cap) | threat model §9 |
//! | [`resources`], [`scripts`], [`assets`] | resources in the live world: built bundles, sim executors, client bundles over HTTPS, hot reload | contracts §5.1, §5.6; ADR-0004 |
//!
//! Dependency rule (B2): only this crate depends on every role crate.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic,)
)]
#![warn(missing_docs)]

pub mod assets;
pub mod backup;
pub mod bus_lanes;
#[cfg(unix)]
#[allow(unsafe_code)]
pub mod child;
pub mod cli;
pub mod clock;
pub mod config;
#[cfg(unix)]
pub mod control;
pub mod dev;
pub mod edge;
pub mod egress_child;
pub mod fence;
pub mod front;
#[cfg(unix)]
pub mod front_child;
pub mod hook_lane;
pub mod hooks;
pub mod hostagent;
pub mod idem_lane;
pub mod lane;
pub mod list_heartbeat;
pub mod plan;
#[allow(unsafe_code)]
pub mod plugins;
pub mod receipts;
pub mod resources;
#[cfg(unix)]
pub mod ring;
pub mod roles;
#[allow(unsafe_code)]
pub mod sandbox;
pub mod scripts;
pub mod seclog;
pub mod stats;
pub mod summary;
pub mod supervisor;
pub mod world;
