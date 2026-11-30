// SPDX-License-Identifier: MIT OR Apache-2.0
//! Script traffic between the client core and the server: the resource list and script net events.
//!
//! The codec lives in [`vn_runtime_core::wire`] so the server (gateway and executors) and the client speak exactly one
//! wire; this module re-exports it under its original path (tests, the fuzz targets, `vn-mock-client`).

pub use vn_runtime_core::wire::*;
