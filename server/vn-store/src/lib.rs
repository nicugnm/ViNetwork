// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-store: the framework store (`store` role, core domain)
//!
//! Framework-internal state only (contracts §1 F5, §3.6 S1-S6; ADR-0008): never an owner database, no SQL, no
//! owner schema.
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`storage`] | engine trait, redb engine, record envelope, openraft adapters (future `core/vn-storage`) | ADR-0008 §D1, §D2 |
//! | [`checkpoint`] | checkpoint batches (C = 5 s), fence floors, write-time validation (C6) | contracts §3.5; ADR-0008 §D4 |
//! | [`partition`] | one-voter openraft groups per store partition, the checkpoint service API | ADR-0008 §D1, §D5 |
//! | [`backup`] | high-water marks and restore advancement: ids and epochs never go backwards (S6) | ADR-0008 §D6 |
//! | [`scrub`] | re-verification of every record tag (corruption detection) | ADR-0008 §D2 |
//! | [`security`] | `repl` security events for refused batches | threat model §9 |
//!
//! ## Safety rules
//!
//! Every byte this crate reads back from disk or receives from another process is untrusted: decoders are bounded
//! and never panic, records are tag-verified before decoding, and the I0 deny list applies (ADR-0001 rev 4 §4 I0).
//! TODO(M1): session, identity and lock records (ADR-0008 §D3, §D10 M1 row); the per-process group-commit log
//! writer with loom coverage (§D2, §D10).
//! TODO(M2): per-resource KV (`vn-kv`, P9), the tar/age `vnbak/1` archive and `vn backup`/`vn restore` wiring,
//! scrub scheduling and `vn admin store check|salvage` (ADR-0008 §D6, §D7, §D10).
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

pub mod backup;
pub mod checkpoint;
pub mod partition;
pub mod scrub;
pub mod security;
pub mod storage;

pub use partition::{CheckpointAck, CheckpointError, Store, StoreConfig, StoreError, StoreOptions};
pub use storage::DataLayout;
