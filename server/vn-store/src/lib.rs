// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-store: the framework store (`store` role, core domain)
//!
//! Framework-internal state only (contracts §1 F5, §3.6 S1-S6; ADR-0008): never an owner database, no SQL, no
//! owner schema.
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`storage`] | re-export of `vn-storage`: engine trait, redb engine, record envelope, openraft adapters | ADR-0008 §D1, §D2 |
//! | [`checkpoint`] | checkpoint batches (C = 5 s), fence floors, write-time validation (C6) | contracts §3.5; ADR-0008 §D4 |
//! | [`partition`] | one-voter openraft groups per store partition, the checkpoint service API | ADR-0008 §D1, §D5 |
//! | [`backup`] | high-water marks and restore advancement: ids and epochs never go backwards (S6) | ADR-0008 §D6 |
//! | [`archive`] | `vnbak/1` archives: ustar stream, signed manifest, verified reader | ADR-0008 §D6; threat model T-45 |
//! | [`scrub`] | re-verification of every record tag (corruption detection) | ADR-0008 §D2 |
//! | [`security`] | `repl` security events for refused batches | threat model §9 |
//! | [`records`] | session, identity and lock records | ADR-0008 §D3, §D10 M1 |
//! | [`service`] | the bus endpoint: checkpoint write/recover/latest, map and grants it follows | ADR-0008 §D4; B4 |
//!
//! ## Safety rules
//!
//! Every byte this crate reads back from disk or receives from another process is untrusted: decoders are bounded
//! and never panic, records are tag-verified before decoding, and the I0 deny list applies (ADR-0001 rev 4 §4 I0).
//!
//! ## Backup and restore (ADR-0008 §D6)
//!
//! The integrator (`vn-mgmt` through `vn-server`) takes a backup as: [`Store::backup_cut`] (an exact cut of every
//! partition at the store's cluster tick) plus the cell manager's image ([`archive::CmPart`]), then
//! [`archive::write_archive`] with the world's [`archive::BackupSigningKey`]. `vn restore` reads it with
//! [`archive::read_archive`] (signature first, T-45), opens a fresh [`Store`] and calls
//! [`Store::restore_from_backup`], whose advanced marks the cell manager's and `auth`'s restores use.
//! TODO(M2): per-resource KV (`vn-kv`, P9), age encryption of archives and the `--secrets` member, scrub scheduling
//! and `vn admin store check|salvage` (ADR-0008 §D6, §D7, §D10).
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

pub mod archive;
pub mod backup;
pub mod checkpoint;
pub mod idem;
pub mod partition;
pub mod records;
pub mod scrub;
pub mod security;
pub mod service;
pub use vn_storage as storage;

pub use partition::{
    CheckpointAck, CheckpointError, PartitionImage, RestoreError, RestorePlan, RestoreReport,
    Store, StoreConfig, StoreCut, StoreError, StoreLeaderRouter, StoreOptions,
};
pub use service::{CertLinks, StoreService};
pub use storage::DataLayout;
