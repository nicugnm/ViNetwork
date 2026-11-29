// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-kv: the per-resource key-value store (`store` role, core domain)
//!
//! A minimal, generic primitive (contracts §1 F3, §5.3 P9; ADR-0008 §D7), like a resource KVP store: owners may
//! ignore or disable it, and it is **not a ledger** (F6: it rolls back with a restore).
//!
//! | Module | What | Governing text |
//! |---|---|---|
//! | [`limits`] | key/value sizes, quotas, rates, page caps, pending cap, dedupe horizon | P9; ADR-0008 §D7 |
//! | [`layout`] | prefix-free namespace layout, envelope domains, partition of a namespace | ADR-0008 §D1, §D2, §D7 |
//! | [`core`] | deterministic apply: dedupe, fence floors, CAS, quotas; envelope-verified reads and lists | P3, P4, P9 |
//! | [`fair`] | group-commit scheduler: priority lanes, then KV by deficit round robin (≤50 %) | ADR-0008 §D7 Fairness |
//! | [`service`] | admission, owner switch, access control, committer thread, admin ops | P9; §D7; TD5 |
//! | [`grant`] | `kv:<resource>/<prefix>:r\|rw` grants | P9; ADR-0004 §h |
//! | [`dedupe`] | CallId dedupe with watermark (`Expired`) | P3; §D7 Dedupe |
//! | [`proto`] | bounded wire schemas of KV requests and responses | B1; §5.14; FZ-14 |
//! | [`jsonl`] | `vn admin kv export\|import` format | §D7 Owner switch |
//!
//! ## Backing store and the current deviation
//!
//! KV runs on the storage engine API of the framework store (`vn_storage::Engine`, re-exported by `vn-store` as
//! `vn_store::storage`): every value is a keyed-BLAKE3 record envelope verified on every read, and every batch is
//! one `Durability::Immediate` commit (2PC + quick-repair on redb) before any caller is answered. ADR-0008 §D5/§D7
//! put KV commands into the store partitions' openraft logs (one voter in a cluster of one). That needs a KV
//! command in `vn-store`'s partition state machine, which this crate may not edit; until then KV commits directly
//! to its engine (single voter semantics, same durability). A key's version is a strictly increasing per-world
//! counter, the stand-in for "its commit log index". TODO(M2/M3): route [`core::KvCore::apply`] through the
//! partition Raft groups once `vn-store` exposes a command hook.
//!
//! ## Safety rules
//!
//! KV contents and requests come from third-party resource code: decoders are bounded and never panic (the
//! ADR-0001 rev 4 §4 I0 deny list below), every queue is bounded, and every refusal is immediate.
#![forbid(unsafe_code)]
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

pub mod clock;
pub mod core;
pub mod dedupe;
pub mod error;
pub mod fair;
pub mod grant;
pub mod jsonl;
pub mod layout;
pub mod limits;
pub mod proto;
pub mod rate;
pub mod service;

pub use crate::clock::{Clock, ManualClock, SystemClock};
pub use crate::core::{Entry, IfVersion, KvCore, KvReader, KvWrite, Page, Usage, WriteRequest};
pub use crate::dedupe::Outcome;
pub use crate::error::{KvError, Quota};
pub use crate::fair::Lane;
pub use crate::grant::{KvGrant, KvGrants, Mode};
pub use crate::limits::KvLimits;
pub use crate::proto::{KvOp, KvReply, KvRequest, KvResponse};
pub use crate::service::{FenceAdmission, KvPrincipal, KvService, KvSwitch, NoLeaseAuthority};
