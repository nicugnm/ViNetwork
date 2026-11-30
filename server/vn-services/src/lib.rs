// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-services: the keyed-service host (role `services`, trust domain `script`)
//!
//! Governing documents: contracts rev 3 §3.1 (role table), §5.2 (resource service call: at-least-once, one
//! CallId, 20 s deadline, one turn per key, dedupe), §5.3 P3/P6, §5.4 (lease authority, node sessions, keyed
//! services: P partitions, stable hash(key) mod P, one non-reentrant activation per key on the partition holder,
//! routed by the replicated partition map, methods declare allowed callers), B7, B11; ADR-0001 rev 4 §4 I1.
//!
//! | Module | What |
//! |---|---|
//! | [`partition`] | service names, `partition_of`, the replicated partition map, routing |
//! | [`lease`] | partition leases from the cell manager, node-session self-fence |
//! | [`fence`] | the fenced-lease authority (P4) on the keyed-service partition machinery |
//! | [`fence_host`] | `vn:leases` for executors, the authority client and the host traits the server implements |
//! | [`call`] | CallId (UUIDv7), caller context, calls, errors |
//! | [`registry`] | service specs, factories, activations |
//! | [`script`] | service-scope scripts: resource service sides in a service executor, keyed and singleton placement, P6 and P4 before invoking |
//! | [`host`] | the host: activations, mailboxes, dedupe, deadlines, containment |
//! | [`builtin`] | the built-in test service `vn.test/echo` |
//!
//! **Scope (D11):** a platform host only. No gameplay services (economy, items, chat, presence) exist or will be
//! added here; owners build those on top (contracts F2). Resource service sides run as Luau or TypeScript-compiled
//! scripts in a service executor ([`script`]), with P6 receipts and P4 fence admission checked before invoking; the
//! fenced-lease authority itself is [`fence`]. TODO(M2): IDL validators for service arguments (vn build does not ship
//! the services' WIT yet), durable ≥24 h dedupe (P3) via the store. TODO(M3): plugin services (P8) via
//! `vn-plugin-host`.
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

pub mod builtin;
pub mod call;
pub mod fence;
pub mod fence_host;
pub mod host;
pub mod lease;
pub mod partition;
pub mod registry;
pub mod script;

pub use builtin::{ECHO_SERVICE, EchoService};
pub use call::{
    CallId, CallResult, CallerContext, CallerKind, Callers, Completion, ServiceCall, ServiceError,
};
pub use host::{HostConfig, HostStats, ServiceHost, Submitted};
pub use lease::{LeaseError, LeaseTable, PartitionLease};
pub use partition::{
    Assignment, DEFAULT_PARTITIONS, MapError, MapUpdate, PartitionId, PartitionMap, Route,
    ServiceName, partition_of,
};
pub use registry::{
    Activation, MethodSpec, RegistryError, ServiceFactory, ServiceRegistry, ServiceSpec,
    TurnContext,
};
