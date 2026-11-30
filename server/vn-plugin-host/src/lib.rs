// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-plugin-host: the plugin-host role
//!
//! Governing documents: contracts rev 3 §3.1 (`plugin-host`, script domain), §4.2 item 3 (`vn_plugin.h`), §5.2
//! (plugin calls are at-least-once), §5.3 P1/P4/P6/P8, §5.13 (validators), §5.14 (fault isolation); ADR-0001 rev 4
//! §2 (native plugins, isolated by default, verify and load the same bytes, in-process only as an opt-in) and §4
//! I3/I5; ADR-0006 §5 M3 (plugin ABI, IPC stubs from the same table) and §8 (validators).
//!
//! ## What it does
//!
//! - **Verify and load the same bytes** ([`image`]): each plugin file is opened once by descriptor, copied into a
//!   sealed memfd, hashed *after* sealing and compared with the pinned SHA-256; the loader `dlopen`s that sealed
//!   descriptor (`/proc/self/fd/N`). A worker child receives the descriptor itself, checks the seals and hashes again.
//!   Restarts reuse the sealed image, so a file swapped on disk after start is never loaded.
//! - **Out of process by default** ([`worker`], [`chan`]): each plugin (or declared group) runs in a worker child,
//!   called over a Unix socket through the same generated function table (`vn_plugin::ipc` frames carry
//!   `invoke(fn_index, ctx, args)` and the completion). The plugin binary is identical in both modes.
//! - **Validated calls**: the arguments of every call and every result pass the vn-idl validators against the
//!   operator's pinned IR (`vn_plugin::schema`); a malformed result never reaches the caller.
//! - **Capability scoping**: a resource calls `iface#fn` of plugin `p` only with the world-config grant
//!   `plugin:<p>/<interface-name>[#<fn>]` ([`Grants`]); framework callers (`auth`) reach only `vn:connect/*`. A plugin's
//!   host calls are refused unless its manifest declares the interface. Refusals are security events (tracing target
//!   [`host::SECURITY`]) and counted per plugin.
//! - **Load-time checks**: ABI major, id and version against the manifest, every service declared and pinned, each
//!   service's schema hash equal to the hash of the pinned IR, and the function table in IR order.
//! - **Crash containment**: a worker that crashes, hangs (no pong for [`Limits::hang_after`]) or breaks the protocol
//!   is killed and restarted with backoff; calls in flight are retried once with the same CallId and idempotency
//!   key (at-least-once), then fail with `VN_E_UNAVAILABLE`; a crash loop faults the plugin until
//!   [`PluginHost::reset`]. Deadlines are enforced by the host on the monotonic clock.
//! - **In-process** ([`Isolation::InProcess`]): an explicit per-plugin opt-in, refused for plugins that declare
//!   secrets, egress or `net.direct`, logged as a warning and labelled "full trust" in [`PluginInfo`].
//!
//! ## Role API (for vn-server)
//!
//! ```ignore
//! let host = PluginHost::builder(pinned_ir)                    // vn_idl::ir::Api: plugin WIT + sdk/api
//!     .spawner(Arc::new(sandboxed_spawner))                     // impl Spawner: the I5-hardened `plugin-N` child
//!     .host_functions(Arc::new(host_fns))                       // impl HostFunctions: declared host calls
//!     .gatekeeper(Arc::new(gate))                               // impl Gatekeeper: P4 fences, P6 receipts
//!     .grants(grants)                                           // Grants::grant_all(resource, world caps)
//!     .plugin(PluginSpec { manifest, path, sha256, deps, isolation, group })
//!     .build()?;                                                // ConfigError on a bad configuration
//! let states = host.start();                                    // [(id, PluginStatus)]
//! let handle = host.call(CallRequest { caller: Caller::Resource("shop".into()), plugin: "acme-bank".into(),
//!     iface: "acme:bank/shop".into(), func: "buy".into(), ctx, args, receipt, deadline: None });
//! let result: Result<Vec<u8>, CallError> = handle.await;        // or handle.wait() on a thread
//! host.plugins();                                               // monitor rows (`vn admin top`)
//! host.reset("acme-bank");                                      // after a crash loop
//! host.shutdown();                                              // also on drop
//! ```
//!
//! The worker child is the `vn-plugin-worker` binary of this crate, or any process that calls
//! [`worker::run`] with the socket (vn-server's child mode). [`CommandSpawner`] starts the binary without a
//! sandbox (development and tests); production passes a [`Spawner`] that applies the child sandbox.
//!
//! ## Not here yet
//!
//! Windows loading, manifest signature (DSSE) and SBOM checks, `LoadConfig` delivery of the data and secrets
//! directories, a real receipt verifier and lease admission behind [`Gatekeeper`], and vn-server wiring.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)
)]
#![warn(missing_docs)]

pub mod chan;
pub mod config;
pub mod handle;
pub mod host;
pub mod image;
pub mod table;
pub mod worker;

pub use config::{ConfigError, Dependency, Grant, Grants, Isolation, Limits, Manifest, PluginSpec};
pub use handle::{CallError, CallHandle, CallResult, Failure};
pub use host::{
    Builder, CallRequest, Caller, CommandSpawner, FailClosed, Gatekeeper, HostFunctions, NoHostFunctions, PluginHost,
    PluginInfo, PluginStatus, Spawner, WorkerProcess,
};
pub use vn_plugin::abi::Status;
pub use vn_plugin::ipc::{AttestedWire, CallCtxWire};
