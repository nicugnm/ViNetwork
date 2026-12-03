// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-it: the M1 and M2 exit-criteria harness (contracts §6 M1 and M2 rows; ADR-0003 §D15)
//!
//! A test-only crate. Its library is the shared harness; the exit tests are the files in `tests/` (`m1_*` and
//! `m2_*`). `tests/ci/exit-suites.sh` runs them in the right order and documents each step.
//!
//! **Timing-sensitive perf gates run only in a dedicated serial release step** (`sh tests/ci/exit-suites.sh perf`,
//! i.e. [`stats::PERF_STEP`] plus the 200-bot and reload runs on a release `vn-server`): the tick p99 gate, honest
//! movement under 200-client load and on S11 links, reload < 1 s. In a debug build those tests are `ignored`
//! (`cfg_attr(debug_assertions, ignore)`), so a debug run never reports a gate as passed. Process-level tests
//! (`m1_process`, `m2_i5_escape`, `m2_examples`, `m2_toolchains`) are `#[ignore]`: they need built binaries or other
//! toolchains.
//!
//! | Module | What it gives the tests |
//! |---|---|
//! | [`cluster`] | a cluster of one on the **real** `vn-bus` (in-process serialize-always, or UDS with mTLS and `vn-ca` certificates): the real cell manager (`CmBus`), the real store (`StoreService`, in memory or redb on disk), ≥2 real cell workers (`WorkerBinding`), owner clients, crash and supervisor-reported exit, census (duplicates, losses) |
//! | [`loss`] | the bounded "no lost entity" oracle for the deterministic simulator: an entity stuck in a handoff (OFFERING or ARRIVING) beyond a bound fails, which `Sim::check_no_loss` accepts (W6code-15) |
//! | [`gateway`] | a bus-side **test gateway** (role `gateway`): subscribes to chosen Cells, mirrors their streams (`vn_repl::StreamMirror`), runs the A3 receiver view (`vn_repl::AuthorityView` over the worker's `ClusterView`), fetches gaps from the cell manager and routes owner updates as `ClientBatch` |
//! | [`stats`] | tick-time histograms, RSS samples and a one-line summary format for the report |
//! | [`process`] | locating and driving the `vn-server` binary for the process-level tests (child kills, RTO, orphans) |
//! | [`server`] | a running `vn-server` world: the supervisor's entity census, `--stats-out` summaries, `vn admin status`, child pids, real vn-bot fleets |
//! | [`runtime`] | an embedder of the real scripting runtime (`vn-runtime-core` + `vn-runtime-luau`) for the M2 runtime criteria |
//!
//! What is real and what is a stand-in is stated per module. The test gateway exists because `vn-gateway`'s bus
//! side still uses local shim types (wave-2 network seam report): it is the protocol a real gateway must speak on
//! the bus, built from the same `vn-repl` view the gateway is meant to adopt, not a model of `vn_gateway::Edge`.
//!
//! No game facts are used anywhere. Every number chosen here is `[INVENTED]` test data.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::missing_panics_doc
)]

pub mod cluster;
pub mod gateway;
pub mod loss;
pub mod process;
pub mod runtime;
pub mod server;
pub mod stats;

/// Reads an environment variable as a number (soak and chaos scaling knobs).
pub fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok())
}

/// Installs a stderr `tracing` subscriber once per process when `VN_IT_LOG` holds a filter (e.g.
/// `vn_cell_manager=debug`); a no-op otherwise.
pub fn init_log() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if let Ok(f) = std::env::var("VN_IT_LOG") {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new(f))
                .with_writer(std::io::stderr)
                .try_init();
        }
    });
}

/// The message every seeded test fault carries; [`quiet_seeded_panics`] keeps them out of the log.
pub const SEEDED_FAULT: &str = "vn-it seeded fault";

/// Installs (once per process) a panic hook that drops panics whose message contains [`SEEDED_FAULT`] and passes
/// every other panic to the previous hook, so real failures in parallel tests still print.
pub fn quiet_seeded_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = info
                .payload()
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| info.payload().downcast_ref::<String>().cloned())
                .unwrap_or_default();
            if !msg.contains(SEEDED_FAULT) {
                prev(info);
            }
        }));
    });
}
