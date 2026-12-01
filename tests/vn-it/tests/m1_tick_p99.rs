// SPDX-License-Identifier: MIT OR Apache-2.0
//! M1 exit (contracts §6): "200 bots at tick p99 < 15 ms" (ADR-0003 §D15; ADR-0002 §D7 30 Hz).
//!
//! 200 owner clients (one owned entity each; a third drive at 25 m/s, the rest walk at 6 m/s) bounce in lanes that
//! cross Cell borders, so handoffs, ghosts and checkpoints run all the time. Their owner updates go through the
//! bus-side test gateway as `ClientBatch` frames at 30 Hz to ≥2 real cell workers; the cell manager and the store
//! run on the same real bus. The measured tick is one worker's `WorkerBinding::step` (inbound poll + the 30 Hz tick
//! of every hosted Cell + sends), per worker per tick, over the measurement window after warm-up.
//!
//! Timing-sensitive perf gate: it runs only in the dedicated serial release step
//! (`cargo test --release -p vn-it --test m1_tick_p99 --test m1_edge_chaos --test m2_runtime -- --test-threads 1`, also
//! `sh tests/ci/exit-suites.sh perf`). In a debug build every test here is `ignored` (T4code-17: a debug build cannot
//! hold 30 Hz at 200 clients and the harness's clients share the stalled loop, so the run exercised no handoffs and
//! failed for reasons a deployment does not have), so a debug run never reports the gate as passed. Run explicitly
//! (`--ignored`) the gate still applies. Correctness (0 duplicate, 0 lost, 0 misroute, 0 security event, 0 honest
//! reject) is asserted in every run.
//!
//! What this is not: the bots here are not `vn-client-core` instances over vn-net. The full client stack (vn-bot →
//! vn-net UDP → `vn-server`'s gateway → bus → workers) is `m1_process.rs::binary_dev_200_bots_tick_p99`.
//! Knobs: `VN_IT_BOTS` (200), `VN_IT_TICK_SECS` (30), `VN_IT_WORKERS` (3), `VN_IT_SOAK_SECS` (soak, 600),
//! `VN_IT_STORE=disk` (redb store instead of in-memory engines).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use vn_cell_worker::testkit::grid_world;
use vn_it::cluster::{Cluster, ClusterOptions, Mode, Route};
use vn_it::env_u64;
use vn_it::stats::{Rss, line, optimized};
use vn_types::{CellId, Vec3};

/// The M1 gate (contracts §6).
const P99_GATE_US: u64 = 15_000;

struct Run {
    p99_us: u64,
    rss: Rss,
    secs: u64,
    /// `repl.pair_violation` / `A3.refuted` events raised by Cells on this honest load (known wave-2 failure).
    refuted: Vec<String>,
}

async fn bots_run(mode: Mode, bots: usize, workers: usize, secs: u64, rss_every: Duration) -> Run {
    let mut o = ClusterOptions::new(mode, grid_world(2, 2, 256.0, 128.0), workers);
    o.gateway = true;
    // `VN_IT_STORE=disk`: redb files in a temporary directory instead of in-memory engines (soak comparisons).
    if std::env::var("VN_IT_STORE").is_ok_and(|v| v == "disk") {
        o.store = vn_it::cluster::StoreKind::Disk;
    }
    let mut c = Cluster::new(o).await;
    c.grant_all().await;
    let cells: Vec<(CellId, f32, f32, f32, f32)> = c
        .map
        .cells()
        .map(|x| {
            (
                x.id,
                x.bounds.min.x as f32,
                x.bounds.min.y as f32,
                x.bounds.max.x as f32,
                x.bounds.max.y as f32,
            )
        })
        .collect();
    let all: Vec<CellId> = cells.iter().map(|x| x.0).collect();
    c.gateway.as_mut().unwrap().subscribe(all.clone());
    let wb = c.map.world().bounds();
    let (wx0, wx1) = (wb.min.x as f32 + 6.0, wb.max.x as f32 - 6.0);
    let spawn_start = Instant::now();
    for i in 0..bots {
        let (cell, x0, y0, x1, y1) = cells[i % cells.len()];
        let row = (i / cells.len()) as f32;
        let pos = Vec3::new((x0 + x1) / 2.0, (y0 + 6.0 + row * 9.0).min(y1 - 6.0), 0.0);
        let speed = if i % 3 == 0 { 25.0 } else { 6.0 };
        // Lanes end ≥ 25 m inside the world: a driver's stopping distance at 15 m/s² is 20.8 m, so no body ever
        // stops against the edge (an abrupt stop without a contact grace is a V8.vel reject of the client's own
        // making).
        let lane = (
            (pos.x - 110.0).max(wx0 + 25.0),
            (pos.x + 110.0).min(wx1 - 25.0),
        );
        c.spawn_client(cell, pos, lane, speed, Route::Gateway).await;
    }
    eprintln!(
        "{mode:?}: {bots} clients spawned in {:?} over {} Cells on {workers} workers",
        spawn_start.elapsed(),
        cells.len()
    );
    // Warm-up: every gateway stream is up and every client moving.
    c.run_for(Duration::from_secs(5), true).await;
    let mut rss = Rss::default();
    rss.sample();
    let transfers0 = c.transfers;
    let late0 = c.late_steps;
    let ticks0 = c.ticks;
    c.timing = true;
    let t = Instant::now();
    let mut next_rss = Instant::now() + rss_every;
    while t.elapsed() < Duration::from_secs(secs) {
        let slice =
            Duration::from_secs(1).min(Duration::from_secs(secs).saturating_sub(t.elapsed()));
        c.run_for(slice, true).await;
        if Instant::now() >= next_rss {
            rss.sample();
            next_rss += rss_every;
        }
    }
    c.timing = false;
    rss.sample();
    // Final census once in-flight handoffs settled (the clients keep moving while it is taken).
    let (lost, dup) = c.settled_census(Duration::from_secs(2)).await;

    let h = c.tick_histogram();
    eprintln!("{mode:?}: {}", line("worker tick (all workers)", &h, "µs"));
    for (n, w) in &c.workers {
        eprintln!(
            "{mode:?}:   {}",
            line(&format!("worker {n}"), &w.tick_us, "µs")
        );
    }
    eprintln!("{mode:?}: {}", line("gateway step", &c.gateway_us, "µs"));
    let bus = c.bus_totals();
    let g = c.gateway.as_ref().unwrap();
    eprintln!(
        "{mode:?}: {secs} s measured: ticks {} (late/skipped {}), transfers {}, owner updates {:?}, gateway {:?}",
        c.ticks - ticks0,
        c.late_steps - late0,
        c.transfers - transfers0,
        c.routes,
        g.stats
    );
    eprintln!(
        "{mode:?}: bus frames {} ({} B), denied {}, malformed {}, backpressure {}, resyncs {}; store batches written {}",
        bus.frames_sent,
        bus.bytes_sent,
        bus.denied,
        bus.malformed,
        bus.backpressure,
        bus.resyncs,
        c.store_stats
            .written
            .load(std::sync::atomic::Ordering::Relaxed)
    );
    eprintln!("{mode:?}: {}", rss.line(0));
    eprintln!("{mode:?}: rss series KiB {:?}", rss.series_kib);

    let rejects = c.worker_events(&["val.move_reject", "val.ownership_revoked"]);
    let mut by_rule: std::collections::BTreeMap<(&str, &str), (u64, u64)> = Default::default();
    for e in &rejects {
        let x = by_rule.entry((e.ty, e.rule)).or_insert((0, e.tick.get()));
        x.0 += 1;
    }
    eprintln!(
        "{mode:?}: honest movement rejects/revokes {} by (type, rule) → (count, first tick) {by_rule:?}; bindings {:?}",
        rejects.len(),
        c.workers.values().map(|w| w.b.stats()).collect::<Vec<_>>()
    );
    for cl in c.clients.iter().take(3) {
        eprintln!(
            "{mode:?}: client {:?} at {:?} seq {}; record {:?}",
            cl.entity,
            cl.pos,
            cl.seq,
            c.record_of(cl.entity)
                .map(|r| (r.kin.pos, r.owner_seq, r.owner))
        );
    }

    // Correctness, asserted in every build the test runs in (by default only optimized builds run it: a debug build
    // cannot keep 30 Hz with this load, and the harness's clients share the stalled loop, which a real client does not).
    assert!(
        c.duplicates.is_empty(),
        "duplicate authority: {:?}",
        c.duplicates
    );
    assert!(
        lost.is_empty() && dup.is_empty(),
        "lost {lost:?} dup {dup:?}"
    );
    assert_eq!(
        c.routes.misrouted, 0,
        "misrouted owner updates: {:#?}",
        c.misroutes
    );
    assert!(
        c.routes.in_flight <= c.transfers * vn_it::cluster::IN_FLIGHT_TICKS,
        "updates routed to an old holder: {} for {} transfers",
        c.routes.in_flight,
        c.transfers
    );
    assert!(c.transfers > transfers0, "the run must exercise handoffs");
    let bus_events = c.live_bus_events();
    assert!(bus_events.is_empty(), "bus security events: {bus_events:?}");
    assert!(g.events.is_empty(), "gateway A3 events: {:?}", g.events);
    let sec: Vec<_> = c
        .worker_events(&[])
        .into_iter()
        .filter(|e| e.ty.starts_with("repl.") || e.ty.starts_with("flt."))
        .collect();
    let (refuted, other): (Vec<_>, Vec<_>) = sec.into_iter().partition(|e| e.rule == "A3.refuted");
    let refuted: Vec<String> = refuted
        .iter()
        .map(|e| {
            format!(
                "{}@{} cell {:?} entity {:?}",
                e.ty,
                e.tick.get(),
                e.cell,
                e.entity
            )
        })
        .collect();
    eprintln!(
        "{mode:?}: {} repl.pair_violation/A3.refuted events on honest traffic (asserted by refuted_*): {refuted:?}",
        refuted.len()
    );
    assert!(other.is_empty(), "worker security events: {other:?}");

    assert!(rejects.is_empty(), "honest movement rejected: {by_rule:?}");
    let p99 = h.quantile(0.99).unwrap_or(u64::MAX);
    c.shutdown().await;
    Run {
        p99_us: p99,
        rss,
        secs,
        refuted,
    }
}

/// The M1 gate, asserted in every build the test runs in (debug builds do not run it unless asked with `--ignored`,
/// and then the gate still applies: a debug number is not a pass).
fn gate(label: &str, r: &Run) {
    eprintln!(
        "{label}: tick p99 {} µs (gate < {P99_GATE_US} µs, {} build)",
        r.p99_us,
        if optimized() { "optimized" } else { "DEBUG" }
    );
    assert!(
        r.p99_us < P99_GATE_US,
        "{label}: tick p99 {} µs ≥ {P99_GATE_US} µs",
        r.p99_us
    );
}

#[cfg_attr(
    debug_assertions,
    ignore = "timing-sensitive perf gate: release builds only, in the serial perf step (sh tests/ci/exit-suites.sh perf)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inproc_200_bots_tick_p99_under_15ms() {
    let bots = env_u64("VN_IT_BOTS").unwrap_or(200) as usize;
    let secs = env_u64("VN_IT_TICK_SECS").unwrap_or(30);
    let workers = env_u64("VN_IT_WORKERS").unwrap_or(3) as usize;
    let r = bots_run(Mode::InProc, bots, workers, secs, Duration::from_secs(10)).await;
    gate("InProc", &r);
}

#[cfg(unix)]
#[cfg_attr(
    debug_assertions,
    ignore = "timing-sensitive perf gate: release builds only, in the serial perf step (sh tests/ci/exit-suites.sh perf)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_200_bots_tick_p99_under_15ms() {
    let bots = env_u64("VN_IT_BOTS").unwrap_or(200) as usize;
    let secs = env_u64("VN_IT_TICK_SECS").unwrap_or(30);
    let workers = env_u64("VN_IT_WORKERS").unwrap_or(3) as usize;
    let r = bots_run(Mode::Uds, bots, workers, secs, Duration::from_secs(10)).await;
    gate("Uds", &r);
}

/// Memory-growth soak: the same load for `VN_IT_SOAK_SECS` (600 s), RSS sampled every 30 s. Reports the growth
/// after the first sample; fails above 1 MiB per minute of measured run [INVENTED bound].
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "soak: minutes of wall time (run with --ignored; VN_IT_SOAK_SECS)"]
async fn soak_memory_growth_200_bots() {
    let secs = env_u64("VN_IT_SOAK_SECS").unwrap_or(600);
    let bots = env_u64("VN_IT_BOTS").unwrap_or(200) as usize;
    let r = bots_run(Mode::InProc, bots, 3, secs, Duration::from_secs(30)).await;
    gate("soak", &r);
    // Growth from the second sample (30 s into the measured window) to the end.
    let growth = r.rss.growth_after(1).expect("RSS samples (Linux)");
    let minutes = (r.secs.saturating_sub(30) as f64 / 60.0).max(1.0);
    let per_min = growth as f64 / minutes;
    eprintln!("soak: RSS growth {growth} KiB over {minutes:.1} min = {per_min:.0} KiB/min");
    assert!(per_min <= 1024.0, "memory grows {per_min:.0} KiB/min");
}

/// Honest handoff load must raise no security event (contracts A3: "security events only for pair-rule violations,
/// invalid links, claims an AuthorityRecord refutes and failed Resolves"). Wave 2 failed this: neighbour Cells raised
/// `repl.pair_violation` / `A3.refuted` when a fetch raced a handoff. Fixed in wave 3 (T4code-9: an OFFERING source
/// answers `Offering`, receivers refetch a record older than the pending claim once).
#[cfg_attr(
    debug_assertions,
    ignore = "timing-sensitive perf gate: release builds only, in the serial perf step (sh tests/ci/exit-suites.sh perf)"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refuted_inproc_honest_handoff_load_raises_no_security_event() {
    let secs = env_u64("VN_IT_TICK_SECS").unwrap_or(30);
    let r = bots_run(Mode::InProc, 200, 3, secs, Duration::from_secs(10)).await;
    assert!(
        r.refuted.is_empty(),
        "{} A3.refuted events: {:?}",
        r.refuted.len(),
        r.refuted
    );
}
