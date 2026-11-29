// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-bot`: headless load generator (see the library docs for transports and caveats).
//!
//! ```text
//! vn-bot run --bots 200 --scenario walk --duration 60s                 # deterministic in-process run
//! vn-bot run -n 2000 -s drive -d 2m --loss 0.02 --jitter-ms 30          # chaos (ADR-0003 S11)
//! vn-bot serve-echo --bind 127.0.0.1:47000                              # UDP reference server
//! vn-bot run --transport udp-probe --server 127.0.0.1:47000 -n 500      # real sockets, loopback
//! vn-bot scenarios | vn-bot validate-map [--map data/mockworld/regions.toml]
//! ```

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use vn_bot::fleet::FleetConfig;
use vn_bot::parse_duration_s;
use vn_bot::refserver::RefServerConfig;
use vn_bot::run::{RunConfig, run_sim, run_udp, serve_echo};
use vn_bot::simnet::{LinkConditions, NetConditions};
use vn_mockworld::{MockMap, Scenario, ValidateOptions, validate};

/// Writes to stdout. A closed pipe (e.g. `| head`) ends the program quietly with status 0 instead of the panic
/// `println!` would raise; any other write error exits with status 1.
fn emit(s: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(s.as_bytes()).and_then(|()| out.flush()) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("stdout: {e}");
        std::process::exit(1);
    }
}

macro_rules! outln {
    ($($t:tt)*) => { emit(&format!("{}\n", format_args!($($t)*))) };
}

macro_rules! out {
    ($($t:tt)*) => { emit(&format!($($t)*)) };
}

/// Most bots one process accepts [INVENTED]; ADR-0001 follow-up 8 targets ≥ 5,000 per process.
const MAX_BOTS: usize = 100_000;

#[derive(Debug, Parser)]
#[command(
    name = "vn-bot",
    version,
    about = "ViNetwork headless load generator (mock world bots)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run N bots through a scenario and print latency, bandwidth and tick histograms.
    Run(RunArgs),
    /// Run the UDP reference server (test double) for `--transport udp-probe`.
    ServeEcho(ServeArgs),
    /// List the scenarios.
    Scenarios,
    /// Validate a mock-world map file (contracts R1, G4, G7, V9, R3).
    ValidateMap {
        /// Map file (default: the built-in data/mockworld/regions.toml).
        #[arg(long)]
        map: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Transport {
    /// In-process network emulator + reference server; deterministic.
    Sim,
    /// UDP to `vn-bot serve-echo` with the provisional probe format (loopback/lab only).
    UdpProbe,
    /// The real ViNetwork client (vn-client-core / vn-net): not available yet.
    VnNet,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Number of bots.
    #[arg(short = 'n', long = "bots", default_value_t = 200)]
    bots: usize,
    /// Scenario: walk, drive, fly, crowd, mixed.
    #[arg(short, long, default_value = "walk")]
    scenario: String,
    /// Duration (60, 60s, 2m, 500ms).
    #[arg(short, long, default_value = "60s", value_parser = parse_duration_s)]
    duration: f64,
    /// Transport.
    #[arg(long, value_enum, default_value_t = Transport::Sim)]
    transport: Transport,
    /// Server address (udp-probe, vn-net).
    #[arg(long, default_value = "127.0.0.1:47000")]
    server: String,
    /// Seed for the world and the emulator.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// One-way latency (sim), ms.
    #[arg(long, default_value_t = 20.0)]
    latency_ms: f64,
    /// Uniform extra one-way delay up to this (sim), ms.
    #[arg(long, default_value_t = 0.0)]
    jitter_ms: f64,
    /// Drop probability per datagram (sim).
    #[arg(long, default_value_t = 0.0)]
    loss: f64,
    /// Duplicate probability per datagram (sim).
    #[arg(long, default_value_t = 0.0)]
    dup: f64,
    /// Probability that a datagram is held back by --reorder-ms (sim).
    #[arg(long, default_value_t = 0.0)]
    reorder: f64,
    /// Hold-back delay for reordered datagrams (sim), ms.
    #[arg(long, default_value_t = 50.0)]
    reorder_ms: f64,
    /// Visible-set cap K of the reference server's downstream model.
    #[arg(long, default_value_t = 128)]
    k: usize,
    /// Acks only: do not model downstream snapshots.
    #[arg(long)]
    no_downstream: bool,
    /// UDP sockets shared by the bots (udp-probe).
    #[arg(long, default_value_t = 64)]
    sockets: usize,
    /// Also write the report as JSON to this path ("-" for stdout instead of text).
    #[arg(long)]
    json: Option<String>,
    /// Map file (default: built-in mockworld).
    #[arg(long)]
    map: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Address to bind.
    #[arg(long, default_value = "127.0.0.1:47000")]
    bind: String,
    /// Stop after this long (default: run until killed).
    #[arg(short, long, value_parser = parse_duration_s)]
    duration: Option<f64>,
    /// Visible-set cap K of the downstream model.
    #[arg(long, default_value_t = 128)]
    k: usize,
    /// Acks only.
    #[arg(long)]
    no_downstream: bool,
}

fn load_map(path: Option<&PathBuf>) -> Result<MockMap, String> {
    match path {
        Some(p) => MockMap::load(p).map_err(|e| format!("{}: {e}", p.display())),
        None => MockMap::builtin().map_err(|e| format!("built-in map: {e}")),
    }
}

fn prob(name: &str, v: f64) -> Result<f64, String> {
    if (0.0..=1.0).contains(&v) {
        Ok(v)
    } else {
        Err(format!("--{name} must be in [0, 1], got {v}"))
    }
}

fn ms_to_us(name: &str, v: f64) -> Result<u64, String> {
    if v.is_finite() && (0.0..=60_000.0).contains(&v) {
        Ok((v * 1000.0).round() as u64)
    } else {
        Err(format!("--{name} must be in [0, 60000] ms, got {v}"))
    }
}

fn resolve(addr: &str) -> Result<SocketAddr, String> {
    addr.to_socket_addrs()
        .map_err(|e| format!("cannot resolve {addr:?}: {e}"))?
        .next()
        .ok_or_else(|| format!("{addr:?} resolved to no address"))
}

fn cmd_run(a: &RunArgs) -> Result<(), (u8, String)> {
    let usage = |m: String| (2u8, m);
    if a.transport == Transport::VnNet {
        return Err(usage(
            "vn-bot: --transport vn-net is not available yet: vn-net and vn-client-core expose no client API in \
             this build (TODO(M1): connect through vn-client-core, contracts §4.1, ADR-0003 rev 4 §D15). \
             Use --transport sim or --transport udp-probe."
                .to_owned(),
        ));
    }
    if a.bots == 0 || a.bots > MAX_BOTS {
        return Err(usage(format!(
            "--bots must be in 1..={MAX_BOTS}, got {}",
            a.bots
        )));
    }
    let scenario: Scenario = a.scenario.parse().map_err(|e| usage(format!("{e}")))?;
    let link = LinkConditions {
        latency_us: ms_to_us("latency-ms", a.latency_ms).map_err(usage)?,
        jitter_us: ms_to_us("jitter-ms", a.jitter_ms).map_err(usage)?,
        loss: prob("loss", a.loss).map_err(usage)?,
        duplicate: prob("dup", a.dup).map_err(usage)?,
        reorder: prob("reorder", a.reorder).map_err(usage)?,
        reorder_delay_us: ms_to_us("reorder-ms", a.reorder_ms).map_err(usage)?,
    };
    let map = Arc::new(load_map(a.map.as_ref()).map_err(usage)?);
    let cfg = RunConfig {
        fleet: FleetConfig {
            bots: a.bots,
            scenario,
            seed: a.seed,
            map,
        },
        duration_s: a.duration,
        net: NetConditions::symmetric(link),
        server: RefServerConfig {
            k: a.k.max(1),
            model_downstream: !a.no_downstream,
            ..RefServerConfig::default()
        },
    };
    let report = match a.transport {
        Transport::Sim => run_sim(&cfg),
        Transport::UdpProbe => {
            let addr = resolve(&a.server).map_err(usage)?;
            run_udp(&cfg, addr, a.sockets)
        }
        Transport::VnNet => unreachable_vn_net(),
    }
    .map_err(|e| (1u8, format!("vn-bot: {e}")))?;
    match a.json.as_deref() {
        Some("-") => {
            let j = report.to_json().map_err(|e| (1u8, format!("json: {e}")))?;
            outln!("{j}");
        }
        Some(path) => {
            out!("{}", report.to_text());
            let j = report.to_json().map_err(|e| (1u8, format!("json: {e}")))?;
            std::fs::write(path, j).map_err(|e| (1u8, format!("{path}: {e}")))?;
        }
        None => out!("{}", report.to_text()),
    }
    Ok(())
}

/// Handled before dispatch; kept separate so the match above stays exhaustive without a panic path.
fn unreachable_vn_net() -> Result<vn_bot::report::BotReport, vn_bot::run::RunError> {
    Err(vn_bot::run::RunError::Config(
        "--transport vn-net is not available yet (TODO(M1))".to_owned(),
    ))
}

fn cmd_serve(a: &ServeArgs) -> Result<(), (u8, String)> {
    let addr = resolve(&a.bind).map_err(|e| (2u8, e))?;
    let socket = UdpSocket::bind(addr).map_err(|e| (1u8, format!("bind {addr}: {e}")))?;
    let local = socket.local_addr().map_err(|e| (1u8, e.to_string()))?;
    eprintln!(
        "vn-bot serve-echo: reference server (test double, unauthenticated) on udp://{local}"
    );
    let stop = Arc::new(AtomicBool::new(false));
    let duration = a.duration.map(Duration::from_secs_f64);
    let cfg = RefServerConfig {
        k: a.k.max(1),
        model_downstream: !a.no_downstream,
        ..RefServerConfig::default()
    };
    let rep =
        serve_echo(&socket, cfg, duration, &stop).map_err(|e| (1u8, format!("vn-bot: {e}")))?;
    stop.store(true, Ordering::Relaxed);
    let t = rep.tick_us.summary();
    let u = rep.upstream;
    let (exp, rcv, lost, late, dup) = (u.expected, u.received, u.lost, u.late, u.duplicates);
    outln!(
        "serve-echo: {} bots, states {} acks {} snapshots {} records {} (capped {}), malformed {}, rejected id/addr {}/{}",
        rep.bots,
        rep.stats.states_rx,
        rep.stats.acks_tx,
        rep.stats.snapshots_tx,
        rep.stats.records_tx,
        rep.stats.records_capped,
        rep.stats.malformed_rx,
        rep.stats.rejected_bot_id,
        rep.stats.rejected_address
    );
    outln!(
        "  upstream expected {exp} received {rcv} lost {lost} late {late} dup {dup}; send errors {}",
        rep.send_errors
    );
    outln!(
        "  snapshot tick µs: n={} p50={} p99={} max={}",
        t.count,
        t.p50,
        t.p99,
        t.max
    );
    Ok(())
}

fn cmd_validate(path: Option<&PathBuf>) -> Result<(), (u8, String)> {
    let map = load_map(path).map_err(|e| (1u8, e))?;
    let rep = validate(&map, &ValidateOptions::default());
    for w in &rep.warnings {
        outln!("warning [{}] {}", w.rule, w.message);
    }
    for e in &rep.errors {
        outln!("error   [{}] {}", e.rule, e.message);
    }
    outln!(
        "{}: {} counties, {} Regions, {} layer groups, {} group-edge segments, {} chokepoints, {} roads, {} corridors, {} spawns, {} venues: {} errors, {} warnings",
        map.world.name,
        map.counties.len(),
        map.regions.len(),
        map.groups.len(),
        map.group_edges().len(),
        map.chokepoints.len(),
        map.roads.len(),
        map.corridors.len(),
        map.spawns.len(),
        map.venues.len(),
        rep.errors.len(),
        rep.warnings.len()
    );
    if rep.is_ok() {
        Ok(())
    } else {
        Err((1, "map validation failed".to_owned()))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match &cli.cmd {
        Cmd::Run(a) => cmd_run(a),
        Cmd::ServeEcho(a) => cmd_serve(a),
        Cmd::Scenarios => {
            for s in Scenario::ALL {
                outln!("{:<6} {}", s.name(), s.description());
            }
            Ok(())
        }
        Cmd::ValidateMap { map } => cmd_validate(map.as_ref()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
