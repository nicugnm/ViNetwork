// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-bot`: headless load generator (see the library docs for transports and caveats).
//!
//! ```text
//! vn-bot run --bots 200 --scenario walk --duration 60s                 # deterministic in-process run
//! vn-bot run -n 2000 -s drive -d 2m --loss 0.02 --jitter-ms 30          # chaos (ADR-0003 S11)
//! vn-bot serve-echo --bind 127.0.0.1:47000                              # UDP reference server
//! vn-bot run --transport udp-probe --server 127.0.0.1:47000 -n 500      # real sockets, loopback
//! vn-bot run --transport vn-net -n 200 -s walk -d 60s                   # real client, in-process double
//! vn-bot run --transport vn-net --gateway -n 200 -s drive -d 60s         # real client, in-process real gateway
//! vn-bot serve-dev --bind 127.0.0.1:47100 --key-out dev.key             # dev-server double over UDP
//! vn-bot run --transport vn-net --server 127.0.0.1:47100 --token-key-file dev.key -n 2000
//! vn-bot run --transport vn-net --server <addr> --tokens-file tokens.txt -n 200   # tokens from /join
//! vn-bot scenarios | vn-bot validate-map [--map data/mockworld/regions.toml]
//! ```

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use vn_bot::cluster_stress::{ClusterStressConfig, run_cluster_stress};
use vn_bot::fleet::FleetConfig;
use vn_bot::parse_duration_s;
use vn_bot::refserver::RefServerConfig;
use vn_bot::run::{RunConfig, run_sim, run_udp, serve_echo};
use vn_bot::simnet::{LinkConditions, NetConditions};
use vn_bot::sock::{DEFAULT_RCVBUF, bind_udp};
use vn_bot::vnnet::{Target, Tokens, VnNetConfig, run_vn_net};
use vn_client_core::devserver::{DEV_WORLD_ID, DevServerConfig, UdpDevServer};
use vn_mockworld::{MockMap, MockWorld, Scenario, ValidateOptions, validate};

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
    /// Run the dev-server double (vn-net server endpoint, test fixture) over UDP for `--transport vn-net`.
    ServeDev(ServeDevArgs),
    /// Run a 10k–45k player live cluster stress harness across layering, Cell split/merge, node failover, voice V6, audit & server list.
    ClusterStress(ClusterStressArgs),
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
    /// The real ViNetwork client (vn-client-core over vn-net): in-process double without --server, else UDP.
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
    /// Server address (udp-probe: default 127.0.0.1:47000; vn-net: none = the in-process dev-server double).
    #[arg(long)]
    server: Option<String>,
    /// vn-net over UDP: the server's connect-token key (64 hex digits, `serve-dev --key-out`); bots mint loopback
    /// dev tokens with it.
    #[arg(long, conflicts_with = "tokens_file")]
    token_key_file: Option<PathBuf>,
    /// vn-net over UDP: tokens obtained from the server (one `<session id> <4096 hex digits>` line per bot).
    #[arg(long)]
    tokens_file: Option<PathBuf>,
    /// vn-net dev tokens: world id in the token user data (default: the dev-server double's).
    #[arg(long, default_value_t = DEV_WORLD_ID)]
    world_id: u64,
    /// vn-net dev tokens: session id of bot 0 (bot i uses first + i).
    #[arg(long, default_value_t = 1)]
    first_session: u64,
    /// vn-net: frames per second each bot pumps its client core at.
    #[arg(long, default_value_t = 60)]
    fps: u32,
    /// vn-net over UDP: worker threads (0 = available cores, at most 8).
    #[arg(long, default_value_t = 0)]
    threads: usize,
    /// vn-net in-process: NPCs of the double.
    #[arg(long, default_value_t = 4)]
    npcs: u32,
    /// vn-net in-process: most other avatars in each bot's view.
    #[arg(long, default_value_t = 64)]
    max_visible: usize,
    /// vn-net over UDP: do not bind each bot to its own 127.x.y.z source address.
    #[arg(long)]
    no_spread_sources: bool,
    /// vn-net in-process: target the real gateway (vn_gateway::Edge over vn_net::Server, stand-in Cell and cell
    /// manager) instead of the dev-server double.
    #[arg(long)]
    gateway: bool,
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

#[derive(Debug, Args)]
struct ClusterStressArgs {
    /// Target peak concurrent online players (100..=50000; e.g. 10000..45000).
    #[arg(short = 'p', long, default_value_t = 25_000)]
    players: usize,
    /// Duration (e.g. 60s, 1m).
    #[arg(short, long, default_value = "60s", value_parser = parse_duration_s)]
    duration: f64,
    /// Simulated worker nodes (sim-0..sim-(nodes-1)).
    #[arg(long, default_value_t = 8)]
    nodes: u32,
    /// Deterministic PRNG seed.
    #[arg(long, default_value_t = 42)]
    seed: u64,
    /// Disable real-time 1 Hz pacing (run as fast as CPU allows).
    #[arg(long)]
    no_realtime: bool,
    /// Emit per-second `TELEM {...}` JSON frames for the live web dashboard visualizer.
    #[arg(long)]
    telemetry: bool,
    /// Emit final JSON summary instead of the 1 Hz live table.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ServeDevArgs {
    /// Address to bind (loopback: dev tokens list loopback addresses only).
    #[arg(long, default_value = "127.0.0.1:47100")]
    bind: String,
    /// Write the freshly generated connect-token key here (hex, mode 0600) for `run --token-key-file`.
    #[arg(long)]
    key_out: PathBuf,
    /// Stop after this long (default: run until killed).
    #[arg(short, long, value_parser = parse_duration_s)]
    duration: Option<f64>,
    /// NPCs.
    #[arg(long, default_value_t = 4)]
    npcs: u32,
    /// Most sessions.
    #[arg(long, default_value_t = 10_000)]
    max_sessions: u32,
    /// Most other avatars in each client's view.
    #[arg(long, default_value_t = 64)]
    max_visible: usize,
    /// Spawn avatars where this many bots of `--scenario`/`--seed` start (match the `run` you will point at it).
    #[arg(long)]
    bots: Option<usize>,
    /// Scenario for the spawn points.
    #[arg(short, long, default_value = "walk")]
    scenario: String,
    /// Seed for the spawn points.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Map file (default: built-in mockworld).
    #[arg(long)]
    map: Option<PathBuf>,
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
    let (text, json) = match a.transport {
        Transport::Sim | Transport::UdpProbe => {
            let report = if a.transport == Transport::Sim {
                run_sim(&cfg)
            } else {
                let addr =
                    resolve(a.server.as_deref().unwrap_or("127.0.0.1:47000")).map_err(usage)?;
                run_udp(&cfg, addr, a.sockets)
            }
            .map_err(|e| (1u8, format!("vn-bot: {e}")))?;
            (report.to_text(), report.to_json())
        }
        Transport::VnNet => {
            let vcfg = vn_net_config(a, cfg.fleet).map_err(usage)?;
            let report = run_vn_net(&vcfg).map_err(|e| (1u8, format!("vn-bot: {e}")))?;
            (report.to_text(), report.to_json())
        }
    };
    match a.json.as_deref() {
        Some("-") => {
            let j = json.map_err(|e| (1u8, format!("json: {e}")))?;
            outln!("{j}");
        }
        Some(path) => {
            out!("{text}");
            let j = json.map_err(|e| (1u8, format!("json: {e}")))?;
            std::fs::write(path, j).map_err(|e| (1u8, format!("{path}: {e}")))?;
        }
        None => out!("{text}"),
    }
    Ok(())
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd number of hex digits".to_owned());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|p| u8::from_str_radix(p, 16).ok())
                .ok_or_else(|| "not hex".to_owned())
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn read_key(path: &PathBuf) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = parse_hex(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        format!(
            "{}: a connect-token key is 32 bytes (64 hex digits)",
            path.display()
        )
    })
}

fn read_tokens(path: &PathBuf) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(session), Some(tok), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(format!(
                "{}:{}: expected `<session id> <hex token>`",
                path.display(),
                n + 1
            ));
        };
        let session: u64 = session
            .parse()
            .map_err(|_| format!("{}:{}: bad session id", path.display(), n + 1))?;
        let tok = parse_hex(tok).map_err(|e| format!("{}:{}: {e}", path.display(), n + 1))?;
        if tok.len() != vn_proto::netcode::CONNECT_TOKEN_BYTES {
            return Err(format!(
                "{}:{}: a token is 2048 bytes",
                path.display(),
                n + 1
            ));
        }
        out.push((session, tok));
    }
    Ok(out)
}

fn vn_net_config(a: &RunArgs, fleet: FleetConfig) -> Result<VnNetConfig, String> {
    let threads = if a.threads == 0 {
        std::thread::available_parallelism().map_or(1, |n| n.get().min(8))
    } else {
        a.threads.min(64)
    };
    let target = match &a.server {
        None => {
            if a.token_key_file.is_some() || a.tokens_file.is_some() {
                return Err("--token-key-file / --tokens-file need --server".to_owned());
            }
            if a.gateway {
                Target::Gateway {
                    npcs: a.npcs.min(4096),
                }
            } else {
                Target::InProcess {
                    npcs: a.npcs.min(256),
                    max_visible: a.max_visible,
                }
            }
        }
        Some(_) if a.gateway => {
            return Err("--gateway is the in-process real gateway: drop --server".to_owned());
        }
        Some(server) => {
            let server = resolve(server)?;
            let tokens = match (&a.token_key_file, &a.tokens_file) {
                (Some(k), None) => Tokens::DevKey {
                    key: read_key(k)?,
                    world: a.world_id,
                    first_session: a.first_session,
                },
                (None, Some(t)) => Tokens::Given(Arc::new(read_tokens(t)?)),
                _ => {
                    return Err(
                        "--transport vn-net --server needs --token-key-file (dev server) or --tokens-file".to_owned(),
                    );
                }
            };
            Target::Udp {
                server,
                tokens,
                spread_sources: !a.no_spread_sources,
            }
        }
    };
    Ok(VnNetConfig {
        fleet,
        duration_s: a.duration,
        fps: a.fps,
        threads,
        target,
    })
}

fn write_key(path: &PathBuf, key: &[u8; 32]) -> Result<(), String> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // An existing file keeps its old mode on open: tighten it.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    writeln!(f, "{}", hex(key)).map_err(|e| format!("{}: {e}", path.display()))
}

fn cmd_serve_dev(a: &ServeDevArgs) -> Result<(), (u8, String)> {
    let addr = resolve(&a.bind).map_err(|e| (2u8, e))?;
    if !addr.ip().is_loopback() {
        return Err((
            2,
            "serve-dev binds loopback only: its dev tokens are loopback-only (vn_net::DevTokenMint)".to_owned(),
        ));
    }
    let spawn_points = match a.bots {
        Some(n) if n > 0 => {
            let scenario: Scenario = a.scenario.parse().map_err(|e| (2u8, format!("{e}")))?;
            let map = Arc::new(load_map(a.map.as_ref()).map_err(|e| (2u8, e))?);
            let world = MockWorld::new(map, scenario, n.min(MAX_BOTS), a.seed)
                .map_err(|e| (2u8, e.to_string()))?;
            world.agents().iter().map(|ag| ag.pos().to_vec3()).collect()
        }
        _ => Vec::new(),
    };
    let mut key = [0u8; 32];
    rand::Rng::fill_bytes(&mut rand::make_rng::<rand::rngs::StdRng>(), &mut key);
    let mut route = [0u8; 32];
    rand::Rng::fill_bytes(&mut rand::make_rng::<rand::rngs::StdRng>(), &mut route);
    write_key(&a.key_out, &key).map_err(|e| (1u8, e))?;
    let (sock, rcvbuf) =
        bind_udp(addr, DEFAULT_RCVBUF).map_err(|e| (1u8, format!("bind {addr}: {e}")))?;
    let server = UdpDevServer::spawn_on(
        sock,
        DevServerConfig {
            npcs: a.npcs.min(256),
            v_max: vn_bot::vnnet::BOT_V_MAX,
            max_sessions: a.max_sessions.max(1),
            max_visible_avatars: a.max_visible,
            token_key: key,
            route_key: route,
            rng_seed: None,
            spawn_points,
            ..DevServerConfig::default()
        },
    )
    .map_err(|e| (1u8, format!("vn-bot: {e}")))?;
    eprintln!(
        "vn-bot serve-dev: dev-server double (vn-net endpoint, test fixture, not vn-server) on udp://{} \
         (receive buffer {rcvbuf} B); connect-token key in {}",
        server.addr(),
        a.key_out.display()
    );
    let until = a
        .duration
        .map(|d| std::time::Instant::now() + Duration::from_secs_f64(d));
    while until.is_none_or(|u| std::time::Instant::now() < u) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let (s, n) = server.stop();
    outln!(
        "serve-dev: sessions {} (closed {}), owner accepted {} rejected {}, snapshots {} records {}, refused sends {}, \
         udp send drops {} (retried {}), rx queue drops {}; vn-net: datagrams in {} out {}, dropped auth {} replay {} rate {} token_auth {}",
        s.sessions_opened,
        s.sessions_closed,
        s.owner_accepted,
        s.owner_rejected,
        s.snapshots,
        s.records,
        s.send_refused,
        s.udp_send_dropped,
        s.udp_send_retries,
        s.udp_rx_queue_dropped,
        n.datagrams_in,
        n.datagrams_out,
        n.dropped_auth,
        n.dropped_replay,
        n.dropped_rate,
        n.dropped_token_auth
    );
    Ok(())
}

fn cmd_serve(a: &ServeArgs) -> Result<(), (u8, String)> {
    let addr = resolve(&a.bind).map_err(|e| (2u8, e))?;
    let (socket, rcvbuf) =
        bind_udp(addr, DEFAULT_RCVBUF).map_err(|e| (1u8, format!("bind {addr}: {e}")))?;
    let local = socket.local_addr().map_err(|e| (1u8, e.to_string()))?;
    eprintln!(
        "vn-bot serve-echo: reference server (test double, unauthenticated) on udp://{local} (receive buffer {rcvbuf} B)"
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
        "  upstream expected {exp} received {rcv} lost {lost} late {late} dup {dup}; send errors {}; receive-queue drops {}",
        rep.send_errors,
        rep.rx_queue_dropped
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

fn cmd_cluster_stress(a: &ClusterStressArgs) -> Result<(), (u8, String)> {
    if a.players < 100 || a.players > 50_000 {
        return Err((
            2,
            format!("--players must be in 100..=50000, got {}", a.players),
        ));
    }
    let duration_s = (a.duration.round() as u64).max(1);
    let report = run_cluster_stress(&ClusterStressConfig {
        players: a.players,
        duration_s,
        nodes: a.nodes.max(2),
        seed: a.seed,
        realtime: !a.no_realtime,
        quiet: a.json,
        telemetry: a.telemetry,
    });
    if a.json {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| (1u8, format!("json encode failed: {e}")))?;
        outln!("{s}");
    }
    if report.all_invariants_passed {
        Ok(())
    } else {
        Err((1, "cluster stress invariant failure".to_owned()))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match &cli.cmd {
        Cmd::Run(a) => cmd_run(a),
        Cmd::ServeEcho(a) => cmd_serve(a),
        Cmd::ServeDev(a) => cmd_serve_dev(a),
        Cmd::ClusterStress(a) => cmd_cluster_stress(a),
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
