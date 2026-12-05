// SPDX-License-Identifier: MIT OR Apache-2.0
//! The command line.
//!
//! ```text
//! vn-server run [--profile dev|production] [--data-dir DIR] [--lan] [--bind ADDR] [--workers N]
//!               [--dev-tokens] [--children] [--duration SECS] [--stats-out FILE] [--seed-abort CHILD@SECS]
//! vn-server self-test [--json]          # the I5 sandbox probe (Linux), fail closed
//! vn-server child ...                   # internal: a child of the supervisor (never run by hand)
//! ```
//!
//! `vn dev` runs `vn-server run --profile dev [--lan] [--data-dir <dir>]`. Exit codes: 0 ok, 1 runtime failure,
//! 2 usage or configuration error.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use crate::config::{self, Overrides, Profile, RunConfig};

/// vn-server: the ViNetwork world server (one binary; roles as libraries).
#[derive(Debug, Parser)]
#[command(name = "vn-server", version, about)]
pub struct Cli {
    /// Log filter (tracing `EnvFilter` syntax; default `info`, or $VN_LOG).
    #[arg(long, global = true)]
    pub log: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a world.
    Run(RunArgs),
    /// Run the I5 sandbox self-test in a sandboxed child and report it (Linux).
    SelfTest {
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Internal: a supervised child (started by the supervisor only).
    #[command(hide = true)]
    Child(crate::child::ChildArgs),
    /// Internal: a plugin worker of the one-process dev layout (started by its plugin host only).
    #[command(hide = true)]
    PluginWorker,
    /// Restore a `vn admin backup` archive into a stopped world with fresh data directories (ADR-0008 §D6).
    Restore {
        /// World directory (default: $VN_DATA_DIR, else ./vn-data).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// The archive (`data/backups/vnbak-….vnbak`), signed by the world's backup key.
        #[arg(long)]
        from: PathBuf,
        /// Profile of the world (default: the world's, else production).
        #[arg(long)]
        profile: Option<String>,
        /// Also trust archives signed by this backup public key (64 hex digits, or a file holding them); the
        /// world's own key (`secrets/store/backup.key`) is always trusted when present. Repeatable.
        #[arg(long = "trust-key", value_name = "HEX|FILE")]
        trust_key: Vec<String>,
        /// Restore an archive older than the newest snapshot this world wrote or restored.
        #[arg(long)]
        force_older: bool,
    },
}

/// `run` options.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Profile (default: the world's, else production).
    #[arg(long)]
    profile: Option<String>,
    /// World directory (default: $VN_DATA_DIR, else ./vn-data).
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Dev profile: allow a non-loopback bind.
    #[arg(long)]
    lan: bool,
    /// Edge UDP bind (overrides `[edge] bind`).
    #[arg(long)]
    bind: Option<SocketAddr>,
    /// Cell workers (default `max(2, cores − 2)`).
    #[arg(long)]
    workers: Option<u32>,
    /// Production with a loopback bind: accept dev tokens (`run/dev/token.key`) for local testing; never public.
    #[arg(long)]
    dev_tokens: bool,
    /// Dev profile: run the production child layout (supervisor + children) instead of one process.
    #[arg(long)]
    children: bool,
    /// Stop after this many seconds (tests, benchmarks).
    #[arg(long)]
    duration: Option<f64>,
    /// Write a JSON summary (tick statistics, counters) here at exit.
    #[arg(long)]
    stats_out: Option<PathBuf>,
    /// Test hook (child layout only): abort CHILD (e.g. `sim-0`, or `sim` for the cell worker hosting the most
    /// entities) inside its next owner update, SECS seconds after every child is ready. The crash ring attributes
    /// the abort; `cm` quarantines the session (ADR-0001 I3).
    #[arg(long, value_name = "CHILD@SECS")]
    seed_abort: Option<String>,
    /// Multi-host mode: comma-separated roles to run on this host (ADR-0014 §D2).
    #[arg(long, value_delimiter = ',')]
    roles: Vec<String>,
    /// Multi-host mode: CA host cluster listener address (`ip:port`) to join.
    #[arg(long)]
    join: Option<SocketAddr>,
    /// Multi-host mode: path to out-of-band join bundle file (never pass the secret on argv; ADR-0014 §D3).
    #[arg(long)]
    join_file: Option<PathBuf>,
    /// Standalone host mode without a supervisor (never for script roles or `ca`; ADR-0014 §D2).
    #[arg(long)]
    no_supervisor: bool,
}

fn init_tracing(filter: Option<&str>) {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    let f = filter
        .map(str::to_owned)
        .or_else(|| std::env::var("VN_LOG").ok())
        .unwrap_or_else(|| "info".to_owned());
    // The fmt layer has the `--log` filter; the security layer has its own target filter (crate::seclog), so a quiet
    // log never hides a security event.
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
                .with_filter(tracing_subscriber::EnvFilter::new(f)),
        )
        .with(crate::seclog::layer())
        .try_init();
}

/// Entry point.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Child(a) => crate::child::main(a, cli.log.as_deref()),
        Command::PluginWorker => crate::plugins::worker_main(),
        Command::SelfTest { json } => {
            init_tracing(cli.log.as_deref());
            crate::supervisor::self_test_command(json)
        }
        Command::Restore {
            data_dir,
            from,
            profile,
            trust_key,
            force_older,
        } => {
            init_tracing(cli.log.as_deref());
            let mut opts = crate::backup::RestoreOptions {
                trust_keys: Vec::with_capacity(trust_key.len()),
                force_older,
            };
            for k in &trust_key {
                match crate::backup::parse_trust_key(k) {
                    Ok(k) => opts.trust_keys.push(k),
                    Err(m) => {
                        eprintln!("vn-server: restore: {m}");
                        return ExitCode::from(2);
                    }
                }
            }
            let a = RunArgs {
                profile,
                data_dir,
                lan: false,
                bind: None,
                workers: None,
                dev_tokens: false,
                children: false,
                duration: None,
                stats_out: None,
                seed_abort: None,
                roles: Vec::new(),
                join: None,
                join_file: None,
                no_supervisor: false,
            };
            let cfg = match resolve(&a) {
                Ok(c) => c,
                Err(RunError::Usage(m)) => {
                    eprintln!("vn-server: {m}");
                    return ExitCode::from(2);
                }
                Err(RunError::Failed(e)) => {
                    eprintln!("vn-server: {e:#}");
                    return ExitCode::from(1);
                }
            };
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("vn-server: runtime: {e}");
                    return ExitCode::from(1);
                }
            };
            match rt.block_on(crate::backup::restore(
                &cfg.world_dir,
                cfg.world,
                cfg.partitions,
                &from,
                &opts,
            )) {
                Ok(s) => {
                    println!(
                        "restored: {} cells, snapshot {} ms ({}, age {}), signed by key {}, SessionId floor {}{}; \
                         start the world normally",
                        s.cells,
                        s.snapshot_unix_ms,
                        crate::backup::fmt_utc(s.snapshot_unix_ms),
                        crate::backup::fmt_age(s.age_ms),
                        s.signer,
                        s.session_floor,
                        if s.older_than_newest {
                            " (older than the newest snapshot: --force-older)"
                        } else {
                            ""
                        }
                    );
                    ExitCode::SUCCESS
                }
                Err(e @ crate::backup::RestoreError::Refused(_)) => {
                    eprintln!("vn-server: restore refused (nothing was changed): {e}");
                    ExitCode::from(2)
                }
                Err(e @ crate::backup::RestoreError::Failed(_)) => {
                    eprintln!(
                        "vn-server: restore failed: {e}. The world does not start until a restore completes \
                         (data/{}); run the restore again",
                        crate::backup::MARKER_FILE
                    );
                    ExitCode::from(1)
                }
            }
        }
        Command::Run(a) => {
            init_tracing(cli.log.as_deref());
            match run(a) {
                Ok(()) => ExitCode::SUCCESS,
                Err(RunError::Usage(m)) => {
                    eprintln!("vn-server: {m}");
                    ExitCode::from(2)
                }
                Err(RunError::Failed(e)) => {
                    eprintln!("vn-server: {e:#}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

enum RunError {
    Usage(String),
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for RunError {
    fn from(e: anyhow::Error) -> Self {
        RunError::Failed(e)
    }
}

fn resolve(a: &RunArgs) -> Result<RunConfig, RunError> {
    let profile = match a.profile.as_deref() {
        None => None,
        Some(p) => Some(Profile::parse(p).ok_or_else(|| {
            RunError::Usage(format!("--profile must be dev or production, got {p:?}"))
        })?),
    };
    let dir = a
        .data_dir
        .clone()
        .or_else(|| std::env::var_os("VN_DATA_DIR").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("vn-data"));
    std::fs::create_dir_all(&dir)
        .map_err(|e| RunError::Usage(format!("{}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let o = Overrides {
        profile,
        bind: a.bind,
        lan: a.lan,
        workers: a.workers,
        dev_tokens: a.dev_tokens,
        single_process: a.children.then_some(false),
        roles: a.roles.clone(),
        join: a.join,
        join_file: a.join_file.clone(),
        no_supervisor: a.no_supervisor,
    };
    config::resolve(&dir, &o).map_err(|e| RunError::Usage(e.to_string()))
}

fn run(a: RunArgs) -> Result<(), RunError> {
    let cfg = resolve(&a)?;
    // W6code-4: a world whose restore did not complete never starts.
    crate::backup::refuse_incomplete_restore(&cfg.world_dir).map_err(RunError::Usage)?;
    let seed_abort = match a.seed_abort.as_deref() {
        None => None,
        Some(_) if cfg.single_process => {
            return Err(RunError::Usage(
                "--seed-abort needs the child layout (--children or the production profile)"
                    .to_owned(),
            ));
        }
        Some(s) => Some(crate::supervisor::parse_seed_abort(s).map_err(RunError::Usage)?),
    };
    let duration = match a.duration {
        Some(d) if d.is_finite() && d > 0.0 && d <= 30.0 * 86_400.0 => {
            Some(Duration::from_secs_f64(d))
        }
        Some(d) => return Err(RunError::Usage(format!("--duration {d} is out of range"))),
        None => None,
    };
    if cfg.single_process {
        run_single(&cfg, duration, a.stats_out.as_deref())
    } else {
        crate::supervisor::run(
            &cfg,
            duration,
            a.stats_out.as_deref(),
            crate::supervisor::Options { seed_abort },
        )
        .map_err(RunError::Failed)
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, RunError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("vn-server")
        .build()
        .map_err(|e| RunError::Failed(e.into()))
}

/// Waits for Ctrl-C, SIGTERM or `duration`.
pub async fn wait_for_stop(duration: Option<Duration>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    let timer = async {
        match duration {
            Some(d) => tokio::time::sleep(d).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
        _ = timer => {}
    }
}

fn run_single(
    cfg: &RunConfig,
    duration: Option<Duration>,
    stats_out: Option<&std::path::Path>,
) -> Result<(), RunError> {
    let rt = runtime()?;
    // The one process writes its own security log (threat model §9) and applies the world cap to it.
    let _seclog = crate::seclog::install(
        cfg.world.get(),
        None,
        "dev",
        "all",
        vn_seclog::Sink::Dir(crate::seclog::dir(&cfg.world_dir)),
        None,
    )
    .map_err(|e| RunError::Failed(anyhow::anyhow!("{e}")))?;
    let prune_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    crate::seclog::spawn_pruner(cfg.world_dir.clone(), prune_stop.clone());
    let _stop_pruner = StopOnDrop(prune_stop);
    rt.block_on(async {
        let c = crate::dev::start(cfg).await?;
        eprintln!(
            "vn-server {}: world {:016x} (--world-id {}) on udp://{} | {} cell workers, {} Cells | profile {} (one process, in-process bus, serialize always)",
            env!("CARGO_PKG_VERSION"),
            c.world.get(),
            c.world.get(),
            c.addr,
            c.workers.len(),
            c.world_map.cell_count(),
            cfg.profile.as_str(),
        );
        eprintln!(
            "  dev connect-token key: {}\n  bots: vn-bot run --transport vn-net --server {} --token-key-file {} --world-id {} -n 200",
            c.token_key_path.display(),
            c.addr,
            c.token_key_path.display(),
            c.world.get()
        );
        // The entity census every second, the same line as the supervisor's in the child layout.
        let mut census = tokio::time::interval(Duration::from_secs(1));
        census.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let stop = wait_for_stop(duration);
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = census.tick() => crate::dev::log_census(&c.workers),
            }
        }
        let summary = crate::summary::Summary::of_dev(&c);
        eprintln!("vn-server: stopping; {}", summary.line());
        if let Some(p) = stats_out {
            std::fs::write(p, summary.to_json()).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
        }
        tokio::task::spawn_blocking(move || c.shutdown())
            .await
            .map_err(|e| anyhow::anyhow!("shutdown: {e}"))?;
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

/// Sets the flag when dropped (stops a helper thread at the end of a run).
struct StopOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}
