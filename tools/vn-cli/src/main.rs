// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn`: the ViNetwork command-line tool (contracts rev 3 §4.1 subcommands; §5.18 management CLI).
//!
//! | Subcommand | State |
//! |---|---|
//! | `vn new <template> <name>` | a resource from `sdk/templates` (`luau-basic`, `ts-basic`, `mixed`), or a standalone native plugin project built against the located SDK (`plugin-rust`, `plugin-cpp`) ([`template`]) |
//! | `vn build [dir]` | a deterministic source-only bundle: vn-tsc per TS side, Luau compile check, toolchain digests, operator signature when a key is configured ([`bundle`]) |
//! | `vn check [dir]` | manifest, capabilities, API version, schema lint, TS types and lints, Luau check, without writing ([`bundle`]) |
//! | `vn verify [dir]` | rebuilds from source, requires the shipped bundle byte for byte, attests it in `resources.lock` ([`verify`]) |
//! | `vn world init` | creates a world: WorldId, offline root CA, secrets and data directories, default config ([`world`]) |
//! | `vn dev` | starts `vn-server run --profile dev`; reports clearly when that profile does not exist yet |
//! | `vn doctor` | local checks: permissions, root key placement, bind exposure, inline secrets in config, environment and argv, Landlock ABI, `vn-server self-test`; `--hosting` (uid, groups, tenants, filesystem, secret modes, Yama, seccomp, cgroup) and `--exposure` (front, listeners, relays, egress, DNS, CAA) ([`doctor`]) |
//! | `vn deploy render`, `vn deploy lint` | a world's overlay for the generic manifests in `deploy/`, and a lint of deployment files; bare `vn deploy` (the resource rollout) is TODO(M3) ([`deploy`]) |
//! | `vn backup`, `vn restore` | `backup` over the world's vn-mgmt (archive digest checked, `--out`); `restore` checks a stopped world with fresh data directories, then runs `vn-server restore` ([`backup`]) |
//! | `vn admin status`, `top`, `sessions [list\|kick]`, `leases`, `partitions` | `vn_mgmt::MgmtClient` over the local socket ([`admin`]) |
//! | `vn admin logs`, `vn admin stop` | client side done; reported as TODO(M2) while the world's vn-mgmt does not serve them |
//! | everything else | explicit `TODO(Mx)` message naming the milestone and the spec section ([`todo`]) |
//!
//! Exit codes: 0 success, 1 failure, 2 usage error, 3 not implemented yet.

mod admin;
mod backup;
mod bundle;
mod cluster;
mod codec;
mod deploy;
mod dev;
mod diag;
mod doctor;
mod luau;
mod resource;
mod schema;
mod sdk;
mod sign;
mod template;
mod todo;
mod tsc;
mod typings;
mod verify;
mod world;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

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

/// Exit code for "not implemented yet".
const EXIT_TODO: u8 = 3;

#[derive(Debug, Parser)]
#[command(
    name = "vn",
    version,
    about = "ViNetwork command-line tool",
    propagate_version = true
)]
struct Cli {
    /// World data directory (default: $VN_DATA_DIR, else ./vn-data).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Create a resource from a template (sdk/templates: luau-basic, ts-basic, mixed).
    New(NewArgs),
    /// Build a resource bundle: vn-tsc for TypeScript, the Luau compile check, toolchain digests, operator signature.
    Build(BuildArgs),
    /// Check a resource: manifest, capabilities, API version, schema, TypeScript types and lints, Luau.
    Check(CheckArgs),
    /// Rebuild a bundle from its source, require it byte for byte, and attest it in resources.lock.
    Verify(VerifyArgs),
    /// Start vn-server in the dev profile (loopback only unless --lan).
    Dev(DevArgs),
    /// Hosting artefacts: render a world's systemd, Compose or Kubernetes files; lint deployment files. Without a
    /// subcommand: the resource rollout to a running world (TODO(M3)).
    Deploy(DeployArgs),
    /// World lifecycle.
    World {
        #[command(subcommand)]
        cmd: WorldCmd,
    },
    /// Cluster membership.
    Cluster {
        #[command(subcommand)]
        cmd: ClusterCmd,
    },
    /// Online consistent snapshot of the framework store (the world's vn-mgmt `backup`: a signed vnbak/1 archive).
    Backup(BackupArgs),
    /// Restore a stopped world with fresh data directories from a backup (runs `vn-server restore`).
    Restore(RestoreArgs),
    /// Management commands over the local socket.
    Admin(AdminArgs),
    /// Native plugin tooling.
    Plugin {
        #[command(subcommand)]
        cmd: PluginCmd,
    },
    /// Local checks: permissions, root key placement, bind exposure, inline secrets (config, environment, argv),
    /// sandbox self-test.
    Doctor(DoctorArgs),
}

#[derive(Debug, Args)]
struct DeployArgs {
    #[command(subcommand)]
    cmd: Option<DeployCmd>,
}

#[derive(Debug, Subcommand)]
enum DeployCmd {
    /// Write the generic manifests plus this world's overlay (ports, names, limits) from its world.toml.
    Render(DeployRenderArgs),
    /// Flag settings that defeat the sandbox or the tenant rules in Dockerfiles, Compose/Kubernetes YAML and systemd
    /// units (no path: the manifests built into vn).
    Lint {
        /// Files or directories.
        paths: Vec<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct DeployRenderArgs {
    /// systemd, compose or k8s.
    target: String,
    /// Output directory (default: ./vn-deploy-<target>).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Image reference for compose and k8s (pin a digest in production).
    #[arg(long, default_value = deploy::render::DEFAULT_IMAGE)]
    image: String,
    /// The world's uid inside the container (compose, k8s).
    #[arg(long, default_value_t = deploy::render::DEFAULT_UID)]
    uid: u32,
    /// The world's OS user (systemd; default vn-<world>).
    #[arg(long)]
    user: Option<String>,
    /// Memory limit of the world (e.g. 8G).
    #[arg(long, default_value = deploy::render::DEFAULT_MEMORY)]
    memory: String,
    /// Process and thread limit of the world.
    #[arg(long, default_value_t = deploy::render::DEFAULT_PIDS)]
    pids: u32,
    /// Replace files rendered before.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct NewArgs {
    /// Template: luau-basic, ts-basic, mixed (resources); plugin-rust, plugin-cpp (native plugins, need the SDK).
    template: Option<String>,
    /// Resource name, <namespace>-<name> (e.g. acme-hello).
    name: Option<String>,
    /// Parent directory of the new resource (default: the current directory).
    #[arg(long)]
    dir: Option<PathBuf>,
    /// Publisher id written into the manifest (default: the name's namespace).
    #[arg(long)]
    publisher: Option<String>,
    /// Read templates from this directory instead of the ones built into `vn`.
    #[arg(long)]
    templates: Option<PathBuf>,
    /// List the templates.
    #[arg(long)]
    list: bool,
    /// SDK root (default: $VN_SDK_DIR, else the checkout `vn` was built from).
    #[arg(long)]
    sdk: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct BuildArgs {
    /// Resource directory (default: .).
    path: Option<PathBuf>,
    /// Output directory (default: <resource>/dist).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Operator key (Ed25519 PKCS#8 PEM, mode 0600) to sign the bundle (default: $VN_OPERATOR_KEY_FILE).
    #[arg(long)]
    key: Option<PathBuf>,
    /// SDK root (default: $VN_SDK_DIR, else the checkout `vn` was built from).
    #[arg(long)]
    sdk: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// Resource directory (default: .).
    path: Option<PathBuf>,
    /// SDK root (default: $VN_SDK_DIR, else the checkout `vn` was built from).
    #[arg(long)]
    sdk: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Resource source directory (default: .).
    path: Option<PathBuf>,
    /// The shipped bundle (default: <resource>/dist).
    #[arg(long)]
    bundle: Option<PathBuf>,
    /// Operator key that signs the attestation (default: $VN_OPERATOR_KEY_FILE); without one nothing is attested.
    #[arg(long)]
    key: Option<PathBuf>,
    /// The resources.lock to write the attestation into (default: ./resources.lock).
    #[arg(long)]
    lock: Option<PathBuf>,
    /// SDK root (default: $VN_SDK_DIR, else the checkout `vn` was built from).
    #[arg(long)]
    sdk: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct BackupArgs {
    /// Output path, or - for stdout (default: keep the archive in <world>/data/backups/ only).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Include secrets (encrypted to an operator key; refused with --plaintext).
    #[arg(long)]
    secrets: bool,
    /// Include plugin data.
    #[arg(long)]
    plugin_data: bool,
    /// Write without encryption (backups hold personal data; `vn doctor` warns).
    #[arg(long)]
    plaintext: bool,
    /// Management socket (default: $VN_MGMT_SOCKET, else <data dir>/run/mgmt/mgmt.sock).
    #[arg(long)]
    socket: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RestoreArgs {
    /// Backup to restore.
    from: Option<PathBuf>,
    /// An old data directory whose id high-water marks also count (ADR-0008 §D6).
    #[arg(long)]
    from_live: Option<PathBuf>,
    /// Management socket that must not answer (default: <data dir>/run/mgmt/mgmt.sock).
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Profile of the world, passed to `vn-server restore` (default: the world's).
    #[arg(long)]
    profile: Option<String>,
    /// Also trust archives signed by this backup public key (64 hex digits, or a file holding them); repeatable.
    /// Passed to `vn-server restore` (W6secu-15: by default only the world's own backup key is trusted).
    #[arg(long = "trust-key", value_name = "HEX|FILE")]
    trust_key: Vec<String>,
    /// Restore an archive older than the newest snapshot this world wrote or restored (rolls the world back
    /// further). Passed to `vn-server restore`.
    #[arg(long)]
    force_older: bool,
    /// vn-server binary (default: $VN_SERVER_BIN, next to `vn`, then $PATH).
    #[arg(long)]
    server_bin: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Hosting checks: world uid and groups, other tenants, filesystem, secret modes, Yama, seccomp, cgroup limits.
    #[arg(long)]
    hosting: bool,
    /// Exposure checks: front, live listeners, relay pools, direct egress, DNS and CAA (from <world>/deploy.toml).
    #[arg(long)]
    exposure: bool,
    /// vn-server binary for the sandbox self-test (default: $VN_SERVER_BIN, next to `vn`, then $PATH).
    #[arg(long)]
    server_bin: Option<PathBuf>,
    /// Skip `vn-server self-test`.
    #[arg(long)]
    no_self_test: bool,
}

#[derive(Debug, Args)]
struct DevArgs {
    /// Allow LAN binds (default: loopback only).
    #[arg(long)]
    lan: bool,
    /// vn-server binary (default: $VN_SERVER_BIN, next to `vn`, then $PATH).
    #[arg(long)]
    server_bin: Option<PathBuf>,
    /// Extra arguments for vn-server (after --).
    #[arg(last = true)]
    extra: Vec<OsString>,
}

#[derive(Debug, Subcommand)]
enum WorldCmd {
    /// Create a new world: WorldId, offline root CA, secrets and data directories, default config.
    Init(WorldInitArgs),
}

#[derive(Debug, Args)]
struct WorldInitArgs {
    /// World name (a-z, 0-9, '-', '_'; default: "world").
    name: Option<String>,
    /// World directory (default: --data-dir, $VN_DATA_DIR, else ./vn-data).
    #[arg(long)]
    dir: Option<PathBuf>,
    /// Store partitions, fixed for the life of the world (power of two, 4-256; ADR-0008 §D5).
    #[arg(long, default_value_t = world::DEFAULT_PARTITIONS)]
    partitions: u32,
    /// Profile written into the config.
    #[arg(long, value_enum, default_value_t = ProfileArg::Production)]
    profile: ProfileArg,
    /// Where the offline root CA key goes: a new file outside the world directory, or - to print it once on stdout.
    /// Required for production worlds; dev worlds default to <world>/offline/root-ca.key.pem.
    #[arg(long)]
    root_key_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ProfileArg {
    Dev,
    Production,
}

#[derive(Debug, Subcommand)]
enum ClusterCmd {
    /// Issue a single-use MAC-bound host join bundle (ADR-0014 §D3).
    Enroll {
        /// Roles the host may run (comma-separated, e.g. cell-worker,gateway).
        #[arg(long, value_delimiter = ',')]
        roles: Vec<String>,
        /// Optional trust domain hint (validated if supplied; host grants may span domains per ADR-0014 §D2).
        #[arg(long)]
        domain: Option<String>,
        /// Pinned host Ed25519 public-key SHA-256 hex (mandatory when --roles includes a core role).
        #[arg(long)]
        host_key: Option<String>,
        /// Token TTL in seconds (default 600, max 900).
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// Write the join bundle to a new 0600 file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect, drain or revoke cluster hosts.
    Nodes {
        #[command(subcommand)]
        cmd: ClusterNodesCmd,
    },
    /// Manage off-site relays.
    Relays {
        #[command(subcommand)]
        cmd: ClusterRelaysCmd,
    },
    /// Manage Raft consensus voters (cell-manager or store partitions).
    Voters {
        #[command(subcommand)]
        cmd: VotersCmd,
    },
}

#[derive(Debug, Subcommand)]
enum ClusterNodesCmd {
    /// List registered hosts and live children.
    List {
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Drain a host before maintenance or decommission.
    Drain {
        /// HostId (32 hex characters).
        host_id: String,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Permanently revoke a host and deny-list all of its NodeIds.
    Revoke {
        /// HostId (32 hex characters).
        host_id: String,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ClusterRelaysCmd {
    /// Register an off-site relay by endpoint and bootstrap TLS fingerprint.
    Add {
        /// Relay endpoint (host:port).
        endpoint: String,
        /// Relay bootstrap certificate SHA-256 fingerprint (64 hex chars).
        #[arg(long)]
        fingerprint: String,
        /// Optional region tag (e.g. eu-west).
        #[arg(long)]
        region: Option<String>,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum VotersCmd {
    /// Add a voter to a Raft group.
    Add {
        /// NodeId.
        node: String,
        /// Raft group (`cm` or `store:<partition>`, default `cm`).
        #[arg(long, default_value = "cm")]
        group: String,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Remove a voter from a Raft group.
    Remove {
        /// NodeId.
        node: String,
        /// Raft group (`cm` or `store:<partition>`, default `cm`).
        #[arg(long, default_value = "cm")]
        group: String,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PluginCmd {
    /// Run a plugin's generated fuzz harness (TODO(M3)).
    Fuzz {
        /// Plugin path.
        plugin: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct AdminArgs {
    /// Management socket (default: $VN_MGMT_SOCKET, else <data dir>/run/mgmt/mgmt.sock).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Print the raw JSON result.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: AdminCmd,
}

#[derive(Debug, Subcommand)]
enum AdminCmd {
    /// World status.
    Status,
    /// Resource monitor (CPU, memory, tick time per child, cell and resource).
    Top {
        /// Refresh interval (seconds).
        #[arg(long, default_value_t = 1.0)]
        interval: f64,
        /// Stop after this many refreshes (0 = until interrupted).
        #[arg(long, default_value_t = 0)]
        iterations: u64,
        /// Most rows.
        #[arg(long, default_value_t = admin::DEFAULT_LIMIT)]
        limit: u32,
    },
    /// Live sessions: list (default) or kick.
    Sessions(SessionsArgs),
    /// Cell and fenced leases.
    Leases {
        /// Only this Cell.
        #[arg(long)]
        cell: Option<u32>,
    },
    /// Keyed-service partition maps.
    Partitions,
    /// Hot-reload the world's resources from `<world>/resources/` (dev; every changed one, or only RESOURCE).
    Reload {
        /// Only this resource.
        resource: Option<String>,
    },
    /// Tail the world's logs.
    Logs {
        /// Most entries per request.
        #[arg(long, default_value_t = admin::DEFAULT_LIMIT)]
        limit: u32,
        /// Only this child (cm, edge, sim-0, ...).
        #[arg(long)]
        child: Option<String>,
        /// Keep polling for new entries.
        #[arg(long, short)]
        follow: bool,
        /// Poll interval with --follow (seconds).
        #[arg(long, default_value_t = 1.0)]
        interval: f64,
    },
    /// Planned stop: drain sessions and write a final checkpoint at a tick barrier (ADR-0008 §D4).
    Stop {
        /// Seconds the world may take to stop.
        #[arg(long, default_value_t = admin::DEFAULT_STOP_GRACE_S)]
        grace: u32,
        /// Reason for the audit log.
        #[arg(long)]
        reason: Option<String>,
        /// Confirm: stopping a world disconnects every player.
        #[arg(long)]
        yes: bool,
        /// Wait until the management socket is gone.
        #[arg(long)]
        wait: bool,
    },
    /// Verify an exported JSONL audit log and optional Ed25519-signed checkpoints (ADR-0007 §D7).
    VerifyAudit {
        /// Path to the JSONL audit log file.
        log: PathBuf,
        /// Optional path to a JSON file containing one `AuditCheckpoint` or an array of checkpoints.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Other management commands (resources, placement, deny, config, store, kv, privacy).
    #[command(external_subcommand)]
    Other(Vec<OsString>),
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
struct SessionsArgs {
    #[command(subcommand)]
    cmd: Option<SessionsCmd>,
    /// Most rows.
    #[arg(long, default_value_t = admin::DEFAULT_LIMIT)]
    limit: u32,
}

#[derive(Debug, Subcommand)]
enum SessionsCmd {
    /// List sessions.
    List {
        /// Most rows.
        #[arg(long, default_value_t = admin::DEFAULT_LIMIT)]
        limit: u32,
    },
    /// Kick a session (audited; J5).
    Kick {
        /// SessionId.
        session: u64,
        /// Reason (plain text, at most 256 bytes) for the audit log.
        #[arg(long)]
        reason: Option<String>,
    },
}

enum Failure {
    Error(String),
    Todo(String),
}

fn todo(command: &str) -> Failure {
    match todo::find(command) {
        Some(t) => Failure::Todo(t.message()),
        None => Failure::Error(format!("vn {command}: unknown command")),
    }
}

fn check_interval(flag: &str, interval: f64) -> Result<Duration, Failure> {
    if interval.is_finite() && (0.1..=3600.0).contains(&interval) {
        Ok(Duration::from_secs_f64(interval))
    } else {
        Err(Failure::Error(format!(
            "vn admin: {flag} must be in [0.1, 3600] s"
        )))
    }
}

fn admin_fail(e: admin::AdminError) -> Failure {
    match e {
        admin::AdminError::Unsupported(_) | admin::AdminError::NotServed(_) => {
            Failure::Todo(e.to_string())
        }
        admin::AdminError::Usage(m) => Failure::Error(format!("vn admin: {m}")),
        other => Failure::Error(format!("vn admin: {other}")),
    }
}

fn print_value(json: bool, v: &serde_json::Value, render: fn(&serde_json::Value) -> String) {
    if json {
        outln!("{v:#}");
    } else {
        out!("{}", render(v));
    }
}

fn cmd_admin(cli_data_dir: Option<&PathBuf>, a: &AdminArgs) -> Result<(), Failure> {
    let env_sock = std::env::var("VN_MGMT_SOCKET").ok();
    let env_dir = std::env::var("VN_DATA_DIR").ok();
    let path = admin::socket_path(
        a.socket.as_deref(),
        env_sock.as_deref(),
        cli_data_dir.map(PathBuf::as_path),
        env_dir.as_deref(),
    );
    run_admin(&path, a)
}

fn run_admin(path: &std::path::Path, a: &AdminArgs) -> Result<(), Failure> {
    // Validate everything that can be validated before connecting.
    match &a.cmd {
        AdminCmd::Other(args) => {
            let first = args
                .first()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            return Err(todo(&format!("admin {first}")));
        }
        AdminCmd::Stop { yes: false, .. } => {
            return Err(Failure::Error(
                "vn admin stop: stopping a world disconnects every player; re-run with --yes"
                    .to_owned(),
            ));
        }
        AdminCmd::Stop { grace, .. } if *grace > admin::MAX_STOP_GRACE_S => {
            return Err(Failure::Error(format!(
                "vn admin stop: --grace must be at most {} s",
                admin::MAX_STOP_GRACE_S
            )));
        }
        AdminCmd::Stop { reason, .. }
        | AdminCmd::Sessions(SessionsArgs {
            cmd: Some(SessionsCmd::Kick { reason, .. }),
            ..
        }) => {
            admin::check_reason(reason.as_deref()).map_err(admin_fail)?;
        }
        AdminCmd::Top {
            interval, limit, ..
        }
        | AdminCmd::Logs {
            interval, limit, ..
        } => {
            check_interval("--interval", *interval)?;
            admin::check_limit(*limit).map_err(admin_fail)?;
        }
        AdminCmd::Sessions(SessionsArgs {
            cmd: Some(SessionsCmd::List { limit }),
            ..
        })
        | AdminCmd::Sessions(SessionsArgs { cmd: None, limit }) => {
            admin::check_limit(*limit).map_err(admin_fail)?;
        }
        AdminCmd::Status | AdminCmd::Leases { .. } | AdminCmd::Partitions => {}
        AdminCmd::VerifyAudit { log, checkpoint } => {
            let jsonl = std::fs::read_to_string(log).map_err(|e| {
                Failure::Error(format!(
                    "vn admin verify-audit: cannot read {}: {e}",
                    log.display()
                ))
            })?;
            let checkpoints: Vec<vn_mgmt::AuditCheckpoint> = match checkpoint {
                Some(cp_path) => {
                    let raw = std::fs::read_to_string(cp_path).map_err(|e| {
                        Failure::Error(format!(
                            "vn admin verify-audit: cannot read {}: {e}",
                            cp_path.display()
                        ))
                    })?;
                    if raw.trim_start().starts_with('[') {
                        serde_json::from_str(&raw).map_err(|e| {
                            Failure::Error(format!(
                                "vn admin verify-audit: invalid checkpoint array: {e}"
                            ))
                        })?
                    } else {
                        vec![serde_json::from_str(&raw).map_err(|e| {
                            Failure::Error(format!(
                                "vn admin verify-audit: invalid checkpoint JSON: {e}"
                            ))
                        })?]
                    }
                }
                None => Vec::new(),
            };
            let count = vn_mgmt::verify_audit_chain(&jsonl, &checkpoints, None, None)
                .map_err(|e| Failure::Error(format!("vn admin verify-audit: {e}")))?;
            if a.json {
                outln!(
                    "{}",
                    serde_json::json!({ "ok": true, "records": count, "checkpoints": checkpoints.len() })
                );
            } else {
                outln!(
                    "audit chain OK: {count} record(s), {} checkpoint(s) verified",
                    checkpoints.len()
                );
            }
            return Ok(());
        }
        AdminCmd::Reload { resource } => {
            if let Some(r) = resource
                && vn_types::ResourceId::new(r).is_err()
            {
                return Err(Failure::Error(format!(
                    "vn admin reload: {r:?} is not a resource name"
                )));
            }
        }
    }
    let mut c = admin::Admin::connect(path).map_err(admin_fail)?;
    match &a.cmd {
        AdminCmd::Status => {
            let v = c.status().map_err(admin_fail)?;
            print_value(a.json, &v, admin::render_status);
            Ok(())
        }
        AdminCmd::Top {
            interval,
            iterations,
            limit,
        } => {
            let pause = check_interval("--interval", *interval)?;
            let limit = admin::check_limit(*limit).map_err(admin_fail)?;
            let mut n = 0u64;
            loop {
                let v = c.top(limit).map_err(admin_fail)?;
                if a.json {
                    outln!("{v}");
                } else {
                    outln!("--- vn admin top ({}) ---", path.display());
                    out!("{}", admin::render_top(&v));
                }
                n = n.saturating_add(1);
                if *iterations != 0 && n >= *iterations {
                    return Ok(());
                }
                std::thread::sleep(pause);
            }
        }
        AdminCmd::Sessions(s) => match &s.cmd {
            None | Some(SessionsCmd::List { .. }) => {
                let limit = match &s.cmd {
                    Some(SessionsCmd::List { limit }) => *limit,
                    _ => s.limit,
                };
                let limit = admin::check_limit(limit).map_err(admin_fail)?;
                let v = c.sessions(limit).map_err(admin_fail)?;
                print_value(a.json, &v, |v| {
                    admin::render_table(v.as_array().map_or(&[][..], Vec::as_slice))
                });
                Ok(())
            }
            Some(SessionsCmd::Kick { session, reason }) => {
                let reason = admin::check_reason(reason.as_deref()).map_err(admin_fail)?;
                let v = c.kick(*session, reason.as_deref()).map_err(admin_fail)?;
                print_value(a.json, &v, |v| {
                    if v.get("kicked").and_then(serde_json::Value::as_bool) == Some(true) {
                        "kicked\n".to_owned()
                    } else {
                        "not kicked (session no longer live)\n".to_owned()
                    }
                });
                Ok(())
            }
        },
        AdminCmd::Leases { cell } => {
            let v = c.leases(*cell).map_err(admin_fail)?;
            print_value(a.json, &v, admin::render_leases);
            Ok(())
        }
        AdminCmd::Partitions => {
            let v = c.partitions().map_err(admin_fail)?;
            print_value(a.json, &v, admin::render_partitions);
            Ok(())
        }
        AdminCmd::Reload { resource } => {
            let v = c.reload(resource.as_deref()).map_err(admin_fail)?;
            print_value(a.json, &v, |v| {
                let list = |k: &str| {
                    v.get(k)
                        .and_then(serde_json::Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(serde_json::Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default()
                };
                let took = v
                    .get("took_ms")
                    .and_then(serde_json::Value::as_u64)
                    .map_or_else(|| "not every executor".to_owned(), |ms| format!("{ms} ms"));
                format!(
                    "generation {}: reloaded [{}] started [{}] stopped [{}]; applied by {}/{} executors in {took}\n{}",
                    v.get("generation")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                    list("reloaded"),
                    list("started"),
                    list("stopped"),
                    v.get("applied")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                    v.get("executors")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                    v.get("errors")
                        .and_then(serde_json::Value::as_array)
                        .map(|e| e
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(|e| format!("error: {e}\n"))
                            .collect::<String>())
                        .unwrap_or_default()
                )
            });
            Ok(())
        }
        AdminCmd::Logs {
            limit,
            child,
            follow,
            interval,
        } => {
            let pause = check_interval("--interval", *interval)?;
            let mut q = admin::LogsQuery {
                limit: admin::check_limit(*limit).map_err(admin_fail)?,
                child: child.clone(),
                after: None,
            };
            loop {
                let page = c.logs(&q).map_err(admin_fail)?;
                if a.json {
                    for e in &page.entries {
                        outln!("{}", serde_json::to_string(e).unwrap_or_default());
                    }
                } else {
                    out!("{}", admin::render_logs(&page));
                }
                if !*follow {
                    return Ok(());
                }
                q.after = Some(page.next);
                std::thread::sleep(pause);
            }
        }
        AdminCmd::Stop {
            grace,
            reason,
            wait,
            ..
        } => {
            let req = admin::StopRequest {
                grace_s: *grace,
                reason: admin::check_reason(reason.as_deref()).map_err(admin_fail)?,
            };
            let r = c.stop(&req).map_err(admin_fail)?;
            drop(c);
            if a.json {
                outln!("{}", serde_json::to_string(&r).unwrap_or_default());
            } else if r.stopping {
                outln!("stopping (grace {} s)", r.grace_s);
            } else {
                outln!("a stop is already in progress");
            }
            if *wait {
                // Grace plus a margin for the final checkpoint [INVENTED margin].
                let deadline = std::time::Instant::now()
                    + Duration::from_secs(u64::from(r.grace_s).saturating_add(30));
                while admin::socket_alive(path) {
                    if std::time::Instant::now() >= deadline {
                        return Err(Failure::Error(format!(
                            "vn admin stop: {} still answers after the grace period",
                            path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                if !a.json {
                    outln!("stopped");
                }
            }
            Ok(())
        }
        AdminCmd::VerifyAudit { .. } | AdminCmd::Other(_) => Ok(()),
    }
}

fn world_dir(cli_data_dir: Option<&PathBuf>, flag: Option<&PathBuf>) -> PathBuf {
    flag.or(cli_data_dir).cloned().unwrap_or_else(|| {
        std::env::var("VN_DATA_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map_or_else(|| PathBuf::from(admin::DEFAULT_DATA_DIR), PathBuf::from)
    })
}

fn cmd_world_init(cli_data_dir: Option<&PathBuf>, a: &WorldInitArgs) -> Result<(), Failure> {
    let dir = world_dir(cli_data_dir, a.dir.as_ref());
    let root_key = match &a.root_key_out {
        None => world::RootKeyOut::Default,
        Some(p) if p.as_os_str() == "-" => world::RootKeyOut::Stdout,
        Some(p) => world::RootKeyOut::File(p.clone()),
    };
    let to_stdout = root_key == world::RootKeyOut::Stdout;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let opts = world::InitOptions {
        world_dir: dir,
        name: a.name.clone().unwrap_or_else(|| "world".to_owned()),
        partitions: a.partitions,
        profile: match a.profile {
            ProfileArg::Dev => world::Profile::Dev,
            ProfileArg::Production => world::Profile::Production,
        },
        root_key,
        world_id: None,
        now: vn_types::UnixMillis::new(now),
    };
    let r = world::init(&opts).map_err(|e| Failure::Error(format!("vn world init: {e}")))?;
    // Self-check: the config just written parses and names this world.
    let written = std::fs::read_to_string(&r.config)
        .map_err(|e| Failure::Error(format!("vn world init: {}: {e}", r.config.display())))?;
    match world::WorldConfig::parse(&written) {
        Ok(c) if world::parse_world_id(&c.world.id) == Some(r.world) => {}
        Ok(_) => {
            return Err(Failure::Error(
                "vn world init: config self-check: world id mismatch".to_owned(),
            ));
        }
        Err(e) => {
            return Err(Failure::Error(format!(
                "vn world init: config self-check: {e}"
            )));
        }
    }
    let summary = format!(
        "world {} ({}, {}) created in {}\n  config:      {}\n  root cert:   {}\n  root key:    {}\n\
         The root CA key signs only intermediates; the running world never reads it. Keep it offline and secret:\n\
         whoever holds it can impersonate every node of this world. `vn doctor` reports a key left in the world\n\
         directory (a failure for production worlds).\n",
        world::world_id_hex(r.world),
        opts.name,
        opts.profile.as_str(),
        r.world_dir.display(),
        r.config.display(),
        r.root_cert.display(),
        r.root_key_file.as_ref().map_or_else(
            || "written to stdout".to_owned(),
            |p| p.display().to_string()
        ),
    );
    if to_stdout {
        eprint!("{summary}");
        if let Some(k) = &r.root_key_pem {
            out!("{}", k.as_str());
        }
    } else {
        out!("{summary}");
    }
    Ok(())
}

/// Prints findings to stderr (notes only with `notes`).
fn report(d: &diag::Diags, notes: bool) {
    for line in d.render().lines() {
        if notes || !line.starts_with("note:") {
            eprintln!("{line}");
        }
    }
}

fn locate_sdk(cmd: &str, flag: Option<&PathBuf>) -> Result<sdk::Sdk, Failure> {
    sdk::Sdk::locate(flag.map(PathBuf::as_path))
        .map_err(|e| Failure::Error(format!("vn {cmd}: {e}")))
}

fn work_dir(cmd: &str) -> Result<tempfile::TempDir, Failure> {
    tempfile::Builder::new()
        .prefix(&format!("vn-{cmd}-"))
        .tempdir()
        .map_err(|e| Failure::Error(format!("vn {cmd}: work directory: {e}")))
}

fn load_resource(
    cmd: &str,
    dir: &std::path::Path,
    exclude: &std::path::Path,
) -> Result<resource::Resource, Failure> {
    resource::Resource::load(dir, Some(exclude)).map_err(|d| {
        report(&d, false);
        Failure::Error(format!(
            "vn {cmd}: {} is not a buildable resource",
            dir.display()
        ))
    })
}

fn cmd_new(a: &NewArgs) -> Result<(), Failure> {
    let names = template::names().join(", ");
    if a.list {
        for n in template::names() {
            outln!("{n}");
        }
        return Ok(());
    }
    let (Some(t), Some(name)) = (&a.template, &a.name) else {
        return Err(Failure::Error(format!(
            "vn new: usage: vn new <template> <name>  (templates: {names}; names are <namespace>-<name>)"
        )));
    };
    let sdk = sdk::Sdk::locate(a.sdk.as_deref());
    let api = match sdk
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|s| s.api_version())
    {
        Ok(v) => v.to_string(),
        Err(_) => template::embedded_api(),
    };
    let vars = template::Vars::new(name, a.publisher.as_deref(), &api)
        .map_err(|e| Failure::Error(format!("vn new: {e}")))?;
    let target = a
        .dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(name);
    let sdk_root = sdk.as_ref().ok().map(|s| s.root.as_path());
    let (kind, written) = template::create(t, a.templates.as_deref(), &vars, &target, sdk_root)
        .map_err(|e| match &sdk {
            Err(why) if sdk_root.is_none() && e.contains("--sdk") => {
                Failure::Error(format!("vn new: {e} ({why})"))
            }
            _ => Failure::Error(format!("vn new: {e}")),
        })?;
    outln!(
        "created {} from template {t} ({} files)",
        target.display(),
        written.len()
    );
    match kind {
        template::Kind::Resource => {
            outln!("next: vn check {0} && vn build {0}", target.display());
        }
        template::Kind::PluginRust | template::Kind::PluginCpp => {
            if let Some(root) = sdk_root {
                outln!("built against the SDK at {}", root.display());
            }
            outln!(
                "this is the acme-garage example (WIT package acme:garage, which names the generated bindings): \
                 to rename the plugin, rename the package in wit/ and regenerate as its README.md describes"
            );
            if kind == template::Kind::PluginRust {
                outln!("next: cd {} && cargo test", target.display());
            } else {
                outln!(
                    "next: cmake -S {0} -B {0}/build && cmake --build {0}/build && ctest --test-dir {0}/build",
                    target.display()
                );
            }
        }
    }
    Ok(())
}

fn cmd_build(a: &BuildArgs) -> Result<(), Failure> {
    let sdk = locate_sdk("build", a.sdk.as_ref())?;
    let dir = a.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let out = a.out.clone().unwrap_or_else(|| dir.join("dist"));
    let key = sign::OperatorKey::configured(a.key.as_deref())
        .map_err(|e| Failure::Error(format!("vn build: {e}")))?;
    let res = load_resource("build", &dir, &out)?;
    let work = work_dir("build")?;
    let mut diags = diag::Diags::default();
    let built = bundle::build(&sdk, &res, work.path(), &mut diags);
    report(&diags, false);
    let Some(built) = built else {
        return Err(Failure::Error(format!(
            "vn build: failed ({} errors)",
            diags.count(diag::Level::Error)
        )));
    };
    bundle::write(&built, &out, key.as_ref())
        .map_err(|e| Failure::Error(format!("vn build: {e}")))?;
    let signed = key.as_ref().map_or_else(
        || ", unsigned".to_owned(),
        |k| format!(", signed by {}", k.key_id()),
    );
    outln!(
        "built {} -> {} ({} files{signed})",
        built.display_ref(),
        out.display(),
        built.files.len()
    );
    Ok(())
}

fn cmd_check(a: &CheckArgs) -> Result<(), Failure> {
    let sdk = locate_sdk("check", a.sdk.as_ref())?;
    let dir = a.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let res = load_resource("check", &dir, &dir.join("dist"))?;
    let work = work_dir("check")?;
    let mut diags = diag::Diags::default();
    bundle::manifest_notes(&res.manifest, &mut diags);
    let built = bundle::build(&sdk, &res, work.path(), &mut diags);
    report(&diags, true);
    match built {
        Some(b) => {
            outln!(
                "check passed: {} (api {}, {} warnings)",
                b.reference,
                res.manifest.api,
                diags.count(diag::Level::Warning)
            );
            Ok(())
        }
        None => Err(Failure::Error(format!(
            "vn check: {} errors",
            diags.count(diag::Level::Error)
        ))),
    }
}

fn cmd_verify(a: &VerifyArgs) -> Result<(), Failure> {
    let sdk = locate_sdk("verify", a.sdk.as_ref())?;
    let dir = a.path.clone().unwrap_or_else(|| PathBuf::from("."));
    if dir.join(bundle::RECORD_FILE).is_file() {
        return Err(Failure::Error(format!(
            "vn verify: {} is a bundle; verify needs the resource source: vn verify <source dir> --bundle {}",
            dir.display(),
            dir.display()
        )));
    }
    let bundle_dir = a.bundle.clone().unwrap_or_else(|| dir.join("dist"));
    let key = sign::OperatorKey::configured(a.key.as_deref())
        .map_err(|e| Failure::Error(format!("vn verify: {e}")))?;
    let lock = a
        .lock
        .clone()
        .unwrap_or_else(|| PathBuf::from("resources.lock"));
    let res = load_resource("verify", &dir, &bundle_dir)?;
    let mut diags = diag::Diags::default();
    let v = verify::verify(&sdk, &res, &bundle_dir, key.as_ref(), &lock, &mut diags);
    report(&diags, true);
    match v {
        Some(v) => {
            let att = v.attested.map_or_else(
                || "; not attested".to_owned(),
                |p| format!("; attested in {}", p.display()),
            );
            outln!(
                "verified {} ({} files byte-identical{att})",
                v.reference,
                v.files
            );
            Ok(())
        }
        None => Err(Failure::Error(format!(
            "vn verify: FAILED ({} errors)",
            diags.count(diag::Level::Error)
        ))),
    }
}

fn mgmt_socket(cli_data_dir: Option<&PathBuf>, flag: Option<&PathBuf>) -> PathBuf {
    let env_sock = std::env::var("VN_MGMT_SOCKET").ok();
    let env_dir = std::env::var("VN_DATA_DIR").ok();
    admin::socket_path(
        flag.map(PathBuf::as_path),
        env_sock.as_deref(),
        cli_data_dir.map(PathBuf::as_path),
        env_dir.as_deref(),
    )
}

fn backup_fail(e: backup::BackupError) -> Failure {
    match e {
        backup::BackupError::Todo(m) => Failure::Todo(m),
        backup::BackupError::Usage(m) | backup::BackupError::Failed(m) => Failure::Error(m),
    }
}

fn cmd_backup(cli_data_dir: Option<&PathBuf>, a: &BackupArgs) -> Result<(), Failure> {
    let o = backup::BackupOptions {
        world: world_dir(cli_data_dir, None),
        socket: mgmt_socket(cli_data_dir, a.socket.as_ref()),
        out: a.out.clone(),
        secrets: a.secrets,
        plugin_data: a.plugin_data,
        plaintext: a.plaintext,
    };
    let msg = backup::backup(&o).map_err(backup_fail)?;
    eprintln!("{msg}");
    Ok(())
}

fn cmd_restore(cli_data_dir: Option<&PathBuf>, a: &RestoreArgs) -> Result<(), Failure> {
    let o = backup::RestoreOptions {
        from: a.from.clone(),
        world: world_dir(cli_data_dir, None),
        socket: mgmt_socket(cli_data_dir, a.socket.as_ref()),
        from_live: a.from_live.clone(),
        profile: a.profile.clone(),
        trust_keys: a.trust_key.clone(),
        force_older: a.force_older,
        server_bin: a.server_bin.clone(),
    };
    let msg = backup::restore(&o).map_err(backup_fail)?;
    outln!("{msg}");
    Ok(())
}

fn cmd_doctor(cli_data_dir: Option<&PathBuf>, a: &DoctorArgs) -> Result<(), Failure> {
    let o = doctor::Options {
        world: world_dir(cli_data_dir, None),
        server_bin: a.server_bin.clone(),
        self_test: !a.no_self_test,
        hosting: a.hosting,
        exposure: a.exposure,
    };
    let checks = doctor::run(&o);
    out!("{}", doctor::render(&checks));
    if doctor::failed(&checks) {
        Err(Failure::Error("vn doctor: checks failed".to_owned()))
    } else {
        Ok(())
    }
}

fn cmd_deploy(cli_data_dir: Option<&PathBuf>, a: &DeployArgs) -> Result<(), Failure> {
    match &a.cmd {
        None => Err(Failure::Todo(deploy::rollout_todo())),
        Some(DeployCmd::Lint { paths }) => {
            let (report, errors) = deploy::lint_cmd(paths);
            out!("{report}");
            if errors {
                Err(Failure::Error("vn deploy lint: errors found".to_owned()))
            } else {
                Ok(())
            }
        }
        Some(DeployCmd::Render(r)) => {
            let target = deploy::render::Target::parse(&r.target).map_err(Failure::Error)?;
            let memory = deploy::render::parse_size(&r.memory)
                .map_err(|e| Failure::Error(format!("--memory {e}")))?;
            let o = deploy::render::Options {
                world: world_dir(cli_data_dir, None),
                target,
                image: r.image.clone(),
                uid: r.uid,
                user: r.user.clone(),
                memory,
                pids: r.pids,
            };
            let out = r
                .out
                .clone()
                .unwrap_or_else(|| PathBuf::from(format!("vn-deploy-{}", r.target)));
            let report = deploy::render_cmd(&o, &out, r.force)
                .map_err(|e| Failure::Error(format!("vn deploy render: {e}")))?;
            out!("{report}");
            Ok(())
        }
    }
}

fn dispatch(cli: &Cli) -> Result<(), Failure> {
    match &cli.cmd {
        Cmd::New(a) => cmd_new(a),
        Cmd::Build(a) => cmd_build(a),
        Cmd::Check(a) => cmd_check(a),
        Cmd::Verify(a) => cmd_verify(a),
        Cmd::Deploy(a) => cmd_deploy(cli.data_dir.as_ref(), a),
        Cmd::World {
            cmd: WorldCmd::Init(w),
        } => cmd_world_init(cli.data_dir.as_ref(), w),
        Cmd::Cluster { cmd } => cmd_cluster(cli.data_dir.as_deref(), cmd),
        Cmd::Backup(a) => cmd_backup(cli.data_dir.as_ref(), a),
        Cmd::Restore(a) => cmd_restore(cli.data_dir.as_ref(), a),
        Cmd::Plugin {
            cmd: PluginCmd::Fuzz { .. },
        } => Err(todo("plugin fuzz")),
        Cmd::Doctor(a) => cmd_doctor(cli.data_dir.as_ref(), a),
        Cmd::Dev(d) => {
            let opts = dev::DevOptions {
                lan: d.lan,
                data_dir: cli.data_dir.clone(),
                server_bin: d.server_bin.clone(),
                extra: d.extra.clone(),
            };
            dev::run(&opts, dev::STARTUP_GRACE).map_err(|e| match e {
                dev::DevError::NotFound(_) | dev::DevError::ExitedImmediately(_) => {
                    Failure::Todo(e.to_string())
                }
                other => Failure::Error(other.to_string()),
            })
        }
        Cmd::Admin(a) => cmd_admin(cli.data_dir.as_ref(), a),
    }
}

fn cmd_cluster(data_dir: Option<&std::path::Path>, cmd: &ClusterCmd) -> Result<(), Failure> {
    #[cfg(not(unix))]
    {
        let _ = (data_dir, cmd);
        return Err(Failure::Error(
            "vn cluster requires a Unix management socket".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        let mode = |json: bool| {
            if json {
                cluster::OutputMode::Json
            } else {
                cluster::OutputMode::Text
            }
        };
        let rendered = match cmd {
            ClusterCmd::Enroll {
                roles,
                domain: _,
                host_key,
                ttl_secs,
                out,
                json,
            } => cluster::enroll(
                data_dir,
                roles.clone(),
                host_key.clone(),
                *ttl_secs,
                out.as_deref(),
                mode(*json),
            ),
            ClusterCmd::Nodes { cmd } => match cmd {
                ClusterNodesCmd::List { json } => cluster::nodes_list(data_dir, mode(*json)),
                ClusterNodesCmd::Drain { host_id, json } => {
                    cluster::nodes_drain(data_dir, host_id, mode(*json))
                }
                ClusterNodesCmd::Revoke { host_id, json } => {
                    cluster::nodes_revoke(data_dir, host_id, mode(*json))
                }
            },
            ClusterCmd::Relays { cmd } => match cmd {
                ClusterRelaysCmd::Add {
                    endpoint,
                    fingerprint,
                    region,
                    json,
                } => cluster::relays_add(
                    data_dir,
                    endpoint.clone(),
                    fingerprint.clone(),
                    region.clone(),
                    mode(*json),
                ),
            },
            ClusterCmd::Voters { cmd } => match cmd {
                VotersCmd::Add { node, group, json } => {
                    cluster::voters(data_dir, true, group.clone(), node, mode(*json))
                }
                VotersCmd::Remove { node, group, json } => {
                    cluster::voters(data_dir, false, group.clone(), node, mode(*json))
                }
            },
        }
        .map_err(Failure::Error)?;
        outln!("{rendered}");
        Ok(())
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Error(m)) => {
            eprintln!("{m}");
            ExitCode::FAILURE
        }
        Err(Failure::Todo(m)) => {
            eprintln!("{m}");
            ExitCode::from(EXIT_TODO)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("vn").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn command_tree_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_contracts_subcommand_parses() {
        // contracts rev 3 §4.1: new, build, check, verify, dev, deploy, world init, cluster enroll|voters, backup,
        // restore, admin (incl. top), plugin fuzz, doctor (--hosting, --exposure).
        for args in [
            &["new", "luau", "my-res"][..],
            &["build"],
            &["check", "res"],
            &["verify"],
            &["dev", "--lan"],
            &["deploy"],
            &["world", "init"],
            &[
                "world",
                "init",
                "w",
                "--dir",
                "/x",
                "--partitions",
                "32",
                "--profile",
                "dev",
            ],
            &["world", "init", "--root-key-out", "-"],
            &[
                "cluster",
                "enroll",
                "--roles",
                "cell-worker,services",
                "--domain",
                "script",
            ],
            &["cluster", "voters", "add", "n2"],
            &["cluster", "voters", "remove", "n2"],
            &["backup", "--out", "-", "--secrets"],
            &["restore", "b.vnbak"],
            &[
                "restore",
                "b.vnbak",
                "--profile",
                "dev",
                "--server-bin",
                "/s",
            ],
            &[
                "restore",
                "b.vnbak",
                "--trust-key",
                "k.pub",
                "--trust-key",
                "00",
                "--force-older",
            ],
            &["admin", "status"],
            &["admin", "top", "--iterations", "1"],
            &["admin", "sessions"],
            &["admin", "sessions", "--limit", "5"],
            &["admin", "sessions", "list"],
            &["admin", "sessions", "list", "--limit", "5"],
            &["admin", "sessions", "kick", "7", "--reason", "spam"],
            &["admin", "leases", "--cell", "3"],
            &["admin", "partitions"],
            &["admin", "logs", "--follow", "--child", "edge"],
            &["admin", "stop", "--yes", "--grace", "10", "--wait"],
            &["plugin", "fuzz"],
            &["doctor", "--hosting", "--exposure"],
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("vn").chain(args.iter().copied())).is_ok(),
                "vn {args:?} must parse"
            );
        }
    }

    #[test]
    fn placeholders_say_todo_with_a_milestone() {
        for args in [
            &["deploy"][..],
            &["plugin", "fuzz"],
            &["admin", "kv", "purge", "r"],
            &["admin", "resources", "list"],
        ] {
            match dispatch(&parse(args)) {
                Err(Failure::Todo(m)) => {
                    assert!(m.contains("TODO(M"), "{args:?}: {m}");
                    assert!(m.contains("not implemented yet"), "{args:?}: {m}");
                }
                _ => panic!("vn {args:?} must be a TODO"),
            }
        }
        // Implemented cluster commands are no longer TODOs.
        assert!(matches!(
            dispatch(&parse(&["cluster", "enroll"])),
            Err(Failure::Error(_))
        ));
        assert!(matches!(
            dispatch(&parse(&["cluster", "voters", "add", "x"])),
            Err(Failure::Error(_))
        ));
        assert!(matches!(
            dispatch(&parse(&["admin", "frobnicate"])),
            Err(Failure::Error(_))
        ));
        // Implemented commands are not TODOs any more: with missing arguments they are usage errors.
        assert!(
            matches!(dispatch(&parse(&["new"])), Err(Failure::Error(m)) if m.contains("usage"))
        );
        assert!(matches!(
            dispatch(&parse(&["new", "luau-basic"])),
            Err(Failure::Error(_))
        ));
        assert!(matches!(
            dispatch(&parse(&["restore"])),
            Err(Failure::Error(m)) if m.contains("archive")
        ));
    }

    /// G3 follow-up (W6secu-15): `vn restore` takes `--trust-key` (repeatable) and `--force-older` and hands them to
    /// `vn-server restore` (before, a world restored from another world's archive or an older one could only be
    /// restored by running vn-server directly).
    #[test]
    fn restore_trust_key_and_force_older_flags() {
        let c = parse(&[
            "restore",
            "b.vnbak",
            "--trust-key",
            "k.pub",
            "--trust-key",
            "ab",
            "--force-older",
        ]);
        match c.cmd {
            Cmd::Restore(r) => {
                assert_eq!(r.trust_key, vec!["k.pub".to_owned(), "ab".to_owned()]);
                assert!(r.force_older);
            }
            other => panic!("{other:?}"),
        }
        match parse(&["restore", "b.vnbak"]).cmd {
            Cmd::Restore(r) => assert!(r.trust_key.is_empty() && !r.force_older),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn dev_and_admin_flags() {
        let c = parse(&[
            "--data-dir",
            "/w",
            "dev",
            "--server-bin",
            "/s",
            "--",
            "--verbose",
        ]);
        match c.cmd {
            Cmd::Dev(d) => {
                assert_eq!(d.server_bin, Some(PathBuf::from("/s")));
                assert_eq!(d.extra, vec![OsString::from("--verbose")]);
                assert!(!d.lan);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(c.data_dir, Some(PathBuf::from("/w")));
        let c = parse(&["admin", "--socket", "/tmp/x.sock", "--json", "status"]);
        match c.cmd {
            Cmd::Admin(a) => {
                assert_eq!(a.socket, Some(PathBuf::from("/tmp/x.sock")));
                assert!(a.json);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            dispatch(&parse(&["admin", "top", "--interval", "0"])),
            Err(Failure::Error(_))
        ));
    }

    #[test]
    fn every_todo_names_a_milestone_and_a_source() {
        for t in todo::TODOS.iter().chain(todo::ADMIN_TODOS) {
            assert!(t.milestone.starts_with('M'), "{t:?}");
            assert!(
                t.what.contains("contracts") || t.what.contains("ADR"),
                "{t:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn admin_dispatch_against_vn_mgmt() {
        let live = admin::tests::live::start();
        let sock = live.path.to_str().unwrap().to_owned();
        let run = |args: &[&str]| {
            let mut v = vec!["admin", "--socket", sock.as_str()];
            v.extend_from_slice(args);
            dispatch(&parse(&v))
        };
        for ok in [
            &["status"][..],
            &["--json", "status"],
            &[
                "top",
                "--iterations",
                "2",
                "--interval",
                "0.1",
                "--limit",
                "2",
            ],
            &["sessions"],
            &["sessions", "list", "--limit", "5"],
            &["--json", "sessions", "kick", "7", "--reason", "spam"],
            &["leases"],
            &["partitions"],
        ] {
            assert!(run(ok).is_ok(), "{ok:?}");
        }
        assert!(
            matches!(run(&["sessions", "kick", "8"]), Err(Failure::Error(m)) if m.contains("not_found"))
        );
        // Served by a later vn-mgmt: reported as TODO (exit 3), not as a failure.
        for todo in [&["logs"][..], &["stop", "--yes"]] {
            assert!(
                matches!(run(todo), Err(Failure::Todo(m)) if m.contains("TODO(M2)")),
                "{todo:?}"
            );
        }
        // Refused before anything is sent.
        for bad in [
            &["stop"][..],
            &["stop", "--yes", "--grace", "99999"],
            &["sessions", "kick", "7", "--reason", "a\nb"],
            &["sessions", "--limit", "0"],
            &["logs", "--interval", "0"],
        ] {
            assert!(matches!(run(bad), Err(Failure::Error(_))), "{bad:?}");
        }
        assert_eq!(live.backend.kicked.lock().unwrap().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn world_init_dispatch() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        let d = dir.to_str().unwrap();
        assert!(
            dispatch(&parse(&[
                "world",
                "init",
                "demo",
                "--dir",
                d,
                "--profile",
                "dev"
            ]))
            .is_ok()
        );
        let cfg =
            world::WorldConfig::parse(&std::fs::read_to_string(dir.join("world.toml")).unwrap())
                .unwrap();
        assert_eq!(cfg.world.name, "demo");
        assert!(dir.join("offline/root-ca.key.pem").is_file());
        // Second run: refused, nothing changed.
        assert!(matches!(
            dispatch(&parse(&["world", "init", "demo", "--dir", d, "--profile", "dev"])),
            Err(Failure::Error(m)) if m.contains("already")
        ));
        // --data-dir is the default world directory. A production world needs --root-key-out (T4secu-13).
        let other = tmp.path().join("o");
        let o = other.to_str().unwrap();
        assert!(matches!(
            dispatch(&parse(&["--data-dir", o, "world", "init", "--partitions", "8"])),
            Err(Failure::Error(m)) if m.contains("--root-key-out")
        ));
        assert!(!other.exists(), "a refused init creates nothing");
        let key = tmp.path().join("offline-media").join("root.key.pem");
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        assert!(
            dispatch(&parse(&[
                "--data-dir",
                o,
                "world",
                "init",
                "--partitions",
                "8",
                "--root-key-out",
                key.to_str().unwrap()
            ]))
            .is_ok()
        );
        assert!(other.join("world.toml").is_file());
        assert!(key.is_file());
        assert!(!other.join("offline").exists());
        assert!(matches!(
            dispatch(&parse(&[
                "world",
                "init",
                "--dir",
                tmp.path().join("p").to_str().unwrap(),
                "--partitions",
                "6"
            ])),
            Err(Failure::Error(_))
        ));
    }
}
