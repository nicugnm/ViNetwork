// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn`: the ViNetwork command-line tool (contracts rev 3 §4.1 subcommands; §5.18 management CLI).
//!
//! | Subcommand | Wave 1 |
//! |---|---|
//! | `vn dev` | starts `vn-server run --profile dev`; reports clearly when that profile does not exist yet |
//! | `vn admin status`, `vn admin top` | talk to `vn-mgmt` over the local socket (provisional wire format, see [`admin`]) |
//! | everything else | explicit `TODO(Mx)` message naming the milestone and the spec section ([`todo`]) |
//!
//! Exit codes: 0 success, 1 failure, 2 usage error, 3 not implemented yet.

mod admin;
mod dev;
mod todo;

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
    /// Create a resource from a template (TODO(M2)).
    New {
        /// Template (e.g. luau, typescript).
        template: Option<String>,
        /// Resource name.
        name: Option<String>,
    },
    /// Build a resource bundle (TODO(M2)).
    Build {
        /// Resource directory.
        path: Option<PathBuf>,
    },
    /// Check a resource (TODO(M2)).
    Check {
        /// Resource directory.
        path: Option<PathBuf>,
    },
    /// Reproduce and verify a bundle (TODO(M2)).
    Verify {
        /// Bundle or resource directory.
        path: Option<PathBuf>,
    },
    /// Start vn-server in the dev profile (loopback only unless --lan).
    Dev(DevArgs),
    /// Deploy a world (TODO(M3)).
    Deploy,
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
    /// Online consistent snapshot of the framework store (TODO(M2)).
    Backup {
        /// Output path, or - for stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Include secrets (encrypted to an operator key).
        #[arg(long)]
        secrets: bool,
        /// Include plugin data.
        #[arg(long)]
        plugin_data: bool,
    },
    /// Restore a stopped world from a backup (TODO(M2)).
    Restore {
        /// Backup to restore.
        from: Option<PathBuf>,
    },
    /// Management commands over the local socket.
    Admin(AdminArgs),
    /// Native plugin tooling.
    Plugin {
        #[command(subcommand)]
        cmd: PluginCmd,
    },
    /// Check isolation, exposure and hosting setup (TODO(M2)).
    Doctor {
        /// Multi-tenant hosting checks.
        #[arg(long)]
        hosting: bool,
        /// Public exposure checks.
        #[arg(long)]
        exposure: bool,
    },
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
    /// Create a new world: WorldId, root CA, secrets and data directories (TODO(M1)).
    Init {
        /// World name.
        name: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ClusterCmd {
    /// Issue a single-use enrollment token (TODO(M3)).
    Enroll {
        /// Roles the node may run.
        #[arg(long, value_delimiter = ',')]
        roles: Vec<String>,
        /// Trust domain: core, edge or script.
        #[arg(long)]
        domain: Option<String>,
    },
    /// Consensus voters (TODO(M3)).
    Voters {
        #[command(subcommand)]
        cmd: VotersCmd,
    },
}

#[derive(Debug, Subcommand)]
enum VotersCmd {
    /// Add a voter.
    Add {
        /// Node.
        node: String,
    },
    /// Remove a voter.
    Remove {
        /// Node.
        node: String,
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
    /// Management socket (default: $VN_MGMT_SOCKET, else <data dir>/mgmt.sock).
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
    /// Resource monitor (CPU, memory, restarts per resource).
    Top {
        /// Refresh interval (seconds).
        #[arg(long, default_value_t = 1.0)]
        interval: f64,
        /// Stop after this many refreshes (0 = until interrupted).
        #[arg(long, default_value_t = 0)]
        iterations: u64,
    },
    /// Other management commands (resources, sessions, placement, deny, config, logs, store, kv, privacy, stop).
    #[command(external_subcommand)]
    Other(Vec<OsString>),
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

fn cmd_admin(cli_data_dir: Option<&PathBuf>, a: &AdminArgs) -> Result<(), Failure> {
    let env_sock = std::env::var("VN_MGMT_SOCKET").ok();
    let env_dir = std::env::var("VN_DATA_DIR").ok();
    let path = admin::socket_path(
        a.socket.as_deref(),
        env_sock.as_deref(),
        cli_data_dir.map(PathBuf::as_path),
        env_dir.as_deref(),
    );
    let fail = |e: admin::AdminError| match e {
        admin::AdminError::Unsupported(m) => Failure::Todo(m.to_owned()),
        other => Failure::Error(format!("vn admin: {other}")),
    };
    match &a.cmd {
        AdminCmd::Status => {
            let v = admin::request(&path, "status").map_err(fail)?;
            if a.json {
                outln!("{v:#}");
            } else {
                out!("{}", admin::render_status(&v));
            }
            Ok(())
        }
        AdminCmd::Top {
            interval,
            iterations,
        } => {
            if !(interval.is_finite() && *interval >= 0.1 && *interval <= 3600.0) {
                return Err(Failure::Error(
                    "vn admin top: --interval must be in [0.1, 3600] s".to_owned(),
                ));
            }
            let mut n = 0u64;
            loop {
                let v = admin::request(&path, "top").map_err(fail)?;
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
                std::thread::sleep(Duration::from_secs_f64(*interval));
            }
        }
        AdminCmd::Other(args) => {
            let first = args
                .first()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            Err(todo(&format!("admin {first}")))
        }
    }
}

fn dispatch(cli: &Cli) -> Result<(), Failure> {
    match &cli.cmd {
        Cmd::New { .. } => Err(todo("new")),
        Cmd::Build { .. } => Err(todo("build")),
        Cmd::Check { .. } => Err(todo("check")),
        Cmd::Verify { .. } => Err(todo("verify")),
        Cmd::Deploy => Err(todo("deploy")),
        Cmd::World {
            cmd: WorldCmd::Init { .. },
        } => Err(todo("world init")),
        Cmd::Cluster {
            cmd: ClusterCmd::Enroll { .. },
        } => Err(todo("cluster enroll")),
        Cmd::Cluster {
            cmd: ClusterCmd::Voters { .. },
        } => Err(todo("cluster voters")),
        Cmd::Backup { .. } => Err(todo("backup")),
        Cmd::Restore { .. } => Err(todo("restore")),
        Cmd::Plugin {
            cmd: PluginCmd::Fuzz { .. },
        } => Err(todo("plugin fuzz")),
        Cmd::Doctor { .. } => Err(todo("doctor")),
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
            &["admin", "status"],
            &["admin", "top", "--iterations", "1"],
            &["admin", "sessions", "list"],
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
            &["new"][..],
            &["build"],
            &["check"],
            &["verify"],
            &["deploy"],
            &["world", "init"],
            &["cluster", "enroll"],
            &["cluster", "voters", "add", "x"],
            &["backup"],
            &["restore"],
            &["plugin", "fuzz"],
            &["doctor"],
            &["admin", "kv", "purge", "r"],
            &["admin", "stop"],
        ] {
            match dispatch(&parse(args)) {
                Err(Failure::Todo(m)) => {
                    assert!(m.contains("TODO(M"), "{args:?}: {m}");
                    assert!(m.contains("not implemented yet"), "{args:?}: {m}");
                }
                _ => panic!("vn {args:?} must be a TODO"),
            }
        }
        assert!(matches!(
            dispatch(&parse(&["admin", "frobnicate"])),
            Err(Failure::Error(_))
        ));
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
}
