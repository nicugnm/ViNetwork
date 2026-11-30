// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-idl`: lint WIT, emit the IR, generate bindings, diff against `api.lock.json`.
//!
//! ```text
//! vn-idl lint  [--deps DIR]... DIR...          ADR-0006 §2 lint gate
//! vn-idl ir    [--deps DIR]... DIR... [-o FILE] api.json
//! vn-idl gen   [--deps DIR]... DIR... --out DIR [--lock FILE] [--check] [--grant CAP,...]
//! vn-idl diff  [--deps DIR]... DIR... --lock FILE [--verbose] [--changelog FILE]
//!                                               ADR-0006 §4 versioning gate
//! vn-idl lock  [--deps DIR]... DIR... --lock FILE    write or update the lock (new ordinals)
//! vn-idl plugin [--deps DIR]... DIR... (--out DIR | --abi-root REPO) [--check] [--rt-path PATH] [--rust-crate NAME]
//!                                               plugin ABI: vn_plugin.h/.hpp, SDK bindings, fuzz harnesses
//! ```
//! `vn idl ...` in vn-cli is expected to forward here (contracts §4.1).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use vn_idl::front::Loaded;
use vn_idl::lint::{Severity, has_errors, lint};
use vn_idl::{codegen, diff};

#[derive(Parser)]
#[command(
    name = "vn-idl",
    version,
    about = "ViNetwork IDL: WIT lint, IR, generators and API diff (ADR-0006)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct Inputs {
    /// Directories of .wit files to process (one package per file).
    #[arg(required = true)]
    dirs: Vec<PathBuf>,
    /// Dependency directories: resolved but not generated or linted (e.g. sdk/api for a resource schema).
    #[arg(long = "deps")]
    deps: Vec<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the lint gate; exits non-zero on any error.
    Lint {
        #[command(flatten)]
        inputs: Inputs,
        /// Treat warnings as errors.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Write the IR (api.json).
    Ir {
        #[command(flatten)]
        inputs: Inputs,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Generate every artifact into --out; with --check, fail if any file would change.
    Gen {
        #[command(flatten)]
        inputs: Inputs,
        #[arg(long)]
        out: PathBuf,
        /// Lock file for wire ordinals (defaults to none: ordinals omitted).
        #[arg(long)]
        lock: Option<PathBuf>,
        #[arg(long)]
        check: bool,
        /// Per-resource typings: only TS and Luau, with only these grant-gated capabilities
        /// (comma-separated; baseline interfaces are always present).
        #[arg(long, value_delimiter = ',')]
        grant: Option<Vec<String>>,
    },
    /// Compare against the lock file; exits non-zero on a forbidden change.
    Diff {
        #[command(flatten)]
        inputs: Inputs,
        #[arg(long)]
        lock: PathBuf,
        /// Also print allowed changes and warnings.
        #[arg(long)]
        verbose: bool,
        /// Write a Markdown changelog of the allowed changes (ADR-0006 §5).
        #[arg(long)]
        changelog: Option<PathBuf>,
    },
    /// Generate the plugin ABI artifacts (ADR-0006 §5 M3): `vn_plugin.h`, `vn_plugin.hpp` and the SDK's
    /// framework bindings when the inputs hold `vn:connect`, and per owner plugin package `<pkg>.h`, `<pkg>.hpp`,
    /// `<pkg>.rs` and the fuzz harnesses.
    Plugin {
        #[command(flatten)]
        inputs: Inputs,
        /// Output directory.
        #[arg(long, required_unless_present = "abi_root")]
        out: Option<PathBuf>,
        /// Repository root: write the checked-in framework artifacts (abi/vn_plugin.h, abi/vn_plugin.hpp,
        /// runtime/vn-plugin-sdk/src/connect.rs) instead of --out.
        #[arg(long)]
        abi_root: Option<PathBuf>,
        /// Fail if any file would change.
        #[arg(long)]
        check: bool,
        /// Path of the SDK runtime module in the generated Rust (`::vn_plugin_sdk::rt` for plugin crates).
        #[arg(long, default_value = "::vn_plugin_sdk::rt")]
        rt_path: String,
        /// The Rust plugin crate the cargo-fuzz targets call (default `<id>_plugin`).
        #[arg(long)]
        rust_crate: Option<String>,
    },
    /// Write or update the lock file after a passing diff.
    Lock {
        #[command(flatten)]
        inputs: Inputs,
        #[arg(long)]
        lock: PathBuf,
        /// Write even if the diff reports forbidden changes (only for a new major).
        #[arg(long)]
        force: bool,
    },
}

fn load(inputs: &Inputs) -> Result<Loaded, String> {
    let mut dirs: Vec<(&Path, String, bool)> = Vec::new();
    for d in &inputs.deps {
        dirs.push((d.as_path(), label(d), true));
    }
    for d in &inputs.dirs {
        dirs.push((d.as_path(), label(d), false));
    }
    let refs: Vec<(&Path, &str, bool)> =
        dirs.iter().map(|(p, l, e)| (*p, l.as_str(), *e)).collect();
    vn_idl::load_dirs(&refs).map_err(|e| e.to_string())
}

fn label(p: &Path) -> String {
    p.file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn lint_or_fail(loaded: &Loaded, deny_warnings: bool) -> bool {
    let diags = lint(loaded);
    for d in &diags {
        eprintln!("{d}");
    }
    let warnings = diags
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();
    has_errors(&diags) || (deny_warnings && warnings > 0)
}

fn run(cli: Cli) -> Result<bool, String> {
    match cli.cmd {
        Cmd::Lint {
            inputs,
            deny_warnings,
        } => {
            let loaded = load(&inputs)?;
            let failed = lint_or_fail(&loaded, deny_warnings);
            if !failed {
                eprintln!("vn-idl lint: ok ({} packages)", loaded.api.packages.len());
            }
            Ok(!failed)
        }
        Cmd::Ir { inputs, out } => {
            let loaded = load(&inputs)?;
            if lint_or_fail(&loaded, false) {
                return Ok(false);
            }
            let json = loaded.api.to_json().map_err(|e| e.to_string())?;
            match out {
                Some(p) => std::fs::write(&p, json).map_err(|e| format!("{}: {e}", p.display()))?,
                None => print!("{json}"),
            }
            Ok(true)
        }
        Cmd::Gen {
            inputs,
            out,
            lock,
            check,
            grant,
        } => {
            let loaded = load(&inputs)?;
            if lint_or_fail(&loaded, false) {
                return Ok(false);
            }
            let lock = match lock {
                Some(p) if p.exists() => Some(diff::Lock::read(&p).map_err(|e| e.to_string())?),
                _ => None,
            };
            let files = match grant {
                Some(caps) => {
                    codegen::generate_typings(&loaded.api, &codegen::model::Grants::only(caps))
                }
                None => codegen::generate_all(&loaded.api, lock.as_ref()),
            }
            .map_err(|e| e.to_string())?;
            let changed = codegen::write_files(&out, &files, check).map_err(|e| e.to_string())?;
            for c in &changed {
                eprintln!("{} {}", if check { "stale:" } else { "wrote:" }, c);
            }
            Ok(!(check && !changed.is_empty()))
        }
        Cmd::Diff {
            inputs,
            lock,
            verbose,
            changelog,
        } => {
            let loaded = load(&inputs)?;
            if lint_or_fail(&loaded, false) {
                return Ok(false);
            }
            let old = diff::Lock::read(&lock).map_err(|e| e.to_string())?;
            let report = diff::diff(&old, &loaded.api);
            for f in report
                .findings
                .iter()
                .filter(|f| verbose || f.level != diff::Level::Allowed)
            {
                eprintln!("{f}");
            }
            if let Some(path) = changelog {
                std::fs::write(&path, report.changelog())
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
            let forbidden = report.forbidden().count();
            eprintln!(
                "vn-idl diff: {} change(s), {forbidden} forbidden",
                report.findings.len()
            );
            Ok(forbidden == 0)
        }
        Cmd::Plugin {
            inputs,
            out,
            abi_root,
            check,
            rt_path,
            rust_crate,
        } => {
            let loaded = load(&inputs)?;
            if lint_or_fail(&loaded, false) {
                return Ok(false);
            }
            let (out, files) = match abi_root {
                Some(root) => (
                    root,
                    codegen::plugin::checked_in(&loaded.api).map_err(|e| e.to_string())?,
                ),
                None => (
                    out.ok_or("--out or --abi-root is required")?,
                    codegen::plugin::generate_with(&loaded.api, &rt_path, rust_crate.as_deref())
                        .map_err(|e| e.to_string())?,
                ),
            };
            let changed = codegen::write_files(&out, &files, check).map_err(|e| e.to_string())?;
            for c in &changed {
                eprintln!("{} {}", if check { "stale:" } else { "wrote:" }, c);
            }
            Ok(!(check && !changed.is_empty()))
        }
        Cmd::Lock {
            inputs,
            lock,
            force,
        } => {
            let loaded = load(&inputs)?;
            if lint_or_fail(&loaded, false) {
                return Ok(false);
            }
            let old = if lock.exists() {
                Some(diff::Lock::read(&lock).map_err(|e| e.to_string())?)
            } else {
                None
            };
            if let Some(old) = &old {
                let report = diff::diff(old, &loaded.api);
                for f in &report.findings {
                    eprintln!("{f}");
                }
                if report.has_forbidden() && !force {
                    return Ok(false);
                }
            }
            let new = diff::Lock::build(&loaded.api, old.as_ref());
            std::fs::write(&lock, new.to_json().map_err(|e| e.to_string())?)
                .map_err(|e| format!("{}: {e}", lock.display()))?;
            eprintln!("wrote {}", lock.display());
            Ok(true)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("vn-idl: {e}");
            ExitCode::from(2)
        }
    }
}
