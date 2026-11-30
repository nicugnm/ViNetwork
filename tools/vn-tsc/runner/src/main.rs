// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-tsc-run`: runs modules of a vn-tsc output directory on Luau (the differential suite's Luau
//! side, called by `tools/vn-tsc/scripts/test.mjs`).
//!
//! ```text
//! vn-tsc-run --bundle <dir> [--plain] [--interrupts N] [--timeout-ms MS] [--memory BYTES] <module id>...
//! ```
//!
//! Each module runs in a fresh VM. Default output: one JSON object per module and line,
//! `{"module": id, "lines": [...], "error": null | "..."}`. `--plain` (one module only) prints the
//! lines and writes the error to stderr. Exit status: 0 all modules ran without error; 1 a module
//! ended with an error; 2 usage or bundle error.

use std::path::PathBuf;
use std::process::ExitCode;

use vn_tsc_runner::{Bundle, Limits, run};

const USAGE: &str = "usage: vn-tsc-run --bundle <dir> [--plain] [--interrupts N] [--timeout-ms MS] \
                     [--memory BYTES] <module id>...";

struct Args {
    bundle: PathBuf,
    plain: bool,
    limits: Limits,
    modules: Vec<String>,
}

fn parse(mut argv: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut bundle = None;
    let mut plain = false;
    let mut limits = Limits::default();
    let mut modules = Vec::new();
    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "--bundle" => {
                bundle = Some(PathBuf::from(argv.next().ok_or("--bundle needs a value")?))
            }
            "--plain" => plain = true,
            "--interrupts" => {
                let v = argv.next().ok_or("--interrupts needs a value")?;
                limits.interrupts = v.parse().map_err(|_| format!("bad --interrupts {v:?}"))?;
            }
            "--timeout-ms" => {
                let v = argv.next().ok_or("--timeout-ms needs a value")?;
                let ms: u64 = v.parse().map_err(|_| format!("bad --timeout-ms {v:?}"))?;
                limits.wall = std::time::Duration::from_millis(ms);
            }
            "--memory" => {
                let v = argv.next().ok_or("--memory needs a value")?;
                limits.memory_bytes = v.parse().map_err(|_| format!("bad --memory {v:?}"))?;
            }
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other if other.starts_with("--") => {
                return Err(format!("unknown flag {other}\n{USAGE}"));
            }
            _ => modules.push(arg),
        }
    }
    let bundle = bundle.ok_or_else(|| format!("--bundle is required\n{USAGE}"))?;
    if modules.is_empty() {
        return Err(format!("no module given\n{USAGE}"));
    }
    if plain && modules.len() != 1 {
        return Err("--plain runs exactly one module".to_owned());
    }
    Ok(Args {
        bundle,
        plain,
        limits,
        modules,
    })
}

fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("vn-tsc-run: {message}");
            return ExitCode::from(2);
        }
    };
    let bundle = match Bundle::from_dir(&args.bundle) {
        Ok(bundle) => bundle,
        Err(e) => {
            eprintln!("vn-tsc-run: {e}");
            return ExitCode::from(2);
        }
    };
    let mut failed = false;
    for module in &args.modules {
        let outcome = match run(&bundle, module, &args.limits) {
            Ok(outcome) => outcome,
            Err(e) => {
                eprintln!("vn-tsc-run: {e}");
                return ExitCode::from(2);
            }
        };
        failed |= outcome.error.is_some();
        if args.plain {
            for line in &outcome.lines {
                println!("{line}");
            }
            if let Some(error) = &outcome.error {
                eprintln!("vn-tsc-run: {module}: {error}");
            }
        } else {
            let record = serde_json::json!({
                "module": module,
                "lines": outcome.lines,
                "error": outcome.error,
            });
            println!("{record}");
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
