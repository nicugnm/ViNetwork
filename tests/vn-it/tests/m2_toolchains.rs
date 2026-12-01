// SPDX-License-Identifier: MIT OR Apache-2.0
//! M2 exit (contracts §6 M2 row) criteria that run other toolchains, wrapped so the exit suite runs and reports
//! them in one place:
//!
//! | Test | Criterion | Runs |
//! |---|---|---|
//! | `hostile_client_fuzz_smoke_is_clean` | "hostile-client fuzz clean": every parser a hostile client reaches (FZ-1 VNP payloads, FZ-2 the netcode handshake, FZ-3 REBIND and path validation, FZ-4 relay admission) | `fuzz/run-smoke.sh` (cargo-fuzz, nightly; the security engineer's targets) |
//! | `hostile_world_fuzz_smoke_is_clean` | the client's side of TMR-4 (a hostile world against the player's PC): FZ-22 client stream decoders | the same |
//! | `every_target_fuzz_smoke_is_clean_and_every_committed_reproducer_replays` | the M1 fuzz smoke: all 14 targets, every committed reproducer replayed first (W3secu-7) | the same |
//!
//! Every fuzz test also asserts that `run-smoke.sh` replayed the committed reproducers of its targets and that none
//! regressed.
//! | `ts_differential_suite_node_and_luau_agree` | "TS differential suite" (ADR-0004 §b.4, §b.6): every case prints the same on Node and on Luau, and two builds are byte-identical | `tools/vn-tsc/scripts/test.mjs` |
//!
//! All `#[ignore]` (minutes of wall time, nightly Rust, Node 22). Knobs: `VN_IT_FUZZ_SECS` (seconds per target,
//! default 60), `VN_FUZZ_CORPUS` (default `$HOME/.cache/vinetwork/fuzz-corpus-it`), `VN_TSC_HOME`. Crash
//! reproducers are written under a temporary directory and listed in the failure, never into the checkout.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn home_cache(sub: &str) -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(".cache/vinetwork")
        .join(sub)
}

/// Runs the fuzz smoke for `targets`; asserts no target crashed and prints each target's final stats.
fn fuzz_smoke(targets: &[&str]) {
    let secs = vn_it::env_u64("VN_IT_FUZZ_SECS").unwrap_or(60);
    let artifacts = tempfile::Builder::new()
        .prefix("vn-it-fuzz-artifacts-")
        .tempdir_in(home_cache(""))
        .unwrap();
    let corpus = std::env::var_os("VN_FUZZ_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_cache("fuzz-corpus-it"));
    let logs = artifacts.path().join("logs");
    let script = repo().join("fuzz/run-smoke.sh");
    if !script.is_file() {
        panic!("BLOCKED: no fuzz/run-smoke.sh");
    }
    // `cargo fuzz build` rewrites fuzz/Cargo.lock (the security engineer's file) when it is stale against the
    // workspace's dependencies: keep the owner's bytes and put them back afterwards, and report a stale lock.
    let lock = repo().join("fuzz/Cargo.lock");
    let lock_before = std::fs::read(&lock).ok();
    let o = Command::new("bash")
        .arg(&script)
        .arg(secs.to_string())
        .args(targets)
        .env("VN_FUZZ_ARTIFACTS", artifacts.path())
        .env("VN_FUZZ_CORPUS", &corpus)
        .env("VN_FUZZ_LOGS", &logs)
        .output()
        .unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    eprintln!(
        "run-smoke.sh {secs} {targets:?} → {:?}\n{out}",
        o.status.code()
    );
    for t in targets {
        let log = std::fs::read_to_string(logs.join(format!("{t}.run.log"))).unwrap_or_default();
        let done = log
            .lines()
            .rev()
            .find(|l| l.starts_with("Done "))
            .unwrap_or("no 'Done' line");
        let cov = log
            .lines()
            .rev()
            .find(|l| l.contains(" cov: "))
            .unwrap_or("")
            .chars()
            .take(160)
            .collect::<String>();
        eprintln!("{t}: {done}; last status: {cov}");
        if let Some(sig) = log
            .lines()
            .find(|l| l.contains("panicked at") || l.contains("ERROR: libFuzzer"))
        {
            eprintln!("{t}: crash: {sig}");
        }
    }
    let crashes: Vec<String> = std::fs::read_dir(artifacts.path())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_dir() && e.file_name() != "logs")
        .flat_map(|d| {
            std::fs::read_dir(d.path())
                .into_iter()
                .flatten()
                .flatten()
                .map(|f| f.path().display().to_string())
        })
        .collect();
    let lock_after = std::fs::read(&lock).ok();
    if lock_after != lock_before {
        let lines = |b: &Option<Vec<u8>>| {
            b.as_deref()
                .map(|b| String::from_utf8_lossy(b).lines().count())
                .unwrap_or(0)
        };
        eprintln!(
            "NOTE: fuzz/Cargo.lock is stale against the workspace (the build rewrote it: {} → {} lines); the owner's \
             file is restored, the run used the refreshed resolution",
            lines(&lock_before),
            lines(&lock_after)
        );
        if let Some(b) = &lock_before {
            std::fs::write(&lock, b).unwrap();
        }
    }
    // Keep the artifacts for the report when something crashed.
    let kept = artifacts.keep();
    // W3secu-7: the committed reproducers were replayed first, and none regressed (nor did a reproducer listed as an
    // open finding stop crashing without leaving that list).
    let replay_failures: Vec<&str> = out
        .lines()
        .filter(|l| l.contains("REGRESSION") || l.contains("FIXED?"))
        .collect();
    assert!(
        out.contains("replay committed reproducers"),
        "run-smoke.sh did not replay the committed reproducers:\n{out}"
    );
    assert!(
        replay_failures.is_empty(),
        "committed reproducers that fail their replay: {replay_failures:#?}"
    );
    assert!(
        o.status.success() && crashes.is_empty(),
        "fuzz smoke not clean (exit {:?}); reproducers kept in {}: {crashes:#?}",
        o.status.code(),
        kept.display()
    );
    let _ = std::fs::remove_dir_all(kept);
}

/// Every target `fuzz/run-smoke.sh` builds (the M1 "fuzz smoke", threat model §10), in its order.
const ALL_FUZZ_TARGETS: &[&str] = &[
    "fz01_vnp_payload",
    "fz02_netcode_handshake",
    "fz03_rebind_path",
    "fz04_relay_admission",
    "fz06_bus_frames",
    "fz07_authority",
    "fz12_cm_commands",
    "fz13_crash_ring",
    "fz21_client_assets",
    "fz22_client_stream",
    "fz24_backup_archive",
    "fz25_control_pipe",
    "fz26_mgmt",
    "fz27_checkpoint",
];

/// The M1 fuzz smoke over every target: each committed reproducer (`fuzz/artifacts/<target>/*.bin`) replays first
/// and must pass (W3secu-7), then every target fuzzes for `VN_IT_FUZZ_SECS` with no crash.
#[test]
#[ignore = "cargo-fuzz on nightly, minutes of wall time; run with --ignored"]
fn every_target_fuzz_smoke_is_clean_and_every_committed_reproducer_replays() {
    fuzz_smoke(ALL_FUZZ_TARGETS);
}

#[test]
#[ignore = "cargo-fuzz on nightly, minutes of wall time; run with --ignored"]
fn hostile_client_fuzz_smoke_is_clean() {
    fuzz_smoke(&[
        "fz01_vnp_payload",
        "fz02_netcode_handshake",
        "fz03_rebind_path",
        "fz04_relay_admission",
    ]);
}

#[test]
#[ignore = "cargo-fuzz on nightly, minutes of wall time; run with --ignored"]
fn hostile_world_fuzz_smoke_is_clean() {
    fuzz_smoke(&["fz22_client_stream"]);
}

#[test]
#[ignore = "needs Node 22 and minutes of wall time; run with --ignored"]
fn ts_differential_suite_node_and_luau_agree() {
    let tsc = repo().join("tools/vn-tsc");
    let home = std::env::var_os("VN_TSC_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_cache("vn-tsc-it"));
    let node = |args: &[&str]| {
        let o = Command::new("node")
            .args(args)
            .current_dir(&tsc)
            .env("VN_TSC_HOME", &home)
            .output()
            .unwrap_or_else(|e| panic!("BLOCKED: node: {e}"));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        (o.status.success(), text)
    };
    let (ok, text) = node(&["scripts/build.mjs", "--quiet"]);
    assert!(ok, "vn-tsc build failed:\n{text}");
    let (ok, text) = node(&["scripts/test.mjs"]);
    // The whole report (≈ 80 lines): the pinned-toolchain and licence checks, the determinism gate (two copies in
    // different directories, byte-identical and equal to the golden output) and every Node / Luau case.
    let shown: Vec<&str> = text.lines().take(400).collect();
    eprintln!(
        "vn-tsc test (VN_TSC_HOME={}):\n{}",
        home.display(),
        shown.join("\n")
    );
    assert!(ok, "the TS differential suite failed");
    assert!(
        text.contains("determinism: byte-identical output from two directories"),
        "the determinism gate did not report"
    );
}
