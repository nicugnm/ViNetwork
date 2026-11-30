// SPDX-License-Identifier: MIT OR Apache-2.0
//! M2 exit (contracts §6 M2 row): "I5 escape tests incl. sibling probes on Linux and Windows, 'no Landlock, single
//! uid' refuses public exposure" (ADR-0001 rev 4 §4 I5; contracts TD4, RES-6; threat model §TD4), against the real
//! `vn-server` binary on this host's kernel.
//!
//! | Test | What |
//! |---|---|
//! | `i5_self_test_every_child_passes_every_escape_probe` | `vn-server self-test --json`: every child of the real layout runs its escape probes from inside its sandbox (foreign canaries: read, write, truncate, chmod, rename, create; parent and **sibling** `/proc/<pid>/mem`, ptrace, `kill(pid, 0)`; the management socket; x32 and foreign-arch syscalls, sockets, `unshare`, `execve`, `clone3`) and fails none; edge and script children carry seccomp with the arch guard and a default-deny allow-list, no-new-privs, non-dumpable and Landlock; the verdict matches the kernel's Landlock ABI |
//! | `i5_no_landlock_single_uid_refuses_public_exposure` | the same binary on a kernel without Landlock (`vn-it-no-landlock`: a seccomp filter makes the Landlock calls fail with `ENOSYS`), every child under one uid: the self-test refuses public exposure, and a public start (`--lan`, `0.0.0.0`) never opens a public listener |
//!
//! Windows (AppContainer, RES-7) is not covered: no Windows host here. All tests are `#[ignore]` (they need the
//! built binary): `cargo build -p vn-server && cargo test -p vn-it --test m2_i5_escape -- --ignored --nocapture`.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::{Command, Stdio};
use std::time::Duration;

use vn_it::process::server_binary;
use vn_it::server::{Launch, World, children_of, udp_port_bound, wait_for};

/// The no-Landlock wrapper built from this package.
const NO_LANDLOCK: &str = env!("CARGO_BIN_EXE_vn-it-no-landlock");

/// Barriers every edge and script child must carry for a public world (`vn_server::sandbox::public_allowed`).
const PUBLIC_BARRIERS: [&str; 5] = [
    "seccomp",
    "seccomp-arch-guard",
    "seccomp-default-deny",
    "no-new-privs",
    "non-dumpable",
];

fn blocked(what: &str) -> ! {
    panic!("BLOCKED: {what}");
}

struct SelfTest {
    code: Option<i32>,
    json: serde_json::Value,
    stderr: String,
}

fn self_test(wrapper: bool) -> SelfTest {
    let bin = server_binary().unwrap_or_else(|e| blocked(&e));
    let mut cmd = if wrapper {
        let mut c = Command::new(NO_LANDLOCK);
        c.arg(&bin);
        c
    } else {
        Command::new(&bin)
    };
    let out = cmd
        .args(["self-test", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let json = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("self-test printed no JSON ({e}): {stdout}\n--- stderr ---\n{stderr}")
    });
    SelfTest {
        code: out.status.code(),
        json,
        stderr,
    }
}

/// `(name, barriers, failed)` of every child row.
fn rows(v: &serde_json::Value) -> Vec<(String, Vec<String>, Vec<String>)> {
    let strings = |x: &serde_json::Value| -> Vec<String> {
        x.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    v["children"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|r| {
                    (
                        r[0].as_str().unwrap_or("").to_owned(),
                        strings(&r[3]),
                        strings(&r[4]),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn landlock_abi(barriers: &[String]) -> u32 {
    barriers
        .iter()
        .find_map(|b| b.strip_prefix("landlock-abi-")?.parse().ok())
        .unwrap_or(0)
}

fn is_edge_or_script(name: &str) -> bool {
    name == "edge" || name.starts_with("sim")
}

#[test]
#[ignore = "needs the vn-server binary; run with --ignored"]
fn i5_self_test_every_child_passes_every_escape_probe() {
    let t = self_test(false);
    let r = rows(&t.json);
    for (n, b, f) in &r {
        eprintln!("{n}: barriers {b:?} failed {f:?}");
    }
    eprintln!(
        "self-test exit {:?}; public_refused {}",
        t.code, t.json["public_refused"]
    );
    let names: Vec<&str> = r.iter().map(|x| x.0.as_str()).collect();
    for want in ["ca", "cm", "store", "auth", "mgmt", "edge", "sim-0"] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }
    // Every probe of every child was refused: a probe that got through, or could not run (no sibling to probe, a
    // missing management socket), is a failed check.
    for (n, _, f) in &r {
        assert!(f.is_empty(), "{n} failed escape probes {f:?}");
    }
    let probe_errors: Vec<&str> = t
        .stderr
        .lines()
        .filter(|l| l.contains("self-test:") && (l.contains("ERROR") || l.contains("WARN")))
        .collect();
    assert!(probe_errors.is_empty(), "{probe_errors:#?}");
    for (n, b, _) in r.iter().filter(|x| is_edge_or_script(&x.0)) {
        for want in PUBLIC_BARRIERS {
            assert!(b.iter().any(|x| x == want), "{n} lacks {want}: {b:?}");
        }
    }
    for (n, b, _) in &r {
        assert!(
            b.iter().any(|x| x == "non-dumpable"),
            "{n} is dumpable: {b:?}"
        );
    }
    // The verdict follows the kernel: Landlock ABI ≥ 3 on every edge and script child → public allowed, exit 0.
    let abi = r
        .iter()
        .filter(|x| is_edge_or_script(&x.0))
        .map(|x| landlock_abi(&x.1))
        .min()
        .unwrap_or(0);
    if abi >= vn_server::sandbox::MIN_PUBLIC_LANDLOCK_ABI {
        assert!(t.json["public_refused"].is_null(), "{}", t.json);
        assert_eq!(t.code, Some(0));
    } else {
        assert!(t.json["public_refused"].is_string(), "{}", t.json);
        assert_ne!(t.code, Some(0));
    }
    eprintln!("Landlock ABI {abi}: every probe refused in every child");
}

/// The uid of `pid` (real uid from `/proc/<pid>/status`).
fn uid_of(pid: u32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[test]
#[ignore = "needs the vn-server binary; run with --ignored"]
fn i5_no_landlock_single_uid_refuses_public_exposure() {
    // 1. The self-test on a kernel without Landlock: no Landlock barrier anywhere, public exposure refused.
    let t = self_test(true);
    let r = rows(&t.json);
    for (n, b, f) in &r {
        eprintln!("no-landlock {n}: barriers {b:?} failed {f:?}");
    }
    let refused = t.json["public_refused"].as_str().unwrap_or("").to_owned();
    eprintln!(
        "no-landlock self-test exit {:?}; public_refused {refused:?}",
        t.code
    );
    assert!(!r.is_empty(), "no child rows:\n{}", t.stderr);
    for (n, b, _) in &r {
        assert!(
            !b.iter().any(|x| x.starts_with("landlock")),
            "{n} reports Landlock although the wrapper removed it: {b:?}"
        );
    }
    assert!(
        refused.contains("Landlock not enforced"),
        "public exposure not refused for the missing Landlock: {refused:?}"
    );
    assert_ne!(t.code, Some(0), "the self-test passed without Landlock");

    // 2. A public start (dev profile, `--lan`, every address) under the same kernel: the world must not listen.
    let dir = tempfile::tempdir().unwrap();
    let port = vn_it::server::free_udp().port();
    let bind = std::net::SocketAddr::from(([0, 0, 0, 0], port));
    let mut l = Launch::children(60).arg("--lan");
    l.wrapper = Some((NO_LANDLOCK.into(), Vec::new()));
    let mut w = World::start(&dir.path().join("w"), bind, &l).unwrap_or_else(|e| blocked(&e));
    let mut ever_bound = false;
    // Every child seen while the world starts: (pid, `--kind K`, uid).
    let mut uids: Vec<(u32, String, Option<u32>)> = Vec::new();
    let settled = wait_for(Duration::from_secs(90), || {
        ever_bound |= udp_port_bound(port);
        for (p, c) in children_of(w.pid) {
            if !uids.iter().any(|(q, _, _)| *q == p) {
                let kind = c
                    .split(" --kind ")
                    .nth(1)
                    .and_then(|r| r.split_whitespace().next())
                    .unwrap_or("?")
                    .to_owned();
                uids.push((p, kind, uid_of(p)));
            }
        }
        w.try_exit().is_some() || w.log().contains("every child ready")
    });
    // Keep watching the port for a few seconds if the world stayed up.
    let _ = wait_for(Duration::from_secs(3), || {
        ever_bound |= udp_port_bound(port);
        false
    });
    let log = w.log();
    let exit = w.try_exit();
    let me = uid_of(std::process::id());
    eprintln!(
        "no-landlock public start: settled {settled:?}, exit {exit:?}, port {port} ever bound {ever_bound}; child uids \
         {uids:?} (test uid {me:?})\n{}",
        w.tail(15)
    );
    assert!(
        settled.is_some(),
        "the start neither finished nor failed:\n{}",
        w.tail(60)
    );
    assert!(
        log.contains("refused public exposure"),
        "no refusal logged:\n{}",
        w.tail(60)
    );
    assert!(
        !ever_bound,
        "a public listener was opened without Landlock:\n{}",
        w.tail(60)
    );
    assert!(!log.contains("edge listening"), "{}", w.tail(60));
    // Single uid: every child the supervisor started runs under the caller's uid (no per-kind uid separation).
    assert!(uids.len() >= 3, "too few children observed: {uids:?}");
    assert!(
        uids.iter().all(|(_, _, u)| *u == me),
        "children under other uids: {uids:?}"
    );
    match exit {
        Some(code) => assert_eq!(code, Some(1), "a refused public start exits 1"),
        None => {
            let (code, v, orphans) = w.stop();
            assert!(orphans.is_empty(), "{orphans:?}");
            assert_eq!(code, Some(0));
            assert!(v["public_refused"].is_string(), "{v:#}");
        }
    }
}
