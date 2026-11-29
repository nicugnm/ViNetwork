// SPDX-License-Identifier: MIT OR Apache-2.0
//! The production child layout from the real binary: a supervisor re-executing itself into `ca`, `cm`, `store`,
//! `auth`, `mgmt`, `edge` and two `sim` children, bus links over inherited UDS with mTLS, the I5 sandbox, real
//! clients through the edge; then the death table: `kill -9` of a cell worker is recovered, and after the
//! supervisor exits no child is left (ADR-0001 rev 4 §4 I5; M1 exit "child kills/RTO, no orphans").
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use vn_mockworld::Scenario;

fn children_of(parent: u32) -> Vec<(u32, String)> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return v;
    };
    for e in rd.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // pid (comm) state ppid ...
        let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r.to_owned()) else {
            continue;
        };
        let ppid: u32 = rest
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if ppid == parent {
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            v.push((pid, String::from_utf8_lossy(&cmd).replace('\0', " ")));
        }
    }
    v
}

#[test]
fn child_layout_serves_clients_recovers_a_killed_worker_and_leaves_no_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let addr = common::free_udp();
    let stats = dir.path().join("stats.json");
    let mut sup = Command::new(env!("CARGO_BIN_EXE_vn-server"))
        .args([
            "run",
            "--profile",
            "dev",
            "--children",
            "--workers",
            "2",
            "--duration",
            "40",
        ])
        .arg("--data-dir")
        .arg(dir.path().join("w"))
        .arg("--bind")
        .arg(addr.to_string())
        .arg("--stats-out")
        .arg(&stats)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let sup_pid = sup.id();
    // Drain stderr from the start (the supervisor relays every child's log through it) and keep the banner.
    let banner = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    {
        let mut err = sup.stderr.take().unwrap();
        let banner = banner.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 8192];
            loop {
                let n = err.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break;
                }
                let mut s = banner.lock().unwrap();
                if s.len() < 1 << 20 {
                    s.push_str(&String::from_utf8_lossy(&b[..n]));
                }
            }
        });
    }
    let key_file = dir.path().join("w/run/dev/token.key");
    let t = Instant::now();
    while children_of(sup_pid)
        .iter()
        .filter(|(_, c)| c.contains("--kind sim"))
        .count()
        < 2
        || !banner.lock().unwrap().contains("every child ready")
    {
        assert!(
            t.elapsed() < Duration::from_secs(90),
            "children did not start"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let kids = children_of(sup_pid);
    assert_eq!(
        kids.len(),
        8,
        "ca cm store auth mgmt edge sim-0 sim-1: {kids:?}"
    );
    let world: u64 = banner
        .lock()
        .unwrap()
        .split("--world-id ")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|s| s.parse().ok())
        .expect("world id in the banner");
    let key = common::read_key(&key_file);
    let r = common::fleet(addr, key, world, 1, 12, Scenario::Walk, 6.0);
    assert_eq!(r.connected, 12, "{}", r.to_text());
    assert_eq!(r.decode_errors, 0, "{}", r.to_text());
    assert!(r.owner_updates > 12 * 30 * 2, "{}", r.to_text());
    // Death table: kill -9 a cell worker; a fresh one replaces it.
    let sim = kids
        .iter()
        .find(|(_, c)| c.contains("--kind sim --index 0"))
        .unwrap()
        .0;
    let _ = Command::new("kill").args(["-9", &sim.to_string()]).status();
    let t = Instant::now();
    loop {
        let now = children_of(sup_pid);
        if now
            .iter()
            .any(|(p, c)| c.contains("--kind sim --index 0") && *p != sim)
            && now.len() == 8
        {
            break;
        }
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "sim-0 not restarted: {now:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let restarted_in = t.elapsed();
    // Clients again, after the recovery.
    let r = common::fleet(addr, key, world, 1000, 8, Scenario::Walk, 5.0);
    assert_eq!(r.connected, 8, "{}", r.to_text());
    assert!(r.owner_updates > 8 * 30 * 2, "{}", r.to_text());
    // Stop the supervisor (SIGTERM) and check nothing is left.
    let all: Vec<u32> = children_of(sup_pid).into_iter().map(|(p, _)| p).collect();
    let _ = Command::new("kill")
        .args(["-TERM", &sup_pid.to_string()])
        .status();
    let _ = sup.wait();
    std::thread::sleep(Duration::from_secs(1));
    let alive: Vec<u32> = all
        .iter()
        .copied()
        .filter(|p| std::path::Path::new(&format!("/proc/{p}")).exists())
        .collect();
    assert!(
        alive.is_empty(),
        "orphans after the supervisor exited: {alive:?}"
    );
    let summary = std::fs::read_to_string(&stats).unwrap();
    let v: serde_json::Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(
        v["recoveries"].as_array().map(Vec::len),
        Some(1),
        "{summary}"
    );
    let p99 = v["tick_p99_us"].as_u64().unwrap();
    let gate = if cfg!(debug_assertions) {
        60_000
    } else {
        15_000
    };
    assert!(p99 < gate, "{summary}");
    eprintln!("sim-0 replaced in {restarted_in:?}; summary {summary}");
}

#[test]
fn killing_the_supervisor_kills_every_child() {
    let dir = tempfile::tempdir().unwrap();
    let addr = common::free_udp();
    let mut sup = Command::new(env!("CARGO_BIN_EXE_vn-server"))
        .args([
            "run",
            "--profile",
            "dev",
            "--children",
            "--workers",
            "2",
            "--duration",
            "60",
        ])
        .arg("--data-dir")
        .arg(dir.path().join("w"))
        .arg("--bind")
        .arg(addr.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = sup.id();
    let t = Instant::now();
    while children_of(pid).len() < 8 {
        assert!(
            t.elapsed() < Duration::from_secs(90),
            "children did not start: {:?}",
            children_of(pid)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let kids: Vec<u32> = children_of(pid).into_iter().map(|(p, _)| p).collect();
    sup.kill().unwrap(); // SIGKILL: no cleanup code runs in the supervisor
    let _ = sup.wait();
    std::thread::sleep(Duration::from_secs(1));
    let alive: Vec<u32> = kids
        .iter()
        .copied()
        .filter(|p| {
            std::fs::read_to_string(format!("/proc/{p}/stat")).is_ok_and(|s| !s.contains(") Z "))
        })
        .collect();
    assert!(
        alive.is_empty(),
        "children alive 1 s after the supervisor was killed: {alive:?}"
    );
}
