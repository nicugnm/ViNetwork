// SPDX-License-Identifier: MIT OR Apache-2.0
//! Driving the `vn-server` binary for the process-level M1 tests (child kills, RTO, ring attribution, orphans).
//!
//! These helpers only locate the binary, probe what its command line offers, start it with a scratch world, and
//! read `/proc` for its process tree (Linux). The tests decide; when the binary lacks what a criterion needs they
//! report **BLOCKED** with the probe output instead of passing.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Where the `vn-server` binary is: `$VN_SERVER_BIN`, else `$CARGO_TARGET_DIR/{debug,release}/vn-server`, else
/// `<workspace>/target/{debug,release}/vn-server`. The newest existing candidate wins.
pub fn server_binary() -> Result<PathBuf, String> {
    binary("vn-server", "VN_SERVER_BIN")
}

/// The `vn-bot` binary, located like [`server_binary`] (`$VN_BOT_BIN` overrides).
pub fn bot_binary() -> Result<PathBuf, String> {
    binary("vn-bot", "VN_BOT_BIN")
}

/// The `vn` developer CLI (`cargo build -p vn-cli`), located like [`server_binary`] (`$VN_BIN` overrides).
pub fn vn_binary() -> Result<PathBuf, String> {
    binary("vn", "VN_BIN")
}

/// The headless mock client (`cargo build -p vn-mock-client`), located like [`server_binary`]
/// (`$VN_MOCK_CLIENT_BIN` overrides).
pub fn mock_client_binary() -> Result<PathBuf, String> {
    binary("vn-mock-client", "VN_MOCK_CLIENT_BIN")
}

fn binary(name: &str, var: &str) -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var(var) {
        let p = PathBuf::from(p);
        return if p.is_file() {
            Ok(p)
        } else {
            Err(format!("{var}={} is not a file", p.display()))
        };
    }
    let mut roots = Vec::new();
    if let Ok(t) = std::env::var("CARGO_TARGET_DIR") {
        roots.push(PathBuf::from(t));
    }
    roots.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target"),
    );
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for r in roots {
        for profile in ["debug", "release"] {
            let p = r.join(profile).join(name);
            if let Ok(m) = std::fs::metadata(&p)
                && m.is_file()
            {
                let t = m.modified().unwrap_or(std::time::UNIX_EPOCH);
                if best.as_ref().is_none_or(|(bt, _)| t > *bt) {
                    best = Some((t, p));
                }
            }
        }
    }
    best.map(|(_, p)| p)
        .ok_or_else(|| format!("no {name} binary: run `cargo build -p {name}` (or set {var})"))
}

/// Output of one short command (exit code, stdout+stderr), killed after `timeout`.
#[derive(Debug, Clone)]
pub struct Probe {
    /// Exit code (`None` if killed or signalled).
    pub code: Option<i32>,
    /// Combined output.
    pub output: String,
    /// True if the timeout killed it.
    pub timed_out: bool,
}

/// Runs `bin args…` for at most `timeout`.
pub fn probe(bin: &Path, args: &[&str], timeout: Duration) -> Probe {
    let child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            return Probe {
                code: None,
                output: format!("spawn failed: {e}"),
                timed_out: false,
            };
        }
    };
    let start = Instant::now();
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                timed_out = true;
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => break,
        }
    }
    let out = child.wait_with_output();
    match out {
        Ok(o) => Probe {
            code: o.status.code(),
            output: format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            timed_out,
        },
        Err(e) => Probe {
            code: None,
            output: format!("wait failed: {e}"),
            timed_out,
        },
    }
}

/// Starts `bin args…` in the background with its output appended to `log`.
pub fn spawn_logged(bin: &Path, args: &[&str], log: &Path) -> std::io::Result<Child> {
    let f = std::fs::File::create(log)?;
    let g = f.try_clone()?;
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(f))
        .stderr(Stdio::from(g))
        .spawn()
}

/// One process from `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    /// Pid.
    pub pid: u32,
    /// Parent pid.
    pub ppid: u32,
    /// Command line (NUL → space).
    pub cmdline: String,
    /// State letter (`Z` = zombie).
    pub state: char,
}

/// Every process this user can read (Linux `/proc`; empty elsewhere).
pub fn processes() -> Vec<Proc> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return v;
    };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // pid (comm) state ppid …; comm may contain spaces and parentheses: split after the last ')'.
        let Some(rest) = stat.rfind(')').map(|i| &stat[i + 1..]) else {
            continue;
        };
        let mut it = rest.split_whitespace();
        let state = it.next().and_then(|s| s.chars().next()).unwrap_or('?');
        let ppid = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline"))
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .replace('\0', " ")
                    .trim()
                    .to_owned()
            })
            .unwrap_or_default();
        v.push(Proc {
            pid,
            ppid,
            cmdline,
            state,
        });
    }
    v
}

/// `root` and every descendant of it.
pub fn tree(root: u32) -> Vec<Proc> {
    let all = processes();
    let mut out: Vec<Proc> = all.iter().filter(|p| p.pid == root).cloned().collect();
    let mut frontier = vec![root];
    while let Some(p) = frontier.pop() {
        for c in all.iter().filter(|c| c.ppid == p) {
            if !out.iter().any(|o| o.pid == c.pid) {
                out.push(c.clone());
                frontier.push(c.pid);
            }
        }
    }
    out
}

/// Live (non-zombie) processes whose command line contains `marker` (e.g. a scratch world directory).
pub fn with_marker(marker: &str) -> Vec<Proc> {
    processes()
        .into_iter()
        .filter(|p| p.state != 'Z' && p.cmdline.contains(marker))
        .collect()
}

/// Sends SIGKILL to `pid` (via `kill -9`; no libc dependency).
pub fn kill9(pid: u32) -> bool {
    Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

/// Polls `f` every 20 ms until it holds or `limit` passes; returns the elapsed time if it held.
pub fn wait_for(limit: Duration, mut f: impl FnMut() -> bool) -> Option<Duration> {
    let start = Instant::now();
    while start.elapsed() < limit {
        if f() {
            return Some(start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// A free loopback UDP port (bound and released; racy by nature, fine for tests).
pub fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .unwrap_or(47_600)
}

/// A scratch world directory with a `world.toml` (format 1, as `vn world init` writes it) for `profile`, the edge
/// bound to `127.0.0.1:port`. Returns the directory guard and the world id.
pub fn scratch_world(profile: &str, port: u16) -> std::io::Result<(tempfile::TempDir, u64)> {
    let dir = tempfile::Builder::new().prefix("vn-it-world-").tempdir()?;
    let id: u64 = 0x5eed_0000_0000_0000 | u64::from(std::process::id()) << 16 | u64::from(port);
    let toml = format!(
        "format = 1\n\n[world]\nid = \"{id:016x}\"\nname = \"vn-it\"\nprofile = \"{profile}\"\ncreated_unix_ms = 0\n\n[edge]\nbind = \"127.0.0.1:{port}\"\npublic = false\n"
    );
    std::fs::write(dir.path().join("world.toml"), toml)?;
    Ok((dir, id))
}

/// Kills a child process and reaps it (best effort).
pub fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
