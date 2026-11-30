// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn doctor`: local checks of a world directory and this host (contracts TD4, §5.7, RES-6; T4secu-13).
//!
//! | Check | Fails when |
//! |---|---|
//! | `world.dir` | the world directory is missing, a symlink, not owned by this user, or open to group/others |
//! | `world.config` | `world.toml` does not parse |
//! | `perm.secrets`, `perm.data`, `perm.run` | an entry is a symlink, not owned by this user, or open to group/others |
//! | `root-key` | the offline root CA key (`offline/root-ca.key.pem`) or another private key lies in the world directory outside `secrets/` (production: fail; dev: warning) |
//! | `exposure.bind` | (warnings only) the edge listens beyond loopback, or `public` disagrees with the bind |
//! | `env.secrets` | an environment variable carries key material (contracts §5.7: never in config, environment or argv) |
//! | `sandbox.landlock` | (Linux) no Landlock: a fail for public worlds, a warning otherwise; ABI < 3 / < 6 warn (truncate, signals) |
//! | `sandbox.self-test` | `vn-server self-test` refuses public exposure on a public world (warning on a loopback world) |
//!
//! Exit status 1 when any check fails. Values of environment variables are never printed.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::world;

/// A check's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Fine.
    Ok,
    /// Worth a look; does not fail.
    Warn,
    /// Fails `vn doctor`.
    Fail,
    /// Not run.
    Skip,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Skip => "skip",
        }
    }
}

/// One check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Id.
    pub name: &'static str,
    /// Outcome.
    pub status: Status,
    /// Why.
    pub detail: String,
}

/// `vn doctor` options.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// World directory.
    pub world: PathBuf,
    /// Explicit `vn-server`.
    pub server_bin: Option<PathBuf>,
    /// Run `vn-server self-test`.
    pub self_test: bool,
    /// `--hosting`.
    pub hosting: bool,
    /// `--exposure`.
    pub exposure: bool,
}

fn check(name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

/// Renders the checks as text.
pub fn render(checks: &[Check]) -> String {
    let mut s = String::new();
    for c in checks {
        s.push_str(&format!(
            "{:4}  {:18} {}\n",
            c.status.label(),
            c.name,
            c.detail
        ));
    }
    let fails = checks.iter().filter(|c| c.status == Status::Fail).count();
    let warns = checks.iter().filter(|c| c.status == Status::Warn).count();
    s.push_str(&format!("{fails} failed, {warns} warnings\n"));
    s
}

/// True if any check failed.
pub fn failed(checks: &[Check]) -> bool {
    checks.iter().any(|c| c.status == Status::Fail)
}

#[cfg(unix)]
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Problems of one path: symlink, owner, group/other bits.
#[cfg(unix)]
fn path_problem(p: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) => return Some(format!("{}: {e}", p.display())),
    };
    if m.file_type().is_symlink() {
        return Some(format!("{} is a symlink", p.display()));
    }
    if m.uid() != euid() {
        return Some(format!(
            "{} is owned by uid {}, not this user",
            p.display(),
            m.uid()
        ));
    }
    // Sockets are reachable by mode too; directories, files and sockets all need group/other bits cleared.
    if m.mode() & 0o077 != 0 {
        return Some(format!(
            "{} has mode {:o} (group/other access)",
            p.display(),
            m.mode() & 0o777
        ));
    }
    None
}

#[cfg(not(unix))]
fn path_problem(_p: &Path) -> Option<String> {
    None // TODO(M2): Windows ACL checks (contracts §5.7).
}

/// Walks `dir` (bounded) and returns the first problems found.
fn tree_problems(dir: &Path, limit_entries: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(d) = stack.pop() {
        if let Some(p) = path_problem(&d) {
            out.push(p);
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            seen = seen.saturating_add(1);
            if seen > limit_entries || out.len() >= 8 {
                return out;
            }
            let p = e.path();
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => stack.push(p),
                Ok(_) => {
                    if let Some(prob) = path_problem(&p) {
                        out.push(prob);
                    }
                }
                Err(_) => {}
            }
        }
    }
    out
}

fn perm_check(name: &'static str, dir: &Path) -> Check {
    if !dir.exists() {
        return check(
            name,
            Status::Skip,
            format!("{} does not exist", dir.display()),
        );
    }
    let probs = tree_problems(dir, 20_000);
    if probs.is_empty() {
        check(name, Status::Ok, format!("{}: owner only", dir.display()))
    } else {
        check(name, Status::Fail, probs.join("; "))
    }
}

/// Files in the world directory, outside `secrets/`, that hold a private key (the default root-key place first).
fn stray_private_keys(world_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(world_dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if m.is_dir() {
                // secrets/ is where keys belong; data/ holds store files, not PEM.
                if depth == 0 && (name == "secrets" || name == "data") {
                    continue;
                }
                if depth < 3 {
                    stack.push((p, depth + 1));
                }
            } else if m.is_file() && m.len() <= 64 * 1024 {
                let n = name.to_string_lossy();
                if (n.ends_with(".pem") || n.ends_with(".key"))
                    && std::fs::read_to_string(&p).is_ok_and(|t| t.contains("PRIVATE KEY-----"))
                {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

fn bind_check(cfg: &world::WorldConfig) -> Check {
    let Ok(addr) = cfg.edge.bind.parse::<SocketAddr>() else {
        return check(
            "exposure.bind",
            Status::Fail,
            format!("edge.bind {:?} is not an address", cfg.edge.bind),
        );
    };
    let ip = addr.ip();
    if ip.is_loopback() {
        if cfg.edge.public {
            check(
                "exposure.bind",
                Status::Warn,
                format!(
                    "edge.public = true but the edge binds loopback {addr}: players cannot reach it"
                ),
            )
        } else {
            check(
                "exposure.bind",
                Status::Ok,
                format!("edge on loopback {addr}: not reachable from the network"),
            )
        }
    } else if ip.is_unspecified() {
        check(
            "exposure.bind",
            Status::Warn,
            format!(
                "edge binds every interface ({addr}): the world is public (TD4) and needs a passing self-test with \
                 a barrier; prefer one address"
            ),
        )
    } else if cfg.edge.public {
        check(
            "exposure.bind",
            Status::Ok,
            format!("public world, edge on {addr} (TD4 gate applies)"),
        )
    } else {
        check(
            "exposure.bind",
            Status::Warn,
            format!(
                "edge on {addr} with edge.public = false: any non-loopback listener makes the world public (TD4)"
            ),
        )
    }
}

/// Environment variables that look like key material (names only).
pub fn secret_env_names(vars: impl IntoIterator<Item = (String, String)>) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in vars {
        let up = k.to_ascii_uppercase();
        let pointer = ["_FILE", "_PATH", "_DIR", "_SOCKET", "_HOME", "_BIN"]
            .iter()
            .any(|s| up.ends_with(s));
        let named = ["KEY", "TOKEN", "SECRET", "PASSWORD", "PASSPHRASE"]
            .iter()
            .any(|s| up.contains(s));
        let pem = v.contains("-----BEGIN");
        if pem || (named && !pointer && v.len() >= 16 && !v.contains('/')) {
            out.push(k);
        }
    }
    out.sort();
    out
}

/// The kernel's Landlock ABI, probed by creating (never applying) a ruleset per ABI level.
#[cfg(target_os = "linux")]
pub fn landlock_abi() -> Option<u8> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, Scope,
    };
    let fs = |abi: ABI| {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.create())
            .is_ok()
    };
    let net = || {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessNet::from_all(ABI::V4))
            .and_then(|r| r.create())
            .is_ok()
    };
    let scope = || {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .scope(Scope::from_all(ABI::V6))
            .and_then(|r| r.create())
            .is_ok()
    };
    if !fs(ABI::V1) {
        return None;
    }
    let mut abi = 1;
    if fs(ABI::V2) {
        abi = 2;
    }
    if abi == 2 && fs(ABI::V3) {
        abi = 3;
    }
    if abi == 3 && net() {
        abi = 4;
    }
    if abi == 4 && fs(ABI::V5) {
        abi = 5;
    }
    if abi == 5 && scope() {
        abi = 6;
    }
    Some(abi)
}

fn landlock_check(public: bool) -> Check {
    #[cfg(target_os = "linux")]
    {
        match landlock_abi() {
            None => check(
                "sandbox.landlock",
                if public { Status::Fail } else { Status::Warn },
                "Landlock is not available: without it (or distinct uids) public exposure is refused (TD4)",
            ),
            Some(n) if n < 3 => check(
                "sandbox.landlock",
                Status::Warn,
                format!(
                    "Landlock ABI {n}: truncate(2) is not mediated (ABI 3) and signals are not scoped (ABI 6)"
                ),
            ),
            Some(n) if n < 6 => check(
                "sandbox.landlock",
                Status::Warn,
                format!("Landlock ABI {n}: signals to siblings are not scoped (ABI 6)"),
            ),
            Some(n) => check("sandbox.landlock", Status::Ok, format!("Landlock ABI {n}")),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = public;
        check("sandbox.landlock", Status::Skip, "not Linux")
    }
}

fn self_test_check(o: &Options, public: bool) -> Check {
    if !o.self_test {
        return check("sandbox.self-test", Status::Skip, "--no-self-test");
    }
    let env_bin = std::env::var("VN_SERVER_BIN").ok();
    let exe = std::env::current_exe().ok();
    let path = std::env::var("PATH").ok();
    let cands = crate::dev::candidates(
        o.server_bin.as_deref(),
        env_bin.as_deref(),
        exe.as_deref(),
        path.as_deref(),
    );
    let Some(bin) = crate::dev::locate(&cands) else {
        return check(
            "sandbox.self-test",
            if public { Status::Fail } else { Status::Warn },
            "vn-server not found (--server-bin or $VN_SERVER_BIN): the TD4 self-test was not run",
        );
    };
    let out = run_with_timeout(
        Command::new(&bin).args(["self-test", "--json"]),
        Duration::from_secs(120),
    );
    let (code, stdout) = match out {
        Ok(v) => v,
        Err(e) => {
            return check(
                "sandbox.self-test",
                Status::Fail,
                format!("{}: {e}", bin.display()),
            );
        }
    };
    let summary: serde_json::Value = match serde_json::from_slice(&stdout) {
        Ok(v) => v,
        Err(_) => {
            return check(
                "sandbox.self-test",
                Status::Fail,
                format!(
                    "{} self-test exited {code:?} without a JSON summary",
                    bin.display()
                ),
            );
        }
    };
    let children = summary
        .get("children")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    match summary
        .get("public_refused")
        .and_then(serde_json::Value::as_str)
    {
        None if code == Some(0) => check(
            "sandbox.self-test",
            Status::Ok,
            format!("{children} sandboxed children passed; public exposure allowed"),
        ),
        None => check(
            "sandbox.self-test",
            Status::Fail,
            format!("self-test exited {code:?}"),
        ),
        Some(why) => check(
            "sandbox.self-test",
            if public { Status::Fail } else { Status::Warn },
            format!("public exposure refused: {why}"),
        ),
    }
}

fn run_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<(Option<i32>, Vec<u8>), String> {
    use std::io::Read as _;
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut so = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = so.as_mut() {
            let _ = s.take(4 * 1024 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Ok((st.code(), reader.join().unwrap_or_default())),
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("no result within {} s", timeout.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Runs every check.
pub fn run(o: &Options) -> Vec<Check> {
    let mut out = Vec::new();
    let w = &o.world;
    match std::fs::symlink_metadata(w) {
        Err(e) => {
            out.push(check(
                "world.dir",
                Status::Fail,
                format!("{}: {e} (run `vn world init`)", w.display()),
            ));
            return out;
        }
        Ok(_) => match path_problem(w) {
            Some(p) => out.push(check("world.dir", Status::Fail, p)),
            None => out.push(check(
                "world.dir",
                Status::Ok,
                format!("{}: owner only", w.display()),
            )),
        },
    }
    let cfg = std::fs::read_to_string(w.join(world::CONFIG_FILE))
        .map_err(|e| e.to_string())
        .and_then(|t| world::WorldConfig::parse(&t));
    let (profile, public) = match &cfg {
        Ok(c) => {
            out.push(check(
                "world.config",
                Status::Ok,
                format!(
                    "world {} ({}), profile {}",
                    c.world.id,
                    c.world.name,
                    c.world.profile.as_str()
                ),
            ));
            (Some(c.world.profile), c.edge.public)
        }
        Err(e) => {
            out.push(check(
                "world.config",
                Status::Fail,
                format!("{}: {e}", world::CONFIG_FILE),
            ));
            (None, false)
        }
    };
    out.push(perm_check("perm.secrets", &w.join("secrets")));
    out.push(perm_check("perm.data", &w.join("data")));
    out.push(perm_check("perm.run", &w.join("run")));
    let keys = stray_private_keys(w);
    if keys.is_empty() {
        out.push(check(
            "root-key",
            Status::Ok,
            "no private key outside secrets/ in the world directory",
        ));
    } else {
        let list: Vec<String> = keys.iter().map(|k| k.display().to_string()).collect();
        let production = profile != Some(world::Profile::Dev);
        out.push(check(
            "root-key",
            if production { Status::Fail } else { Status::Warn },
            format!(
                "private key material in the world directory: {}. The offline root CA key must leave the host the \
                 world runs on (T-35): move it to offline storage",
                list.join(", ")
            ),
        ));
    }
    if let Ok(c) = &cfg {
        out.push(bind_check(c));
    }
    let leaked = secret_env_names(std::env::vars());
    if leaked.is_empty() {
        out.push(check(
            "env.secrets",
            Status::Ok,
            "no key material in the environment",
        ));
    } else {
        out.push(check(
            "env.secrets",
            Status::Fail,
            format!(
                "environment variables look like key material: {} (contracts §5.7: secrets live in secrets/, never \
                 in config, environment or argv; pass a *_FILE path instead)",
                leaked.join(", ")
            ),
        ));
    }
    out.push(landlock_check(public));
    out.push(self_test_check(o, public));
    if o.exposure {
        out.push(check(
            "exposure.paths",
            Status::Skip,
            "relay links, web pool, DNS and port-forward checks: TODO(M3) (contracts RES-9)",
        ));
    }
    if o.hosting {
        out.push(check(
            "hosting",
            Status::Skip,
            "multi-tenant hosting checks (cgroups, shared caches, tenant separation): TODO(M3) (contracts §3.3)",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_like_environment_is_named_never_printed() {
        let vars = vec![
            (
                "VN_OPERATOR_KEY_FILE".to_owned(),
                "/home/op/key.pem".to_owned(),
            ),
            (
                "VN_TOKEN_KEY".to_owned(),
                "0123456789abcdef0123456789abcdef".to_owned(),
            ),
            (
                "ROOT".to_owned(),
                "-----BEGIN PRIVATE KEY-----\nabc".to_owned(),
            ),
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("KEYBOARD".to_owned(), "us".to_owned()),
        ];
        assert_eq!(
            secret_env_names(vars),
            vec!["ROOT".to_owned(), "VN_TOKEN_KEY".to_owned()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fresh_dev_world_reports_the_root_key_and_a_production_world_fails_on_it() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        let mut o = world::InitOptions {
            world_dir: dir.clone(),
            name: "doc".into(),
            partitions: world::DEFAULT_PARTITIONS,
            profile: world::Profile::Dev,
            root_key: world::RootKeyOut::Default,
            world_id: Some(vn_types::WorldId::new(7)),
            now: vn_types::UnixMillis::new(1_900_000_000_000),
        };
        world::init(&o).unwrap();
        let opts = Options {
            world: dir.clone(),
            self_test: false,
            ..Options::default()
        };
        let checks = run(&opts);
        let rk = checks.iter().find(|c| c.name == "root-key").unwrap();
        assert_eq!(rk.status, Status::Warn, "{rk:?}");
        assert!(rk.detail.contains("offline/root-ca.key.pem"));
        for name in [
            "world.dir",
            "world.config",
            "perm.secrets",
            "perm.data",
            "perm.run",
            "exposure.bind",
        ] {
            let c = checks.iter().find(|c| c.name == name).unwrap();
            assert_eq!(c.status, Status::Ok, "{c:?}");
        }
        // A production world: `vn world init` refuses to put the root key inside it (T4secu-13), so it starts clean.
        let pdir = tmp.path().join("p");
        let media = tmp.path().join("offline-media");
        std::fs::create_dir_all(&media).unwrap();
        o.world_dir = pdir.clone();
        o.profile = world::Profile::Production;
        o.root_key = world::RootKeyOut::File(media.join("root-ca.key.pem"));
        world::init(&o).unwrap();
        let prod = Options {
            world: pdir.clone(),
            self_test: false,
            ..Options::default()
        };
        let rk = run(&prod)
            .into_iter()
            .find(|c| c.name == "root-key")
            .unwrap();
        assert_eq!(rk.status, Status::Ok, "{rk:?}");
        // The operator copies the key back into the world directory: a failure, naming the file.
        std::fs::create_dir_all(pdir.join("offline")).unwrap();
        std::fs::copy(
            media.join("root-ca.key.pem"),
            pdir.join("offline").join("root-ca.key.pem"),
        )
        .unwrap();
        let checks = run(&prod);
        assert!(failed(&checks));
        let rk = checks.iter().find(|c| c.name == "root-key").unwrap();
        assert_eq!(rk.status, Status::Fail, "{rk:?}");
        assert!(rk.detail.contains("root-ca.key.pem"), "{rk:?}");
        // So does a private key anywhere else in the world directory outside secrets/.
        std::fs::remove_file(pdir.join("offline").join("root-ca.key.pem")).unwrap();
        std::fs::copy(
            media.join("root-ca.key.pem"),
            pdir.join("logs").join("backup.pem"),
        )
        .unwrap();
        let rk = run(&prod)
            .into_iter()
            .find(|c| c.name == "root-key")
            .unwrap();
        assert_eq!(rk.status, Status::Fail, "{rk:?}");
        assert!(rk.detail.contains("backup.pem"), "{rk:?}");
    }

    #[cfg(unix)]
    #[test]
    fn open_permissions_fail() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        world::init(&world::InitOptions {
            world_dir: dir.clone(),
            name: "doc".into(),
            partitions: world::DEFAULT_PARTITIONS,
            profile: world::Profile::Dev,
            root_key: world::RootKeyOut::Stdout,
            world_id: Some(vn_types::WorldId::new(9)),
            now: vn_types::UnixMillis::new(1_900_000_000_000),
        })
        .unwrap();
        let key = dir.join("secrets/ca/intermediate.key.pem");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let checks = run(&Options {
            world: dir,
            self_test: false,
            ..Options::default()
        });
        let s = checks.iter().find(|c| c.name == "perm.secrets").unwrap();
        assert_eq!(s.status, Status::Fail, "{s:?}");
        assert!(s.detail.contains("intermediate.key.pem"));
        assert_eq!(
            checks.iter().find(|c| c.name == "root-key").unwrap().status,
            Status::Ok
        );
    }

    #[test]
    fn missing_world_fails() {
        let checks = run(&Options {
            world: PathBuf::from("/nonexistent/world"),
            ..Options::default()
        });
        assert!(failed(&checks));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_probe_does_not_restrict_this_process() {
        let _ = landlock_abi();
        // Still able to read anything we could read before: the probe never calls restrict_self.
        assert!(std::fs::read_to_string("/proc/self/status").is_ok());
    }
}
