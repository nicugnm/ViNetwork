// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn doctor`: local checks of a world directory and this host (contracts TD4, §5.7, B10, RES-6, RES-9; T4secu-13).
//!
//! | Check | Fails when |
//! |---|---|
//! | `world.dir` | the world directory is missing, a symlink, not owned by this user, or open to group/others |
//! | `world.config` | `world.toml` does not parse (the sections `vn doctor` reads; vn-server validates the rest at start) |
//! | `perm.secrets`, `perm.data`, `perm.run` | an entry is a symlink, not owned by this user, or open to group/others |
//! | `root-key` | the offline root CA key (`offline/root-ca.key.pem`) or another private key lies in the world directory outside `secrets/` (production: fail; dev: warning) |
//! | `exposure.bind` | (warnings only) the edge listens beyond loopback, `public` disagrees with the bind, or a dev world is reachable beyond loopback (`vn dev --lan` has no barrier, W3secu-8) |
//! | `env.secrets` | the environment of a running `vn-server` of this world (`/proc/<pid>/environ`; this shell's while none runs) carries key material (contracts §5.7: never in config, environment or argv; rules in [`secrets`]) |
//! | `config.secrets` | a TOML or `.env` file of the world directory (outside `secrets/`, `data/`, `run/`, `offline/`) carries key material ([`secrets`]) |
//! | `argv.secrets` | (Linux) a running `vn-server` of this world carries key material on its command line ([`secrets`]) |
//! | `client.secrets` | a file the world's resources ship to every player (client tree, built manifest, `events.json`) carries key material ([`secrets`]) |
//! | `connection.hook` | `[connection] hook` names a resource or plugin that is not loaded, has no service side or is not approved for `connection.hook`, or is missing while a loaded resource requests it (warning: `fail = "open"`, or `hook = "none"` while a resource requests it) ([`connection`]) |
//! | `resources.grants` | a `[resources.grants]` key names no loaded resource, or a grant is not a known capability ([`connection`]) |
//! | `ca.expiry` | the intermediate (`secrets/ca/`) or root CA certificate has expired (warning 30 / 180 days ahead) ([`cert`]) |
//! | `sandbox.landlock` | (Linux) no Landlock, or an ABI below 3, on a public world (vn-server refuses its public exposure); a warning otherwise and below ABI 6 |
//! | `sandbox.self-test` | `vn-server self-test` refuses public exposure on a public world (warning on a loopback world) |
//! | `hosting.*` | `--hosting`: uid, groups, other tenants, filesystem, secret modes, Yama, seccomp, cgroup ([`hosting`]) |
//! | `exposure.*` | `--exposure`: front, live listeners, relay pools, direct egress, DNS and CAA from `deploy.toml` ([`exposure`]) |
//!
//! Exit status 1 when any check fails. Values of environment variables, config keys and arguments are never printed.
//! The host facts come from [`host::Host`], which tests point at fixture trees.

mod cert;
mod connection;
mod dns;
mod exposure;
pub mod host;
mod hosting;
pub mod secrets;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::world;
use host::Host;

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

/// The parts of `world.toml` `vn doctor` reads. vn-server's config has more sections (`[map]`, `[cluster]`,
/// `[resources]`, `[front]`, `[identity]`, ...), so this view ignores what it does not need instead of refusing it
/// (the strict reader is vn-server's, at start).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldView {
    /// `[world] id`.
    pub id: String,
    /// `[world] name`.
    pub name: String,
    /// `[world] profile`.
    pub profile: world::Profile,
    /// `[edge] bind` (vn-server's default when absent).
    pub edge_bind: Option<SocketAddr>,
    /// `[edge] bind` as written.
    pub edge_bind_raw: String,
    /// `[edge] public`: the operator's intent (TD4 decides from the bind).
    pub edge_public: bool,
    /// `[front] bind` (absent or empty: no front).
    pub front_bind: Option<SocketAddr>,
    /// Resources granted `http` in `[resources.grants]`.
    pub http_resources: Vec<String>,
    /// Resources granted a `plugin:` capability.
    pub plugin_resources: Vec<String>,
}

/// `[edge] bind` when `world.toml` names none (vn-server's `DEFAULT_EDGE_BIND`).
const DEFAULT_EDGE_BIND: &str = world::DEFAULT_EDGE_BIND;
/// Largest `world.toml` read (vn-server's limit).
const MAX_CONFIG_BYTES: u64 = 1 << 20;
/// The lowest Landlock ABI vn-server accepts as a barrier for public exposure (vn-server
/// `sandbox::MIN_PUBLIC_LANDLOCK_ABI`: `truncate(2)` is mediated from ABI 3).
pub const MIN_PUBLIC_LANDLOCK_ABI: u32 = 3;

impl WorldView {
    /// Parses `world.toml` text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let v: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
        let format = v
            .get("format")
            .and_then(toml::Value::as_integer)
            .ok_or("format is missing")?;
        if format != i64::from(world::CONFIG_FORMAT) {
            return Err(format!("unsupported config format {format}"));
        }
        let section = |name: &str| -> Result<Option<&toml::Table>, String> {
            match v.get(name) {
                None => Ok(None),
                Some(toml::Value::Table(t)) => Ok(Some(t)),
                Some(_) => Err(format!("[{name}] is not a table")),
            }
        };
        let w = section("world")?.ok_or("[world] is missing")?;
        let text_of =
            |t: &toml::Table, k: &str| t.get(k).and_then(toml::Value::as_str).map(str::to_owned);
        let id = text_of(w, "id").ok_or("world.id is missing")?;
        world::parse_world_id(&id).ok_or("world.id must be 16 hex digits")?;
        let name = text_of(w, "name").ok_or("world.name is missing")?;
        world::validate_name(&name)?;
        let profile = match text_of(w, "profile").as_deref() {
            Some("dev") => world::Profile::Dev,
            Some("production") => world::Profile::Production,
            other => return Err(format!("world.profile {other:?} is not dev or production")),
        };
        let edge = section("edge")?;
        let edge_bind_raw = edge
            .and_then(|e| text_of(e, "bind"))
            .unwrap_or_else(|| DEFAULT_EDGE_BIND.to_owned());
        let edge_bind = edge_bind_raw.parse::<SocketAddr>().ok();
        let edge_public = edge
            .and_then(|e| e.get("public"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        let front_bind = match section("front")?.and_then(|f| text_of(f, "bind")) {
            None => None,
            Some(b) if b.trim().is_empty() => None,
            Some(b) => Some(
                b.trim()
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("front.bind {b:?}: {e}"))?,
            ),
        };
        let mut http_resources = Vec::new();
        let mut plugin_resources = Vec::new();
        if let Some(g) = section("resources")?
            .and_then(|r| r.get("grants"))
            .and_then(toml::Value::as_table)
        {
            for (res, caps) in g {
                let caps: Vec<&str> = caps
                    .as_array()
                    .map(|a| a.iter().filter_map(toml::Value::as_str).collect())
                    .unwrap_or_default();
                if caps.contains(&"http") {
                    http_resources.push(res.clone());
                }
                if caps.iter().any(|c| c.starts_with("plugin:")) {
                    plugin_resources.push(res.clone());
                }
            }
        }
        Ok(Self {
            id,
            name,
            profile,
            edge_bind,
            edge_bind_raw,
            edge_public,
            front_bind,
            http_resources,
            plugin_resources,
        })
    }

    /// Reads `<world>/world.toml` (bounded).
    pub fn load(world_dir: &Path) -> Result<Self, String> {
        let path = world_dir.join(world::CONFIG_FILE);
        let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(format!("larger than {MAX_CONFIG_BYTES} bytes"));
        }
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        Self::parse(&text)
    }

    /// TD4: the internet reaches the world when any listener is beyond loopback.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.edge_bind.is_some_and(|a| !a.ip().is_loopback())
            || self.front_bind.is_some_and(|a| !a.ip().is_loopback())
    }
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

fn bind_check(view: &WorldView) -> Check {
    let Some(addr) = view.edge_bind else {
        return check(
            "exposure.bind",
            Status::Fail,
            format!("edge.bind {:?} is not an address", view.edge_bind_raw),
        );
    };
    // W3secu-8: `vn dev --lan` runs a dev world as one process with no sandbox and no self-test, so the TD4 gate the
    // production wording below promises does not exist for it.
    if view.profile == world::Profile::Dev && view.is_public() {
        let front = view
            .front_bind
            .map_or_else(String::new, |f| format!(", front {f}"));
        return check(
            "exposure.bind",
            Status::Warn,
            format!(
                "dev world reachable beyond loopback (edge {addr}{front}): `vn dev --lan` runs it as one unsandboxed \
                 process without the self-test, so a bug reachable from the network gets every key of the world \
                 (W3secu-8). Use it only on a trusted network, or start the child layout (`vn dev --lan -- \
                 --children`) so the TD4 gate applies"
            ),
        );
    }
    let ip = addr.ip();
    if ip.is_loopback() {
        if view.edge_public {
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
    } else if view.edge_public {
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

/// Environment variables that look like key material (names only, lossy UTF-8), by the same rules as config files
/// and command lines ([`secrets::classify`]). Takes `OsString`s because the environment is not ours:
/// `std::env::vars()` panics on a name or value that is not UTF-8, so `run` passes `std::env::vars_os()`.
pub fn secret_env_names(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in vars {
        let k = k.to_string_lossy().into_owned();
        if secrets::classify(&k, &v.to_string_lossy()).is_some() {
            out.push(k);
        }
    }
    out.sort();
    out
}

/// Landlock on this host. A public world needs ABI >= [`MIN_PUBLIC_LANDLOCK_ABI`]: below it vn-server refuses
/// public exposure (fail closed), so `vn doctor` fails instead of only warning.
fn landlock_check(host: &Host, public: bool) -> Check {
    if !cfg!(target_os = "linux") && host.is_live() {
        return check("sandbox.landlock", Status::Skip, "not Linux");
    }
    let lsm_hint = match host.read("/sys/kernel/security/lsm", 4096) {
        Some(l) if !l.split(',').any(|m| m.trim() == "landlock") => {
            format!(
                " (the active LSMs are {:?}: add landlock to the lsm= boot parameter)",
                l.trim()
            )
        }
        _ => String::new(),
    };
    let sev = |public_fails: bool| {
        if public && public_fails {
            Status::Fail
        } else {
            Status::Warn
        }
    };
    match host.landlock_abi {
        None => check(
            "sandbox.landlock",
            sev(true),
            format!(
                "Landlock is not available{lsm_hint}: without it (or distinct uids) public exposure is refused (TD4)"
            ),
        ),
        Some(n) if n < MIN_PUBLIC_LANDLOCK_ABI => check(
            "sandbox.landlock",
            sev(true),
            format!(
                "Landlock ABI {n}: truncate(2) is not mediated before ABI {MIN_PUBLIC_LANDLOCK_ABI} (Linux 6.2), so \
                 vn-server refuses public exposure (TD4)"
            ),
        ),
        Some(n) if n < 6 => check(
            "sandbox.landlock",
            Status::Warn,
            format!(
                "Landlock ABI {n}: signals to siblings are not scoped (ABI 6); seccomp's own-pid rules cover them"
            ),
        ),
        Some(n) => check(
            "sandbox.landlock",
            Status::Ok,
            format!("Landlock ABI {n} or later"),
        ),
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

/// Wall-clock seconds now (day-granular checks only, so a stepped clock does not matter).
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Runs every check on this machine.
pub fn run(o: &Options) -> Vec<Check> {
    run_with(o, &Host::live())
}

/// Runs every check against `host`.
pub fn run_with(o: &Options, host: &Host) -> Vec<Check> {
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
    let view = WorldView::load(w);
    let (profile, public) = match &view {
        Ok(v) => {
            out.push(check(
                "world.config",
                Status::Ok,
                format!(
                    "world {} ({}), profile {}",
                    v.id,
                    v.name,
                    v.profile.as_str()
                ),
            ));
            (Some(v.profile), v.is_public())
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
    if let Ok(v) = &view {
        out.push(bind_check(v));
    }
    out.push(secrets::env_check(host, w, std::env::vars_os().collect()));
    out.push(secrets::config_check(w));
    out.push(secrets::argv_check(host, w));
    out.push(secrets::client_check(w));
    out.extend(connection::checks(w));
    out.push(cert::expiry_check(w, unix_now()));
    out.push(landlock_check(host, public));
    let self_test = self_test_check(o, public);
    // The self-test ran as this process's child, under the same seccomp filter: a pass proves an outer filter
    // (a container or service profile) lets the children sandbox themselves.
    let self_test_passed = self_test.status == Status::Ok;
    out.push(self_test);
    if o.hosting {
        out.extend(hosting::checks(host, w, self_test_passed));
    }
    if o.exposure {
        out.extend(exposure::checks(host, w, view.as_ref().ok()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_like_environment_is_named_never_printed() {
        let vars = [
            ("VN_OPERATOR_KEY_FILE", "/home/op/key.pem"),
            ("VN_TOKEN_KEY", "0123456789abcdef0123456789abcdef"),
            ("ROOT", "-----BEGIN PRIVATE KEY-----\nabc"),
            ("PATH", "/usr/bin"),
            ("KEYBOARD", "us"),
        ]
        .map(|(k, v)| (k.into(), v.into()));
        assert_eq!(
            secret_env_names(vars),
            vec!["ROOT".to_owned(), "VN_TOKEN_KEY".to_owned()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_environment_is_read_not_a_panic() {
        // Before the fix `run` fed `std::env::vars()`, which panics on a name or value that is not UTF-8, so one
        // such variable in the operator's environment aborted `vn doctor`. Names are reported lossily.
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;
        let vars = vec![
            (
                OsString::from_vec(b"LANG_\xff".to_vec()),
                OsString::from_vec(b"\xfe\xff".to_vec()),
            ),
            (
                OsString::from_vec(b"VN_\xffSECRET".to_vec()),
                OsString::from_vec(b"0123456789abcdef0123\xff".to_vec()),
            ),
            (
                OsString::from("X"),
                OsString::from_vec(b"\xff-----BEGIN PRIVATE KEY-----".to_vec()),
            ),
        ];
        assert_eq!(
            secret_env_names(vars),
            vec!["VN_\u{fffd}SECRET".to_owned(), "X".to_owned()]
        );
        // The live environment goes through the same path.
        let _ = secret_env_names(std::env::vars_os());
    }

    #[cfg(unix)]
    #[test]
    fn doctor_runs_with_a_non_utf8_variable_in_its_environment() {
        // End to end: this test binary re-runs itself with a non-UTF-8 variable in the environment (no `set_var`,
        // no unsafe), and the child runs the doctor on a fresh world. With `std::env::vars()` the child panicked.
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        const CHILD: &str = "VN_DOCTOR_TEST_NON_UTF8_CHILD";
        const NAME: &str = "doctor::tests::doctor_runs_with_a_non_utf8_variable_in_its_environment";
        if std::env::var_os(CHILD).is_some() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("w");
            world::init(&world::InitOptions {
                world_dir: dir.clone(),
                name: "env".into(),
                partitions: world::DEFAULT_PARTITIONS,
                profile: world::Profile::Dev,
                root_key: world::RootKeyOut::Default,
                world_id: Some(vn_types::WorldId::new(5)),
                now: vn_types::UnixMillis::new(1_900_000_000_000),
            })
            .unwrap();
            let checks = run(&Options {
                world: dir,
                self_test: false,
                ..Options::default()
            });
            let e = checks.iter().find(|c| c.name == "env.secrets").unwrap();
            println!("CHILD-RESULT {:?} {}", e.status, e.detail);
            return;
        }
        let out = Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture", "--test-threads", "1"])
            .env(CHILD, "1")
            .env(
                OsStr::from_bytes(b"VN_\xffSECRET"),
                OsStr::from_bytes(b"0123456789abcdef0123\xff"),
            )
            .env(OsStr::from_bytes(b"LC_\xfe"), OsStr::from_bytes(b"\xfe"))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // The harness prints `test <name> ... ` on the same line before the child's own output.
        let line = stdout
            .lines()
            .find_map(|l| l.split_once("CHILD-RESULT").map(|(_, r)| r))
            .unwrap_or_else(|| panic!("the child did not report: {stdout}"));
        assert!(
            line.contains("Fail") && line.contains("VN_\u{fffd}SECRET"),
            "{line}"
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
            "config.secrets",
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
    fn a_dev_world_beyond_loopback_warns_that_one_process_has_no_barrier() {
        // W3secu-8: before this check a dev world declared public on a LAN address passed as "TD4 gate applies",
        // although `vn dev --lan` runs it as one unsandboxed process.
        let mut v = WorldView {
            id: "0000000000000001".into(),
            name: "lan".into(),
            profile: world::Profile::Dev,
            edge_bind: "192.168.1.5:47000".parse().ok(),
            edge_bind_raw: "192.168.1.5:47000".into(),
            edge_public: true,
            front_bind: None,
            http_resources: vec![],
            plugin_resources: vec![],
        };
        let c = bind_check(&v);
        assert_eq!(c.status, Status::Warn, "{c:?}");
        assert!(c.detail.contains("W3secu-8"), "{c:?}");
        // A loopback edge with a front beyond loopback is reachable too.
        v.edge_bind = "127.0.0.1:47000".parse().ok();
        v.front_bind = "0.0.0.0:47443".parse().ok();
        let c = bind_check(&v);
        assert_eq!(c.status, Status::Warn, "{c:?}");
        assert!(c.detail.contains("front 0.0.0.0:47443"), "{c:?}");
        // The same addresses on a production world keep the TD4 wording.
        v.profile = world::Profile::Production;
        v.edge_bind = "192.168.1.5:47000".parse().ok();
        let c = bind_check(&v);
        assert_eq!(c.status, Status::Ok, "{c:?}");
        assert!(c.detail.contains("TD4 gate applies"), "{c:?}");
        // A loopback-only dev world is fine.
        v.profile = world::Profile::Dev;
        v.edge_bind = "127.0.0.1:47000".parse().ok();
        v.edge_public = false;
        v.front_bind = None;
        assert_eq!(bind_check(&v).status, Status::Ok);
    }

    /// contracts §5.7: secrets are never inline in config or argv, and `vn doctor` refuses them. Before wave 5 only
    /// the environment was checked: this world passed `vn doctor` with a database password in `world.toml`, an ACME
    /// account key in `deploy.toml`, an API key in a resource's `.env` and a token key on vn-server's command line.
    #[cfg(unix)]
    #[test]
    fn inline_secrets_in_config_files_and_on_the_command_line_fail_and_are_never_printed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        world::init(&world::InitOptions {
            world_dir: dir.clone(),
            name: "doc".into(),
            partitions: world::DEFAULT_PARTITIONS,
            profile: world::Profile::Dev,
            root_key: world::RootKeyOut::Stdout,
            world_id: Some(vn_types::WorldId::new(11)),
            now: vn_types::UnixMillis::new(1_900_000_000_000),
        })
        .unwrap();
        let config = std::fs::read_to_string(dir.join(world::CONFIG_FILE)).unwrap();
        std::fs::write(
            dir.join(world::CONFIG_FILE),
            format!(
                "{config}\n[plugins.acme-garage]\nsecrets = [\"db\"]\ndb_password_file = \"secrets/plugins/acme-garage/db\"\n\
                 db_password = \"hunter2\"\n"
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("deploy.toml"),
            "[front]\nacme_account_key = \"\"\"\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBb\n-----END EC PRIVATE KEY-----\n\"\"\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("resources/acme-shop")).unwrap();
        std::fs::write(
            dir.join("resources/acme-shop/shop.env"),
            "SHOP_LOG=info\nSHOP_API_KEY=sk_live_0123456789abcdef\n",
        )
        .unwrap();
        // A fixture host where the world's supervisor got its token key on the command line.
        let root = tmp.path().join("host");
        let proc_dir = |pid: u32, argv: &[&str]| {
            let d = root.join(format!("proc/{pid}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("status"), "PPid:\t1\nUid:\t1000\t1000\t1000\t1000\n").unwrap();
            std::fs::write(d.join("comm"), "vn-server\n").unwrap();
            std::fs::write(d.join("cmdline"), argv.join("\0") + "\0").unwrap();
        };
        let w = dir.display().to_string();
        let hex = "00112233445566778899aabbccddeeff";
        let flag = format!("--token-key={hex}");
        proc_dir(77, &["vn-server", "run", "--data-dir", &w, &flag]);
        proc_dir(
            78,
            &["vn-server", "child", "--world-dir", &w, "--role", "edge"],
        );
        let host = Host::fixture(&root, 1000, vec![1000], Some(6));
        let opts = Options {
            world: dir.clone(),
            self_test: false,
            ..Options::default()
        };
        let checks = run_with(&opts, &host);
        assert!(failed(&checks));
        let c = checks.iter().find(|c| c.name == "config.secrets").unwrap();
        assert_eq!(c.status, Status::Fail, "{c:?}");
        for at in [
            "world.toml: plugins.acme-garage.db_password (",
            "deploy.toml: front.acme_account_key (a PEM private key)",
            "resources/acme-shop/shop.env: SHOP_API_KEY (line 2)",
        ] {
            assert!(c.detail.contains(at), "{at} missing: {}", c.detail);
        }
        let a = checks.iter().find(|c| c.name == "argv.secrets").unwrap();
        assert_eq!(a.status, Status::Fail, "{a:?}");
        assert!(
            a.detail.contains("pid 77 (vn-server): --token-key"),
            "{a:?}"
        );
        assert!(!a.detail.contains("pid 78"), "{a:?}");
        let all = render(&checks);
        for value in ["hunter2", "MHcCAQEEIBb", "sk_live_0123456789abcdef", hex] {
            assert!(!all.contains(value), "a secret value was printed: {value}");
        }
        // Moved into secrets/ and named by path: clean.
        std::fs::write(
            dir.join(world::CONFIG_FILE),
            format!(
                "{config}\n[plugins.acme-garage]\nsecrets = [\"db\"]\ndb_password_file = \"secrets/plugins/acme-garage/db\"\n"
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("deploy.toml"),
            "[front]\nacme_account_key_file = \"secrets/front/acme.key\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("resources/acme-shop/shop.env"),
            "SHOP_LOG=info\nSHOP_API_KEY_FILE=/run/secrets/shop\n",
        )
        .unwrap();
        proc_dir(77, &["vn-server", "run", "--data-dir", &w]);
        let checks = run_with(&opts, &host);
        for name in ["config.secrets", "argv.secrets"] {
            let c = checks.iter().find(|c| c.name == name).unwrap();
            assert_eq!(c.status, Status::Ok, "{c:?}");
        }
    }

    #[test]
    fn missing_world_fails() {
        let checks = run(&Options {
            world: PathBuf::from("/nonexistent/world"),
            ..Options::default()
        });
        assert!(failed(&checks));
    }
}
