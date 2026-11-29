// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn dev`: start `vn-server` in the dev profile (contracts §3.2: hot reload, unsigned resources, loopback only
//! unless `--lan`, never UPnP/NAT-PMP; the server enforces all of that, the CLI only asks for the profile).
//!
//! The invocation is `vn-server run --profile dev [--lan] [--data-dir <dir>] [extra args...]`. The exact flag
//! spelling belongs to `vn-server` (server-engineer); this is the wave-1 assumption, listed in the NEEDS.
//! A `vn-server` that exits within the start-up grace period (the wave-1 placeholder does) is reported as "dev
//! profile not implemented yet" instead of being mistaken for a running world.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

/// How long a freshly started server must stay up to count as started [INVENTED].
pub const STARTUP_GRACE: Duration = Duration::from_secs(3);

/// `vn dev` options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DevOptions {
    /// Allow LAN binds.
    pub lan: bool,
    /// World data directory.
    pub data_dir: Option<PathBuf>,
    /// Explicit `vn-server` binary.
    pub server_bin: Option<PathBuf>,
    /// Extra arguments passed through.
    pub extra: Vec<OsString>,
}

/// Outcome of `vn dev`.
#[derive(Debug, PartialEq, Eq)]
pub enum DevError {
    /// No `vn-server` binary found; the paths that were tried.
    NotFound(Vec<PathBuf>),
    /// The binary could not be started.
    Spawn(PathBuf, String),
    /// It exited successfully within the grace period: the dev profile does not exist yet.
    ExitedImmediately(PathBuf),
    /// It failed within the grace period.
    FailedAtStartup(PathBuf, String),
    /// It ran and then exited with a failure.
    Exited(String),
}

impl std::fmt::Display for DevError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DevError::NotFound(tried) => {
                write!(f, "vn dev: vn-server was not found (tried: ")?;
                for (i, p) in tried.iter().take(2).enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{}", p.display())?;
                }
                if tried.len() > 2 {
                    write!(f, " and {} more $PATH entries", tried.len() - 2)?;
                }
                write!(
                    f,
                    "; pass --server-bin or set VN_SERVER_BIN). The vn-server dev profile is not implemented yet: \
                     TODO(M1), server-engineer (contracts §3.2)."
                )
            }
            DevError::Spawn(p, e) => write!(f, "vn dev: cannot start {}: {e}", p.display()),
            DevError::ExitedImmediately(p) => write!(
                f,
                "vn dev: {} exited immediately without starting a world: its dev profile is not implemented yet \
                 (TODO(M1): `vn-server run --profile dev`, contracts §3.2).",
                p.display()
            ),
            DevError::FailedAtStartup(p, st) => {
                write!(f, "vn dev: {} failed during start-up ({st})", p.display())
            }
            DevError::Exited(st) => write!(f, "vn dev: vn-server exited ({st})"),
        }
    }
}

fn exe_name() -> String {
    format!("vn-server{}", std::env::consts::EXE_SUFFIX)
}

/// Candidate locations, in order: explicit flag, `$VN_SERVER_BIN`, next to this executable, then `$PATH`.
#[must_use]
pub fn candidates(
    flag: Option<&Path>,
    env_bin: Option<&str>,
    current_exe: Option<&Path>,
    path_var: Option<&str>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = flag {
        out.push(p.to_path_buf());
        return out;
    }
    if let Some(e) = env_bin.filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(e));
        return out;
    }
    if let Some(dir) = current_exe.and_then(Path::parent) {
        out.push(dir.join(exe_name()));
    }
    if let Some(pv) = path_var {
        for dir in std::env::split_paths(pv) {
            if !dir.as_os_str().is_empty() {
                out.push(dir.join(exe_name()));
            }
        }
    }
    out
}

/// The first candidate that is a file.
#[must_use]
pub fn locate(cands: &[PathBuf]) -> Option<PathBuf> {
    cands.iter().find(|p| p.is_file()).cloned()
}

/// The arguments passed to `vn-server`.
#[must_use]
pub fn server_args(o: &DevOptions) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec!["run".into(), "--profile".into(), "dev".into()];
    if o.lan {
        a.push("--lan".into());
    }
    if let Some(d) = &o.data_dir {
        a.push("--data-dir".into());
        a.push(d.as_os_str().to_owned());
    }
    a.extend(o.extra.iter().cloned());
    a
}

fn describe(st: ExitStatus) -> String {
    match st.code() {
        Some(c) => format!("exit code {c}"),
        None => format!("{st}"),
    }
}

/// Starts the server and waits for it. `grace` is the start-up window.
pub fn run(o: &DevOptions, grace: Duration) -> Result<(), DevError> {
    let exe = std::env::current_exe().ok();
    let env_bin = std::env::var("VN_SERVER_BIN").ok();
    let path_var = std::env::var("PATH").ok();
    let cands = candidates(
        o.server_bin.as_deref(),
        env_bin.as_deref(),
        exe.as_deref(),
        path_var.as_deref(),
    );
    let bin = locate(&cands).ok_or(DevError::NotFound(cands))?;
    run_binary(&bin, o, grace)
}

/// Starts `bin` with the dev-profile arguments and waits for it.
pub fn run_binary(bin: &Path, o: &DevOptions, grace: Duration) -> Result<(), DevError> {
    let mut child = Command::new(bin)
        .args(server_args(o))
        .spawn()
        .map_err(|e| DevError::Spawn(bin.to_path_buf(), e.to_string()))?;
    let started = Instant::now();
    while started.elapsed() < grace {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => {
                return Err(DevError::ExitedImmediately(bin.to_path_buf()));
            }
            Ok(Some(st)) => return Err(DevError::FailedAtStartup(bin.to_path_buf(), describe(st))),
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => return Err(DevError::Spawn(bin.to_path_buf(), e.to_string())),
        }
    }
    eprintln!(
        "vn dev: started {} (pid {}) in the dev profile{}",
        bin.display(),
        child.id(),
        if o.lan {
            " with LAN binds"
        } else {
            ", loopback only"
        }
    );
    match child.wait() {
        Ok(st) if st.success() => Ok(()),
        Ok(st) => Err(DevError::Exited(describe(st))),
        Err(e) => Err(DevError::Exited(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_shape() {
        let o = DevOptions {
            lan: true,
            data_dir: Some(PathBuf::from("/w")),
            server_bin: None,
            extra: vec!["--verbose".into()],
        };
        let a: Vec<String> = server_args(&o)
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect();
        assert_eq!(
            a,
            [
                "run",
                "--profile",
                "dev",
                "--lan",
                "--data-dir",
                "/w",
                "--verbose"
            ]
        );
        let a = server_args(&DevOptions::default());
        assert_eq!(a, ["run", "--profile", "dev"].map(OsString::from));
    }

    #[test]
    fn candidate_order() {
        let exe = PathBuf::from("/opt/vn/bin/vn");
        let c = candidates(None, None, Some(&exe), Some("/usr/bin:/bin"));
        let name = exe_name();
        assert_eq!(
            c,
            vec![
                PathBuf::from("/opt/vn/bin").join(&name),
                PathBuf::from("/usr/bin").join(&name),
                PathBuf::from("/bin").join(&name)
            ]
        );
        assert_eq!(
            candidates(Some(Path::new("/x")), Some("/y"), Some(&exe), None),
            vec![PathBuf::from("/x")]
        );
        assert_eq!(
            candidates(None, Some("/y"), Some(&exe), None),
            vec![PathBuf::from("/y")]
        );
    }

    #[test]
    fn missing_binary_is_a_clear_error() {
        let o = DevOptions {
            server_bin: Some(PathBuf::from("/nonexistent/vn-server")),
            ..DevOptions::default()
        };
        let e = run(&o, Duration::from_millis(10)).unwrap_err();
        assert!(matches!(e, DevError::NotFound(_)));
        assert!(e.to_string().contains("TODO(M1)"));
    }

    #[cfg(unix)]
    fn script(name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vn-cli-dev-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("vn-server");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[cfg(unix)]
    #[test]
    fn placeholder_server_is_reported_as_not_implemented() {
        // The wave-1 vn-server placeholder is `fn main() {}`: it exits 0 at once.
        let bin = script("placeholder", "exit 0");
        let e = run_binary(&bin, &DevOptions::default(), Duration::from_secs(2)).unwrap_err();
        assert_eq!(e, DevError::ExitedImmediately(bin));
        assert!(e.to_string().contains("not implemented yet"));
    }

    #[cfg(unix)]
    #[test]
    fn failing_server_and_running_server() {
        let bin = script("fail", "exit 7");
        let e = run_binary(&bin, &DevOptions::default(), Duration::from_secs(2)).unwrap_err();
        assert_eq!(e, DevError::FailedAtStartup(bin, "exit code 7".to_owned()));
        // A server that outlives the grace period is waited for; its exit status is passed on.
        let bin = script(
            "runs",
            "sleep 0.3; [ \"$1 $2 $3\" = \"run --profile dev\" ] || exit 9; exit 0",
        );
        assert_eq!(
            run_binary(&bin, &DevOptions::default(), Duration::from_millis(100)),
            Ok(())
        );
    }
}
