// SPDX-License-Identifier: MIT OR Apache-2.0
//! The host `vn doctor` looks at: `/proc`, `/sys` and `/etc` under a root directory (`/` on a live host, a fixture
//! tree in tests), plus the identity of this process and the kernel's Landlock ABI.
//!
//! Every read is bounded and never follows the caller into a panic: a missing or unreadable file is `None`, and the
//! checks decide what that means. Nothing here writes.

use std::path::{Path, PathBuf};

/// Largest `/proc` or `/sys` text file read (bytes).
pub const MAX_SMALL: u64 = 1 << 20;
/// Largest `/proc/net/*` table read (bytes): about 50,000 sockets.
pub const MAX_NET_TABLE: u64 = 8 << 20;
/// Most processes looked at in `/proc`.
pub const MAX_PROCS: usize = 65_536;

/// What `vn doctor` reads about the host.
#[derive(Debug, Clone)]
pub struct Host {
    /// `/` on a live host; a fixture directory in tests.
    root: PathBuf,
    /// This process's effective uid.
    pub euid: u32,
    /// This process's effective gid followed by its supplementary groups.
    pub gids: Vec<u32>,
    /// The kernel's Landlock ABI as far as it can be probed without applying a ruleset (a lower bound; `None`:
    /// Landlock is not available).
    pub landlock_abi: Option<u32>,
    /// This process's pid (and its ancestors are not counted as other tenants).
    pub self_pid: u32,
}

impl Host {
    /// The machine this process runs on.
    #[must_use]
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/"),
            euid: live_euid(),
            gids: live_gids(),
            landlock_abi: live_landlock_abi(),
            self_pid: std::process::id(),
        }
    }

    /// A fixture host: `/proc`, `/sys` and `/etc` are read under `root`.
    #[cfg(test)]
    #[must_use]
    pub fn fixture(root: &Path, euid: u32, gids: Vec<u32>, landlock_abi: Option<u32>) -> Self {
        Self {
            root: root.to_path_buf(),
            euid,
            gids,
            landlock_abi,
            // No process has pid 0, so no fixture process is mistaken for `vn doctor` itself.
            self_pid: 0,
        }
    }

    /// True when this is the live root (paths outside `/proc`, `/sys` and `/etc` are the real ones anyway).
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.root == Path::new("/")
    }

    /// `abs` (an absolute host path such as `/proc/self/cgroup`) under this host's root.
    #[must_use]
    pub fn path(&self, abs: &str) -> PathBuf {
        self.root.join(abs.trim_start_matches('/'))
    }

    /// Reads a text file of at most `cap` bytes; `None` if it is missing, unreadable, larger or not UTF-8.
    #[must_use]
    pub fn read(&self, abs: &str, cap: u64) -> Option<String> {
        read_bounded(&self.path(abs), cap).and_then(|b| String::from_utf8(b).ok())
    }

    /// Reads a file of at most `cap` bytes.
    #[must_use]
    pub fn read_bytes(&self, abs: &str, cap: u64) -> Option<Vec<u8>> {
        read_bounded(&self.path(abs), cap)
    }

    /// The numeric entries of `/proc`, sorted, at most [`MAX_PROCS`].
    #[must_use]
    pub fn pids(&self) -> Vec<u32> {
        let Ok(rd) = std::fs::read_dir(self.path("/proc")) else {
            return Vec::new();
        };
        let mut v: Vec<u32> = rd
            .flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
            .take(MAX_PROCS)
            .collect();
        v.sort_unstable();
        v
    }

    /// One process as `/proc/<pid>` shows it, if it is still there.
    #[must_use]
    pub fn process(&self, pid: u32) -> Option<Proc> {
        let status = self.read(&format!("/proc/{pid}/status"), MAX_SMALL)?;
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
                .map(str::to_owned)
        };
        let uid =
            field("Uid:").and_then(|s| s.split_whitespace().next().and_then(|u| u.parse().ok()))?;
        let ppid = field("PPid:").and_then(|s| s.parse().ok()).unwrap_or(0);
        let comm = self
            .read(&format!("/proc/{pid}/comm"), 4096)
            .map(|s| s.trim_end_matches('\n').to_owned())
            .or_else(|| field("Name:"))
            .unwrap_or_default();
        let argv = self
            .read_bytes(&format!("/proc/{pid}/cmdline"), 128 * 1024)
            .map(|b| {
                b.split(|c| *c == 0)
                    .filter(|a| !a.is_empty())
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect()
            })
            .unwrap_or_default();
        Some(Proc {
            pid,
            ppid,
            uid,
            comm,
            argv,
        })
    }

    /// This process and its ancestors (bounded), so the shell that runs `vn doctor` is not a "tenant".
    #[must_use]
    pub fn ancestry(&self) -> Vec<u32> {
        let mut out = vec![self.self_pid];
        let mut cur = self.self_pid;
        for _ in 0..64 {
            match self.process(cur) {
                Some(p) if p.ppid > 0 && !out.contains(&p.ppid) => {
                    out.push(p.ppid);
                    cur = p.ppid;
                }
                _ => break,
            }
        }
        out
    }

    /// The user name and login shell of `uid` from `/etc/passwd`, if it has an entry.
    #[must_use]
    pub fn passwd(&self, uid: u32) -> Option<(String, String)> {
        let text = self.read("/etc/passwd", MAX_SMALL)?;
        text.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            match f.as_slice() {
                [name, _, u, _, _, _, shell] if u.parse::<u32>().ok() == Some(uid) => {
                    Some(((*name).to_owned(), (*shell).to_owned()))
                }
                _ => None,
            }
        })
    }

    /// The name of group `gid` from `/etc/group`, if it has an entry.
    #[must_use]
    pub fn group_name(&self, gid: u32) -> Option<String> {
        let text = self.read("/etc/group", MAX_SMALL)?;
        text.lines().find_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let _ = f.next();
            let g = f.next()?.parse::<u32>().ok()?;
            (g == gid).then(|| name.to_owned())
        })
    }
}

/// One process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    /// Pid.
    pub pid: u32,
    /// Parent pid.
    pub ppid: u32,
    /// Real uid.
    pub uid: u32,
    /// `comm` (at most 15 bytes on Linux).
    pub comm: String,
    /// Arguments (lossy UTF-8).
    pub argv: Vec<String>,
}

impl Proc {
    /// True if this is a `vn-server` process (by `comm` or the file name of `argv[0]`).
    #[must_use]
    pub fn is_vn_server(&self) -> bool {
        self.comm == "vn-server"
            || self
                .argv
                .first()
                .and_then(|a| Path::new(a).file_name())
                .is_some_and(|n| n == "vn-server")
    }

    /// The world directory named on the command line: `run --data-dir D` (or `--data-dir=D`) for the supervisor,
    /// `child ... --world-dir D` for its children. `None` when it is not on the command line (`$VN_DATA_DIR` or the
    /// default `./vn-data`, which only the process itself can resolve).
    #[must_use]
    pub fn world_dir(&self) -> Option<PathBuf> {
        let mut it = self.argv.iter().skip(1);
        while let Some(a) = it.next() {
            for flag in ["--data-dir", "--world-dir"] {
                if a == flag {
                    return it.next().map(PathBuf::from);
                }
                if let Some(v) = a.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
                    return Some(PathBuf::from(v));
                }
            }
        }
        None
    }

    /// True for the supervisor (`vn-server run`), false for its children (`vn-server child`).
    #[must_use]
    pub fn is_supervisor(&self) -> bool {
        self.argv.get(1).is_some_and(|a| a == "run")
    }

    /// True for a container's init shim at PID 1 of its PID namespace (`docker run --init`, Compose `init: true`,
    /// `podman run --init`): it only reaps and forwards signals for the world, so it is not another tenant.
    #[must_use]
    pub fn is_container_init(&self) -> bool {
        self.pid == 1 && INIT_SHIMS.contains(&self.comm.as_str())
    }
}

/// `comm` of container init shims [ASSUMED: Docker's `docker-init` (tini), Podman's `catatonit`, `tini` and
/// `dumb-init` when an image runs them itself].
const INIT_SHIMS: [&str; 4] = ["docker-init", "catatonit", "tini", "dumb-init"];

fn read_bounded(p: &Path, cap: u64) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let f = std::fs::File::open(p).ok()?;
    let mut buf = Vec::new();
    // `/proc` files report size 0, so the cap is enforced on the read itself; one byte more detects "larger".
    f.take(cap.saturating_add(1)).read_to_end(&mut buf).ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > cap {
        return None;
    }
    Some(buf)
}

#[cfg(unix)]
fn live_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}
#[cfg(not(unix))]
fn live_euid() -> u32 {
    0
}

#[cfg(unix)]
fn live_gids() -> Vec<u32> {
    let mut v = vec![rustix::process::getegid().as_raw()];
    if let Ok(g) = rustix::process::getgroups() {
        for gid in g {
            let raw = gid.as_raw();
            if !v.contains(&raw) {
                v.push(raw);
            }
        }
    }
    v
}
#[cfg(not(unix))]
fn live_gids() -> Vec<u32> {
    Vec::new()
}

/// The kernel's Landlock ABI, probed by creating (never applying) a ruleset per level with every right of that
/// level as a hard requirement. ABI 7 and 8 add no access right over 6 (the `landlock` crate's tables), so the
/// result is a lower bound: 1-6, 9 or 10. `vn-server self-test` reports the exact value.
#[cfg(target_os = "linux")]
#[must_use]
pub fn live_landlock_abi() -> Option<u32> {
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
    let net = |abi: ABI| {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessNet::from_all(abi))
            .and_then(|r| r.create())
            .is_ok()
    };
    // Both ABI 6 scopes, spelled as vn-server's sandbox spells them.
    let scope = || {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .scope(Scope::AbstractUnixSocket | Scope::Signal)
            .and_then(|r| r.create())
            .is_ok()
    };
    if !fs(ABI::V1) {
        return None;
    }
    let steps: [(u32, &dyn Fn() -> bool); 7] = [
        (2, &|| fs(ABI::V2)),
        (3, &|| fs(ABI::V3)),
        (4, &|| net(ABI::V4)),
        (5, &|| fs(ABI::V5)),
        (6, &scope),
        (9, &|| fs(ABI::V9)),
        (10, &|| net(ABI::V10)),
    ];
    let mut abi = 1;
    for (level, probe) in steps {
        if !probe() {
            break;
        }
        abi = level;
    }
    Some(abi)
}

/// Not Linux: no Landlock.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn live_landlock_abi() -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_and_world_dirs_come_from_the_fixture() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("proc/42");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(
            p.join("status"),
            "Name:\tvn-server\nPPid:\t1\nUid:\t1001\t1001\t1001\t1001\n",
        )
        .unwrap();
        std::fs::write(p.join("comm"), "vn-server\n").unwrap();
        std::fs::write(
            p.join("cmdline"),
            b"/usr/local/bin/vn-server\0run\0--data-dir=/srv/vinetwork/a\0",
        )
        .unwrap();
        let h = Host::fixture(t.path(), 1001, vec![1001], Some(6));
        assert_eq!(h.pids(), vec![42]);
        let pr = h.process(42).unwrap();
        assert!(pr.is_vn_server() && pr.is_supervisor());
        assert_eq!(pr.uid, 1001);
        assert_eq!(pr.world_dir(), Some(PathBuf::from("/srv/vinetwork/a")));
        assert!(h.process(43).is_none());
    }

    #[test]
    fn oversized_files_are_not_read() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("etc")).unwrap();
        std::fs::write(t.path().join("etc/passwd"), "x".repeat(64)).unwrap();
        let h = Host::fixture(t.path(), 0, vec![], None);
        assert!(h.read("/etc/passwd", 63).is_none());
        assert!(h.read("/etc/passwd", 64).is_some());
    }

    #[test]
    fn passwd_and_group_lookups_tolerate_junk_lines() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("etc")).unwrap();
        std::fs::write(
            t.path().join("etc/passwd"),
            "garbage\nroot:x:0:0:root:/root:/bin/bash\nvn-a:x:1001:1001::/srv:/usr/sbin/nologin\n",
        )
        .unwrap();
        std::fs::write(t.path().join("etc/group"), "::\ndocker:x:998:op\n").unwrap();
        let h = Host::fixture(t.path(), 1001, vec![1001], None);
        assert_eq!(
            h.passwd(1001),
            Some(("vn-a".to_owned(), "/usr/sbin/nologin".to_owned()))
        );
        assert_eq!(h.passwd(7), None);
        assert_eq!(h.group_name(998).as_deref(), Some("docker"));
        assert_eq!(h.group_name(5), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_landlock_probe_does_not_restrict_this_process() {
        let _ = live_landlock_abi();
        assert!(std::fs::read_to_string("/proc/self/status").is_ok());
    }
}
