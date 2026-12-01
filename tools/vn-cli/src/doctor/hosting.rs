// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn doctor --hosting`: is this world separated from everything else on the host (contracts B9, B10, TD4;
//! threat model T-36, AC6)?
//!
//! | Check | Fails when | Warns when |
//! |---|---|---|
//! | `hosting.uid` | `vn` runs as root | the world account has a login shell |
//! | `hosting.groups` | the account is in a group that is root-equivalent (`sudo`, `wheel`, `docker`, `lxd`, `disk`, ...) | it can read every log (`adm`, `systemd-journal`) |
//! | `hosting.tenants` | another world's `vn-server` runs under the same uid (B10: one OS user per world) | other programs share the uid (a container's init shim at PID 1 does not count), or a world's directory is not on its command line |
//! | `hosting.fs` | the world is on a filesystem that ignores Unix modes (`9p`, `drvfs`, `vfat`, `ntfs`, `cifs`, ...), or a parent directory is writable by another user without the sticky bit | |
//! | `hosting.secrets` | a directory in `secrets/` is not exactly 0700, or a file not 0600/0400 | |
//! | `hosting.ptrace` | Yama `ptrace_scope` is 0 or Yama is missing (S-YAMA: same-uid processes can attach) | |
//! | `hosting.seccomp` | the kernel has no seccomp filter mode or no `errno` action | the process already runs under a filter (a container profile must allow `seccomp`, `prctl` and `landlock_*`) and no passing `sandbox.self-test` in this run proves it does |
//! | `hosting.cgroup` | | the running world shares a login session's cgroup, or has neither a memory nor a pids limit |
//!
//! Group names are distribution conventions [ASSUMED: Debian, Ubuntu, Fedora and Arch names]; a privileged group
//! under another name is not recognised. The Landlock ABI is reported by `sandbox.landlock` in every run.

use std::path::{Path, PathBuf};

use super::host::{Host, MAX_SMALL, Proc};
use super::{Check, Status, check};

/// Groups whose members can become root or read every other tenant's files [ASSUMED distribution names].
const ROOT_EQUIVALENT_GROUPS: [&str; 11] = [
    "root",
    "sudo",
    "wheel",
    "admin",
    "docker",
    "lxd",
    "incus-admin",
    "libvirt",
    "disk",
    "shadow",
    "kmem",
];
/// Groups that read the logs of every service on the host [ASSUMED distribution names].
const LOG_READER_GROUPS: [&str; 2] = ["adm", "systemd-journal"];
/// Filesystems that do not enforce Unix owners and modes the way the secrets rules need [ASSUMED: their default
/// mount options; `drvfs`/`9p` are WSL's Windows drives].
#[cfg(unix)]
const MODELESS_FS: [&str; 11] = [
    "9p", "drvfs", "vfat", "msdos", "exfat", "ntfs", "ntfs3", "fuseblk", "cifs", "smb3", "vboxsf",
];

/// Every hosting check, in order. `self_test_passed`: `vn-server self-test` passed in this run, as a child of this
/// process and so under the same seccomp filter.
pub fn checks(host: &Host, world: &Path, self_test_passed: bool) -> Vec<Check> {
    let procs = world_processes(host, world);
    vec![
        uid_check(host),
        groups_check(host),
        tenants_check(host, &procs),
        fs_check(host, world),
        secrets_check(world),
        ptrace_check(host),
        seccomp_check(host, self_test_passed),
        cgroup_check(host, &procs),
    ]
}

fn uid_check(host: &Host) -> Check {
    if host.euid == 0 {
        return check(
            "hosting.uid",
            Status::Fail,
            "running as root: each world runs as its own unprivileged OS user (B10); create one and run `vn` and \
             `vn-server` as that user",
        );
    }
    match host.passwd(host.euid) {
        None => check(
            "hosting.uid",
            Status::Ok,
            format!(
                "uid {} (no passwd entry: a container or a dynamic service user)",
                host.euid
            ),
        ),
        Some((name, shell)) if is_login_shell(&shell) => check(
            "hosting.uid",
            Status::Warn,
            format!(
                "uid {} ({name}) has the login shell {shell}: a world account should have none (e.g. \
                 /usr/sbin/nologin), so a leaked password or key cannot open a shell as the world",
                host.euid
            ),
        ),
        Some((name, shell)) => check(
            "hosting.uid",
            Status::Ok,
            format!("uid {} ({name}), no login shell ({shell})", host.euid),
        ),
    }
}

fn is_login_shell(shell: &str) -> bool {
    let base = Path::new(shell)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    !(shell.is_empty() || matches!(base, "nologin" | "false" | "true" | "sync"))
}

fn groups_check(host: &Host) -> Check {
    let mut bad = Vec::new();
    let mut logs = Vec::new();
    for &gid in &host.gids {
        let name = host.group_name(gid);
        let is = |set: &[&str]| name.as_deref().is_some_and(|n| set.contains(&n));
        if gid == 0 || is(&ROOT_EQUIVALENT_GROUPS) {
            bad.push(format!("{} ({gid})", name.as_deref().unwrap_or("root")));
        } else if is(&LOG_READER_GROUPS) {
            logs.push(format!("{} ({gid})", name.as_deref().unwrap_or("?")));
        }
    }
    if !bad.is_empty() {
        check(
            "hosting.groups",
            Status::Fail,
            format!(
                "member of root-equivalent groups: {}. A world account belongs to no privileged group (B10): code \
                 that escapes the sandbox would get root",
                bad.join(", ")
            ),
        )
    } else if !logs.is_empty() {
        check(
            "hosting.groups",
            Status::Warn,
            format!(
                "member of {}: the world can read other services' logs",
                logs.join(", ")
            ),
        )
    } else {
        check(
            "hosting.groups",
            Status::Ok,
            format!("{} group(s), none privileged", host.gids.len()),
        )
    }
}

/// The processes of this uid, classified.
pub(super) struct WorldProcs {
    /// `vn-server` processes of this world (supervisor first when present).
    pub(super) ours: Vec<Proc>,
    /// `vn-server` processes of this uid serving another world.
    others: Vec<(Proc, PathBuf)>,
    /// `vn-server` processes of this uid whose world is not on the command line.
    pub(super) unknown: Vec<Proc>,
    /// Anything else running under this uid (not this process or its ancestors).
    foreign: Vec<Proc>,
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

pub(super) fn world_processes(host: &Host, world: &Path) -> WorldProcs {
    let skip = host.ancestry();
    let mut w = WorldProcs {
        ours: Vec::new(),
        others: Vec::new(),
        unknown: Vec::new(),
        foreign: Vec::new(),
    };
    for pid in host.pids() {
        if skip.contains(&pid) {
            continue;
        }
        let Some(p) = host.process(pid) else {
            continue;
        };
        if p.uid != host.euid {
            continue;
        }
        if !p.is_vn_server() {
            // Kernel threads and zombies have no command line; a container's init shim belongs to the world.
            if !p.argv.is_empty() && !p.is_container_init() {
                w.foreign.push(p);
            }
            continue;
        }
        match p.world_dir() {
            Some(d) if d.is_absolute() && same_dir(&d, world) => w.ours.push(p),
            Some(d) if d.is_absolute() => w.others.push((p, d)),
            _ => w.unknown.push(p),
        }
    }
    w.ours.sort_by_key(|p| !p.is_supervisor());
    w
}

fn tenants_check(host: &Host, w: &WorldProcs) -> Check {
    if !w.others.is_empty() {
        let mut dirs: Vec<String> = w
            .others
            .iter()
            .map(|(_, d)| d.display().to_string())
            .collect();
        dirs.sort();
        dirs.dedup();
        return check(
            "hosting.tenants",
            Status::Fail,
            format!(
                "uid {} also runs the world(s) {}: worlds of one host never share an OS user (B10); give each its \
                 own account",
                host.euid,
                dirs.join(", ")
            ),
        );
    }
    let mut notes = Vec::new();
    if !w.unknown.is_empty() {
        notes.push(format!(
            "{} vn-server process(es) of this uid without --data-dir on the command line (pids {}): their world \
             cannot be told; start worlds with an explicit --data-dir",
            w.unknown.len(),
            w.unknown
                .iter()
                .map(|p| p.pid.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !w.foreign.is_empty() {
        let mut names: Vec<&str> = w.foreign.iter().map(|p| p.comm.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        names.truncate(8);
        notes.push(format!(
            "{} other process(es) share the uid ({}): a world account runs nothing but the world",
            w.foreign.len(),
            names.join(", ")
        ));
    }
    if notes.is_empty() {
        check(
            "hosting.tenants",
            Status::Ok,
            format!(
                "uid {} runs this world only ({} vn-server process(es))",
                host.euid,
                w.ours.len()
            ),
        )
    } else {
        check("hosting.tenants", Status::Warn, notes.join("; "))
    }
}

/// The mount (point, fstype) that holds `path`, from `/proc/self/mountinfo` (longest matching mount point).
#[cfg(unix)]
fn mount_of(host: &Host, path: &Path) -> Option<(PathBuf, String)> {
    let text = host.read("/proc/self/mountinfo", MAX_SMALL)?;
    let mut best: Option<(PathBuf, String)> = None;
    for line in text.lines() {
        // id parent major:minor root mount-point options [optional...] - fstype source super-options
        let mut parts = line.split(" - ");
        let (Some(pre), Some(post)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Some(point) = pre.split(' ').nth(4) else {
            continue;
        };
        let Some(fstype) = post.split(' ').next() else {
            continue;
        };
        let point = PathBuf::from(unescape_mount(point));
        if path.starts_with(&point)
            && best
                .as_ref()
                .is_none_or(|(b, _)| point.as_os_str().len() >= b.as_os_str().len())
        {
            best = Some((point, fstype.to_owned()));
        }
    }
    best
}

/// mountinfo escapes space, tab, newline and backslash as `\ooo`.
#[cfg(unix)]
fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let oct = b
            .get(i + 1..i + 4)
            .filter(|d| b.get(i) == Some(&b'\\') && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match oct {
            Some(d) => {
                let v = d
                    .iter()
                    .fold(0u32, |acc, c| acc * 8 + u32::from(c.saturating_sub(b'0')));
                out.push(u8::try_from(v).unwrap_or(b'?'));
                i += 4;
            }
            None => {
                out.push(b.get(i).copied().unwrap_or(b'?'));
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(unix)]
fn fs_check(host: &Host, world: &Path) -> Check {
    use std::os::unix::fs::MetadataExt;
    let Ok(canon) = std::fs::canonicalize(world) else {
        return check(
            "hosting.fs",
            Status::Skip,
            format!("{}: cannot resolve", world.display()),
        );
    };
    let mut probs = Vec::new();
    match mount_of(host, &canon) {
        Some((point, fstype)) if MODELESS_FS.contains(&fstype.as_str()) => probs.push(format!(
            "{} is on {fstype} (mounted at {}), which does not enforce Unix owners and modes: the 0700/0600 rules \
             of secrets/ mean nothing there; move the world to a native Linux filesystem",
            canon.display(),
            point.display()
        )),
        _ => {}
    }
    // Every parent: a directory another user can write to (without the sticky bit) can swap the world out.
    for anc in canon.ancestors().skip(1) {
        let Ok(m) = std::fs::symlink_metadata(anc) else {
            continue;
        };
        let mode = m.mode();
        let others_write = mode & 0o022 != 0;
        let sticky = mode & 0o1000 != 0;
        let owner_ok = m.uid() == 0 || m.uid() == host.euid;
        if !owner_ok {
            probs.push(format!(
                "{} is owned by uid {}: an ancestor of the world directory must belong to root or the world user",
                anc.display(),
                m.uid()
            ));
        } else if others_write
            && !sticky
            && !(mode & 0o002 == 0 && private_world_group(host, m.gid()))
        {
            probs.push(format!(
                "{} has mode {:o}: another user could rename or replace the world directory",
                anc.display(),
                mode & 0o7777
            ));
        }
        if probs.len() >= 4 {
            break;
        }
    }
    if probs.is_empty() {
        check(
            "hosting.fs",
            Status::Ok,
            format!(
                "{}: native filesystem, parents not writable by others",
                canon.display()
            ),
        )
    } else {
        check("hosting.fs", Status::Fail, probs.join("; "))
    }
}

/// True when group `gid` belongs to the world user alone: it is one of this process's groups, no other account has
/// it as its primary group, and its member list names nobody else. A volume root that Kubernetes made writable for
/// the pod's `fsGroup` is such a group; a shared `users` or `staff` group is not. Unknown (no `/etc/group` entry): no.
#[cfg(unix)]
fn private_world_group(host: &Host, gid: u32) -> bool {
    if !host.gids.contains(&gid) {
        return false;
    }
    let me = host.passwd(host.euid).map(|(n, _)| n);
    let Some(groups) = host.read("/etc/group", MAX_SMALL) else {
        return false;
    };
    let Some(members) = groups.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        match f.as_slice() {
            [_, _, g, members] if g.parse::<u32>().ok() == Some(gid) => Some((*members).to_owned()),
            _ => None,
        }
    }) else {
        return false;
    };
    let others_listed = members
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .any(|m| Some(m) != me.as_deref());
    let others_primary = host.read("/etc/passwd", MAX_SMALL).is_some_and(|t| {
        t.lines().any(|l| {
            let f: Vec<&str> = l.split(':').collect();
            matches!(f.as_slice(), [_, _, u, g, ..]
                if g.parse::<u32>().ok() == Some(gid) && u.parse::<u32>().ok() != Some(host.euid))
        })
    });
    !others_listed && !others_primary
}

#[cfg(not(unix))]
fn fs_check(_host: &Host, _world: &Path) -> Check {
    check(
        "hosting.fs",
        Status::Skip,
        "not Unix: Windows ACL checks are TODO(M2) (contracts §5.7)",
    )
}

#[cfg(unix)]
fn secrets_check(world: &Path) -> Check {
    use std::os::unix::fs::MetadataExt;
    let root = world.join("secrets");
    if std::fs::symlink_metadata(&root).is_err() {
        return check(
            "hosting.secrets",
            Status::Fail,
            format!("{} does not exist (run `vn world init`)", root.display()),
        );
    }
    let mut probs = Vec::new();
    let mut stack = vec![(root, 0usize)];
    let mut seen = 0usize;
    while let Some((d, depth)) = stack.pop() {
        let Ok(m) = std::fs::symlink_metadata(&d) else {
            continue;
        };
        if m.file_type().is_symlink() || !m.is_dir() {
            probs.push(format!("{} is not a real directory", d.display()));
            continue;
        }
        if m.mode() & 0o7777 != 0o700 {
            probs.push(format!(
                "{} has mode {:o}, not 700",
                d.display(),
                m.mode() & 0o7777
            ));
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            seen = seen.saturating_add(1);
            if seen > 20_000 || probs.len() >= 8 {
                break;
            }
            let p = e.path();
            let Ok(fm) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if fm.is_dir() && depth < 8 {
                stack.push((p, depth + 1));
            } else if fm.file_type().is_symlink() {
                probs.push(format!("{} is a symlink", p.display()));
            } else if !matches!(fm.mode() & 0o7777, 0o600 | 0o400) {
                probs.push(format!(
                    "{} has mode {:o}, not 600 or 400",
                    p.display(),
                    fm.mode() & 0o7777
                ));
            }
        }
    }
    if probs.is_empty() {
        check(
            "hosting.secrets",
            Status::Ok,
            "secrets/: directories 700, files 600 or 400",
        )
    } else {
        check("hosting.secrets", Status::Fail, probs.join("; "))
    }
}

#[cfg(not(unix))]
fn secrets_check(_world: &Path) -> Check {
    check(
        "hosting.secrets",
        Status::Skip,
        "not Unix: Windows ACL checks are TODO(M2) (contracts §5.7)",
    )
}

fn ptrace_check(host: &Host) -> Check {
    match host
        .read("/proc/sys/kernel/yama/ptrace_scope", 64)
        .map(|s| s.trim().to_owned())
    {
        None => check(
            "hosting.ptrace",
            Status::Fail,
            "Yama is not enabled (no /proc/sys/kernel/yama/ptrace_scope): any process of the world's uid can \
             attach to its dumpable processes (S-YAMA); boot with Yama and set kernel.yama.ptrace_scope >= 1",
        ),
        Some(v) => match v.parse::<u8>() {
            Ok(0) => check(
                "hosting.ptrace",
                Status::Fail,
                "kernel.yama.ptrace_scope = 0: same-uid processes can attach to each other (S-YAMA); set it to 1 \
                 or more (sysctl -w kernel.yama.ptrace_scope=1, and persist it in /etc/sysctl.d)",
            ),
            Ok(n @ 1..=3) => check(
                "hosting.ptrace",
                Status::Ok,
                format!("kernel.yama.ptrace_scope = {n}"),
            ),
            _ => check(
                "hosting.ptrace",
                Status::Fail,
                format!("kernel.yama.ptrace_scope = {v:?}: not a known value"),
            ),
        },
    }
}

fn seccomp_check(host: &Host, self_test_passed: bool) -> Check {
    let Some(actions) = host.read("/proc/sys/kernel/seccomp/actions_avail", 4096) else {
        return check(
            "hosting.seccomp",
            Status::Fail,
            "no /proc/sys/kernel/seccomp/actions_avail: the kernel has no seccomp filter mode \
             (CONFIG_SECCOMP_FILTER); vn-server children cannot be filtered and public exposure is refused (TD4)",
        );
    };
    let have: Vec<&str> = actions.split_whitespace().collect();
    // vn-server's programs answer refused calls with SECCOMP_RET_ERRNO (EPERM, ENOSYS for clone3).
    if !have.contains(&"errno") {
        return check(
            "hosting.seccomp",
            Status::Fail,
            format!("seccomp actions {have:?} lack `errno`, which vn-server's filters return"),
        );
    }
    let status = host
        .read("/proc/self/status", MAX_SMALL)
        .unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_owned())
    };
    let mode = field("Seccomp:");
    let nnp = field("NoNewPrivs:");
    match mode.as_deref() {
        Some("2") if self_test_passed => check(
            "hosting.seccomp",
            Status::Ok,
            "this process runs under an outer seccomp filter (a container or service profile), and \
             `vn-server self-test` passed under it in this run: the children can sandbox themselves",
        ),
        Some("2") => check(
            "hosting.seccomp",
            Status::Warn,
            format!(
                "this process already runs under a seccomp filter{} (a container or service profile): it must \
                 allow seccomp(2), prctl(2), setsid(2), memfd_create(2) and landlock_create_ruleset, \
                 landlock_add_rule and landlock_restrict_self, or vn-server's children cannot sandbox themselves \
                 and the world stays off the internet; `vn-server self-test` is the proof (deploy/container/README.md)",
                if nnp.as_deref() == Some("1") {
                    ", with no_new_privs"
                } else {
                    ""
                }
            ),
        ),
        _ => check(
            "hosting.seccomp",
            Status::Ok,
            format!(
                "seccomp filter mode available (actions: {})",
                have.join(" ")
            ),
        ),
    }
}

/// Effective limit of one cgroup v2 controller file: the smallest value from `dir` up to the visible root.
fn effective_limit(host: &Host, rel: &str, file: &str) -> Option<String> {
    let mut best: Option<u64> = None;
    let mut cur = PathBuf::from(rel);
    loop {
        let p = format!(
            "/sys/fs/cgroup/{}/{file}",
            cur.to_string_lossy().trim_matches('/')
        )
        .replace("//", "/");
        if let Some(v) = host.read(&p, 4096) {
            let first = v.split_whitespace().next().unwrap_or("max");
            if let Ok(n) = first.parse::<u64>() {
                best = Some(best.map_or(n, |b| b.min(n)));
            }
        }
        if !cur.pop() || cur.as_os_str().is_empty() {
            // The visible root itself.
            if let Some(v) = host.read(&format!("/sys/fs/cgroup/{file}"), 4096)
                && let Ok(n) = v.split_whitespace().next().unwrap_or("max").parse::<u64>()
            {
                best = Some(best.map_or(n, |b| b.min(n)));
            }
            break;
        }
    }
    best.map(|n| n.to_string())
}

fn cgroup_check(host: &Host, w: &WorldProcs) -> Check {
    let Some(sup) = w.ours.first() else {
        return check(
            "hosting.cgroup",
            Status::Skip,
            "the world is not running here: its cgroup comes from what starts it (deploy/systemd sets MemoryMax and \
             TasksMax, deploy/compose and deploy/k8s set memory and pids limits)",
        );
    };
    let Some(text) = host.read(&format!("/proc/{}/cgroup", sup.pid), 64 * 1024) else {
        return check(
            "hosting.cgroup",
            Status::Skip,
            format!("/proc/{}/cgroup is not readable", sup.pid),
        );
    };
    let Some(rel) = text.lines().find_map(|l| l.strip_prefix("0::")) else {
        return check(
            "hosting.cgroup",
            Status::Warn,
            "cgroup v1 or hybrid hierarchy: limits not checked; run the world under cgroup v2 with its own memory \
             and pids limits (B10)",
        );
    };
    let rel = rel.trim().to_owned();
    let mut probs = Vec::new();
    if rel.contains("/user.slice/") && rel.contains("/session-") {
        probs.push(format!(
            "pid {} runs in the login session cgroup {rel}: run the world as a service with its own cgroup \
             (deploy/systemd/vn-world@.service)",
            sup.pid
        ));
    }
    let mem = effective_limit(host, &rel, "memory.max");
    let pids = effective_limit(host, &rel, "pids.max");
    if mem.is_none() && pids.is_none() {
        probs.push(format!(
            "cgroup {rel} has neither memory.max nor pids.max set: one world can starve the host and its \
             neighbours (B10)"
        ));
    }
    let summary = format!(
        "cgroup {rel}: memory.max {}, pids.max {}",
        mem.as_deref().unwrap_or("max"),
        pids.as_deref().unwrap_or("max")
    );
    if probs.is_empty() {
        check("hosting.cgroup", Status::Ok, summary)
    } else {
        check(
            "hosting.cgroup",
            Status::Warn,
            format!("{}; {summary}", probs.join("; ")),
        )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A fixture host tree plus a real world directory beside it.
    struct Fx {
        _t: tempfile::TempDir,
        root: PathBuf,
        world: PathBuf,
    }

    impl Fx {
        fn new() -> Self {
            let t = tempfile::tempdir().unwrap();
            let root = t.path().join("host");
            let world = t.path().join("w");
            for d in [
                "proc/self",
                "proc/sys/kernel/yama",
                "proc/sys/kernel/seccomp",
                "etc",
            ] {
                std::fs::create_dir_all(root.join(d)).unwrap();
            }
            std::fs::write(root.join("proc/sys/kernel/yama/ptrace_scope"), "1\n").unwrap();
            std::fs::write(
                root.join("proc/sys/kernel/seccomp/actions_avail"),
                "kill_process kill_thread trap errno user_notif trace log allow\n",
            )
            .unwrap();
            std::fs::write(
                root.join("proc/self/status"),
                "Name:\tvn\nSeccomp:\t0\nNoNewPrivs:\t0\n",
            )
            .unwrap();
            std::fs::write(
                root.join("etc/passwd"),
                "root:x:0:0:root:/root:/bin/bash\nvn-a:x:1001:1001::/srv/a:/usr/sbin/nologin\n\
                 op:x:1000:1000::/home/op:/bin/bash\n",
            )
            .unwrap();
            std::fs::write(
                root.join("etc/group"),
                "root:x:0:\nsudo:x:27:op\nadm:x:4:op\ndocker:x:998:op\nvn-a:x:1001:\n",
            )
            .unwrap();
            // A world directory laid out like `vn world init` leaves it.
            for d in ["secrets/ca", "secrets/edge", "data"] {
                std::fs::create_dir_all(world.join(d)).unwrap();
            }
            for d in ["", "secrets", "secrets/ca", "secrets/edge", "data"] {
                std::fs::set_permissions(world.join(d), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let key = world.join("secrets/ca/intermediate.key.pem");
            std::fs::write(&key, "k").unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            Self { _t: t, root, world }
        }

        fn host(&self, euid: u32, gids: Vec<u32>) -> Host {
            Host::fixture(&self.root, euid, gids, Some(6))
        }

        fn proc(&self, pid: u32, uid: u32, comm: &str, argv: &[&str], cgroup: &str) {
            let d = self.root.join(format!("proc/{pid}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("status"),
                format!("Name:\t{comm}\nPPid:\t0\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
            std::fs::write(d.join("comm"), format!("{comm}\n")).unwrap();
            let mut cmd = Vec::new();
            for a in argv {
                cmd.extend_from_slice(a.as_bytes());
                cmd.push(0);
            }
            std::fs::write(d.join("cmdline"), cmd).unwrap();
            std::fs::write(d.join("cgroup"), cgroup).unwrap();
        }

        fn cg(&self, rel: &str, file: &str, value: &str) {
            let d = self
                .root
                .join("sys/fs/cgroup")
                .join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(file), value).unwrap();
        }
    }

    fn find<'a>(c: &'a [Check], name: &str) -> &'a Check {
        c.iter().find(|c| c.name == name).unwrap()
    }

    #[test]
    fn a_dedicated_account_on_a_hardened_host_passes() {
        let fx = Fx::new();
        let w = fx.world.to_str().unwrap().to_owned();
        fx.proc(
            100,
            1001,
            "vn-server",
            &["/usr/local/bin/vn-server", "run", "--data-dir", &w],
            "0::/system.slice/system-vn\\x2dworld.slice/vn-world@a.service\n",
        );
        fx.proc(
            101,
            1001,
            "vn-server",
            &[
                "/usr/local/bin/vn-server",
                "child",
                "--kind",
                "edge",
                "--world-dir",
                &w,
            ],
            "0::/system.slice/system-vn\\x2dworld.slice/vn-world@a.service\n",
        );
        fx.proc(102, 0, "sshd", &["sshd"], "0::/system.slice/ssh.service\n");
        fx.cg(
            "/system.slice/system-vn\\x2dworld.slice/vn-world@a.service",
            "memory.max",
            "8589934592\n",
        );
        fx.cg(
            "/system.slice/system-vn\\x2dworld.slice/vn-world@a.service",
            "pids.max",
            "2048\n",
        );
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        for name in [
            "hosting.uid",
            "hosting.groups",
            "hosting.tenants",
            "hosting.secrets",
            "hosting.ptrace",
            "hosting.seccomp",
            "hosting.cgroup",
        ] {
            assert_eq!(find(&c, name).status, Status::Ok, "{:?}", find(&c, name));
        }
        assert!(find(&c, "hosting.cgroup").detail.contains("pids.max 2048"));
        assert!(find(&c, "hosting.tenants").detail.contains("2 vn-server"));
    }

    #[test]
    fn root_privileged_groups_and_a_login_shell_are_reported() {
        let fx = Fx::new();
        let c = checks(&fx.host(0, vec![0]), &fx.world, false);
        assert_eq!(find(&c, "hosting.uid").status, Status::Fail);
        assert_eq!(find(&c, "hosting.groups").status, Status::Fail);
        // The operator's own account: sudo and docker are root-equivalent, adm only reads logs.
        let c = checks(&fx.host(1000, vec![1000, 4, 27, 998]), &fx.world, false);
        let u = find(&c, "hosting.uid");
        assert_eq!(u.status, Status::Warn, "{u:?}");
        assert!(u.detail.contains("/bin/bash"));
        let g = find(&c, "hosting.groups");
        assert_eq!(g.status, Status::Fail, "{g:?}");
        assert!(g.detail.contains("sudo (27)") && g.detail.contains("docker (998)"));
        let c = checks(&fx.host(1001, vec![1001, 4]), &fx.world, false);
        assert_eq!(find(&c, "hosting.groups").status, Status::Warn);
    }

    #[test]
    fn a_second_world_under_the_same_uid_fails_and_strangers_warn() {
        let fx = Fx::new();
        let w = fx.world.to_str().unwrap().to_owned();
        fx.proc(
            200,
            1001,
            "vn-server",
            &["vn-server", "run", "--data-dir", &w],
            "0::/a\n",
        );
        fx.proc(
            201,
            1001,
            "vn-server",
            &["vn-server", "run", "--data-dir=/srv/vinetwork/other"],
            "0::/b\n",
        );
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        let t = find(&c, "hosting.tenants");
        assert_eq!(t.status, Status::Fail, "{t:?}");
        assert!(t.detail.contains("/srv/vinetwork/other"));
        // The other world under another uid is fine; a stray program and an unnamed world warn.
        std::fs::remove_dir_all(fx.root.join("proc/201")).unwrap();
        fx.proc(
            202,
            1001,
            "python3",
            &["python3", "-m", "http.server"],
            "0::/c\n",
        );
        fx.proc(203, 1001, "vn-server", &["vn-server", "run"], "0::/d\n");
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        let t = find(&c, "hosting.tenants");
        assert_eq!(t.status, Status::Warn, "{t:?}");
        assert!(
            t.detail.contains("python3") && t.detail.contains("203"),
            "{t:?}"
        );
    }

    #[test]
    fn a_containers_init_shim_is_not_a_tenant() {
        // Compose `init: true` (deploy/compose) and `docker run --init`: PID 1 of the world's PID namespace is
        // docker-init under the world's uid. Before this rule it was reported as another program sharing the uid.
        let fx = Fx::new();
        let w = fx.world.to_str().unwrap().to_owned();
        fx.proc(
            1,
            10001,
            "docker-init",
            &[
                "/sbin/docker-init",
                "--",
                "/usr/local/bin/vn-server",
                "run",
                "--data-dir",
                &w,
            ],
            "0::/\n",
        );
        fx.proc(
            7,
            10001,
            "vn-server",
            &["/usr/local/bin/vn-server", "run", "--data-dir", &w],
            "0::/\n",
        );
        let c = checks(&fx.host(10001, vec![10001]), &fx.world, false);
        let t = find(&c, "hosting.tenants");
        assert_eq!(t.status, Status::Ok, "{t:?}");
        // Any other program at PID 1, or the shim's name anywhere but PID 1, still shares the uid.
        std::fs::remove_dir_all(fx.root.join("proc/1")).unwrap();
        fx.proc(1, 10001, "sh", &["/bin/sh", "-c", "sleep 1d"], "0::/\n");
        fx.proc(9, 10001, "docker-init", &["/sbin/docker-init"], "0::/\n");
        let c = checks(&fx.host(10001, vec![10001]), &fx.world, false);
        let t = find(&c, "hosting.tenants");
        assert_eq!(t.status, Status::Warn, "{t:?}");
        assert!(t.detail.contains("2 other process(es)"), "{t:?}");
        assert!(t.detail.contains("docker-init, sh"), "{t:?}");
    }

    #[test]
    fn yama_off_or_missing_fails() {
        let fx = Fx::new();
        let yama = fx.root.join("proc/sys/kernel/yama/ptrace_scope");
        std::fs::write(&yama, "0\n").unwrap();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        assert_eq!(find(&c, "hosting.ptrace").status, Status::Fail);
        std::fs::remove_file(&yama).unwrap();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        assert_eq!(find(&c, "hosting.ptrace").status, Status::Fail);
        std::fs::write(&yama, "2\n").unwrap();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        assert_eq!(find(&c, "hosting.ptrace").status, Status::Ok);
    }

    #[test]
    fn seccomp_without_errno_fails_and_an_outer_filter_warns() {
        let fx = Fx::new();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        assert_eq!(find(&c, "hosting.seccomp").status, Status::Ok);
        std::fs::write(
            fx.root.join("proc/self/status"),
            "Seccomp:\t2\nNoNewPrivs:\t1\n",
        )
        .unwrap();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        let s = find(&c, "hosting.seccomp");
        assert_eq!(s.status, Status::Warn);
        assert!(s.detail.contains("landlock_restrict_self"));
        // The self-test passed in this run, as this process's child under the same filter: that is the proof.
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, true);
        let s = find(&c, "hosting.seccomp");
        assert_eq!(s.status, Status::Ok, "{s:?}");
        assert!(s.detail.contains("self-test` passed"), "{s:?}");
        std::fs::write(
            fx.root.join("proc/sys/kernel/seccomp/actions_avail"),
            "kill_process allow\n",
        )
        .unwrap();
        // A kernel without the errno action fails whatever the self-test said.
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, true);
        assert_eq!(find(&c, "hosting.seccomp").status, Status::Fail);
        std::fs::remove_file(fx.root.join("proc/sys/kernel/seccomp/actions_avail")).unwrap();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        assert_eq!(find(&c, "hosting.seccomp").status, Status::Fail);
    }

    #[test]
    fn a_world_in_a_login_session_without_limits_warns() {
        let fx = Fx::new();
        let w = fx.world.to_str().unwrap().to_owned();
        let session = "/user.slice/user-1001.slice/session-4.scope";
        fx.proc(
            300,
            1001,
            "vn-server",
            &["vn-server", "run", "--data-dir", &w],
            &format!("0::{session}\n"),
        );
        fx.cg(session, "memory.max", "max\n");
        fx.cg(session, "pids.max", "max\n");
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        let g = find(&c, "hosting.cgroup");
        assert_eq!(g.status, Status::Warn, "{g:?}");
        assert!(g.detail.contains("login session") && g.detail.contains("neither"));
        // A limit on an ancestor (the user slice) counts.
        fx.cg("/user.slice/user-1001.slice", "pids.max", "4096\n");
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        let g = find(&c, "hosting.cgroup");
        assert!(g.detail.contains("pids.max 4096"), "{g:?}");
        assert!(!g.detail.contains("neither"), "{g:?}");
        // cgroup v1: not checked.
        std::fs::write(fx.root.join("proc/300/cgroup"), "4:memory:/x\n").unwrap();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        assert!(find(&c, "hosting.cgroup").detail.contains("v1"));
        // Not running: skipped with a pointer to the manifests.
        std::fs::remove_dir_all(fx.root.join("proc/300")).unwrap();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        assert_eq!(find(&c, "hosting.cgroup").status, Status::Skip);
    }

    #[test]
    fn container_cgroup_namespace_limits_at_the_visible_root_count() {
        let fx = Fx::new();
        let w = fx.world.to_str().unwrap().to_owned();
        fx.proc(
            1,
            10001,
            "vn-server",
            &["vn-server", "run", "--data-dir", &w],
            "0::/\n",
        );
        fx.cg("/", "memory.max", "4294967296\n");
        fx.cg("/", "pids.max", "max\n");
        let c = checks(&fx.host(10001, vec![10001]), &fx.world, false);
        let g = find(&c, "hosting.cgroup");
        assert_eq!(g.status, Status::Ok, "{g:?}");
        assert!(g.detail.contains("memory.max 4294967296"), "{g:?}");
    }

    #[test]
    fn loose_secret_modes_and_modeless_filesystems_fail() {
        let fx = Fx::new();
        let edge = fx.world.join("secrets/edge");
        chmod(&edge, 0o750);
        chmod(&fx.world.join("secrets/ca/intermediate.key.pem"), 0o640);
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        let s = find(&c, "hosting.secrets");
        assert_eq!(s.status, Status::Fail, "{s:?}");
        assert!(s.detail.contains("secrets/edge has mode 750"), "{s:?}");
        assert!(
            s.detail.contains("intermediate.key.pem has mode 640"),
            "{s:?}"
        );
        // The world on a Windows drive under WSL (drvfs reports 9p): modes are not enforced.
        let canon = std::fs::canonicalize(&fx.world).unwrap();
        let parent = canon.parent().unwrap().display().to_string();
        std::fs::write(
            fx.root.join("proc/self/mountinfo"),
            format!(
                "22 1 0:21 / / rw,relatime - ext4 /dev/sdc rw\n\
                 90 22 0:60 / {} rw,noatime - 9p drvfs rw,aname=drvfs;path=F:\\\n",
                parent.replace(' ', "\\040")
            ),
        )
        .unwrap();
        let c = checks(&fx.host(1001, vec![1001]), &fx.world, false);
        let f = find(&c, "hosting.fs");
        assert_eq!(f.status, Status::Fail, "{f:?}");
        assert!(f.detail.contains("9p"), "{f:?}");
    }

    #[test]
    fn a_parent_writable_by_others_fails() {
        let fx = Fx::new();
        let open = fx.world.parent().unwrap().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let w = open.join("w");
        std::fs::create_dir(&w).unwrap();
        let c = checks(
            &fx.host(rustix::process::geteuid().as_raw(), vec![]),
            &w,
            false,
        );
        let f = find(&c, "hosting.fs");
        assert_eq!(f.status, Status::Fail, "{f:?}");
        assert!(f.detail.contains("mode 777"), "{f:?}");
        // The sticky bit (as on /tmp) makes it safe.
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let c = checks(
            &fx.host(rustix::process::geteuid().as_raw(), vec![]),
            &w,
            false,
        );
        assert!(!find(&c, "hosting.fs").detail.contains("open has mode"));
    }

    #[test]
    fn a_parent_writable_only_by_the_worlds_private_group_passes() {
        use std::os::unix::fs::MetadataExt;
        // Kubernetes fsGroup: the volume root is group-owned by the pod's group with g+w and setgid. Safe when that
        // group is the world user's alone; not when another account shares it.
        let fx = Fx::new();
        let vol = fx.world.parent().unwrap().join("vol");
        std::fs::create_dir(&vol).unwrap();
        std::fs::set_permissions(&vol, std::fs::Permissions::from_mode(0o2770)).unwrap();
        let w = vol.join("world");
        std::fs::create_dir(&w).unwrap();
        let me = rustix::process::geteuid().as_raw();
        let gid = std::fs::metadata(&vol).unwrap().gid();
        let write_ids = |extra_member: &str, other_primary: bool| {
            std::fs::write(
                fx.root.join("etc/passwd"),
                format!(
                    "root:x:0:0:root:/root:/bin/bash\nvinetwork:x:{me}:{gid}::/v:/usr/sbin/nologin\n{}",
                    if other_primary { format!("intruder:x:4242:{gid}::/i:/bin/sh\n") } else { String::new() }
                ),
            )
            .unwrap();
            std::fs::write(
                fx.root.join("etc/group"),
                format!("root:x:0:\nvinetwork:x:{gid}:{extra_member}\n"),
            )
            .unwrap();
        };
        let fs_status = || {
            let c = checks(&fx.host(me, vec![gid]), &w, false);
            find(&c, "hosting.fs").clone()
        };
        write_ids("", false);
        let f = fs_status();
        assert!(!f.detail.contains("vol has mode"), "{f:?}");
        // Another member, or another account with it as its primary group: the parent is shared.
        write_ids("intruder", false);
        assert!(fs_status().detail.contains("vol has mode 2770"));
        write_ids("", true);
        assert!(fs_status().detail.contains("vol has mode 2770"));
        // A group this process is not in proves nothing.
        write_ids("", false);
        let c = checks(&fx.host(me, vec![]), &w, false);
        assert!(find(&c, "hosting.fs").detail.contains("vol has mode 2770"));
    }

    #[test]
    fn mountinfo_escapes_are_decoded() {
        assert_eq!(unescape_mount("/mnt/my\\040drive"), "/mnt/my drive");
        assert_eq!(unescape_mount("/x\\"), "/x\\");
        assert_eq!(unescape_mount("\\999"), "\\999");
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}
