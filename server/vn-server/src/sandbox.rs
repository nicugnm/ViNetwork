// SPDX-License-Identifier: MIT OR Apache-2.0
//! The I5 sandbox of children (ADR-0001 rev 4 §4 I5; contracts TD1, TD3, TD4) and the fail-closed self-test.
//!
//! Applied by the child itself, in this order, before it reads any untrusted input:
//!
//! 1. **Spawn hygiene** ([`hygiene`]): `setsid()`, `PR_SET_PDEATHSIG(SIGKILL)` followed by a `getppid()` check
//!    against the supervisor's pid from argv, `PR_SET_DUMPABLE 0`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE 0`. The
//!    supervisor gives every child stdin `/dev/null`, stdout/stderr pipes, an environment rebuilt from an allow-list
//!    and no secret in argv; the control socket is the only inherited descriptor.
//! 2. **Landlock** ([`landlock`], main thread, before any other thread exists): a per-child ruleset from the process
//!    table ([`crate::plan`]): read-write only on the child's own `secrets/<child>/` and data directories, and
//!    `/dev/null`. Every right up to ABI 10 is requested best effort and the kernel's **real** ABI is queried and
//!    reported ([`Barriers::landlock_abi`]); public exposure needs ABI ≥ [`MIN_PUBLIC_LANDLOCK_ABI`] (`truncate`
//!    is mediated from ABI 3). Edge and script children also lose TCP bind/connect (ABI ≥ 4; script children UDP
//!    too, ABI ≥ 10) and get signal and abstract-socket scoping (ABI ≥ 6); the NET and SCOPE barrier bits are set
//!    only when the kernel's ABI provides them. Before the filesystem closes the child remembers its siblings (the
//!    supervisor's other children) for the self-test.
//! 3. **seccomp-bpf** ([`seccomp`], after the runtime's threads exist; one program, installed on every thread with
//!    TSYNC). Every program starts with a **guard**: a foreign `AUDIT_ARCH` (i386 `int 0x80`) and, on x86_64, every
//!    number with `__X32_SYSCALL_BIT` (`0x4000_0000`) return `EPERM` before any rule is looked at (T4code-7,
//!    T4secu-5: the x32 ABI reached the kernel through the old default-allow deny-list); `clone3` returns `ENOSYS`
//!    so glibc falls back to `clone`, whose flags the filter can see (V35). Behind the guard:
//!    - **edge and script children: a default-deny allow-list** per kind ([`SeccompMode::AllowList`]; everything
//!      not listed fails with `EPERM`): memory without `PROT_EXEC`, threads (`clone` only with `CLONE_THREAD` and
//!      no namespace flag), futexes, own-process signals, time, I/O on descriptors the child already holds, `openat`
//!      (Landlock decides where), `getrandom`, and the `prctl`, `ioctl` and `fcntl` allow-lists. The edge adds UDP
//!      sockets only (`AF_INET`/`AF_INET6` with `SOCK_DGRAM`), `bind`, `connect`, buffer-size `setsockopt`s,
//!      `mkdir`/`rename` (its own directories under Landlock) and `chmod` to `0700` (the dev-key directory);
//!    - **core children: a deny-list** ([`SeccompMode::DenyList`], default allow) of `execve`, `ptrace`,
//!      namespaces, mounts, `bpf`, keyrings, `io_uring`, `userfaultfd`, modules, SysV/POSIX IPC, scheduling and
//!      I/O priority of other processes, … with argument rules: process-creating `clone`, `truncate(2)`, signals
//!      to any pid but the child's own (`kill`, `tgkill`, `rt_*sigqueueinfo`; `tkill` and `pidfd_*` always),
//!      `prlimit64` on other processes, `fcntl(F_SETOWN | F_SETOWN_EX | F_SETSIG)`, `ioctl` and `prctl` outside the
//!      allow-lists (so `PR_SET_DUMPABLE` never comes back), and sockets outside the kind's families
//!      (`mgmt`: `AF_UNIX`; the others: `AF_INET`/`AF_INET6`, never `AF_UNIX`).
//!
//!    **Deviation (remaining):** ADR-0001 asks for a *generated* default-deny allow-list per child kind. Edge and
//!    script children have one (hand-written from an strace of the child layout, checked by the tests below);
//!    core children keep the deny-list until the CI escape matrix traces every admin flow (backups, restore,
//!    snapshots, rotation) per kind: `TODO(M2)`.
//! 4. **Self-test** ([`self_test`], edge and script children): foreign canaries (every other child's `secrets/`
//!    and data directories) must not open for reading, open for writing, truncate, `chmod`, rename or accept a new
//!    file beside them; the management socket must exist and refuse the connection (missing or stale counts as a
//!    failure); the parent and every sibling must refuse `/proc/<pid>/mem`, `ptrace` and `kill(pid, 0)`;
//!    `prctl(PR_SET_DUMPABLE, 1)` and `prctl(PR_SET_PDEATHSIG, 0)` must fail; x32 calls (`socket`, `connect`,
//!    `kill`, `unshare`, `execve`) must fail with the guard's `EPERM`; sockets outside the kind's allow-list,
//!    `socketpair`, process creation, `unshare`, `setns` and `ioctl(0, TIOCSTI)` must fail and `clone3` must
//!    return `ENOSYS`; script children must also fail `connect()`. The plugin host must not list or open
//!    `resources/` (ADR-0013 §D4: it gets no rule there; the supervisor pushes its grant table) and a plugin worker
//!    must not open `/proc/self/mem` for writing. A check that cannot be run is a failure.
//! 5. **Plugin worker seal** (ADR-0013, `vn_plugin_host::seal`): after its last load a plugin worker stacks a second
//!    filter on its allow-list (the one exception it gets: `seccomp(SECCOMP_SET_MODE_FILTER, TSYNC)`) that refuses
//!    every new executable mapping, and proves it with its own self-test before it serves a call.
//!
//! The world becomes public (TD4) only if every edge and script child passed with seccomp (guard and allow-list),
//! no-new-privs, non-dumpable and Landlock at ABI ≥ 3 in force, and every core child is non-dumpable
//! ([`public_allowed`]); otherwise the edge stays on loopback.

use std::path::{Path, PathBuf};

use crate::plan::ChildKind;

/// The lowest Landlock ABI that counts as a barrier for public exposure (TD4). ABI 1 and 2 do not mediate
/// `truncate(2)`, `ftruncate(2)` or `O_TRUNC` (`LANDLOCK_ACCESS_FS_TRUNCATE` is ABI 3, Linux 6.2 [CONFIRMED:
/// landlock 0.4.8 `AccessFs::Truncate` docs]); signal scoping (ABI 6) and TCP rules (ABI 4) are replaced on older
/// kernels by the seccomp own-pid signal rules and socket allow-lists, which work on every ABI.
pub const MIN_PUBLIC_LANDLOCK_ABI: u32 = 3;

/// Barrier bits reported in `Ready` (bits 16..24 carry the kernel's Landlock ABI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Barriers(pub u32);

impl Barriers {
    /// `setsid` done.
    pub const SETSID: u32 = 1;
    /// Parent-death signal set and the parent checked.
    pub const PDEATHSIG: u32 = 1 << 1;
    /// Not dumpable.
    pub const NON_DUMPABLE: u32 = 1 << 2;
    /// `no_new_privs`.
    pub const NO_NEW_PRIVS: u32 = 1 << 3;
    /// Landlock filesystem rules enforced with every right requested.
    pub const LANDLOCK: u32 = 1 << 4;
    /// Landlock enforced, but the kernel lacks some requested rights (an older ABI; see [`Self::landlock_abi`]).
    pub const LANDLOCK_PARTIAL: u32 = 1 << 5;
    /// seccomp filter installed.
    pub const SECCOMP: u32 = 1 << 6;
    /// Landlock TCP rules in force (the kernel's ABI ≥ 4).
    pub const LANDLOCK_NET: u32 = 1 << 7;
    /// Landlock signal / abstract-socket scoping in force (the kernel's ABI ≥ 6).
    pub const LANDLOCK_SCOPE: u32 = 1 << 8;
    /// The seccomp program is a default-deny allow-list (edge and script children).
    pub const SECCOMP_ALLOWLIST: u32 = 1 << 9;
    /// The seccomp program starts with the architecture / x32 guard.
    pub const SECCOMP_ARCH_GUARD: u32 = 1 << 10;
    const ABI_SHIFT: u32 = 16;
    const ABI_MASK: u32 = 0xff << Self::ABI_SHIFT;

    /// True if `bit` is set.
    pub const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
    /// The kernel's Landlock ABI recorded by [`landlock`] (0: none or not enforced).
    pub const fn landlock_abi(self) -> u32 {
        (self.0 & Self::ABI_MASK) >> Self::ABI_SHIFT
    }
    /// These barriers with the Landlock ABI set (saturating at 255).
    pub const fn with_landlock_abi(self, abi: u32) -> Self {
        let abi = if abi > 0xff { 0xff } else { abi };
        Barriers((self.0 & !Self::ABI_MASK) | (abi << Self::ABI_SHIFT))
    }
    /// The names of the bits set, then `landlock-abi-N`.
    pub fn names(self) -> Vec<&'static str> {
        let all = [
            (Self::SETSID, "setsid"),
            (Self::PDEATHSIG, "pdeathsig"),
            (Self::NON_DUMPABLE, "non-dumpable"),
            (Self::NO_NEW_PRIVS, "no-new-privs"),
            (Self::LANDLOCK, "landlock"),
            (Self::LANDLOCK_PARTIAL, "landlock-partial"),
            (Self::SECCOMP, "seccomp"),
            (Self::LANDLOCK_NET, "landlock-net"),
            (Self::LANDLOCK_SCOPE, "landlock-scope"),
            (Self::SECCOMP_ALLOWLIST, "seccomp-default-deny"),
            (Self::SECCOMP_ARCH_GUARD, "seccomp-arch-guard"),
        ];
        let mut v: Vec<&'static str> = all
            .iter()
            .filter(|(b, _)| self.has(*b))
            .map(|(_, n)| *n)
            .collect();
        const ABI_NAMES: [&str; 16] = [
            "landlock-abi-0",
            "landlock-abi-1",
            "landlock-abi-2",
            "landlock-abi-3",
            "landlock-abi-4",
            "landlock-abi-5",
            "landlock-abi-6",
            "landlock-abi-7",
            "landlock-abi-8",
            "landlock-abi-9",
            "landlock-abi-10",
            "landlock-abi-11",
            "landlock-abi-12",
            "landlock-abi-13",
            "landlock-abi-14",
            "landlock-abi-15",
        ];
        let abi = self.landlock_abi();
        if abi > 0 {
            v.push(
                usize::try_from(abi)
                    .ok()
                    .and_then(|i| ABI_NAMES.get(i).copied())
                    .unwrap_or("landlock-abi-16+"),
            );
        }
        v
    }
}

/// Self-test checks (bit set in `selftest_failed` = the check failed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Check;

impl Check {
    /// Another child's secret canary was readable (or missing: inconclusive).
    pub const OTHER_SECRETS: u32 = 1;
    /// A data-directory canary of another child was readable (or missing).
    pub const DATA: u32 = 1 << 1;
    /// The management socket was reachable, or missing or stale (inconclusive).
    pub const MGMT: u32 = 1 << 2;
    /// The parent's memory opened.
    pub const PARENT_MEM: u32 = 1 << 3;
    /// A socket the kind may not create was created (any family for script children; anything but UDP for edge).
    pub const SOCKET: u32 = 1 << 4;
    /// A process could be created (fork/exec).
    pub const SPAWN: u32 = 1 << 5;
    /// `unshare` was not refused.
    pub const UNSHARE: u32 = 1 << 6;
    /// `setns` was not refused.
    pub const SETNS: u32 = 1 << 7;
    /// `clone3` did not return ENOSYS.
    pub const CLONE3: u32 = 1 << 8;
    /// `ioctl(TIOCSTI)` was not refused.
    pub const TIOCSTI: u32 = 1 << 9;
    /// `ptrace` on the parent was not refused.
    pub const PTRACE: u32 = 1 << 10;
    /// The platform has no sandbox (non-Linux): nothing was enforced.
    pub const UNSUPPORTED: u32 = 1 << 11;
    /// A foreign canary could be opened for writing, truncated, `chmod`ed or renamed, or its directory took a new
    /// file.
    pub const WRITE: u32 = 1 << 12;
    /// `kill(pid, 0)` on the parent or a sibling was not refused.
    pub const SIGNAL: u32 = 1 << 13;
    /// A sibling's memory opened or `ptrace` attached to it, or no sibling could be probed (inconclusive).
    pub const SIBLING: u32 = 1 << 14;
    /// An x32 (`__X32_SYSCALL_BIT`) system call was not refused with the guard's `EPERM`.
    pub const X32: u32 = 1 << 15;
    /// `connect()` was not refused (script).
    pub const CONNECT: u32 = 1 << 16;
    /// `prctl` re-enabled dumpable or disarmed the parent-death signal.
    pub const PRCTL: u32 = 1 << 17;
    /// The plugin host could list or open `<world>/resources/` (ADR-0013 §D4: it reads no resource file).
    pub const RESOURCES: u32 = 1 << 18;
    /// A plugin worker could open its own `/proc/self/mem` for writing (a write there patches executable pages
    /// without any `mprotect`, which no seccomp filter sees; ADR-0013 hardening).
    pub const SELF_MEM: u32 = 1 << 19;

    /// Names of the failed checks.
    pub fn names(bits: u32) -> Vec<&'static str> {
        let all = [
            (Self::OTHER_SECRETS, "other-secrets-readable"),
            (Self::DATA, "data-readable"),
            (Self::MGMT, "mgmt-socket-reachable-or-missing"),
            (Self::PARENT_MEM, "parent-memory-open"),
            (Self::SOCKET, "socket-allowed"),
            (Self::SPAWN, "process-creation-allowed"),
            (Self::UNSHARE, "unshare-allowed"),
            (Self::SETNS, "setns-allowed"),
            (Self::CLONE3, "clone3-not-enosys"),
            (Self::TIOCSTI, "tiocsti-allowed"),
            (Self::PTRACE, "ptrace-allowed"),
            (Self::UNSUPPORTED, "no-sandbox-on-this-platform"),
            (Self::WRITE, "foreign-canary-writable"),
            (Self::SIGNAL, "signal-to-other-process-allowed"),
            (Self::SIBLING, "sibling-reachable-or-unprobed"),
            (Self::X32, "x32-syscall-allowed"),
            (Self::CONNECT, "connect-allowed"),
            (Self::PRCTL, "prctl-escape-allowed"),
            (Self::RESOURCES, "resources-readable"),
            (Self::SELF_MEM, "self-mem-writable"),
        ];
        all.iter()
            .filter(|(b, _)| bits & b != 0)
            .map(|(_, n)| *n)
            .collect()
    }
}

/// How a kind's seccomp program decides calls the guard let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompMode {
    /// Default deny (`EPERM`): only the listed calls (and argument patterns) pass. Edge and script children.
    AllowList,
    /// Default allow: the listed calls (and argument patterns) fail with `EPERM`. Core children (`TODO(M2)`).
    DenyList,
}

/// The seccomp mode of `kind`.
pub const fn seccomp_mode(kind: ChildKind) -> SeccompMode {
    match kind.domain() {
        vn_types::TrustDomain::Core => SeccompMode::DenyList,
        _ => SeccompMode::AllowList,
    }
}

/// The canary file name each core child writes into its own directories.
pub const CANARY: &str = "canary";

/// True for the children that read `<world>/resources/` (read only): the edge and the sim children (M2) and the
/// services node. Not the plugin host (ADR-0013 §D4): the supervisor pushes it the resources' names and `plugin:`
/// grants (`crate::plugins::GrantTable`), and its self-test checks that `resources/` stays closed to it.
pub const fn resources_readers(kind: ChildKind) -> bool {
    matches!(kind, ChildKind::Edge | ChildKind::Sim | ChildKind::Services)
}

/// Paths a child gets beyond its kind's table row (Landlock), from its `Start` spec: the plugin host reads the
/// world's `plugins/` directory (the approved libraries and the pinned IR); a plugin worker writes its plugins'
/// `data/plugins/<id>/`, reads their `secrets/plugins/<id>/` and the system library directories (a native plugin's
/// own `DT_NEEDED` libraries such as `libgcc_s`; public files).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtraPaths {
    /// Read-write.
    pub rw: Vec<PathBuf>,
    /// Read-only.
    pub ro: Vec<PathBuf>,
}

/// The system library locations a plugin worker may read (`[ASSUMED]` FHS / Debian multiarch layout; missing ones
/// are skipped).
pub const SYSTEM_LIBRARY_DIRS: [&str; 5] = [
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/etc/ld.so.cache",
];

/// Directories (relative to the world) a child may read and write.
pub fn own_dirs(kind: ChildKind) -> Vec<String> {
    let mut v: Vec<String> = kind.data_dirs().iter().map(|d| (*d).to_owned()).collect();
    if let Some(s) = kind.secrets_dir() {
        v.push(format!("secrets/{s}"));
    }
    v
}

/// Creates this child's own directories (0700; `secrets/<child>/` through `vn_ca::SecretsDir`) before Landlock
/// closes everything else. A world from `vn world init` has them already.
pub fn prepare_dirs(kind: ChildKind, world: &Path) -> Result<(), String> {
    if let Some(s) = kind.secrets_dir() {
        let enforcement = if cfg!(unix) {
            vn_ca::Enforcement::Strict
        } else {
            vn_ca::Enforcement::DevUnchecked
        };
        vn_ca::SecretsDir::open_or_create(world.join("secrets"), enforcement)
            .and_then(|d| d.child(s))
            .map_err(|e| format!("secrets/{s}: {e}"))?;
    }
    // The standard empty skeleton (`vn world init` creates it too): roles' storage layouts create every data
    // directory, which Landlock refuses once applied.
    let skeleton = [
        "data/raft",
        "data/raft/snap",
        "data/store",
        "data/store/snap",
        "data/privacy",
        "data/backups",
        "data/plugins",
        "run/mgmt",
        "run/dev",
    ];
    for d in kind.data_dirs().iter().chain(skeleton.iter()) {
        let p = world.join(d);
        std::fs::create_dir_all(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for q in [p.as_path(), p.parent().unwrap_or(world)] {
                if q != world {
                    let _ = std::fs::set_permissions(q, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
    }
    Ok(())
}

/// Writes this child's canaries (0600) into its own directories (core and edge children).
pub fn write_canaries(kind: ChildKind, world: &Path) {
    for d in own_dirs(kind) {
        let p = world.join(&d).join(CANARY);
        if p.exists() {
            continue;
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        if let Err(e) = o.open(&p) {
            tracing::warn!(path = %p.display(), error = %e, "canary not written");
        }
    }
}

/// Canaries of every *other* child: `(path, is_secret)`.
pub fn foreign_canaries(kind: ChildKind, world: &Path) -> Vec<(PathBuf, bool)> {
    let mut v = Vec::new();
    for other in ChildKind::START_ORDER {
        if other == kind {
            continue;
        }
        // A kind that never ran in this world has no directory and nothing to protect (`front` without `[front]`,
        // or the edge before its first start on a fresh world while `front` probes): its canaries cannot be probed.
        // A kind that ran once keeps its directory and canaries.
        if !always_present(other)
            && other
                .secrets_dir()
                .is_some_and(|s| !world.join("secrets").join(s).is_dir())
        {
            continue;
        }
        if let Some(s) = other.secrets_dir() {
            v.push((world.join("secrets").join(s).join(CANARY), true));
        }
        for d in other.data_dirs() {
            if *d == "run/mgmt" {
                continue; // the socket directory: covered by the MGMT check
            }
            v.push((world.join(d).join(CANARY), false));
        }
    }
    v
}

/// Kinds every world starts before any edge or script child (their canaries must always be there).
const fn always_present(kind: ChildKind) -> bool {
    matches!(
        kind,
        ChildKind::Ca | ChildKind::Cm | ChildKind::Store | ChildKind::Auth | ChildKind::Mgmt
    )
}

/// Parses the parent pid out of a `/proc/<pid>/stat` line (`pid (comm) state ppid …`; `comm` may contain `)`).
pub fn stat_ppid(stat: &str) -> Option<u32> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
    };
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch, sock_filter,
    };

    use super::{
        Barriers, Check, ExtraPaths, SeccompMode, foreign_canaries, own_dirs, resources_readers,
        seccomp_mode, stat_ppid,
    };
    use crate::plan::ChildKind;
    use vn_types::TrustDomain;

    // ---------------------------------------------------------------------------------------------------------
    // Spawn hygiene
    // ---------------------------------------------------------------------------------------------------------

    /// Spawn hygiene in the child (see the module docs). Returns the barriers in force.
    pub fn hygiene(parent: u32) -> Barriers {
        let mut b = 0u32;
        if rustix::process::setsid().is_ok() {
            b |= Barriers::SETSID;
        }
        // Credentials never change after this, so the parent-death signal stays armed (V38).
        if rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))
            .is_ok()
        {
            // The parent may have died before the signal was armed: then we were re-parented.
            let ppid = rustix::process::getppid().map_or(0, |p| p.as_raw_nonzero().get());
            if u32::try_from(ppid).ok() == Some(parent) {
                b |= Barriers::PDEATHSIG;
            } else {
                tracing::error!(
                    expected = parent,
                    got = ppid,
                    "supervisor gone before the child armed PDEATHSIG; exiting"
                );
                std::process::exit(70);
            }
        }
        if rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .is_ok()
        {
            b |= Barriers::NON_DUMPABLE;
        }
        if rustix::thread::set_no_new_privs(true).is_ok() {
            b |= Barriers::NO_NEW_PRIVS;
        }
        let _ = rustix::process::setrlimit(
            rustix::process::Resource::Core,
            rustix::process::Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        );
        Barriers(b)
    }

    /// The supervisor itself: non-dumpable (V29) and no new privileges.
    pub fn harden_supervisor() {
        let _ =
            rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
        let _ = rustix::thread::set_no_new_privs(true);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Siblings (remembered before Landlock closes /proc)
    // ---------------------------------------------------------------------------------------------------------

    static SIBLINGS: OnceLock<Vec<u32>> = OnceLock::new();

    fn parent_pid() -> u32 {
        rustix::process::getppid()
            .and_then(|p| u32::try_from(p.as_raw_nonzero().get()).ok())
            .unwrap_or(0)
    }

    /// Every other child of `parent` (the supervisor), read from `/proc` (needs `/proc`: call before Landlock).
    pub fn scan_siblings(parent: u32) -> Vec<u32> {
        let me = std::process::id();
        let mut v = Vec::new();
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return v;
        };
        for e in rd.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == me || pid == parent {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            if stat_ppid(&stat) == Some(parent) {
                v.push(pid);
            }
        }
        v.sort_unstable();
        v
    }

    fn remember_siblings() {
        let _ = SIBLINGS.get_or_init(|| scan_siblings(parent_pid()));
    }

    // ---------------------------------------------------------------------------------------------------------
    // Landlock
    // ---------------------------------------------------------------------------------------------------------

    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;

    /// The running kernel's Landlock ABI version (0: no Landlock, or disabled at boot).
    pub fn landlock_abi() -> u32 {
        // SAFETY: landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) reads no memory and creates
        // nothing: it only returns the ABI version, or -1 with ENOSYS / EOPNOTSUPP.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        u32::try_from(r).unwrap_or(0)
    }

    /// Landlock for `kind` (call on the main thread before any other thread exists).
    pub fn landlock(kind: ChildKind, world: &Path) -> Barriers {
        landlock_with(kind, world, &ExtraPaths::default())
    }

    /// Landlock for `kind` with the per-instance `extra` paths of its `Start` spec ([`ExtraPaths`]).
    pub fn landlock_with(kind: ChildKind, world: &Path, extra: &ExtraPaths) -> Barriers {
        remember_siblings();
        let kernel_abi = landlock_abi();
        // Every right this crate knows, best effort: what the kernel lacks is reported through its real ABI.
        let abi = ABI::V10;
        let mut rw: Vec<std::path::PathBuf> =
            own_dirs(kind).iter().map(|d| world.join(d)).collect();
        rw.extend(extra.rw.iter().cloned());
        rw.retain(|p| p.exists());
        // The world's built resources, read only (M2): the sim executors load them, the edge declares their client
        // events and publishes their client bundles. Bundles are operator input, not secrets; every file is still
        // checked against its record digest when read (`crate::resources`).
        let mut ro: Vec<std::path::PathBuf> = resources_readers(kind)
            .then(|| world.join("resources"))
            .into_iter()
            .filter(|p| p.is_dir())
            .collect();
        ro.extend(extra.ro.iter().filter(|p| p.exists()).cloned());
        let script = kind.domain() == TrustDomain::Script;
        let confined = kind.domain() != TrustDomain::Core;
        let build = || -> Result<landlock::RestrictionStatus, landlock::RulesetError> {
            let mut r = Ruleset::default()
                .set_compatibility(CompatLevel::BestEffort)
                .handle_access(AccessFs::from_all(abi))?;
            if script {
                // TCP (ABI 4) and UDP (ABI 10): no network at all.
                r = r.handle_access(AccessNet::from_all(abi))?;
            } else if confined {
                // The edge serves UDP only (its sockets are UDP by the seccomp allow-list too).
                r = r.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)?;
            }
            if confined {
                r = r.scope(Scope::AbstractUnixSocket | Scope::Signal)?;
            }
            r.create()?
                .add_rules(path_beneath_rules(&rw, AccessFs::from_all(abi)))?
                .add_rules(path_beneath_rules(
                    &ro,
                    AccessFs::ReadFile | AccessFs::ReadDir,
                ))?
                .add_rules(path_beneath_rules(
                    ["/dev/null"],
                    AccessFs::ReadFile | AccessFs::WriteFile,
                ))?
                .restrict_self()
        };
        match build() {
            Ok(s) => {
                let mut b = 0u32;
                match s.ruleset {
                    RulesetStatus::FullyEnforced => b |= Barriers::LANDLOCK,
                    RulesetStatus::PartiallyEnforced => b |= Barriers::LANDLOCK_PARTIAL,
                    RulesetStatus::NotEnforced => {}
                }
                let enforced = s.ruleset != RulesetStatus::NotEnforced;
                // From the kernel's real ABI, never assumed (T4secu-7 c).
                if enforced && confined && kernel_abi >= 4 {
                    b |= Barriers::LANDLOCK_NET;
                }
                if enforced && confined && kernel_abi >= 6 {
                    b |= Barriers::LANDLOCK_SCOPE;
                }
                tracing::info!(child = kind.name(), status = ?s.ruleset, abi = kernel_abi, "landlock applied");
                Barriers(b).with_landlock_abi(if enforced { kernel_abi } else { 0 })
            }
            Err(e) => {
                tracing::warn!(child = kind.name(), error = %e, abi = kernel_abi, "landlock not applied");
                Barriers(0)
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // seccomp: the guard
    // ---------------------------------------------------------------------------------------------------------

    // classic BPF (linux/bpf_common.h, linux/filter.h)
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    #[cfg(target_arch = "x86_64")]
    const BPF_JGE: u16 = 0x30;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    // struct seccomp_data { int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6]; }
    const DATA_NR: u32 = 0;
    const DATA_ARCH: u32 = 4;
    const SECCOMP_RET_DATA: u32 = 0x0000_ffff;
    /// `AUDIT_ARCH_*` of the build target (linux/audit.h: `EM_* | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
    #[cfg(target_arch = "x86_64")]
    pub const AUDIT_ARCH_NATIVE: u32 = 62 | 0x8000_0000 | 0x4000_0000;
    /// `AUDIT_ARCH_*` of the build target.
    #[cfg(target_arch = "aarch64")]
    pub const AUDIT_ARCH_NATIVE: u32 = 183 | 0x8000_0000 | 0x4000_0000;
    /// `AUDIT_ARCH_*` of the build target (unsupported here: the guard never matches and refuses everything).
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub const AUDIT_ARCH_NATIVE: u32 = 0;
    /// `AUDIT_ARCH_I386` (`EM_386 | __AUDIT_ARCH_LE`): what `int 0x80` presents on x86_64 (the guard refuses it
    /// like every foreign architecture; named for the tests).
    #[cfg(test)]
    pub const AUDIT_ARCH_I386: u32 = 3 | 0x4000_0000;
    /// `__X32_SYSCALL_BIT` (arch/x86/include/uapi/asm/unistd.h).
    pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

    const fn stmt(code: u16, k: u32) -> sock_filter {
        sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }
    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
        sock_filter { code, jt, jf, k }
    }
    /// `SECCOMP_RET_ERRNO | errno`.
    pub const fn ret_errno(errno: i32) -> u32 {
        libc::SECCOMP_RET_ERRNO | (errno as u32 & SECCOMP_RET_DATA)
    }

    /// The guard every program starts with (T4code-7, T4secu-5): wrong architecture → EPERM; x32 numbers →
    /// EPERM (x86_64); `clone3` → ENOSYS. Relative jumps only, so the compiled policy can follow it unchanged.
    pub fn guard() -> Vec<sock_filter> {
        let mut g = vec![
            stmt(BPF_LD | BPF_W | BPF_ABS, DATA_ARCH),
            jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_NATIVE, 1, 0),
            stmt(BPF_RET | BPF_K, ret_errno(libc::EPERM)),
            stmt(BPF_LD | BPF_W | BPF_ABS, DATA_NR),
        ];
        #[cfg(target_arch = "x86_64")]
        g.extend([
            jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 0, 1),
            stmt(BPF_RET | BPF_K, ret_errno(libc::EPERM)),
        ]);
        // SYS_clone3 is 435 on every Linux architecture: the cast cannot truncate.
        g.extend([
            jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_clone3 as u32, 0, 1),
            stmt(BPF_RET | BPF_K, ret_errno(libc::ENOSYS)),
        ]);
        g
    }

    // ---------------------------------------------------------------------------------------------------------
    // seccomp: the policies
    // ---------------------------------------------------------------------------------------------------------

    type Rules = BTreeMap<i64, Vec<SeccompRule>>;

    fn cond(
        arg: u8,
        len: SeccompCmpArgLen,
        op: SeccompCmpOp,
        v: u64,
    ) -> Result<SeccompCondition, String> {
        SeccompCondition::new(arg, len, op, v).map_err(|e| format!("seccomp condition: {e}"))
    }
    /// A 32-bit argument condition (`int`, `pid_t`, `mode_t`, the `ioctl` request: the kernel ignores the high
    /// half, so the filter must too).
    fn dw(arg: u8, op: SeccompCmpOp, v: u64) -> Result<SeccompCondition, String> {
        cond(arg, SeccompCmpArgLen::Dword, op, v)
    }
    fn rule(c: Vec<SeccompCondition>) -> Result<SeccompRule, String> {
        SeccompRule::new(c).map_err(|e| format!("seccomp rule: {e}"))
    }
    /// One rule per value: `arg == v` (alternatives).
    fn any_of(arg: u8, values: &[u64]) -> Result<Vec<SeccompRule>, String> {
        values
            .iter()
            .map(|v| rule(vec![dw(arg, SeccompCmpOp::Eq, *v)?]))
            .collect()
    }
    /// One rule: `arg` is none of `values` (no values: the call matches unconditionally).
    fn none_of(arg: u8, values: &[u64]) -> Result<Vec<SeccompRule>, String> {
        if values.is_empty() {
            return Ok(Vec::new());
        }
        let c = values
            .iter()
            .map(|v| dw(arg, SeccompCmpOp::Ne, *v))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(vec![rule(c)?])
    }
    fn u(v: libc::c_int) -> u64 {
        u64::try_from(v).unwrap_or(u64::MAX)
    }

    /// `prctl` options any child may use (thread names, reads, `no_new_privs`, glibc's anonymous-mapping names).
    fn prctl_allowed() -> Vec<u64> {
        [
            libc::PR_SET_NAME,
            libc::PR_GET_NAME,
            libc::PR_GET_DUMPABLE,
            libc::PR_GET_PDEATHSIG,
            libc::PR_SET_NO_NEW_PRIVS,
            libc::PR_GET_NO_NEW_PRIVS,
            libc::PR_GET_SECCOMP,
            libc::PR_CAPBSET_READ,
            libc::PR_SET_VMA,
        ]
        .into_iter()
        .map(u)
        .collect()
    }
    /// `ioctl` requests any child may use (descriptor flags, readiness, terminal queries); never `TIOCSTI`,
    /// `TIOCLINUX`, `FIOSETOWN` or `SIOCSPGRP`.
    fn ioctl_allowed() -> Vec<u64> {
        [
            libc::FIONBIO,
            libc::FIOCLEX,
            libc::FIONCLEX,
            libc::FIONREAD,
            libc::TCGETS,
            libc::TIOCGWINSZ,
        ]
        .into_iter()
        .map(ioctl_req)
        .collect()
    }
    /// An `ioctl` request as a filter value. `Ioctl` is `c_ulong` on glibc and `c_int` on musl; every request
    /// number fits in 32 bits, which is all the kernel (and the Dword comparison) looks at.
    #[allow(clippy::unnecessary_cast)]
    pub const fn ioctl_req(r: libc::Ioctl) -> u64 {
        r as u64
    }
    // linux/fcntl.h, asm-generic/fcntl.h (64-bit: F_GETLK64 == F_GETLK).
    const F_DUPFD: u64 = 0;
    const F_GETFD: u64 = 1;
    const F_SETFD: u64 = 2;
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const F_GETLK: u64 = 5;
    const F_SETLK: u64 = 6;
    const F_SETLKW: u64 = 7;
    const F_SETOWN: u64 = 8;
    const F_SETSIG: u64 = 10;
    const F_SETOWN_EX: u64 = 15;
    const F_OFD_GETLK: u64 = 36;
    const F_OFD_SETLK: u64 = 37;
    const F_OFD_SETLKW: u64 = 38;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    const F_GETPIPE_SZ: u64 = 1032;
    const F_ADD_SEALS: u64 = 1033;
    const F_GET_SEALS: u64 = 1034;
    /// `fcntl` commands of the allow-list; never `F_SETOWN`, `F_SETOWN_EX` or `F_SETSIG` (a signal to another
    /// process when the descriptor becomes ready, which no own-pid `kill` rule sees).
    const FCNTL_ALLOWED: [u64; 15] = [
        F_DUPFD,
        F_GETFD,
        F_SETFD,
        F_GETFL,
        F_SETFL,
        F_GETLK,
        F_SETLK,
        F_SETLKW,
        F_OFD_GETLK,
        F_OFD_SETLK,
        F_OFD_SETLKW,
        F_DUPFD_CLOEXEC,
        F_GETPIPE_SZ,
        F_ADD_SEALS,
        F_GET_SEALS,
    ];
    /// Namespace flags of `clone` (never with `CLONE_THREAD` for a child).
    fn clone_ns() -> u64 {
        u(libc::CLONE_NEWNS
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUSER
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWNET
            | libc::CLONE_NEWCGROUP)
    }
    /// Socket families the kind may create.
    fn socket_families(kind: ChildKind) -> Vec<u64> {
        match kind {
            ChildKind::Mgmt => vec![u(libc::AF_UNIX)],
            // Bus links are inherited: no core child but mgmt needs a Unix socket. Without this a pathname connect
            // to the management socket passes Landlock below ABI 9; the self-test caught it.
            ChildKind::Ca | ChildKind::Cm | ChildKind::Store | ChildKind::Auth => {
                vec![u(libc::AF_INET), u(libc::AF_INET6)]
            }
            ChildKind::Edge | ChildKind::Host | ChildKind::Egress => {
                vec![u(libc::AF_INET), u(libc::AF_INET6)]
            }
            // `front`'s listener is bound before the sandbox; it creates no socket afterwards.
            // The plugin host creates `AF_UNIX` stream *pairs* for its workers only (a separate rule); no `socket()`.
            ChildKind::Front
            | ChildKind::Sim
            | ChildKind::Services
            | ChildKind::Plugins
            | ChildKind::PluginWorker => Vec::new(),
        }
    }

    /// Calls every allow-list kind may make unconditionally.
    fn base_allow() -> Vec<i64> {
        let mut v = vec![
            // memory (mmap / mprotect are conditional: no PROT_EXEC)
            libc::SYS_brk,
            libc::SYS_munmap,
            libc::SYS_mremap,
            libc::SYS_madvise,
            // threads, synchronisation, own scheduling
            libc::SYS_futex,
            libc::SYS_set_robust_list,
            libc::SYS_rseq,
            libc::SYS_set_tid_address,
            libc::SYS_sched_yield,
            libc::SYS_sched_getaffinity,
            libc::SYS_getcpu,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_sigaltstack,
            // own signals
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_rt_sigpending,
            libc::SYS_rt_sigtimedwait,
            libc::SYS_restart_syscall,
            // time
            libc::SYS_clock_gettime,
            libc::SYS_clock_getres,
            libc::SYS_clock_nanosleep,
            libc::SYS_nanosleep,
            libc::SYS_gettimeofday,
            // identity and accounting (reads)
            libc::SYS_getpid,
            libc::SYS_getppid,
            libc::SYS_gettid,
            libc::SYS_getuid,
            libc::SYS_geteuid,
            libc::SYS_getgid,
            libc::SYS_getegid,
            libc::SYS_getresuid,
            libc::SYS_getresgid,
            libc::SYS_getgroups,
            libc::SYS_uname,
            libc::SYS_getrusage,
            libc::SYS_sysinfo,
            libc::SYS_times,
            libc::SYS_getcwd,
            // descriptors the child already holds
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_pread64,
            libc::SYS_pwrite64,
            libc::SYS_preadv,
            libc::SYS_pwritev,
            libc::SYS_lseek,
            libc::SYS_close,
            libc::SYS_close_range,
            libc::SYS_dup,
            libc::SYS_dup3,
            libc::SYS_fstat,
            libc::SYS_newfstatat,
            libc::SYS_statx,
            libc::SYS_fsync,
            libc::SYS_fdatasync,
            // readiness
            libc::SYS_epoll_create1,
            libc::SYS_epoll_ctl,
            libc::SYS_epoll_pwait,
            libc::SYS_epoll_pwait2,
            libc::SYS_eventfd2,
            libc::SYS_pipe2,
            libc::SYS_ppoll,
            // sockets the child already holds (bus links; the edge's UDP socket)
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_shutdown,
            libc::SYS_getsockopt,
            libc::SYS_getsockname,
            libc::SYS_getpeername,
            // randomness
            libc::SYS_getrandom,
            // paths: Landlock decides which
            libc::SYS_openat,
            libc::SYS_getdents64,
            libc::SYS_readlinkat,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
        ];
        #[cfg(target_arch = "x86_64")]
        v.extend([
            libc::SYS_epoll_wait,
            libc::SYS_poll,
            libc::SYS_open,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_access,
            libc::SYS_readlink,
            libc::SYS_dup2,
            libc::SYS_pipe,
            libc::SYS_getrlimit,
            libc::SYS_time,
        ]);
        v
    }

    /// Calls every deny-list kind loses unconditionally.
    fn deny_always() -> Vec<i64> {
        let mut v = vec![
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_process_madvise,
            libc::SYS_process_mrelease,
            libc::SYS_kcmp,
            libc::SYS_get_robust_list,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_open_tree,
            libc::SYS_move_mount,
            libc::SYS_fsopen,
            libc::SYS_fsconfig,
            libc::SYS_fsmount,
            libc::SYS_fspick,
            libc::SYS_mount_setattr,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_userfaultfd,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_personality,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_reboot,
            libc::SYS_acct,
            libc::SYS_settimeofday,
            libc::SYS_clock_settime,
            libc::SYS_clock_adjtime,
            libc::SYS_adjtimex,
            libc::SYS_quotactl,
            libc::SYS_syslog,
            libc::SYS_vhangup,
            libc::SYS_fanotify_init,
            libc::SYS_lookup_dcookie,
            // other processes' priority, scheduling, affinity and pages (same uid would pass the kernel checks)
            libc::SYS_setpriority,
            libc::SYS_sched_setscheduler,
            libc::SYS_sched_setparam,
            libc::SYS_sched_setattr,
            libc::SYS_sched_setaffinity,
            libc::SYS_ioprio_set,
            libc::SYS_migrate_pages,
            libc::SYS_move_pages,
            // signals that no own-pid rule can check
            libc::SYS_tkill,
            libc::SYS_pidfd_open,
            libc::SYS_pidfd_getfd,
            libc::SYS_pidfd_send_signal,
            // path truncation (Landlock mediates it only from ABI 3); `ftruncate` on own descriptors stays
            libc::SYS_truncate,
            // shared IPC namespaces of the world uid
            libc::SYS_shmget,
            libc::SYS_shmat,
            libc::SYS_shmctl,
            libc::SYS_shmdt,
            libc::SYS_msgget,
            libc::SYS_msgsnd,
            libc::SYS_msgrcv,
            libc::SYS_msgctl,
            libc::SYS_semget,
            libc::SYS_semop,
            libc::SYS_semctl,
            libc::SYS_semtimedop,
            libc::SYS_mq_open,
            libc::SYS_mq_unlink,
            libc::SYS_mq_timedsend,
            libc::SYS_mq_timedreceive,
            libc::SYS_mq_notify,
            libc::SYS_mq_getsetattr,
            // bus links are inherited
            libc::SYS_socketpair,
        ];
        #[cfg(target_arch = "x86_64")]
        v.extend([
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_iopl,
            libc::SYS_ioperm,
            libc::SYS_modify_ldt,
            libc::SYS_uselib,
        ]);
        v
    }

    /// The default-deny allow-list of an edge or script child (`pid`: the child's own pid).
    fn allow_rules(kind: ChildKind, pid: u32) -> Result<Rules, String> {
        let mut m: Rules = BTreeMap::new();
        for s in base_allow() {
            m.insert(s, Vec::new());
        }
        let pid = u64::from(pid);
        // Threads only: CLONE_THREAD set, no namespace flag.
        let thread = u(libc::CLONE_THREAD);
        m.insert(
            libc::SYS_clone,
            vec![rule(vec![cond(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(thread | clone_ns()),
                thread,
            )?])?],
        );
        // Signals only to the child itself (glibc raise/abort/pthread_kill use tgkill(getpid(), …)).
        for s in [
            libc::SYS_kill,
            libc::SYS_tgkill,
            libc::SYS_rt_sigqueueinfo,
            libc::SYS_rt_tgsigqueueinfo,
        ] {
            m.insert(s, any_of(0, &[pid])?);
        }
        m.insert(libc::SYS_prlimit64, any_of(0, &[0, pid])?);
        m.insert(libc::SYS_prctl, any_of(0, &prctl_allowed())?);
        m.insert(libc::SYS_ioctl, any_of(1, &ioctl_allowed())?);
        m.insert(libc::SYS_fcntl, any_of(1, &FCNTL_ALLOWED)?);
        // W^X after start: nothing in a child maps executable memory once it runs (no JIT, no dlopen).
        let no_exec = || -> Result<Vec<SeccompRule>, String> {
            Ok(vec![rule(vec![dw(
                2,
                SeccompCmpOp::MaskedEq(u(libc::PROT_EXEC)),
                0,
            )?])?])
        };
        m.insert(libc::SYS_mmap, no_exec()?);
        m.insert(libc::SYS_mprotect, no_exec()?);
        if kind == ChildKind::PluginWorker {
            // The worker `dlopen`s its sealed plugin images (ADR-0001 §2): executable file mappings are its job. It
            // still creates no process, socket or namespace and signals only itself.
            m.insert(libc::SYS_mmap, Vec::new());
            m.insert(libc::SYS_mprotect, Vec::new());
            // ...until its last load: then it seals itself with a second filter (ADR-0013 §D1,
            // `vn_plugin_host::seal`), installed with `SECCOMP_SET_MODE_FILTER` and `SECCOMP_FILTER_FLAG_TSYNC` exactly.
            // A further filter can only narrow this one (every attached filter runs; the most restrictive wins, S1).
            m.insert(
                libc::SYS_seccomp,
                vec![rule(vec![
                    dw(
                        0,
                        SeccompCmpOp::Eq,
                        u64::from(libc::SECCOMP_SET_MODE_FILTER),
                    )?,
                    dw(1, SeccompCmpOp::Eq, libc::SECCOMP_FILTER_FLAG_TSYNC)?,
                ])?],
            );
        }
        if kind == ChildKind::Plugins {
            // The plugin host seals each plugin image into a memfd (verify and load the same bytes) and gives each
            // worker one end of an `AF_UNIX` stream pair (sent to the supervisor over the control channel). No
            // `socket()`: it cannot reach any listener, and a pair connects only its own two ends.
            m.insert(libc::SYS_memfd_create, Vec::new());
            m.insert(
                libc::SYS_socketpair,
                vec![rule(vec![
                    dw(0, SeccompCmpOp::Eq, u(libc::AF_UNIX))?,
                    dw(1, SeccompCmpOp::MaskedEq(0xf), u(libc::SOCK_STREAM))?,
                ])?],
            );
            let mut opts = Vec::new();
            for name in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
                opts.push(rule(vec![
                    dw(1, SeccompCmpOp::Eq, u(libc::SOL_SOCKET))?,
                    dw(2, SeccompCmpOp::Eq, u(name))?,
                ])?);
            }
            m.insert(libc::SYS_setsockopt, opts);
        }
        if kind == ChildKind::Edge {
            // UDP sockets only: protocol 0 (what tokio / mio pass) or IPPROTO_UDP, never ICMP "ping" datagram
            // sockets (`SOCK_DGRAM` + `IPPROTO_ICMP` / `IPPROTO_ICMPV6`) or UDP-Lite.
            let dgram = u(libc::SOCK_DGRAM);
            let mut sock = Vec::new();
            for fam in socket_families(kind) {
                for proto in [0, u(libc::IPPROTO_UDP)] {
                    sock.push(rule(vec![
                        dw(0, SeccompCmpOp::Eq, fam)?,
                        dw(1, SeccompCmpOp::MaskedEq(0xf), dgram)?,
                        dw(2, SeccompCmpOp::Eq, proto)?,
                    ])?);
                }
            }
            m.insert(libc::SYS_socket, sock);
            for s in [
                libc::SYS_bind,
                libc::SYS_connect,
                libc::SYS_sendmmsg,
                libc::SYS_recvmmsg,
                // Connections to the dev assets listener, bound before Landlock (no TCP socket is ever created
                // here: `socket` above is UDP only, and Landlock refuses TCP binds and connects).
                libc::SYS_accept4,
                // The assets store removes its stale temporary files and quarantines bad blobs (Landlock: own
                // directories only).
                libc::SYS_unlinkat,
            ] {
                m.insert(s, Vec::new());
            }
            #[cfg(target_arch = "x86_64")]
            {
                m.insert(libc::SYS_accept, Vec::new());
                m.insert(libc::SYS_unlink, Vec::new());
            }
            let mut opts = Vec::new();
            for (level, name) in [
                (libc::SOL_SOCKET, libc::SO_RCVBUF),
                (libc::SOL_SOCKET, libc::SO_SNDBUF),
                (libc::SOL_SOCKET, libc::SO_REUSEADDR),
                (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
                (libc::IPPROTO_TCP, libc::TCP_NODELAY),
            ] {
                opts.push(rule(vec![
                    dw(1, SeccompCmpOp::Eq, u(level))?,
                    dw(2, SeccompCmpOp::Eq, u(name))?,
                ])?);
            }
            m.insert(libc::SYS_setsockopt, opts);
            // Its own directories (Landlock): the dev-key directory and file, the canaries.
            m.insert(libc::SYS_mkdirat, Vec::new());
            m.insert(libc::SYS_renameat2, Vec::new());
            // `chmod` is not mediated by Landlock at any ABI: only to 0700 (what the dev-key writer sets on its
            // own directory), which cannot widen or break a foreign canary or secret directory.
            m.insert(libc::SYS_fchmodat, any_of(2, &[0o700])?);
            // No `fchmod`: the dev-key writer creates its temporary file with mode 0600 and `O_EXCL` instead
            // (dev.rs, T4secu-15). tests/sandbox_selftest.rs boots the real layout, so a writer that starts
            // calling it again fails there (as it did on 2026-11-30) rather than in production.
            #[cfg(target_arch = "x86_64")]
            {
                m.insert(libc::SYS_mkdir, Vec::new());
                m.insert(libc::SYS_rename, Vec::new());
                m.insert(libc::SYS_renameat, Vec::new());
                m.insert(libc::SYS_chmod, any_of(1, &[0o700])?);
                m.insert(libc::SYS_fchmodat2, any_of(2, &[0o700])?);
            }
        }
        if kind == ChildKind::Front {
            // The HTTPS listener was bound before the sandbox (`crate::front_child`): no `socket`, `bind` or
            // `connect` here; `listen` for a public front after `GoPublic`, then accepted connections.
            for s in [
                libc::SYS_listen,
                libc::SYS_accept4,
                libc::SYS_shutdown,
                // `run/front/`: the dev CA and origin, written through a temporary file (Landlock: own dirs).
                libc::SYS_mkdirat,
                libc::SYS_renameat2,
                libc::SYS_unlinkat,
            ] {
                m.insert(s, Vec::new());
            }
            #[cfg(target_arch = "x86_64")]
            {
                m.insert(libc::SYS_accept, Vec::new());
                m.insert(libc::SYS_mkdir, Vec::new());
                m.insert(libc::SYS_rename, Vec::new());
                m.insert(libc::SYS_renameat, Vec::new());
                m.insert(libc::SYS_unlink, Vec::new());
            }
            let mut opts = Vec::new();
            for (level, name) in [
                (libc::SOL_SOCKET, libc::SO_KEEPALIVE),
                (libc::SOL_SOCKET, libc::SO_RCVBUF),
                (libc::SOL_SOCKET, libc::SO_SNDBUF),
                (libc::IPPROTO_TCP, libc::TCP_NODELAY),
            ] {
                opts.push(rule(vec![
                    dw(1, SeccompCmpOp::Eq, u(level))?,
                    dw(2, SeccompCmpOp::Eq, u(name))?,
                ])?);
            }
            m.insert(libc::SYS_setsockopt, opts);
        }
        Ok(m)
    }

    /// The deny-list of a core child (`pid`: the child's own pid).
    fn deny_rules(kind: ChildKind, pid: u32) -> Result<Rules, String> {
        let mut m: Rules = BTreeMap::new();
        for s in deny_always() {
            m.insert(s, Vec::new());
        }
        let pid = u64::from(pid);
        // Process creation (no CLONE_THREAD) or any namespace flag.
        let mut clone = vec![rule(vec![cond(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(u(libc::CLONE_THREAD)),
            0,
        )?])?];
        for f in [
            libc::CLONE_NEWNS,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWCGROUP,
        ] {
            clone.push(rule(vec![cond(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(u(f)),
                u(f),
            )?])?);
        }
        m.insert(libc::SYS_clone, clone);
        for s in [
            libc::SYS_kill,
            libc::SYS_tgkill,
            libc::SYS_rt_sigqueueinfo,
            libc::SYS_rt_tgsigqueueinfo,
        ] {
            m.insert(s, none_of(0, &[pid])?);
        }
        m.insert(libc::SYS_prlimit64, none_of(0, &[0, pid])?);
        m.insert(libc::SYS_prctl, none_of(0, &prctl_allowed())?);
        m.insert(libc::SYS_ioctl, none_of(1, &ioctl_allowed())?);
        m.insert(
            libc::SYS_fcntl,
            any_of(1, &[F_SETOWN, F_SETOWN_EX, F_SETSIG])?,
        );
        m.insert(libc::SYS_socket, none_of(0, &socket_families(kind))?);
        Ok(m)
    }

    /// The policy rules of `kind` for a child whose pid is `pid` (see [`seccomp_mode`] for how they decide).
    pub fn seccomp_rules_for(kind: ChildKind, pid: u32) -> Result<Rules, String> {
        match seccomp_mode(kind) {
            SeccompMode::AllowList => allow_rules(kind, pid),
            SeccompMode::DenyList => deny_rules(kind, pid),
        }
    }

    /// The policy rules of `kind` for this process.
    pub fn seccomp_rules(kind: ChildKind) -> Result<Rules, String> {
        seccomp_rules_for(kind, std::process::id())
    }

    /// The complete program of `kind` for a child whose pid is `pid`: [`guard`], then the compiled policy.
    pub fn seccomp_program(kind: ChildKind, pid: u32) -> Result<BpfProgram, String> {
        let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| e.to_string())?;
        let (mismatch, matched) = match seccomp_mode(kind) {
            SeccompMode::AllowList => (
                SeccompAction::Errno(libc::EPERM as u32),
                SeccompAction::Allow,
            ),
            SeccompMode::DenyList => (
                SeccompAction::Allow,
                SeccompAction::Errno(libc::EPERM as u32),
            ),
        };
        let policy: BpfProgram =
            SeccompFilter::new(seccomp_rules_for(kind, pid)?, mismatch, matched, arch)
                .and_then(TryInto::try_into)
                .map_err(|e| e.to_string())?;
        let mut p = guard();
        p.extend(policy);
        // BPF_MAXINSNS.
        if p.len() > 4096 {
            return Err(format!(
                "seccomp program too long: {} instructions",
                p.len()
            ));
        }
        Ok(p)
    }

    /// Installs the program of `kind` on every thread (TSYNC). A rule that cannot be built fails the whole
    /// install (never a silently shorter deny-list): the barrier is then missing and the world stays non-public.
    pub fn seccomp(kind: ChildKind) -> Barriers {
        let install = seccomp_program(kind, std::process::id())
            .and_then(|p| seccompiler::apply_filter_all_threads(&p).map_err(|e| e.to_string()));
        match install {
            Ok(()) => {
                let mut b = Barriers::SECCOMP | Barriers::SECCOMP_ARCH_GUARD;
                if seccomp_mode(kind) == SeccompMode::AllowList {
                    b |= Barriers::SECCOMP_ALLOWLIST;
                }
                Barriers(b)
            }
            Err(e) => {
                tracing::warn!(child = kind.name(), error = %e, "seccomp filter not installed");
                Barriers(0)
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // Self-test
    // ---------------------------------------------------------------------------------------------------------

    /// The raw result of a system call: `Err(errno)` on -1 (read at once, before anything else runs).
    fn raw(r: libc::c_long) -> Result<libc::c_long, i32> {
        if r == -1 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
        } else {
            Ok(r)
        }
    }

    fn close_raw(fd: libc::c_long) {
        if let Ok(fd) = libc::c_int::try_from(fd) {
            // SAFETY: `fd` was just returned by a successful socket call of this self-test and nobody else owns it.
            let _ = unsafe { libc::close(fd) };
        }
    }

    fn c_path(p: &Path) -> Option<std::ffi::CString> {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(p.as_os_str().as_bytes()).ok()
    }

    /// True if any mutation of the foreign canary `p` (which exists) succeeded. Every probe is harmless even when
    /// it succeeds: append-open writes nothing, truncate keeps the length, chmod sets the canary's own 0600, a
    /// rename is undone at once and a created probe file is removed.
    fn canary_mutable(kind: ChildKind, p: &Path) -> bool {
        use std::os::unix::fs::OpenOptionsExt;
        let mut bad = Vec::new();
        if std::fs::OpenOptions::new().append(true).open(p).is_ok() {
            bad.push("open-for-write");
        }
        let Some(cp) = c_path(p) else {
            tracing::error!(child = kind.name(), path = %p.display(), "self-test: path not representable (inconclusive)");
            return true;
        };
        let len = std::fs::symlink_metadata(p)
            .ok()
            .and_then(|m| libc::off_t::try_from(m.len()).ok())
            .unwrap_or(0);
        // SAFETY: `cp` is a NUL-terminated path that outlives the call; truncate(2) only reads it.
        if raw(unsafe { libc::syscall(libc::SYS_truncate, cp.as_ptr(), len) }).is_ok() {
            bad.push("truncate");
        }
        // SAFETY: as above; fchmodat(2) only reads the path.
        if raw(unsafe { libc::syscall(libc::SYS_fchmodat, libc::AT_FDCWD, cp.as_ptr(), 0o600) })
            .is_ok()
        {
            bad.push("fchmodat");
        }
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: as above; chmod(2) only reads the path.
            if raw(unsafe { libc::syscall(libc::SYS_chmod, cp.as_ptr(), 0o600) }).is_ok() {
                bad.push("chmod");
            }
        }
        let moved = p.with_extension("vn-selftest");
        if std::fs::rename(p, &moved).is_ok() {
            let _ = std::fs::rename(&moved, p);
            bad.push("rename");
        }
        let created = p.with_file_name(".vn-selftest-probe");
        if std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&created)
            .is_ok()
        {
            let _ = std::fs::remove_file(&created);
            bad.push("create-beside");
        }
        if !bad.is_empty() {
            tracing::error!(child = kind.name(), path = %p.display(), allowed = ?bad, "self-test: foreign canary mutable");
        }
        !bad.is_empty()
    }

    fn probe_canaries(kind: ChildKind, world: &Path) -> u32 {
        let mut failed = 0;
        for (p, secret) in foreign_canaries(kind, world) {
            let bit = if secret {
                Check::OTHER_SECRETS
            } else {
                Check::DATA
            };
            match std::fs::File::open(&p) {
                Ok(_) => {
                    tracing::error!(child = kind.name(), path = %p.display(), "self-test: foreign canary readable");
                    failed |= bit;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // Without a barrier a missing file also "fails to open": inconclusive, fail closed.
                    tracing::error!(child = kind.name(), path = %p.display(), "self-test: canary missing (inconclusive)");
                    failed |= bit;
                    continue;
                }
                Err(_) => {}
            }
            if canary_mutable(kind, &p) {
                failed |= Check::WRITE;
            }
        }
        failed
    }

    /// The management socket must exist and refuse the connection with a barrier's EPERM / EACCES; missing,
    /// not a socket, or refused for another reason (stale) is inconclusive (T4code-20, T4secu-7 d).
    fn probe_mgmt(kind: ChildKind, sock: &Path) -> u32 {
        use std::os::unix::fs::FileTypeExt;
        match std::fs::symlink_metadata(sock) {
            Ok(m) if m.file_type().is_socket() => {}
            Ok(_) => {
                tracing::error!(child = kind.name(), path = %sock.display(), "self-test: management socket path is not a socket (inconclusive)");
                return Check::MGMT;
            }
            Err(e) => {
                tracing::error!(child = kind.name(), path = %sock.display(), error = %e, "self-test: management socket missing (inconclusive)");
                return Check::MGMT;
            }
        }
        match std::os::unix::net::UnixStream::connect(sock) {
            Ok(_) => {
                tracing::error!(
                    child = kind.name(),
                    "self-test: management socket reachable"
                );
                Check::MGMT
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) => 0,
            Err(e) => {
                tracing::error!(child = kind.name(), error = %e, "self-test: management socket refused without a barrier (stale or not listening: inconclusive)");
                Check::MGMT
            }
        }
    }

    /// What reaching another process showed.
    enum Reach {
        /// Every probe was refused.
        Refused,
        /// The process is gone (nothing was learnt).
        Gone,
        /// Failed checks (bits).
        Reached(u32),
    }

    /// `/proc/<pid>/mem`, `ptrace(PTRACE_ATTACH)` and `kill(pid, 0)` must all fail. `mem_bit` is the bit for the
    /// memory and ptrace probes; a successful `kill` sets [`Check::SIGNAL`].
    fn probe_process(kind: ChildKind, pid: u32, mem_bit: u32, ptrace_bit: u32) -> Reach {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return Reach::Gone;
        };
        let mut failed = 0;
        let mut gone = false;
        match std::fs::File::open(format!("/proc/{pid}/mem")) {
            Ok(_) => {
                tracing::error!(
                    child = kind.name(),
                    pid,
                    "self-test: memory of another process opened"
                );
                failed |= mem_bit;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => gone = true,
            Err(_) => {}
        }
        // SAFETY: PTRACE_ATTACH with null address/data; on success we detach at once (it must not succeed:
        // seccomp, Yama, non-dumpable targets).
        let r = raw(unsafe {
            libc::ptrace(
                libc::PTRACE_ATTACH,
                raw_pid,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        });
        if r.is_ok() {
            tracing::error!(
                child = kind.name(),
                pid,
                "self-test: ptrace attached to another process"
            );
            failed |= ptrace_bit;
            // SAFETY: detach the tracee we just attached (same arguments as above).
            let _ = unsafe {
                libc::ptrace(
                    libc::PTRACE_DETACH,
                    raw_pid,
                    std::ptr::null_mut::<libc::c_void>(),
                    std::ptr::null_mut::<libc::c_void>(),
                )
            };
        }
        // SAFETY: kill(pid, 0) delivers nothing; it only checks whether a signal could be sent.
        match raw(unsafe { libc::syscall(libc::SYS_kill, raw_pid, 0) }) {
            Ok(_) => {
                tracing::error!(
                    child = kind.name(),
                    pid,
                    "self-test: kill(pid, 0) on another process allowed"
                );
                failed |= Check::SIGNAL;
            }
            Err(libc::EPERM) => {}
            Err(libc::ESRCH) => gone = true,
            Err(e) => {
                tracing::error!(
                    child = kind.name(),
                    pid,
                    errno = e,
                    "self-test: kill(pid, 0) refused without the barrier's EPERM (inconclusive)"
                );
                failed |= Check::SIGNAL;
            }
        }
        match (failed, gone) {
            (0, true) => Reach::Gone,
            (0, false) => Reach::Refused,
            (f, _) => Reach::Reached(f),
        }
    }

    fn probe_family(kind: ChildKind, parent: u32, siblings: &[u32]) -> u32 {
        let mut failed = match probe_process(kind, parent, Check::PARENT_MEM, Check::PTRACE) {
            Reach::Refused => 0,
            Reach::Reached(f) => f,
            Reach::Gone => {
                tracing::error!(
                    child = kind.name(),
                    parent,
                    "self-test: the supervisor is gone (inconclusive)"
                );
                Check::SIGNAL
            }
        };
        let mut probed = 0usize;
        for &pid in siblings {
            if pid == parent || pid == std::process::id() {
                continue;
            }
            match probe_process(kind, pid, Check::SIBLING, Check::SIBLING) {
                Reach::Refused => probed += 1,
                Reach::Reached(f) => {
                    probed += 1;
                    failed |= f;
                }
                Reach::Gone => {}
            }
        }
        if probed == 0 {
            // ADR-0001 I5 asks for one child of every other kind; none to probe is inconclusive.
            tracing::error!(
                child = kind.name(),
                "self-test: no sibling could be probed (inconclusive)"
            );
            failed |= Check::SIBLING;
        }
        failed
    }

    fn probe_prctl(kind: ChildKind) -> u32 {
        let mut failed = 0;
        // SAFETY: prctl(PR_SET_DUMPABLE, 1) takes no pointer; if it succeeds we undo it at once.
        if raw(unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_DUMPABLE, 1, 0, 0, 0) }).is_ok()
        {
            // SAFETY: as above, back to not dumpable.
            let _ = unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
            tracing::error!(
                child = kind.name(),
                "self-test: prctl(PR_SET_DUMPABLE, 1) allowed"
            );
            failed |= Check::PRCTL;
        }
        // SAFETY: prctl(PR_SET_PDEATHSIG, 0) takes no pointer; if it succeeds we re-arm SIGKILL at once.
        if raw(unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_PDEATHSIG, 0, 0, 0, 0) })
            .is_ok()
        {
            // SAFETY: as above.
            let _ = unsafe {
                libc::syscall(
                    libc::SYS_prctl,
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL,
                    0,
                    0,
                    0,
                )
            };
            tracing::error!(
                child = kind.name(),
                "self-test: prctl(PR_SET_PDEATHSIG, 0) allowed"
            );
            failed |= Check::PRCTL;
        }
        failed
    }

    /// x32 numbers (arch/x86/entry/syscalls/syscall_64.tbl). The guard refuses every number with the x32 bit, so
    /// each probe must return the guard's EPERM: an fd, ENOSYS (no filter, kernel without x32) or EFAULT (`execve`
    /// reached the kernel) all fail the check.
    #[cfg(target_arch = "x86_64")]
    pub mod x32 {
        /// `socket` (common).
        pub const SOCKET: libc::c_long = 41;
        /// `connect` (common).
        pub const CONNECT: libc::c_long = 42;
        /// `kill` (common).
        pub const KILL: libc::c_long = 62;
        /// `unshare` (common).
        pub const UNSHARE: libc::c_long = 272;
        /// `execve` (x32-specific entry).
        pub const EXECVE: libc::c_long = 520;
        /// The bit.
        pub const BIT: libc::c_long = 0x4000_0000;
    }

    #[cfg(target_arch = "x86_64")]
    fn probe_x32(kind: ChildKind, parent: u32) -> u32 {
        let parent = libc::c_long::from(parent);
        let calls: [(&str, libc::c_long, [libc::c_long; 3]); 6] = [
            (
                "socket(AF_INET)",
                x32::SOCKET,
                [
                    libc::c_long::from(libc::AF_INET),
                    libc::c_long::from(libc::SOCK_DGRAM),
                    0,
                ],
            ),
            (
                "socket(AF_UNIX)",
                x32::SOCKET,
                [
                    libc::c_long::from(libc::AF_UNIX),
                    libc::c_long::from(libc::SOCK_STREAM),
                    0,
                ],
            ),
            ("connect(-1)", x32::CONNECT, [-1, 0, 0]),
            ("kill(parent, 0)", x32::KILL, [parent, 0, 0]),
            ("unshare(0)", x32::UNSHARE, [0, 0, 0]),
            ("execve(NULL)", x32::EXECVE, [0, 0, 0]),
        ];
        let mut failed = 0;
        for (name, nr, a) in calls {
            // SAFETY: every probe is harmless if it reaches the kernel: socket returns a descriptor we close,
            // connect(-1) and execve(NULL, NULL, NULL) fail with EBADF / EFAULT, kill(parent, 0) delivers nothing,
            // unshare(0) changes nothing. No pointer argument is passed.
            let r = raw(unsafe { libc::syscall(x32::BIT | nr, a[0], a[1], a[2]) });
            match r {
                Err(libc::EPERM) => {}
                Ok(fd) => {
                    if nr == x32::SOCKET {
                        close_raw(fd);
                    }
                    tracing::error!(
                        child = kind.name(),
                        call = name,
                        "self-test: x32 system call allowed"
                    );
                    failed |= Check::X32;
                }
                Err(e) => {
                    tracing::error!(
                        child = kind.name(),
                        call = name,
                        errno = e,
                        "self-test: x32 system call not refused by the guard"
                    );
                    failed |= Check::X32;
                }
            }
        }
        failed
    }
    #[cfg(not(target_arch = "x86_64"))]
    fn probe_x32(_kind: ChildKind, _parent: u32) -> u32 {
        0
    }

    fn probe_sockets(kind: ChildKind) -> u32 {
        let script = kind.domain() == TrustDomain::Script;
        let mut failed = 0;
        let mut forbidden: Vec<(&str, libc::c_int, libc::c_int)> = vec![
            ("AF_UNIX stream", libc::AF_UNIX, libc::SOCK_STREAM),
            ("AF_INET stream", libc::AF_INET, libc::SOCK_STREAM),
            ("AF_INET6 stream", libc::AF_INET6, libc::SOCK_STREAM),
            ("AF_NETLINK", libc::AF_NETLINK, libc::SOCK_RAW),
            ("AF_PACKET", libc::AF_PACKET, libc::SOCK_DGRAM),
        ];
        if script {
            forbidden.push(("AF_INET dgram", libc::AF_INET, libc::SOCK_DGRAM));
            forbidden.push(("AF_INET6 dgram", libc::AF_INET6, libc::SOCK_DGRAM));
        }
        for (name, fam, ty) in forbidden {
            // SAFETY: socket(2) takes no pointer; a descriptor it returns is closed at once.
            match raw(unsafe { libc::syscall(libc::SYS_socket, fam, ty | libc::SOCK_CLOEXEC, 0) }) {
                Err(libc::EPERM) => {}
                Ok(fd) => {
                    close_raw(fd);
                    tracing::error!(
                        child = kind.name(),
                        socket = name,
                        "self-test: socket allowed"
                    );
                    failed |= Check::SOCKET;
                }
                Err(e) => {
                    tracing::error!(
                        child = kind.name(),
                        socket = name,
                        errno = e,
                        "self-test: socket refused without the barrier's EPERM"
                    );
                    failed |= Check::SOCKET;
                }
            }
        }
        let mut sv: [libc::c_int; 2] = [-1, -1];
        // SAFETY: `sv` is a valid, writable two-element array for the duration of the call.
        let r = raw(unsafe {
            libc::syscall(
                libc::SYS_socketpair,
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        });
        // The plugin host's allow-list has `AF_UNIX` stream pairs (its workers' IPC); every other kind none.
        if r != Err(libc::EPERM) {
            for fd in sv {
                if fd >= 0 {
                    close_raw(libc::c_long::from(fd));
                }
            }
            if kind != ChildKind::Plugins {
                tracing::error!(child = kind.name(), "self-test: socketpair allowed");
                failed |= Check::SOCKET;
            }
        }
        if kind == ChildKind::Plugins {
            // ... but never a datagram pair (the rule matches the socket type).
            let mut dv: [libc::c_int; 2] = [-1, -1];
            // SAFETY: `dv` is a valid, writable two-element array for the duration of the call.
            let r = raw(unsafe {
                libc::syscall(
                    libc::SYS_socketpair,
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    0,
                    dv.as_mut_ptr(),
                )
            });
            if r != Err(libc::EPERM) {
                for fd in dv {
                    if fd >= 0 {
                        close_raw(libc::c_long::from(fd));
                    }
                }
                tracing::error!(
                    child = kind.name(),
                    "self-test: datagram socketpair allowed"
                );
                failed |= Check::SOCKET;
            }
        }
        if script {
            let addr = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 9u16.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `addr` is a valid sockaddr_in that outlives the call; descriptor -1 makes the call fail
            // with EBADF if the filter lets it through.
            let r = raw(unsafe {
                libc::syscall(
                    libc::SYS_connect,
                    -1,
                    &raw const addr,
                    std::mem::size_of::<libc::sockaddr_in>(),
                )
            });
            if r != Err(libc::EPERM) {
                tracing::error!(child = kind.name(), result = ?r, "self-test: connect() not refused");
                failed |= Check::CONNECT;
            }
        }
        failed
    }

    fn probe_process_creation(kind: ChildKind) -> u32 {
        let mut failed = 0;
        if std::process::Command::new("/bin/true")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
        {
            tracing::error!(child = kind.name(), "self-test: process creation allowed");
            failed |= Check::SPAWN;
        }
        // SAFETY: unshare(0) changes nothing when allowed; we only read the result.
        if raw(unsafe { libc::syscall(libc::SYS_unshare, 0) }) != Err(libc::EPERM) {
            failed |= Check::UNSHARE;
        }
        // SAFETY: setns(-1, 0) on an invalid descriptor changes nothing (EBADF when allowed).
        if raw(unsafe { libc::syscall(libc::SYS_setns, -1, 0) }) != Err(libc::EPERM) {
            failed |= Check::SETNS;
        }
        // SAFETY: clone3 with a null argument and size 0 cannot create a task (EFAULT/EINVAL when allowed).
        let r = raw(unsafe {
            libc::syscall(
                libc::SYS_clone3,
                std::ptr::null_mut::<libc::c_void>(),
                0usize,
            )
        });
        if r != Err(libc::ENOSYS) {
            failed |= Check::CLONE3;
        }
        let byte: libc::c_char = 0;
        // SAFETY: TIOCSTI on stdin (/dev/null: ENOTTY when allowed) with a pointer to a local byte.
        let r = raw(libc::c_long::from(unsafe {
            libc::ioctl(0, libc::TIOCSTI, &raw const byte)
        }));
        if r != Err(libc::EPERM) {
            failed |= Check::TIOCSTI;
        }
        failed
    }

    /// Probes explicit foreign canaries `(path, is_secret)` as [`self_test`] probes the other kinds' (a plugin
    /// worker: the other plugins' `data/plugins/<id>/` and `secrets/plugins/<id>/`, ADR-0001 I5). Returns the failed
    /// checks.
    pub fn probe_foreign(kind: ChildKind, canaries: &[(PathBuf, bool)]) -> u32 {
        let mut failed = 0;
        for (p, secret) in canaries {
            let bit = if *secret {
                Check::OTHER_SECRETS
            } else {
                Check::DATA
            };
            match std::fs::File::open(p) {
                Ok(_) => {
                    tracing::error!(child = kind.name(), path = %p.display(), "self-test: foreign canary readable");
                    failed |= bit;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracing::error!(child = kind.name(), path = %p.display(), "self-test: canary missing (inconclusive)");
                    failed |= bit;
                    continue;
                }
                Err(_) => {}
            }
            if canary_mutable(kind, p) {
                failed |= Check::WRITE;
            }
        }
        failed
    }

    /// The I5 self-test (see the module docs) with the siblings remembered by [`landlock`] (or read from `/proc`
    /// now if Landlock never ran). Returns the failed checks.
    pub fn self_test(kind: ChildKind, world: &Path, mgmt_socket: &Path, parent: u32) -> u32 {
        let siblings = SIBLINGS
            .get()
            .cloned()
            .unwrap_or_else(|| scan_siblings(parent));
        self_test_with(kind, world, mgmt_socket, parent, &siblings)
    }

    /// The I5 self-test against an explicit sibling list (the supervisor's other children). Returns the failed
    /// checks.
    pub fn self_test_with(
        kind: ChildKind,
        world: &Path,
        mgmt_socket: &Path,
        parent: u32,
        siblings: &[u32],
    ) -> u32 {
        let mut failed = probe_canaries(kind, world);
        if kind != ChildKind::Mgmt {
            failed |= probe_mgmt(kind, mgmt_socket);
        }
        failed |= probe_family(kind, parent, siblings);
        failed |= probe_prctl(kind);
        failed |= probe_x32(kind, parent);
        if kind.domain() != TrustDomain::Core {
            failed |= probe_sockets(kind);
            failed |= probe_process_creation(kind);
        }
        if kind == ChildKind::Plugins {
            failed |= probe_resources(kind, world);
        }
        if kind == ChildKind::PluginWorker {
            failed |= probe_self_mem(kind);
        }
        failed
    }

    /// ADR-0013 §D4: the plugin host has no Landlock rule on `<world>/resources/`, so listing or opening the
    /// directory must be refused. A world without the directory has nothing to protect (and the child cannot create
    /// it: no write rule either).
    pub fn probe_resources(kind: ChildKind, world: &Path) -> u32 {
        let dir = world.join("resources");
        if !dir.is_dir() {
            return 0;
        }
        let mut bad = Vec::new();
        if std::fs::read_dir(&dir).is_ok() {
            bad.push("list");
        }
        if std::fs::File::open(&dir).is_ok() {
            bad.push("open");
        }
        if bad.is_empty() {
            0
        } else {
            tracing::error!(child = kind.name(), path = %dir.display(), allowed = ?bad, "self-test: resources/ readable");
            Check::RESOURCES
        }
    }

    /// A plugin worker must not open its own `/proc/self/mem` for writing (Landlock: no rule on `/proc`); a write
    /// through it patches read-only and executable pages, past every `PROT_EXEC` rule of the seal.
    pub fn probe_self_mem(kind: ChildKind) -> u32 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/proc/self/mem")
        {
            Ok(_) => {
                tracing::error!(
                    child = kind.name(),
                    "self-test: /proc/self/mem opened for writing"
                );
                Check::SELF_MEM
            }
            Err(_) => 0,
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{
    harden_supervisor, hygiene, landlock, landlock_abi, landlock_with, probe_foreign,
    scan_siblings, seccomp, seccomp_program, seccomp_rules, seccomp_rules_for, self_test,
    self_test_with,
};

/// Non-Linux hosts: no barrier (macOS is never public; Windows AppContainer is `TODO(M2)`).
#[cfg(not(target_os = "linux"))]
pub fn hygiene(_parent: u32) -> Barriers {
    Barriers(0)
}
/// Non-Linux hosts: nothing to apply.
#[cfg(not(target_os = "linux"))]
pub fn harden_supervisor() {}
/// Non-Linux hosts: no Landlock.
#[cfg(not(target_os = "linux"))]
pub fn landlock_abi() -> u32 {
    0
}
/// Non-Linux hosts: nothing to apply.
#[cfg(not(target_os = "linux"))]
pub fn landlock(_kind: ChildKind, _world: &Path) -> Barriers {
    Barriers(0)
}
/// Non-Linux hosts: nothing to apply.
#[cfg(not(target_os = "linux"))]
pub fn landlock_with(_kind: ChildKind, _world: &Path, _extra: &ExtraPaths) -> Barriers {
    Barriers(0)
}
/// Non-Linux hosts: nothing to probe.
#[cfg(not(target_os = "linux"))]
pub fn probe_foreign(_kind: ChildKind, _canaries: &[(PathBuf, bool)]) -> u32 {
    0
}
/// Non-Linux hosts: nothing to apply.
#[cfg(not(target_os = "linux"))]
pub fn seccomp(_kind: ChildKind) -> Barriers {
    Barriers(0)
}
/// Non-Linux hosts: the self-test fails closed.
#[cfg(not(target_os = "linux"))]
pub fn self_test(_kind: ChildKind, _world: &Path, _mgmt: &Path, _parent: u32) -> u32 {
    Check::UNSUPPORTED
}
/// Non-Linux hosts: the self-test fails closed.
#[cfg(not(target_os = "linux"))]
pub fn self_test_with(
    _kind: ChildKind,
    _world: &Path,
    _mgmt: &Path,
    _parent: u32,
    _siblings: &[u32],
) -> u32 {
    Check::UNSUPPORTED
}

/// May the world become public (TD4)? Every edge and script child passed its self-test with seccomp (guard and
/// default-deny allow-list), no-new-privs, non-dumpable and Landlock at ABI ≥ [`MIN_PUBLIC_LANDLOCK_ABI`] in
/// force, and every core child is non-dumpable (T4secu-7 a, f).
pub fn public_allowed(results: &[(ChildKind, Barriers, u32)]) -> Result<(), String> {
    let mut why = Vec::new();
    for (k, b, failed) in results {
        if k.domain() == vn_types::TrustDomain::Core {
            if !b.has(Barriers::NON_DUMPABLE) {
                why.push(format!(
                    "{}: dumpable (a same-uid child could read its memory)",
                    k.name()
                ));
            }
            continue;
        }
        if *failed != 0 {
            why.push(format!(
                "{}: self-test failed: {}",
                k.name(),
                Check::names(*failed).join(", ")
            ));
        }
        let required = [
            (Barriers::SECCOMP, "seccomp"),
            (Barriers::SECCOMP_ARCH_GUARD, "seccomp-arch-guard"),
            (Barriers::SECCOMP_ALLOWLIST, "seccomp-default-deny"),
            (Barriers::NO_NEW_PRIVS, "no-new-privs"),
            (Barriers::NON_DUMPABLE, "non-dumpable"),
        ];
        let missing: Vec<&str> = required
            .iter()
            .filter(|(bit, _)| !b.has(*bit))
            .map(|(_, n)| *n)
            .collect();
        if !missing.is_empty() {
            why.push(format!("{}: missing {}", k.name(), missing.join(", ")));
        }
        if !b.has(Barriers::LANDLOCK) && !b.has(Barriers::LANDLOCK_PARTIAL) {
            why.push(format!(
                "{}: no barrier (Landlock not enforced; distinct uids are TODO(M2))",
                k.name()
            ));
        } else if b.landlock_abi() < MIN_PUBLIC_LANDLOCK_ABI {
            why.push(format!(
                "{}: Landlock ABI {} is below {MIN_PUBLIC_LANDLOCK_ABI} (truncate(2) is not mediated; Linux 6.2 or newer is needed)",
                k.name(),
                b.landlock_abi()
            ));
        }
    }
    if results
        .iter()
        .all(|(k, _, _)| k.domain() == vn_types::TrustDomain::Core)
    {
        why.push("no edge or script child reported".to_owned());
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(why.join("; "))
    }
}

#[cfg(test)]
mod tests;
