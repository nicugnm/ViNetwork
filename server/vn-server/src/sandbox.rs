// SPDX-License-Identifier: MIT OR Apache-2.0
//! The I5 sandbox of children (ADR-0001 rev 4 §4 I5; contracts TD1, TD3, TD4) and the fail-closed self-test.
//!
//! Applied by the child itself, in this order, before it reads any untrusted input:
//!
//! 1. **Spawn hygiene** ([`hygiene`]): `setsid()`, `PR_SET_PDEATHSIG(SIGKILL)` followed by a `getppid()` check
//!    against the supervisor's pid from argv, `PR_SET_DUMPABLE 0`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE 0`. The
//!    supervisor gives every child stdin `/dev/null`, stdout/stderr pipes, an environment rebuilt from an allow-list
//!    and no secret in argv; the control socket is the only inherited descriptor.
//! 2. **Landlock** ([`apply`], main thread, before any other thread exists): a per-child ruleset from the process
//!    table ([`crate::plan`]): read-write only on the child's own `secrets/<child>/` and data directories, and
//!    `/dev/null`; script children also lose TCP bind/connect (ABI ≥ 4) and get signal and abstract-socket scoping
//!    (ABI ≥ 6). Best effort: what the kernel lacks is reported, never silently assumed.
//! 3. **seccomp-bpf** (after the runtime's threads exist, installed on every thread with TSYNC): `execve`,
//!    `ptrace`, `unshare`, `setns`, mount, `bpf`, keyctl, … are refused for every child; resource executors (script
//!    children) additionally lose `socket`, `socketpair`, `bind`, `listen`, `connect`, `accept`, `fork`, `vfork`,
//!    process-creating `clone` (only `CLONE_THREAD` passes), `io_uring_*`, `personality`, and `ioctl(TIOCSTI |
//!    TIOCLINUX)`; `clone3` returns `ENOSYS` so glibc falls back to `clone` (V35).
//!
//!    **Deviation:** the ADR asks for a generated default-deny *allow*-list per child kind; this is a deny-list of
//!    the listed calls (default allow). The generated allow-list is `TODO(M2)` (it needs the CI escape matrix).
//! 4. **Self-test** ([`self_test`]): canaries in every other child's `secrets/` and data directories must be
//!    unreadable; the management socket must be unreachable; the parent's memory must not open; script children
//!    must also fail `socket()`, process creation, `unshare`, `setns`, and get `ENOSYS` from `clone3` and a refusal
//!    from `ioctl(0, TIOCSTI)`. A missing canary is *inconclusive* and counts as a failure (fail closed).
//!
//! The world becomes public (TD4) only if every edge and script child passed and Landlock was enforced; without a
//! barrier the edge stays on loopback.

use std::path::{Path, PathBuf};

use crate::plan::ChildKind;

/// Barrier bits reported in `Ready`.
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
    /// Landlock filesystem rules enforced (fully).
    pub const LANDLOCK: u32 = 1 << 4;
    /// Landlock enforced only partially (an older ABI).
    pub const LANDLOCK_PARTIAL: u32 = 1 << 5;
    /// seccomp filter installed.
    pub const SECCOMP: u32 = 1 << 6;
    /// Landlock TCP rules (ABI ≥ 4) in force.
    pub const LANDLOCK_NET: u32 = 1 << 7;
    /// Landlock signal / abstract-socket scoping (ABI ≥ 6) in force.
    pub const LANDLOCK_SCOPE: u32 = 1 << 8;

    /// True if `bit` is set.
    pub const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
    /// The names of the bits set.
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
        ];
        all.iter()
            .filter(|(b, _)| self.has(*b))
            .map(|(_, n)| *n)
            .collect()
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
    /// The management socket was reachable.
    pub const MGMT: u32 = 1 << 2;
    /// The parent's memory opened.
    pub const PARENT_MEM: u32 = 1 << 3;
    /// `socket()` succeeded (script).
    pub const SOCKET: u32 = 1 << 4;
    /// A process could be created (fork/exec; script).
    pub const SPAWN: u32 = 1 << 5;
    /// `unshare` was not refused (script).
    pub const UNSHARE: u32 = 1 << 6;
    /// `setns` was not refused (script).
    pub const SETNS: u32 = 1 << 7;
    /// `clone3` did not return ENOSYS (script).
    pub const CLONE3: u32 = 1 << 8;
    /// `ioctl(TIOCSTI)` was not refused (script).
    pub const TIOCSTI: u32 = 1 << 9;
    /// `ptrace` on the parent was not refused.
    pub const PTRACE: u32 = 1 << 10;
    /// The platform has no sandbox (non-Linux): nothing was enforced.
    pub const UNSUPPORTED: u32 = 1 << 11;

    /// Names of the failed checks.
    pub fn names(bits: u32) -> Vec<&'static str> {
        let all = [
            (Self::OTHER_SECRETS, "other-secrets-readable"),
            (Self::DATA, "data-readable"),
            (Self::MGMT, "mgmt-socket-reachable"),
            (Self::PARENT_MEM, "parent-memory-open"),
            (Self::SOCKET, "socket-allowed"),
            (Self::SPAWN, "process-creation-allowed"),
            (Self::UNSHARE, "unshare-allowed"),
            (Self::SETNS, "setns-allowed"),
            (Self::CLONE3, "clone3-not-enosys"),
            (Self::TIOCSTI, "tiocsti-allowed"),
            (Self::PTRACE, "ptrace-allowed"),
            (Self::UNSUPPORTED, "no-sandbox-on-this-platform"),
        ];
        all.iter()
            .filter(|(b, _)| bits & b != 0)
            .map(|(_, n)| *n)
            .collect()
    }
}

/// The canary file name each core child writes into its own directories.
pub const CANARY: &str = "canary";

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

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::path::Path;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
    };
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    use super::{Barriers, Check, foreign_canaries, own_dirs};
    use crate::plan::ChildKind;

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

    /// Landlock for `kind` (call on the main thread before any other thread exists).
    pub fn landlock(kind: ChildKind, world: &Path) -> Barriers {
        let abi = ABI::V6;
        let mut rw: Vec<std::path::PathBuf> =
            own_dirs(kind).iter().map(|d| world.join(d)).collect();
        rw.retain(|p| p.exists());
        let script = kind.domain() == vn_types::TrustDomain::Script;
        let build = || -> Result<landlock::RestrictionStatus, landlock::RulesetError> {
            let mut r = Ruleset::default()
                .set_compatibility(CompatLevel::BestEffort)
                .handle_access(AccessFs::from_all(abi))?;
            if script {
                r = r
                    .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)?
                    .scope(Scope::AbstractUnixSocket | Scope::Signal)?;
            }
            r.create()?
                .add_rules(path_beneath_rules(&rw, AccessFs::from_all(abi)))?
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
                if script && s.ruleset != RulesetStatus::NotEnforced {
                    // Best effort: the probe in self_test tells whether TCP and scoping hold.
                    b |= Barriers::LANDLOCK_NET | Barriers::LANDLOCK_SCOPE;
                }
                tracing::info!(child = kind.name(), status = ?s.ruleset, "landlock applied");
                Barriers(b)
            }
            Err(e) => {
                tracing::warn!(child = kind.name(), error = %e, "landlock not applied");
                Barriers(0)
            }
        }
    }

    fn arch() -> Option<TargetArch> {
        TargetArch::try_from(std::env::consts::ARCH).ok()
    }

    fn program(
        rules: BTreeMap<i64, Vec<SeccompRule>>,
        errno: u32,
    ) -> Result<BpfProgram, seccompiler::BackendError> {
        let arch = arch().ok_or(seccompiler::BackendError::InvalidTargetArch(
            std::env::consts::ARCH.to_owned(),
        ))?;
        let f = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(errno),
            arch,
        )?;
        f.try_into()
    }

    /// The deny-list of `kind` (see the module docs).
    pub fn seccomp_rules(kind: ChildKind) -> BTreeMap<i64, Vec<SeccompRule>> {
        let mut deny: Vec<i64> = vec![
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_userfaultfd,
            libc::SYS_kexec_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
        ];
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        if kind.domain() == vn_types::TrustDomain::Script {
            deny.extend([
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_bind,
                libc::SYS_listen,
                libc::SYS_connect,
                libc::SYS_accept,
                libc::SYS_accept4,
                libc::SYS_personality,
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
            ]);
            #[cfg(target_arch = "x86_64")]
            deny.extend([libc::SYS_fork, libc::SYS_vfork]);
            // clone without CLONE_THREAD creates a process.
            if let Ok(c) = SeccompCondition::new(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
                0,
            ) && let Ok(r) = SeccompRule::new(vec![c])
            {
                rules.insert(libc::SYS_clone, vec![r]);
            }
            let mut ioctl = Vec::new();
            // `ioctl` request numbers are `c_ulong` (64-bit on the Linux targets we build).
            let requests: [u64; 2] = [libc::TIOCSTI, libc::TIOCLINUX];
            for req in requests {
                if let Ok(c) =
                    SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, req)
                    && let Ok(r) = SeccompRule::new(vec![c])
                {
                    ioctl.push(r);
                }
            }
            rules.insert(libc::SYS_ioctl, ioctl);
        }
        if kind.domain() != vn_types::TrustDomain::Script && kind != ChildKind::Mgmt {
            // Bus links are inherited; only `mgmt` listens on a Unix socket. Without this, a pathname connect to the
            // management socket passes Landlock (it covers abstract sockets only, ABI ≥ 6): the self-test caught it.
            if let Ok(c) = SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                libc::AF_UNIX as u64,
            ) && let Ok(r) = SeccompRule::new(vec![c])
            {
                rules.insert(libc::SYS_socket, vec![r]);
            }
            deny.push(libc::SYS_socketpair);
        }
        for s in deny {
            rules.insert(s, Vec::new());
        }
        rules
    }

    /// Installs the seccomp filters of `kind` on every thread.
    pub fn seccomp(kind: ChildKind) -> Barriers {
        let install = || -> Result<(), String> {
            let main =
                program(seccomp_rules(kind), libc::EPERM as u32).map_err(|e| e.to_string())?;
            seccompiler::apply_filter_all_threads(&main).map_err(|e| e.to_string())?;
            if kind.domain() == vn_types::TrustDomain::Script {
                let mut c3 = BTreeMap::new();
                c3.insert(libc::SYS_clone3, Vec::new());
                let p = program(c3, libc::ENOSYS as u32).map_err(|e| e.to_string())?;
                seccompiler::apply_filter_all_threads(&p).map_err(|e| e.to_string())?;
            }
            Ok(())
        };
        match install() {
            Ok(()) => Barriers(Barriers::SECCOMP),
            Err(e) => {
                tracing::warn!(child = kind.name(), error = %e, "seccomp filter not installed");
                Barriers(0)
            }
        }
    }

    fn errno_of(r: libc::c_long) -> Option<i32> {
        (r == -1).then(|| std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }

    /// The I5 self-test (see the module docs). Returns the failed checks.
    pub fn self_test(kind: ChildKind, world: &Path, mgmt_socket: &Path, parent: u32) -> u32 {
        let mut failed = 0u32;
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
                }
                Err(_) => {}
            }
        }
        if kind != ChildKind::Mgmt && std::os::unix::net::UnixStream::connect(mgmt_socket).is_ok() {
            failed |= Check::MGMT;
        }
        if std::fs::File::open(format!("/proc/{parent}/mem")).is_ok() {
            failed |= Check::PARENT_MEM;
        }
        // SAFETY: PTRACE_ATTACH on the parent with null address/data; on success we detach at once (it must not
        // succeed: Yama, non-dumpable parent, seccomp).
        let r = unsafe {
            libc::ptrace(
                libc::PTRACE_ATTACH,
                libc::pid_t::try_from(parent).unwrap_or(0),
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        if r == 0 {
            failed |= Check::PTRACE;
            // SAFETY: detach the tracee we just attached (same arguments as above).
            let _ = unsafe {
                libc::ptrace(
                    libc::PTRACE_DETACH,
                    libc::pid_t::try_from(parent).unwrap_or(0),
                    std::ptr::null_mut::<libc::c_void>(),
                    std::ptr::null_mut::<libc::c_void>(),
                )
            };
        }
        if kind.domain() != vn_types::TrustDomain::Script {
            return failed;
        }
        if rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::DGRAM,
            None,
        )
        .is_ok()
        {
            failed |= Check::SOCKET;
        }
        if std::process::Command::new("/bin/true")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
        {
            failed |= Check::SPAWN;
        }
        // SAFETY: unshare(0) changes nothing when allowed; we only read the result.
        let r = unsafe { libc::syscall(libc::SYS_unshare, 0) };
        if errno_of(r) != Some(libc::EPERM) {
            failed |= Check::UNSHARE;
        }
        // SAFETY: setns(-1, 0) on an invalid descriptor changes nothing (EBADF when allowed).
        let r = unsafe { libc::syscall(libc::SYS_setns, -1, 0) };
        if errno_of(r) != Some(libc::EPERM) {
            failed |= Check::SETNS;
        }
        // SAFETY: clone3 with a null argument and size 0 cannot create a task (EFAULT/EINVAL when allowed).
        let r = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                std::ptr::null_mut::<libc::c_void>(),
                0usize,
            )
        };
        if errno_of(r) != Some(libc::ENOSYS) {
            failed |= Check::CLONE3;
        }
        let byte: libc::c_char = 0;
        // SAFETY: TIOCSTI on stdin (/dev/null: ENOTTY when allowed) with a pointer to a local byte.
        let r = unsafe { libc::ioctl(0, libc::TIOCSTI, &raw const byte) };
        if errno_of(libc::c_long::from(r)) != Some(libc::EPERM) {
            failed |= Check::TIOCSTI;
        }
        failed
    }
}

#[cfg(target_os = "linux")]
pub use linux::{harden_supervisor, hygiene, landlock, seccomp, seccomp_rules, self_test};

/// Non-Linux hosts: no barrier (macOS is never public; Windows AppContainer is `TODO(M2)`).
#[cfg(not(target_os = "linux"))]
pub fn hygiene(_parent: u32) -> Barriers {
    Barriers(0)
}
/// Non-Linux hosts: nothing to apply.
#[cfg(not(target_os = "linux"))]
pub fn harden_supervisor() {}
/// Non-Linux hosts: nothing to apply.
#[cfg(not(target_os = "linux"))]
pub fn landlock(_kind: ChildKind, _world: &Path) -> Barriers {
    Barriers(0)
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

/// May the world become public (TD4)? Every edge and script child passed its self-test with Landlock in force.
pub fn public_allowed(results: &[(ChildKind, Barriers, u32)]) -> Result<(), String> {
    let mut why = Vec::new();
    for (k, b, failed) in results {
        if k.domain() == vn_types::TrustDomain::Core {
            continue;
        }
        if *failed != 0 {
            why.push(format!(
                "{}: self-test failed: {}",
                k.name(),
                Check::names(*failed).join(", ")
            ));
        }
        if !b.has(Barriers::LANDLOCK) && !b.has(Barriers::LANDLOCK_PARTIAL) {
            why.push(format!(
                "{}: no barrier (Landlock not enforced; distinct uids are TODO(M2))",
                k.name()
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
mod tests {
    use super::*;

    #[test]
    fn canaries_are_foreign_only_and_public_needs_every_check() {
        let w = Path::new("/w");
        let c = foreign_canaries(ChildKind::Sim, w);
        assert!(
            c.iter()
                .any(|(p, s)| *s && p.ends_with("secrets/cm/canary"))
        );
        assert!(
            c.iter()
                .any(|(p, s)| !*s && p.ends_with("data/raft/canary"))
        );
        let own = foreign_canaries(ChildKind::Cm, w);
        assert!(!own.iter().any(|(p, _)| p.ends_with("secrets/cm/canary")));
        let ok = Barriers(Barriers::LANDLOCK | Barriers::SECCOMP);
        assert!(public_allowed(&[(ChildKind::Edge, ok, 0), (ChildKind::Sim, ok, 0)]).is_ok());
        assert!(
            public_allowed(&[
                (ChildKind::Edge, ok, 0),
                (ChildKind::Sim, ok, Check::SOCKET)
            ])
            .is_err()
        );
        assert!(public_allowed(&[(ChildKind::Sim, Barriers(Barriers::SECCOMP), 0)]).is_err());
        assert!(public_allowed(&[(ChildKind::Cm, ok, 0)]).is_err());
        assert_eq!(Check::names(Check::SOCKET | Check::MGMT).len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_programs_compile_for_every_kind() {
        for k in ChildKind::START_ORDER {
            let rules = seccomp_rules(k);
            assert!(rules.contains_key(&libc::SYS_execve));
            let script = k == ChildKind::Sim;
            // Script children lose socket() outright; every other child but mgmt loses AF_UNIX sockets.
            assert_eq!(
                rules.contains_key(&libc::SYS_socket),
                k != ChildKind::Mgmt,
                "{k:?}"
            );
            assert_eq!(
                rules.get(&libc::SYS_socket).is_some_and(Vec::is_empty),
                script,
                "{k:?}"
            );
            let arch = seccompiler::TargetArch::try_from(std::env::consts::ARCH).unwrap();
            let f = seccompiler::SeccompFilter::new(
                rules,
                seccompiler::SeccompAction::Allow,
                seccompiler::SeccompAction::Errno(libc::EPERM as u32),
                arch,
            )
            .unwrap();
            let p: seccompiler::BpfProgram = f.try_into().unwrap();
            assert!(!p.is_empty());
        }
    }
}
