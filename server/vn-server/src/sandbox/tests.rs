// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests of the I5 sandbox: pure checks of the TD4 gate, a classic-BPF interpreter that evaluates every compiled
//! program against synthetic `seccomp_data`, and (Linux x86_64) subprocesses that install the real filters and make
//! the real system calls, including the x32 bypass of T4code-7 / T4secu-5.

use super::*;

const ALL_BARRIERS: u32 = Barriers::SETSID
    | Barriers::PDEATHSIG
    | Barriers::NON_DUMPABLE
    | Barriers::NO_NEW_PRIVS
    | Barriers::LANDLOCK
    | Barriers::SECCOMP
    | Barriers::SECCOMP_ALLOWLIST
    | Barriers::SECCOMP_ARCH_GUARD;

fn hardened(abi: u32) -> Barriers {
    Barriers(ALL_BARRIERS).with_landlock_abi(abi)
}

#[test]
fn canaries_are_foreign_only() {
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
    assert!(!own.iter().any(|(p, _)| p.ends_with("data/raft/canary")));
}

#[test]
fn canaries_of_edge_kinds_that_never_ran_are_not_probed_but_core_canaries_always_are() {
    // A world without `[front]` has no `secrets/front/`: probing its canary was "missing (inconclusive)" and failed
    // every edge and script self-test. Once the directory exists (front ran once) it is probed.
    let dir = tempfile::tempdir().unwrap();
    let w = dir.path();
    let c = foreign_canaries(ChildKind::Sim, w);
    assert!(!c.iter().any(|(p, _)| p.ends_with("secrets/front/canary")));
    assert!(!c.iter().any(|(p, _)| p.ends_with("run/front/canary")));
    // Core kinds are probed whether or not their directory exists (fail closed).
    assert!(c.iter().any(|(p, _)| p.ends_with("secrets/auth/canary")));
    std::fs::create_dir_all(w.join("secrets/front")).unwrap();
    let c = foreign_canaries(ChildKind::Sim, w);
    assert!(
        c.iter()
            .any(|(p, s)| *s && p.ends_with("secrets/front/canary"))
    );
    assert!(
        c.iter()
            .any(|(p, s)| !*s && p.ends_with("run/front/canary"))
    );
    // The front probes the edge only once the edge has run in this world.
    assert!(
        !foreign_canaries(ChildKind::Front, w)
            .iter()
            .any(|(p, _)| p.ends_with("secrets/edge/canary"))
    );
    std::fs::create_dir_all(w.join("secrets/edge")).unwrap();
    assert!(
        foreign_canaries(ChildKind::Front, w)
            .iter()
            .any(|(p, _)| p.ends_with("secrets/edge/canary"))
    );
}

#[test]
fn public_needs_every_check_and_barrier() {
    let ok = hardened(6);
    let core = Barriers(Barriers::NON_DUMPABLE);
    assert!(
        public_allowed(&[
            (ChildKind::Cm, core, 0),
            (ChildKind::Edge, ok, 0),
            (ChildKind::Sim, ok, 0)
        ])
        .is_ok()
    );
    // A failed check refuses.
    assert!(
        public_allowed(&[
            (ChildKind::Edge, ok, 0),
            (ChildKind::Sim, ok, Check::SOCKET)
        ])
        .is_err()
    );
    // Only core children reported.
    assert!(public_allowed(&[(ChildKind::Cm, core, 0)]).is_err());
    // No Landlock at all.
    assert!(public_allowed(&[(ChildKind::Sim, Barriers(Barriers::SECCOMP), 0)]).is_err());
    // T4secu-7 f: each of seccomp, its guard, its allow-list, no-new-privs and non-dumpable is required.
    for bit in [
        Barriers::SECCOMP,
        Barriers::SECCOMP_ARCH_GUARD,
        Barriers::SECCOMP_ALLOWLIST,
        Barriers::NO_NEW_PRIVS,
        Barriers::NON_DUMPABLE,
    ] {
        let b = Barriers(ok.0 & !bit);
        let r = public_allowed(&[(ChildKind::Edge, b, 0), (ChildKind::Sim, ok, 0)]);
        assert!(
            r.is_err(),
            "missing {:?} must refuse",
            Barriers(bit).names()
        );
    }
    // Every core child must be non-dumpable (TD4 "every child is non-dumpable").
    assert!(
        public_allowed(&[
            (ChildKind::Store, Barriers(0), 0),
            (ChildKind::Edge, ok, 0),
            (ChildKind::Sim, ok, 0)
        ])
        .is_err()
    );
    assert_eq!(Check::names(Check::SOCKET | Check::MGMT).len(), 2);
}

#[test]
fn public_refuses_landlock_below_abi_3_even_when_partially_enforced() {
    // T4secu-7 a: ABI 1 and 2 do not mediate truncate(2).
    for abi in [0, 1, 2] {
        let mut b = hardened(abi);
        b.0 = (b.0 & !Barriers::LANDLOCK) | Barriers::LANDLOCK_PARTIAL;
        let r = public_allowed(&[(ChildKind::Edge, b, 0), (ChildKind::Sim, b, 0)]);
        assert!(r.is_err(), "ABI {abi} must refuse");
    }
    for abi in [3, 4, 6, 7, 10] {
        let mut b = hardened(abi);
        b.0 = (b.0 & !Barriers::LANDLOCK) | Barriers::LANDLOCK_PARTIAL;
        assert!(
            public_allowed(&[(ChildKind::Edge, b, 0), (ChildKind::Sim, b, 0)]).is_ok(),
            "ABI {abi} with every barrier passes"
        );
    }
    let err = public_allowed(&[(ChildKind::Edge, hardened(2), 0)]).unwrap_err();
    assert!(err.contains("Landlock ABI 2"), "{err}");
}

#[test]
fn barriers_carry_and_report_the_landlock_abi() {
    let b = Barriers(Barriers::LANDLOCK | Barriers::SECCOMP).with_landlock_abi(7);
    assert_eq!(b.landlock_abi(), 7);
    assert!(b.has(Barriers::LANDLOCK) && b.has(Barriers::SECCOMP));
    assert!(b.names().contains(&"landlock-abi-7"));
    assert_eq!(b.with_landlock_abi(3).landlock_abi(), 3);
    assert_eq!(b.with_landlock_abi(1000).landlock_abi(), 255);
    assert!(
        b.with_landlock_abi(40)
            .names()
            .contains(&"landlock-abi-16+")
    );
    assert!(
        !Barriers(Barriers::SECCOMP)
            .names()
            .iter()
            .any(|n| n.starts_with("landlock-abi"))
    );
}

#[test]
fn every_check_bit_has_a_distinct_name() {
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..20 {
        let n = Check::names(1 << i);
        assert_eq!(n.len(), 1, "bit {i}");
        assert!(seen.insert(n[0]), "duplicate name {}", n[0]);
    }
    assert!(Check::names(1 << 20).is_empty());
}

#[test]
fn stat_ppid_handles_hostile_comm() {
    assert_eq!(stat_ppid("42 (vn-server) S 7 42 42 0"), Some(7));
    assert_eq!(stat_ppid("42 (a) b) S 9 1"), Some(9));
    assert_eq!(stat_ppid("42 (x"), None);
    assert_eq!(stat_ppid(""), None);
}

#[test]
fn seccomp_modes_follow_the_trust_domain() {
    assert_eq!(seccomp_mode(ChildKind::Sim), SeccompMode::AllowList);
    assert_eq!(seccomp_mode(ChildKind::Edge), SeccompMode::AllowList);
    for k in [
        ChildKind::Ca,
        ChildKind::Cm,
        ChildKind::Store,
        ChildKind::Auth,
        ChildKind::Mgmt,
    ] {
        assert_eq!(seccomp_mode(k), SeccompMode::DenyList, "{k:?}");
    }
}

#[cfg(target_os = "linux")]
mod bpf {
    //! A classic-BPF interpreter for seccomp programs (the opcodes seccompiler 0.5 and the guard emit), so every
    //! compiled program is checked call by call without installing it.

    use super::super::linux::{
        AUDIT_ARCH_I386, AUDIT_ARCH_NATIVE, X32_SYSCALL_BIT, guard, ioctl_req,
    };
    use super::*;
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch, sock_filter,
    };
    use std::collections::BTreeMap;

    pub const ALLOW: u32 = 0x7fff_0000;
    pub const KILL_PROCESS: u32 = 0x8000_0000;
    pub const EPERM: u32 = 0x0005_0000 | libc::EPERM as u32;
    pub const ENOSYS: u32 = 0x0005_0000 | libc::ENOSYS as u32;

    /// A synthetic `struct seccomp_data`.
    #[derive(Clone, Copy)]
    pub struct Call {
        pub nr: u32,
        pub arch: u32,
        pub args: [u64; 6],
    }

    pub fn call(nr: libc::c_long, args: &[u64]) -> Call {
        let mut a = [0u64; 6];
        a[..args.len()].copy_from_slice(args);
        Call {
            nr: u32::try_from(nr).unwrap(),
            arch: AUDIT_ARCH_NATIVE,
            args: a,
        }
    }

    fn load(c: &Call, off: u32) -> u32 {
        match off {
            0 => c.nr,
            4 => c.arch,
            8 | 12 => 0,
            o if (16..64).contains(&o) && o % 4 == 0 => {
                let i = ((o - 16) / 8) as usize;
                if (o - 16) % 8 == 4 {
                    (c.args[i] >> 32) as u32
                } else {
                    c.args[i] as u32
                }
            }
            o => panic!("load outside seccomp_data: {o}"),
        }
    }

    /// Runs `p` on `c` and returns the action.
    pub fn run(p: &[sock_filter], c: &Call) -> u32 {
        let mut a = 0u32;
        let mut pc = 0usize;
        for _ in 0..100_000 {
            let i = &p[pc];
            match i.code {
                0x20 => {
                    a = load(c, i.k);
                    pc += 1;
                }
                0x54 => {
                    a &= i.k;
                    pc += 1;
                }
                0x05 => pc += 1 + i.k as usize,
                0x15 | 0x25 | 0x35 | 0x45 => {
                    let t = match i.code {
                        0x15 => a == i.k,
                        0x25 => a > i.k,
                        0x35 => a >= i.k,
                        _ => a & i.k != 0,
                    };
                    pc += 1 + usize::from(if t { i.jt } else { i.jf });
                }
                0x06 => return i.k,
                code => panic!("unsupported BPF opcode {code:#x} at {pc}"),
            }
        }
        panic!("BPF program did not terminate");
    }

    pub fn program(kind: ChildKind) -> BpfProgram {
        seccomp_program(kind, PID).unwrap()
    }

    /// The child's pid in these tests.
    pub const PID: u32 = 4242;

    /// The wave-2 filter shape (T4code-7 / T4secu-5): seccompiler only, default allow, a deny-list keyed by native
    /// numbers. Reconstructed from the reviewed revision for the regression tests.
    pub fn wave2_program() -> BpfProgram {
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        for s in [
            libc::SYS_execve,
            libc::SYS_ptrace,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_bind,
        ] {
            rules.insert(s, Vec::new());
        }
        let arch = TargetArch::try_from(std::env::consts::ARCH).unwrap();
        SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            arch,
        )
        .unwrap()
        .try_into()
        .unwrap()
    }

    fn x32(c: Call) -> Call {
        Call {
            nr: c.nr | X32_SYSCALL_BIT,
            ..c
        }
    }

    #[test]
    fn every_program_compiles_fits_and_starts_with_the_guard() {
        let g = guard();
        for k in ChildKind::START_ORDER {
            let p = program(k);
            assert!(p.len() <= 4096, "{k:?}: {} instructions", p.len());
            assert_eq!(&p[..g.len()], &g[..], "{k:?}");
            assert!(seccomp_rules(k).is_ok(), "{k:?}");
        }
    }

    #[test]
    fn wave2_filter_shape_let_x32_calls_through() {
        // Reproduces the finding: the native number is refused, the same call with the x32 bit is allowed.
        let p = wave2_program();
        let sock = call(
            libc::SYS_socket,
            &[libc::AF_INET as u64, libc::SOCK_DGRAM as u64],
        );
        assert_eq!(run(&p, &sock), EPERM);
        assert_eq!(run(&p, &x32(sock)), ALLOW, "the wave-2 shape is the bypass");
        // An i386 call (int 0x80) hit seccompiler's own arch check: KILL_PROCESS.
        let i386 = Call {
            arch: AUDIT_ARCH_I386,
            ..sock
        };
        assert_eq!(run(&p, &i386), KILL_PROCESS);
    }

    #[test]
    fn the_guard_refuses_every_x32_number_and_foreign_arch_for_every_kind() {
        for k in ChildKind::START_ORDER {
            let p = program(k);
            for nr in 0..1024u32 {
                let c = Call {
                    nr: nr | X32_SYSCALL_BIT,
                    arch: AUDIT_ARCH_NATIVE,
                    args: [0; 6],
                };
                #[cfg(target_arch = "x86_64")]
                assert_eq!(run(&p, &c), EPERM, "{k:?} x32 nr {nr}");
                let i386 = Call {
                    nr,
                    arch: AUDIT_ARCH_I386,
                    args: [0; 6],
                };
                assert_eq!(run(&p, &i386), EPERM, "{k:?} i386 nr {nr}");
                let unknown_arch = Call { arch: 0, ..i386 };
                assert_eq!(run(&p, &unknown_arch), EPERM, "{k:?} arch 0 nr {nr}");
            }
            // Negative numbers (u32 ≥ 0x8000_0000) and the top of the x32 range.
            for nr in [u32::MAX, 0x8000_0000, 0x7fff_ffff, X32_SYSCALL_BIT] {
                let c = Call {
                    nr,
                    arch: AUDIT_ARCH_NATIVE,
                    args: [0; 6],
                };
                let r = run(&p, &c);
                assert_ne!(r, ALLOW, "{k:?} nr {nr:#x}");
            }
            assert_eq!(run(&p, &call(libc::SYS_clone3, &[])), ENOSYS, "{k:?}");
        }
    }

    const THREAD_FLAGS: u64 = (libc::CLONE_VM
        | libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SIGHAND
        | libc::CLONE_THREAD
        | libc::CLONE_SYSVSEM
        | libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_CLEARTID) as u64;

    /// What the strace of the child layout (tests/children.rs, 2026-11-30) showed edge and sim children doing after
    /// seccomp, with representative arguments: the allow-lists must keep every one of them.
    fn traced_needs(kind: ChildKind) -> Vec<(&'static str, Call)> {
        let pid = u64::from(PID);
        let mut v = vec![
            ("brk", call(libc::SYS_brk, &[0])),
            ("clock_nanosleep", call(libc::SYS_clock_nanosleep, &[1, 0])),
            ("clone thread", call(libc::SYS_clone, &[THREAD_FLAGS])),
            ("close", call(libc::SYS_close, &[9])),
            ("epoll_ctl", call(libc::SYS_epoll_ctl, &[3, 1, 9])),
            ("epoll_pwait", call(libc::SYS_epoll_pwait, &[3])),
            ("exit", call(libc::SYS_exit, &[0])),
            ("exit_group", call(libc::SYS_exit_group, &[0])),
            ("fcntl F_GETFD", call(libc::SYS_fcntl, &[9, 1])),
            ("fcntl F_GETFL", call(libc::SYS_fcntl, &[9, 3])),
            ("fcntl F_SETFL", call(libc::SYS_fcntl, &[9, 4, 0o4000])),
            (
                "fcntl F_DUPFD_CLOEXEC",
                call(libc::SYS_fcntl, &[9, 1030, 3]),
            ),
            ("futex", call(libc::SYS_futex, &[0x1000, 0x80])),
            ("getrandom", call(libc::SYS_getrandom, &[0x1000, 32, 0])),
            ("gettid", call(libc::SYS_gettid, &[])),
            (
                "ioctl FIONBIO",
                call(libc::SYS_ioctl, &[9, ioctl_req(libc::FIONBIO)]),
            ),
            (
                "ioctl FIOCLEX",
                call(libc::SYS_ioctl, &[9, ioctl_req(libc::FIOCLEX)]),
            ),
            ("madvise", call(libc::SYS_madvise, &[0x1000, 4096, 4])),
            (
                "mmap rw",
                call(
                    libc::SYS_mmap,
                    &[0, 4096, (libc::PROT_READ | libc::PROT_WRITE) as u64, 0x22],
                ),
            ),
            ("mmap none", call(libc::SYS_mmap, &[0, 4096, 0, 0x20022])),
            (
                "mprotect rw",
                call(
                    libc::SYS_mprotect,
                    &[0x1000, 4096, (libc::PROT_READ | libc::PROT_WRITE) as u64],
                ),
            ),
            (
                "mprotect none",
                call(libc::SYS_mprotect, &[0x1000, 4096, 0]),
            ),
            ("munmap", call(libc::SYS_munmap, &[0x1000, 4096])),
            (
                "openat",
                call(libc::SYS_openat, &[libc::AT_FDCWD as u32 as u64, 0x1000, 0]),
            ),
            (
                "prctl PR_SET_NAME",
                call(libc::SYS_prctl, &[libc::PR_SET_NAME as u64, 0x1000]),
            ),
            (
                "prlimit64 self",
                call(
                    libc::SYS_prlimit64,
                    &[0, libc::RLIMIT_NOFILE as u64, 0, 0x1000],
                ),
            ),
            (
                "pwrite64 ring",
                call(libc::SYS_pwrite64, &[9, 0x1000, 64, 0]),
            ),
            ("recvfrom", call(libc::SYS_recvfrom, &[9, 0x1000, 4096, 0])),
            (
                "recvmsg",
                call(
                    libc::SYS_recvmsg,
                    &[9, 0x1000, libc::MSG_CMSG_CLOEXEC as u64],
                ),
            ),
            ("rseq", call(libc::SYS_rseq, &[0x1000, 32, 0, 0])),
            (
                "rt_sigprocmask",
                call(libc::SYS_rt_sigprocmask, &[0, 0x1000, 0x2000, 8]),
            ),
            (
                "sched_getaffinity",
                call(libc::SYS_sched_getaffinity, &[1234, 128, 0x1000]),
            ),
            (
                "sendmsg",
                call(libc::SYS_sendmsg, &[9, 0x1000, libc::MSG_NOSIGNAL as u64]),
            ),
            (
                "set_robust_list",
                call(libc::SYS_set_robust_list, &[0x1000, 24]),
            ),
            ("sigaltstack", call(libc::SYS_sigaltstack, &[0x1000, 0])),
            (
                "statx",
                call(
                    libc::SYS_statx,
                    &[libc::AT_FDCWD as u32 as u64, 0x1000, 0, 0x7ff],
                ),
            ),
            ("write", call(libc::SYS_write, &[2, 0x1000, 100])),
            ("writev", call(libc::SYS_writev, &[2, 0x1000, 3])),
            ("kill self", call(libc::SYS_kill, &[pid, 0])),
            (
                "tgkill self",
                call(libc::SYS_tgkill, &[pid, 77, libc::SIGABRT as u64]),
            ),
            ("fsync", call(libc::SYS_fsync, &[9])),
        ];
        #[cfg(target_arch = "x86_64")]
        v.push((
            "epoll_wait",
            call(libc::SYS_epoll_wait, &[3, 0x1000, 1024, 10]),
        ));
        if kind == ChildKind::Edge {
            v.extend([
                (
                    "socket udp4",
                    call(
                        libc::SYS_socket,
                        &[
                            libc::AF_INET as u64,
                            (libc::SOCK_DGRAM | libc::SOCK_CLOEXEC) as u64,
                            0,
                        ],
                    ),
                ),
                (
                    "socket udp6",
                    call(
                        libc::SYS_socket,
                        &[
                            libc::AF_INET6 as u64,
                            (libc::SOCK_DGRAM | libc::SOCK_CLOEXEC) as u64,
                            0,
                        ],
                    ),
                ),
                (
                    "socket udp4 IPPROTO_UDP nonblocking",
                    call(
                        libc::SYS_socket,
                        &[
                            libc::AF_INET as u64,
                            (libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u64,
                            libc::IPPROTO_UDP as u64,
                        ],
                    ),
                ),
                ("bind", call(libc::SYS_bind, &[9, 0x1000, 16])),
                (
                    "setsockopt SO_RCVBUF",
                    call(
                        libc::SYS_setsockopt,
                        &[9, libc::SOL_SOCKET as u64, libc::SO_RCVBUF as u64],
                    ),
                ),
                (
                    "setsockopt SO_SNDBUF",
                    call(
                        libc::SYS_setsockopt,
                        &[9, libc::SOL_SOCKET as u64, libc::SO_SNDBUF as u64],
                    ),
                ),
                (
                    "getsockname",
                    call(libc::SYS_getsockname, &[9, 0x1000, 0x2000]),
                ),
                (
                    "sendto",
                    call(
                        libc::SYS_sendto,
                        &[9, 0x1000, 100, libc::MSG_NOSIGNAL as u64],
                    ),
                ),
                (
                    "mkdirat",
                    call(
                        libc::SYS_mkdirat,
                        &[libc::AT_FDCWD as u32 as u64, 0x1000, 0o777],
                    ),
                ),
                (
                    "renameat2",
                    call(libc::SYS_renameat2, &[0, 0x1000, 0, 0x2000, 0]),
                ),
                (
                    "fchmodat 0700",
                    call(libc::SYS_fchmodat, &[0, 0x1000, 0o700]),
                ),
            ]);
            #[cfg(target_arch = "x86_64")]
            v.extend([
                ("mkdir", call(libc::SYS_mkdir, &[0x1000, 0o777])),
                ("rename", call(libc::SYS_rename, &[0x1000, 0x2000])),
                ("chmod 0700", call(libc::SYS_chmod, &[0x1000, 0o700])),
            ]);
        }
        v
    }

    #[test]
    fn allow_lists_keep_every_call_the_traced_child_layout_makes() {
        for k in [ChildKind::Edge, ChildKind::Sim] {
            let p = program(k);
            for (name, c) in traced_needs(k) {
                assert_eq!(run(&p, &c), ALLOW, "{k:?}: {name}");
            }
        }
    }

    #[test]
    fn deny_lists_keep_what_core_children_need() {
        let pid = u64::from(PID);
        for k in [
            ChildKind::Ca,
            ChildKind::Cm,
            ChildKind::Store,
            ChildKind::Auth,
            ChildKind::Mgmt,
        ] {
            let p = program(k);
            for (name, c) in traced_needs(ChildKind::Sim) {
                assert_eq!(run(&p, &c), ALLOW, "{k:?}: {name}");
            }
            for (name, c) in [
                ("ftruncate", call(libc::SYS_ftruncate, &[9, 4096])),
                ("flock", call(libc::SYS_flock, &[9, 6])),
                ("fcntl F_OFD_SETLK", call(libc::SYS_fcntl, &[9, 37, 0x1000])),
                ("fdatasync", call(libc::SYS_fdatasync, &[9])),
                ("pread64", call(libc::SYS_pread64, &[9, 0x1000, 4096, 0])),
                ("unlinkat", call(libc::SYS_unlinkat, &[0, 0x1000, 0])),
                (
                    "fchmodat 0600",
                    call(libc::SYS_fchmodat, &[0, 0x1000, 0o600]),
                ),
                (
                    "kill self",
                    call(libc::SYS_kill, &[pid, libc::SIGTERM as u64]),
                ),
                ("geteuid", call(libc::SYS_geteuid, &[])),
                // Unknown to the deny-list: allowed (the documented TODO(M2) deviation for core children).
                ("membarrier", call(libc::SYS_membarrier, &[0, 0])),
            ] {
                assert_eq!(run(&p, &c), ALLOW, "{k:?}: {name}");
            }
        }
        let mgmt = program(ChildKind::Mgmt);
        for (name, c) in [
            (
                "socket unix",
                call(
                    libc::SYS_socket,
                    &[libc::AF_UNIX as u64, libc::SOCK_STREAM as u64],
                ),
            ),
            ("bind", call(libc::SYS_bind, &[9, 0x1000, 110])),
            ("listen", call(libc::SYS_listen, &[9, 128])),
            ("accept4", call(libc::SYS_accept4, &[9, 0, 0, 0x80000])),
        ] {
            assert_eq!(run(&mgmt, &c), ALLOW, "mgmt: {name}");
        }
    }

    /// Calls every child must lose, whatever its kind.
    fn always_refused() -> Vec<(&'static str, Call)> {
        let other = u64::from(PID + 1);
        let mut v = vec![
            ("execve", call(libc::SYS_execve, &[0x1000, 0, 0])),
            ("execveat", call(libc::SYS_execveat, &[0, 0x1000, 0, 0, 0])),
            (
                "ptrace",
                call(libc::SYS_ptrace, &[libc::PTRACE_ATTACH as u64, other]),
            ),
            (
                "process_vm_readv",
                call(libc::SYS_process_vm_readv, &[other]),
            ),
            ("unshare", call(libc::SYS_unshare, &[0])),
            (
                "unshare user",
                call(libc::SYS_unshare, &[libc::CLONE_NEWUSER as u64]),
            ),
            ("setns", call(libc::SYS_setns, &[3, 0])),
            ("mount", call(libc::SYS_mount, &[0x1000, 0x2000, 0, 0, 0])),
            ("bpf", call(libc::SYS_bpf, &[0, 0x1000, 128])),
            (
                "io_uring_setup",
                call(libc::SYS_io_uring_setup, &[8, 0x1000]),
            ),
            ("userfaultfd", call(libc::SYS_userfaultfd, &[0])),
            ("keyctl", call(libc::SYS_keyctl, &[0])),
            (
                "perf_event_open",
                call(libc::SYS_perf_event_open, &[0x1000]),
            ),
            ("personality", call(libc::SYS_personality, &[0x0040_0000])),
            ("truncate", call(libc::SYS_truncate, &[0x1000, 0])),
            (
                "socketpair",
                call(libc::SYS_socketpair, &[libc::AF_UNIX as u64, 1, 0, 0x1000]),
            ),
            // process creation
            ("clone fork", call(libc::SYS_clone, &[libc::SIGCHLD as u64])),
            (
                "clone vfork",
                call(
                    libc::SYS_clone,
                    &[(libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64],
                ),
            ),
            (
                "clone thread + newnet",
                call(libc::SYS_clone, &[THREAD_FLAGS | libc::CLONE_NEWNET as u64]),
            ),
            // signals to anyone else (T4code-20, T4secu-7 b)
            (
                "kill parent",
                call(libc::SYS_kill, &[1, libc::SIGKILL as u64]),
            ),
            ("kill other", call(libc::SYS_kill, &[other, 0])),
            (
                "kill group",
                call(libc::SYS_kill, &[0, libc::SIGKILL as u64]),
            ),
            (
                "kill everyone",
                call(libc::SYS_kill, &[u64::from(u32::MAX), libc::SIGKILL as u64]),
            ),
            (
                "kill other, high bits = own pid",
                call(libc::SYS_kill, &[other | (u64::from(PID) << 32), 9]),
            ),
            (
                "tgkill other",
                call(libc::SYS_tgkill, &[other, other, libc::SIGKILL as u64]),
            ),
            (
                "tkill",
                call(libc::SYS_tkill, &[u64::from(PID), libc::SIGKILL as u64]),
            ),
            (
                "rt_sigqueueinfo other",
                call(libc::SYS_rt_sigqueueinfo, &[other, 9, 0x1000]),
            ),
            ("pidfd_open", call(libc::SYS_pidfd_open, &[other, 0])),
            (
                "pidfd_send_signal",
                call(libc::SYS_pidfd_send_signal, &[3, 9, 0, 0]),
            ),
            (
                "prlimit64 other",
                call(
                    libc::SYS_prlimit64,
                    &[other, libc::RLIMIT_NOFILE as u64, 0x1000, 0],
                ),
            ),
            ("setpriority", call(libc::SYS_setpriority, &[0, other, 19])),
            (
                "sched_setaffinity",
                call(libc::SYS_sched_setaffinity, &[other, 8, 0x1000]),
            ),
            ("fcntl F_SETOWN", call(libc::SYS_fcntl, &[9, 8, other])),
            ("fcntl F_SETSIG", call(libc::SYS_fcntl, &[9, 10, 9])),
            ("fcntl F_SETOWN_EX", call(libc::SYS_fcntl, &[9, 15, 0x1000])),
            // prctl outside the allow-list (T4secu-7 b: dumpable never comes back)
            (
                "prctl PR_SET_DUMPABLE",
                call(libc::SYS_prctl, &[libc::PR_SET_DUMPABLE as u64, 1]),
            ),
            (
                "prctl PR_SET_PDEATHSIG",
                call(libc::SYS_prctl, &[libc::PR_SET_PDEATHSIG as u64, 0]),
            ),
            (
                "prctl PR_SET_PTRACER",
                call(libc::SYS_prctl, &[0x5961_6d61, u64::MAX]),
            ),
            (
                "prctl PR_SET_MM",
                call(libc::SYS_prctl, &[libc::PR_SET_MM as u64, 1]),
            ),
            // ioctl outside the allow-list, including the kernel's 32-bit truncation of the request
            (
                "ioctl TIOCSTI",
                call(libc::SYS_ioctl, &[0, ioctl_req(libc::TIOCSTI), 0x1000]),
            ),
            (
                "ioctl TIOCSTI high bits",
                call(
                    libc::SYS_ioctl,
                    &[0, ioctl_req(libc::TIOCSTI) | (1 << 32), 0x1000],
                ),
            ),
            (
                "ioctl TIOCLINUX",
                call(libc::SYS_ioctl, &[0, ioctl_req(libc::TIOCLINUX), 0x1000]),
            ),
            (
                "ioctl FIOSETOWN",
                call(libc::SYS_ioctl, &[9, 0x8901, 0x1000]),
            ),
            ("shmget", call(libc::SYS_shmget, &[0, 4096, 0o1600])),
            (
                "mq_open",
                call(libc::SYS_mq_open, &[0x1000, 0o100, 0o600, 0]),
            ),
        ];
        #[cfg(target_arch = "x86_64")]
        v.extend([
            ("fork", call(libc::SYS_fork, &[])),
            ("vfork", call(libc::SYS_vfork, &[])),
            ("iopl", call(libc::SYS_iopl, &[3])),
            ("modify_ldt", call(libc::SYS_modify_ldt, &[1, 0x1000, 16])),
        ]);
        v
    }

    #[test]
    fn every_kind_refuses_execs_namespaces_foreign_signals_and_escapes() {
        for k in ChildKind::START_ORDER {
            let p = program(k);
            for (name, c) in always_refused() {
                // The plugin host's one exception: `AF_UNIX` stream pairs for its workers' IPC (its own test below).
                if k == ChildKind::Plugins && name == "socketpair" {
                    continue;
                }
                assert_eq!(run(&p, &c), EPERM, "{k:?}: {name}");
                #[cfg(target_arch = "x86_64")]
                assert_eq!(run(&p, &x32(c)), EPERM, "{k:?}: x32 {name}");
            }
        }
    }

    #[test]
    fn script_children_lose_every_socket_connect_and_mutation_call() {
        let p = program(ChildKind::Sim);
        let mut refused = vec![
            (
                "socket inet",
                call(
                    libc::SYS_socket,
                    &[libc::AF_INET as u64, libc::SOCK_DGRAM as u64],
                ),
            ),
            (
                "socket inet6",
                call(
                    libc::SYS_socket,
                    &[libc::AF_INET6 as u64, libc::SOCK_STREAM as u64],
                ),
            ),
            (
                "socket unix",
                call(
                    libc::SYS_socket,
                    &[libc::AF_UNIX as u64, libc::SOCK_STREAM as u64],
                ),
            ),
            (
                "socket netlink",
                call(
                    libc::SYS_socket,
                    &[libc::AF_NETLINK as u64, libc::SOCK_RAW as u64],
                ),
            ),
            ("connect", call(libc::SYS_connect, &[9, 0x1000, 16])),
            ("bind", call(libc::SYS_bind, &[9, 0x1000, 16])),
            ("listen", call(libc::SYS_listen, &[9, 1])),
            ("accept4", call(libc::SYS_accept4, &[9, 0, 0, 0])),
            (
                "setsockopt",
                call(
                    libc::SYS_setsockopt,
                    &[9, libc::SOL_SOCKET as u64, libc::SO_RCVBUF as u64],
                ),
            ),
            ("fchmodat", call(libc::SYS_fchmodat, &[0, 0x1000, 0o700])),
            ("fchmod", call(libc::SYS_fchmod, &[9, 0o600])),
            ("fchownat", call(libc::SYS_fchownat, &[0, 0x1000, 0, 0, 0])),
            ("unlinkat", call(libc::SYS_unlinkat, &[0, 0x1000, 0])),
            (
                "renameat2",
                call(libc::SYS_renameat2, &[0, 0x1000, 0, 0x2000, 0]),
            ),
            ("linkat", call(libc::SYS_linkat, &[0, 0x1000, 0, 0x2000, 0])),
            ("utimensat", call(libc::SYS_utimensat, &[0, 0x1000, 0, 0])),
            ("ftruncate", call(libc::SYS_ftruncate, &[9, 0])),
            ("memfd_create", call(libc::SYS_memfd_create, &[0x1000, 0])),
            ("seccomp", call(libc::SYS_seccomp, &[1, 0, 0x1000])),
            (
                "mmap exec",
                call(
                    libc::SYS_mmap,
                    &[0, 4096, (libc::PROT_READ | libc::PROT_EXEC) as u64, 0x22],
                ),
            ),
            (
                "mprotect exec",
                call(libc::SYS_mprotect, &[0x1000, 4096, libc::PROT_EXEC as u64]),
            ),
            ("membarrier (unlisted)", call(libc::SYS_membarrier, &[0, 0])),
        ];
        #[cfg(target_arch = "x86_64")]
        refused.extend([
            ("chmod", call(libc::SYS_chmod, &[0x1000, 0o700])),
            ("rename", call(libc::SYS_rename, &[0x1000, 0x2000])),
            ("arch_prctl", call(libc::SYS_arch_prctl, &[0x1001, 0])),
        ]);
        for (name, c) in refused {
            assert_eq!(run(&p, &c), EPERM, "sim: {name}");
        }
    }

    /// The plugin host gets `AF_UNIX` stream pairs and memfds (sealed images) and nothing else a sim child lacks;
    /// a plugin worker gets executable mappings (`dlopen`) and nothing else: no socket, pair or process.
    #[test]
    fn plugin_host_and_worker_get_only_their_own_exceptions() {
        let host = program(ChildKind::Plugins);
        let pair =
            |fam: i32, ty: i32| call(libc::SYS_socketpair, &[fam as u64, ty as u64, 0, 0x1000]);
        assert_eq!(
            run(
                &host,
                &pair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC)
            ),
            ALLOW
        );
        for (name, c) in [
            ("dgram pair", pair(libc::AF_UNIX, libc::SOCK_DGRAM)),
            ("seqpacket pair", pair(libc::AF_UNIX, libc::SOCK_SEQPACKET)),
            ("inet pair", pair(libc::AF_INET, libc::SOCK_STREAM)),
            (
                "socket unix",
                call(
                    libc::SYS_socket,
                    &[libc::AF_UNIX as u64, libc::SOCK_STREAM as u64],
                ),
            ),
            (
                "mmap exec",
                call(
                    libc::SYS_mmap,
                    &[0, 4096, (libc::PROT_READ | libc::PROT_EXEC) as u64, 0x22],
                ),
            ),
            ("connect", call(libc::SYS_connect, &[9, 0x1000, 16])),
            (
                "setsockopt rcvbuf",
                call(
                    libc::SYS_setsockopt,
                    &[9, libc::SOL_SOCKET as u64, libc::SO_RCVBUF as u64],
                ),
            ),
        ] {
            assert_eq!(run(&host, &c), EPERM, "plugins: {name}");
        }
        assert_eq!(
            run(&host, &call(libc::SYS_memfd_create, &[0x1000, 0])),
            ALLOW
        );
        let worker = program(ChildKind::PluginWorker);
        assert_eq!(
            run(
                &worker,
                &call(
                    libc::SYS_mmap,
                    &[0, 4096, (libc::PROT_READ | libc::PROT_EXEC) as u64, 0x2],
                ),
            ),
            ALLOW,
            "dlopen maps its segments executable"
        );
        for (name, c) in [
            ("socketpair", pair(libc::AF_UNIX, libc::SOCK_STREAM)),
            (
                "socket unix",
                call(
                    libc::SYS_socket,
                    &[libc::AF_UNIX as u64, libc::SOCK_STREAM as u64],
                ),
            ),
            ("memfd_create", call(libc::SYS_memfd_create, &[0x1000, 0])),
            ("connect", call(libc::SYS_connect, &[9, 0x1000, 16])),
        ] {
            assert_eq!(run(&worker, &c), EPERM, "plugin worker: {name}");
        }
        // ADR-0013 §D1: the worker may stack its seal filter (SET_MODE_FILTER with TSYNC exactly) and nothing else
        // of seccomp; no other kind may.
        let seccomp_call = |op: u64, flags: u64| call(libc::SYS_seccomp, &[op, flags, 0x1000]);
        let tsync = libc::SECCOMP_FILTER_FLAG_TSYNC;
        let filter = u64::from(libc::SECCOMP_SET_MODE_FILTER);
        assert_eq!(run(&worker, &seccomp_call(filter, tsync)), ALLOW);
        for (op, flags) in [(filter, 0), (filter, tsync | 8), (0, 0), (2, 0), (3, 0)] {
            assert_eq!(
                run(&worker, &seccomp_call(op, flags)),
                EPERM,
                "seccomp({op}, {flags})"
            );
        }
        for k in [ChildKind::Plugins, ChildKind::Sim, ChildKind::Edge] {
            assert_eq!(
                run(&program(k), &seccomp_call(filter, tsync)),
                EPERM,
                "{k:?}"
            );
        }
        // Every other script child keeps W^X.
        let sim = program(ChildKind::Sim);
        assert_eq!(
            run(
                &sim,
                &call(
                    libc::SYS_mmap,
                    &[0, 4096, (libc::PROT_READ | libc::PROT_EXEC) as u64, 0x2],
                ),
            ),
            EPERM
        );
    }

    /// ADR-0013 §D1 ("the implementer lists them against the base allow-list"): of the calls that can create or
    /// patch executable memory, the worker's base allow-list keeps only `mmap` and `mprotect` (for `dlopen`), and the
    /// seal filter refuses exactly those with `PROT_EXEC`; everything else on the list is refused by the base filter
    /// already. The seal filter itself refuses each of them for the dev layout (no base filter there).
    #[test]
    fn the_seal_covers_every_executable_mapping_the_worker_base_list_allows() {
        let worker = program(ChildKind::PluginWorker);
        let seal: Vec<sock_filter> = vn_plugin_host::seal::program()
            .unwrap()
            .into_iter()
            .map(|i| sock_filter {
                code: i.code,
                jt: i.jt,
                jf: i.jf,
                k: i.k,
            })
            .collect();
        let rx = (libc::PROT_READ | libc::PROT_EXEC) as u64;
        let rw = (libc::PROT_READ | libc::PROT_WRITE) as u64;
        let mut x86_only: Vec<(&str, Call)> = Vec::new();
        #[cfg(target_arch = "x86_64")]
        x86_only.push(("modify_ldt", call(libc::SYS_modify_ldt, &[1, 0x1000, 16])));
        let base_refuses: Vec<(&str, Call)> = [
            (
                "pkey_mprotect exec",
                call(libc::SYS_pkey_mprotect, &[0x1000, 4096, rx, 0]),
            ),
            (
                "shmat exec",
                call(libc::SYS_shmat, &[1, 0, libc::SHM_EXEC as u64]),
            ),
            ("memfd_create", call(libc::SYS_memfd_create, &[0x1000, 0])),
            ("personality", call(libc::SYS_personality, &[0x0040_0000])),
            (
                "remap_file_pages",
                call(libc::SYS_remap_file_pages, &[0x1000, 4096, 0, 0, 0]),
            ),
            (
                "io_uring_setup",
                call(libc::SYS_io_uring_setup, &[8, 0x1000]),
            ),
            ("execve", call(libc::SYS_execve, &[0x1000, 0, 0])),
            ("execveat", call(libc::SYS_execveat, &[3, 0x1000, 0, 0, 0])),
            (
                "process_vm_writev",
                call(libc::SYS_process_vm_writev, &[1, 0x1000, 1, 0x2000, 1, 0]),
            ),
            ("ptrace", call(libc::SYS_ptrace, &[16, 1, 0, 0])),
            ("userfaultfd", call(libc::SYS_userfaultfd, &[0])),
        ]
        .into_iter()
        .chain(x86_only)
        .collect();
        for (name, c) in &base_refuses {
            assert_eq!(run(&worker, c), EPERM, "worker base list: {name}");
        }
        // What the base list allows for `dlopen`, the seal refuses with PROT_EXEC and keeps without it.
        for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
            let exec = call(nr, &[0x1000, 4096, rx, 0x22]);
            let data = call(nr, &[0x1000, 4096, rw, 0x22]);
            assert_eq!(run(&worker, &exec), ALLOW, "base: {nr}");
            assert_eq!(run(&seal, &exec), EPERM, "seal: {nr} exec");
            assert_eq!(run(&seal, &data), ALLOW, "seal: {nr} data");
        }
        for (name, c) in [
            (
                "pkey_mprotect exec",
                call(libc::SYS_pkey_mprotect, &[0x1000, 4096, rx, 0]),
            ),
            (
                "shmat exec",
                call(libc::SYS_shmat, &[1, 0, libc::SHM_EXEC as u64]),
            ),
            ("memfd_create", call(libc::SYS_memfd_create, &[0x1000, 0])),
            ("personality", call(libc::SYS_personality, &[0x0040_0000])),
        ] {
            assert_eq!(run(&seal, &c), EPERM, "seal: {name}");
        }
        // The seal leaves the rest to the base filter (a worker keeps working after it).
        for (name, c) in traced_needs(ChildKind::Sim) {
            if name.contains("mmap") || name.contains("mprotect") {
                continue;
            }
            assert_eq!(run(&seal, &c), ALLOW, "seal must not refuse {name}");
        }
        // ADR-0013 §D4: the plugin host reads no resource file.
        assert!(!resources_readers(ChildKind::Plugins));
        assert!(resources_readers(ChildKind::Sim) && resources_readers(ChildKind::Edge));
    }

    #[test]
    fn the_edge_may_create_udp_sockets_only_and_chmod_only_to_0700() {
        let p = program(ChildKind::Edge);
        let mut refused = vec![
            (
                "tcp4",
                call(
                    libc::SYS_socket,
                    &[libc::AF_INET as u64, libc::SOCK_STREAM as u64],
                ),
            ),
            (
                "tcp6",
                call(
                    libc::SYS_socket,
                    &[
                        libc::AF_INET6 as u64,
                        (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                    ],
                ),
            ),
            (
                "raw",
                call(
                    libc::SYS_socket,
                    &[libc::AF_INET as u64, libc::SOCK_RAW as u64],
                ),
            ),
            (
                "unix",
                call(
                    libc::SYS_socket,
                    &[libc::AF_UNIX as u64, libc::SOCK_DGRAM as u64],
                ),
            ),
            (
                "netlink",
                call(
                    libc::SYS_socket,
                    &[libc::AF_NETLINK as u64, libc::SOCK_DGRAM as u64],
                ),
            ),
            (
                "packet",
                call(
                    libc::SYS_socket,
                    &[libc::AF_PACKET as u64, libc::SOCK_DGRAM as u64],
                ),
            ),
            (
                "icmp ping socket",
                call(
                    libc::SYS_socket,
                    &[
                        libc::AF_INET as u64,
                        libc::SOCK_DGRAM as u64,
                        libc::IPPROTO_ICMP as u64,
                    ],
                ),
            ),
            (
                "icmpv6 ping socket",
                call(
                    libc::SYS_socket,
                    &[
                        libc::AF_INET6 as u64,
                        libc::SOCK_DGRAM as u64,
                        libc::IPPROTO_ICMPV6 as u64,
                    ],
                ),
            ),
            (
                "udplite",
                call(
                    libc::SYS_socket,
                    &[
                        libc::AF_INET as u64,
                        libc::SOCK_DGRAM as u64,
                        libc::IPPROTO_UDPLITE as u64,
                    ],
                ),
            ),
            // No listening sockets of its own: the dev assets listener is bound and listening before the sandbox.
            ("listen", call(libc::SYS_listen, &[9, 1])),
            (
                "SO_ATTACH_FILTER",
                call(
                    libc::SYS_setsockopt,
                    &[9, libc::SOL_SOCKET as u64, libc::SO_ATTACH_FILTER as u64],
                ),
            ),
            (
                "fchmodat 0644",
                call(libc::SYS_fchmodat, &[0, 0x1000, 0o644]),
            ),
            ("fchmodat 0", call(libc::SYS_fchmodat, &[0, 0x1000, 0])),
            // dev.rs no longer narrows its key file with fchmod (it creates it 0600 with O_EXCL): no mode at all.
            ("fchmod 0600", call(libc::SYS_fchmod, &[9, 0o600])),
            ("fchmod 0644", call(libc::SYS_fchmod, &[9, 0o644])),
            (
                "fchmod 04700 (setuid)",
                call(libc::SYS_fchmod, &[9, 0o4700]),
            ),
            ("linkat", call(libc::SYS_linkat, &[0, 0x1000, 0, 0x2000, 0])),
            (
                "mmap exec",
                call(
                    libc::SYS_mmap,
                    &[0, 4096, (libc::PROT_READ | libc::PROT_EXEC) as u64, 0x22],
                ),
            ),
        ];
        #[cfg(target_arch = "x86_64")]
        refused.extend([
            ("chmod 0644", call(libc::SYS_chmod, &[0x1000, 0o644])),
            (
                "chmod 0600 (dir becomes untraversable)",
                call(libc::SYS_chmod, &[0x1000, 0o600]),
            ),
            (
                "fchmodat2 0777",
                call(libc::SYS_fchmodat2, &[0, 0x1000, 0o777, 0]),
            ),
        ]);
        for (name, c) in refused {
            assert_eq!(run(&p, &c), EPERM, "edge: {name}");
        }
        // M2: the dev assets origin (client bundles over HTTPS) accepts on its pre-bound listener, sets TCP_NODELAY
        // on accepted connections, and its store removes stale temporary files (Landlock: own directories only).
        for (name, c) in [
            ("accept4", call(libc::SYS_accept4, &[9, 0, 0, 0x80000])),
            (
                "TCP_NODELAY",
                call(
                    libc::SYS_setsockopt,
                    &[9, libc::IPPROTO_TCP as u64, libc::TCP_NODELAY as u64],
                ),
            ),
            ("unlinkat", call(libc::SYS_unlinkat, &[0, 0x1000, 0])),
        ] {
            assert_eq!(run(&p, &c), ALLOW, "edge: {name}");
        }
    }

    #[test]
    fn core_children_never_open_unix_sockets_except_mgmt() {
        let unix = call(
            libc::SYS_socket,
            &[libc::AF_UNIX as u64, libc::SOCK_STREAM as u64],
        );
        let inet = call(
            libc::SYS_socket,
            &[libc::AF_INET as u64, libc::SOCK_DGRAM as u64],
        );
        let netlink = call(
            libc::SYS_socket,
            &[libc::AF_NETLINK as u64, libc::SOCK_RAW as u64],
        );
        for k in [
            ChildKind::Ca,
            ChildKind::Cm,
            ChildKind::Store,
            ChildKind::Auth,
        ] {
            let p = program(k);
            assert_eq!(run(&p, &unix), EPERM, "{k:?}");
            assert_eq!(run(&p, &netlink), EPERM, "{k:?}");
            assert_eq!(run(&p, &inet), ALLOW, "{k:?}");
        }
        let m = program(ChildKind::Mgmt);
        assert_eq!(run(&m, &unix), ALLOW);
        assert_eq!(run(&m, &inet), EPERM);
        assert_eq!(run(&m, &netlink), EPERM);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kernel {
    //! Subprocesses (this test binary re-executed with one probe selected) install the real filters and make the
    //! real system calls. The x32 cases reproduce T4code-7 / T4secu-5 against the wave-2 filter shape and show the
    //! installed filter of every kind refusing them.

    use super::super::linux::x32;
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, ExitStatus, Stdio};

    const ENV: &str = "VN_SANDBOX_KERNEL_PROBE";
    const SELF: &str = "sandbox::tests::kernel::subprocess_entry_point";

    /// Entry point of the probe subprocesses below; returns at once in a normal test run (no probe selected).
    #[test]
    fn subprocess_entry_point() {
        let Ok(mode) = std::env::var(ENV) else {
            return;
        };
        let code = probe(&mode);
        std::process::exit(code);
    }

    fn spawn(mode: &str) -> ExitStatus {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", SELF, "--test-threads", "1", "--nocapture", "-q"])
            .env(ENV, mode)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .unwrap()
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// `syscall(nr | x32, a, b, c)`: Ok(ret) or Err(errno).
    fn x32_call(
        nr: libc::c_long,
        a: libc::c_long,
        b: libc::c_long,
        c: libc::c_long,
    ) -> Result<i64, i32> {
        // SAFETY: the callers pass only harmless argument sets (no pointers; fds returned are closed).
        let r = unsafe { libc::syscall(x32::BIT | nr, a, b, c) };
        if r == -1 { Err(errno()) } else { Ok(r) }
    }

    /// `int 0x80` with eax = 20 (i386 `getpid`): the raw kernel return (negative errno or the pid).
    fn int80_getpid() -> i32 {
        let mut eax: u64 = 20;
        // SAFETY: i386 getpid takes no arguments and touches no user memory; the compat entry clobbers r8-r11,
        // which are declared, and returns in eax.
        unsafe {
            std::arch::asm!(
                "int 0x80",
                inout("rax") eax,
                out("r8") _,
                out("r9") _,
                out("r10") _,
                out("r11") _,
                options(nostack)
            );
        }
        eax as u32 as i32
    }

    fn install_wave2() {
        let p = super::bpf::wave2_program();
        seccompiler::apply_filter_all_threads(&p).unwrap();
    }

    fn install(kind: ChildKind) {
        let b = seccomp(kind);
        assert!(
            b.has(Barriers::SECCOMP) && b.has(Barriers::SECCOMP_ARCH_GUARD),
            "{kind:?}"
        );
    }

    fn probe(mode: &str) -> i32 {
        let (what, kind) = mode.split_once(':').unwrap_or((mode, "sim"));
        let kind = ChildKind::parse(kind).unwrap();
        match what {
            // 0: x32 socket succeeded (bypass reproduced); 3: kernel without x32; 1: refused; 2: other.
            "wave2-x32" => {
                install_wave2();
                // SAFETY: socket(2) takes no pointer.
                let native =
                    unsafe { libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_DGRAM, 0) };
                if native != -1 || errno() != libc::EPERM {
                    return 4;
                }
                match x32_call(
                    x32::SOCKET,
                    libc::AF_INET.into(),
                    libc::SOCK_DGRAM.into(),
                    0,
                ) {
                    Ok(fd) => {
                        // SAFETY: closing the descriptor just returned.
                        unsafe { libc::close(fd as i32) };
                        0
                    }
                    Err(libc::ENOSYS) => 3,
                    Err(libc::EPERM) => 1,
                    Err(_) => 2,
                }
            }
            // Expected to die by SIGSYS (seccompiler's arch check); 0 = the call returned.
            "wave2-i386" => {
                install_wave2();
                let _ = int80_getpid();
                0
            }
            // Bit set = that x32 probe was not refused with EPERM.
            "x32" => {
                install(kind);
                let ppid = libc::c_long::from(
                    rustix::process::getppid().map_or(1, |p| p.as_raw_nonzero().get()),
                );
                let probes: [(libc::c_long, [libc::c_long; 3]); 6] = [
                    (
                        x32::SOCKET,
                        [libc::AF_INET.into(), libc::SOCK_DGRAM.into(), 0],
                    ),
                    (
                        x32::SOCKET,
                        [libc::AF_UNIX.into(), libc::SOCK_STREAM.into(), 0],
                    ),
                    (x32::CONNECT, [-1, 0, 0]),
                    (x32::KILL, [ppid, 0, 0]),
                    (x32::UNSHARE, [0, 0, 0]),
                    (x32::EXECVE, [0, 0, 0]),
                ];
                let mut bits = 0;
                for (i, (nr, a)) in probes.iter().enumerate() {
                    match x32_call(*nr, a[0], a[1], a[2]) {
                        Err(libc::EPERM) => {}
                        Ok(fd) => {
                            if *nr == x32::SOCKET {
                                // SAFETY: closing the descriptor just returned.
                                unsafe { libc::close(fd as i32) };
                            }
                            bits |= 1 << i;
                        }
                        Err(_) => bits |= 1 << i,
                    }
                }
                bits
            }
            // 0 = -EPERM from the guard; 1 = the call ran; 2 = something else.
            "i386" => {
                install(kind);
                match int80_getpid() {
                    r if r == -libc::EPERM => 0,
                    r if r > 0 => 1,
                    _ => 2,
                }
            }
            // The runtime self-test against the wave-2 filter: 0 = it flagged the x32 bypass (Check::X32).
            "wave2-selftest" => {
                install_wave2();
                if self_test_absent_world(ChildKind::Sim) & Check::X32 != 0 {
                    0
                } else {
                    1
                }
            }
            // The runtime self-test against the installed filter of `kind`: 0 = no x32 failure.
            "selftest" => {
                install(kind);
                if self_test_absent_world(kind) & Check::X32 == 0 {
                    0
                } else {
                    1
                }
            }
            // The installed allow-list keeps a working process and refuses the escapes (bit per failed probe).
            "live" => live(kind),
            // ADR-0013 §D2 escape matrix: a plugin worker's base filter, then its seal stacked on top (TSYNC).
            "seal" => seal_matrix(),
            _ => 100,
        }
    }

    /// [`self_test_with`] against a world and management socket that do not exist (the canary and socket checks
    /// fail as inconclusive and nothing is touched; only the call probes matter to the callers) and no sibling.
    fn self_test_absent_world(kind: ChildKind) -> u32 {
        let absent =
            std::env::temp_dir().join(format!("vn-selftest-absent-{}", std::process::id()));
        let ppid = rustix::process::getppid().map_or(1, |p| p.as_raw_nonzero().get());
        self_test_with(
            kind,
            &absent,
            &absent.join("mgmt.sock"),
            u32::try_from(ppid).unwrap_or(1),
            &[],
        )
    }

    /// 0 = as ADR-0013 §D2 requires. Bits: 1 the seal self-test passed before the seal (it must not: the base list
    /// allows `PROT_EXEC` for `dlopen`); 2 the seal failed; 4..64 a probe was not refused with `EPERM` after the
    /// seal (mmap, mprotect, pkey_mprotect, memfd_create, personality); 128 the seal self-test failed after the seal
    /// or the worker stopped working (threads, memory, data mappings). Exit codes carry 8 bits.
    fn seal_matrix() -> i32 {
        use vn_plugin_host::seal;
        // As vn-server's child mode does: the persona is read before the base filter refuses the query.
        seal::prepare();
        install(ChildKind::PluginWorker);
        let mut bits = 0;
        if seal::self_test().is_ok() {
            bits |= 1;
        }
        if seal::seal().is_err() {
            bits |= 2;
        }
        let rx = libc::PROT_READ | libc::PROT_EXEC;
        let anon = |prot| {
            // SAFETY: an anonymous private one-page mapping; unmapped by the caller.
            unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            }
        };
        let m = anon(rx);
        if m != libc::MAP_FAILED || errno() != libc::EPERM {
            bits |= 4;
        }
        let page = anon(libc::PROT_READ | libc::PROT_WRITE);
        if page == libc::MAP_FAILED {
            bits |= 128;
        } else {
            // SAFETY: our own page; a protection change affects nothing else.
            if unsafe { libc::mprotect(page, 4096, rx) } != -1 || errno() != libc::EPERM {
                bits |= 8;
            }
            // SAFETY: as above, default key.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_pkey_mprotect,
                    page,
                    4096usize,
                    libc::c_long::from(rx),
                    libc::c_long::from(-1_i32),
                )
            };
            if r != -1 || errno() != libc::EPERM {
                bits |= 16;
            }
            // SAFETY: unmapping our own page.
            unsafe { libc::munmap(page, 4096) };
        }
        // SAFETY: a static NUL-terminated name; a descriptor would be leaked only in a failing run.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_create, c"probe".as_ptr(), 0usize) };
        if fd != -1 || errno() != libc::EPERM {
            bits |= 32;
        }
        // SAFETY: personality takes an integer (READ_IMPLIES_EXEC); refused here.
        let p = unsafe { libc::syscall(libc::SYS_personality, 0x0040_0000usize) };
        if p != -1 || errno() != libc::EPERM {
            bits |= 64;
        }
        if seal::self_test().is_err() {
            bits |= 128;
        }
        if std::thread::spawn(|| 7).join().ok() != Some(7) {
            bits |= 128;
        }
        let v = vec![1u8; 32 << 20];
        if v.iter().map(|b| u64::from(*b)).sum::<u64>() != 32 << 20 {
            bits |= 128;
        }
        bits
    }

    /// ADR-0013 test (b): after the seal the four §D2 probes (and the persona switch) fail with `EPERM` on top of the
    /// worker's real base filter, the self-test agrees, and the worker keeps working; before the seal the self-test
    /// fails (it must see the base list's `PROT_EXEC` for what it is).
    #[test]
    fn a_sealed_plugin_worker_maps_no_executable_memory_and_keeps_working() {
        let s = spawn("seal");
        assert_eq!(
            s.code(),
            Some(0),
            "failed seal-matrix bits {:?} / signal {:?}",
            s.code(),
            s.signal()
        );
    }

    fn live(kind: ChildKind) -> i32 {
        install(kind);
        let mut bits = 0;
        // 1: threads still start and join (clone3 → ENOSYS → clone with CLONE_THREAD).
        if std::thread::spawn(|| 7).join().ok() != Some(7) {
            bits |= 1;
        }
        // 2: memory still grows.
        let v = vec![1u8; 64 << 20];
        if v.iter().map(|b| u64::from(*b)).sum::<u64>() != 64 << 20 {
            bits |= 2;
        }
        // 4: UDP sockets: edge yes, script no.
        // SAFETY: socket(2) takes no pointer; the descriptor is closed below.
        let udp = unsafe {
            libc::syscall(
                libc::SYS_socket,
                libc::AF_INET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
            )
        };
        let udp_errno = errno();
        if udp >= 0 {
            // SAFETY: closing the descriptor just returned.
            unsafe { libc::close(udp as i32) };
        }
        let want_udp = kind == ChildKind::Edge;
        if want_udp != (udp >= 0) || (!want_udp && udp_errno != libc::EPERM) {
            bits |= 4;
        }
        // 8: TCP never.
        // SAFETY: socket(2) takes no pointer.
        let tcp = unsafe { libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM, 0) };
        if tcp != -1 || errno() != libc::EPERM {
            bits |= 8;
        }
        // 16: kill(parent, 0) refused; kill(self, 0) allowed.
        let ppid = rustix::process::getppid().map_or(1, |p| p.as_raw_nonzero().get());
        // SAFETY: kill(pid, 0) delivers nothing.
        let kp = unsafe { libc::kill(ppid, 0) };
        let kp_errno = errno();
        let me = libc::pid_t::try_from(std::process::id()).unwrap();
        // SAFETY: as above, on ourselves.
        let ks = unsafe { libc::kill(me, 0) };
        if kp != -1 || kp_errno != libc::EPERM || ks != 0 {
            bits |= 16;
        }
        // 32: dumpable never comes back.
        // SAFETY: prctl(PR_SET_DUMPABLE, 1) takes no pointer.
        let d = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
        if d != -1 || errno() != libc::EPERM {
            bits |= 32;
        }
        // 64: no executable mappings.
        // SAFETY: an anonymous private mapping with no address hint; unmapped below if it succeeds.
        let m = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if m != libc::MAP_FAILED {
            // SAFETY: unmapping the mapping just created.
            unsafe { libc::munmap(m, 4096) };
            bits |= 64;
        }
        // 128: clone3 ENOSYS, unshare / setns EPERM.
        // SAFETY: clone3(NULL, 0) cannot create a task.
        let c3 = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                std::ptr::null_mut::<libc::c_void>(),
                0usize,
            )
        };
        let c3_errno = errno();
        // SAFETY: unshare(0) changes nothing.
        let un = unsafe { libc::syscall(libc::SYS_unshare, 0) };
        let un_errno = errno();
        if c3 != -1 || c3_errno != libc::ENOSYS || un != -1 || un_errno != libc::EPERM {
            bits |= 128;
        }
        bits
    }

    #[test]
    fn x32_bypass_reproduces_under_the_wave2_filter_and_every_installed_filter_refuses_it() {
        let wave2 = spawn("wave2-x32");
        match wave2.code() {
            Some(0) => {} // reproduced: x32 socket() succeeded under the wave-2 filter
            Some(3) => {
                eprintln!("kernel without CONFIG_X86_X32_ABI: the bypass cannot be reproduced here")
            }
            other => panic!(
                "wave-2 filter probe: unexpected {other:?} / {:?}",
                wave2.signal()
            ),
        }
        for k in ChildKind::START_ORDER {
            let s = spawn(&format!("x32:{}", k.name()));
            assert_eq!(
                s.code(),
                Some(0),
                "{k:?}: x32 probes not refused (bits {:?})",
                s.code()
            );
        }
    }

    /// T4code-7 / T4secu-5 regression: the wave-2 self-test probed native numbers only and reported a pass while
    /// x32 calls went through. The self-test must now fail the wave-2 filter (on a kernel with x32 the calls
    /// succeed; without it they return ENOSYS, not the guard's EPERM: both fail closed) and pass every installed
    /// filter.
    #[test]
    fn the_self_test_fails_the_x32_bypass_of_the_wave2_filter_and_passes_every_installed_filter() {
        let wave2 = spawn("wave2-selftest");
        assert_eq!(
            wave2.code(),
            Some(0),
            "self-test under the wave-2 filter did not flag x32 ({:?} / {:?})",
            wave2.code(),
            wave2.signal()
        );
        for k in ChildKind::START_ORDER {
            let s = spawn(&format!("selftest:{}", k.name()));
            assert_eq!(
                s.code(),
                Some(0),
                "{k:?}: self-test flagged x32 under the installed filter ({:?} / {:?})",
                s.code(),
                s.signal()
            );
        }
    }

    #[test]
    fn i386_calls_are_refused_by_the_guard_and_were_killed_by_the_wave2_arch_check() {
        let wave2 = spawn("wave2-i386");
        match wave2.signal() {
            Some(libc::SIGSYS) => {}
            Some(libc::SIGSEGV) => {
                eprintln!("kernel without IA32 emulation: int 0x80 faults; nothing to test");
                return;
            }
            other => panic!("wave-2 int 0x80: {other:?} / {:?}", wave2.code()),
        }
        for k in ChildKind::START_ORDER {
            let s = spawn(&format!("i386:{}", k.name()));
            assert_eq!(
                s.code(),
                Some(0),
                "{k:?}: int 0x80 not refused ({:?} / {:?})",
                s.code(),
                s.signal()
            );
        }
    }

    #[test]
    fn installed_allow_lists_keep_a_working_process_and_refuse_escapes() {
        for k in [ChildKind::Edge, ChildKind::Sim] {
            let s = spawn(&format!("live:{}", k.name()));
            assert_eq!(
                s.code(),
                Some(0),
                "{k:?}: failed probe bits {:?} / {:?}",
                s.code(),
                s.signal()
            );
        }
    }
}
