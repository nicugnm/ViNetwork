// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-it-no-landlock PROGRAM [ARGS...]`: runs PROGRAM as if the kernel had no Landlock (test helper for the M2 exit
//! criterion "no Landlock, single uid refuses public exposure", contracts §6 M2 row, TD4, RES-6).
//!
//! It installs a seccomp filter (through `seccompiler`'s safe API, which also sets no-new-privs) that makes the three
//! Landlock system calls fail with `ENOSYS`, exactly what a kernel built without Landlock returns, and then execs
//! PROGRAM. Seccomp filters are inherited across `fork` and kept across `execve`, so every child the supervisor
//! re-executes sees the same kernel. The uid is not changed: every child runs under the caller's single uid, the
//! "single uid" half of the criterion. The filter allows every other call, so the program's own sandbox (its own
//! seccomp filters, stacked under this one) still applies.
//!
//! Linux only; on other systems it exits 2.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::collections::BTreeMap;
    use std::os::unix::process::CommandExt;
    use std::process::ExitCode;

    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

    // landlock_create_ruleset, landlock_add_rule, landlock_restrict_self: 444..=446 in the unified syscall table
    // every Linux architecture shares for calls added since 5.1.
    const LANDLOCK: [i64; 3] = [444, 445, 446];
    // ENOSYS on Linux (asm-generic and x86).
    const ENOSYS: u32 = 38;

    let mut args = std::env::args_os().skip(1);
    let Some(program) = args.next() else {
        eprintln!("usage: vn-it-no-landlock PROGRAM [ARGS...]");
        return ExitCode::from(2);
    };
    let arch = match TargetArch::try_from(std::env::consts::ARCH) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("vn-it-no-landlock: unsupported architecture: {e}");
            return ExitCode::from(2);
        }
    };
    let rules = LANDLOCK
        .iter()
        .map(|n| (*n, Vec::new()))
        .collect::<BTreeMap<_, _>>();
    let filter = match SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(ENOSYS),
        arch,
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("vn-it-no-landlock: filter: {e}");
            return ExitCode::from(2);
        }
    };
    let bpf: BpfProgram = match filter.try_into() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("vn-it-no-landlock: compile: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = seccompiler::apply_filter(&bpf) {
        eprintln!("vn-it-no-landlock: install: {e}");
        return ExitCode::from(2);
    }
    let err = std::process::Command::new(&program).args(args).exec();
    eprintln!(
        "vn-it-no-landlock: exec {}: {err}",
        program.to_string_lossy()
    );
    ExitCode::from(127)
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("vn-it-no-landlock: Linux only");
    std::process::ExitCode::from(2)
}
