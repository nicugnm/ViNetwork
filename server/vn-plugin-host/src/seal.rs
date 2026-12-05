// SPDX-License-Identifier: MIT OR Apache-2.0
//! The worker seal (ADR-0013 §D1-§D2): after the last plugin load, no new executable memory for the rest of the
//! worker's life.
//!
//! The worker's base sandbox (vn-server `sandbox.rs`, `ChildKind::PluginWorker`) lets `mmap` and `mprotect` take
//! `PROT_EXEC`, because `dlopen` maps the sealed plugin images executable. Once every plugin is loaded,
//! [`seal`] installs a **second** seccomp filter on every thread (`SECCOMP_FILTER_FLAG_TSYNC`; a TSYNC failure is a
//! seal failure). Every attached filter runs on each call and the most restrictive answer wins (ADR-0013 S1
//! [ASSUMED], checked below at run time), so this filter can only narrow the base one. It returns `EPERM` for:
//!
//! | call | when |
//! |---|---|
//! | `mmap`, `mprotect`, `pkey_mprotect` | `prot & PROT_EXEC` (S3: the calls that set protections) |
//! | `shmat` | `shmflg & SHM_EXEC` (S3) |
//! | `memfd_create` | always (a fresh memfd is the way to map new code from bytes) |
//! | `personality` | any argument but `0xffffffff` (the query): `READ_IMPLIES_EXEC` would make every later `PROT_READ` mapping executable without `PROT_EXEC` in the call this filter sees |
//! | anything on a foreign architecture, any x32 number (x86_64) | always (the call numbers above would not match there) |
//!
//! Everything else passes to the base filter. `mremap` and `madvise` cannot add `PROT_EXEC` (S3 [ASSUMED]); the base
//! allow-list of a worker has no `pkey_mprotect`, `shmat`, `memfd_create`, `personality`, `remap_file_pages`,
//! `io_uring_*`, `execve*` or `process_vm_writev` (vn-server's sandbox tests check that list against this one). The
//! seal is installed in the dev layout too (no base filter there), so a plugin that needs executable memory after
//! start fails in development as it would in production.
//!
//! Before the filter: the **warm-up** loads `libgcc_s.so.1` (`RTLD_NOW | RTLD_NODELETE`, if present), which glibc
//! would otherwise `dlopen` lazily for unwinding in `pthread_cancel`, `pthread_exit` and `backtrace` (S4 [ASSUMED]).
//! Plugins are loaded with `RTLD_NOW` (`crate::table`), so a missing symbol fails at load, not after the seal.
//!
//! After the filter, the **self-test** ([`self_test`]) must see each probe fail (`EPERM` or any other failure):
//! `mmap(PROT_READ | PROT_EXEC)` of an anonymous page; `mprotect` of a fresh read-write page to `PROT_READ |
//! PROT_EXEC`; `pkey_mprotect` of that page with `PROT_EXEC`; `memfd_create`. Two checks beyond the ADR's four:
//!
//! - the **persona**: `READ_IMPLIES_EXEC` must be off (read at worker start by [`prepare`], before the base filter
//!   refuses the query) and switching it on must be refused;
//! - the **executable mappings made before the seal** (W8secu-1, [`scan_maps`]): the filter stops new ones, so the
//!   ones that exist must be fixed code. Every executable mapping must be neither writable nor shared (a shared one
//!   can be aliased writable with `mremap`), and if it maps a file, the file must be one the worker cannot change: a
//!   sealed plugin image it verified (`/memfd:`, matched by device and inode, [`record_image`]), the worker's own
//!   executable, or a file in a system library directory (read-only to the worker: Landlock in the child layout,
//!   root-owned files in development). A deleted file, another memfd or a file anywhere else (say the plugin's own
//!   data directory, which it may still write through a descriptor it kept) fails the seal. Anonymous read-execute
//!   mappings pass: nothing can make them writable again without dropping `PROT_EXEC`. The scan runs after the filter,
//!   so the set it reads can only shrink. `/proc/self/maps` is opened by [`prepare`] before the sandbox closes `/proc`.
//!
//! A probe that succeeds or a check that cannot run fails the seal: the worker answers `Sealed { ok: false }` and
//! exits; the host refuses its plugins (`plugin.seal_failed`, one record per plugin).
//!
//! **Fault injection (tests only).** `VN_PLUGIN_SEAL_FAULT=skip-filter` in the worker's environment skips the filter,
//! so the self-test must catch it and the seal must fail. It can only make the seal fail (never pass), and
//! vn-server's child layout rebuilds every child's environment from an allow-list without it.
#![allow(unsafe_code)]

use vn_plugin::ipc::SealCheck;

/// The environment variable of the fault injection (see the module docs).
pub const FAULT_ENV: &str = "VN_PLUGIN_SEAL_FAULT";

/// `READ_IMPLIES_EXEC` (linux/personality.h).
pub const READ_IMPLIES_EXEC: u32 = 0x0040_0000;
/// The `personality` argument that only queries the persona.
pub const PERSONALITY_QUERY: u32 = 0xffff_ffff;

// classic BPF (linux/bpf_common.h, linux/filter.h)
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
#[cfg(target_arch = "x86_64")]
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;
// struct seccomp_data { int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6]; } (little-endian targets: the
// low half of args[i] is at 16 + 8 i)
const DATA_NR: u32 = 0;
const DATA_ARCH: u32 = 4;
const fn data_arg_low(i: u32) -> u32 {
    16 + 8 * i
}

/// `AUDIT_ARCH_*` of the build target (linux/audit.h).
#[cfg(target_arch = "x86_64")]
pub const AUDIT_ARCH_NATIVE: u32 = 62 | 0x8000_0000 | 0x4000_0000;
/// `AUDIT_ARCH_*` of the build target.
#[cfg(target_arch = "aarch64")]
pub const AUDIT_ARCH_NATIVE: u32 = 183 | 0x8000_0000 | 0x4000_0000;
/// Unsupported target: [`program`] is refused, so the seal fails closed.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const AUDIT_ARCH_NATIVE: u32 = 0;
/// `__X32_SYSCALL_BIT`.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}
const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}
const fn ret_errno(errno: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | (errno as u32 & 0xffff)
}
const RET_EPERM: u32 = ret_errno(libc::EPERM);

/// A system call number as the filter compares it (every Linux number fits in 32 bits).
fn nr(n: libc::c_long) -> Result<u32, String> {
    u32::try_from(n).map_err(|_| format!("system call number {n} out of range"))
}

/// The seal filter (see the module docs). Relative jumps only; checked by the tests below.
pub fn program() -> Result<Vec<libc::sock_filter>, String> {
    if AUDIT_ARCH_NATIVE == 0 {
        return Err("no seal filter for this architecture".to_owned());
    }
    let mut p = vec![
        stmt(BPF_LD | BPF_W | BPF_ABS, DATA_ARCH),
        jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_NATIVE, 1, 0),
        stmt(BPF_RET | BPF_K, RET_EPERM),
        stmt(BPF_LD | BPF_W | BPF_ABS, DATA_NR),
    ];
    #[cfg(target_arch = "x86_64")]
    p.extend([
        jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 0, 1),
        stmt(BPF_RET | BPF_K, RET_EPERM),
    ]);
    // Dispatch (6 jumps + allow), then three argument blocks of 3 instructions each, then the refusal:
    //   base+0..=5  jeq mmap | mprotect | pkey_mprotect → PROT; shmat → SHM; personality → PERS; memfd_create → DENY
    //   base+6      ret ALLOW
    //   PROT  = base+7:  ld args[2]; jset PROT_EXEC → DENY; ret ALLOW
    //   SHM   = base+10: ld args[2]; jset SHM_EXEC → DENY; ret ALLOW
    //   PERS  = base+13: ld args[0]; jeq QUERY → ALLOW (next) else DENY; ret ALLOW
    //   DENY  = base+16: ret EPERM
    let calls: [(libc::c_long, usize); 6] = [
        (libc::SYS_mmap, 7),
        (libc::SYS_mprotect, 7),
        (libc::SYS_pkey_mprotect, 7),
        (libc::SYS_shmat, 10),
        (libc::SYS_personality, 13),
        (libc::SYS_memfd_create, 16),
    ];
    for (i, (call, target)) in calls.iter().enumerate() {
        // From instruction base+i the next one is base+i+1: jt = target - (i + 1).
        let jt = u8::try_from(target.saturating_sub(i + 1)).map_err(|_| "jump too far")?;
        p.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr(*call)?, jt, 0));
    }
    let prot_exec = u32::try_from(libc::PROT_EXEC).map_err(|_| "PROT_EXEC")?;
    let shm_exec = u32::try_from(libc::SHM_EXEC).map_err(|_| "SHM_EXEC")?;
    p.extend([
        stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_ALLOW),
        // PROT (base+7): DENY is base+16, the jset at base+8 → jt = 16 - 9 = 7.
        stmt(BPF_LD | BPF_W | BPF_ABS, data_arg_low(2)),
        jump(BPF_JMP | BPF_JSET | BPF_K, prot_exec, 7, 0),
        stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_ALLOW),
        // SHM (base+10): the jset at base+11 → jt = 16 - 12 = 4.
        stmt(BPF_LD | BPF_W | BPF_ABS, data_arg_low(2)),
        jump(BPF_JMP | BPF_JSET | BPF_K, shm_exec, 4, 0),
        stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_ALLOW),
        // PERS (base+13): the query passes (jt = 0 → base+15), anything else → DENY (jf = 16 - 15 = 1).
        stmt(BPF_LD | BPF_W | BPF_ABS, data_arg_low(0)),
        jump(BPF_JMP | BPF_JEQ | BPF_K, PERSONALITY_QUERY, 0, 1),
        stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_ALLOW),
        // DENY (base+16).
        stmt(BPF_RET | BPF_K, RET_EPERM),
    ]);
    Ok(p)
}

/// What [`prepare`] read before the sandbox closed it.
struct Prepared {
    /// The persona (`None`: the query was refused, which fails the seal).
    persona: Option<u32>,
    /// `/proc/self/maps`, open (`None`: it could not be opened, which fails the seal).
    maps: Option<std::sync::Mutex<std::fs::File>>,
    /// The worker's own executable (`/proc/self/exe`).
    exe: Option<std::path::PathBuf>,
}

static PREPARED: std::sync::OnceLock<Prepared> = std::sync::OnceLock::new();

/// The `(major, minor, inode)` of every sealed plugin image this worker verified and loaded ([`record_image`]).
static IMAGES: std::sync::Mutex<Vec<(u64, u64, u64)>> = std::sync::Mutex::new(Vec::new());

/// Reads, once, what the seal needs from `/proc` and the persona (call before the base sandbox: vn-server's child
/// mode does before Landlock; [`crate::worker::run`] calls it as a fallback, which is enough without a sandbox).
pub fn prepare() {
    let _ = PREPARED.get_or_init(|| Prepared {
        persona: query_persona(),
        maps: std::fs::File::open("/proc/self/maps")
            .ok()
            .map(std::sync::Mutex::new),
        exe: std::fs::read_link("/proc/self/exe").ok(),
    });
}

/// Records a verified sealed image (a plugin or one of its dependencies) the worker maps: its executable mappings
/// pass the pre-seal scan.
pub fn record_image(fd: std::os::fd::BorrowedFd<'_>) {
    use std::os::fd::AsRawFd as _;
    let mut st = core::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes one `struct stat` into `st` for a descriptor the caller holds open.
    if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return;
    }
    // SAFETY: fstat succeeded, so `st` is initialised.
    let st = unsafe { st.assume_init() };
    let id = (
        u64::from(libc::major(st.st_dev)),
        u64::from(libc::minor(st.st_dev)),
        st.st_ino,
    );
    let mut v = IMAGES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !v.contains(&id) {
        v.push(id);
    }
}

/// System library directories (the worker's read-only Landlock rules, vn-server `sandbox::SYSTEM_LIBRARY_DIRS`;
/// [ASSUMED] FHS / Debian multiarch layout). A file mapped executable must be in one of them, be a sealed image or
/// be the worker's own executable.
pub const SYSTEM_LIBRARY_DIRS: [&str; 4] = ["/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/"];

/// Largest `/proc/self/maps` the scan reads `[INVENTED]` (a worker has a few hundred mappings).
const MAX_MAPS: usize = 4 << 20;

/// Why [`scan_maps`] refused a mapping.
fn bad_mapping(
    line: &str,
    images: &[(u64, u64, u64)],
    exe: Option<&std::path::Path>,
) -> Option<&'static str> {
    let mut f = line.splitn(6, ' ');
    let (_range, perms, _off, dev, inode) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
    let path = f.next().unwrap_or("").trim_start();
    let p = perms.as_bytes();
    if p.get(2) != Some(&b'x') {
        return None;
    }
    if p.get(1) == Some(&b'w') {
        return Some("writable and executable");
    }
    if p.get(3) == Some(&b's') {
        return Some("shared and executable");
    }
    if !path.starts_with('/') {
        // Anonymous (or a kernel-named region such as [vdso]): fixed code once the filter is in force.
        return None;
    }
    if path.starts_with("/memfd:") {
        let (maj, min) = dev.split_once(':')?;
        let id = (
            u64::from_str_radix(maj, 16).ok()?,
            u64::from_str_radix(min, 16).ok()?,
            inode.parse::<u64>().ok()?,
        );
        return (!images.contains(&id)).then_some("a memfd that is not a verified sealed image");
    }
    if path.ends_with(" (deleted)") {
        return Some("a deleted file");
    }
    if exe.is_some_and(|e| e.as_os_str() == path)
        || SYSTEM_LIBRARY_DIRS.iter().any(|d| path.starts_with(d))
    {
        return None;
    }
    Some("a file outside the system library directories")
}

/// The pre-seal scan (W8secu-1, see the module docs): `Err` names the first offending mapping (refused, logged).
pub fn scan_maps() -> Result<(), String> {
    use std::io::{Read as _, Seek as _};
    let prepared = PREPARED.get().ok_or("the seal was not prepared")?;
    let maps = prepared
        .maps
        .as_ref()
        .ok_or("/proc/self/maps was not opened before the sandbox")?;
    let mut f = maps
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f.rewind().map_err(|e| format!("/proc/self/maps: {e}"))?;
    let mut text = String::new();
    (&mut *f)
        .take(
            u64::try_from(MAX_MAPS)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_string(&mut text)
        .map_err(|e| format!("/proc/self/maps: {e}"))?;
    if text.len() > MAX_MAPS {
        return Err("/proc/self/maps larger than the scan reads".to_owned());
    }
    let images = IMAGES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    for line in text.lines() {
        if let Some(why) = bad_mapping(line, &images, prepared.exe.as_deref()) {
            return Err(format!("executable mapping {why}: {line}"));
        }
    }
    Ok(())
}

fn query_persona() -> Option<u32> {
    // SAFETY: personality(0xffffffff) only reads the persona; it takes no pointer.
    let r = unsafe {
        libc::syscall(
            libc::SYS_personality,
            libc::c_ulong::from(PERSONALITY_QUERY),
        )
    };
    u32::try_from(r).ok()
}

/// Loads what glibc would `dlopen` lazily after the seal (S4): `libgcc_s.so.1`, if the system has it.
pub fn warm_up() {
    // SAFETY: dlopen of a system library by its soname; RTLD_NODELETE keeps it mapped for the process's life. Its
    // constructors run here, before the seal, like every library the plugins pull in.
    let h = unsafe {
        libc::dlopen(
            c"libgcc_s.so.1".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_NODELETE,
        )
    };
    if h.is_null() {
        tracing::debug!(
            "seal warm-up: libgcc_s.so.1 not loaded (absent); unwinding helpers may fail after the seal"
        );
    }
}

/// Installs the seal filter on every thread (no-new-privs first, which TSYNC carries to every thread).
pub fn install() -> Result<(), String> {
    let mut prog = program()?;
    let fprog = libc::sock_fprog {
        len: u16::try_from(prog.len()).map_err(|_| "seal filter too long")?,
        filter: prog.as_mut_ptr(),
    };
    let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only and only narrows this process.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) } != 0 {
        return Err(format!("no_new_privs: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `fprog` points at `prog`, which outlives the call; the kernel copies the program.
    let r = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::c_ulong::from(libc::SECCOMP_SET_MODE_FILTER),
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &raw const fprog,
        )
    };
    match r {
        0 => Ok(()),
        -1 => Err(format!("seccomp: {}", std::io::Error::last_os_error())),
        // TSYNC: the id of a thread whose filter tree diverged (it installed its own filter).
        tid => Err(format!(
            "seccomp TSYNC: thread {tid} cannot be synchronised"
        )),
    }
}

fn page() -> usize {
    // SAFETY: sysconf only reads a system value.
    usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096)
}

fn anon(prot: libc::c_int) -> Option<*mut libc::c_void> {
    // SAFETY: an anonymous private mapping at an address the kernel chooses; nothing else refers to it.
    let p = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            page(),
            prot,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    (p != libc::MAP_FAILED).then_some(p)
}

fn unmap(p: *mut libc::c_void) {
    // SAFETY: `p` is a one-page mapping this module created and nobody else uses.
    let _ = unsafe { libc::munmap(p, page()) };
}

/// The self-test (see the module docs): `Ok` only if every probe failed as it must; else the first failed check
/// (every failure is logged).
pub fn self_test() -> Result<(), SealCheck> {
    let mut failed: Vec<SealCheck> = Vec::new();
    let exec = libc::PROT_READ | libc::PROT_EXEC;
    if let Some(p) = anon(exec) {
        unmap(p);
        failed.push(SealCheck::MmapExec);
    }
    match anon(libc::PROT_READ | libc::PROT_WRITE) {
        None => {
            // The probes below cannot run: fail closed.
            failed.push(SealCheck::MprotectExec);
            failed.push(SealCheck::PkeyMprotectExec);
        }
        Some(p) => {
            // SAFETY: `p` is our own one-page mapping; changing its protection affects nothing else.
            if unsafe { libc::mprotect(p, page(), exec) } == 0 {
                failed.push(SealCheck::MprotectExec);
            }
            // SAFETY: as above; pkey -1 is the default key (no key allocation).
            let r = unsafe {
                libc::syscall(
                    libc::SYS_pkey_mprotect,
                    p,
                    page(),
                    libc::c_long::from(exec),
                    libc::c_long::from(-1_i32),
                )
            };
            if r == 0 {
                failed.push(SealCheck::PkeyMprotectExec);
            }
            unmap(p);
        }
    }
    // SAFETY: memfd_create with a static NUL-terminated name; a descriptor it returns is closed at once.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"vn-seal-probe".as_ptr(),
            libc::c_ulong::from(libc::MFD_CLOEXEC),
        )
    };
    if fd >= 0 {
        if let Ok(fd) = libc::c_int::try_from(fd) {
            // SAFETY: the descriptor was just created here and nobody else owns it.
            let _ = unsafe { libc::close(fd) };
        }
        failed.push(SealCheck::MemfdExec);
    }
    let persona = match PREPARED.get() {
        Some(p) => p.persona,
        None => query_persona(),
    };
    let persona_bad = match persona {
        None => true,
        Some(p) => p & READ_IMPLIES_EXEC != 0,
    };
    // Switching READ_IMPLIES_EXEC on must be refused (by this filter or the base one).
    let on = persona.unwrap_or(0) | READ_IMPLIES_EXEC;
    // SAFETY: personality takes an integer; if the switch succeeds the old persona is restored at once.
    let r = unsafe { libc::syscall(libc::SYS_personality, libc::c_ulong::from(on)) };
    if r != -1 {
        if let Ok(old) = libc::c_ulong::try_from(r) {
            // SAFETY: as above.
            let _ = unsafe { libc::syscall(libc::SYS_personality, old) };
        }
    }
    if persona_bad || r != -1 {
        failed.push(SealCheck::ReadImpliesExec);
    }
    if let Err(e) = scan_maps() {
        tracing::error!(error = %e, "plugin worker seal: an executable mapping made before the seal could change");
        failed.push(SealCheck::ExecMappings);
    }
    for c in &failed {
        tracing::error!(
            check = c.name(),
            "plugin worker seal self-test: probe not refused"
        );
    }
    match failed.first() {
        None => Ok(()),
        Some(c) => Err(*c),
    }
}

/// Seals this process: the filter (unless the test-only fault injection skips it), then the self-test (which also
/// scans the executable mappings made before the seal).
pub fn seal() -> Result<(), SealCheck> {
    prepare();
    warm_up();
    let skip = std::env::var(FAULT_ENV).is_ok_and(|v| v == "skip-filter");
    if skip {
        tracing::warn!(
            env = FAULT_ENV,
            "seal filter skipped (test fault injection): the self-test must fail"
        );
    } else if let Err(e) = install() {
        tracing::error!(error = %e, "plugin worker seal filter not installed");
        return Err(SealCheck::Install);
    }
    self_test()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the program on one `seccomp_data` the way the kernel does (classic BPF subset used here).
    fn run(p: &[libc::sock_filter], nr: u32, arch: u32, args: [u64; 6]) -> u32 {
        let mut data = Vec::new();
        data.extend_from_slice(&nr.to_le_bytes());
        data.extend_from_slice(&arch.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        for a in args {
            data.extend_from_slice(&a.to_le_bytes());
        }
        let mut acc = 0u32;
        let mut pc = 0usize;
        loop {
            let i = p[pc];
            match i.code {
                c if c == BPF_LD | BPF_W | BPF_ABS => {
                    let o = i.k as usize;
                    acc = u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
                    pc += 1;
                }
                c if c == BPF_RET | BPF_K => return i.k,
                c if c & 0x07 == BPF_JMP => {
                    let taken = match c & 0xf0 {
                        x if x == BPF_JEQ => acc == i.k,
                        #[cfg(target_arch = "x86_64")]
                        x if x == BPF_JGE => acc >= i.k,
                        x if x == BPF_JSET => acc & i.k != 0,
                        other => panic!("unexpected jump {other:#x}"),
                    };
                    pc += 1 + usize::from(if taken { i.jt } else { i.jf });
                }
                other => panic!("unexpected instruction {other:#x}"),
            }
        }
    }

    fn n(c: libc::c_long) -> u32 {
        u32::try_from(c).unwrap()
    }

    #[test]
    fn the_seal_filter_refuses_exactly_the_executable_mappings() {
        let p = program().unwrap();
        let allow = libc::SECCOMP_RET_ALLOW;
        let a = AUDIT_ARCH_NATIVE;
        let rx = (libc::PROT_READ | libc::PROT_EXEC) as u64;
        let rw = (libc::PROT_READ | libc::PROT_WRITE) as u64;
        for call in [libc::SYS_mmap, libc::SYS_mprotect, libc::SYS_pkey_mprotect] {
            assert_eq!(
                run(&p, n(call), a, [0, 4096, rx, 0, 0, 0]),
                RET_EPERM,
                "{call}"
            );
            assert_eq!(run(&p, n(call), a, [0, 4096, rw, 0, 0, 0]), allow, "{call}");
            // The kernel reads `int prot`: a PROT_EXEC bit in the low half is caught whatever the high half says.
            assert_eq!(
                run(&p, n(call), a, [0, 4096, (1 << 40) | rx, 0, 0, 0]),
                RET_EPERM
            );
        }
        let shm_exec = libc::SHM_EXEC as u64;
        assert_eq!(
            run(&p, n(libc::SYS_shmat), a, [1, 0, shm_exec, 0, 0, 0]),
            RET_EPERM
        );
        assert_eq!(run(&p, n(libc::SYS_shmat), a, [1, 0, 0, 0, 0, 0]), allow);
        assert_eq!(run(&p, n(libc::SYS_memfd_create), a, [0; 6]), RET_EPERM);
        assert_eq!(
            run(
                &p,
                n(libc::SYS_personality),
                a,
                [u64::from(PERSONALITY_QUERY), 0, 0, 0, 0, 0]
            ),
            allow
        );
        assert_eq!(
            run(
                &p,
                n(libc::SYS_personality),
                a,
                [u64::from(READ_IMPLIES_EXEC), 0, 0, 0, 0, 0]
            ),
            RET_EPERM
        );
        assert_eq!(run(&p, n(libc::SYS_personality), a, [0; 6]), RET_EPERM);
        // Everything else passes to the base filter.
        for call in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_munmap,
            libc::SYS_futex,
        ] {
            assert_eq!(run(&p, n(call), a, [0; 6]), allow);
        }
        // A foreign architecture (i386 `int 0x80`: other numbers) is refused outright.
        assert_eq!(
            run(&p, n(libc::SYS_read), 3 | 0x4000_0000, [0; 6]),
            RET_EPERM
        );
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            run(
                &p,
                n(libc::SYS_mmap) | 0x4000_0000,
                a,
                [0, 4096, rw, 0, 0, 0]
            ),
            RET_EPERM
        );
        assert!(p.len() < 64);
    }

    /// W8secu-1: the pre-seal scan of `/proc/self/maps` lines.
    #[test]
    fn the_map_scan_refuses_changeable_executable_mappings() {
        let images = [(0, 1, 77)];
        let exe = std::path::Path::new("/opt/vn/vn-server");
        let ok = [
            "55d0-55d1 r-xp 00001000 fd:01 1234 /opt/vn/vn-server",
            "7f00-7f01 r-xp 00000000 fd:01 99 /usr/lib/x86_64-linux-gnu/libc.so.6",
            "7f00-7f01 r-xp 00000000 fd:01 98 /lib/x86_64-linux-gnu/libgcc_s.so.1",
            "7f00-7f01 r-xp 00000000 00:01 77 /memfd:vn-plugin-probe (deleted)",
            "7f00-7f01 r-xp 00000000 00:00 0 ",
            "7ffd-7ffe r-xp 00000000 00:00 0 [vdso]",
            "7f00-7f01 rw-p 00000000 00:00 0 [heap]",
            "7f00-7f01 rw-s 00000000 00:01 5 /memfd:shared-data (deleted)",
            "7f00-7f01 r--p 00000000 fd:01 1 /home/x/data/plugins/p/notes",
        ];
        for l in ok {
            assert_eq!(bad_mapping(l, &images, Some(exe)), None, "{l}");
        }
        let bad = [
            "7f00-7f01 rwxp 00000000 00:00 0 ",
            "7f00-7f01 r-xs 00000000 00:01 5 /memfd:jit (deleted)",
            "7f00-7f01 r-xs 00000000 00:00 0 /dev/zero (deleted)",
            "7f00-7f01 r-xp 00000000 00:01 78 /memfd:vn-plugin-probe (deleted)",
            "7f00-7f01 r-xp 00000000 fd:01 1 /home/x/data/plugins/p/code.so",
            "7f00-7f01 r-xp 00000000 fd:01 1 /usr/lib/libz.so.1 (deleted)",
            "7f00-7f01 r-xp 00000000 fd:01 1 /opt/vn/vn-server-other",
            "7f00-7f01 r-xp 00000000 fd:01 1 /usr/libexec-like/../lib/x.so",
        ];
        for l in &bad[..7] {
            assert!(bad_mapping(l, &images, Some(exe)).is_some(), "{l}");
        }
        // A path is only trusted by its directory prefix: `..` never appears in a mapped path the kernel prints, and
        // a prefix that is not a system directory is refused.
        assert!(bad_mapping(bad[7], &images, Some(exe)).is_some());
        // Without a known executable, the worker's own binary is not trusted by accident.
        assert!(bad_mapping(ok[0], &images, None).is_some());
    }
}
