// SPDX-License-Identifier: MIT OR Apache-2.0
//! The fault-injection probe plugin of vn-plugin-host's integration tests (test-only). It implements
//! `acme:probe/probe` with a hand-written dispatcher so it can misbehave on purpose: malformed results, crashes,
//! hangs, stalls, garbage on the IPC socket and arbitrary host calls.
#![allow(unsafe_code)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use vn_plugin_sdk::rt::{self, Completion, Ctx, Reader, Reply, Status, Wire};

mod generated {
    include!(concat!(env!("OUT_DIR"), "/probe.rs"));
}

pub use generated::{FUNCTIONS, SCHEMA_HASH};

/// The interface path.
pub const IFACE: &str = "acme:probe/probe";

static COUNT: AtomicU32 = AtomicU32::new(0);
static HUNG: Mutex<Vec<Completion>> = Mutex::new(Vec::new());

struct Probe;

fn decode_one<T: Wire>(args: &[u8]) -> Option<T> {
    let mut r = Reader::new(args);
    let v = T::decode(&mut r).ok()?;
    r.finish().ok()?;
    Some(v)
}

/// `ctx-view` (a record encodes as its fields in order: the tuple form).
type CtxView = (String, String, u32, u32, u32);

fn view(ctx: &Ctx) -> CtxView {
    let side = match ctx.side {
        rt::Side::Client => 0,
        rt::Side::Sim => 1,
        rt::Side::Service => 2,
        rt::Side::Framework => vn_plugin_sdk::abi::side::FRAMEWORK,
        rt::Side::Other(v) => v,
    };
    (
        ctx.call_id.clone(),
        ctx.idem.clone(),
        side,
        ctx.deadline_ms,
        ctx.attempt,
    )
}

/// Writes bytes that are not a frame on the worker's IPC socket (a hostile worker).
#[cfg(unix)]
fn garbage() {
    let junk = [
        0x10u8, 0, 0, 0, 0xEE, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    ];
    let fd = std::env::var("VN_PLUGIN_WORKER_FD")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(3);
    // SAFETY: a test plugin deliberately writing to its worker's socket descriptor; `junk` is valid for reads of its
    // length.
    let _ = unsafe { libc::write(fd, junk.as_ptr().cast(), junk.len()) };
}

#[cfg(not(unix))]
fn garbage() {}

/// Stops the whole process; it continues only on SIGCONT (the host kills it instead).
#[cfg(unix)]
fn freeze() {
    // SAFETY: raise only signals this process.
    let _ = unsafe { libc::raise(libc::SIGSTOP) };
}

#[cfg(not(unix))]
fn freeze() {}

/// Maps a fresh read-write page and asks for `PROT_EXEC` on it (what a JIT does): 0 if that worked, else the errno.
#[cfg(unix)]
fn map_exec() -> i32 {
    let errno = || std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
    // SAFETY: an anonymous private page at an address the kernel chooses; unmapped below.
    let p = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return errno();
    }
    // SAFETY: our own page; a protection change affects nothing else.
    let r = if unsafe { libc::mprotect(p, 4096, libc::PROT_READ | libc::PROT_EXEC) } == 0 {
        0
    } else {
        errno()
    };
    // SAFETY: unmapping the page mapped above.
    let _ = unsafe { libc::munmap(p, 4096) };
    r
}

#[cfg(not(unix))]
fn map_exec() -> i32 {
    -1
}

/// With `VN_PROBE_RWX_AT_INIT=1` in the worker's environment, maps a read-write-execute page at load (before the
/// seal) and keeps it: the code a plugin could still rewrite after the seal (W8secu-1).
#[cfg(unix)]
fn rwx_at_init() {
    if std::env::var("VN_PROBE_RWX_AT_INIT").as_deref() != Ok("1") {
        return;
    }
    // SAFETY: an anonymous private page, deliberately kept for the life of the worker.
    let _ = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
}

#[cfg(not(unix))]
fn rwx_at_init() {}

impl rt::Dispatch for Probe {
    fn invoke(&self, fn_index: u32, ctx: Ctx, args: &[u8], done: Completion) -> Status {
        let Some(name) = FUNCTIONS
            .get(usize::try_from(fn_index).unwrap_or(usize::MAX))
            .copied()
        else {
            done.cancel();
            return Status::NOT_FOUND;
        };
        COUNT.fetch_add(1, Ordering::SeqCst);
        match name {
            "echo" => {
                let Some(text) = decode_one::<String>(args) else {
                    done.cancel();
                    return Status::INVALID;
                };
                Reply::<String>::new(done).send(text);
            }
            "malformed" => done.complete(Status::OK, &[1, 2]),
            "out-of-range" => Reply::<u8>::new(done).send(0),
            "crash" => std::process::abort(),
            "hang" => {
                if let Ok(mut h) = HUNG.lock() {
                    h.push(done);
                }
            }
            "stall" => loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            },
            "host-call" => {
                let Some(func) = decode_one::<String>(args) else {
                    done.cancel();
                    return Status::INVALID;
                };
                let st = match rt::host().call(Some(&ctx), &func, &[]) {
                    Ok(_) => 0,
                    Err(s) => s.0,
                };
                Reply::<i32>::new(done).send(st);
            }
            "garbage" => {
                garbage();
                Reply::<u32>::new(done).send(1);
            }
            "count" => Reply::<u32>::new(done).send(COUNT.load(Ordering::SeqCst)),
            "ctx-echo" => Reply::<CtxView>::new(done).send(view(&ctx)),
            "map-exec" => Reply::<i32>::new(done).send(map_exec()),
            "player-echo" => Reply::<(u32, u32)>::new(done).send((
                u32::try_from(ctx.player.unwrap_or(0)).unwrap_or(u32::MAX),
                u32::try_from(ctx.session.unwrap_or(0)).unwrap_or(u32::MAX),
            )),
            "crash-once" => {
                if ctx.attempt == 0 {
                    std::process::abort();
                }
                Reply::<CtxView>::new(done).send(view(&ctx));
            }
            "complete-then-fail" => {
                Reply::<u32>::new(done).send(7);
                return Status::INVALID;
            }
            "freeze" => {
                freeze();
                Reply::<u32>::new(done).send(0);
            }
            "sink" => {
                let Some(data) = decode_one::<Vec<u8>>(args) else {
                    done.cancel();
                    return Status::INVALID;
                };
                Reply::<u32>::new(done).send(u32::try_from(data.len()).unwrap_or(u32::MAX));
            }
            _ => {
                done.cancel();
                return Status::NOT_FOUND;
            }
        }
        Status::OK
    }
}

vn_plugin_sdk::export_plugin! {
    id: "probe",
    version: "0.1.0",
    init: |_host: &rt::Host| {
        rwx_at_init();
        vec![rt::Service::new(IFACE, SCHEMA_HASH, FUNCTIONS, Probe)]
    },
}
