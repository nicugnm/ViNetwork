// SPDX-License-Identifier: MIT OR Apache-2.0
//! The plugin-host worker child (ADR-0001 rev 4 §2 `plugin.isolation = "process"`, §4 I5 `plugin-N`).
//!
//! The worker owns nothing but its IPC socket. It receives sealed images, checks their seals and digests again,
//! loads them, and calls their tables for the host:
//!
//! - the **reader** thread (the calling thread of [`run`]) reads frames; it delivers `HostReply`s to waiting host
//!   calls and queues everything else (bounded) for the dispatcher. End of stream or a broken frame ends the
//!   process at once (`_exit`): the host is gone or hostile;
//! - the **dispatcher** thread answers `Hello` and `Ping`, loads plugins and calls `invoke`. A plugin that blocks
//!   `invoke` stops the pongs, which is how the host detects a hung plugin;
//! - completions and host calls may come from any plugin thread; writers serialise whole frames.
//!
//! The worker enforces nothing: it runs hostile code, so the host checks capabilities, validates results and treats
//! every frame from here as untrusted. The worker trusts its host only as far as it has to (its frames are still
//! decoded with the bounded decoders).
#![allow(unsafe_code)]

use core::ffi::c_void;
use std::collections::{BTreeMap, HashMap};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver as MpscReceiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use vn_plugin::abi::{ABI_VERSION, Status, VnCallCtx, VnCompletion, VnHostV1, VnSink, VnStr};
use vn_plugin::ipc::{FromWorker, MAX_LOG, MAX_NAME, ToWorker};
use vn_plugin::wire::MAX_MESSAGE;

use crate::chan::{self, Receiver};
use crate::image::SealedImage;
use crate::table::{self, LoadedPlugin};

/// The environment variable naming the worker's socket descriptor.
pub const ENV_FD: &str = "VN_PLUGIN_WORKER_FD";
/// The descriptor [`crate::host::CommandSpawner`] places the socket on.
pub const WORKER_FD: i32 = 3;
/// How long a plugin's host call waits for the host [INVENTED].
pub const HOST_CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent host calls per worker [INVENTED].
pub const MAX_HOST_CALLS: usize = 64;
/// Frames queued for the dispatcher [INVENTED]; the host's in-flight caps keep it far below this.
pub const QUEUE: usize = 4096;

/// Calls a plugin may still complete (the oldest are forgotten first; a late completion of a forgotten call is
/// dropped, and the host has timed that call out long before) [INVENTED].
pub const MAX_OUTSTANDING: usize = 65_536;

type Waiters = Mutex<HashMap<u64, SyncSender<(i32, Vec<u8>)>>>;

/// Where one call's completion stands (the `vn_plugin.h` call rule, enforced here so the host sees one answer).
enum Token {
    /// `invoke` is running; a completion made meanwhile waits here until `invoke` returns: it is sent if `invoke`
    /// returns OK and dropped if `invoke` fails ("the host ignores every completion of a call whose invoke failed").
    Invoking(Option<(i32, Vec<u8>)>),
    /// `invoke` returned OK; the first completion is sent, every later one is ignored.
    Outstanding,
}

/// The writing half, shared by the dispatcher, completions and host calls.
struct Out {
    sock: Mutex<UnixStream>,
    waiters: Waiters,
    hseq: AtomicU64,
    /// Calls by sequence number (ascending = oldest first).
    tokens: Mutex<BTreeMap<u64, Token>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Out {
    /// A completion from the plugin (any thread): held while `invoke` runs, sent once otherwise.
    fn complete(&self, seq: u64, status: i32, data: Vec<u8>) {
        {
            let mut t = lock(&self.tokens);
            match t.get_mut(&seq) {
                Some(Token::Invoking(slot)) => {
                    if slot.is_none() {
                        *slot = Some((status, data));
                    }
                    return;
                }
                Some(Token::Outstanding) => {
                    t.remove(&seq);
                }
                // Unknown, repeated or forgotten: ignored.
                None => return,
            }
        }
        self.send(&FromWorker::Reply { seq, status, data });
    }

    /// Registers a call before its `invoke` (bounded: the oldest entries are forgotten).
    fn begin(&self, seq: u64) {
        let mut t = lock(&self.tokens);
        t.insert(seq, Token::Invoking(None));
        while t.len() > MAX_OUTSTANDING {
            match t.first_key_value() {
                Some((&k, _)) if k != seq => {
                    t.remove(&k);
                }
                _ => break,
            }
        }
    }

    /// Settles a call after its `invoke` returned `st`.
    fn end(&self, seq: u64, st: Status) {
        let reply = {
            let mut t = lock(&self.tokens);
            match t.remove(&seq) {
                Some(Token::Invoking(held)) if st.is_ok() => match held {
                    Some((status, data)) => Some((status, data)),
                    None => {
                        t.insert(seq, Token::Outstanding);
                        None
                    }
                },
                // `invoke` failed: whatever it completed meanwhile is dropped; the host gets the error.
                _ if !st.is_ok() => Some((st.0, Vec::new())),
                _ => None,
            }
        };
        if let Some((status, data)) = reply {
            self.send(&FromWorker::Reply { seq, status, data });
        }
    }

    fn send(&self, m: &FromWorker) {
        let Ok(frame) = m.encode() else {
            return;
        };
        let ok = match self.sock.lock() {
            Ok(s) => chan::send(&s, &frame, &[]).is_ok(),
            Err(_) => false,
        };
        if !ok {
            // The host is gone: nothing left to serve.
            die(0);
        }
    }
}

static OUT: OnceLock<Arc<Out>> = OnceLock::new();

fn out() -> Option<&'static Arc<Out>> {
    OUT.get()
}

fn die(code: i32) -> ! {
    // SAFETY: `_exit` ends the process without running atexit handlers or plugin destructors (which could hang).
    unsafe { libc::_exit(code) }
}

/// Per-plugin host cookie: the slot its host calls and logs are attributed to.
struct SlotCookie {
    slot: u32,
}

unsafe extern "C" fn on_complete(
    host: *mut c_void,
    token: u64,
    status: i32,
    data: *const u8,
    len: usize,
) {
    let Some(o) = out() else {
        return;
    };
    let _ = host;
    let st = Status(status).normalized();
    let (st, bytes) = if st.is_ok() {
        if len > MAX_MESSAGE || (data.is_null() && len > 0) {
            (Status::LIMIT, Vec::new())
        } else if len == 0 {
            (st, Vec::new())
        } else {
            // SAFETY: the plugin lends `len` readable bytes for the duration of the completion (vn_plugin.h).
            (
                st,
                unsafe { core::slice::from_raw_parts(data, len) }.to_vec(),
            )
        }
    } else {
        (st, Vec::new())
    };
    o.complete(token, st.0, bytes);
}

unsafe extern "C" fn on_log(host: *mut c_void, level: u32, msg: *const u8, len: usize) {
    let (Some(o), false) = (out(), host.is_null()) else {
        return;
    };
    // SAFETY: the cookie is the leaked `SlotCookie` this worker passed in the plugin's host table.
    let slot = unsafe { &*host.cast_const().cast::<SlotCookie>() }.slot;
    if msg.is_null() {
        return;
    }
    // SAFETY: the plugin lends `len` bytes for the call; at most MAX_LOG are read.
    let b = unsafe { core::slice::from_raw_parts(msg, len.min(MAX_LOG)) };
    let mut s = String::from_utf8_lossy(b).into_owned();
    while s.len() > MAX_LOG {
        s.pop();
    }
    o.send(&FromWorker::Log {
        slot,
        level,
        msg: s,
    });
}

unsafe extern "C" fn on_host_call(
    host: *mut c_void,
    _ctx: *const VnCallCtx,
    func: VnStr,
    args: *const u8,
    args_len: usize,
    result: VnSink,
) -> i32 {
    let (Some(o), false) = (out(), host.is_null()) else {
        return Status::UNAVAILABLE.0;
    };
    // SAFETY: the cookie is the leaked `SlotCookie` of this plugin.
    let slot = unsafe { &*host.cast_const().cast::<SlotCookie>() }.slot;
    if func.len > MAX_NAME
        || func.ptr.is_null()
        || args_len > MAX_MESSAGE
        || (args.is_null() && args_len > 0)
    {
        return Status::INVALID.0;
    }
    // SAFETY: the plugin lends `func.len` bytes for the call.
    let fb = unsafe { core::slice::from_raw_parts(func.ptr, func.len) };
    let Ok(func) = core::str::from_utf8(fb) else {
        return Status::INVALID.0;
    };
    let args = if args_len == 0 {
        Vec::new()
    } else {
        // SAFETY: the plugin lends `args_len` bytes for the call.
        unsafe { core::slice::from_raw_parts(args, args_len) }.to_vec()
    };
    let hseq = o.hseq.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::sync_channel(1);
    {
        let Ok(mut w) = o.waiters.lock() else {
            return Status::INTERNAL.0;
        };
        if w.len() >= MAX_HOST_CALLS {
            return Status::LIMIT.0;
        }
        w.insert(hseq, tx);
    }
    o.send(&FromWorker::HostCall {
        hseq,
        slot,
        func: func.to_owned(),
        args,
    });
    let answer = rx.recv_timeout(HOST_CALL_TIMEOUT);
    if let Ok(mut w) = o.waiters.lock() {
        w.remove(&hseq);
    }
    let (status, data) = match answer {
        Ok(a) => a,
        Err(RecvTimeoutError::Timeout) => return Status::TIMEOUT.0,
        Err(RecvTimeoutError::Disconnected) => return Status::UNAVAILABLE.0,
    };
    let st = Status(status).normalized();
    if !st.is_ok() {
        return st.0;
    }
    match result.write {
        Some(write) if !data.is_empty() => {
            // SAFETY: the plugin's sink with bytes valid for the call.
            let r = unsafe { write(result.user, data.as_ptr(), data.len()) };
            if r == 0 {
                Status::OK.0
            } else {
                Status(r).normalized().0
            }
        }
        _ => Status::OK.0,
    }
}

/// One loaded plugin in this worker.
struct Slot {
    plugin: LoadedPlugin,
}

fn load(
    slot: u32,
    id: &str,
    sha256: [u8; 32],
    deps: Vec<[u8; 32]>,
    mut fds: Vec<OwnedFd>,
) -> Result<Slot, (Status, String)> {
    if fds.len() != deps.len().saturating_add(1) {
        return Err((Status::INVALID, "descriptor count does not match".into()));
    }
    let lib_fd = fds
        .pop()
        .ok_or((Status::INVALID, "no library descriptor".to_string()))?;
    let lib =
        SealedImage::from_sealed(lib_fd).map_err(|e| (Status::INVALID, format!("library: {e}")))?;
    lib.verify(&sha256)
        .map_err(|e| (Status::VERSION, format!("library: {e}")))?;
    let mut dep_images = Vec::with_capacity(deps.len());
    for (fd, want) in fds.into_iter().zip(&deps) {
        let img = SealedImage::from_sealed(fd)
            .map_err(|e| (Status::INVALID, format!("dependency: {e}")))?;
        img.verify(want)
            .map_err(|e| (Status::VERSION, format!("dependency: {e}")))?;
        dep_images.push(img);
    }
    // The pre-seal scan accepts executable mappings of exactly these verified, write-sealed images (W8secu-1).
    crate::seal::record_image(lib.fd());
    for d in &dep_images {
        crate::seal::record_image(d.fd());
    }
    let cookie: &'static SlotCookie = Box::leak(Box::new(SlotCookie { slot }));
    let host: &'static VnHostV1 = Box::leak(Box::new(VnHostV1 {
        struct_size: u32::try_from(core::mem::size_of::<VnHostV1>()).unwrap_or(0),
        abi_version: ABI_VERSION,
        host: (cookie as *const SlotCookie).cast_mut().cast(),
        log: Some(on_log),
        call: Some(on_host_call),
    }));
    tracing::debug!(slot, plugin = id, "loading plugin");
    // SAFETY: this process exists to run plugin code; the host table is leaked, so it lives as long as the process.
    let plugin = unsafe { table::load(lib, dep_images, host) }?;
    Ok(Slot { plugin })
}

enum Work {
    Frame(ToWorker, Vec<OwnedFd>),
}

fn dispatcher(rx: MpscReceiver<Work>) {
    let mut slots: HashMap<u32, Slot> = HashMap::new();
    // ADR-0013 §D1: set once the seal is in force; every later `Load` is refused.
    let mut sealed = false;
    while let Ok(Work::Frame(m, fds)) = rx.recv() {
        let Some(o) = out() else {
            return;
        };
        match m {
            ToWorker::Hello { abi } => {
                tracing::debug!(host_abi = abi, "hello");
                o.send(&FromWorker::HelloAck {
                    abi: ABI_VERSION,
                    pid: std::process::id(),
                });
            }
            ToWorker::Ping { nonce } => o.send(&FromWorker::Pong { nonce }),
            ToWorker::Load {
                slot,
                plugin_id,
                sha256,
                deps,
                config,
            } => {
                let _ = config;
                if sealed {
                    // A plugin added, reloaded or upgraded always gets a new worker (ADR-0013 §D1).
                    drop(fds);
                    o.send(&FromWorker::LoadFailed {
                        slot,
                        status: Status::STATE.0,
                        reason: "sealed".into(),
                    });
                    continue;
                }
                if slots.contains_key(&slot) {
                    o.send(&FromWorker::LoadFailed {
                        slot,
                        status: Status::STATE.0,
                        reason: "slot already loaded".into(),
                    });
                    continue;
                }
                match load(slot, &plugin_id, sha256, deps, fds) {
                    Ok(s) => {
                        o.send(&FromWorker::Loaded {
                            slot,
                            abi: s.plugin.abi,
                            id: s.plugin.id.clone(),
                            version: s.plugin.version.clone(),
                            services: s.plugin.services.iter().map(|x| x.desc.clone()).collect(),
                        });
                        slots.insert(slot, s);
                    }
                    Err((st, reason)) => o.send(&FromWorker::LoadFailed {
                        slot,
                        status: st.0,
                        reason,
                    }),
                }
            }
            ToWorker::Call {
                seq,
                slot,
                service,
                func,
                ctx,
                args,
            } => {
                let svc = slots.get(&slot).and_then(|s| {
                    s.plugin
                        .services
                        .get(usize::try_from(service).unwrap_or(usize::MAX))
                });
                let Some(svc) = svc else {
                    o.send(&FromWorker::Reply {
                        seq,
                        status: Status::NOT_FOUND.0,
                        data: Vec::new(),
                    });
                    continue;
                };
                o.begin(seq);
                let st = svc.invoke(
                    func,
                    &ctx,
                    &args,
                    VnCompletion {
                        host: core::ptr::null_mut(),
                        token: seq,
                        complete: Some(on_complete),
                    },
                );
                o.end(seq, st);
            }
            ToWorker::Seal => {
                // Runs on this thread, after every load and before any call: TSYNC filters every thread at once.
                match crate::seal::seal() {
                    Ok(()) => {
                        sealed = true;
                        tracing::info!(
                            plugins = slots.len(),
                            "plugin worker sealed: no new executable memory"
                        );
                        o.send(&FromWorker::Sealed {
                            ok: true,
                            failed: None,
                        });
                    }
                    Err(check) => {
                        // Fail closed: the host refuses this worker's plugins; nothing here serves a call.
                        o.send(&FromWorker::Sealed {
                            ok: false,
                            failed: Some(check),
                        });
                        die(5);
                    }
                }
            }
            ToWorker::HostReply { .. } | ToWorker::Shutdown => {}
        }
    }
}

/// Serves the host on `sock` until it closes the channel or sends `Shutdown`; returns the exit code.
pub fn run(sock: OwnedFd) -> i32 {
    // What the seal reads from /proc (ADR-0013 §D2): now, unless the child mode did before its sandbox.
    crate::seal::prepare();
    let stream = UnixStream::from(sock);
    let Ok(write_half) = stream.try_clone() else {
        return 2;
    };
    let out = Arc::new(Out {
        sock: Mutex::new(write_half),
        waiters: Mutex::new(HashMap::new()),
        hseq: AtomicU64::new(1),
        tokens: Mutex::new(BTreeMap::new()),
    });
    if OUT.set(Arc::clone(&out)).is_err() {
        return 2;
    }
    let (tx, rx) = mpsc::sync_channel::<Work>(QUEUE);
    if std::thread::Builder::new()
        .name("vn-plugin-dispatch".into())
        .spawn(move || dispatcher(rx))
        .is_err()
    {
        return 2;
    }
    let mut r = Receiver::new(stream, true);
    loop {
        let body = match r.recv_frame() {
            Ok(Some(b)) => b,
            Ok(None) => die(0),
            Err(e) => {
                tracing::error!(error = %e, "plugin worker: broken channel");
                die(3)
            }
        };
        let m = match ToWorker::decode(&body) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "plugin worker: malformed frame from the host");
                die(3)
            }
        };
        match m {
            ToWorker::HostReply { hseq, status, data } => {
                let w = out.waiters.lock().ok().and_then(|mut w| w.remove(&hseq));
                if let Some(w) = w {
                    let _ = w.try_send((status, data));
                }
            }
            ToWorker::Shutdown => die(0),
            other => {
                let n = other.fd_count();
                let fds = if n > 0 {
                    match r.take_fds(n) {
                        Some(f) => f,
                        None => {
                            tracing::error!("plugin worker: Load without its descriptors");
                            die(3)
                        }
                    }
                } else {
                    Vec::new()
                };
                let seq = match &other {
                    ToWorker::Call { seq, .. } => Some(*seq),
                    _ => None,
                };
                match tx.try_send(Work::Frame(other, fds)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        if let Some(seq) = seq {
                            out.send(&FromWorker::Reply {
                                seq,
                                status: Status::LIMIT.0,
                                data: Vec::new(),
                            });
                        }
                    }
                    Err(TrySendError::Disconnected(_)) => die(4),
                }
            }
        }
    }
}

/// The worker binary's entry: adopts the socket named by [`ENV_FD`], makes it close-on-exec (plugins that spawn
/// processes do not leak the channel), asks the kernel to kill the worker with its parent, and [`run`]s.
pub fn main_from_env() -> i32 {
    let Some(fd) = std::env::var(ENV_FD)
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
    else {
        eprintln!(
            "vn-plugin-worker: {ENV_FD} is not set; this binary is started by the plugin host"
        );
        return 2;
    };
    if fd < 0 {
        return 2;
    }
    // SAFETY: F_GETFD only queries the descriptor table entry.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        eprintln!("vn-plugin-worker: descriptor {fd} is not open");
        return 2;
    }
    // SAFETY: the descriptor is open (checked above) and handed to this process for exclusive use by the host.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: F_SETFD with FD_CLOEXEC on an open descriptor we own.
    let _ = unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    // SAFETY: PR_SET_PDEATHSIG takes a signal number; it only changes this process's own attributes.
    let _ = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) };
    run(sock)
}
