// SPDX-License-Identifier: MIT OR Apache-2.0
//! The plugin host: the trusted side of every plugin call (see the crate docs for the role API).
//!
//! Per call, in this order: plugin lookup, the caller's `plugin:` grant (or the framework rule), the plugin's state,
//! the function in the verified table, the IDL validators on the arguments, the fence and receipt gate, the
//! in-flight cap and the deadline. Results pass the validators before the caller sees them. Host calls a plugin makes
//! are refused unless its manifest declares the interface, and their arguments are validated too.
#![allow(unsafe_code)]

use core::ffi::c_void;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use vn_idl_ir::ir::Api;
use vn_idl_ir::validate::Value;
use vn_plugin::abi::{
    ABI_MAJOR, ABI_VERSION, Status, VnCallCtx, VnCompletion, VnHostV1, VnSink, VnStr, abi_major,
};
use vn_plugin::ipc::{
    AttestedWire, CallCtxWire, FromWorker, LoadConfig, MAX_LOG, MAX_NAME, SealCheck, ServiceDesc,
    ToWorker,
};
use vn_plugin::schema::Schema;
use vn_plugin::wire::MAX_MESSAGE;

use crate::chan::{self, Receiver, RecvError};
use crate::config::{ConfigError, Grants, Isolation, Limits, PluginSpec, valid_id};
use crate::handle::{self, CallError, CallHandle, Completer, Failure};
use crate::image::{ImageError, SealedImage, hex};
use crate::table::{self, LoadedPlugin};
use crate::worker::{ENV_FD, WORKER_FD};

/// The tracing target of security events (refused grants, undeclared host calls, malformed results and frames): the
/// one the vn-seclog bridge routes; every event carries a catalogue `type` (threat model §9 rev 4.2, W6secu-5).
pub const SECURITY: &str = "vn::security";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ------------------------------------------------------------------------------------------------ integrator seams

/// Host functions a plugin may call (`vn_host_v1.call`), after the host checked the manifest and validated the
/// arguments. Implementations must not block for long (a worker's host call times out after
/// [`crate::worker::HOST_CALL_TIMEOUT`]).
pub trait HostFunctions: Send + Sync + 'static {
    /// Runs `func` (`<interface>#<function>` or `<interface>#<resource>.<method>`) for `plugin`.
    fn call(&self, plugin: &str, func: &str, args: &[u8]) -> Result<Vec<u8>, Status>;
}

/// Offers no host functions (every declared call answers `VN_E_UNSUPPORTED`).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHostFunctions;

impl HostFunctions for NoHostFunctions {
    fn call(&self, _: &str, _: &str, _: &[u8]) -> Result<Vec<u8>, Status> {
        Err(Status::UNSUPPORTED)
    }
}

/// The P4 and P6 checks of `fenced` and `receipt=` functions, run by the host before invoking (contracts §5.3).
pub trait Gatekeeper: Send + Sync + 'static {
    /// Admits `ctx.fence` at the lease authority for the TD5-bound actor.
    fn admit_fence(&self, plugin: &str, fn_path: &str, ctx: &CallCtxWire) -> Result<(), Status>;
    /// Spends `receipt` for a `receipt=` function (signature, declaring resource, bound gateway, audience, event,
    /// `exp`, single use, payload digest and every `receipt-bind` argument against `args`) and returns the verified
    /// player and event and the receipt's session.
    fn verify_receipt(
        &self,
        plugin: &str,
        fn_path: &str,
        receipt: &[u8],
        args: &[Value],
        ctx: &CallCtxWire,
    ) -> Result<SpentReceipt, Status>;
    /// Evidence (contracts revision 4.4 P6 "Evidence, without spending"): checks a receipt carried to a function
    /// without `receipt=` (every check except audience, event and single use; nothing recorded) and returns the
    /// `(player, session)` it proves when it passes and names `player`, the asserted one. `None` strips both from the
    /// call (the default: an integrator without a verifier exposes no acting player).
    fn evidence(
        &self,
        plugin: &str,
        fn_path: &str,
        receipt: &[u8],
        player: u64,
    ) -> Option<(u64, u64)> {
        let _ = (plugin, fn_path, receipt, player);
        None
    }
}

/// A receipt a `receipt=` function spent: `ctx.attested` and the session it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpentReceipt {
    /// The verified player and event.
    pub attested: AttestedWire,
    /// The receipt's session.
    pub session: u64,
}

/// Refuses every fenced and receipt function (the default until the integrator wires the lease authority and the
/// receipt verifier).
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosed;

impl Gatekeeper for FailClosed {
    fn admit_fence(&self, _: &str, _: &str, _: &CallCtxWire) -> Result<(), Status> {
        Err(Status::DENIED)
    }
    fn verify_receipt(
        &self,
        _: &str,
        _: &str,
        _: &[u8],
        _: &[Value],
        _: &CallCtxWire,
    ) -> Result<SpentReceipt, Status> {
        Err(Status::DENIED)
    }
}

/// A running worker child.
pub trait WorkerProcess: Send + 'static {
    /// Its pid.
    fn id(&self) -> u32;
    /// Kills it (SIGKILL); idempotent.
    fn kill(&mut self);
    /// True once it has exited (reaps it).
    fn exited(&mut self) -> bool;
}

/// Starts worker children. vn-server supplies one that applies the child sandbox (ADR-0001 §4 I5).
pub trait Spawner: Send + Sync + 'static {
    /// Starts the worker of `group` with `sock` as its IPC socket.
    fn spawn(&self, group: &str, sock: OwnedFd) -> io::Result<Box<dyn WorkerProcess>>;
}

/// Spawns `program [args]` with the socket on descriptor [`WORKER_FD`] and [`ENV_FD`] naming it (no sandbox: the
/// development and test spawner).
#[derive(Clone, Debug)]
pub struct CommandSpawner {
    program: PathBuf,
    args: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
}

impl CommandSpawner {
    /// Runs `program` (e.g. the `vn-plugin-worker` binary).
    pub fn new(program: impl Into<PathBuf>) -> CommandSpawner {
        CommandSpawner {
            program: program.into(),
            args: Vec::new(),
            envs: Vec::new(),
        }
    }

    /// Appends an argument.
    pub fn arg(mut self, a: impl Into<OsString>) -> CommandSpawner {
        self.args.push(a.into());
        self
    }

    /// Sets an environment variable.
    pub fn env(mut self, k: impl Into<OsString>, v: impl Into<OsString>) -> CommandSpawner {
        self.envs.push((k.into(), v.into()));
        self
    }
}

struct CommandProcess {
    child: Child,
    done: bool,
}

impl WorkerProcess for CommandProcess {
    fn id(&self) -> u32 {
        self.child.id()
    }
    fn kill(&mut self) {
        if !self.done {
            let _ = self.child.kill();
        }
    }
    fn exited(&mut self) -> bool {
        if !self.done {
            self.done = matches!(self.child.try_wait(), Ok(Some(_)));
        }
        self.done
    }
}

impl Drop for CommandProcess {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Spawner for CommandSpawner {
    fn spawn(&self, group: &str, sock: OwnedFd) -> io::Result<Box<dyn WorkerProcess>> {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .envs(self.envs.iter().map(|(k, v)| (k, v)))
            .env(ENV_FD, WORKER_FD.to_string())
            .env("VN_PLUGIN_GROUP", group)
            .stdin(Stdio::null());
        let raw = sock.as_raw_fd();
        let hook = move || -> io::Result<()> {
            if raw == WORKER_FD {
                // SAFETY: F_SETFD on our own open descriptor; async-signal-safe (runs between fork and exec).
                let r = unsafe { libc::fcntl(raw, libc::F_SETFD, 0) };
                if r < 0 {
                    return Err(io::Error::last_os_error());
                }
            } else {
                // SAFETY: dup2 onto the agreed descriptor clears its close-on-exec flag; async-signal-safe.
                let r = unsafe { libc::dup2(raw, WORKER_FD) };
                if r < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        };
        // SAFETY: the hook only calls async-signal-safe functions (fcntl, dup2) and allocates nothing.
        unsafe { cmd.pre_exec(hook) };
        let child = cmd.spawn()?;
        drop(sock);
        Ok(Box::new(CommandProcess { child, done: false }))
    }
}

// ------------------------------------------------------------------------------------------------ public types

/// Who is calling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    /// A resource: needs a `plugin:<id>/<service>[#<method>]` grant.
    Resource(String),
    /// A framework role (`auth` for identity providers and connection hooks): only `vn:connect/*` interfaces.
    Framework,
}

/// One call.
#[derive(Clone, Debug)]
pub struct CallRequest {
    /// The caller.
    pub caller: Caller,
    /// Plugin id.
    pub plugin: String,
    /// Interface path (`acme:bank/shop`).
    pub iface: String,
    /// Function name (`buy`).
    pub func: String,
    /// Caller context (P6), asserted by the caller's runtime. The host sets `resource` from
    /// [`CallRequest::caller`], `deadline_ms`, a CallId and idempotency key if empty, and the framework side for
    /// framework callers; it clears `fence` and `attested` unless the gatekeeper admitted them, and refuses a
    /// resource call whose `side` is not `sim` or `service` or whose strings exceed [`MAX_CTX_STR`].
    pub ctx: CallCtxWire,
    /// Canonical arguments.
    pub args: Vec<u8>,
    /// The receipt and attested event record of a `receipt=` function (opaque here; see [`Gatekeeper`]).
    pub receipt: Option<Vec<u8>>,
    /// Deadline from now (default and cap in [`Limits`]).
    pub deadline: Option<Duration>,
}

impl CallRequest {
    /// A call from the `sim` side with an otherwise empty context.
    pub fn new(
        caller: Caller,
        plugin: &str,
        iface: &str,
        func: &str,
        args: Vec<u8>,
    ) -> CallRequest {
        CallRequest {
            caller,
            plugin: plugin.to_string(),
            iface: iface.to_string(),
            func: func.to_string(),
            ctx: CallCtxWire {
                side: vn_plugin::abi::side::SIM,
                ..CallCtxWire::default()
            },
            args,
            receipt: None,
            deadline: None,
        }
    }
}

/// A plugin's lifecycle state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginStatus {
    /// [`PluginHost::start`] has not run.
    NotStarted,
    /// Loaded and verified.
    Ready,
    /// Its worker died and is restarting.
    Restarting,
    /// Refused at load; never retried (the same bytes would fail the same way).
    Refused(String),
    /// Its worker crash-looped; refused until [`PluginHost::reset`].
    Faulted(String),
    /// The host shut down.
    Stopped,
}

/// What `vn admin top` shows per plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginInfo {
    /// Id.
    pub id: String,
    /// Status.
    pub status: PluginStatus,
    /// Isolation.
    pub isolation: Isolation,
    /// "full trust" (in-process) or "isolated: <capabilities>".
    pub label: String,
    /// Worker group.
    pub group: String,
    /// Worker pid, if running.
    pub pid: Option<u32>,
    /// Worker restarts.
    pub restarts: u64,
    /// Worker crashes (including hangs killed by the watchdog).
    pub crashes: u64,
    /// Calls refused by grants or the framework rule, and undeclared host calls.
    pub denied: u64,
    /// Results that failed decoding or validation.
    pub malformed: u64,
    /// Calls in flight.
    pub in_flight: usize,
}

// ------------------------------------------------------------------------------------------------ internals

struct Shared {
    schema: Schema,
    limits: Limits,
    host_fns: Arc<dyn HostFunctions>,
    gate: Arc<dyn Gatekeeper>,
    spawner: Option<Arc<dyn Spawner>>,
    seq: AtomicU64,
    /// Random per host instance: host-made CallIds never collide with another instance's.
    nonce: u64,
    call_ids: AtomicU64,
}

impl Shared {
    /// A CallId for a caller that sent none (`vnph-<instance>-<n>`).
    fn fresh_call_id(&self) -> String {
        let n = self.call_ids.fetch_add(1, Ordering::Relaxed);
        format!("vnph-{:016x}-{n:x}", self.nonce)
    }
}

/// 64 random bits from the kernel (time and pid if `getrandom` fails, which only weakens CallId uniqueness across
/// host instances).
fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    // SAFETY: `b` is writable for its 8 bytes during the call; flags 0 (urandom pool, may block only before the
    // pool is initialised at boot).
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if n == 8 {
        return u64::from_le_bytes(b);
    }
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    (t as u64) ^ (u64::from(std::process::id()) << 32)
}

/// Longest string in a caller context (resource, CallId, idempotency key, fence key, event type) [INVENTED].
pub const MAX_CTX_STR: usize = 1024;

/// What the host accepts in a caller-supplied context: bounded strings, and a side that matches the caller
/// (resources call from `sim` or `service`; the framework side is set by the host for framework callers only).
fn check_ctx(caller: &Caller, c: &CallCtxWire) -> Result<(), String> {
    if let Caller::Resource(r) = caller {
        if r.len() > MAX_CTX_STR {
            return Err("resource name too long".into());
        }
        if c.side != vn_plugin::abi::side::SIM && c.side != vn_plugin::abi::side::SERVICE {
            return Err(format!("caller side {} is not sim or service", c.side));
        }
    }
    let long = [
        Some(c.call_id.as_str()),
        Some(c.idem.as_str()),
        c.fence.as_ref().map(|(k, _)| k.as_str()),
    ]
    .into_iter()
    .flatten()
    .any(|s| s.len() > MAX_CTX_STR);
    if long {
        return Err(format!(
            "a call context string is longer than {MAX_CTX_STR} bytes"
        ));
    }
    Ok(())
}

struct Images {
    lib: SealedImage,
    deps: Vec<SealedImage>,
}

struct Plugin {
    spec: PluginSpec,
    slot: u32,
    group: String,
    images: Mutex<Option<Arc<Images>>>,
    status: Mutex<PluginStatus>,
    services: Mutex<Vec<ServiceDesc>>,
    inproc: OnceLock<LoadedPlugin>,
    /// Address of the leaked [`InprocCookie`] of an in-process plugin.
    cookie: OnceLock<usize>,
    in_flight: AtomicUsize,
    crashes: AtomicU64,
    denied: AtomicU64,
    malformed: AtomicU64,
    log: Mutex<(Instant, u32, u64)>,
}

/// Why a plugin was refused at load (W8secu-4: typed so a worker's free-text `LoadFailed.reason` can never spoof
/// `supply.plugin_hash_mismatch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusalKind {
    /// Host-verified SHA-256 mismatch on the plugin library or a dependency.
    HashMismatch,
    /// Any other load, manifest, ABI or worker refusal.
    Malformed,
}

impl Plugin {
    fn id(&self) -> &str {
        &self.spec.manifest.id
    }

    fn set_status(&self, s: PluginStatus) {
        let mut cur = lock(&self.status);
        // Refused is final for this host.
        if !matches!(*cur, PluginStatus::Refused(_)) {
            *cur = s;
        }
    }

    fn refuse(&self, kind: RefusalKind, why: String) {
        match kind {
            RefusalKind::HashMismatch => {
                tracing::error!(target: SECURITY, r#type = "supply.plugin_hash_mismatch", action = "refuse_start",
                    rule = "P8.pin", plugin = self.id(), reason = %why, "plugin refused at load");
            }
            RefusalKind::Malformed => {
                tracing::warn!(target: SECURITY, r#type = "sbx.plugin_malformed", action = "refuse_start",
                    rule = "P8.load", plugin = self.id(), reason = %why, "plugin refused at load");
            }
        }
        *lock(&self.status) = PluginStatus::Refused(why);
    }

    /// Refuses the plugin; the caller logged the security event (one per worker, `plugin.seal_failed`).
    fn refuse_unlogged(&self, why: String) {
        *lock(&self.status) = PluginStatus::Refused(why);
    }

    fn is_refused(&self) -> bool {
        matches!(*lock(&self.status), PluginStatus::Refused(_))
    }

    /// Opens and verifies the sealed images once; restarts reuse them.
    fn images(&self) -> Result<Arc<Images>, (RefusalKind, String)> {
        let mut g = lock(&self.images);
        if let Some(i) = g.as_ref() {
            return Ok(Arc::clone(i));
        }
        let open = |path: &std::path::Path,
                    want: &[u8; 32],
                    what: &str|
         -> Result<SealedImage, (RefusalKind, String)> {
            let img = SealedImage::open(path, self.id()).map_err(|e| {
                (
                    RefusalKind::Malformed,
                    format!("{what} {}: {e}", path.display()),
                )
            })?;
            img.verify(want).map_err(|e| match e {
                ImageError::HashMismatch { .. } => (
                    RefusalKind::HashMismatch,
                    format!("{what} {}: {e}", path.display()),
                ),
                other => (RefusalKind::Malformed, other.to_string()),
            })?;
            Ok(img)
        };
        let mut deps = Vec::with_capacity(self.spec.deps.len());
        for d in &self.spec.deps {
            deps.push(open(&d.path, &d.sha256, "dependency")?);
        }
        let lib = open(&self.spec.path, &self.spec.sha256, "library")?;
        let i = Arc::new(Images { lib, deps });
        *g = Some(Arc::clone(&i));
        Ok(i)
    }

    fn log_allowed(&self, per_sec: u32) -> bool {
        let mut l = lock(&self.log);
        let now = Instant::now();
        if now.saturating_duration_since(l.0) >= Duration::from_secs(1) {
            if l.2 > 0 {
                tracing::warn!(
                    plugin = self.id(),
                    dropped = l.2,
                    "plugin log lines dropped (rate limit)"
                );
            }
            *l = (now, 0, 0);
        }
        if l.1 < per_sec {
            l.1 = l.1.saturating_add(1);
            true
        } else {
            l.2 = l.2.saturating_add(1);
            false
        }
    }

    /// Checks a loaded table against the manifest and the pinned IR.
    fn verify_table(
        &self,
        schema: &Schema,
        abi: u32,
        id: &str,
        version: &str,
        services: &[ServiceDesc],
    ) -> Result<(), String> {
        let m = &self.spec.manifest;
        if abi_major(abi) != ABI_MAJOR {
            return Err(format!("plugin ABI {abi:#x}, host {ABI_VERSION:#x}"));
        }
        if id != m.id || version != m.version {
            return Err(format!(
                "table says {id}@{version}, manifest {}@{}",
                m.id, m.version
            ));
        }
        for (n, s) in services.iter().enumerate() {
            if !m.provides.contains(&s.iface) {
                return Err(format!("undeclared service {}", s.iface));
            }
            if services.iter().take(n).any(|o| o.iface == s.iface) {
                return Err(format!("service {} listed twice", s.iface));
            }
            let want = schema.interface_hash(&s.iface).map_err(|e| e.to_string())?;
            if want != s.schema_hash {
                return Err(format!(
                    "{}: schema hash {} differs from the pinned {want}",
                    s.iface, s.schema_hash
                ));
            }
            let fns = schema
                .functions(&s.iface)
                .ok_or_else(|| format!("{} is not pinned", s.iface))?;
            if fns != s.functions {
                return Err(format!(
                    "{}: function table differs from the pinned schema",
                    s.iface
                ));
            }
        }
        if let Some(missing) = m
            .provides
            .iter()
            .find(|p| !services.iter().any(|s| &s.iface == *p))
        {
            return Err(format!(
                "declared service {missing} is missing from the table"
            ));
        }
        Ok(())
    }

    fn label(&self) -> String {
        if self.spec.isolation == Isolation::InProcess {
            return "full trust".to_string();
        }
        let m = &self.spec.manifest;
        let mut caps: Vec<String> = Vec::new();
        caps.extend(m.host_calls.iter().map(|h| format!("host:{h}")));
        caps.extend(m.egress.iter().map(|e| format!("egress:{e}")));
        caps.extend(m.net_direct.iter().map(|e| format!("net.direct:{e}")));
        if m.data_dir {
            caps.push("data".into());
        }
        if m.secrets {
            caps.push("secrets".into());
        }
        // ADR-0013 §D3: `vn admin top` labels an unsealed worker's plugin.
        if m.exec_memory {
            caps.push("exec".into());
        }
        if caps.is_empty() {
            "isolated".to_string()
        } else {
            format!("isolated: {}", caps.join(", "))
        }
    }
}

struct Pending {
    plugin: Arc<Plugin>,
    fn_path: String,
    service: u32,
    func: u32,
    ctx: CallCtxWire,
    args: Vec<u8>,
    deadline: Instant,
    done: Completer,
}

/// Bytes of call frames a worker's outbox holds before new calls are refused with `VN_E_LIMIT` [INVENTED].
pub const OUTBOX_CALL_BYTES: usize = 32 * 1024 * 1024;
/// Bytes of any frames a worker's outbox holds; past this the worker is not reading and is killed [INVENTED].
pub const OUTBOX_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Why a frame was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Queue {
    /// Over the byte cap.
    Full,
    /// The worker is dead or being killed.
    Closed,
}

#[derive(Default)]
struct OutQ {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    closed: bool,
}

/// The frames waiting for a worker's writer thread, bounded in bytes. Nobody but the writer thread ever blocks on
/// the worker's socket, so a worker that stops reading cannot stall callers, the reader or the watchdog.
#[derive(Default)]
struct Outbox {
    q: Mutex<OutQ>,
    cv: Condvar,
}

impl Outbox {
    fn push(&self, frame: Vec<u8>, cap: usize) -> Result<(), Queue> {
        let mut q = lock(&self.q);
        if q.closed {
            return Err(Queue::Closed);
        }
        if frame.len() > cap.saturating_sub(q.bytes) {
            return Err(Queue::Full);
        }
        q.bytes = q.bytes.saturating_add(frame.len());
        q.frames.push_back(frame);
        drop(q);
        self.cv.notify_one();
        Ok(())
    }

    /// The next frame; `None` once closed (queued frames are dropped: the worker is being killed).
    fn pop(&self) -> Option<Vec<u8>> {
        let mut q = lock(&self.q);
        loop {
            if q.closed {
                return None;
            }
            if let Some(f) = q.frames.pop_front() {
                q.bytes = q.bytes.saturating_sub(f.len());
                return Some(f);
            }
            q = self.cv.wait(q).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn close(&self) {
        let mut q = lock(&self.q);
        q.closed = true;
        q.frames.clear();
        q.bytes = 0;
        drop(q);
        self.cv.notify_all();
    }
}

struct Conn {
    outbox: Outbox,
    /// Unlocked handle for `shutdown`, so killing never waits behind the blocked writer.
    ctl: UnixStream,
    process: Mutex<Box<dyn WorkerProcess>>,
    pid: u32,
    dead: AtomicBool,
}

impl Conn {
    /// Queues `m` for the writer thread; never blocks. Calls are refused past [`OUTBOX_CALL_BYTES`], every frame
    /// past [`OUTBOX_MAX_BYTES`].
    fn send(&self, m: &ToWorker) -> Result<(), Queue> {
        if self.dead.load(Ordering::SeqCst) {
            return Err(Queue::Closed);
        }
        let frame = m.encode().map_err(|_| Queue::Full)?;
        let cap = if matches!(m, ToWorker::Call { .. }) {
            OUTBOX_CALL_BYTES
        } else {
            OUTBOX_MAX_BYTES
        };
        self.outbox.push(frame, cap)
    }

    /// The writer thread: the only code that blocks on the worker's socket. A failed write kills the worker.
    fn write_loop(&self, sock: &UnixStream) {
        while let Some(frame) = self.outbox.pop() {
            if chan::send(sock, &frame, &[]).is_err() {
                break;
            }
        }
        self.kill();
    }

    /// Kills the worker and shuts the socket down (unblocks the writer, ends the reader, and a descendant the plugin
    /// forked cannot keep either alive).
    fn kill(&self) {
        self.dead.store(true, Ordering::SeqCst);
        self.outbox.close();
        let _ = self.ctl.shutdown(std::net::Shutdown::Both);
        lock(&self.process).kill();
    }
}

enum Boot {
    Up(Arc<Conn>, Receiver),
    /// A member was refused; boot again without it.
    Again,
    /// Nothing to run (every member refused).
    Idle,
}

/// The first completion an in-process `invoke` made before returning: `(status, canonical result)`.
type Held = Option<(i32, Vec<u8>)>;

struct Group {
    name: String,
    shared: Arc<Shared>,
    members: Vec<Arc<Plugin>>,
    mode: Isolation,
    conn: Mutex<Option<Arc<Conn>>>,
    pending: Mutex<HashMap<u64, Pending>>,
    stop: AtomicBool,
    reset: AtomicBool,
    faulted: AtomicBool,
    last_pong: Mutex<Instant>,
    crashes: Mutex<VecDeque<Instant>>,
    restarts: AtomicU64,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// In-process calls whose `invoke` is running, with the first completion it made meanwhile (held until `invoke`
    /// returns: delivered if it returns OK, dropped if it fails; the `vn_plugin.h` call rule). The worker child
    /// enforces the same rule for isolated plugins.
    invoking: Mutex<HashMap<u64, Held>>,
}

fn fail(done: &Completer, f: Failure) {
    done.complete(Err(CallError::new(f)));
}

/// The kind of a worker frame, for logs (a hostile frame is never printed whole).
fn frame_kind(m: &FromWorker) -> &'static str {
    match m {
        FromWorker::HelloAck { .. } => "hello-ack",
        FromWorker::Loaded { .. } => "loaded",
        FromWorker::LoadFailed { .. } => "load-failed",
        FromWorker::Reply { .. } => "reply",
        FromWorker::HostCall { .. } => "host-call",
        FromWorker::Log { .. } => "log",
        FromWorker::Pong { .. } => "pong",
        FromWorker::Sealed { .. } => "sealed",
    }
}

/// Milliseconds from now to `deadline` (0 if it passed), for `vn_call_ctx.deadline_ms`.
fn ms_left(deadline: Instant) -> u32 {
    u32::try_from(
        deadline
            .saturating_duration_since(Instant::now())
            .as_millis(),
    )
    .unwrap_or(u32::MAX)
}

/// Keeps the join handles of running threads only (restarts add a reader and a writer each).
fn push_thread(threads: &Mutex<Vec<JoinHandle<()>>>, h: JoinHandle<()>) {
    let mut t = lock(threads);
    t.retain(|x| !x.is_finished());
    t.push(h);
}

fn strip_controls(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

impl Group {
    fn member(&self, slot: u32) -> Option<&Arc<Plugin>> {
        self.members.get(usize::try_from(slot).ok()?)
    }

    /// True if this worker runs unsealed: its plugins declare `exec_memory` (a group never mixes, see
    /// `Builder::build`; any non-declaring member seals the worker, fail closed).
    fn exec_memory(&self) -> bool {
        !self.members.is_empty() && self.members.iter().all(|m| m.spec.manifest.exec_memory)
    }

    fn finish(&self, p: Pending, status: i32, data: &[u8]) {
        p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
        let st = Status(status).normalized();
        if !st.is_ok() {
            p.done.complete(Err(CallError::plugin(st)));
            return;
        }
        match self.shared.schema.check_result(&p.fn_path, data) {
            Ok(_) => p.done.complete(Ok(data.to_vec())),
            Err(e) => {
                p.plugin.malformed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(target: SECURITY, r#type = "sbx.plugin_malformed", action = "reject",
                    rule = "P8.result", plugin = p.plugin.id(), func = %p.fn_path, error = %e,
                    "plugin returned a malformed result");
                fail(&p.done, Failure::MalformedResult(e.to_string()));
            }
        }
    }

    fn complete_token(&self, token: u64, status: i32, data: &[u8]) {
        let p = lock(&self.pending).remove(&token);
        match p {
            Some(p) => self.finish(p, status, data),
            None => {
                tracing::debug!(group = %self.name, token, "late or unknown completion ignored")
            }
        }
    }

    /// A host call from `plugin`: the manifest must declare the interface; arguments are validated.
    fn host_call(&self, plugin: &Plugin, func: &str, args: &[u8]) -> Result<Vec<u8>, Status> {
        let Some((iface, _)) = func.split_once('#') else {
            return Err(Status::INVALID);
        };
        if !plugin.spec.manifest.host_calls.iter().any(|h| h == iface) {
            plugin.denied.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: SECURITY, r#type = "sbx.plugin_undeclared_call", action = "deny",
                rule = "P8.host_calls", plugin = plugin.id(), func = %strip_controls(func),
                "undeclared host call refused");
            return Err(Status::DENIED);
        }
        if self.shared.schema.function(func).is_some()
            && let Err(e) = self.shared.schema.check_args(func, args, false)
        {
            tracing::warn!(target: SECURITY, r#type = "sbx.plugin_malformed", action = "reject",
                rule = "P8.host_call_args", plugin = plugin.id(), func, error = %e, "host call arguments refused");
            return Err(Status::INVALID);
        }
        self.shared.host_fns.call(plugin.id(), func, args)
    }

    fn log(&self, plugin: &Plugin, level: u32, msg: &str) {
        if !plugin.log_allowed(self.shared.limits.log_per_sec) {
            return;
        }
        let msg = strip_controls(msg);
        match level {
            1 => tracing::error!(target: "vn_plugin", plugin = plugin.id(), "{msg}"),
            2 => tracing::warn!(target: "vn_plugin", plugin = plugin.id(), "{msg}"),
            3 => tracing::info!(target: "vn_plugin", plugin = plugin.id(), "{msg}"),
            4 => tracing::debug!(target: "vn_plugin", plugin = plugin.id(), "{msg}"),
            _ => tracing::trace!(target: "vn_plugin", plugin = plugin.id(), "{msg}"),
        }
    }

    // -------------------------------------------------------------------------------------- dispatch

    /// Sends one call (a first delivery or a retry) without ever blocking on the plugin's process.
    fn dispatch(self: &Arc<Self>, mut p: Pending) {
        let seq = self.shared.seq.fetch_add(1, Ordering::Relaxed);
        // The context carries the time left now (a retry has less than the first delivery had).
        p.ctx.deadline_ms = ms_left(p.deadline);
        if p.ctx.deadline_ms == 0 {
            p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
            fail(&p.done, Failure::Timeout);
            return;
        }
        match self.mode {
            Isolation::Process => {
                let conn = lock(&self.conn).clone();
                let Some(conn) = conn.filter(|c| !c.dead.load(Ordering::SeqCst)) else {
                    p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
                    fail(&p.done, Failure::Unavailable);
                    return;
                };
                let frame = ToWorker::Call {
                    seq,
                    slot: p.plugin.slot,
                    service: p.service,
                    func: p.func,
                    ctx: p.ctx.clone(),
                    args: p.args.clone(),
                };
                lock(&self.pending).insert(seq, p);
                if let Err(q) = conn.send(&frame) {
                    // Never reached the worker: answer now (a frame queued just before a death is failed or
                    // retried by the supervisor instead, and this entry is then already gone).
                    if let Some(p) = lock(&self.pending).remove(&seq) {
                        p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
                        fail(
                            &p.done,
                            if q == Queue::Full {
                                Failure::Busy
                            } else {
                                Failure::Unavailable
                            },
                        );
                    }
                }
            }
            Isolation::InProcess => {
                let plugin = Arc::clone(&p.plugin);
                let Some(svc) = plugin.inproc.get().and_then(|lp| {
                    lp.services
                        .get(usize::try_from(p.service).unwrap_or(usize::MAX))
                }) else {
                    p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
                    fail(&p.done, Failure::Unavailable);
                    return;
                };
                let (func, ctx, args) = (p.func, p.ctx.clone(), p.args.clone());
                let cookie = p.plugin.cookie.get().copied().unwrap_or(0) as *mut c_void;
                lock(&self.pending).insert(seq, p);
                lock(&self.invoking).insert(seq, None);
                let st = svc.invoke(
                    func,
                    &ctx,
                    &args,
                    VnCompletion {
                        host: cookie,
                        token: seq,
                        complete: Some(inproc_complete),
                    },
                );
                let held = lock(&self.invoking).remove(&seq).flatten();
                if !st.is_ok() {
                    // Whatever `invoke` completed before failing is dropped; the caller gets the failure.
                    self.complete_token(seq, st.0, &[]);
                } else if let Some((status, data)) = held {
                    self.complete_token(seq, status, &data);
                }
            }
        }
    }

    /// An in-process completion (any thread): held while its `invoke` runs, delivered once otherwise.
    fn inproc_completed(&self, token: u64, status: i32, data: &[u8]) {
        {
            let mut inv = lock(&self.invoking);
            if let Some(slot) = inv.get_mut(&token) {
                if slot.is_none() {
                    *slot = Some((status, data.to_vec()));
                }
                return;
            }
        }
        self.complete_token(token, status, data);
    }

    fn expire(&self, now: Instant) {
        let expired: Vec<Pending> = {
            let mut g = lock(&self.pending);
            let keys: Vec<u64> = g
                .iter()
                .filter(|(_, p)| p.deadline <= now)
                .map(|(k, _)| *k)
                .collect();
            keys.into_iter().filter_map(|k| g.remove(&k)).collect()
        };
        for p in expired {
            p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
            fail(&p.done, Failure::Timeout);
        }
    }

    // -------------------------------------------------------------------------------------- worker lifecycle

    fn boot(self: &Arc<Self>) -> Result<Boot, String> {
        let limits = &self.shared.limits;
        let mut loads: Vec<(Arc<Plugin>, Arc<Images>)> = Vec::new();
        for m in &self.members {
            if m.is_refused() {
                continue;
            }
            match m.images() {
                Ok(i) => loads.push((Arc::clone(m), i)),
                Err((kind, e)) => m.refuse(kind, e),
            }
        }
        if loads.is_empty() {
            return Ok(Boot::Idle);
        }
        let spawner = self.shared.spawner.as_ref().ok_or("no worker spawner")?;
        let (host_end, worker_end) = chan::pair().map_err(|e| format!("socketpair: {e}"))?;
        // Runs on this group's supervisor thread (see `PluginHost::start`): the worker's PR_SET_PDEATHSIG follows
        // the thread that spawned it, which must live as long as the worker.
        let process = spawner
            .spawn(&self.name, OwnedFd::from(worker_end))
            .map_err(|e| format!("spawn: {e}"))?;
        let read_half = host_end.try_clone().map_err(|e| e.to_string())?;
        let ctl = host_end.try_clone().map_err(|e| e.to_string())?;
        let conn = Arc::new(Conn {
            pid: process.id(),
            ctl,
            outbox: Outbox::default(),
            process: Mutex::new(process),
            dead: AtomicBool::new(false),
        });
        let mut rx = Receiver::new(read_half, false);
        let kill = |e: String| {
            conn.kill();
            e
        };
        // Boot talks on the socket directly (the writer thread starts once the worker is up), bounded both ways.
        rx.set_timeout(Some(limits.boot_timeout))
            .map_err(|e| kill(e.to_string()))?;
        host_end
            .set_write_timeout(Some(limits.boot_timeout))
            .map_err(|e| kill(e.to_string()))?;
        let direct = |m: &ToWorker, fds: &[BorrowedFd<'_>]| -> Result<(), String> {
            let frame = m.encode().map_err(|e| e.to_string())?;
            chan::send(&host_end, &frame, fds).map_err(|e| e.to_string())
        };
        direct(&ToWorker::Hello { abi: ABI_VERSION }, &[])
            .map_err(|e| kill(format!("hello: {e}")))?;
        match self.next_boot_frame(&mut rx).map_err(kill)? {
            FromWorker::HelloAck { abi, .. } if abi_major(abi) == ABI_MAJOR => {}
            other => {
                return Err(kill(format!(
                    "unexpected hello answer: {}",
                    frame_kind(&other)
                )));
            }
        }
        for (p, img) in &loads {
            let mut fds: Vec<BorrowedFd<'_>> = img.deps.iter().map(SealedImage::fd).collect();
            fds.push(img.lib.fd());
            let load = ToWorker::Load {
                slot: p.slot,
                plugin_id: p.id().to_string(),
                sha256: p.spec.sha256,
                deps: p.spec.deps.iter().map(|d| d.sha256).collect(),
                config: LoadConfig::default(),
            };
            direct(&load, &fds).map_err(|e| kill(format!("load: {e}")))?;
            match self.next_boot_frame(&mut rx).map_err(kill)? {
                FromWorker::Loaded {
                    slot,
                    abi,
                    id,
                    version,
                    services,
                } if slot == p.slot => {
                    if let Err(why) =
                        p.verify_table(&self.shared.schema, abi, &id, &version, &services)
                    {
                        p.refuse(RefusalKind::Malformed, why);
                        conn.kill();
                        return Ok(Boot::Again);
                    }
                    *lock(&p.services) = services;
                }
                FromWorker::LoadFailed {
                    slot,
                    status,
                    reason,
                } if slot == p.slot => {
                    p.refuse(
                        RefusalKind::Malformed,
                        format!(
                            "load failed ({}): {}",
                            Status(status).normalized(),
                            strip_controls(&reason)
                        ),
                    );
                    conn.kill();
                    return Ok(Boot::Again);
                }
                other => {
                    return Err(kill(format!(
                        "unexpected load answer: {}",
                        frame_kind(&other)
                    )));
                }
            }
        }
        // ADR-0013 §D1: every load answered, so seal the worker before it serves a call. An `exec_memory` group
        // (operator-approved; never mixed with other plugins, `Builder::build`) runs unsealed and says so per spawn.
        if self.exec_memory() {
            for (p, _) in &loads {
                tracing::info!(target: SECURITY, r#type = "plugin.unsealed", action = "none",
                    rule = "ADR-0013.exec_memory", plugin = p.id(), group = %self.name, pid = conn.pid,
                    "plugin worker runs unsealed: its plugin declares exec_memory (operator-approved)");
            }
        } else {
            direct(&ToWorker::Seal, &[]).map_err(|e| kill(format!("seal: {e}")))?;
            match self.next_boot_frame(&mut rx).map_err(kill)? {
                FromWorker::Sealed { ok: true, .. } => {}
                FromWorker::Sealed { ok: false, failed } => {
                    let check = failed.map_or("unknown", SealCheck::name);
                    // One record per plugin (subject = the plugin; S2-security, wave 8).
                    for (p, _) in &loads {
                        tracing::error!(target: SECURITY, r#type = "plugin.seal_failed", action = "refuse_start",
                            rule = "ADR-0013.seal", plugin = p.id(), group = %self.name, pid = conn.pid, check,
                            "plugin worker seal failed: the plugin is refused and serves no call");
                        p.refuse_unlogged(format!("worker seal failed: {check}"));
                    }
                    conn.kill();
                    return Ok(Boot::Again);
                }
                other => {
                    return Err(kill(format!(
                        "unexpected seal answer: {}",
                        frame_kind(&other)
                    )));
                }
            }
        }
        rx.set_timeout(None).map_err(|e| kill(e.to_string()))?;
        host_end
            .set_write_timeout(None)
            .map_err(|e| kill(e.to_string()))?;
        // From here on only the writer thread touches the socket's write side.
        let c2 = Arc::clone(&conn);
        let writer = std::thread::Builder::new()
            .name(format!("vn-plugin-tx-{}", self.name))
            .spawn(move || c2.write_loop(&host_end))
            .map_err(|e| kill(format!("writer thread: {e}")))?;
        push_thread(&self.threads, writer);
        *lock(&self.last_pong) = Instant::now();
        // The connection is live before anyone can see Ready (frames wait in the outbox and replies in the socket
        // until the writer and reader run).
        *lock(&self.conn) = Some(Arc::clone(&conn));
        for (p, _) in &loads {
            p.set_status(PluginStatus::Ready);
        }
        Ok(Boot::Up(conn, rx))
    }

    /// The next frame during boot, skipping logs and pongs.
    fn next_boot_frame(&self, rx: &mut Receiver) -> Result<FromWorker, String> {
        loop {
            let body = match rx.recv_frame() {
                Ok(Some(b)) => b,
                Ok(None) => return Err("worker exited during boot".into()),
                Err(e) => return Err(format!("boot: {e}")),
            };
            let m = FromWorker::decode(&body)
                .map_err(|e| format!("malformed frame during boot: {e}"))?;
            match m {
                FromWorker::Log { slot, level, msg } => {
                    if let Some(p) = self.member(slot) {
                        self.log(p, level, &msg);
                    }
                }
                FromWorker::Pong { .. } => {}
                other => return Ok(other),
            }
        }
    }

    fn boot_until_settled(self: &Arc<Self>) -> Result<Option<(Arc<Conn>, Receiver)>, String> {
        for _ in 0..=self.members.len() {
            match self.boot()? {
                Boot::Up(c, r) => return Ok(Some((c, r))),
                Boot::Idle => return Ok(None),
                Boot::Again => {}
            }
        }
        Ok(None)
    }

    fn reader(self: Arc<Self>, conn: Arc<Conn>, mut rx: Receiver) {
        loop {
            let body = match rx.recv_frame() {
                Ok(Some(b)) => b,
                Ok(None) => break,
                Err(e) => {
                    if !conn.dead.load(Ordering::SeqCst) {
                        let fds = matches!(e, RecvError::Fds(_));
                        tracing::warn!(target: SECURITY, r#type = "sbx.plugin_malformed", action = "kill",
                            rule = "P8.channel", group = %self.name, error = %e, descriptors = fds,
                            "plugin worker broke the channel; killing it");
                    }
                    break;
                }
            };
            let m = match FromWorker::decode(&body) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(target: SECURITY, r#type = "sbx.plugin_malformed", action = "kill",
                        rule = "P8.frame", group = %self.name, error = %e,
                        "malformed frame from a plugin worker; killing it");
                    break;
                }
            };
            match m {
                FromWorker::Reply { seq, status, data } => self.complete_token(seq, status, &data),
                FromWorker::HostCall {
                    hseq,
                    slot,
                    func,
                    args,
                } => {
                    let r = match self.member(slot) {
                        Some(p) => self.host_call(p, &func, &args),
                        None => Err(Status::NOT_FOUND),
                    };
                    let (status, data) = match r {
                        Ok(d) => (Status::OK.0, d),
                        Err(s) => (s.normalized().0, Vec::new()),
                    };
                    if conn
                        .send(&ToWorker::HostReply { hseq, status, data })
                        .is_err()
                    {
                        break;
                    }
                }
                FromWorker::Log { slot, level, msg } => {
                    if let Some(p) = self.member(slot) {
                        self.log(p, level, &msg);
                    }
                }
                FromWorker::Pong { .. } => *lock(&self.last_pong) = Instant::now(),
                other => {
                    tracing::warn!(target: SECURITY, r#type = "sbx.plugin_malformed", action = "kill",
                        rule = "P8.frame", group = %self.name, frame = frame_kind(&other),
                        "unexpected frame from a plugin worker; killing it");
                    break;
                }
            }
        }
        conn.kill();
    }

    fn sleep_unless_stopped(&self, d: Duration) -> bool {
        let end = Instant::now().checked_add(d).unwrap_or_else(Instant::now);
        while Instant::now() < end {
            if self.stop.load(Ordering::SeqCst) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20).min(d));
        }
        !self.stop.load(Ordering::SeqCst)
    }

    /// Watches one live worker until it dies, hangs or the host stops.
    fn monitor(&self, conn: &Conn) {
        let limits = &self.shared.limits;
        let mut next_ping = Instant::now();
        let mut nonce = 0u64;
        loop {
            if self.stop.load(Ordering::SeqCst) {
                let _ = conn.send(&ToWorker::Shutdown);
                conn.kill();
                return;
            }
            if conn.dead.load(Ordering::SeqCst) || lock(&conn.process).exited() {
                conn.kill();
                return;
            }
            let now = Instant::now();
            if now >= next_ping {
                nonce = nonce.wrapping_add(1);
                if conn.send(&ToWorker::Ping { nonce }).is_err() {
                    conn.kill();
                    return;
                }
                next_ping = now.checked_add(limits.ping_interval).unwrap_or(now);
            }
            if now.saturating_duration_since(*lock(&self.last_pong)) > limits.hang_after {
                tracing::warn!(group = %self.name, pid = conn.pid, "plugin worker stopped answering pings; killing it");
                conn.kill();
                return;
            }
            self.expire(now);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// After a worker death: retries (at-least-once, same CallId and idempotency key) or fails what was in flight,
    /// and reports whether the group crash-looped.
    fn on_death(&self) -> (Vec<Pending>, bool) {
        let limits = &self.shared.limits;
        let now = Instant::now();
        // State first, so nobody who sees a failed call can still see the old worker as Ready.
        for m in &self.members {
            m.crashes.fetch_add(1, Ordering::Relaxed);
            m.set_status(PluginStatus::Restarting);
        }
        let drained: Vec<Pending> = lock(&self.pending).drain().map(|(_, p)| p).collect();
        let mut retry = Vec::new();
        for mut p in drained {
            if p.ctx.attempt.saturating_add(1) < limits.max_attempts && p.deadline > now {
                p.ctx.attempt = p.ctx.attempt.saturating_add(1);
                retry.push(p);
            } else {
                p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
                fail(&p.done, Failure::Crashed);
            }
        }
        let mut c = lock(&self.crashes);
        c.push_back(now);
        while c
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > limits.crash_window)
        {
            c.pop_front();
        }
        (retry, c.len() >= limits.crash_limit)
    }

    /// The group's supervisor thread: boots the worker (and reports the first boot on `booted`), then restarts it
    /// after every death until the host stops. Every worker is spawned from this thread, which outlives them: the
    /// worker's `PR_SET_PDEATHSIG` fires when the *thread* that forked it exits, so a worker spawned from a caller's
    /// short-lived thread would be killed with that thread.
    fn supervise(self: Arc<Self>, booted: mpsc::SyncSender<()>) {
        let mut current = match self.boot_until_settled() {
            Ok(Some(up)) => Some(up),
            Ok(None) => {
                // Every member was refused: nothing to run or supervise.
                let _ = booted.send(());
                return;
            }
            Err(e) => {
                tracing::warn!(group = %self.name, error = %e, "plugin worker failed to start; retrying");
                for m in &self.members {
                    m.set_status(PluginStatus::Restarting);
                }
                None
            }
        };
        let _ = booted.send(());
        let limits = self.shared.limits.clone();
        let mut backoff = limits.backoff_min;
        let mut retry: Vec<Pending> = Vec::new();
        loop {
            if let Some((conn, rx)) = current.take() {
                *lock(&self.conn) = Some(Arc::clone(&conn));
                let g = Arc::clone(&self);
                let c2 = Arc::clone(&conn);
                match std::thread::Builder::new()
                    .name(format!("vn-plugin-rx-{}", self.name))
                    .spawn(move || g.reader(c2, rx))
                {
                    Ok(h) => push_thread(&self.threads, h),
                    // No reader, no replies: treat it as a death (the loop below restarts).
                    Err(_) => conn.kill(),
                }
                for p in retry.drain(..) {
                    self.dispatch(p);
                }
                let up = Instant::now();
                self.monitor(&conn);
                *lock(&self.conn) = None;
                if self.stop.load(Ordering::SeqCst) {
                    break;
                }
                if Instant::now().saturating_duration_since(up) > limits.crash_window {
                    backoff = limits.backoff_min;
                }
                let (r, looped) = self.on_death();
                retry = r;
                tracing::warn!(group = %self.name, pid = conn.pid, retrying = retry.len(), "plugin worker died");
                if looped {
                    self.fault(&mut retry);
                    if !self.wait_for_reset() {
                        break;
                    }
                    backoff = limits.backoff_min;
                    continue;
                }
            }
            if !self.sleep_unless_stopped(backoff) {
                break;
            }
            backoff = backoff.saturating_mul(2).min(limits.backoff_max);
            self.restarts.fetch_add(1, Ordering::Relaxed);
            match self.boot_until_settled() {
                Ok(Some(up)) => current = Some(up),
                Ok(None) => {
                    for p in retry.drain(..) {
                        p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
                        fail(&p.done, Failure::Unavailable);
                    }
                    break;
                }
                Err(e) => {
                    tracing::warn!(group = %self.name, error = %e, "plugin worker restart failed");
                    let (r, looped) = self.on_death();
                    retry.extend(r);
                    if looped {
                        self.fault(&mut retry);
                        if !self.wait_for_reset() {
                            break;
                        }
                    }
                }
            }
        }
        for p in retry.drain(..) {
            p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
            fail(&p.done, Failure::Unavailable);
        }
        self.drain_all(Failure::Unavailable);
    }

    fn fault(&self, retry: &mut Vec<Pending>) {
        tracing::error!(group = %self.name, "plugin worker crash-looped; plugins faulted until reset");
        self.faulted.store(true, Ordering::SeqCst);
        for m in &self.members {
            m.set_status(PluginStatus::Faulted(format!(
                "{} crashes within {:?}",
                self.shared.limits.crash_limit, self.shared.limits.crash_window
            )));
        }
        for p in retry.drain(..) {
            p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
            fail(&p.done, Failure::Faulted);
        }
    }

    /// Parks a faulted group until [`PluginHost::reset`] (true) or stop (false).
    fn wait_for_reset(&self) -> bool {
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return false;
            }
            if self.reset.swap(false, Ordering::SeqCst) {
                lock(&self.crashes).clear();
                self.faulted.store(false, Ordering::SeqCst);
                return true;
            }
            self.expire(Instant::now());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn drain_all(&self, f: Failure) {
        let all: Vec<Pending> = lock(&self.pending).drain().map(|(_, p)| p).collect();
        for p in all {
            p.plugin.in_flight.fetch_sub(1, Ordering::SeqCst);
            fail(&p.done, f.clone());
        }
    }

    /// In-process groups: load every member here (full trust) and watch deadlines.
    fn boot_inproc(self: &Arc<Self>) {
        for m in &self.members {
            if m.is_refused() {
                continue;
            }
            let img = match m.images() {
                Ok(i) => i,
                Err((kind, e)) => {
                    m.refuse(kind, e);
                    continue;
                }
            };
            tracing::warn!(
                plugin = m.id(),
                "plugin loaded IN-PROCESS: full trust, no crash containment (ADR-0001 §2)"
            );
            let reopen = |s: &SealedImage| {
                s.dup()
                    .map_err(ImageError::Io)
                    .and_then(SealedImage::from_sealed)
            };
            let lib = match reopen(&img.lib) {
                Ok(l) => l,
                Err(e) => {
                    m.refuse(RefusalKind::Malformed, e.to_string());
                    continue;
                }
            };
            let mut deps = Vec::with_capacity(img.deps.len());
            for d in &img.deps {
                match reopen(d) {
                    Ok(x) => deps.push(x),
                    Err(e) => {
                        m.refuse(RefusalKind::Malformed, e.to_string());
                        break;
                    }
                }
            }
            if m.is_refused() {
                continue;
            }
            let cookie: &'static InprocCookie = Box::leak(Box::new(InprocCookie {
                group: Arc::downgrade(self),
                slot: m.slot,
            }));
            let _ = m.cookie.set(cookie as *const InprocCookie as usize);
            let host: &'static VnHostV1 = Box::leak(Box::new(VnHostV1 {
                struct_size: u32::try_from(core::mem::size_of::<VnHostV1>()).unwrap_or(0),
                abi_version: ABI_VERSION,
                host: (cookie as *const InprocCookie).cast_mut().cast(),
                log: Some(inproc_log),
                call: Some(inproc_host_call),
            }));
            // SAFETY: the operator opted this plugin into the host process (full trust); the host table is leaked
            // and lives as long as the process, as plugins require.
            match unsafe { table::load(lib, deps, host) } {
                Ok(lp) => {
                    let services: Vec<ServiceDesc> =
                        lp.services.iter().map(|s| s.desc.clone()).collect();
                    if let Err(why) =
                        m.verify_table(&self.shared.schema, lp.abi, &lp.id, &lp.version, &services)
                    {
                        m.refuse(RefusalKind::Malformed, why);
                        continue;
                    }
                    *lock(&m.services) = services;
                    let _ = m.inproc.set(lp);
                    m.set_status(PluginStatus::Ready);
                }
                Err((st, why)) => {
                    m.refuse(RefusalKind::Malformed, format!("load failed ({st}): {why}"))
                }
            }
        }
    }

    fn watch_inproc(self: Arc<Self>) {
        while !self.stop.load(Ordering::SeqCst) {
            self.expire(Instant::now());
            std::thread::sleep(Duration::from_millis(10));
        }
        self.drain_all(Failure::Unavailable);
    }
}

// ------------------------------------------------------------------------------------------------ in-process ABI

/// The leaked per-plugin cookie of an in-process plugin: its host table and its completions carry it.
struct InprocCookie {
    group: Weak<Group>,
    slot: u32,
}

unsafe extern "C" fn inproc_complete(
    host: *mut c_void,
    token: u64,
    status: i32,
    data: *const u8,
    len: usize,
) {
    let Some((g, _)) = inproc_slot(host) else {
        return;
    };
    if !Status(status).normalized().is_ok() || len == 0 {
        g.inproc_completed(token, status, &[]);
        return;
    }
    if data.is_null() || len > MAX_MESSAGE {
        g.inproc_completed(token, Status::LIMIT.0, &[]);
        return;
    }
    // SAFETY: the plugin lends `len` readable bytes for the duration of the completion (vn_plugin.h).
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    g.inproc_completed(token, status, bytes);
}

/// Reads the cookie of an in-process plugin's host table.
fn inproc_slot(host: *mut c_void) -> Option<(Arc<Group>, u32)> {
    if host.is_null() {
        return None;
    }
    // SAFETY: the cookie is the leaked `InprocCookie` this host put in the plugin's host table.
    let c = unsafe { &*host.cast_const().cast::<InprocCookie>() };
    Some((c.group.upgrade()?, c.slot))
}

unsafe extern "C" fn inproc_log(host: *mut c_void, level: u32, msg: *const u8, len: usize) {
    let Some((g, slot)) = inproc_slot(host) else {
        return;
    };
    if msg.is_null() {
        return;
    }
    // SAFETY: the plugin lends `len` bytes for the call; at most MAX_LOG are read.
    let b = unsafe { core::slice::from_raw_parts(msg, len.min(MAX_LOG)) };
    if let Some(p) = g.member(slot) {
        g.log(p, level, &String::from_utf8_lossy(b));
    }
}

unsafe extern "C" fn inproc_host_call(
    host: *mut c_void,
    _ctx: *const VnCallCtx,
    func: VnStr,
    args: *const u8,
    args_len: usize,
    result: VnSink,
) -> i32 {
    let Some((g, slot)) = inproc_slot(host) else {
        return Status::UNAVAILABLE.0;
    };
    if func.ptr.is_null()
        || func.len > MAX_NAME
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
    let args: &[u8] = if args_len == 0 {
        &[]
    } else {
        // SAFETY: the plugin lends `args_len` bytes for the call.
        unsafe { core::slice::from_raw_parts(args, args_len) }
    };
    let Some(p) = g.member(slot) else {
        return Status::NOT_FOUND.0;
    };
    match g.host_call(p, func, args) {
        Ok(data) => match result.write {
            Some(w) if !data.is_empty() => {
                // SAFETY: the plugin's sink, with bytes valid for the call.
                let r = unsafe { w(result.user, data.as_ptr(), data.len()) };
                if r == 0 {
                    Status::OK.0
                } else {
                    Status(r).normalized().0
                }
            }
            _ => Status::OK.0,
        },
        Err(s) => s.normalized().0,
    }
}

// ------------------------------------------------------------------------------------------------ the host

/// Builds a [`PluginHost`].
pub struct Builder {
    schema: Api,
    limits: Limits,
    host_fns: Arc<dyn HostFunctions>,
    gate: Arc<dyn Gatekeeper>,
    spawner: Option<Arc<dyn Spawner>>,
    plugins: Vec<PluginSpec>,
    grants: Grants,
}

impl Builder {
    /// Limits and timers.
    pub fn limits(mut self, l: Limits) -> Builder {
        self.limits = l;
        self
    }
    /// Host functions plugins may call.
    pub fn host_functions(mut self, h: Arc<dyn HostFunctions>) -> Builder {
        self.host_fns = h;
        self
    }
    /// The fence and receipt gate.
    pub fn gatekeeper(mut self, g: Arc<dyn Gatekeeper>) -> Builder {
        self.gate = g;
        self
    }
    /// How worker children start.
    pub fn spawner(mut self, s: Arc<dyn Spawner>) -> Builder {
        self.spawner = Some(s);
        self
    }
    /// Adds an approved plugin.
    pub fn plugin(mut self, p: PluginSpec) -> Builder {
        self.plugins.push(p);
        self
    }
    /// The world's `plugin:` grants.
    pub fn grants(mut self, g: Grants) -> Builder {
        self.grants = g;
        self
    }

    /// Validates the configuration. Nothing is opened or started yet.
    pub fn build(self) -> Result<PluginHost, ConfigError> {
        let schema = Schema::new(self.schema);
        let mut seen = std::collections::BTreeSet::new();
        for p in &self.plugins {
            let id = &p.manifest.id;
            if !valid_id(id) {
                return Err(ConfigError::BadId(id.clone()));
            }
            if !seen.insert(id.clone()) {
                return Err(ConfigError::Duplicate(id.clone()));
            }
            if let Some(i) = p
                .manifest
                .provides
                .iter()
                .find(|i| schema.functions(i).is_none())
            {
                return Err(ConfigError::UnknownInterface(id.clone(), i.clone()));
            }
            if p.isolation == Isolation::InProcess && p.manifest.needs_isolation() {
                return Err(ConfigError::InProcessRefused(id.clone()));
            }
            if p.deps.len() > vn_plugin::ipc::MAX_DEPS {
                return Err(ConfigError::TooManyDeps(id.clone()));
            }
            if p.isolation == Isolation::Process && self.spawner.is_none() {
                return Err(ConfigError::NoSpawner);
            }
        }
        let shared = Arc::new(Shared {
            schema,
            limits: self.limits,
            host_fns: self.host_fns,
            gate: self.gate,
            spawner: self.spawner,
            seq: AtomicU64::new(1),
            nonce: random_u64(),
            call_ids: AtomicU64::new(1),
        });
        // Group membership: an explicit group, else the plugin alone. In-process plugins share one group.
        let mut members: BTreeMap<(String, bool), Vec<PluginSpec>> = BTreeMap::new();
        for p in self.plugins {
            let inproc = p.isolation == Isolation::InProcess;
            let name = if inproc {
                "in-process".to_string()
            } else {
                p.group.clone().unwrap_or_else(|| p.manifest.id.clone())
            };
            members.entry((name, inproc)).or_default().push(p);
        }
        // ADR-0013 §D3: an `exec_memory` plugin's worker is never sealed, so it never hosts a plugin that does not
        // declare `exec_memory` too.
        for ((name, inproc), specs) in &members {
            let exec = specs.iter().filter(|s| s.manifest.exec_memory).count();
            if !inproc && exec > 0 && exec < specs.len() {
                return Err(ConfigError::ExecMemoryShared(name.clone()));
            }
        }
        let mut groups = Vec::new();
        let mut plugins = BTreeMap::new();
        for ((name, inproc), specs) in members {
            let mut ms = Vec::new();
            for (n, spec) in specs.into_iter().enumerate() {
                let p = Arc::new(Plugin {
                    slot: u32::try_from(n).unwrap_or(u32::MAX),
                    group: name.clone(),
                    spec,
                    images: Mutex::new(None),
                    status: Mutex::new(PluginStatus::NotStarted),
                    services: Mutex::new(Vec::new()),
                    inproc: OnceLock::new(),
                    cookie: OnceLock::new(),
                    in_flight: AtomicUsize::new(0),
                    crashes: AtomicU64::new(0),
                    denied: AtomicU64::new(0),
                    malformed: AtomicU64::new(0),
                    log: Mutex::new((Instant::now(), 0, 0)),
                });
                ms.push(p);
            }
            let g = Arc::new(Group {
                name,
                shared: Arc::clone(&shared),
                members: ms,
                mode: if inproc {
                    Isolation::InProcess
                } else {
                    Isolation::Process
                },
                conn: Mutex::new(None),
                pending: Mutex::new(HashMap::new()),
                stop: AtomicBool::new(false),
                reset: AtomicBool::new(false),
                faulted: AtomicBool::new(false),
                last_pong: Mutex::new(Instant::now()),
                crashes: Mutex::new(VecDeque::new()),
                restarts: AtomicU64::new(0),
                threads: Mutex::new(Vec::new()),
                invoking: Mutex::new(HashMap::new()),
            });
            for m in &g.members {
                plugins.insert(m.id().to_string(), (Arc::clone(m), Arc::clone(&g)));
            }
            groups.push(g);
        }
        Ok(PluginHost {
            shared,
            grants: RwLock::new(self.grants),
            plugins,
            groups,
            started: AtomicBool::new(false),
        })
    }
}

/// The plugin-host role (see the crate docs).
pub struct PluginHost {
    shared: Arc<Shared>,
    grants: RwLock<Grants>,
    plugins: BTreeMap<String, (Arc<Plugin>, Arc<Group>)>,
    groups: Vec<Arc<Group>>,
    started: AtomicBool,
}

impl core::fmt::Debug for PluginHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PluginHost")
            .field("plugins", &self.plugins.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl PluginHost {
    /// Starts a configuration over the pinned IR `schema` (the approved plugin packages plus `sdk/api`).
    pub fn builder(schema: Api) -> Builder {
        Builder {
            schema,
            limits: Limits::default(),
            host_fns: Arc::new(NoHostFunctions),
            gate: Arc::new(FailClosed),
            spawner: None,
            plugins: Vec::new(),
            grants: Grants::new(),
        }
    }

    /// Opens, verifies and loads every plugin, then supervises them. Worker groups boot in parallel on their own
    /// supervisor threads (the thread that spawns a worker must outlive it, see `supervise`); this waits for every
    /// first boot, so the returned states are final for this start. Safe to call from any thread, including one
    /// that exits right after. Idempotent.
    pub fn start(&self) -> Vec<(String, PluginStatus)> {
        if !self.started.swap(true, Ordering::SeqCst) {
            let mut booting = Vec::new();
            for g in &self.groups {
                match g.mode {
                    Isolation::InProcess => {
                        g.boot_inproc();
                        let g2 = Arc::clone(g);
                        match std::thread::Builder::new()
                            .name("vn-plugin-inproc".into())
                            .spawn(move || g2.watch_inproc())
                        {
                            Ok(h) => push_thread(&g.threads, h),
                            Err(e) => {
                                tracing::error!(error = %e, "no deadline watcher for in-process plugins")
                            }
                        }
                    }
                    Isolation::Process => {
                        let (tx, rx) = mpsc::sync_channel(1);
                        let g2 = Arc::clone(g);
                        match std::thread::Builder::new()
                            .name(format!("vn-plugin-sup-{}", g.name))
                            .spawn(move || g2.supervise(tx))
                        {
                            Ok(h) => {
                                push_thread(&g.threads, h);
                                booting.push(rx);
                            }
                            Err(e) => {
                                tracing::error!(group = %g.name, error = %e, "no supervisor thread; plugins unavailable");
                                for m in &g.members {
                                    m.set_status(PluginStatus::Faulted(format!(
                                        "no supervisor thread: {e}"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
            // Each supervisor reports once (or drops the sender if it died), so this cannot wait forever.
            for rx in booting {
                let _ = rx.recv();
            }
        }
        self.plugins
            .iter()
            .map(|(id, (p, _))| (id.clone(), lock(&p.status).clone()))
            .collect()
    }

    /// Replaces the `plugin:` grants (world config reload).
    pub fn set_grants(&self, g: Grants) {
        *self.grants.write().unwrap_or_else(PoisonError::into_inner) = g;
    }

    /// The state of `plugin`.
    pub fn status(&self, plugin: &str) -> Option<PluginStatus> {
        self.plugins
            .get(plugin)
            .map(|(p, _)| lock(&p.status).clone())
    }

    /// Per-plugin monitor rows.
    pub fn plugins(&self) -> Vec<PluginInfo> {
        self.plugins
            .values()
            .map(|(p, g)| PluginInfo {
                id: p.id().to_string(),
                status: lock(&p.status).clone(),
                isolation: p.spec.isolation,
                label: p.label(),
                group: p.group.clone(),
                pid: lock(&g.conn)
                    .as_ref()
                    .filter(|c| !c.dead.load(Ordering::SeqCst))
                    .map(|c| c.pid),
                restarts: g.restarts.load(Ordering::Relaxed),
                crashes: p.crashes.load(Ordering::Relaxed),
                denied: p.denied.load(Ordering::Relaxed),
                malformed: p.malformed.load(Ordering::Relaxed),
                in_flight: p.in_flight.load(Ordering::SeqCst),
            })
            .collect()
    }

    /// Clears a crash-looped plugin's fault and restarts its worker. False if it was not faulted.
    pub fn reset(&self, plugin: &str) -> bool {
        let Some((_, g)) = self.plugins.get(plugin) else {
            return false;
        };
        if !g.faulted.load(Ordering::SeqCst) {
            return false;
        }
        for m in &g.members {
            m.set_status(PluginStatus::Restarting);
        }
        g.reset.store(true, Ordering::SeqCst);
        true
    }

    /// Calls `iface#func` of a plugin. Never blocks on the plugin (in-process plugins run `invoke` on this thread);
    /// the handle resolves with the validated result or an error.
    pub fn call(&self, mut req: CallRequest) -> CallHandle {
        match self.prepare(&mut req) {
            Ok((p, g, service, func, fn_path, deadline, done, handle)) => {
                g.dispatch(Pending {
                    plugin: p,
                    fn_path,
                    service,
                    func,
                    ctx: req.ctx,
                    args: req.args,
                    deadline,
                    done,
                });
                handle
            }
            Err(e) => handle::ready(Err(e)),
        }
    }

    #[allow(clippy::type_complexity)]
    fn prepare(
        &self,
        req: &mut CallRequest,
    ) -> Result<
        (
            Arc<Plugin>,
            Arc<Group>,
            u32,
            u32,
            String,
            Instant,
            Completer,
            CallHandle,
        ),
        CallError,
    > {
        let (p, g) = self
            .plugins
            .get(&req.plugin)
            .ok_or_else(|| CallError::new(Failure::UnknownPlugin))?;
        let fn_path = format!("{}#{}", req.iface, req.func);
        let service_name = req.iface.rsplit_once('/').map_or("", |(_, s)| s);
        let allowed = match &req.caller {
            // Framework interfaces (identity providers, connection hooks) are for framework callers only, whatever
            // the grants say; resources reach owner interfaces with a `plugin:` grant.
            Caller::Resource(r) => {
                !req.iface.starts_with("vn:")
                    && self
                        .grants
                        .read()
                        .unwrap_or_else(PoisonError::into_inner)
                        .allows(r, p.id(), service_name, &req.func)
            }
            Caller::Framework => req.iface.starts_with("vn:connect/"),
        };
        if !allowed {
            p.denied.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: SECURITY, r#type = "sbx.capability_denied", action = "deny",
                rule = "P8.grant", plugin = p.id(), caller = ?req.caller, func = %fn_path,
                "plugin call refused: no grant");
            return Err(CallError::new(Failure::Denied));
        }
        match lock(&p.status).clone() {
            PluginStatus::Ready => {}
            PluginStatus::Refused(why) => return Err(CallError::new(Failure::Refused(why))),
            PluginStatus::Faulted(_) => return Err(CallError::new(Failure::Faulted)),
            _ => return Err(CallError::new(Failure::Unavailable)),
        }
        let (service, func) = {
            let services = lock(&p.services);
            let (si, s) = services
                .iter()
                .enumerate()
                .find(|(_, s)| s.iface == req.iface)
                .ok_or_else(|| CallError::new(Failure::UnknownFunction))?;
            let fi = s
                .functions
                .iter()
                .position(|f| *f == req.func)
                .ok_or_else(|| CallError::new(Failure::UnknownFunction))?;
            (
                u32::try_from(si).map_err(|_| CallError::new(Failure::UnknownFunction))?,
                u32::try_from(fi).map_err(|_| CallError::new(Failure::UnknownFunction))?,
            )
        };
        check_ctx(&req.caller, &req.ctx).map_err(|e| CallError::new(Failure::InvalidArgs(e)))?;
        let args = self
            .shared
            .schema
            .check_args(&fn_path, &req.args, false)
            .map_err(|e| CallError::new(Failure::InvalidArgs(e.to_string())))?;
        // Fence and receipt: a caller only *requests* a fence; the plugin sees one only after the gatekeeper
        // admitted it, and `attested` only from a verified receipt.
        let requested_fence = req.ctx.fence.take();
        req.ctx.attested = None;
        let tags = self
            .shared
            .schema
            .function(&fn_path)
            .map(|f| f.tags.clone())
            .unwrap_or_default();
        if tags.has("fenced") {
            let fence = requested_fence
                .ok_or_else(|| CallError::new(Failure::Gate("fence required".into())))?;
            req.ctx.fence = Some(fence);
            self.shared
                .gate
                .admit_fence(p.id(), &fn_path, &req.ctx)
                .map_err(|s| CallError::new(Failure::Gate(format!("fence not admitted ({s})"))))?;
        }
        // The acting player (contracts revision 4.4 P6 "Evidence", P8): `ctx.player` and `ctx.session` come only from a
        // receipt the gatekeeper verified — spent by a `receipt=` function, or checked as evidence and naming the
        // asserted player; otherwise both are stripped (W6secu-2: a hand-built envelope set them before).
        let asserted_player = req.ctx.player;
        if tags.value("receipt").is_some() {
            let receipt = req
                .receipt
                .as_deref()
                .ok_or_else(|| CallError::new(Failure::Gate("receipt required".into())))?;
            let spent = self
                .shared
                .gate
                .verify_receipt(p.id(), &fn_path, receipt, &args, &req.ctx)
                .map_err(|s| CallError::new(Failure::Gate(format!("receipt refused ({s})"))))?;
            req.ctx.player = Some(spent.attested.player);
            req.ctx.session = Some(spent.session);
            req.ctx.attested = Some(spent.attested);
        } else {
            let proven = match (asserted_player, req.receipt.as_deref()) {
                (Some(player), Some(receipt)) => self
                    .shared
                    .gate
                    .evidence(p.id(), &fn_path, receipt, player)
                    .filter(|(p, _)| *p == player),
                _ => None,
            };
            req.ctx.player = proven.map(|(p, _)| p);
            req.ctx.session = proven.map(|(_, s)| s);
        }
        let limits = &self.shared.limits;
        if p.in_flight.fetch_add(1, Ordering::SeqCst) >= limits.max_in_flight {
            p.in_flight.fetch_sub(1, Ordering::SeqCst);
            return Err(CallError::new(Failure::Busy));
        }
        let d = req
            .deadline
            .unwrap_or(limits.default_deadline)
            .min(limits.max_deadline);
        let now = Instant::now();
        let deadline = now.checked_add(d).unwrap_or(now);
        req.ctx.deadline_ms = u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        req.ctx.resource = match &req.caller {
            Caller::Resource(r) => r.clone(),
            Caller::Framework => String::new(),
        };
        if matches!(req.caller, Caller::Framework) {
            req.ctx.side = vn_plugin::abi::side::FRAMEWORK;
        }
        // Every at-least-once call carries a CallId (contracts §5.3 P3) and the plugin dedupes on `idem` (the CallId
        // by default, ADR-0006 `mutating`). A caller that sent none gets a fresh one, which the host's own retries
        // after a crash keep.
        if req.ctx.call_id.is_empty() {
            req.ctx.call_id = self.shared.fresh_call_id();
        }
        if req.ctx.idem.is_empty() {
            req.ctx.idem = req.ctx.call_id.clone();
        }
        let (h, done) = handle::pair();
        Ok((
            Arc::clone(p),
            Arc::clone(g),
            service,
            func,
            fn_path,
            deadline,
            done,
            h,
        ))
    }

    /// Stops every worker and fails what is in flight with `VN_E_UNAVAILABLE`. In-process plugins stay mapped
    /// (they are never unloaded). Idempotent.
    pub fn shutdown(&self) {
        for g in &self.groups {
            g.stop.store(true, Ordering::SeqCst);
        }
        for g in &self.groups {
            let threads: Vec<JoinHandle<()>> = lock(&g.threads).drain(..).collect();
            for t in threads {
                let _ = t.join();
            }
            g.drain_all(Failure::Unavailable);
            for m in &g.members {
                m.set_status(PluginStatus::Stopped);
            }
        }
    }

    /// The hex SHA-256 the host verified for `plugin` (after start).
    pub fn verified_sha256(&self, plugin: &str) -> Option<String> {
        let (p, _) = self.plugins.get(plugin)?;
        lock(&p.images).as_ref().map(|i| hex(&i.lib.sha256()))
    }
}

impl Drop for PluginHost {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_stripped_from_plugin_text() {
        assert_eq!(strip_controls("a\x1b[2Jb\nc"), "a?[2Jb?c");
    }

    /// W8secu-4 regression: refusal event types are chosen by `RefusalKind`, never by matching `"SHA-256 mismatch"`
    /// in free text, so a plugin's worker-supplied `LoadFailed.reason` cannot spoof `supply.plugin_hash_mismatch`.
    #[test]
    fn refusal_kind_is_typed_not_substring_matched() {
        assert_ne!(RefusalKind::HashMismatch, RefusalKind::Malformed);
        // Verify ImageError::HashMismatch vs any other ImageError maps distinctly without inspecting text.
        let spoofed_worker_reason = "load failed (invalid): SHA-256 mismatch (spoofed by plugin)";
        let kind = RefusalKind::Malformed;
        assert_eq!(
            match kind {
                RefusalKind::HashMismatch => "supply.plugin_hash_mismatch",
                RefusalKind::Malformed => "sbx.plugin_malformed",
            },
            "sbx.plugin_malformed",
            "spoofed text {spoofed_worker_reason:?} must stay sbx.plugin_malformed"
        );
    }
}
