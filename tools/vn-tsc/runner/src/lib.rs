// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-tsc-runner
//!
//! The Luau side of the vn-tsc differential suite (ADR-0004 §b.4, contracts §5.17): it executes a
//! directory of `vn-tsc` output (`.luau` modules) on mlua's Luau and returns the lines the program
//! wrote with `out(line)`. The Node side runs the same TypeScript through `tsc` and Node; any
//! difference fails the suite (`tools/vn-tsc/scripts/test.mjs`, `tests/differential.rs`).
//!
//! The runner implements the **vn-tsc host contract** (`tools/vn-tsc/README.md`), the minimum a
//! Luau host must provide for vn-tsc output:
//!
//! - `require(id)` resolves module ids (`cases.numbers`, `lualib_bundle`) from the bundle only,
//!   loads each module once, as source text (bytecode is refused, S-LUAUSB), and refuses cycles;
//! - `__vn_microtask(job)` queues a job; the host runs the queue in FIFO order at the end of the
//!   entry, including jobs queued by jobs (TP3, X13);
//! - the Luau libraries `bit32`, `math`, `string`, `table`, `utf8`, `coroutine` and `buffer`.
//!
//! It is test tooling, not the production host (`runtime/vn-runtime-luau`), but it treats the bundle
//! as untrusted: the VM is sandboxed (read-only builtins), has no filesystem, clock, `loadstring`,
//! `getfenv`/`setfenv`, `print` or `debug`, and runs under an interrupt budget, a wall-clock
//! deadline, a memory limit and queue and output caps, so a hostile or runaway program ends with an
//! error instead of a hang or a crash (`tests/sandbox.rs`).
//!
//! ## CPU: interrupts and the wall clock (T4code-24)
//!
//! Luau calls the interrupt at function calls and loop back-edges, never inside a C builtin, so an
//! interrupt count is no CPU bound: a loop of slow builtins (`string.find` with a long plain needle,
//! `string.upper` on megabytes) spends milliseconds per interrupt. Every run therefore also has a
//! wall-clock deadline ([`Limits::wall`]), checked in the interrupt, and runs on its own thread:
//! when one builtin call alone outlives the deadline by [`ABANDON_GRACE`], [`run`] stops waiting,
//! returns an error and abandons the thread, whose next interrupt ends it.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use mlua::chunk::ChunkMode;
use mlua::{Function, Lua, LuaOptions, StdLib, Value, VmState};

/// Per-module source cap (contracts §5.17 [INVENTED there]).
pub const MAX_MODULE_BYTES: usize = 1024 * 1024;
/// Per-bundle source cap (contracts §5.17 [INVENTED there]).
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Modules per bundle [INVENTED].
pub const MAX_MODULES: usize = 4096;
/// Directory depth followed by [`Bundle::from_dir`] [INVENTED].
pub const MAX_DIR_DEPTH: usize = 32;
/// Longest module id accepted, in bytes [INVENTED].
pub const MAX_MODULE_ID_BYTES: usize = 512;
/// How long [`run`] waits past [`Limits::wall`] for a VM stuck inside one builtin call before it
/// abandons the run [INVENTED].
pub const ABANDON_GRACE: Duration = Duration::from_secs(1);
/// Stack of the thread a run executes on (Luau's C recursion and the compiler need more than the
/// 2 MiB default of spawned threads) [INVENTED].
pub const RUN_STACK_BYTES: usize = 16 * 1024 * 1024;
/// Interrupts between two reads of the clock [INVENTED].
const CLOCK_EVERY: u64 = 64;

/// Why a bundle could not be assembled.
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}: not a regular file or directory (symlinks are refused)")]
    NotRegular(PathBuf),
    #[error("{0}: directory nesting exceeds {MAX_DIR_DEPTH}")]
    TooDeep(PathBuf),
    #[error("invalid module id {0:?} (dot-separated segments of [A-Za-z0-9_-])")]
    BadModuleId(String),
    #[error("module {id} is {bytes} bytes; the cap is {MAX_MODULE_BYTES} (contracts 5.17)")]
    ModuleTooLarge { id: String, bytes: usize },
    #[error("the bundle exceeds {MAX_BUNDLE_BYTES} bytes (contracts 5.17)")]
    BundleTooLarge,
    #[error("the bundle exceeds {MAX_MODULES} modules")]
    TooManyModules,
    #[error("module {0} is not UTF-8 source text")]
    NotText(String),
    #[error(
        "module {0} looks like Luau bytecode or binary data; only source is accepted (S-LUAUSB)"
    )]
    Binary(String),
    #[error("module {0} is given twice")]
    Duplicate(String),
}

/// Why a run could not start (script failures are reported in [`Outcome::error`] instead).
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("entry module {0:?} is not in the bundle")]
    UnknownEntry(String),
    #[error("Luau setup failed: {0}")]
    Setup(String),
    #[error("the run thread could not start: {0}")]
    Thread(String),
}

impl From<mlua::Error> for RunError {
    fn from(e: mlua::Error) -> Self {
        RunError::Setup(describe(&e))
    }
}

/// `true` for ids such as `lualib_bundle` or `cases.numbers`: 1 to 64 dot-separated segments of
/// ASCII letters, digits, `_` and `-`, at most [`MAX_MODULE_ID_BYTES`] bytes. No `/`, `\`, `..`,
/// `@` or empty segment, so an id can never name a path.
#[must_use]
pub fn is_valid_module_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_MODULE_ID_BYTES {
        return false;
    }
    let mut segments = 0usize;
    for segment in id.split('.') {
        segments = segments.saturating_add(1);
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return false;
        }
    }
    segments <= 64
}

/// The module id of a bundle-relative `.luau` path (`cases/numbers.luau` → `cases.numbers`), or
/// `None` for any other file (source maps, data). A `.` inside a directory or file stem would make
/// the id ambiguous (`a.b/x.luau` and `a/b/x.luau`), so such paths have no id (vn-tsc replaces
/// dots in path segments with `_`).
#[must_use]
pub fn module_id_of(relative: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(part) => parts.push(part.to_str()?.to_owned()),
            _ => return None,
        }
    }
    let last = parts.pop()?;
    let stem = last.strip_suffix(".luau")?;
    parts.push(stem.to_owned());
    if parts.iter().any(|p| p.contains('.')) {
        return None;
    }
    let id = parts.join(".");
    is_valid_module_id(&id).then_some(id)
}

/// Rejects anything but plain source text: invalid UTF-8, NUL bytes, or a leading control byte
/// (Luau bytecode starts with its version byte, 0 to 6).
fn check_source(id: &str, source: &[u8]) -> Result<(), BundleError> {
    if std::str::from_utf8(source).is_err() {
        return Err(BundleError::NotText(id.to_owned()));
    }
    let leading_control = source
        .first()
        .is_some_and(|b| *b < 0x09 || (*b > 0x0d && *b < 0x20) || *b == 0x1b);
    if leading_control || source.contains(&0) {
        return Err(BundleError::Binary(id.to_owned()));
    }
    Ok(())
}

/// A set of Luau modules by id, within the contracts §5.17 caps.
#[derive(Debug, Clone, Default)]
pub struct Bundle {
    modules: BTreeMap<String, String>,
    bytes: usize,
}

impl Bundle {
    /// An empty bundle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one module. The id and the source are validated (see [`is_valid_module_id`]).
    pub fn insert(&mut self, id: &str, source: impl Into<Vec<u8>>) -> Result<(), BundleError> {
        let source = source.into();
        if !is_valid_module_id(id) {
            return Err(BundleError::BadModuleId(id.to_owned()));
        }
        if self.modules.contains_key(id) {
            return Err(BundleError::Duplicate(id.to_owned()));
        }
        if self.modules.len() >= MAX_MODULES {
            return Err(BundleError::TooManyModules);
        }
        if source.len() > MAX_MODULE_BYTES {
            return Err(BundleError::ModuleTooLarge {
                id: id.to_owned(),
                bytes: source.len(),
            });
        }
        let total = self
            .bytes
            .checked_add(source.len())
            .filter(|t| *t <= MAX_BUNDLE_BYTES)
            .ok_or(BundleError::BundleTooLarge)?;
        check_source(id, &source)?;
        let text = String::from_utf8(source).map_err(|_| BundleError::NotText(id.to_owned()))?;
        self.modules.insert(id.to_owned(), text);
        self.bytes = total;
        Ok(())
    }

    /// Reads every `.luau` file under `dir` (other files are ignored). Symlinks and special files
    /// are refused, so the bundle cannot reach outside `dir`.
    pub fn from_dir(dir: &Path) -> Result<Self, BundleError> {
        let mut bundle = Self::new();
        bundle.read_dir(dir, Path::new(""), 0)?;
        Ok(bundle)
    }

    fn read_dir(&mut self, base: &Path, rel: &Path, depth: usize) -> Result<(), BundleError> {
        let dir = base.join(rel);
        if depth > MAX_DIR_DEPTH {
            return Err(BundleError::TooDeep(dir));
        }
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| BundleError::Io { path, source }
        };
        let mut entries = Vec::new();
        for entry in fs::read_dir(&dir).map_err(io(&dir))? {
            let entry = entry.map_err(io(&dir))?;
            entries.push(entry.file_name());
        }
        entries.sort();
        for name in entries {
            let child_rel = rel.join(&name);
            let child = base.join(&child_rel);
            let meta = fs::symlink_metadata(&child).map_err(io(&child))?;
            if meta.is_dir() {
                self.read_dir(base, &child_rel, depth.saturating_add(1))?;
            } else if meta.is_file() {
                if let Some(id) = module_id_of(&child_rel) {
                    if meta.len() > MAX_MODULE_BYTES as u64 {
                        return Err(BundleError::ModuleTooLarge {
                            id,
                            bytes: usize::try_from(meta.len()).unwrap_or(usize::MAX),
                        });
                    }
                    let source = fs::read(&child).map_err(io(&child))?;
                    self.insert(&id, source)?;
                } else if child_rel
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("luau"))
                {
                    let shown = child_rel.to_string_lossy().into_owned();
                    return Err(BundleError::BadModuleId(shown));
                }
            } else {
                return Err(BundleError::NotRegular(child));
            }
        }
        Ok(())
    }

    /// The module ids, sorted.
    pub fn module_ids(&self) -> impl Iterator<Item = &str> {
        self.modules.keys().map(String::as_str)
    }

    /// The source of one module.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&str> {
        self.modules.get(id).map(String::as_str)
    }

    /// Number of modules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.modules.len()
    }

    /// `true` when the bundle has no module.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }
}

/// Caps for one run. The defaults [INVENTED] fit the differential suite with a wide margin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Interrupt callbacks (Luau calls them at function calls and loop back-edges, ADR-0004 F04).
    /// Deterministic, but no CPU bound on its own: see [`Limits::wall`].
    pub interrupts: u64,
    /// Wall-clock deadline of the whole run (module load and microtasks), checked in the interrupt;
    /// a single builtin call that outlives it by [`ABANDON_GRACE`] abandons the run (T4code-24).
    pub wall: Duration,
    /// Bytes the VM may allocate (mlua's allocator limit).
    pub memory_bytes: usize,
    /// Microtask jobs run per entry (and the most that may be pending at once).
    pub jobs: usize,
    /// Lines `out` accepts.
    pub output_lines: usize,
    /// Bytes per line.
    pub line_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            interrupts: 50_000_000,
            wall: Duration::from_secs(10),
            memory_bytes: 64 * 1024 * 1024,
            jobs: 1_000_000,
            output_lines: 100_000,
            line_bytes: 64 * 1024,
        }
    }
}

/// What one run produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Lines written with `out`, in order (also those before an error).
    pub lines: Vec<String>,
    /// The error that ended the run, if any (uncaught error, cap, refused `require`).
    pub error: Option<String>,
    /// Microtask jobs run.
    pub jobs_run: usize,
}

fn runtime(message: impl Into<String>) -> mlua::Error {
    mlua::Error::runtime(message.into())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// One error as text, with the causes of callback errors (no traceback addresses).
fn describe(error: &mlua::Error) -> String {
    match error {
        mlua::Error::CallbackError { cause, .. } => describe(cause),
        mlua::Error::MemoryError(message) => format!("memory limit: {message}"),
        other => other.to_string(),
    }
}

/// Libraries the vn-tsc host contract provides (the base library is always loaded).
fn contract_libs() -> StdLib {
    StdLib::COROUTINE
        | StdLib::TABLE
        | StdLib::STRING
        | StdLib::UTF8
        | StdLib::BIT
        | StdLib::MATH
        | StdLib::BUFFER
}

/// Base-library globals the runner removes: code loading, environment access, output, GC
/// introspection (non-deterministic) and mlua's filesystem `require` (replaced).
const REMOVED_GLOBALS: [&str; 8] = [
    "require",
    "loadstring",
    "getfenv",
    "setfenv",
    "print",
    "gcinfo",
    "collectgarbage",
    "debug",
];

/// Output lines, shared with the waiting caller so an abandoned run still reports what it wrote.
type Lines = Arc<Mutex<Vec<String>>>;

struct Host {
    lua: Lua,
    require: Function,
    lines: Lines,
    queue: Rc<RefCell<VecDeque<Function>>>,
}

impl Host {
    fn new(
        bundle: &Bundle,
        limits: &Limits,
        lines: Lines,
        deadline: Instant,
        abandoned: Arc<AtomicBool>,
    ) -> Result<Self, RunError> {
        let lua = Lua::new_with(contract_libs(), LuaOptions::default())?;
        let globals = lua.globals();
        for name in REMOVED_GLOBALS {
            globals.raw_set(name, Value::Nil)?;
        }

        let out = {
            let lines = Arc::clone(&lines);
            let max_lines = limits.output_lines;
            let max_bytes = limits.line_bytes;
            lua.create_function(move |_, line: Value| {
                let Value::String(line) = line else {
                    return Err(runtime(format!(
                        "out expects a string, got {}",
                        line.type_name()
                    )));
                };
                let bytes = line.as_bytes();
                if bytes.len() > max_bytes {
                    return Err(runtime(format!("out: line exceeds {max_bytes} bytes")));
                }
                let mut lines = lines.lock().unwrap_or_else(PoisonError::into_inner);
                if lines.len() >= max_lines {
                    return Err(runtime(format!("out: more than {max_lines} lines")));
                }
                let text = match std::str::from_utf8(&bytes) {
                    Ok(text) => text.to_owned(),
                    // Never equal to a Node line, so the divergence is reported, not masked.
                    Err(_) => format!("<invalid UTF-8 {}>", hex(&bytes)),
                };
                lines.push(text);
                Ok(())
            })?
        };
        globals.raw_set("out", out)?;

        let queue = Rc::new(RefCell::new(VecDeque::new()));
        let microtask = {
            let queue = Rc::clone(&queue);
            let max_pending = limits.jobs;
            lua.create_function(move |_, job: Value| {
                let Value::Function(job) = job else {
                    return Err(runtime("__vn_microtask expects a function"));
                };
                let mut queue = queue.borrow_mut();
                if queue.len() >= max_pending {
                    return Err(runtime(format!(
                        "__vn_microtask: more than {max_pending} pending jobs"
                    )));
                }
                queue.push_back(job);
                Ok(())
            })?
        };
        globals.raw_set("__vn_microtask", microtask)?;

        let modules: Rc<BTreeMap<String, String>> = Rc::new(bundle.modules.clone());
        // id -> None while the module runs (cycle detection), Some(exports) after.
        let loaded: Rc<RefCell<BTreeMap<String, Option<Value>>>> =
            Rc::new(RefCell::new(BTreeMap::new()));
        let require = lua.create_function(move |lua, id: Value| -> mlua::Result<Value> {
            let Value::String(id) = id else {
                return Err(runtime("require expects a module id string"));
            };
            let id = id
                .to_str()
                .map_err(|_| runtime("require: the module id is not UTF-8"))?
                .to_owned();
            if !is_valid_module_id(&id) {
                return Err(runtime(format!("require: invalid module id {id:?}")));
            }
            if let Some(state) = loaded.borrow().get(&id) {
                return match state {
                    Some(exports) => Ok(exports.clone()),
                    None => Err(runtime(format!("require: cyclic require of {id}"))),
                };
            }
            let Some(source) = modules.get(&id) else {
                return Err(runtime(format!(
                    "require: module {id} is not in the bundle"
                )));
            };
            loaded.borrow_mut().insert(id.clone(), None);
            let chunk = lua
                .load(source.as_str())
                .set_name(format!("={id}"))
                .set_mode(ChunkMode::Text)
                .into_function()?;
            let exports: Value = chunk.call(())?;
            // A module that returns nothing is `true`, as with Lua's require.
            let exports = if exports.is_nil() {
                Value::Boolean(true)
            } else {
                exports
            };
            loaded.borrow_mut().insert(id, Some(exports.clone()));
            Ok(exports)
        })?;
        globals.raw_set("require", require.clone())?;
        drop(globals);

        // Read-only builtins and a per-thread writable environment (ADR-0004 F04).
        lua.sandbox(true)?;
        lua.set_memory_limit(limits.memory_bytes)?;

        {
            let interrupts = Cell::new(0u64);
            let budget = limits.interrupts;
            let wall = limits.wall;
            lua.set_interrupt(move |_| {
                let count = interrupts.get().saturating_add(1);
                interrupts.set(count);
                if count > budget {
                    return Err(runtime(format!(
                        "CPU budget exhausted ({budget} interrupts)"
                    )));
                }
                // The interrupt never runs inside a builtin: bound the time between interrupts too.
                if abandoned.load(Ordering::Acquire)
                    || (count.is_multiple_of(CLOCK_EVERY) && Instant::now() >= deadline)
                {
                    return Err(runtime(format!(
                        "wall-clock budget exhausted ({} ms)",
                        wall.as_millis()
                    )));
                }
                Ok(VmState::Continue)
            });
        }

        Ok(Self {
            lua,
            require,
            lines,
            queue,
        })
    }

    fn run(self, entry: &str, limits: &Limits) -> Outcome {
        let mut error = self
            .require
            .call::<Value>(entry)
            .err()
            .map(|e| describe(&e));
        let mut jobs_run = 0usize;
        while error.is_none() {
            let job = self.queue.borrow_mut().pop_front();
            let Some(job) = job else { break };
            if jobs_run >= limits.jobs {
                error = Some(format!("microtask budget exhausted ({} jobs)", limits.jobs));
                break;
            }
            jobs_run = jobs_run.saturating_add(1);
            if let Err(e) = job.call::<()>(()) {
                error = Some(format!("uncaught error in a microtask: {}", describe(&e)));
            }
        }
        // Drop queued jobs (they hold VM references) before the VM goes away.
        self.queue.borrow_mut().clear();
        let lines = std::mem::take(&mut *self.lines.lock().unwrap_or_else(PoisonError::into_inner));
        drop(self.require);
        drop(self.lua);
        Outcome {
            lines,
            error,
            jobs_run,
        }
    }
}

/// Runs `entry` (a module id) of `bundle` in a fresh sandboxed VM, then drains the microtask queue.
///
/// The VM runs on its own thread under [`Limits::wall`]. If one builtin call keeps it past the
/// deadline plus [`ABANDON_GRACE`] (where no interrupt can stop it), the run is abandoned: this
/// returns an [`Outcome`] with the lines written so far and a wall-clock error, and the thread ends
/// at its next interrupt.
pub fn run(bundle: &Bundle, entry: &str, limits: &Limits) -> Result<Outcome, RunError> {
    if bundle.get(entry).is_none() {
        return Err(RunError::UnknownEntry(entry.to_owned()));
    }
    let start = Instant::now();
    let deadline = start.checked_add(limits.wall).unwrap_or(start);
    let lines: Lines = Arc::new(Mutex::new(Vec::new()));
    let abandoned = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Result<Outcome, RunError>>();
    let worker = {
        let bundle = bundle.clone();
        let entry = entry.to_owned();
        let limits = limits.clone();
        let lines = Arc::clone(&lines);
        let abandoned = Arc::clone(&abandoned);
        move || {
            let outcome = Host::new(&bundle, &limits, lines, deadline, abandoned)
                .map(|host| host.run(&entry, &limits));
            let _ = tx.send(outcome);
        }
    };
    std::thread::Builder::new()
        .name("vn-tsc-run".into())
        .stack_size(RUN_STACK_BYTES)
        .spawn(worker)
        .map_err(|e| RunError::Thread(e.to_string()))?;
    let wait = limits.wall.saturating_add(ABANDON_GRACE);
    match rx.recv_timeout(wait) {
        Ok(outcome) => outcome,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            abandoned.store(true, Ordering::Release);
            let lines = lines.lock().unwrap_or_else(PoisonError::into_inner).clone();
            Ok(Outcome {
                lines,
                error: Some(format!(
                    "wall-clock budget exhausted ({} ms) inside a builtin call; the run was abandoned",
                    limits.wall.as_millis()
                )),
                jobs_run: 0,
            })
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(RunError::Thread(
            "the run thread ended without a result".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_ids() {
        for ok in ["lualib_bundle", "cases.numbers", "a-b.c_d.E9"] {
            assert!(is_valid_module_id(ok), "{ok}");
        }
        for bad in [
            "", ".", "a..b", ".a", "a.", "../x", "a/b", "a\\b", "@self/x", "a b", "é", "a.\0",
        ] {
            assert!(!is_valid_module_id(bad), "{bad:?}");
        }
        assert!(!is_valid_module_id(&"a".repeat(MAX_MODULE_ID_BYTES + 1)));
        assert!(!is_valid_module_id(&vec!["a"; 65].join(".")));
        assert!(is_valid_module_id(&vec!["a"; 64].join(".")));
    }

    #[test]
    fn paths_to_ids() {
        assert_eq!(
            module_id_of(Path::new("cases/numbers.luau")).as_deref(),
            Some("cases.numbers")
        );
        assert_eq!(
            module_id_of(Path::new("lualib_bundle.luau")).as_deref(),
            Some("lualib_bundle")
        );
        assert_eq!(module_id_of(Path::new("cases/numbers.luau.map")), None);
        assert_eq!(module_id_of(Path::new("../x.luau")), None);
        assert_eq!(module_id_of(Path::new("a.b/x.luau")), None);
    }

    #[test]
    fn sources_are_text_only() {
        let mut b = Bundle::new();
        assert!(matches!(
            b.insert("m", b"\x06\x03abc".to_vec()),
            Err(BundleError::Binary(_))
        ));
        assert!(matches!(
            b.insert("m", b"\x1bLua".to_vec()),
            Err(BundleError::Binary(_))
        ));
        assert!(matches!(
            b.insert("m", b"return 1\0".to_vec()),
            Err(BundleError::Binary(_))
        ));
        assert!(matches!(
            b.insert("m", vec![0xff, 0xfe]),
            Err(BundleError::NotText(_))
        ));
        assert!(b.insert("m", "\n\treturn 1").is_ok());
        assert!(matches!(
            b.insert("m", "return 2"),
            Err(BundleError::Duplicate(_))
        ));
    }

    #[test]
    fn caps() {
        let mut b = Bundle::new();
        let big = "-".repeat(MAX_MODULE_BYTES + 1);
        assert!(matches!(
            b.insert("m", big),
            Err(BundleError::ModuleTooLarge { .. })
        ));
        let module = format!("--{}", "x".repeat(MAX_MODULE_BYTES - 2));
        for i in 0..16 {
            b.insert(&format!("m{i}"), module.clone()).unwrap();
        }
        assert!(matches!(
            b.insert("m16", "return 1"),
            Err(BundleError::BundleTooLarge)
        ));
    }

    #[test]
    fn runs_and_drains() {
        let mut b = Bundle::new();
        b.insert(
            "main",
            "out('a'); __vn_microtask(function() out('c') end); out('b')",
        )
        .unwrap();
        let o = run(&b, "main", &Limits::default()).unwrap();
        assert_eq!(o.lines, ["a", "b", "c"]);
        assert_eq!(o.error, None);
        assert_eq!(o.jobs_run, 1);
    }

    #[test]
    fn unknown_entry() {
        let b = Bundle::new();
        assert!(matches!(
            run(&b, "main", &Limits::default()),
            Err(RunError::UnknownEntry(_))
        ));
    }
}
