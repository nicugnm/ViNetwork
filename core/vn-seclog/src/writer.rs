// SPDX-License-Identifier: MIT OR Apache-2.0
//! The writer (threat model §9 "Writers" and "Flood control").
//!
//! - **Never blocks.** [`SecLog::emit`] checks the type against the catalogue and hands the event to a bounded queue
//!   with `try_send`; a full queue drops the event and counts it. One writer thread per child does everything else.
//! - **Aggregation** per (type, subject, rule) per window (10 s): the first event of a window is written at once;
//!   later ones are counted and written as one summary record (`count`, `window_ms`) when the window closes. `rule`
//!   is part of the key so a first low-interest event (`P6.audience`) never hides a later one of the same type and
//!   subject (`P6.signature`, `P6.bind`). `high` and `critical` types aggregate only on (type, subject, rule, action).
//! - **Audit types are never aggregated, sampled or rate-dropped** (threat model §9 rev 4.2 audit rule): one record
//!   per event.
//! - **Pre-auth sampling:** pre-authentication types pass ≤N per type per second; the rest are counted into one
//!   sampled summary per type and window.
//! - **Quotas:** ≤200 records/s and ≤1 GiB per 24 h (monotonic) per child `[INVENTED]` defaults for every type; over-
//!   quota records are dropped and counted. **The reserve** (≤50 records/s and ≤256 MiB per 24 h per child,
//!   `[INVENTED]` in §9) is separate from those quotas: audit records are written from it first (then from the
//!   ordinary budget), `high`/`critical` types of other families fall back to it when the ordinary budget is spent,
//!   leaving its last [`SecLogConfig::reserve_audit_floor`] records per second and an eighth of its bytes to audit
//!   records (`[INVENTED]`, so a flood of high-severity events cannot starve the audit families). Only an exhausted
//!   reserve drops one of these records; `log.dropped` then names the types (`detail.reserve_types`).
//! - **`log.dropped`:** whenever anything was dropped, refused or sampled away since the last one, at most once per
//!   second, outside every quota (a small reserved budget), with the counts in `detail`.
//! - **Per-child files:** [`Sink::Dir`] writes `<dir>/security-<child>.jsonl` and rotates by size; [`Sink::File`]
//!   appends to a descriptor inherited from the supervisor (sandboxed children cannot open files), which the
//!   supervisor can swap for rotation with [`SecLog::replace_file`].
//! - **Audit chain:** records of audit families carry `chain` = SHA-256 (hex) of the previous audit record's line;
//!   see [`crate::chain`].
//!
//! Security logging is mandatory and separate from telemetry: there is no switch that disables the writer and no
//! network sink here; product telemetry (opt-in, aggregate, without PlayerIds or IPs) is a different stream.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::catalogue::{self, TypeInfo};
use crate::chain::{ChainState, ZERO_HASH, line_hash};
use crate::clock::{Clock, IdGen, rfc3339_ms};
use crate::event::{Action, MAX_DETAIL, SecurityEvent, Severity, escape_text};

/// Writer configuration (`[INVENTED]` defaults from threat model §9).
#[derive(Debug, Clone)]
pub struct SecLogConfig {
    /// WorldId.
    pub world: u64,
    /// This child's NodeId, if enrolled.
    pub node: Option<u32>,
    /// Child kind and instance (`sim-0`, `edge`, `cm`, ...); also the file name.
    pub child: String,
    /// Role(s) of the child.
    pub role: String,
    /// Aggregation window per (type, subject, rule) (and action for `high`/`critical` types).
    pub window: Duration,
    /// Records per second (token bucket, burst = one second).
    pub max_per_s: u32,
    /// Bytes per 24 h of monotonic time.
    pub max_bytes_per_day: u64,
    /// The reserve for audit and `high`/`critical` records: records per second (token bucket, burst = one second),
    /// separate from [`Self::max_per_s`].
    pub reserve_per_s: u32,
    /// The reserve's bytes per 24 h of monotonic time, separate from [`Self::max_bytes_per_day`].
    pub reserve_bytes_per_day: u64,
    /// Reserve tokens only audit records may take (`high`/`critical` records of other families leave them).
    pub reserve_audit_floor: u32,
    /// Pre-auth events per type per second before sampling.
    pub pre_auth_per_type_per_s: u32,
    /// Queue between emitters and the writer thread.
    pub queue: usize,
    /// Open aggregation windows (beyond it, events are written without aggregation, still under the quotas).
    pub max_windows: usize,
    /// Severity overrides: raise any type; lower only types whose default is below `high`.
    pub severity: HashMap<String, Severity>,
    /// Rotate [`Sink::Dir`] files at this size.
    pub max_file_bytes: u64,
    /// Rotated files kept per child.
    pub max_files: usize,
    /// For [`Sink::File`]: the audit chain head the supervisor read from the existing file (else a new chain).
    pub chain_seed: Option<String>,
}

impl SecLogConfig {
    /// Defaults for `child` of `world`.
    pub fn new(world: u64, child: &str, role: &str) -> Self {
        Self {
            world,
            node: None,
            child: child.to_owned(),
            role: role.to_owned(),
            window: Duration::from_secs(10),
            max_per_s: 200,
            max_bytes_per_day: 1 << 30,
            reserve_per_s: 50,
            reserve_bytes_per_day: 256 << 20,
            reserve_audit_floor: 10,
            pre_auth_per_type_per_s: 20,
            queue: 4096,
            max_windows: 16_384,
            severity: HashMap::new(),
            max_file_bytes: 64 << 20,
            max_files: 16,
            chain_seed: None,
        }
    }

    /// The effective severity of a type (default, or an allowed override).
    pub fn severity_of(&self, t: &TypeInfo, requested: Option<Severity>) -> Severity {
        let base = match self.severity.get(t.name) {
            Some(o) if *o >= t.sev || t.sev < Severity::High => *o,
            _ => t.sev,
        };
        match requested {
            Some(r) if r > base => r,
            _ => base,
        }
    }

    /// The budget class of a type: audit, important (`high`/`critical` by the type's configured severity; a single
    /// event raising its own severity does not change its class), or floodable.
    fn class_of(&self, t: &TypeInfo) -> Class {
        if t.audit {
            Class::Audit
        } else if self.severity_of(t, None) >= Severity::High {
            Class::Important
        } else {
            Class::Floodable
        }
    }
}

/// Which budget a record is written from (threat model §9 "Flood control" and the audit rule of revision 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Audit types: never aggregated, sampled or rate-dropped; the reserve first, then the ordinary budget.
    Audit,
    /// `high`/`critical` types of other families: aggregated on (type, subject, rule, action); the ordinary budget
    /// first, then the reserve above the audit floor.
    Important,
    /// Every other type: aggregated on (type, subject, rule); the ordinary budget only.
    Floodable,
    /// The writer's own `log.dropped`: outside every quota.
    Report,
}

/// Where records go.
#[derive(Debug)]
pub enum Sink {
    /// `<dir>/security-<child>.jsonl`, rotated by size, chain state beside it.
    Dir(PathBuf),
    /// An inherited, append-only descriptor (sandboxed children).
    File(File),
    /// In memory (tests and the one-process dev layout's `vn admin events` buffer).
    Memory(Arc<Mutex<Vec<String>>>),
}

/// Why opening failed.
#[derive(Debug, thiserror::Error)]
pub enum SecLogError {
    /// An I/O error.
    #[error("security log I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The child name is not a safe file-name component.
    #[error("invalid child name")]
    ChildName,
    /// The audit chain cannot be continued (its predecessor is missing or was altered).
    #[error("audit chain broken: {0}")]
    Chain(String),
}

/// The outcome of [`SecLog::emit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emitted {
    /// Queued for the writer.
    Queued,
    /// Refused: the type is not in the catalogue.
    UnknownType,
    /// Refused: a val, net or sbx event without `rule`.
    MissingRule,
    /// Dropped: the queue is full (counted, reported by `log.dropped`).
    QueueFull,
}

/// Counters.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    /// Records written (aggregates and `log.dropped` included).
    pub written: u64,
    /// Bytes written.
    pub bytes: u64,
    /// Events folded into an aggregation window.
    pub aggregated: u64,
    /// Pre-auth events sampled away.
    pub sampled: u64,
    /// Dropped: queue full.
    pub queue_full: u64,
    /// Dropped: over the records-per-second quota.
    pub rate_dropped: u64,
    /// Dropped: over the daily byte quota.
    pub quota_dropped: u64,
    /// Audit or `high`/`critical` records written from the reserve.
    pub reserve_written: u64,
    /// Audit or `high`/`critical` records dropped because the reserve (and the ordinary budget) was exhausted.
    pub reserve_dropped: u64,
    /// Refused: unknown type.
    pub unknown_type: u64,
    /// Refused: missing rule.
    pub missing_rule: u64,
    /// Write errors.
    pub io_errors: u64,
    /// `log.dropped` records written.
    pub dropped_reports: u64,
}

#[derive(Debug, Default)]
struct Shared {
    queue_full: AtomicU64,
    unknown_type: AtomicU64,
    missing_rule: AtomicU64,
    /// Audit or high-severity event types dropped at a full priority queue (W8secu-2), named in `log.dropped`.
    queue_full_types: Mutex<BTreeMap<&'static str, u64>>,
    stats: Mutex<Stats>,
}

enum Ctrl {
    Flush(SyncSender<()>),
    Maintain(SyncSender<()>),
    Replace(File),
    Stop,
}

/// Bounded emit queues shared by producers and the single writer thread (W8secu-2).
///
/// Audit and `high`/`critical` records travel in `priority`, separate from `ordinary` (floodable events), so a
/// floodable burst or stalled disk cannot fill the queue and drop audit/high-severity records. The writer always
/// drains `priority` before `ordinary`.
struct Queues {
    cap: usize,
    priority: VecDeque<(Box<SecurityEvent>, Instant)>,
    ordinary: VecDeque<(Box<SecurityEvent>, Instant)>,
    control: VecDeque<Ctrl>,
    closed: bool,
    /// Test-only gate: while `true`, the writer thread waits before draining queues (W8secu-2 regression test).
    #[cfg(test)]
    paused: bool,
}

struct Mailbox {
    queues: Mutex<Queues>,
    wake: Condvar,
}

impl Mailbox {
    fn new(cap: usize) -> Self {
        Self {
            queues: Mutex::new(Queues {
                cap: cap.max(1),
                priority: VecDeque::new(),
                ordinary: VecDeque::new(),
                control: VecDeque::new(),
                closed: false,
                #[cfg(test)]
                paused: false,
            }),
            wake: Condvar::new(),
        }
    }

    fn push_event(&self, priority: bool, ev: SecurityEvent, at: Instant) -> bool {
        let mut q = lock(&self.queues);
        if q.closed {
            return false;
        }
        let cap = q.cap;
        let target = if priority {
            &mut q.priority
        } else {
            &mut q.ordinary
        };
        if target.len() >= cap {
            return false;
        }
        target.push_back((Box::new(ev), at));
        self.wake.notify_one();
        true
    }

    fn push_ctrl(&self, ctrl: Ctrl) -> bool {
        let mut q = lock(&self.queues);
        if q.closed {
            return false;
        }
        if matches!(ctrl, Ctrl::Stop) {
            q.closed = true;
        }
        q.control.push_back(ctrl);
        self.wake.notify_one();
        true
    }
}

enum NextItem {
    Event(Box<SecurityEvent>, Instant),
    Ctrl(Ctrl),
    Timeout,
}

/// A cloneable handle to one child's writer.
#[derive(Clone)]
pub struct SecLog {
    mailbox: Arc<Mailbox>,
    shared: Arc<Shared>,
    clock: Arc<dyn Clock>,
    severity: Arc<HashMap<String, Severity>>,
}

impl core::fmt::Debug for SecLog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecLog").finish_non_exhaustive()
    }
}

/// Owns the writer thread; dropping it stops the writer after flushing.
pub struct WriterThread {
    mailbox: Arc<Mailbox>,
    join: Option<JoinHandle<()>>,
}

impl core::fmt::Debug for WriterThread {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterThread").finish_non_exhaustive()
    }
}

impl Drop for WriterThread {
    fn drop(&mut self) {
        let _ = self.mailbox.push_ctrl(Ctrl::Stop);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A child name is one file-name component without `.`: `security-<child>.jsonl` and the rotated
/// `security-<child>.<n>.jsonl` must never be confused, or the pruner ([`crate::prune::prune_world`]) would take the
/// current file of a child named `sim.1` for rotated file 1 of child `sim` and delete it.
fn safe_child(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl SecLog {
    /// Opens the writer for one child and starts its thread.
    pub fn open(
        cfg: SecLogConfig,
        sink: Sink,
        clock: Arc<dyn Clock>,
    ) -> Result<(SecLog, WriterThread), SecLogError> {
        if !safe_child(&cfg.child) {
            return Err(SecLogError::ChildName);
        }
        let chain = match &sink {
            Sink::Dir(dir) => {
                std::fs::create_dir_all(dir)?;
                ChainState::for_dir(dir, &cfg.child)?
            }
            _ => ChainState::seeded(cfg.chain_seed.as_deref().unwrap_or(ZERO_HASH)),
        };
        let out = Output::open(&cfg, sink)?;
        let mailbox = Arc::new(Mailbox::new(cfg.queue));
        let shared = Arc::new(Shared::default());
        let severity = Arc::new(cfg.severity.clone());
        let mut w = Worker::new(cfg, out, chain, shared.clone(), clock.clone());
        let worker_box = mailbox.clone();
        let join = std::thread::Builder::new()
            .name("vn-seclog".into())
            .spawn(move || w.run(&worker_box))?;
        Ok((
            SecLog {
                mailbox: mailbox.clone(),
                shared,
                clock,
                severity,
            },
            WriterThread {
                mailbox,
                join: Some(join),
            },
        ))
    }

    fn is_priority(&self, info: &TypeInfo) -> bool {
        if info.audit {
            return true;
        }
        let eff = match self.severity.get(info.name) {
            Some(o) if *o >= info.sev || info.sev < Severity::High => *o,
            _ => info.sev,
        };
        eff >= Severity::High
    }

    /// Hands an event to the writer without blocking.
    pub fn emit(&self, ev: SecurityEvent) -> Emitted {
        let Some(info) = catalogue::lookup(&ev.ty) else {
            self.shared.unknown_type.fetch_add(1, Ordering::Relaxed);
            return Emitted::UnknownType;
        };
        if catalogue::rule_required(info.name) && ev.rule.is_none() {
            self.shared.missing_rule.fetch_add(1, Ordering::Relaxed);
            return Emitted::MissingRule;
        }
        let priority = self.is_priority(info);
        if self.mailbox.push_event(priority, ev, self.clock.mono()) {
            Emitted::Queued
        } else {
            self.shared.queue_full.fetch_add(1, Ordering::Relaxed);
            if priority {
                let mut m = lock(&self.shared.queue_full_types);
                let n = m.entry(info.name).or_insert(0);
                *n = n.saturating_add(1);
            }
            Emitted::QueueFull
        }
    }

    /// Waits until everything queued so far is written (shutdown, tests; never call from a tick).
    pub fn flush(&self) {
        let (tx, rx) = sync_channel(1);
        if self.mailbox.push_ctrl(Ctrl::Flush(tx)) {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
    }

    /// Runs one maintenance pass now (close due windows, report drops) and waits for it: what the writer thread does
    /// on its own every 250 ms. For tests and deterministic embedders; never call from a tick.
    pub fn maintain_now(&self) {
        let (tx, rx) = sync_channel(1);
        if self.mailbox.push_ctrl(Ctrl::Maintain(tx)) {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
    }

    /// Swaps the inherited descriptor (the supervisor rotated the file and passed a fresh one).
    pub fn replace_file(&self, file: File) {
        let _ = self.mailbox.push_ctrl(Ctrl::Replace(file));
    }

    /// Counters (the writer's view plus emit-side refusals).
    pub fn stats(&self) -> Stats {
        let mut s = lock(&self.shared.stats).clone();
        s.queue_full = self.shared.queue_full.load(Ordering::Relaxed);
        s.unknown_type = self.shared.unknown_type.load(Ordering::Relaxed);
        s.missing_rule = self.shared.missing_rule.load(Ordering::Relaxed);
        s
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Output
// ------------------------------------------------------------------------------------------------------------------

enum Output {
    Dir {
        dir: PathBuf,
        child: String,
        file: File,
        size: u64,
        max_file: u64,
        max_files: usize,
    },
    File(File),
    Memory(Arc<Mutex<Vec<String>>>),
}

/// The current file of `child` in `dir`.
pub fn current_path(dir: &Path, child: &str) -> PathBuf {
    dir.join(format!("security-{child}.jsonl"))
}

/// Rotated file `n` (1 = newest) of `child` in `dir`.
pub fn rotated_path(dir: &Path, child: &str, n: usize) -> PathBuf {
    dir.join(format!("security-{child}.{n}.jsonl"))
}

fn open_append(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    o.open(path)
}

impl Output {
    fn open(cfg: &SecLogConfig, sink: Sink) -> Result<Self, SecLogError> {
        Ok(match sink {
            Sink::Dir(dir) => {
                std::fs::create_dir_all(&dir)?;
                let path = current_path(&dir, &cfg.child);
                let file = open_append(&path)?;
                let size = file.metadata()?.len();
                Output::Dir {
                    dir,
                    child: cfg.child.clone(),
                    file,
                    size,
                    max_file: cfg.max_file_bytes.max(4096),
                    max_files: cfg.max_files.max(1),
                }
            }
            Sink::File(f) => Output::File(f),
            Sink::Memory(m) => Output::Memory(m),
        })
    }

    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        match self {
            Output::Dir {
                dir,
                child,
                file,
                size,
                max_file,
                max_files,
            } => {
                let n = u64::try_from(line.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(1);
                if *size > 0 && size.saturating_add(n) > *max_file {
                    // Rotate: drop the oldest, shift the rest, the current file becomes .1.
                    let _ = std::fs::remove_file(rotated_path(dir, child, *max_files));
                    for i in (1..*max_files).rev() {
                        let from = rotated_path(dir, child, i);
                        if from.exists() {
                            std::fs::rename(&from, rotated_path(dir, child, i.saturating_add(1)))?;
                        }
                    }
                    std::fs::rename(current_path(dir, child), rotated_path(dir, child, 1))?;
                    *file = open_append(&current_path(dir, child))?;
                    *size = 0;
                }
                file.write_all(line.as_bytes())?;
                file.write_all(b"\n")?;
                *size = size.saturating_add(n);
                Ok(())
            }
            Output::File(f) => {
                let mut buf = Vec::with_capacity(line.len().saturating_add(1));
                buf.extend_from_slice(line.as_bytes());
                buf.push(b'\n');
                f.write_all(&buf)
            }
            Output::Memory(m) => {
                lock(m).push(line.to_owned());
                Ok(())
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------------------------
// The writer thread
// ------------------------------------------------------------------------------------------------------------------

struct Window {
    first: SecurityEvent,
    sev: Severity,
    started: Instant,
    suppressed: u32,
}

/// The aggregation key: (type, subject, rule) for every aggregated type, plus the action for `high`/`critical`
/// types (threat model §9 rev 4.2). Audit types have no window.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct WinKey {
    ty: &'static str,
    subject: String,
    rule: Option<String>,
    action: Option<&'static str>,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new(cap: u32, now: Instant) -> Self {
        Self {
            tokens: f64::from(cap),
            at: now,
        }
    }
    fn take(&mut self, rate: u32, now: Instant) -> bool {
        self.take_above(rate, now, 0)
    }
    /// Takes a token only if `keep` more remain afterwards.
    fn take_above(&mut self, rate: u32, now: Instant, keep: u32) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        let cap = f64::from(rate);
        self.tokens = (self.tokens + dt * cap).min(cap);
        if self.tokens >= 1.0 + f64::from(keep) {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct DropCounts {
    queue_full: u64,
    rate: u64,
    quota: u64,
    reserve: u64,
    unknown: u64,
    missing_rule: u64,
    sampled: u64,
}

/// Which budget admitted a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    Ordinary,
    Reserve,
    Outside,
}

/// Why the ordinary budget refused a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    Rate,
    Quota,
}

/// Most types named in one `log.dropped` (`detail.reserve_types`; the rest are summed as `reserve_other_types`), so
/// the detail stays under its 1 KB cap.
const MAX_NAMED_DROPS: usize = 8;

struct Worker {
    cfg: SecLogConfig,
    out: Output,
    shared: Arc<Shared>,
    clock: Arc<dyn Clock>,
    ids: IdGen,
    windows: HashMap<WinKey, Window>,
    pre_auth: HashMap<&'static str, (Bucket, u32, Instant)>,
    rate: Bucket,
    reserve: Bucket,
    day_start: Instant,
    day_bytes: u64,
    reserve_bytes: u64,
    /// Reserve drops per type since the last `log.dropped`.
    reserve_drops: std::collections::BTreeMap<&'static str, u64>,
    chain: ChainState,
    reported: DropCounts,
    last_report: Option<Instant>,
}

impl Worker {
    fn new(
        cfg: SecLogConfig,
        out: Output,
        chain: ChainState,
        shared: Arc<Shared>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let now = clock.mono();
        Self {
            rate: Bucket::new(cfg.max_per_s, now),
            reserve: Bucket::new(cfg.reserve_per_s, now),
            cfg,
            out,
            shared,
            clock,
            ids: IdGen::new(),
            windows: HashMap::new(),
            pre_auth: HashMap::new(),
            day_start: now,
            day_bytes: 0,
            reserve_bytes: 0,
            reserve_drops: std::collections::BTreeMap::new(),
            chain,
            reported: DropCounts::default(),
            last_report: None,
        }
    }

    fn pop_next(mailbox: &Mailbox, timeout: Duration) -> NextItem {
        let mut q = lock(&mailbox.queues);
        loop {
            #[cfg(test)]
            if q.paused && !q.closed {
                let (next, res) = mailbox
                    .wake
                    .wait_timeout(q, timeout)
                    .unwrap_or_else(PoisonError::into_inner);
                q = next;
                if res.timed_out() {
                    return NextItem::Timeout;
                }
                continue;
            }
            if let Some((ev, at)) = q.priority.pop_front() {
                return NextItem::Event(ev, at);
            }
            if let Some((ev, at)) = q.ordinary.pop_front() {
                return NextItem::Event(ev, at);
            }
            if let Some(c) = q.control.pop_front() {
                return NextItem::Ctrl(c);
            }
            if q.closed {
                return NextItem::Ctrl(Ctrl::Stop);
            }
            let (next, res) = mailbox
                .wake
                .wait_timeout(q, timeout)
                .unwrap_or_else(PoisonError::into_inner);
            q = next;
            if res.timed_out() {
                return NextItem::Timeout;
            }
        }
    }

    fn drain_events(&mut self, mailbox: &Mailbox) {
        loop {
            let next = {
                let mut q = lock(&mailbox.queues);
                q.priority.pop_front().or_else(|| q.ordinary.pop_front())
            };
            let Some((ev, at)) = next else {
                break;
            };
            self.on_event(*ev, at);
        }
    }

    fn run(&mut self, mailbox: &Mailbox) {
        // Maintenance (closing due windows, reporting drops) runs every 250 ms of monotonic time, also under a
        // constant event load, and on request; never after every single event.
        let period = Duration::from_millis(250);
        let mut last = self.clock.mono();
        loop {
            match Self::pop_next(mailbox, period) {
                NextItem::Event(ev, at) => self.on_event(*ev, at),
                NextItem::Ctrl(Ctrl::Flush(done)) => {
                    self.drain_events(mailbox);
                    self.maintain(false, true);
                    let _ = done.send(());
                }
                NextItem::Ctrl(Ctrl::Maintain(done)) => {
                    self.maintain(false, false);
                    last = self.clock.mono();
                    let _ = done.send(());
                }
                NextItem::Ctrl(Ctrl::Replace(f)) => self.out = Output::File(f),
                NextItem::Ctrl(Ctrl::Stop) => {
                    self.drain_events(mailbox);
                    self.close_all();
                    return;
                }
                NextItem::Timeout => {
                    self.maintain(false, false);
                    last = self.clock.mono();
                }
            }
            let now = self.clock.mono();
            if now.saturating_duration_since(last) >= period {
                self.maintain(false, false);
                last = now;
            }
        }
    }

    fn close_all(&mut self) {
        let now = self.clock.mono();
        let keys: Vec<WinKey> = self.windows.keys().cloned().collect();
        for k in keys {
            self.close_window(&k, now);
        }
        self.close_sampling(now, true);
        self.report_drops(now, true);
    }

    /// Closes due windows (all of them if `force_windows`) and reports drops (at most once per second unless
    /// `force_report`).
    fn maintain(&mut self, force_windows: bool, force_report: bool) {
        let now = self.clock.mono();
        let due: Vec<WinKey> = self
            .windows
            .iter()
            .filter(|(_, w)| {
                force_windows || now.saturating_duration_since(w.started) >= self.cfg.window
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in due {
            self.close_window(&k, now);
        }
        self.close_sampling(now, force_windows);
        self.report_drops(now, force_report);
    }

    fn on_event(&mut self, ev: SecurityEvent, at: Instant) {
        let Some(info) = catalogue::lookup(&ev.ty) else {
            return; // checked in emit
        };
        let now = self.clock.mono().max(at);
        let class = self.cfg.class_of(info);
        let sev = self.cfg.severity_of(info, ev.sev);
        if class == Class::Audit {
            // Never aggregated, sampled or rate-dropped: one record per event.
            let record = self.record(info, &ev, sev, 1, 0);
            self.write(info, class, record, now);
            return;
        }
        if info.pre_auth {
            let rate = self.cfg.pre_auth_per_type_per_s.max(1);
            let entry = self
                .pre_auth
                .entry(info.name)
                .or_insert_with(|| (Bucket::new(rate, now), 0, now));
            if !entry.0.take(rate, now) {
                if entry.1 == 0 {
                    entry.2 = now;
                }
                entry.1 = entry.1.saturating_add(1);
                let mut st = lock(&self.shared.stats);
                st.sampled = st.sampled.saturating_add(1);
                return;
            }
        }
        let key = WinKey {
            ty: info.name,
            subject: ev.subject.key(),
            rule: ev.rule.clone(),
            action: (class == Class::Important).then_some(ev.action.as_str()),
        };
        if let Some(w) = self.windows.get_mut(&key) {
            w.suppressed = w.suppressed.saturating_add(1);
            let mut st = lock(&self.shared.stats);
            st.aggregated = st.aggregated.saturating_add(1);
            return;
        }
        let record = self.record(info, &ev, sev, 1, 0);
        if self.windows.len() < self.cfg.max_windows {
            self.windows.insert(
                key,
                Window {
                    first: ev,
                    sev,
                    started: now,
                    suppressed: 0,
                },
            );
        }
        self.write(info, class, record, now);
    }

    fn close_window(&mut self, key: &WinKey, now: Instant) {
        let Some(w) = self.windows.remove(key) else {
            return;
        };
        if w.suppressed == 0 {
            return;
        }
        let Some(info) = catalogue::lookup(&w.first.ty) else {
            return;
        };
        let window_ms =
            u32::try_from(now.saturating_duration_since(w.started).as_millis()).unwrap_or(u32::MAX);
        let mut first = w.first;
        first.detail.insert("aggregate".into(), Value::Bool(true));
        let record = self.record(info, &first, w.sev, w.suppressed, window_ms);
        let class = self.cfg.class_of(info);
        self.write(info, class, record, now);
    }

    fn close_sampling(&mut self, now: Instant, force: bool) {
        let window = self.cfg.window;
        let due: Vec<&'static str> = self
            .pre_auth
            .iter()
            .filter(|(_, (_, n, since))| {
                *n > 0 && (force || now.saturating_duration_since(*since) >= window)
            })
            .map(|(k, _)| *k)
            .collect();
        for name in due {
            let Some(info) = catalogue::lookup(name) else {
                continue;
            };
            let (n, since) = match self.pre_auth.get_mut(name) {
                Some(e) => {
                    let r = (e.1, e.2);
                    e.1 = 0;
                    r
                }
                None => continue,
            };
            let window_ms =
                u32::try_from(now.saturating_duration_since(since).as_millis()).unwrap_or(u32::MAX);
            let ev = SecurityEvent::new(name, Action::None)
                .rule("TM9.sampled")
                .detail("sampled", true);
            let sev = self.cfg.severity_of(info, None);
            let record = self.record(info, &ev, sev, n, window_ms);
            let class = self.cfg.class_of(info);
            self.write(info, class, record, now);
        }
    }

    fn drop_counts(&self) -> DropCounts {
        let st = lock(&self.shared.stats);
        DropCounts {
            queue_full: self.shared.queue_full.load(Ordering::Relaxed),
            rate: st.rate_dropped,
            quota: st.quota_dropped,
            reserve: st.reserve_dropped,
            unknown: self.shared.unknown_type.load(Ordering::Relaxed),
            missing_rule: self.shared.missing_rule.load(Ordering::Relaxed),
            sampled: 0,
        }
    }

    fn report_drops(&mut self, now: Instant, force: bool) {
        let cur = self.drop_counts();
        if cur == self.reported {
            return;
        }
        if !force
            && self
                .last_report
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        let d = |a: u64, b: u64| a.saturating_sub(b);
        let delta = DropCounts {
            queue_full: d(cur.queue_full, self.reported.queue_full),
            rate: d(cur.rate, self.reported.rate),
            quota: d(cur.quota, self.reported.quota),
            reserve: d(cur.reserve, self.reported.reserve),
            unknown: d(cur.unknown, self.reported.unknown),
            missing_rule: d(cur.missing_rule, self.reported.missing_rule),
            sampled: 0,
        };
        let total = delta
            .queue_full
            .saturating_add(delta.rate)
            .saturating_add(delta.quota)
            .saturating_add(delta.reserve)
            .saturating_add(delta.unknown)
            .saturating_add(delta.missing_rule);
        let Some(info) = catalogue::lookup("log.dropped") else {
            return;
        };
        let mut ev = SecurityEvent::new("log.dropped", Action::None)
            .rule("TM9.flood")
            .detail("queue_full", delta.queue_full)
            .detail("rate", delta.rate)
            .detail("quota", delta.quota)
            .detail("reserve", delta.reserve)
            .detail("unknown_type", delta.unknown)
            .detail("missing_rule", delta.missing_rule);
        // An exhausted reserve dropped audit or high-severity records: name their types (§9 rev 4.2).
        let drops = std::mem::take(&mut self.reserve_drops);
        if !drops.is_empty() {
            let mut named = Map::new();
            let mut other = 0u64;
            for (i, (ty, n)) in drops.into_iter().enumerate() {
                if i < MAX_NAMED_DROPS {
                    named.insert(ty.to_owned(), n.into());
                } else {
                    other = other.saturating_add(n);
                }
            }
            ev.detail
                .insert("reserve_types".into(), Value::Object(named));
            if other > 0 {
                ev = ev.detail("reserve_other_types", other);
            }
        }
        // A full priority emit queue dropped audit or high-severity records: name their types (W8secu-2).
        let qdrops = std::mem::take(&mut *lock(&self.shared.queue_full_types));
        if !qdrops.is_empty() {
            let mut named = Map::new();
            let mut other = 0u64;
            for (i, (ty, n)) in qdrops.into_iter().enumerate() {
                if i < MAX_NAMED_DROPS {
                    named.insert(ty.to_owned(), n.into());
                } else {
                    other = other.saturating_add(n);
                }
            }
            ev.detail
                .insert("queue_full_types".into(), Value::Object(named));
            if other > 0 {
                ev = ev.detail("queue_full_other_types", other);
            }
        }
        let sev = self.cfg.severity_of(info, None);
        let since = self.last_report.map_or(0, |t| {
            u32::try_from(now.saturating_duration_since(t).as_millis()).unwrap_or(u32::MAX)
        });
        let record = self.record(
            info,
            &ev,
            sev,
            u32::try_from(total).unwrap_or(u32::MAX),
            since,
        );
        // Reserved budget: log.dropped bypasses the rate and byte quotas.
        self.write(info, Class::Report, record, now);
        self.reported = cur;
        self.last_report = Some(now);
        let mut st = lock(&self.shared.stats);
        st.dropped_reports = st.dropped_reports.saturating_add(1);
    }

    /// Builds the JSON object of one record (without `chain`).
    fn record(
        &mut self,
        info: &TypeInfo,
        ev: &SecurityEvent,
        sev: Severity,
        count: u32,
        window_ms: u32,
    ) -> Map<String, Value> {
        let wall = self.clock.wall_ms();
        let mut m = Map::new();
        m.insert("v".into(), 1.into());
        m.insert("id".into(), self.ids.next(wall).into());
        m.insert("ts".into(), rfc3339_ms(wall).into());
        m.insert("tick".into(), ev.tick.into());
        m.insert("world".into(), self.cfg.world.into());
        m.insert(
            "node".into(),
            self.cfg.node.map_or(Value::Null, Value::from),
        );
        m.insert("child".into(), self.cfg.child.clone().into());
        m.insert("role".into(), escape_text(&self.cfg.role, 64).into());
        m.insert("type".into(), info.name.into());
        m.insert("sev".into(), sev.as_str().into());
        m.insert("action".into(), ev.action.as_str().into());
        if let Some(r) = &ev.rule {
            m.insert("rule".into(), r.clone().into());
        }
        m.insert("subject".into(), ev.subject.to_json());
        let mut src = Map::new();
        if let Some(a) = ev.src.addr {
            src.insert("addr".into(), a.to_string().into());
        }
        if let Some(r) = ev.src.relay {
            src.insert("relay".into(), r.into());
        }
        m.insert("src".into(), Value::Object(src));
        let mut detail = Value::Object(ev.detail.clone());
        if detail.to_string().len() > MAX_DETAIL {
            let mut d = Map::new();
            d.insert("truncated".into(), Value::Bool(true));
            detail = Value::Object(d);
        }
        m.insert("detail".into(), detail);
        m.insert("count".into(), count.into());
        m.insert("window_ms".into(), window_ms.into());
        if let Some(t) = &ev.trace {
            m.insert("trace".into(), t.clone().into());
        }
        m
    }

    /// The ordinary budget (≤`max_per_s` records/s, ≤`max_bytes_per_day`): admits a record of `n` bytes or says why
    /// not.
    fn ordinary(&mut self, n: u64, now: Instant) -> Result<(), Refused> {
        if !self.rate.take(self.cfg.max_per_s.max(1), now) {
            return Err(Refused::Rate);
        }
        if self.day_bytes.saturating_add(n) > self.cfg.max_bytes_per_day {
            return Err(Refused::Quota);
        }
        Ok(())
    }

    /// The reserve (≤`reserve_per_s` records/s, ≤`reserve_bytes_per_day`). `high`/`critical` records of non-audit
    /// types (`audit == false`) leave the audit floor: [`SecLogConfig::reserve_audit_floor`] tokens and an eighth of
    /// the bytes.
    fn take_reserve(&mut self, n: u64, now: Instant, audit: bool) -> bool {
        let total = self.cfg.reserve_bytes_per_day;
        let (keep_tokens, byte_cap) = if audit {
            (0, total)
        } else {
            (
                self.cfg.reserve_audit_floor,
                total.saturating_sub(total / 8),
            )
        };
        if self.reserve_bytes.saturating_add(n) > byte_cap {
            return false;
        }
        self.reserve
            .take_above(self.cfg.reserve_per_s.max(1), now, keep_tokens)
    }

    /// Writes one record from the budget of its class (module docs): floodable records from the ordinary budget
    /// only; `high`/`critical` ones from the ordinary budget, then the reserve above the audit floor; audit records
    /// from the reserve, then the ordinary budget; `log.dropped` outside every quota.
    fn write(
        &mut self,
        info: &TypeInfo,
        class: Class,
        mut record: Map<String, Value>,
        now: Instant,
    ) {
        if now.saturating_duration_since(self.day_start) >= Duration::from_secs(86_400) {
            self.day_start = now;
            self.day_bytes = 0;
            self.reserve_bytes = 0;
        }
        if info.audit {
            record.insert("chain".into(), self.chain.head().into());
        }
        let line = Value::Object(record).to_string();
        let n = u64::try_from(line.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let via = match class {
            Class::Report => Some(Via::Outside),
            Class::Floodable => match self.ordinary(n, now) {
                Ok(()) => Some(Via::Ordinary),
                Err(why) => {
                    let mut st = lock(&self.shared.stats);
                    match why {
                        Refused::Rate => st.rate_dropped = st.rate_dropped.saturating_add(1),
                        Refused::Quota => st.quota_dropped = st.quota_dropped.saturating_add(1),
                    }
                    return;
                }
            },
            Class::Important => {
                if self.ordinary(n, now).is_ok() {
                    Some(Via::Ordinary)
                } else if self.take_reserve(n, now, false) {
                    Some(Via::Reserve)
                } else {
                    None
                }
            }
            Class::Audit => {
                if self.take_reserve(n, now, true) {
                    Some(Via::Reserve)
                } else if self.ordinary(n, now).is_ok() {
                    Some(Via::Ordinary)
                } else {
                    None
                }
            }
        };
        let Some(via) = via else {
            // Only an exhausted reserve drops an audit or high-severity record; log.dropped names its type.
            let e = self.reserve_drops.entry(info.name).or_insert(0);
            *e = e.saturating_add(1);
            let mut st = lock(&self.shared.stats);
            st.reserve_dropped = st.reserve_dropped.saturating_add(1);
            return;
        };
        match self.out.write_line(&line) {
            Ok(()) => {
                match via {
                    Via::Ordinary => self.day_bytes = self.day_bytes.saturating_add(n),
                    Via::Reserve => self.reserve_bytes = self.reserve_bytes.saturating_add(n),
                    Via::Outside => {}
                }
                if info.audit {
                    self.chain.advance(line_hash(&line));
                }
                let mut st = lock(&self.shared.stats);
                st.written = st.written.saturating_add(1);
                st.bytes = st.bytes.saturating_add(n);
                if via == Via::Reserve {
                    st.reserve_written = st.reserve_written.saturating_add(1);
                }
            }
            Err(_) => {
                let mut st = lock(&self.shared.stats);
                st.io_errors = st.io_errors.saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;
    use crate::event::Action;

    /// W8secu-2 regression: a burst of floodable events that fills the ordinary emit queue while the writer is
    /// stalled must not drop audit or high-severity records, and if the priority queue itself overflows,
    /// `log.dropped` names the dropped audit/high-severity types.
    #[test]
    fn audit_and_high_severity_survive_full_ordinary_queue_and_priority_drops_are_named() {
        let clock = Arc::new(SystemClock);
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut cfg = SecLogConfig::new(1, "test", "cell-worker");
        cfg.queue = 4;
        let (log, _thread) = SecLog::open(cfg, Sink::Memory(lines.clone()), clock.clone()).unwrap();

        // Pause the writer thread so the queues accumulate deterministically.
        {
            let mut q = lock(&log.mailbox.queues);
            q.paused = true;
        }
        // Fill and overflow the ordinary queue with floodable events.
        for _ in 0..4 {
            assert_eq!(
                log.emit(SecurityEvent::new("val.idl_reject", Action::Reject).rule("R1")),
                Emitted::Queued
            );
        }
        assert_eq!(
            log.emit(SecurityEvent::new("val.idl_reject", Action::Reject).rule("R1")),
            Emitted::QueueFull
        );
        // Audit and high-severity events still queue on the dedicated priority queue.
        assert_eq!(
            log.emit(SecurityEvent::new("node.enroll", Action::None)),
            Emitted::Queued
        );
        assert_eq!(
            log.emit(SecurityEvent::new("auth.token_replay", Action::Reject).rule("T4")),
            Emitted::Queued
        );
        // Fill and overflow the priority queue too (cap = 4: 2 used, 2 more fit, 5th drops).
        assert_eq!(
            log.emit(SecurityEvent::new("node.enroll", Action::None)),
            Emitted::Queued
        );
        assert_eq!(
            log.emit(SecurityEvent::new("node.enroll", Action::None)),
            Emitted::Queued
        );
        assert_eq!(
            log.emit(SecurityEvent::new("plugin.seal_failed", Action::None)),
            Emitted::QueueFull
        );

        // Resume and flush.
        {
            let mut q = lock(&log.mailbox.queues);
            q.paused = false;
            log.mailbox.wake.notify_all();
        }
        log.flush();

        let recs: Vec<serde_json::Value> = lock(&lines)
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            recs.iter().any(|r| r["type"] == "node.enroll"),
            "audit record survived ordinary-queue overflow: {recs:#?}"
        );
        assert!(
            recs.iter().any(|r| r["type"] == "auth.token_replay"),
            "high-severity record survived ordinary-queue overflow: {recs:#?}"
        );
        let dropped = recs
            .iter()
            .find(|r| r["type"] == "log.dropped")
            .expect("log.dropped must be written");
        assert_eq!(
            dropped["detail"]["queue_full_types"]["plugin.seal_failed"], 1,
            "priority queue drop must name the dropped audit type: {dropped}"
        );
    }
}
