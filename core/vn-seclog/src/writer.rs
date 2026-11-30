// SPDX-License-Identifier: MIT OR Apache-2.0
//! The writer (threat model §9 "Writers" and "Flood control").
//!
//! - **Never blocks.** [`SecLog::emit`] checks the type against the catalogue and hands the event to a bounded queue
//!   with `try_send`; a full queue drops the event and counts it. One writer thread per child does everything else.
//! - **Aggregation** per (type, subject) per window (10 s): the first event of a window is written at once; later
//!   ones are counted and written as one summary record (`count`, `window_ms`) when the window closes.
//! - **Pre-auth sampling:** pre-authentication types pass ≤N per type per second; the rest are counted into one
//!   sampled summary per type and window.
//! - **Quotas:** ≤200 records/s and ≤1 GiB per 24 h (monotonic) per child `[INVENTED]` defaults; over-quota records
//!   are dropped and counted.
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

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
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
    /// Aggregation window per (type, subject).
    pub window: Duration,
    /// Records per second (token bucket, burst = one second).
    pub max_per_s: u32,
    /// Bytes per 24 h of monotonic time.
    pub max_bytes_per_day: u64,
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
    stats: Mutex<Stats>,
}

enum Msg {
    Event(Box<SecurityEvent>, Instant),
    Flush(SyncSender<()>),
    Maintain(SyncSender<()>),
    Replace(File),
    Stop,
}

/// A cloneable handle to one child's writer.
#[derive(Clone)]
pub struct SecLog {
    tx: SyncSender<Msg>,
    shared: Arc<Shared>,
    clock: Arc<dyn Clock>,
}

impl core::fmt::Debug for SecLog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecLog").finish_non_exhaustive()
    }
}

/// Owns the writer thread; dropping it stops the writer after flushing.
pub struct WriterThread {
    tx: SyncSender<Msg>,
    join: Option<JoinHandle<()>>,
}

impl core::fmt::Debug for WriterThread {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterThread").finish_non_exhaustive()
    }
}

impl Drop for WriterThread {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Stop);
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
        let (tx, rx) = sync_channel(cfg.queue.max(1));
        let shared = Arc::new(Shared::default());
        let mut w = Worker::new(cfg, out, chain, shared.clone(), clock.clone());
        let join = std::thread::Builder::new()
            .name("vn-seclog".into())
            .spawn(move || w.run(rx))?;
        Ok((
            SecLog {
                tx: tx.clone(),
                shared,
                clock,
            },
            WriterThread {
                tx,
                join: Some(join),
            },
        ))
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
        match self
            .tx
            .try_send(Msg::Event(Box::new(ev), self.clock.mono()))
        {
            Ok(()) => Emitted::Queued,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.shared.queue_full.fetch_add(1, Ordering::Relaxed);
                Emitted::QueueFull
            }
        }
    }

    /// Waits until everything queued so far is written (shutdown, tests; never call from a tick).
    pub fn flush(&self) {
        let (tx, rx) = sync_channel(1);
        if self.tx.send(Msg::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
    }

    /// Runs one maintenance pass now (close due windows, report drops) and waits for it: what the writer thread does
    /// on its own every 250 ms. For tests and deterministic embedders; never call from a tick.
    pub fn maintain_now(&self) {
        let (tx, rx) = sync_channel(1);
        if self.tx.send(Msg::Maintain(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
    }

    /// Swaps the inherited descriptor (the supervisor rotated the file and passed a fresh one).
    pub fn replace_file(&self, file: File) {
        let _ = self.tx.send(Msg::Replace(file));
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
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        let cap = f64::from(rate);
        self.tokens = (self.tokens + dt * cap).min(cap);
        if self.tokens >= 1.0 {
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
    unknown: u64,
    missing_rule: u64,
    sampled: u64,
}

struct Worker {
    cfg: SecLogConfig,
    out: Output,
    shared: Arc<Shared>,
    clock: Arc<dyn Clock>,
    ids: IdGen,
    windows: HashMap<(String, String), Window>,
    pre_auth: HashMap<&'static str, (Bucket, u32, Instant)>,
    rate: Bucket,
    day_start: Instant,
    day_bytes: u64,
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
            cfg,
            out,
            shared,
            clock,
            ids: IdGen::new(),
            windows: HashMap::new(),
            pre_auth: HashMap::new(),
            day_start: now,
            day_bytes: 0,
            chain,
            reported: DropCounts::default(),
            last_report: None,
        }
    }

    fn run(&mut self, rx: Receiver<Msg>) {
        // Maintenance (closing due windows, reporting drops) runs every 250 ms of monotonic time, also under a
        // constant event load, and on request; never after every single event.
        let period = Duration::from_millis(250);
        let mut last = self.clock.mono();
        loop {
            match rx.recv_timeout(period) {
                Ok(Msg::Event(ev, at)) => self.on_event(*ev, at),
                Ok(Msg::Flush(done)) => {
                    // Drain whatever is already queued, then report drops and answer.
                    while let Ok(m) = rx.try_recv() {
                        match m {
                            Msg::Event(ev, at) => self.on_event(*ev, at),
                            Msg::Flush(d) | Msg::Maintain(d) => {
                                let _ = d.send(());
                            }
                            Msg::Replace(f) => self.out = Output::File(f),
                            Msg::Stop => {
                                self.close_all();
                                let _ = done.send(());
                                return;
                            }
                        }
                    }
                    self.maintain(false, true);
                    let _ = done.send(());
                }
                Ok(Msg::Maintain(done)) => {
                    self.maintain(false, false);
                    last = self.clock.mono();
                    let _ = done.send(());
                }
                Ok(Msg::Replace(f)) => self.out = Output::File(f),
                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => {
                    while let Ok(Msg::Event(ev, at)) = rx.try_recv() {
                        self.on_event(*ev, at);
                    }
                    self.close_all();
                    return;
                }
                Err(RecvTimeoutError::Timeout) => {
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
        let keys: Vec<(String, String)> = self.windows.keys().cloned().collect();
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
        let due: Vec<(String, String)> = self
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
        let sev = self.cfg.severity_of(info, ev.sev);
        let key = (info.name.to_owned(), ev.subject.key());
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
        self.write_quota(info, record, now, false);
    }

    fn close_window(&mut self, key: &(String, String), now: Instant) {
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
        self.write_quota(info, record, now, false);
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
            self.write_quota(info, record, now, false);
        }
    }

    fn drop_counts(&self) -> DropCounts {
        let st = lock(&self.shared.stats);
        DropCounts {
            queue_full: self.shared.queue_full.load(Ordering::Relaxed),
            rate: st.rate_dropped,
            quota: st.quota_dropped,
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
            unknown: d(cur.unknown, self.reported.unknown),
            missing_rule: d(cur.missing_rule, self.reported.missing_rule),
            sampled: 0,
        };
        let total = delta
            .queue_full
            .saturating_add(delta.rate)
            .saturating_add(delta.quota)
            .saturating_add(delta.unknown)
            .saturating_add(delta.missing_rule);
        let Some(info) = catalogue::lookup("log.dropped") else {
            return;
        };
        let ev = SecurityEvent::new("log.dropped", Action::None)
            .rule("TM9.flood")
            .detail("queue_full", delta.queue_full)
            .detail("rate", delta.rate)
            .detail("quota", delta.quota)
            .detail("unknown_type", delta.unknown)
            .detail("missing_rule", delta.missing_rule);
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
        self.write_quota(info, record, now, true);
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

    fn write_quota(
        &mut self,
        info: &TypeInfo,
        mut record: Map<String, Value>,
        now: Instant,
        reserved: bool,
    ) {
        if now.saturating_duration_since(self.day_start) >= Duration::from_secs(86_400) {
            self.day_start = now;
            self.day_bytes = 0;
        }
        if !reserved && !self.rate.take(self.cfg.max_per_s.max(1), now) {
            let mut st = lock(&self.shared.stats);
            st.rate_dropped = st.rate_dropped.saturating_add(1);
            return;
        }
        if info.audit {
            record.insert("chain".into(), self.chain.head().into());
        }
        let line = Value::Object(record).to_string();
        let n = u64::try_from(line.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if !reserved && self.day_bytes.saturating_add(n) > self.cfg.max_bytes_per_day {
            let mut st = lock(&self.shared.stats);
            st.quota_dropped = st.quota_dropped.saturating_add(1);
            return;
        }
        match self.out.write_line(&line) {
            Ok(()) => {
                self.day_bytes = self.day_bytes.saturating_add(n);
                if info.audit {
                    self.chain.advance(line_hash(&line));
                }
                let mut st = lock(&self.shared.stats);
                st.written = st.written.saturating_add(1);
                st.bytes = st.bytes.saturating_add(n);
            }
            Err(_) => {
                let mut st = lock(&self.shared.stats);
                st.io_errors = st.io_errors.saturating_add(1);
            }
        }
    }
}
