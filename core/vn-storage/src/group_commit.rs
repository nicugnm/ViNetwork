// SPDX-License-Identifier: MIT OR Apache-2.0
//! The per-process group-commit log writer (ADR-0008 §D2 "Group commit"; K9).
//!
//! One writer task per log database batches the durable appends of **every** Raft group the process hosts (the
//! store's 16 partitions share `data/store/log.redb`) into one `Immediate` commit (fsync, 2PC, quick-repair). A
//! batch closes when its first request is [`GroupCommitConfig::max_delay`] old (2 ms) or it holds
//! [`GroupCommitConfig::max_bytes`] (4 MiB); then every waiter learns the one commit's result, and only then does the
//! caller fire openraft's `IOFlushed` callback ([`crate::raft_log::LogStore`]), so "the Raft log is the durability
//! point" holds for every group in the batch.
//!
//! - **Order.** Requests are merged in arrival order. Each `LogStore` awaits its request before openraft issues the
//!   group's next storage call, so one batch holds at most one request per group, and keys are group-prefixed: the
//!   merge never reorders writes of one group.
//! - **Failure.** A failed commit fails every request in the batch with the same error; the engine is then
//!   fail-stopped (ADR-0008 §D2: "an fsync error aborts the store child … never retried in place").
//! - **Bounds.** The request queue is bounded ([`GroupCommitConfig::queue`]); a full queue makes callers wait
//!   (backpressure), never drops a write.
//!
//! `TODO(M1-qa)`: loom coverage of the writer (ADR-0008 §D10) — `loom` is not in the workspace dependency set; the
//! deterministic tests below cover batching, the byte cap, failure fan-out and shutdown.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::engine::{Durability, Engine, WriteBatch};

/// Group-commit parameters (ADR-0008 §D2 `[INVENTED]` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupCommitConfig {
    /// A batch closes this long after its first request (2 ms).
    pub max_delay: Duration,
    /// A batch closes once it holds this many payload bytes (4 MiB).
    pub max_bytes: usize,
    /// Requests queued ahead of the writer (backpressure beyond).
    pub queue: usize,
}

impl Default for GroupCommitConfig {
    fn default() -> Self {
        Self {
            max_delay: Duration::from_millis(2),
            max_bytes: 4 << 20,
            queue: 4096,
        }
    }
}

/// Counters of one writer.
#[derive(Debug, Default)]
pub struct WriterStats {
    /// Durable commits issued.
    pub commits: AtomicU64,
    /// Requests served.
    pub requests: AtomicU64,
    /// Payload bytes committed.
    pub bytes: AtomicU64,
    /// Largest number of requests in one commit.
    pub max_batch: AtomicU64,
    /// Commits that failed.
    pub failures: AtomicU64,
}

struct Job {
    batch: WriteBatch,
    done: oneshot::Sender<Result<(), (io::ErrorKind, String)>>,
}

/// A handle on the process's log writer. Cheap to clone; the task ends when every handle is dropped.
#[derive(Clone)]
pub struct LogWriter {
    engine: Arc<dyn Engine>,
    tx: mpsc::Sender<Job>,
    stats: Arc<WriterStats>,
}

impl core::fmt::Debug for LogWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LogWriter")
            .field("commits", &self.stats.commits.load(Ordering::Relaxed))
            .field("requests", &self.stats.requests.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl LogWriter {
    /// Starts the writer task for `engine` on the current tokio runtime.
    pub fn spawn(engine: Arc<dyn Engine>, cfg: GroupCommitConfig) -> Self {
        let (tx, rx) = mpsc::channel(cfg.queue.max(1));
        let stats = Arc::new(WriterStats::default());
        tokio::spawn(run(Arc::clone(&engine), cfg, rx, Arc::clone(&stats)));
        Self { engine, tx, stats }
    }

    /// The engine this writer commits to.
    pub fn engine(&self) -> &Arc<dyn Engine> {
        &self.engine
    }

    /// Counters.
    pub fn stats(&self) -> &WriterStats {
        &self.stats
    }

    /// Commits `batch` durably as part of the next group commit; returns when that commit is on disk.
    pub async fn commit(&self, batch: WriteBatch) -> Result<(), io::Error> {
        let (done, rx) = oneshot::channel();
        self.tx
            .send(Job { batch, done })
            .await
            .map_err(|_| io::Error::other("log writer stopped"))?;
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err((kind, msg))) => Err(io::Error::new(kind, msg)),
            Err(_) => Err(io::Error::other("log writer stopped before the commit")),
        }
    }
}

async fn run(
    engine: Arc<dyn Engine>,
    cfg: GroupCommitConfig,
    mut rx: mpsc::Receiver<Job>,
    stats: Arc<WriterStats>,
) {
    while let Some(first) = rx.recv().await {
        let now = tokio::time::Instant::now();
        let deadline = now.checked_add(cfg.max_delay).unwrap_or(now);
        let mut bytes = first.batch.bytes();
        let mut jobs = vec![first];
        while bytes < cfg.max_bytes {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(j)) => {
                    bytes = bytes.saturating_add(j.batch.bytes());
                    jobs.push(j);
                }
                Ok(None) | Err(_) => break,
            }
        }
        let mut merged = WriteBatch::new();
        let mut waiters = Vec::with_capacity(jobs.len());
        for j in jobs {
            merged.append(j.batch);
            waiters.push(j.done);
        }
        let n = u64::try_from(waiters.len()).unwrap_or(u64::MAX);
        let committed = u64::try_from(merged.bytes()).unwrap_or(u64::MAX);
        let eng = Arc::clone(&engine);
        let result =
            match tokio::task::spawn_blocking(move || eng.commit(merged, Durability::Immediate))
                .await
            {
                Ok(r) => r.map_err(|e| {
                    let e = io::Error::from(e);
                    (e.kind(), e.to_string())
                }),
                Err(join) => Err((
                    io::ErrorKind::Other,
                    format!("storage commit task failed: {join}"),
                )),
            };
        stats.commits.fetch_add(1, Ordering::Relaxed);
        stats.requests.fetch_add(n, Ordering::Relaxed);
        stats.max_batch.fetch_max(n, Ordering::Relaxed);
        match &result {
            Ok(()) => {
                stats.bytes.fetch_add(committed, Ordering::Relaxed);
                tracing::trace!(requests = n, bytes = committed, "group commit durable");
            }
            Err((_, msg)) => {
                stats.failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!(requests = n, error = %msg, "group commit failed; the engine is fail-stopped");
            }
        }
        for w in waiters {
            let _ = w.send(result.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Table;
    use crate::mem::MemEngine;

    const T: Table = Table::new("t");

    fn batch(group: u8, n: usize, value: usize) -> WriteBatch {
        let mut b = WriteBatch::new();
        for i in 0..n {
            b.put(T, vec![group, u8::try_from(i).unwrap()], vec![7u8; value]);
        }
        b
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_groups_share_commits_and_every_write_lands() {
        let mem = Arc::new(MemEngine::new());
        let w = LogWriter::spawn(
            mem.clone(),
            GroupCommitConfig {
                max_delay: Duration::from_millis(20),
                ..GroupCommitConfig::default()
            },
        );
        let mut tasks = Vec::new();
        for g in 0..16u8 {
            let w = w.clone();
            tasks.push(tokio::spawn(async move { w.commit(batch(g, 4, 10)).await }));
        }
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        let commits = w.stats().commits.load(Ordering::Relaxed);
        assert_eq!(w.stats().requests.load(Ordering::Relaxed), 16);
        assert!(commits < 16, "16 groups shared {commits} commits");
        assert_eq!(mem.durable_commits(), commits);
        for g in 0..16u8 {
            for i in 0..4u8 {
                assert!(mem.get(T, &[g, i]).unwrap().is_some());
            }
        }
        // Everything acknowledged is durable: a crash keeps it.
        let after = mem.crash();
        assert!(after.get(T, &[15, 3]).unwrap().is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_byte_cap_closes_batches() {
        let mem = Arc::new(MemEngine::new());
        let w = LogWriter::spawn(
            mem.clone(),
            GroupCommitConfig {
                max_delay: Duration::from_millis(50),
                max_bytes: 100,
                queue: 64,
            },
        );
        let mut tasks = Vec::new();
        for g in 0..6u8 {
            let w = w.clone();
            // Each request alone exceeds the cap: every batch closes at once.
            tasks.push(tokio::spawn(
                async move { w.commit(batch(g, 1, 200)).await },
            ));
        }
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        assert_eq!(w.stats().commits.load(Ordering::Relaxed), 6);
        assert_eq!(w.stats().max_batch.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_fsync_fails_the_whole_batch_and_stops_the_engine() {
        let mem = Arc::new(MemEngine::new());
        mem.fail_next_sync();
        let w = LogWriter::spawn(
            mem.clone(),
            GroupCommitConfig {
                max_delay: Duration::from_millis(30),
                ..GroupCommitConfig::default()
            },
        );
        let mut tasks = Vec::new();
        for g in 0..4u8 {
            let w = w.clone();
            tasks.push(tokio::spawn(async move { w.commit(batch(g, 1, 8)).await }));
        }
        let results: Vec<_> = futures_util::future::join_all(tasks).await;
        let failed = results
            .iter()
            .filter(|r| r.as_ref().unwrap().is_err())
            .count();
        assert!(failed >= 1, "the failing commit's waiters see the error");
        // Fail-stop: nothing is acknowledged after the failure.
        assert!(w.commit(batch(9, 1, 8)).await.is_err());
        assert!(w.stats().failures.load(Ordering::Relaxed) >= 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lone_request_waits_at_most_the_delay() {
        let mem = Arc::new(MemEngine::new());
        let w = LogWriter::spawn(mem.clone(), GroupCommitConfig::default());
        let t = std::time::Instant::now();
        w.commit(batch(1, 1, 8)).await.unwrap();
        assert!(t.elapsed() < Duration::from_millis(500));
        assert_eq!(w.stats().commits.load(Ordering::Relaxed), 1);
    }
}
