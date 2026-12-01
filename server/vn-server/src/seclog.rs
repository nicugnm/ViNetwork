// SPDX-License-Identifier: MIT OR Apache-2.0
//! The security-event log of every process of a world (threat model §9; `vn-seclog`).
//!
//! Every tracing event on the `vn::security` / `security` targets goes through `vn_seclog`'s writer (aggregation,
//! quotas, `log.dropped`, the audit hash chain) into `<world>/logs/security/security-<child>.jsonl`:
//!
//! | Process | Sink |
//! |---|---|
//! | one-process dev world | `Sink::Dir` (the process writes and rotates its own `security-dev.jsonl`) |
//! | supervisor | `Sink::Dir` (`security-supervisor.jsonl`); it also runs [`vn_seclog::prune::prune_world`] every [`PRUNE_EVERY`] |
//! | every child | `Sink::File`: an append-only descriptor the supervisor opened and passed with `Start` (sandboxed children cannot open the directory); the supervisor rotates the file by size when it (re)spawns the child and seeds the writer with the chain head it verified |
//!
//! The tracing layer is installed before the world is known ([`layer`]) and bound to the writer once it is
//! ([`install`]); events emitted before that are not security-logged (only configuration errors happen there).
//! The layer has its own target filter, so the fmt layer's `--log` filter never hides a security event and the
//! security layer never enables a hot-path debug event.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;
use vn_seclog::{SecLog, SecLogConfig, SecLogLayer, Sink, SystemClock, WriterThread};

/// The world's security-log directory (relative to the world directory).
pub const DIR: &str = "logs/security";
/// How often the supervisor (and the one-process world) prunes the directory `[INVENTED]`.
pub const PRUNE_EVERY: Duration = Duration::from_secs(60);
/// The world-wide byte cap over every child's security logs `[INVENTED]` (threat model §9: derived from the store's
/// reserved free space; 4 GiB until the store reports it).
pub const WORLD_CAP_BYTES: u64 = 4 << 30;
/// A child's file is rotated at its next (re)spawn once it is this large (the writer's own `Sink::Dir` size,
/// `[INVENTED]` there).
pub const ROTATE_AT_BYTES: u64 = 64 << 20;
/// Rotated files looked for when shifting (the world cap prunes long before) `[INVENTED]`.
pub const MAX_ROTATED_SCAN: usize = 4096;

static LAYER: OnceLock<SecLogLayer> = OnceLock::new();

/// The late-bound layer: forwards security events once [`install`] has bound a writer.
#[derive(Debug, Clone, Copy, Default)]
pub struct Late;

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Late {
    fn on_event(&self, event: &tracing::Event<'_>, ctx: Context<'_, S>) {
        if let Some(l) = LAYER.get() {
            <SecLogLayer as Layer<S>>::on_event(l, event, ctx);
        }
    }
}

/// The security layer with its own per-layer target filter (install it next to the fmt layer).
pub fn layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    Late.with_filter(tracing_subscriber::filter::filter_fn(|m| {
        vn_seclog::bridge::TARGETS.contains(&m.target())
    }))
}

/// The world's security-log directory.
pub fn dir(world_dir: &Path) -> PathBuf {
    world_dir.join(DIR)
}

/// Why the security log could not be opened.
#[derive(Debug, thiserror::Error)]
#[error("security log: {0}")]
pub struct SecLogOpenError(String);

/// Binds the process's security layer to a writer for `child` (`role`) of `world`. Returns the writer thread (keep
/// it alive for the process lifetime: dropping it flushes and stops the writer) and the handle. A second call in
/// the same process returns the new writer, but the layer stays bound to the first (tests run several worlds in
/// one process; the first one's file receives their events).
pub fn install(
    world: u64,
    node: Option<u32>,
    child: &str,
    role: &str,
    sink: Sink,
    chain_seed: Option<String>,
) -> Result<(SecLog, WriterThread), SecLogOpenError> {
    let mut cfg = SecLogConfig::new(world, child, role);
    cfg.node = node;
    cfg.chain_seed = chain_seed;
    let (log, thread) = SecLog::open(cfg, sink, Arc::new(SystemClock))
        .map_err(|e| SecLogOpenError(e.to_string()))?;
    let _ = LAYER.set(SecLogLayer::new(log.clone()));
    Ok((log, thread))
}

/// True once a writer is bound to this process's layer.
pub fn installed() -> bool {
    LAYER.get().is_some()
}

/// Supervisor side: opens `security-<child>.jsonl` append-only for a child (rotating it first when it reached
/// [`ROTATE_AT_BYTES`]) and returns the descriptor and the audit-chain head the child's writer continues.
///
/// A chain that does not verify (a file removed or altered outside the pruner) is reported as an error: the caller
/// raises a security event and starts the child on a fresh file, so the break stays visible to `verify_dir`.
pub fn open_child_file(world_dir: &Path, child: &str) -> std::io::Result<(File, ChainSeed)> {
    let d = dir(world_dir);
    std::fs::create_dir_all(&d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
    }
    let cur = vn_seclog::writer::current_path(&d, child);
    if std::fs::metadata(&cur).is_ok_and(|m| m.len() >= ROTATE_AT_BYTES) {
        rotate(&d, child)?;
    }
    let seed = match vn_seclog::verify_dir(&d, child) {
        Ok(r) => ChainSeed::Verified(r.head),
        Err(e) => ChainSeed::Broken(e),
    };
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    Ok((o.open(&cur)?, seed))
}

/// The chain head a child's writer continues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainSeed {
    /// The verified head (64 zeros for a new chain).
    Verified(String),
    /// The existing chain does not verify (why).
    Broken(String),
}

/// Shifts every `security-<child>.N.jsonl` → `.N+1` (highest first, so nothing is overwritten) and the current file
/// → `.1`. Nothing is deleted here: the world cap ([`prune`]) removes the oldest rotated files and records the prune
/// anchor, so the chain stays verifiable.
fn rotate(d: &Path, child: &str) -> std::io::Result<()> {
    use vn_seclog::writer::{current_path, rotated_path};
    let mut highest = 0usize;
    for n in 1..=MAX_ROTATED_SCAN {
        if rotated_path(d, child, n).exists() {
            highest = n;
        }
    }
    let mut n = highest;
    while n >= 1 {
        std::fs::rename(
            rotated_path(d, child, n),
            rotated_path(d, child, n.saturating_add(1)),
        )?;
        n = n.saturating_sub(1);
    }
    std::fs::rename(current_path(d, child), rotated_path(d, child, 1))
}

/// Moves every file of `child` (rotated, current, chain state, anchor) into `broken-<child>-<unix ms>/` beside them,
/// so a new chain can start while the broken one stays as evidence (outside the pruner's view). Returns the
/// directory.
pub fn quarantine_child_files(world_dir: &Path, child: &str) -> std::io::Result<PathBuf> {
    let d = dir(world_dir);
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_millis());
    let aside = d.join(format!("broken-{child}-{ms}"));
    std::fs::create_dir_all(&aside)?;
    let mut files = vn_seclog::chain::files_oldest_first(&d, child);
    files.push(d.join(format!("security-{child}.chain")));
    files.push(vn_seclog::chain::anchor_path(&d, child));
    for f in files {
        if let Some(name) = f.file_name()
            && f.exists()
        {
            std::fs::rename(&f, aside.join(name))?;
        }
    }
    Ok(aside)
}

/// One prune pass over the world's security logs (supervisor and one-process world).
pub fn prune(world_dir: &Path) {
    let d = dir(world_dir);
    if !d.is_dir() {
        return;
    }
    match vn_seclog::prune::prune_world(&d, WORLD_CAP_BYTES) {
        Ok(r) if r.deleted > 0 => {
            tracing::info!(
                before = r.before,
                after = r.after,
                deleted = r.deleted,
                "security logs pruned to the world cap"
            )
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "security log prune failed"),
    }
}

/// Starts the periodic prune on its own thread (stops when `stop` is set).
pub fn spawn_pruner(world_dir: PathBuf, stop: Arc<std::sync::atomic::AtomicBool>) {
    let _ = std::thread::Builder::new()
        .name("seclog-prune".into())
        .spawn(move || {
            let step = Duration::from_millis(500);
            let mut waited = PRUNE_EVERY;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if waited >= PRUNE_EVERY {
                    prune(&world_dir);
                    waited = Duration::ZERO;
                }
                std::thread::sleep(step);
                waited = waited.saturating_add(step);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit_event(n: u32) -> vn_seclog::SecurityEvent {
        // `node.child_exit` is an audit family (hash-chained); distinct subjects are never aggregated together.
        vn_seclog::SecurityEvent::new("node.child_exit", vn_seclog::Action::None)
            .rule("I5.death")
            .node(n)
    }

    fn write(child: &str, seed: ChainSeed, f: File, events: std::ops::Range<u32>) {
        let mut cfg = SecLogConfig::new(7, child, "test");
        cfg.chain_seed = match seed {
            ChainSeed::Verified(h) => Some(h),
            ChainSeed::Broken(_) => None,
        };
        let (log, thread) = SecLog::open(cfg, Sink::File(f), Arc::new(SystemClock)).unwrap();
        for n in events {
            let _ = log.emit(audit_event(n));
        }
        log.flush();
        drop(thread);
    }

    #[test]
    fn child_files_rotate_at_spawn_and_keep_one_verifiable_chain_across_restarts() {
        let w = tempfile::tempdir().unwrap();
        let d = dir(w.path());
        let (f, seed) = open_child_file(w.path(), "sim-0").unwrap();
        assert_eq!(
            seed,
            ChainSeed::Verified(vn_seclog::chain::ZERO_HASH.into())
        );
        write("sim-0", seed, f, 1..3);
        let head = vn_seclog::verify_dir(&d, "sim-0").unwrap().head;
        assert_ne!(head, vn_seclog::chain::ZERO_HASH);
        // A restarted child continues the chain from the head the supervisor verified.
        let (f, seed) = open_child_file(w.path(), "sim-0").unwrap();
        assert_eq!(seed, ChainSeed::Verified(head));
        write("sim-0", seed, f, 3..5);
        let r = vn_seclog::verify_dir(&d, "sim-0").unwrap();
        assert_eq!(r.audit_records, 4);
        assert!(r.from_genesis);
        // Past the rotation size the next spawn rotates the file (twice: nothing is overwritten); the chain verifies
        // across every file.
        for round in 1..=2usize {
            let cur = vn_seclog::writer::current_path(&d, "sim-0");
            let mut text = std::fs::read_to_string(&cur).unwrap();
            let filler = "{\"type\":\"log.dropped\"}\n";
            let pad = usize::try_from(ROTATE_AT_BYTES).unwrap() / filler.len() + 1;
            text.push_str(&filler.repeat(pad));
            std::fs::write(&cur, text).unwrap();
            let before = vn_seclog::verify_dir(&d, "sim-0").unwrap();
            let (f, seed) = open_child_file(w.path(), "sim-0").unwrap();
            assert!(vn_seclog::writer::rotated_path(&d, "sim-0", round).exists());
            assert_eq!(seed, ChainSeed::Verified(before.head));
            let k = u32::try_from(round).unwrap();
            write("sim-0", seed, f, 10 * k..10 * k + 1);
            let after = vn_seclog::verify_dir(&d, "sim-0").unwrap();
            assert_eq!(after.audit_records, before.audit_records + 1);
            assert!(after.from_genesis);
        }
    }

    #[test]
    fn a_record_removed_outside_the_pruner_is_reported_as_a_broken_chain() {
        let w = tempfile::tempdir().unwrap();
        let d = dir(w.path());
        let (f, seed) = open_child_file(w.path(), "edge").unwrap();
        write("edge", seed, f, 1..3);
        // Cut the first (genesis) record: the chain no longer starts from genesis nor from an anchor.
        let cur = vn_seclog::writer::current_path(&d, "edge");
        let text = std::fs::read_to_string(&cur).unwrap();
        let rest: Vec<&str> = text.lines().skip(1).collect();
        std::fs::write(&cur, rest.join("\n") + "\n").unwrap();
        let (f, seed) = open_child_file(w.path(), "edge").unwrap();
        assert!(matches!(seed, ChainSeed::Broken(_)), "{seed:?}");
        drop(f);
        // The supervisor moves the broken files aside (kept as evidence) and the child starts a new chain.
        let aside = quarantine_child_files(w.path(), "edge").unwrap();
        assert!(aside.join("security-edge.jsonl").exists());
        let (f, seed) = open_child_file(w.path(), "edge").unwrap();
        assert_eq!(
            seed,
            ChainSeed::Verified(vn_seclog::chain::ZERO_HASH.into())
        );
        write("edge", seed, f, 5..6);
        assert!(vn_seclog::verify_dir(&d, "edge").unwrap().from_genesis);
    }
}
