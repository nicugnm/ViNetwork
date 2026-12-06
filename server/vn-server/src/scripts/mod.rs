// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resources in the live world (M2: "example gamemode in both languages on both sides"; contracts §5.1, §5.6).
//!
//! | Piece | What |
//! |---|---|
//! | [`ResourceHub`] | the world's built resources ([`crate::resources`]) and their generation; dev hot reload (`vn admin reload`), acknowledged by every executor and timed |
//! | [`sim::SimScripts`] | the sim executor of each cell worker (Luau and vn-tsc output on `vn-runtime-luau`) and its hosts |
//! | [`EdgeScripts`] | what the gateway needs: the declared client events ([`vn_gateway::scripts::ScriptRegistry`]) and the sealed `ResourceList` for clients |
//! | [`WorldState`] | world-scope replicated-state records with compare-and-set (`vn:state/state`) |
//! | [`crate::assets`] | client bundles published into `vn-assets` and served over HTTPS (the list names their manifests) |
//!
//! Reload flow (dev, target < 1 s): `vn admin reload [resource]` → the hub re-reads `<world>/resources/`, keeps what is
//! unchanged and bumps its generation → assets are republished and the gateway sends the new `ResourceList` → every
//! sim executor reloads the changed resources at its next tick (`beforeReload` → stop → fresh VM → start, the runtime's
//! `Executor::reload`) and acknowledges → the management answer reports how long the last acknowledgement took.

pub mod calls;
pub mod kv_http;
pub mod sim;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use vn_runtime_core::idl::Val;
use vn_runtime_core::vn_api::state::state::StateError;
use vn_types::{ResourceId, WorldId};

use crate::resources::{ResourceError, ResourcesSection, WorldResources};

/// A world-scope state record's key: (resource, schema id, record key).
pub type StateKey = (ResourceId, String, String);

/// Most world-scope records per world `[INVENTED]`.
pub const MAX_STATE_RECORDS: usize = 65_536;
/// Largest world-scope record (encoded) `[INVENTED]`.
pub const MAX_STATE_BYTES: usize = 16 * 1024;
/// World-scope writes per resource per second, burst the same `[INVENTED]`.
pub const STATE_WRITES_PER_S: u32 = 8;
/// How long `reload` waits for every executor to acknowledge `[INVENTED]`.
pub const RELOAD_WAIT: Duration = Duration::from_secs(5);

/// World-scope replicated-state records (`vn:state/state` with `scope = world`) with compare-and-set versions.
///
/// One store per process: every worker of the dev profile shares it; in the child layout each sim child has its own
/// (`TODO(M2)`: records in `store` partitions, replicated to clients' state views).
#[derive(Debug, Default)]
pub struct WorldState {
    records: Mutex<HashMap<StateKey, (u64, Val)>>,
    rates: Mutex<HashMap<ResourceId, (Instant, u32)>>,
}

impl WorldState {
    /// The record's version and value.
    pub fn get(&self, k: &StateKey) -> Option<(u64, Val)> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(k)
            .cloned()
    }

    fn admit(&self, r: &ResourceId) -> bool {
        let mut rates = self.rates.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if rates.len() > 4096 && !rates.contains_key(r) {
            rates.retain(|_, (t, _)| now.saturating_duration_since(*t) < Duration::from_secs(1));
        }
        let e = rates.entry(r.clone()).or_insert((now, 0));
        if now.saturating_duration_since(e.0) >= Duration::from_secs(1) {
            *e = (now, 0);
        }
        if e.1 >= STATE_WRITES_PER_S {
            return false;
        }
        e.1 = e.1.saturating_add(1);
        true
    }

    /// Writes `v` if the record is at `if_version` (`Some(v)`: compare-and-set; `None`: unconditional). Returns the
    /// new version.
    pub fn write(&self, k: StateKey, v: Val, if_version: Option<u64>) -> Result<u64, StateError> {
        let size = vn_runtime_core::wire::encode_value(
            &vn_runtime_core::idl::val_to_value(&v),
            MAX_STATE_BYTES,
        )
        .map_err(|_| StateError::TooLarge)?
        .len();
        if size > MAX_STATE_BYTES {
            return Err(StateError::TooLarge);
        }
        if !self.admit(&k.0) {
            return Err(StateError::RateLimited);
        }
        let mut m = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let current = m.get(&k).map_or(0, |(ver, _)| *ver);
        if let Some(want) = if_version
            && want != current
        {
            return Err(StateError::Conflict(
                vn_runtime_core::vn_api::state::state::StateVersion(current),
            ));
        }
        if !m.contains_key(&k) && m.len() >= MAX_STATE_RECORDS {
            return Err(StateError::TooLarge);
        }
        let next = current.saturating_add(1);
        m.insert(k, (next, v));
        Ok(next)
    }

    /// Deletes the record.
    pub fn delete(&self, k: &StateKey) {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(k);
    }
}

/// Script counters for `vn admin status` and tests (relaxed atomics, summed over every executor of the process).
#[derive(Debug, Default)]
pub struct ScriptCounters {
    /// `player.joined` deliveries.
    pub joined: AtomicU64,
    /// Client events delivered to handlers.
    pub events_in: AtomicU64,
    /// Client events the executor refused (undeclared, invalid, rate, not loaded).
    pub events_refused: AtomicU64,
    /// Server events sent to clients (per target session).
    pub events_out: AtomicU64,
    /// Server events dropped (no session, no link, full).
    pub events_dropped: AtomicU64,
    /// Entities scripts spawned.
    pub spawned: AtomicU64,
    /// Script component writes.
    pub component_writes: AtomicU64,
    /// Calls of interfaces not hosted yet (`emitArea`, `emitSpace`).
    pub unsupported: AtomicU64,
    /// Unenforceable-deadline escalations.
    pub escalations: AtomicU64,
}

/// What the gateway needs from the world's resources; the edge polls [`EdgeScripts::generation`].
#[derive(Debug, Default)]
pub struct EdgeScripts {
    generation: AtomicU64,
    inner: RwLock<(vn_gateway::scripts::ScriptRegistry, Option<Vec<u8>>)>,
}

impl EdgeScripts {
    /// The current generation (bumped by every [`EdgeScripts::set`]).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The declared client events and the sealed resource list.
    pub fn current(&self) -> (vn_gateway::scripts::ScriptRegistry, Option<Vec<u8>>) {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces both.
    pub fn set(&self, registry: vn_gateway::scripts::ScriptRegistry, list: Option<Vec<u8>>) {
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = (registry, list);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }
}

/// Publishes a generation's client bundles and returns the sealed `ResourceList` (or `None` without an assets origin).
pub type Publisher = Box<dyn Fn(&WorldResources) -> Result<Option<Vec<u8>>, String> + Send + Sync>;

struct Ack {
    generation: u64,
    at: Instant,
    errors: Vec<String>,
}

/// What a reload changed: the new generation and the (reloaded, started, stopped) resource names.
pub type Changes = (u64, Vec<String>, Vec<String>, Vec<String>);

/// The world's resources and their hot-reload generation (one per process).
pub struct ResourceHub {
    world: WorldId,
    world_dir: PathBuf,
    dev: bool,
    section: ResourcesSection,
    current: RwLock<(u64, Arc<WorldResources>)>,
    generation: AtomicU64,
    state: Arc<WorldState>,
    counters: Arc<ScriptCounters>,
    acks: Mutex<HashMap<String, Ack>>,
    edge: Arc<EdgeScripts>,
    publisher: Mutex<Option<Publisher>>,
    kv: RwLock<Option<Arc<vn_kv::KvService>>>,
    egress: RwLock<Option<Arc<crate::egress_child::EgressRuntime>>>,
    reload_lock: Mutex<()>,
}

impl core::fmt::Debug for ResourceHub {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResourceHub")
            .field("world", &self.world)
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl ResourceHub {
    /// Loads `<world_dir>/resources/` (generation 1).
    pub fn open(
        world: WorldId,
        world_dir: &Path,
        dev: bool,
        section: ResourcesSection,
    ) -> Result<Arc<Self>, ResourceError> {
        let res = WorldResources::load(world_dir, dev, &section)?;
        let names: Vec<String> = res.names().iter().map(|n| n.as_str().to_owned()).collect();
        tracing::info!(resources = ?names, "world resources loaded");
        let edge = Arc::new(EdgeScripts::default());
        edge.set(
            vn_gateway::scripts::ScriptRegistry::from_declared(res.declared()),
            None,
        );
        Ok(Arc::new(Self {
            world,
            world_dir: world_dir.to_path_buf(),
            dev,
            section,
            current: RwLock::new((1, Arc::new(res))),
            generation: AtomicU64::new(1),
            state: Arc::new(WorldState::default()),
            counters: Arc::new(ScriptCounters::default()),
            acks: Mutex::new(HashMap::new()),
            edge,
            publisher: Mutex::new(None),
            kv: RwLock::new(None),
            egress: RwLock::new(None),
            reload_lock: Mutex::new(()),
        }))
    }

    /// Attaches the live persistent `vn-kv` service (P9) for executors created from this hub.
    pub fn set_kv(&self, kv: Arc<vn_kv::KvService>) {
        *self.kv.write().unwrap_or_else(PoisonError::into_inner) = Some(kv);
    }

    /// The attached live `vn-kv` service, if hosted in-process.
    pub fn kv(&self) -> Option<Arc<vn_kv::KvService>> {
        self.kv
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Attaches the live SSRF-safe `vn-egress` broker (P7) for executors created from this hub.
    pub fn set_egress(&self, egress: Arc<crate::egress_child::EgressRuntime>) {
        *self.egress.write().unwrap_or_else(PoisonError::into_inner) = Some(egress);
    }

    /// The attached live `vn-egress` broker, if hosted in-process.
    pub fn egress(&self) -> Option<Arc<crate::egress_child::EgressRuntime>> {
        self.egress
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The world.
    pub fn world(&self) -> WorldId {
        self.world
    }

    /// `[resources]` of the world file this hub loads under (fixed for its lifetime).
    pub fn section(&self) -> &ResourcesSection {
        &self.section
    }

    /// The runtime profile of the world's executors.
    pub fn profile(&self) -> vn_runtime_core::Profile {
        if self.dev {
            vn_runtime_core::Profile::Dev
        } else {
            vn_runtime_core::Profile::Production
        }
    }

    /// The current generation.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The current generation and its resources.
    pub fn current(&self) -> (u64, Arc<WorldResources>) {
        let g = self.current.read().unwrap_or_else(PoisonError::into_inner);
        (g.0, g.1.clone())
    }

    /// The shared world-scope state.
    pub fn state(&self) -> Arc<WorldState> {
        self.state.clone()
    }

    /// The script counters.
    pub fn counters(&self) -> Arc<ScriptCounters> {
        self.counters.clone()
    }

    /// The gateway's view.
    pub fn edge(&self) -> Arc<EdgeScripts> {
        self.edge.clone()
    }

    /// Installs the assets publisher and publishes the current generation with it.
    pub fn set_publisher(&self, p: Publisher) -> Result<(), String> {
        let (_, res) = self.current();
        let list = p(&res)?;
        self.edge.set(
            vn_gateway::scripts::ScriptRegistry::from_declared(res.declared()),
            list,
        );
        *self
            .publisher
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(p);
        Ok(())
    }

    /// An executor reached `generation` (with per-resource refusals).
    pub fn ack(&self, executor: &str, generation: u64, errors: Vec<String>) {
        let mut a = self.acks.lock().unwrap_or_else(PoisonError::into_inner);
        if a.len() < 4096 || a.contains_key(executor) {
            a.insert(
                executor.to_owned(),
                Ack {
                    generation,
                    at: Instant::now(),
                    errors,
                },
            );
        }
    }

    /// Executors that acknowledged at least `generation`, the latest acknowledgement time, and their errors.
    pub fn applied(&self, generation: u64) -> (u32, Option<Instant>, Vec<String>) {
        let a = self.acks.lock().unwrap_or_else(PoisonError::into_inner);
        let mut n = 0u32;
        let mut last: Option<Instant> = None;
        let mut errors = Vec::new();
        for (name, ack) in a.iter() {
            if ack.generation >= generation {
                n = n.saturating_add(1);
                last = Some(last.map_or(ack.at, |l| l.max(ack.at)));
                errors.extend(ack.errors.iter().map(|e| format!("{name}: {e}")));
            }
        }
        (n, last, errors)
    }

    /// Executors known (acknowledged any generation).
    pub fn executors(&self) -> u32 {
        u32::try_from(
            self.acks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
        )
        .unwrap_or(u32::MAX)
    }

    /// Re-reads the resources directory and applies what changed (all, or only `only`): a new generation if anything
    /// did, republished to clients. Returns the new generation and the (reloaded, started, stopped) names.
    pub fn reload(&self, only: Option<&ResourceId>) -> Result<Changes, ResourceError> {
        let _g = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let fresh = WorldResources::load(&self.world_dir, self.dev, &self.section)?;
        let (_, old) = self.current();
        let next = match only {
            None => fresh,
            Some(id) => {
                let r = fresh
                    .get(id)
                    .cloned()
                    .ok_or_else(|| ResourceError(format!("{id} is not in resources/")))?;
                let mut merged = (*old).clone();
                match merged.resources.iter_mut().find(|x| x.name() == id) {
                    Some(slot) => *slot = r,
                    None => merged.resources.push(r),
                }
                if let Some(a) = fresh.approvals.get(id) {
                    merged.approvals.insert(id.clone(), a.clone());
                }
                if let Some(c) = fresh.config.get(id) {
                    merged.config.insert(id.clone(), c.clone());
                }
                merged
            }
        };
        let digests = |w: &WorldResources| -> BTreeMap<String, [u8; 32]> {
            w.resources
                .iter()
                .map(|r| (r.name().as_str().to_owned(), r.digest))
                .collect()
        };
        let (a, b) = (digests(&old), digests(&next));
        let reloaded: Vec<String> = b
            .iter()
            .filter(|(k, d)| a.get(*k).is_some_and(|o| o != *d))
            .map(|(k, _)| k.clone())
            .collect();
        let started: Vec<String> = b.keys().filter(|k| !a.contains_key(*k)).cloned().collect();
        let stopped: Vec<String> = a.keys().filter(|k| !b.contains_key(*k)).cloned().collect();
        if reloaded.is_empty() && started.is_empty() && stopped.is_empty() {
            return Ok((self.generation(), reloaded, started, stopped));
        }
        let list = match &*self
            .publisher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            Some(p) => p(&next).map_err(ResourceError)?,
            None => None,
        };
        let next = Arc::new(next);
        let generation = {
            let mut cur = self.current.write().unwrap_or_else(PoisonError::into_inner);
            let g = cur.0.saturating_add(1);
            *cur = (g, next.clone());
            self.generation.store(g, Ordering::Release);
            g
        };
        self.edge.set(
            vn_gateway::scripts::ScriptRegistry::from_declared(next.declared()),
            list,
        );
        tracing::info!(
            generation,
            ?reloaded,
            ?started,
            ?stopped,
            "resources reloaded from disk"
        );
        Ok((generation, reloaded, started, stopped))
    }

    /// `reload` and wait (polling) until every executor acknowledged it, for the management answer.
    pub async fn reload_and_wait(
        &self,
        only: Option<&ResourceId>,
    ) -> Result<vn_mgmt::backend::ReloadOutcome, ResourceError> {
        if !self.dev {
            // Contracts §5.6: hot reload is a dev tool; production changes resources through a rolling deploy
            // (N/N-1, epoch switch; `vn_runtime_core::reload`, not wired yet).
            return Err(ResourceError(
                "hot reload is dev-only: production worlds change resources through a rolling deploy (TODO(M2))"
                    .to_owned(),
            ));
        }
        let t0 = Instant::now();
        let executors = self.executors();
        let (generation, reloaded, started, stopped) = self.reload(only)?;
        let deadline = t0 + RELOAD_WAIT;
        loop {
            let (n, last, errors) = self.applied(generation);
            if n >= executors || Instant::now() >= deadline {
                let took_ms = (n >= executors).then(|| {
                    u64::try_from(last.unwrap_or(t0).saturating_duration_since(t0).as_millis())
                        .unwrap_or(u64::MAX)
                });
                return Ok(vn_mgmt::backend::ReloadOutcome {
                    generation,
                    reloaded,
                    started,
                    stopped,
                    applied: n,
                    executors,
                    took_ms,
                    errors,
                });
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

/// One script log line as an executor keeps it.
pub type LogLine = (ResourceId, vn_runtime_core::executor::LogLevel, String);

/// Which of an executor's kept log lines (`Executor::logs`, a bounded ring, oldest first) are new since the last
/// call. Remembering only the last line skipped repeated identical lines (a script logging the same text twice in
/// one tick lost the second); this matches the previous snapshot's tail against the new snapshot's head instead.
#[derive(Debug, Default)]
pub struct LogCursor {
    prev: Vec<LogLine>,
}

impl LogCursor {
    /// The lines of `now` that were not in the previous snapshot (the ring drops its oldest lines first).
    pub fn fresh(&mut self, now: Vec<LogLine>) -> Vec<LogLine> {
        // The largest overlap: `prev[shift..]` is a prefix of `now` for the smallest `shift` (lines that left the
        // ring's front since the last call).
        let mut start = 0;
        for shift in 0..=self.prev.len() {
            let tail = self.prev.get(shift..).unwrap_or_default();
            if now.len() >= tail.len() && now.get(..tail.len()) == Some(tail) {
                start = tail.len();
                break;
            }
        }
        let out = now.get(start..).unwrap_or_default().to_vec();
        self.prev = now;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(r: &str) -> StateKey {
        (ResourceId::new(r).unwrap(), "s".into(), String::new())
    }

    #[test]
    fn world_state_compare_and_set_and_rates() {
        let s = WorldState::default();
        assert_eq!(s.write(k("a"), Val::Num(1.0), Some(0)), Ok(1));
        assert!(matches!(
            s.write(k("a"), Val::Num(2.0), Some(0)),
            Err(StateError::Conflict(v)) if v.0 == 1
        ));
        assert_eq!(s.write(k("a"), Val::Num(3.0), Some(1)), Ok(2));
        assert_eq!(s.get(&k("a")), Some((2, Val::Num(3.0))));
        // The per-resource write rate.
        let mut limited = false;
        for _ in 0..STATE_WRITES_PER_S {
            limited |= matches!(
                s.write(k("a"), Val::Nil, None),
                Err(StateError::RateLimited)
            );
        }
        assert!(limited);
        assert!(s.write(k("b"), Val::Nil, None).is_ok(), "per resource");
        assert!(matches!(
            s.write(k("c"), Val::Str("x".repeat(MAX_STATE_BYTES + 1)), None),
            Err(StateError::TooLarge)
        ));
    }

    #[test]
    fn production_worlds_refuse_hot_reload_and_dev_worlds_wait_for_their_executors() {
        let w = tempfile::tempdir().unwrap();
        let r = w.path().join("resources");
        crate::resources::tests::write_bundle(&r.join("a"), "a", "return 1\n", "");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        // Production loads only named, signed bundles: an empty world here, but reload is refused regardless.
        let prod = ResourceHub::open(
            WorldId::new(7),
            w.path(),
            false,
            ResourcesSection::default(),
        )
        .unwrap();
        let e = rt.block_on(prod.reload_and_wait(None)).unwrap_err();
        assert!(e.0.contains("dev-only"), "{e}");
        let dev = ResourceHub::open(WorldId::new(7), w.path(), true, ResourcesSection::default())
            .unwrap();
        dev.ack("sim-0", 1, vec![]);
        crate::resources::tests::write_bundle(&r.join("a"), "a", "return 2\n", "");
        // The executor never applies generation 2: the answer comes at the wait's end, without a time.
        let o = rt.block_on(dev.reload_and_wait(None)).unwrap();
        assert_eq!((o.generation, o.applied, o.executors), (2, 0, 1));
        assert_eq!(o.took_ms, None);
        assert_eq!(o.reloaded, ["a"]);
    }

    #[test]
    fn a_reload_bumps_the_generation_only_when_a_bundle_changed() {
        let w = tempfile::tempdir().unwrap();
        let r = w.path().join("resources");
        crate::resources::tests::write_bundle(&r.join("a"), "a", "return 1\n", "");
        let hub = ResourceHub::open(WorldId::new(7), w.path(), true, ResourcesSection::default())
            .unwrap();
        assert_eq!(hub.generation(), 1);
        assert_eq!(hub.reload(None).unwrap().0, 1, "nothing changed");
        crate::resources::tests::write_bundle(&r.join("a"), "a", "return 2\n", "");
        crate::resources::tests::write_bundle(&r.join("b"), "b", "return 3\n", "");
        let (g, reloaded, started, stopped) = hub.reload(None).unwrap();
        assert_eq!(
            (g, reloaded, started, stopped),
            (2, vec!["a".to_owned()], vec!["b".to_owned()], vec![])
        );
        std::fs::remove_dir_all(r.join("b")).unwrap();
        let (g, _, _, stopped) = hub.reload(None).unwrap();
        assert_eq!((g, stopped), (3, vec!["b".to_owned()]));
        hub.ack("sim-0", 3, vec![]);
        assert_eq!(hub.applied(3).0, 1);
        assert_eq!(hub.applied(4).0, 0);
    }

    /// Regression (wave 5, found by m2_primitives): the executors remembered only the last forwarded line, so a
    /// script that logged the same text twice in a row lost the second line in the server log.
    #[test]
    fn repeated_identical_log_lines_are_all_forwarded_and_ring_drops_are_handled() {
        use vn_runtime_core::executor::LogLevel;
        let r = ResourceId::new("acme-a").unwrap();
        let l = |s: &str| (r.clone(), LogLevel::Info, s.to_owned());
        let mut c = LogCursor::default();
        assert_eq!(c.fresh(vec![l("a")]), vec![l("a")]);
        // The same text again: forwarded again.
        assert_eq!(c.fresh(vec![l("a"), l("a")]), vec![l("a")]);
        assert_eq!(
            c.fresh(vec![l("a"), l("a"), l("a"), l("b")]),
            vec![l("a"), l("b")]
        );
        // Nothing new.
        assert!(c.fresh(vec![l("a"), l("a"), l("a"), l("b")]).is_empty());
        // The ring dropped its two oldest lines and two arrived.
        assert_eq!(
            c.fresh(vec![l("a"), l("b"), l("c"), l("c")]),
            vec![l("c"), l("c")]
        );
    }
}
