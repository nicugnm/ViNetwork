// SPDX-License-Identifier: MIT OR Apache-2.0
//! The client script host: one client executor (`vn-runtime-core`, `Side::Client`) with Luau VMs
//! (`vn-runtime-luau`), run at the adapter's safe point (contracts §5.1 `client`, ADR-0004 §h, §k).
//!
//! | Concern | Where |
//! |---|---|
//! | Resources: the server's `ResourceList` → HTTPS download, signed manifest, per-file hashes, cache | [`crate::assets`] |
//! | Bundles: sources only (Luau, and TypeScript compiled to Luau by `vn-tsc`: a `.ts` entry runs its `.luau` output); never bytecode, never `eval` | the runtime's ingestion; [`ClientScripts::load_verified`] |
//! | Budgets (contracts §5.10): 2 ms per frame soft aggregate, 8 ms per entry hard, 0.1/0.25/1 ms and 8/32/96 MB per class, 3 kills in 60 s suspend; plus an escalation for an entry the interrupt cannot stop | the runtime's ledger; [`ClientScripts::frame`] |
//! | Client ceiling and native safety classes (contracts §5.12, ADR-0006 §7): server-scope capabilities never bind; never-tier natives never resolve; grantable ones need the operator's approval; consent-gated ones need the player | the runtime's `EffectiveCaps` / `NativeTable`; [`natives`], [`consent`] |
//! | Natives over the adapter ABI (ADR-0005 §9 placeholder, D1) | [`natives::AdapterNatives`] |
//! | Net events to and from the server | [`crate::scriptwire`]; [`ClientScripts::emit`], [`ClientScripts::on_server_event`] |
//!
//! **Runtime gaps (wave 3, reported as NEEDS):** `vn-runtime-core`/`vn-runtime-luau` bind `net.on`/`net.emit` only on
//! server sides and have no host-side entry that delivers a server event into a client VM, nor a client → server net
//! host. Server events therefore reach this host, are validated and routed to their resource, and are then counted
//! as undeliverable ([`ScriptStats::events_undeliverable`]); [`ClientScripts::emit`] is the outbound seam the
//! runtime's client net host will call. Client event schemas come from the IDL (TODO(M2-idl)).

pub mod consent;
pub mod natives;

use core::cell::Cell;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Instant;

use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::capability::{Approval, Capability};
use vn_runtime_core::ceiling::{NativeDecl, NativeTable};
use vn_runtime_core::executor::{Executor, ExecutorConfig, LoadRequest, LogLevel};
use vn_runtime_core::host::{Clock, Hosts, NoEntities};
use vn_runtime_core::idem::TokenBucket;
use vn_runtime_core::manifest::{ApiVersion, Manifest};
use vn_runtime_core::provenance::PublisherId;
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_core::value::Value;
use vn_runtime_luau::LuauFactory;
use vn_types::{NodeId, ResourceId, WorldId};

use crate::adapter::GameAdapter;
use crate::assets::cache::{AssetCache, DEFAULT_MAX_BYTES};
use crate::assets::verify::{TrustedKeys, VerifiedManifest, VerifyLimits};
use crate::assets::{AssetConfig, AssetPipeline, Fetch, FetchJob, FetchOutcome, HttpsFetch};
use crate::scriptwire::{ResourceList, ScriptEvent, encode_value};

use self::consent::{ConsentFlow, Decision, kind_of};
use self::natives::{AdapterNatives, AdapterSlot, NativeCatalog, parse_natives_file};

/// The resource manifest file inside a resource's assets.
pub const RESOURCE_MANIFEST: &str = "vn-resource.toml";
/// The script API this client host offers (ADR-0006 §4; the resource's `api` must be supported by it).
pub const HOST_API: ApiVersion = ApiVersion { major: 1, minor: 4 };
/// Contracts §5.10: client scripts 2 ms per frame (soft aggregate).
pub const FRAME_SOFT_BUDGET: Duration = Duration::from_millis(2);
/// Contracts §5.10: 8 ms per entry (hard). A frame's script phase longer than [`ESCALATE_FACTOR`] times this is an
/// unenforceable deadline (an entry stuck in a long builtin the interrupt cannot stop, T4code-24).
pub const ENTRY_HARD_DEADLINE: Duration = Duration::from_millis(8);
/// See [`ENTRY_HARD_DEADLINE`] [INVENTED].
pub const ESCALATE_FACTOR: u32 = 4;
/// Server events held while their resource is still loading [INVENTED].
pub const MAX_HELD_EVENTS: usize = 256;
/// How long a held event waits for its resource [INVENTED].
pub const HELD_EVENT_TTL: Duration = Duration::from_secs(10);
/// Outbound events queued for the session [INVENTED].
pub const MAX_OUTBOUND: usize = 256;
/// Per (resource, event) outbound rate and burst [INVENTED; the IDL's `rate`/`burst` replace it, TODO(M2-idl)].
pub const EMIT_RATE_PER_S: u32 = 20;
/// See [`EMIT_RATE_PER_S`].
pub const EMIT_BURST: u32 = 40;
/// Script log lines forwarded per poll [INVENTED].
pub const MAX_LOGS_PER_FRAME: usize = 64;
/// Log polls per second [INVENTED].
pub const LOG_POLLS_PER_S: u64 = 4;

/// Host configuration of client scripting.
pub struct ScriptsConfig {
    /// Ed25519 keys trusted to sign asset manifests (the world's operator build key, contracts §5.7).
    pub trusted_manifest_keys: Vec<[u8; 32]>,
    /// PEM trust anchors for the assets origin; `None` = the web PKI roots.
    pub tls_roots_pem: Option<Vec<u8>>,
    /// Local cache directory; `None` = no cache.
    pub cache_dir: Option<PathBuf>,
    /// The world (consent records are per world).
    pub world_id: WorldId,
    /// Display name of the world for prompts.
    pub world_name: String,
    /// Deterministic fuel per entry (ADR-0004 §j test mode); `None` = the real CPU watchdog.
    pub fuel: Option<u64>,
    /// Transport override (tests, embedded assets); `None` = HTTPS.
    pub fetch: Option<Box<dyn Fetch>>,
}

impl core::fmt::Debug for ScriptsConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScriptsConfig")
            .field("keys", &self.trusted_manifest_keys.len())
            .field("cache_dir", &self.cache_dir)
            .field("world_id", &self.world_id)
            .finish_non_exhaustive()
    }
}

/// Counters (`vn_core_script_stats`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScriptStats {
    /// Resources running.
    pub resources_running: u64,
    /// Resources that failed to fetch, verify or load.
    pub resources_failed: u64,
    /// Asset integrity refusals (signature, digest, size, path).
    pub integrity_failures: u64,
    /// Bytes downloaded.
    pub bytes_downloaded: u64,
    /// Objects served from the local cache.
    pub cache_hits: u64,
    /// Entries killed by the CPU deadline (sum over resources).
    pub entries_killed: u64,
    /// Resources suspended (3 kills in 60 s, memory, repeated faults).
    pub resources_suspended: u64,
    /// Resources unloaded for an unenforceable deadline.
    pub escalations: u64,
    /// Frames whose script phase exceeded the 2 ms soft budget.
    pub frames_over_budget: u64,
    /// Script time of the last frame (µs).
    pub last_frame_us: u64,
    /// Native calls that reached the adapter.
    pub native_calls: u64,
    /// Native calls refused.
    pub native_refused: u64,
    /// Calls of natives tagged [ASSUMED].
    pub native_assumed: u64,
    /// Natives the ceiling or the file dropped (adapter natives file).
    pub natives_dropped: u64,
    /// Consent prompts shown.
    pub consent_prompts: u64,
    /// Consent granted.
    pub consent_granted: u64,
    /// Consent refused (any reason).
    pub consent_refused: u64,
    /// Server events received.
    pub events_in: u64,
    /// Server events routed to a running resource.
    pub events_routed: u64,
    /// Server events that reached their resource but could not enter the VM (runtime gap).
    pub events_undeliverable: u64,
    /// Server events dropped (unknown resource, hold full or expired).
    pub events_dropped: u64,
    /// Events queued to the server.
    pub events_out: u64,
    /// Outbound events refused (rate, size, unknown resource).
    pub events_refused: u64,
}

/// Where a resource is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceStatus {
    /// Downloading and verifying.
    Fetching,
    /// Waiting for consent prompts.
    AwaitingConsent,
    /// Waiting for a dependency to start.
    AwaitingDependencies,
    /// Running.
    Running,
    /// Verified, but it has no client side.
    NoClientSide,
    /// Failed (fetch, verification, manifest, load).
    Failed(String),
}

#[derive(Debug)]
struct Prepared {
    has_client: bool,
    manifest: Manifest,
    bundle: Bundle,
    approval: Approval,
    consent_wanted: BTreeSet<Capability>,
    consent_granted: BTreeSet<Capability>,
}

#[derive(Debug)]
struct Res {
    digest: [u8; 32],
    approved: Vec<String>,
    status: ResourceStatus,
    prepared: Option<Prepared>,
    consent_caps: BTreeSet<Capability>,
    loaded: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct FrameTime {
    now_us: u64,
    tick: u64,
}

/// The executor's clock: the adapter's frame time (monotonic), the wall clock and the server tick.
#[derive(Debug)]
struct FrameClock {
    t: Cell<FrameTime>,
}

impl Clock for FrameClock {
    fn mono(&self) -> Duration {
        Duration::from_micros(self.t.get().now_us)
    }
    fn wall_ms(&self) -> u64 {
        wall_now().as_millis().try_into().unwrap_or(u64::MAX)
    }
    fn tick(&self) -> u64 {
        self.t.get().tick
    }
}

fn wall_now() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// Why scripting could not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptError(pub String);

impl core::fmt::Display for ScriptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A script log line for the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptLog {
    /// The resource (`None`: the host itself).
    pub resource: Option<ResourceId>,
    /// Level.
    pub level: LogLevel,
    /// Text.
    pub message: String,
}

/// The client script host (one per client core; single-threaded, the game thread).
pub struct ClientScripts {
    world: WorldId,
    fuel: Option<u64>,
    assets: AssetPipeline,
    origin: Option<String>,
    slot: Rc<AdapterSlot>,
    clock: Rc<FrameClock>,
    exec: Option<Executor>,
    natives: Option<Rc<AdapterNatives>>,
    natives_dropped: u64,
    profile: Profile,
    resources: BTreeMap<ResourceId, Res>,
    order: Vec<ResourceId>,
    consent: ConsentFlow,
    held: VecDeque<(Instant, ScriptEvent)>,
    outbound: VecDeque<ScriptEvent>,
    emit_rates: BTreeMap<(ResourceId, String), TokenBucket>,
    undeliverable_logged: BTreeSet<(ResourceId, String)>,
    log_tail: Option<(ResourceId, LogLevel, String)>,
    last_log_poll: Option<u64>,
    logs: VecDeque<ScriptLog>,
    indicator: u32,
    started_now: BTreeSet<ResourceId>,
    stats: ScriptStats,
}

impl core::fmt::Debug for ClientScripts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientScripts")
            .field("resources", &self.resources.len())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl ClientScripts {
    /// Start the host (the asset worker starts now; the executor at the first frame, when the adapter's natives file
    /// can be read).
    pub fn new(cfg: ScriptsConfig) -> Result<ClientScripts, ScriptError> {
        let (trusted, bad) = TrustedKeys::from_raw(&cfg.trusted_manifest_keys);
        if bad > 0 {
            return Err(ScriptError(format!("{bad} trusted manifest key(s) are not Ed25519 keys")));
        }
        let fetch: Box<dyn Fetch> = match cfg.fetch {
            Some(f) => f,
            None => Box::new(
                HttpsFetch::new(cfg.tls_roots_pem.as_deref()).map_err(|e| ScriptError(e.to_string()))?,
            ),
        };
        let cache = match &cfg.cache_dir {
            Some(d) => Some(
                AssetCache::open(d, DEFAULT_MAX_BYTES)
                    .map_err(|e| ScriptError(format!("asset cache: {}", e.0)))?,
            ),
            None => None,
        };
        let assets = AssetPipeline::spawn(AssetConfig {
            trusted,
            fetch,
            cache,
            limits: VerifyLimits::default(),
        })
        .map_err(|e| ScriptError(format!("asset worker: {e}")))?;
        Ok(ClientScripts {
            world: cfg.world_id,
            fuel: cfg.fuel,
            assets,
            origin: None,
            slot: Rc::new(AdapterSlot::default()),
            clock: Rc::new(FrameClock {
                t: Cell::new(FrameTime::default()),
            }),
            exec: None,
            natives: None,
            natives_dropped: 0,
            profile: Profile::Production,
            resources: BTreeMap::new(),
            order: Vec::new(),
            consent: ConsentFlow::new(cfg.world_id, &cfg.world_name),
            held: VecDeque::new(),
            outbound: VecDeque::new(),
            emit_rates: BTreeMap::new(),
            undeliverable_logged: BTreeSet::new(),
            log_tail: None,
            last_log_poll: None,
            logs: VecDeque::new(),
            indicator: 0,
            started_now: BTreeSet::new(),
            stats: ScriptStats::default(),
        })
    }

    /// The world's profile (from `Welcome`): dev worlds never grant consent-gated capabilities. Fixed once the
    /// executor exists (it is created at the first load); a later change is refused (`false`).
    pub fn set_profile(&mut self, dev: bool) -> bool {
        let p = if dev { Profile::Dev } else { Profile::Production };
        if self.exec.is_some() {
            return p == self.profile;
        }
        self.profile = p;
        true
    }

    /// Counters.
    pub fn stats(&self) -> ScriptStats {
        let mut s = self.stats;
        s.resources_running = self
            .resources
            .values()
            .filter(|r| r.status == ResourceStatus::Running)
            .count() as u64;
        if let Some(n) = &self.natives {
            s.native_calls = n.counters.calls.get();
            s.native_refused = n.counters.refused.get();
            s.native_assumed = n.counters.assumed.get();
        }
        s.natives_dropped = self.natives_dropped;
        s.consent_prompts = self.consent.counters.prompts;
        s.consent_granted = self.consent.counters.granted;
        s.consent_refused = self.consent.counters.refused;
        s
    }

    /// Status of a resource.
    pub fn status(&self, id: &ResourceId) -> Option<ResourceStatus> {
        self.resources.get(id).map(|r| r.status.clone())
    }

    /// Consent-gated capabilities bound to a running resource.
    pub fn consented(&self, id: &ResourceId) -> BTreeSet<Capability> {
        self.resources
            .get(id)
            .map(|r| r.consent_caps.clone())
            .unwrap_or_default()
    }

    /// The executor (tests and diagnostics), once the first frame created it.
    pub fn executor(&self) -> Option<&Executor> {
        self.exec.as_ref()
    }

    /// Take forwarded log lines (scripts and the host), oldest first.
    pub fn take_logs(&mut self) -> Vec<ScriptLog> {
        self.logs.drain(..).collect()
    }

    fn host_log(&mut self, level: LogLevel, resource: Option<&ResourceId>, message: String) {
        if self.logs.len() < 4096 {
            self.logs.push_back(ScriptLog {
                resource: resource.cloned(),
                level,
                message,
            });
        }
    }

    /// Apply a `ResourceList` from the server: fetch new or changed resources, stop the ones no longer listed.
    pub fn on_resource_list(&mut self, list: ResourceList) {
        self.origin = Some(list.origin.clone());
        let listed: BTreeSet<ResourceId> = list.resources.iter().map(|r| r.name.clone()).collect();
        for gone in self.order.clone().iter().filter(|r| !listed.contains(*r)).rev() {
            self.stop(gone);
        }
        self.order = list.resources.iter().map(|r| r.name.clone()).collect();
        for e in list.resources {
            let same = self
                .resources
                .get(&e.name)
                .is_some_and(|r| r.digest == e.manifest && r.approved == e.approved);
            if same {
                continue;
            }
            self.stop(&e.name);
            let job = FetchJob {
                resource: e.name.clone(),
                manifest: e.manifest,
                origin: list.origin.clone(),
            };
            let status = match self.assets.submit(job) {
                Ok(()) => ResourceStatus::Fetching,
                Err(_) => ResourceStatus::Failed("the download queue is full".into()),
            };
            if matches!(status, ResourceStatus::Failed(_)) {
                self.stats.resources_failed = self.stats.resources_failed.saturating_add(1);
            }
            self.resources.insert(
                e.name.clone(),
                Res {
                    digest: e.manifest,
                    approved: e.approved,
                    status,
                    prepared: None,
                    consent_caps: BTreeSet::new(),
                    loaded: false,
                },
            );
        }
    }

    fn stop(&mut self, id: &ResourceId) {
        if let Some(r) = self.resources.remove(id)
            && r.loaded
            && let Some(exec) = &self.exec
        {
            let _ = exec.unload(id);
        }
        self.consent.forget(id);
        self.order.retain(|o| o != id);
    }

    /// Load a resource whose files were already verified against `manifest` (the asset pipeline, or a host that ships
    /// verified assets). `approved` are the operator's client capability approvals.
    pub fn load_verified(
        &mut self,
        manifest: &VerifiedManifest,
        files: &BTreeMap<String, Vec<u8>>,
        approved: &[String],
    ) {
        let id = manifest.resource.clone();
        if !self.order.contains(&id) {
            self.order.push(id.clone());
        }
        let entry = self.resources.entry(id.clone()).or_insert_with(|| Res {
            digest: manifest.digest,
            approved: approved.to_vec(),
            status: ResourceStatus::Fetching,
            prepared: None,
            consent_caps: BTreeSet::new(),
            loaded: false,
        });
        entry.approved = approved.to_vec();
        match prepare(&id, files, approved) {
            Ok(p) => {
                let dev = self.profile == Profile::Dev;
                for c in &p.consent_wanted {
                    self.consent.request(&id, c, dev, wall_now());
                }
                entry.status = if p.consent_wanted.is_empty() {
                    ResourceStatus::AwaitingDependencies
                } else {
                    ResourceStatus::AwaitingConsent
                };
                entry.prepared = Some(p);
            }
            Err(e) => {
                entry.status = ResourceStatus::Failed(e.clone());
                self.stats.resources_failed = self.stats.resources_failed.saturating_add(1);
                self.host_log(LogLevel::Error, Some(&id), format!("refused: {e}"));
            }
        }
    }

    /// A server event arrived (EVENTS channel). Held while its resource is loading.
    pub fn on_server_event(&mut self, ev: ScriptEvent) {
        self.stats.events_in = self.stats.events_in.saturating_add(1);
        if !self.resources.contains_key(&ev.resource) {
            self.stats.events_dropped = self.stats.events_dropped.saturating_add(1);
            return;
        }
        if self.held.len() >= MAX_HELD_EVENTS {
            self.stats.events_dropped = self.stats.events_dropped.saturating_add(1);
            return;
        }
        self.held.push_back((Instant::now(), ev));
    }

    /// Queue a client → server event of a running resource (the seam the runtime's client net host calls;
    /// rate-limited per (resource, event) and capped at 16 KB, contracts §5.11).
    pub fn emit(&mut self, resource: &ResourceId, event: &str, payload: Value) -> Result<(), String> {
        let refuse = |s: &mut Self, why: String| {
            s.stats.events_refused = s.stats.events_refused.saturating_add(1);
            Err(why)
        };
        if self.status(resource) != Some(ResourceStatus::Running) {
            return refuse(self, format!("{resource} is not running"));
        }
        let ev = ScriptEvent {
            resource: resource.clone(),
            event: event.to_owned(),
            payload,
        };
        if let Err(e) = ev.seal_c2s() {
            return refuse(self, e.0);
        }
        let now = self.clock.mono();
        let bucket = self
            .emit_rates
            .entry((resource.clone(), event.to_owned()))
            .or_insert_with(|| TokenBucket::new(EMIT_RATE_PER_S, EMIT_BURST, now));
        if !bucket.try_take(1, now) {
            return refuse(self, format!("{resource}:{event} is rate limited"));
        }
        if self.outbound.len() >= MAX_OUTBOUND {
            return refuse(self, "the outbound queue is full".into());
        }
        self.stats.events_out = self.stats.events_out.saturating_add(1);
        self.outbound.push_back(ev);
        Ok(())
    }

    /// Take queued client → server events (the session sends them on EVENTS).
    pub fn take_outbound(&mut self) -> Vec<ScriptEvent> {
        self.outbound.drain(..).collect()
    }

    /// One frame at the safe point: assets, consent, loads, server events, scheduler and budgets.
    /// `now_us` is the adapter's frame time, `server_tick` the newest server tick.
    pub fn frame(&mut self, adapter: &mut dyn GameAdapter, now_us: u64, server_tick: u64) {
        self.clock.t.set(FrameTime {
            now_us,
            tick: server_tick,
        });
        let slot = self.slot.clone();
        slot.enter(adapter, || self.frame_at_safe_point(now_us));
    }

    fn ensure_executor(&mut self) {
        if self.exec.is_some() {
            return;
        }
        let catalog = match self.slot.with(|a| a.natives_file()) {
            Ok(text) => match parse_natives_file(&text) {
                Ok(c) => c,
                Err(e) => {
                    self.host_log(LogLevel::Warn, None, format!("adapter natives file refused: {e}"));
                    NativeCatalog::default()
                }
            },
            Err(_) => NativeCatalog::default(),
        };
        self.natives_dropped = catalog.dropped as u64;
        let natives = Rc::new(AdapterNatives::new(self.slot.clone(), &catalog));
        let decls: Vec<NativeDecl> = catalog.decls.clone();
        let never = NativeTable::filter(&decls, &vn_runtime_core::capability::EffectiveCaps::none(Side::Client))
            .dropped_never();
        self.natives_dropped = self.natives_dropped.saturating_add(never as u64);
        let cfg = ExecutorConfig {
            side: Side::Client,
            node: NodeId::new(0),
            profile: self.profile,
            host_api: HOST_API,
            operator: PublisherId(format!("world:{:016x}", self.world.get())),
            call_id_seed: self.world.get(),
            fuel: self.fuel,
            natives: decls,
        };
        let hosts = Hosts {
            natives: Some(natives.clone()),
            ..Hosts::default()
        };
        self.exec = Some(Executor::new(
            cfg,
            Box::new(LuauFactory::new()),
            hosts,
            self.clock.clone(),
            Rc::new(NoEntities),
        ));
        self.natives = Some(natives);
    }

    fn cpu_by_resource(&self) -> BTreeMap<ResourceId, Duration> {
        self.exec
            .as_ref()
            .map(|e| {
                e.monitor()
                    .into_iter()
                    .map(|r| (r.resource, r.counters.cpu))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn frame_at_safe_point(&mut self, now_us: u64) {
        let started = Instant::now();
        self.started_now.clear();
        let cpu_before = self.cpu_by_resource();
        // Downloads that finished.
        for out in self.assets.poll(16) {
            match out {
                FetchOutcome::Ready {
                    job,
                    manifest,
                    files,
                    downloaded,
                    cache_hits,
                } => {
                    self.stats.bytes_downloaded = self.stats.bytes_downloaded.saturating_add(downloaded);
                    self.stats.cache_hits = self.stats.cache_hits.saturating_add(cache_hits);
                    let current = self
                        .resources
                        .get(&job.resource)
                        .is_some_and(|r| r.digest == job.manifest && r.status == ResourceStatus::Fetching);
                    if current {
                        let approved = self.resources.get(&job.resource).map(|r| r.approved.clone()).unwrap_or_default();
                        self.load_verified(&manifest, &files, &approved);
                    }
                }
                FetchOutcome::Failed { job, error, integrity } => {
                    if integrity {
                        self.stats.integrity_failures = self.stats.integrity_failures.saturating_add(1);
                    }
                    if let Some(r) = self.resources.get_mut(&job.resource)
                        && r.digest == job.manifest
                    {
                        r.status = ResourceStatus::Failed(error.clone());
                        self.stats.resources_failed = self.stats.resources_failed.saturating_add(1);
                    }
                    self.host_log(LogLevel::Error, Some(&job.resource), format!("assets: {error}"));
                }
            }
        }
        // Consent decisions.
        let decisions = self.consent.step(&self.slot, now_us, wall_now());
        for d in decisions {
            self.apply_decision(d);
        }
        self.start_ready();
        self.deliver_held();
        if let Some(exec) = &self.exec {
            exec.begin_tick();
            exec.pump();
        }
        let elapsed = started.elapsed();
        self.stats.last_frame_us = elapsed.as_micros().try_into().unwrap_or(u64::MAX);
        if elapsed > FRAME_SOFT_BUDGET {
            self.stats.frames_over_budget = self.stats.frames_over_budget.saturating_add(1);
        }
        self.watch_budgets(&cpu_before);
        self.update_indicator();
        let started_any = !self.started_now.is_empty();
        self.forward_logs(now_us, started_any);
    }

    fn apply_decision(&mut self, d: Decision) {
        let Some(r) = self.resources.get_mut(&d.resource) else {
            return;
        };
        let Some(p) = r.prepared.as_mut() else {
            return;
        };
        match d.result {
            Ok(()) => {
                p.consent_granted.insert(d.cap.clone());
            }
            Err(why) => {
                let msg = format!("{} not granted: {}", d.cap, why.as_str());
                self.host_log(LogLevel::Warn, Some(&d.resource), msg);
            }
        }
        if !self.consent.pending_for(&d.resource)
            && let Some(r) = self.resources.get_mut(&d.resource)
            && r.status == ResourceStatus::AwaitingConsent
        {
            r.status = ResourceStatus::AwaitingDependencies;
        }
    }

    fn start_ready(&mut self) {
        let ready = self
            .order
            .iter()
            .any(|id| self.resources.get(id).is_some_and(|r| r.status == ResourceStatus::AwaitingDependencies));
        if !ready {
            return;
        }
        self.ensure_executor();
        let Some(exec) = &self.exec else { return };
        for id in self.order.clone() {
            let deps_loaded = match self.resources.get(&id) {
                Some(r) if r.status == ResourceStatus::AwaitingDependencies => r
                    .prepared
                    .as_ref()
                    .is_some_and(|p| {
                        p.manifest
                            .dependencies
                            .keys()
                            .all(|d| self.resources.get(d).is_some_and(|dr| dr.loaded))
                    }),
                _ => continue,
            };
            if !deps_loaded {
                continue;
            }
            let Some(r) = self.resources.get_mut(&id) else { continue };
            let Some(mut p) = r.prepared.take() else { continue };
            // Consent-gated capabilities the player did not grant are removed from the request: their API never
            // resolves (contracts §5.12).
            let denied: Vec<Capability> = p.consent_wanted.difference(&p.consent_granted).cloned().collect();
            for c in &denied {
                p.manifest.request.capabilities.remove(c);
                p.approval.capabilities.remove(c);
            }
            let has_client = p.has_client;
            let req = LoadRequest {
                manifest: p.manifest,
                bundle: p.bundle,
                approval: p.approval,
                provenance: None,
                config: BTreeMap::new(),
                events: Vec::new(),
            };
            match exec.load(req) {
                Ok(()) => {
                    r.loaded = true;
                    r.status = if has_client {
                        ResourceStatus::Running
                    } else {
                        ResourceStatus::NoClientSide
                    };
                    r.consent_caps = p.consent_granted;
                    self.started_now.insert(id.clone());
                }
                Err(e) => {
                    r.status = ResourceStatus::Failed(e.to_string());
                    self.stats.resources_failed = self.stats.resources_failed.saturating_add(1);
                    let msg = format!("load refused: {e}");
                    if self.logs.len() < 4096 {
                        self.logs.push_back(ScriptLog {
                            resource: Some(id.clone()),
                            level: LogLevel::Error,
                            message: msg,
                        });
                    }
                }
            }
        }
    }

    fn deliver_held(&mut self) {
        let now = Instant::now();
        let mut keep = VecDeque::new();
        while let Some((at, ev)) = self.held.pop_front() {
            match self.resources.get(&ev.resource).map(|r| r.status.clone()) {
                Some(ResourceStatus::Running) => {
                    self.stats.events_routed = self.stats.events_routed.saturating_add(1);
                    self.dispatch(ev);
                }
                Some(
                    ResourceStatus::Fetching
                    | ResourceStatus::AwaitingConsent
                    | ResourceStatus::AwaitingDependencies,
                ) if now.duration_since(at) < HELD_EVENT_TTL => keep.push_back((at, ev)),
                _ => self.stats.events_dropped = self.stats.events_dropped.saturating_add(1),
            }
        }
        self.held = keep;
    }

    /// Hand one routed server event to the resource's client VM.
    ///
    /// TODO(runtime, NEEDS runtime-architect): `vn-runtime-core` has no host entry that runs a server → client event
    /// in a client VM (its `deliver_client_event` takes client → server events only, and `vn-runtime-luau` binds
    /// `net.on` on server sides only). Until it does, the event is counted as undeliverable and logged once per
    /// (resource, event).
    fn dispatch(&mut self, ev: ScriptEvent) {
        let _payload_bytes = encode_value(&ev.payload, usize::MAX).map(|b| b.len());
        self.stats.events_undeliverable = self.stats.events_undeliverable.saturating_add(1);
        if self.undeliverable_logged.insert((ev.resource.clone(), ev.event.clone())) {
            let msg = format!(
                "server event {:?} reached {} but client scripts cannot receive net events yet (the runtime binds net.on on server sides only)",
                ev.event, ev.resource
            );
            self.host_log(LogLevel::Warn, Some(&ev.resource), msg);
        }
    }

    fn watch_budgets(&mut self, cpu_before: &BTreeMap<ResourceId, Duration>) {
        let Some(exec) = &self.exec else { return };
        let rows = exec.monitor();
        let (mut kills, mut suspended) = (0u64, 0u64);
        let mut worst: Option<(Duration, ResourceId)> = None;
        for row in &rows {
            kills = kills.saturating_add(row.counters.kills);
            if row.counters.suspended {
                suspended = suspended.saturating_add(1);
            }
            let before = cpu_before.get(&row.resource).copied().unwrap_or_default();
            let used = row.counters.cpu.saturating_sub(before);
            // A resource that started this frame ran its module top level under the lifecycle deadline.
            let deadline = if self.started_now.contains(&row.resource) {
                vn_runtime_core::executor::LIFECYCLE_DEADLINE
            } else {
                ENTRY_HARD_DEADLINE
            };
            if used > deadline.saturating_mul(ESCALATE_FACTOR)
                && worst.as_ref().is_none_or(|(d, _)| used > *d)
            {
                worst = Some((used, row.resource.clone()));
            }
        }
        self.stats.entries_killed = kills;
        self.stats.resources_suspended = suspended;
        // An unenforceable deadline (contracts §5.10): a resource used far more than its hard deadline in one frame,
        // so an entry ran where the interrupt cannot stop it (a long builtin, T4code-24). Escalate: stop it.
        if let Some((used, id)) = worst {
            let _ = exec.unload(&id);
            if let Some(r) = self.resources.get_mut(&id) {
                r.loaded = false;
                r.status = ResourceStatus::Failed(format!(
                    "stopped: {} ms of script time in one frame (unenforceable deadline)",
                    used.as_millis()
                ));
            }
            self.stats.escalations = self.stats.escalations.saturating_add(1);
            let msg = format!(
                "stopped after an unenforceable deadline ({} ms in one frame)",
                used.as_millis()
            );
            self.host_log(LogLevel::Error, Some(&id), msg);
        }
    }

    fn update_indicator(&mut self) {
        let mask = self
            .resources
            .values()
            .filter(|r| r.status == ResourceStatus::Running)
            .flat_map(|r| r.consent_caps.iter())
            .filter_map(kind_of)
            .fold(0u32, |m, k| m | k.bit());
        if mask != self.indicator
            && self.slot.with(|a| a.consent_indicator(mask)).is_ok()
        {
            self.indicator = mask;
        }
    }

    /// Forward new executor log lines to the host, at most [`LOG_POLLS_PER_S`] times a second (and on frames that
    /// started a resource). The executor exposes only a copy of its bounded ring (TODO(runtime): a draining log
    /// API), so new lines are found after the last forwarded one; identical repeated lines may be merged.
    fn forward_logs(&mut self, now_us: u64, force: bool) {
        let due = force
            || self
                .last_log_poll
                .is_none_or(|t| now_us.saturating_sub(t) >= 1_000_000 / LOG_POLLS_PER_S);
        if !due {
            return;
        }
        self.last_log_poll = Some(now_us);
        let Some(exec) = &self.exec else { return };
        let all = exec.logs();
        let start = match &self.log_tail {
            None => 0,
            Some(tail) => all
                .iter()
                .rposition(|l| l == tail)
                .map_or(0, |i| i.saturating_add(1)),
        };
        let new = all.get(start..).unwrap_or(&[]);
        let skip = new.len().saturating_sub(MAX_LOGS_PER_FRAME);
        for (r, level, message) in new.iter().skip(skip) {
            if self.logs.len() < 4096 {
                self.logs.push_back(ScriptLog {
                    resource: Some(r.clone()),
                    level: *level,
                    message: message.clone(),
                });
            }
        }
        if let Some(last) = all.last() {
            self.log_tail = Some(last.clone());
        }
    }
}

/// Turn verified files into a load request: the resource manifest (its request reduced to client-scope
/// capabilities), a sources-only bundle, the operator's client approvals, and the consent-gated capabilities to ask
/// for.
fn prepare(
    id: &ResourceId,
    files: &BTreeMap<String, Vec<u8>>,
    approved: &[String],
) -> Result<Prepared, String> {
    let text = files
        .get(RESOURCE_MANIFEST)
        .ok_or_else(|| format!("no {RESOURCE_MANIFEST} in the resource's files"))?;
    let text = core::str::from_utf8(text).map_err(|_| format!("{RESOURCE_MANIFEST} is not UTF-8"))?;
    let mut manifest = Manifest::parse(text).map_err(|e| format!("{RESOURCE_MANIFEST}: {e}"))?;
    if &manifest.name != id {
        return Err(format!(
            "{RESOURCE_MANIFEST} names {}, the server listed {id}",
            manifest.name
        ));
    }
    // The client ceiling (contracts §5.12): server-scope capabilities (`http`, `kv`, `script.eval`, `plugin:*`, ...)
    // belong to the resource's server sides and never bind here; drop them from the client's view of the request
    // so the operator's server approvals are not needed (and cannot be smuggled in) on the client.
    manifest
        .request
        .capabilities
        .retain(|c| c.allowed_on(Side::Client));
    manifest.request.http_destinations.clear();
    manifest.request.eval_grants.clear();
    // Sources only: Luau modules (vn-tsc output included). TypeScript sources, UI files and anything else stay out
    // of the VM; the runtime refuses bytecode and compiles in memory (ADR-0004 §h).
    let sources = files
        .iter()
        .filter(|(p, _)| p.ends_with(".luau") || p.ends_with(".lua"))
        .map(|(p, b)| {
            core::str::from_utf8(b)
                .map(|s| (p.as_str(), s))
                .map_err(|_| format!("{p} is not UTF-8 source"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let bundle = Bundle::new(sources).map_err(|e| format!("bundle: {e}"))?;
    let mut approval = Approval::default();
    for a in approved {
        match Capability::parse(a) {
            // Only client-scope capabilities can be approved for the client side.
            Ok(c) if c.allowed_on(Side::Client) => {
                approval.capabilities.insert(c);
            }
            _ => {}
        }
    }
    let consent_wanted: BTreeSet<Capability> = manifest
        .request
        .capabilities
        .iter()
        .filter(|c| c.is_consent_gated() && approval.capabilities.contains(*c))
        .cloned()
        .collect();
    Ok(Prepared {
        has_client: manifest.client.is_some(),
        manifest,
        bundle,
        approval,
        consent_wanted,
        consent_granted: BTreeSet::new(),
    })
}
