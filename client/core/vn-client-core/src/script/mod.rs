// SPDX-License-Identifier: MIT OR Apache-2.0
//! The client script host: one client executor (`vn-runtime-core`, `Side::Client`) with Luau VMs
//! (`vn-runtime-luau`), run at the adapter's safe point (contracts §5.1 `client`, ADR-0004 §h, §k).
//!
//! | Concern | Where |
//! |---|---|
//! | The session: [`ClientScripts::pump`] runs after `ClientCore::pump` in the same frame callback; scripts live exactly as long as the session (`IN_SESSION`), the world's profile comes from `Welcome` | [`ClientScripts::pump`] |
//! | Resources: the server's `ResourceList` → HTTPS download, signed manifest, per-file hashes, cache; production worlds only from public addresses (contracts §5.12 address rule), dev worlds also from private ones, but only on a host that set its explicit dev flag (W3secu-2: never on the server's word) | [`crate::assets`]; [`ClientScripts::private_origins_allowed`] |
//! | Bundles: sources only (Luau, and TypeScript compiled to Luau by `vn-tsc`: a `.ts` entry runs its `.luau` output); never bytecode, never `eval` | the runtime's ingestion; [`ClientScripts::load_verified`] |
//! | Budgets (contracts §5.10): 2 ms per frame soft aggregate, 8 ms per entry hard, 0.1/0.25/1 ms and 8/32/96 MB per class, 3 kills in 60 s suspend; plus an escalation for an entry the interrupt cannot stop | the runtime's ledger; [`ClientScripts::frame`] |
//! | Client ceiling and native safety classes (contracts §5.12, ADR-0006 §7): server-scope capabilities never bind; never-tier natives never resolve; grantable ones need the operator's approval; consent-gated ones need the player, at most [`consent::MAX_PROMPTS_PER_SESSION`] prompts a session | the runtime's `EffectiveCaps` / `NativeTable`; [`natives`], [`consent`] |
//! | Natives over the adapter ABI (ADR-0005 §9 placeholder, D1) | [`natives::AdapterNatives`] |
//! | Net events to and from the server | [`crate::scriptwire`]; [`ClientScripts::on_server_event`], the `vn:net/client` host, [`ClientScripts::emit`] |
//!
//! **Net events:** server events arrive on EVENTS, wait while their resource loads, are routed to it and handed to
//! the runtime ([`vn_runtime_core::executor::Executor::deliver_server_event`]), which checks the resource's declared
//! `*->client` schema and runs its `net.on` handlers; a client VM's `net.emit` passes the runtime's guard (declared
//! `client->*` schema, payload, rate) and this host's `vn:net/client` host, which queues it for EVENTS (≤ 16 KB).
//! The declared schemas ship with the resource's signed assets (`events.json`, written by `vn build` from its WIT
//! schema; `vn_runtime_core::declared`); a host may add more with [`ClientScripts::declare_events`]. Without them a
//! resource neither receives nor sends net events.
//!
//! **World view:** `vn:entities/view` and `vn:state/client-view` are answered from the session: the local player
//! (`[INVENTED]`: the SessionId, which is the PlayerId dev worlds assign) and its avatar's wire id, the mirrored
//! entities; script components and replicated state records are not mirrored to clients yet (they read as absent).
//! Client commands (`vn:runtime/commands`) run through [`ClientScripts::run_command`].

pub mod consent;
pub mod natives;

use core::cell::{Cell, RefCell};
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Instant;

use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::capability::{Approval, Capability};
use vn_runtime_core::ceiling::{NativeDecl, NativeTable};
use vn_runtime_core::executor::{Escalation, Executor, ExecutorConfig, LoadRequest, LogLevel};
use vn_runtime_core::host::{CallerContext, Clock, Hosts, NoEntities};
use vn_runtime_core::idem::TokenBucket;
use vn_runtime_core::idl::{ApiHosts, Val, val_to_value};
use vn_runtime_core::manifest::{ApiVersion, Manifest};
use vn_runtime_core::provenance::PublisherId;
use vn_runtime_core::schema::EventSchema;
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_core::value::Value;
use vn_runtime_core::vn_api;
use vn_runtime_luau::LuauFactory;
use vn_types::{NodeId, ResourceId, WorldId};

use crate::adapter::GameAdapter;
use crate::assets::cache::{AssetCache, DEFAULT_MAX_BYTES};
use crate::assets::verify::{TrustedKeys, VerifiedManifest, VerifyLimits};
use crate::assets::{
    AssetConfig, AssetPipeline, Fetch, FetchJob, FetchOutcome, HttpsFetch, PrivateOrigins,
    private_origin_allowed,
};
use crate::scriptwire::{ResourceList, ScriptEvent};
use crate::session::{ClientCore, ConnState, PumpInput, PumpOutput};

use self::consent::{ConsentFlow, Decision, kind_of};
use self::natives::{AdapterNatives, AdapterSlot, NativeCatalog, parse_natives_file};

/// The resource manifest file inside a resource's assets.
pub const RESOURCE_MANIFEST: &str = "vn-resource.toml";
/// The script API this client host offers (ADR-0006 §4; the resource's `api` must be supported by it): the generated
/// SDK's train, the same as the server's executors (the wave-2 value 1.4 refused every resource built against
/// `sdk/api`, which declares `api = "0.2"`).
pub const HOST_API: ApiVersion = vn_runtime_core::HOST_API;
/// Contracts §5.10: client scripts 2 ms per frame (soft aggregate).
pub const FRAME_SOFT_BUDGET: Duration = Duration::from_millis(2);
/// Contracts §5.10: 8 ms per entry (hard). An entry that runs past `vn_runtime_core::executor::UNENFORCEABLE_FACTOR`
/// times its deadline (a long builtin the interrupt cannot stop, T4code-24) is an unenforceable deadline: the runtime
/// restarts the VM and reports an `Escalation`, and this host then stops the resource (contracts §5.10).
pub const ENTRY_HARD_DEADLINE: Duration = Duration::from_millis(8);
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
    /// PEM trust anchors for the assets origin; `None` = the web PKI roots. They decide which certificates are
    /// trusted, never which addresses may be dialled.
    pub tls_roots_pem: Option<Vec<u8>>,
    /// The host's explicit dev flag (W3secu-2; `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS` in the C ABI): a world
    /// whose `Welcome` announces the dev profile may serve its assets from a loopback, private or link-local origin.
    /// Set it only in development hosts pointed at a dev world (`vn-mock-client --dev-server` / `--server`), never
    /// from anything a server sends. `false` keeps every asset download on public addresses, whatever the server
    /// claims and whatever `tls_roots_pem` pins.
    pub allow_private_dev_origins: bool,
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
            .field("pinned_roots", &self.tls_roots_pem.is_some())
            .field("allow_private_dev_origins", &self.allow_private_dev_origins)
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
    /// Server events handed to the resource's client VM (`vn:net/client-dispatch#on-event`).
    pub events_delivered: u64,
    /// Server events routed to their resource that the runtime refused (no declared `*->client` schema of that
    /// name, an invalid payload, a resource without a client VM).
    pub events_undeliverable: u64,
    /// Server events dropped (unknown resource, hold full or expired).
    pub events_dropped: u64,
    /// Events queued to the server.
    pub events_out: u64,
    /// Outbound events refused (rate, size, unknown resource).
    pub events_refused: u64,
    /// Queued outbound events the session could not send (it ended, or its channel refused them).
    pub events_send_failed: u64,
    /// Sessions whose scripts were torn down when the session ended.
    pub sessions_ended: u64,
    /// Client commands delivered ([`ClientScripts::run_command`]).
    pub commands_run: u64,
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
    /// The events the resource's assets declare (`events.json`).
    events: Vec<EventSchema>,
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

/// Client → server emits of client VMs waiting for the session.
#[derive(Debug, Default)]
struct VmOutbox {
    queue: VecDeque<ScriptEvent>,
    refused: u64,
}

/// The client executor's `vn:net/client` host: `net.emit` of a client VM, after the runtime's guard checked the
/// resource's declared `client->*` schema, the payload and the rate. Queued here (≤ [`MAX_OUTBOUND`], ≤ 16 KB on the
/// wire, contracts §5.11) and sent by [`ClientScripts::pump`] on EVENTS.
struct ClientNet {
    outbox: Rc<RefCell<VmOutbox>>,
}

impl vn_api::net::client::Host<CallerContext> for ClientNet {
    fn emit(&self, ctx: &CallerContext, schema: vn_api::types::core::SchemaId, payload: Val) {
        let ev = ScriptEvent {
            resource: ctx.resource().clone(),
            event: schema,
            payload: val_to_value(&payload),
        };
        let Ok(mut o) = self.outbox.try_borrow_mut() else {
            return;
        };
        if ev.seal_c2s().is_err() || o.queue.len() >= MAX_OUTBOUND {
            o.refused = o.refused.saturating_add(1);
            return;
        }
        o.queue.push_back(ev);
    }
}

/// What client VMs see of the world (`vn:entities/view`, `vn:state/client-view`), refreshed from the session
/// before every scripted frame.
#[derive(Debug, Default)]
struct WorldView {
    player: u64,
    ped: Option<u64>,
    entities: BTreeSet<u64>,
}

struct ClientView {
    world: Rc<RefCell<WorldView>>,
}

impl vn_api::entities::view::Host<CallerContext> for ClientView {
    fn exists(&self, _ctx: &CallerContext, e: vn_api::types::core::EntityId) -> bool {
        self.world
            .try_borrow()
            .is_ok_and(|w| w.entities.contains(&e.0))
    }
    fn position(
        &self,
        _ctx: &CallerContext,
        _e: vn_api::types::core::EntityId,
    ) -> Option<vn_api::types::core::Vec3> {
        // TODO(M2): positions from the interpolation buffer (the adapter owns rendered positions).
        None
    }
    fn component(
        &self,
        _ctx: &CallerContext,
        _e: vn_api::types::core::EntityId,
        _schema: vn_api::types::core::SchemaId,
    ) -> Option<Val> {
        // TODO(M2): script components are not replicated to clients yet.
        None
    }
    fn local_player(&self, _ctx: &CallerContext) -> vn_api::types::core::PlayerId {
        vn_api::types::core::PlayerId(self.world.try_borrow().map_or(0, |w| w.player))
    }
    fn local_ped(&self, _ctx: &CallerContext) -> Option<vn_api::types::core::EntityId> {
        self.world
            .try_borrow()
            .ok()
            .and_then(|w| w.ped)
            .map(vn_api::types::core::EntityId)
    }
}

impl vn_api::state::client_view::Host<CallerContext> for ClientView {
    fn get(
        &self,
        _ctx: &CallerContext,
        _schema: vn_api::types::core::SchemaId,
        _key: String,
    ) -> Option<Val> {
        // TODO(M2): replicated state records are not mirrored to clients yet.
        None
    }
}

/// Why scripting could not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptError {
    /// The configuration is invalid (keys, trust anchors).
    Config(String),
    /// The cache directory or the asset worker could not be set up.
    Io(String),
}

impl ScriptError {
    /// A configuration error (the host passed something invalid).
    pub fn is_config(&self) -> bool {
        matches!(self, ScriptError::Config(_))
    }
}

impl core::fmt::Display for ScriptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ScriptError::Config(m) | ScriptError::Io(m) => f.write_str(m),
        }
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
    /// The host's explicit dev flag ([`ScriptsConfig::allow_private_dev_origins`]).
    host_dev_origins: bool,
    /// The game server's address as this client sees it, fixed at the start of the session (W3secu-2).
    game_server: Option<IpAddr>,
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
    in_session: bool,
    /// Counters of executors (and their natives hosts) already dropped: (kills, native calls, refused, assumed).
    folded: (u64, u64, u64, u64),
    /// Client → server emits of client VMs (the `vn:net/client` host).
    vm_outbox: Rc<RefCell<VmOutbox>>,
    world_view: Rc<RefCell<WorldView>>,
    commands: VecDeque<(String, Vec<String>)>,
    /// Escalations the runtime reported (its escalation hook), handled after the frame.
    escalated: Rc<RefCell<Vec<Escalation>>>,
    /// Event schemas the host declared per resource (TODO(M2-idl): compiled schemas shipped with the resource).
    event_schemas: BTreeMap<ResourceId, Vec<EventSchema>>,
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
            return Err(ScriptError::Config(format!(
                "{bad} trusted manifest key(s) are not Ed25519 keys"
            )));
        }
        if trusted.is_empty() {
            return Err(ScriptError::Config("no trusted manifest keys".into()));
        }
        // W3secu-2: the transport dials private origins only on the host's explicit flag, never because roots are
        // pinned or a server says `dev`.
        let fetch: Box<dyn Fetch> = match cfg.fetch {
            Some(f) => f,
            None => Box::new(
                HttpsFetch::new(cfg.tls_roots_pem.as_deref())
                    .map_err(|e| ScriptError::Config(e.to_string()))?
                    .with_private_origins(if cfg.allow_private_dev_origins {
                        PrivateOrigins::DevJobs
                    } else {
                        PrivateOrigins::Never
                    }),
            ),
        };
        let cache = match &cfg.cache_dir {
            Some(d) => Some(
                AssetCache::open(d, DEFAULT_MAX_BYTES)
                    .map_err(|e| ScriptError::Io(format!("asset cache: {}", e.0)))?,
            ),
            None => None,
        };
        let assets = AssetPipeline::spawn(AssetConfig {
            trusted,
            fetch,
            cache,
            limits: VerifyLimits::default(),
        })
        .map_err(|e| ScriptError::Io(format!("asset worker: {e}")))?;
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
            host_dev_origins: cfg.allow_private_dev_origins,
            game_server: None,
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
            in_session: false,
            folded: (0, 0, 0, 0),
            vm_outbox: Rc::new(RefCell::new(VmOutbox::default())),
            world_view: Rc::new(RefCell::new(WorldView::default())),
            commands: VecDeque::new(),
            escalated: Rc::new(RefCell::new(Vec::new())),
            event_schemas: BTreeMap::new(),
            stats: ScriptStats::default(),
        })
    }

    fn fold_executor_counters(&mut self) {
        let s = self.stats();
        self.folded = (
            s.entries_killed,
            s.native_calls,
            s.native_refused,
            s.native_assumed,
        );
        self.stats.resources_suspended = 0;
    }

    /// One frame of client scripting, called right after [`ClientCore::pump`] inside the same frame callback (the
    /// adapter's safe point, ADR-0005 §5) with that pump's input and output.
    ///
    /// - When the session reaches `IN_SESSION`, the world's profile comes from `Welcome` (dev worlds never grant
    ///   consent-gated capabilities).
    /// - The resource list and the server script events the core received go to this host; the host's frame runs
    ///   when the world is ready (world calls fail during loading); queued client → server events go back to the
    ///   core on EVENTS.
    /// - When the session ends (disconnect, kick, fault), every resource stops, the executor and its VMs are dropped
    ///   and pending events are discarded: a world's scripts never outlive its session. The next session starts
    ///   from its own resource list (verified files come from the cache).
    pub fn pump(
        &mut self,
        core: &mut ClientCore,
        adapter: &mut dyn GameAdapter,
        input: &PumpInput,
        out: &PumpOutput,
    ) {
        let in_session = core.state() == ConnState::InSession;
        self.clock.t.set(FrameTime {
            now_us: input.time_us,
            tick: u64::from(out.server_tick),
        });
        let slot = self.slot.clone();
        slot.enter(adapter, || {
            if !in_session {
                if self.in_session {
                    self.end_session();
                }
                return;
            }
            if !self.in_session {
                self.in_session = true;
                let dev = core.profile() == Some(vn_proto::control::Profile::Dev);
                self.set_profile(dev);
                // The address this client talks to, never an address the server reports (W3secu-2).
                self.game_server = core.server_addr().map(|a| a.ip());
            }
            if let Ok(mut w) = self.world_view.try_borrow_mut() {
                w.player = core.session();
                w.entities.clear();
                w.ped = None;
                for e in core.entities() {
                    let id = e.id.get();
                    if e.own_avatar {
                        w.ped = Some(id);
                    }
                    if w.entities.len() < 1 << 16 {
                        w.entities.insert(id);
                    }
                }
            }
            if let Some(list) = core.take_resource_list() {
                self.on_resource_list(list);
            }
            for ev in core.take_script_events() {
                self.on_server_event(ev);
            }
            if input.world_ready {
                self.frame_at_safe_point(input.time_us);
            }
        });
        for ev in self.take_outbound() {
            if core.send_script_event(&ev).is_err() {
                self.stats.events_send_failed = self.stats.events_send_failed.saturating_add(1);
            }
        }
    }

    /// Stop every resource and drop the executor (the session ended). Runs at the safe point when called from
    /// [`ClientScripts::pump`], so `resource.stop` handlers may still use natives.
    fn end_session(&mut self) {
        self.in_session = false;
        self.stats.sessions_ended = self.stats.sessions_ended.saturating_add(1);
        for id in self.order.clone().iter().rev() {
            self.stop(id);
        }
        self.resources.clear();
        self.order.clear();
        let dropped = self.held.len().saturating_add(self.outbound.len());
        self.stats.events_dropped = self
            .stats
            .events_dropped
            .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
        self.held.clear();
        self.outbound.clear();
        self.emit_rates.clear();
        self.undeliverable_logged.clear();
        self.log_tail = None;
        self.last_log_poll = None;
        self.started_now.clear();
        // Keep the executor's counters in the stats before it goes.
        self.fold_executor_counters();
        self.exec = None;
        self.natives = None;
        self.profile = Profile::Production;
        self.game_server = None;
        self.consent.new_session();
        if self.indicator != 0 {
            let _ = self.slot.with(|a| a.consent_indicator(0));
            self.indicator = 0;
        }
    }

    /// The world's profile (from `Welcome`): dev worlds never grant consent-gated capabilities. Fixed once the
    /// executor exists (it is created at the first load); a later change is refused (`false`).
    pub fn set_profile(&mut self, dev: bool) -> bool {
        let p = if dev {
            Profile::Dev
        } else {
            Profile::Production
        };
        if self.exec.is_some() {
            return p == self.profile;
        }
        self.profile = p;
        true
    }

    /// Whether this session's asset downloads ask for private origins (W3secu-2, contracts §5.12 address rule):
    /// [`crate::assets::private_origin_allowed`] of the world's profile (the server's word), the host's dev flag and
    /// the game server's address as this client sees it. Production worlds never do; a dev claim alone never does.
    /// The HTTPS transport honours the request only under the host flag ([`PrivateOrigins`]).
    pub fn private_origins_allowed(&self) -> bool {
        private_origin_allowed(
            self.profile == Profile::Dev,
            self.host_dev_origins,
            self.game_server,
        )
    }

    /// Queues a client command (`/say hello` → `run_command("say", ["hello"])`) for the next scripted frame: the
    /// registered handler of every running resource that registered `name` gets `{player = nil, args}` (a local
    /// command has no acting server player). At most 64 queued [INVENTED]; false if full or `name` is not a command
    /// name (`[a-z0-9_-]{1,32}`).
    pub fn run_command(&mut self, name: &str, args: Vec<String>) -> bool {
        let ok = !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
            && args.len() <= 16
            && args.iter().all(|a| a.len() <= 256);
        if !ok || self.commands.len() >= 64 {
            return false;
        }
        self.commands.push_back((name.to_owned(), args));
        true
    }

    fn run_commands(&mut self) {
        let Some(exec) = &self.exec else {
            return;
        };
        use vn_api::runtime::commands_dispatch::{Dispatch as _, Invocation};
        while let Some((name, args)) = self.commands.pop_front() {
            exec.deliver()
                .matching("name", Val::str(&name))
                .on_command(Invocation { player: None, args });
            self.stats.commands_run = self.stats.commands_run.saturating_add(1);
        }
    }

    /// Declare the typed net events of `resource` (its `sim->client` / `service->client` schemas, whose events reach
    /// its client VM, and its `client->*` schemas, which its client VM may emit). Applies when the resource next
    /// loads. TODO(M2-idl): the resource's compiled schemas ship in its signed assets and replace this host-side
    /// declaration (runtime-architect NEEDS); until then a resource without declared schemas can neither receive
    /// nor send net events.
    pub fn declare_events(&mut self, resource: ResourceId, events: Vec<EventSchema>) {
        self.event_schemas.insert(resource, events);
    }

    /// Counters.
    pub fn stats(&self) -> ScriptStats {
        let mut s = self.stats;
        s.resources_running = self
            .resources
            .values()
            .filter(|r| r.status == ResourceStatus::Running)
            .count() as u64;
        let (_, calls, refused, assumed) = self.folded;
        let (mut c, mut r, mut a) = (0, 0, 0);
        if let Some(n) = &self.natives {
            c = n.counters.calls.get();
            r = n.counters.refused.get();
            a = n.counters.assumed.get();
        }
        s.native_calls = calls.saturating_add(c);
        s.native_refused = refused.saturating_add(r);
        s.native_assumed = assumed.saturating_add(a);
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
        for gone in self
            .order
            .clone()
            .iter()
            .filter(|r| !listed.contains(*r))
            .rev()
        {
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
                allow_private: self.private_origins_allowed(),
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
    pub fn emit(
        &mut self,
        resource: &ResourceId,
        event: &str,
        payload: Value,
    ) -> Result<(), String> {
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

    /// Take queued client → server events (the host's [`ClientScripts::emit`] and the client VMs' `net.emit`), oldest
    /// first within each; the session sends them on EVENTS.
    pub fn take_outbound(&mut self) -> Vec<ScriptEvent> {
        let mut out: Vec<ScriptEvent> = self.outbound.drain(..).collect();
        if let Ok(mut o) = self.vm_outbox.try_borrow_mut() {
            let n = u64::try_from(o.queue.len()).unwrap_or(u64::MAX);
            self.stats.events_out = self.stats.events_out.saturating_add(n);
            self.stats.events_refused = self.stats.events_refused.saturating_add(o.refused);
            o.refused = 0;
            out.extend(o.queue.drain(..));
        }
        out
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
                    self.host_log(
                        LogLevel::Warn,
                        None,
                        format!("adapter natives file refused: {e}"),
                    );
                    NativeCatalog::default()
                }
            },
            Err(_) => NativeCatalog::default(),
        };
        self.natives_dropped = catalog.dropped as u64;
        let natives = Rc::new(AdapterNatives::new(self.slot.clone(), &catalog));
        let decls: Vec<NativeDecl> = catalog.decls.clone();
        let never = NativeTable::filter(
            &decls,
            &vn_runtime_core::capability::EffectiveCaps::none(Side::Client),
        )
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
        let view = Rc::new(ClientView {
            world: self.world_view.clone(),
        });
        let api = ApiHosts {
            net_client: Some(Rc::new(ClientNet {
                outbox: self.vm_outbox.clone(),
            })),
            entities_view: Some(view.clone()),
            state_client_view: Some(view),
            ..ApiHosts::default()
        };
        let hosts = Hosts {
            api,
            natives: Some(natives.clone()),
            registrations: None,
        };
        self.exec = Some(Executor::new(
            cfg,
            Box::new(LuauFactory::new()),
            hosts,
            self.clock.clone(),
            Rc::new(NoEntities),
        ));
        if let Some(exec) = &self.exec {
            let sink = self.escalated.clone();
            exec.set_escalation_hook(move |e| {
                if let Ok(mut v) = sink.try_borrow_mut()
                    && v.len() < 64
                {
                    v.push(e.clone());
                }
            });
        }
        self.natives = Some(natives);
    }

    fn frame_at_safe_point(&mut self, now_us: u64) {
        let started = Instant::now();
        self.started_now.clear();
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
                    self.stats.bytes_downloaded =
                        self.stats.bytes_downloaded.saturating_add(downloaded);
                    self.stats.cache_hits = self.stats.cache_hits.saturating_add(cache_hits);
                    let current = self.resources.get(&job.resource).is_some_and(|r| {
                        r.digest == job.manifest && r.status == ResourceStatus::Fetching
                    });
                    if current {
                        let approved = self
                            .resources
                            .get(&job.resource)
                            .map(|r| r.approved.clone())
                            .unwrap_or_default();
                        self.load_verified(&manifest, &files, &approved);
                    }
                }
                FetchOutcome::Failed {
                    job,
                    error,
                    integrity,
                } => {
                    if integrity {
                        self.stats.integrity_failures =
                            self.stats.integrity_failures.saturating_add(1);
                    }
                    if let Some(r) = self.resources.get_mut(&job.resource)
                        && r.digest == job.manifest
                    {
                        r.status = ResourceStatus::Failed(error.clone());
                        self.stats.resources_failed = self.stats.resources_failed.saturating_add(1);
                    }
                    self.host_log(
                        LogLevel::Error,
                        Some(&job.resource),
                        format!("assets: {error}"),
                    );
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
        self.run_commands();
        if let Some(exec) = &self.exec {
            exec.begin_tick();
            exec.pump();
        }
        let elapsed = started.elapsed();
        self.stats.last_frame_us = elapsed.as_micros().try_into().unwrap_or(u64::MAX);
        if elapsed > FRAME_SOFT_BUDGET {
            self.stats.frames_over_budget = self.stats.frames_over_budget.saturating_add(1);
        }
        self.watch_budgets();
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
        let ready = self.order.iter().any(|id| {
            self.resources
                .get(id)
                .is_some_and(|r| r.status == ResourceStatus::AwaitingDependencies)
        });
        if !ready {
            return;
        }
        self.ensure_executor();
        let Some(exec) = &self.exec else { return };
        for id in self.order.clone() {
            let deps_loaded = match self.resources.get(&id) {
                Some(r) if r.status == ResourceStatus::AwaitingDependencies => {
                    r.prepared.as_ref().is_some_and(|p| {
                        p.manifest
                            .dependencies
                            .keys()
                            .all(|d| self.resources.get(d).is_some_and(|dr| dr.loaded))
                    })
                }
                _ => continue,
            };
            if !deps_loaded {
                continue;
            }
            let Some(r) = self.resources.get_mut(&id) else {
                continue;
            };
            let Some(mut p) = r.prepared.take() else {
                continue;
            };
            // Consent-gated capabilities the player did not grant are removed from the request: their API never
            // resolves (contracts §5.12).
            let denied: Vec<Capability> = p
                .consent_wanted
                .difference(&p.consent_granted)
                .cloned()
                .collect();
            for c in &denied {
                p.manifest.request.capabilities.remove(c);
                p.approval.capabilities.remove(c);
            }
            let has_client = p.has_client;
            let mut events = p.events;
            for e in self.event_schemas.get(&id).cloned().unwrap_or_default() {
                if !events.iter().any(|x| x.name == e.name) {
                    events.push(e);
                }
            }
            let req = LoadRequest {
                manifest: p.manifest,
                bundle: p.bundle,
                approval: p.approval,
                provenance: None,
                config: BTreeMap::new(),
                events,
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

    /// Hand one routed server event to the resource's client VM: the runtime checks it against the resource's
    /// declared `*->client` schema and runs its `net.on` handlers (`vn:net/client-dispatch#on-event`). A refusal
    /// is counted and logged once per (resource, event).
    fn dispatch(&mut self, ev: ScriptEvent) {
        let Some(exec) = &self.exec else {
            self.stats.events_dropped = self.stats.events_dropped.saturating_add(1);
            return;
        };
        match exec.deliver_server_event(&ev.resource, &ev.event, ev.payload) {
            Ok(()) => {
                self.stats.events_delivered = self.stats.events_delivered.saturating_add(1);
            }
            Err(e) => {
                self.stats.events_undeliverable = self.stats.events_undeliverable.saturating_add(1);
                if self
                    .undeliverable_logged
                    .insert((ev.resource.clone(), ev.event.clone()))
                {
                    let msg = format!("server event {:?} not delivered: {e}", ev.event);
                    self.host_log(LogLevel::Warn, Some(&ev.resource), msg);
                }
            }
        }
    }

    fn watch_budgets(&mut self) {
        let Some(rows) = self.exec.as_ref().map(Executor::monitor) else {
            return;
        };
        let (mut kills, mut suspended) = (0u64, 0u64);
        for row in &rows {
            kills = kills.saturating_add(row.counters.kills);
            if row.counters.suspended {
                suspended = suspended.saturating_add(1);
            }
        }
        self.stats.entries_killed = self.folded.0.saturating_add(kills);
        self.stats.resources_suspended = suspended;
        // An unenforceable deadline (contracts §5.10): the runtime saw an entry overrun its deadline by
        // UNENFORCEABLE_FACTOR (a long builtin the interrupt cannot stop, T4code-24) and restarted the VM; the client
        // core stops the resource.
        let escalated: Vec<Escalation> = self
            .escalated
            .try_borrow_mut()
            .map(|mut v| v.drain(..).collect())
            .unwrap_or_default();
        for e in escalated {
            let Some(r) = self.resources.get_mut(&e.resource) else {
                continue;
            };
            if !r.loaded {
                continue;
            }
            r.loaded = false;
            r.status = ResourceStatus::Failed(format!(
                "stopped: an entry used {} ms against its {} ms deadline (unenforceable deadline)",
                e.cpu.as_millis(),
                e.deadline.as_millis()
            ));
            if let Some(exec) = &self.exec {
                let _ = exec.unload(&e.resource);
            }
            self.stats.escalations = self.stats.escalations.saturating_add(1);
            let msg = format!(
                "stopped after an unenforceable deadline ({} ms used, {} ms allowed)",
                e.cpu.as_millis(),
                e.deadline.as_millis()
            );
            self.host_log(LogLevel::Error, Some(&e.resource), msg);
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
        if mask != self.indicator && self.slot.with(|a| a.consent_indicator(mask)).is_ok() {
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
    let text =
        core::str::from_utf8(text).map_err(|_| format!("{RESOURCE_MANIFEST} is not UTF-8"))?;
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
    // The declared net events ship with the verified assets (`vn build`); a bad file refuses the resource.
    let events = match files.get(vn_runtime_core::declared::EVENTS_FILE) {
        Some(b) => vn_runtime_core::declared::parse(b).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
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
        events,
        manifest,
        bundle,
        approval,
        consent_wanted,
        consent_granted: BTreeSet::new(),
    })
}
