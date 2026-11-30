// SPDX-License-Identifier: MIT OR Apache-2.0
//! An embedder of the **real** scripting runtime for the M2 exit criteria (contracts §6 M2 row: A6, reload < 1 s,
//! the example gamemode): `vn_runtime_core::executor::Executor` with `vn_runtime_luau::LuauFactory`, the
//! generated host traits (`vn_runtime_core::idl`), driven only through the public embedding API documented in
//! `vn_runtime_core::embed`.
//!
//! What is real: the executor (load, reload, deliveries, taint-and-restart, budgets), the Luau VMs, the generated
//! binding and validators, the SDK glue. What is a stand-in: the hosts behind the generated traits are the
//! runtime's in-memory fakes (`vn_runtime_core::fakes::ApiFakes`) unless a test replaces one, and the clock is a
//! manual clock. Bundles built by the real `vn build` are read by [`built_request`] from the `vn-bundle/1` output
//! directory (`bundle.json`): that reader is the test's own, a stand-in for the integrator's loader in the script
//! children (not written yet).

use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::capability::Approval;
use vn_runtime_core::executor::{Executor, ExecutorConfig, LoadRequest, LogLevel};
use vn_runtime_core::fakes::ApiFakes;
use vn_runtime_core::host::{CallerContext, Hosts, ManualClock};
use vn_runtime_core::idl::Val;
use vn_runtime_core::manifest::{ApiVersion, Manifest};
use vn_runtime_core::provenance::PublisherId;
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_core::vn_api::types::core as core_types;
use vn_runtime_luau::LuauFactory;
use vn_types::{NodeId, ResourceId};

/// The host API version the production embedders run (`vn_runtime_core::HOST_API`: the server's sim executors and
/// the client core's script host both use it; the SDK's resources declare it as `api`).
pub const HOST_API: ApiVersion = vn_runtime_core::HOST_API;

/// A resource id (panics on a bad literal: test data).
pub fn rid(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

/// An executor with Luau VMs, a manual clock and the runtime's in-memory host fakes.
pub struct Embedder {
    /// The executor.
    pub exec: Executor,
    /// Its clock.
    pub clock: Rc<ManualClock>,
    /// The fakes behind the generated host traits (and the entity directory).
    pub fakes: ApiFakes,
}

impl Embedder {
    /// A dev-profile executor for `side` with the fakes' hosts and the production host API version
    /// ([`HOST_API`]). `fuel`: deterministic fuel per entry (`None`: the real CPU watchdog, as a deployment runs it).
    pub fn new(side: Side, fuel: Option<u64>) -> Self {
        Self::with_hosts(side, fuel, ApiFakes::hosts)
    }

    /// Like [`Embedder::new`], the hosts built from this embedder's fakes by `hosts` (e.g. one replaced by a
    /// panicking host).
    pub fn with_hosts(
        side: Side,
        fuel: Option<u64>,
        hosts: impl FnOnce(&ApiFakes) -> Hosts,
    ) -> Self {
        Self::with_api(side, fuel, HOST_API, hosts)
    }

    /// Like [`Embedder::with_hosts`] with another host API version (diagnostics only).
    pub fn with_api(
        side: Side,
        fuel: Option<u64>,
        host_api: ApiVersion,
        hosts: impl FnOnce(&ApiFakes) -> Hosts,
    ) -> Self {
        let clock = Rc::new(ManualClock::new(1_800_000_000_000));
        let fakes = ApiFakes::new();
        let hosts = hosts(&fakes);
        let cfg = ExecutorConfig {
            side,
            node: NodeId::new(1),
            profile: Profile::Dev,
            host_api,
            operator: PublisherId("operator".into()),
            call_id_seed: 7,
            fuel,
            natives: Vec::new(),
        };
        let exec = Executor::new(
            cfg,
            Box::new(LuauFactory::new()),
            hosts,
            clock.clone(),
            fakes.entities.clone(),
        );
        Self { exec, clock, fakes }
    }

    /// Advances virtual time and runs what became due.
    pub fn step(&self, d: Duration) {
        self.clock.advance(d);
        self.exec.begin_tick();
        self.exec.pump();
    }

    /// Info lines logged by `resource`, oldest first.
    pub fn infos(&self, resource: &str) -> Vec<String> {
        self.exec
            .logs()
            .into_iter()
            .filter(|(r, l, _)| r.as_str() == resource && *l == LogLevel::Info)
            .map(|(_, _, m)| m)
            .collect()
    }

    /// Every log line as `resource level: message`.
    pub fn logs(&self) -> Vec<String> {
        self.exec
            .logs()
            .into_iter()
            .map(|(r, l, m)| format!("{r} {l:?}: {m}"))
            .collect()
    }

    /// Error lines.
    pub fn errors(&self) -> Vec<String> {
        self.exec
            .logs()
            .into_iter()
            .filter(|(_, l, _)| *l == LogLevel::Error)
            .map(|(r, _, m)| format!("{r}: {m}"))
            .collect()
    }
}

/// A stand-in for the client core's world view (`vn:entities/view`, `vn:state/client-view`), which the runtime's fakes
/// do not provide: on a real client the core implements both from the session (`vn-client-core` `ClientView`). Like
/// the client core today it knows the local player only: no ped yet, no positions, no replicated components or
/// state records.
#[derive(Debug, Clone, Copy)]
pub struct ClientViewStandIn {
    /// The local player.
    pub player: u64,
}

impl vn_runtime_core::vn_api::entities::view::Host<CallerContext> for ClientViewStandIn {
    fn exists(&self, _ctx: &CallerContext, _e: core_types::EntityId) -> bool {
        false
    }
    fn position(&self, _ctx: &CallerContext, _e: core_types::EntityId) -> Option<core_types::Vec3> {
        None
    }
    fn component(
        &self,
        _ctx: &CallerContext,
        _e: core_types::EntityId,
        _schema: core_types::SchemaId,
    ) -> Option<Val> {
        None
    }
    fn local_player(&self, _ctx: &CallerContext) -> core_types::PlayerId {
        core_types::PlayerId(self.player)
    }
    fn local_ped(&self, _ctx: &CallerContext) -> Option<core_types::EntityId> {
        None
    }
}

impl vn_runtime_core::vn_api::state::client_view::Host<CallerContext> for ClientViewStandIn {
    fn get(
        &self,
        _ctx: &CallerContext,
        _schema: core_types::SchemaId,
        _key: String,
    ) -> Option<Val> {
        None
    }
}

/// The fakes' hosts plus, for a client executor, the client world view stand-in ([`ClientViewStandIn`], player 1).
pub fn hosts_for(side: Side, fakes: &ApiFakes) -> Hosts {
    let mut h = fakes.hosts();
    if side == Side::Client {
        let view = Rc::new(ClientViewStandIn { player: 1 });
        h.api.entities_view = Some(view.clone());
        h.api.state_client_view = Some(view);
    }
    h
}

/// A manifest for `name` (API version [`HOST_API`]) with the `side` entry `main.luau` and extra TOML.
pub fn manifest(name: &str, side: &str, extra: &str) -> Manifest {
    let text = format!(
        "[resource]\nname = \"{name}\"\nversion = \"1.0.0\"\napi = \"{}.{}\"\n[sides.{side}]\nentry = \"main.luau\"\n{extra}",
        HOST_API.major, HOST_API.minor
    );
    Manifest::parse(&text).unwrap_or_else(|e| panic!("manifest: {e}\n{text}"))
}

/// A load request from in-memory modules.
pub fn request(m: Manifest, modules: &[(&str, &str)]) -> LoadRequest {
    LoadRequest {
        manifest: m,
        bundle: Bundle::new(modules.iter().copied()).unwrap(),
        approval: Approval::default(),
        provenance: None,
        config: BTreeMap::new(),
        events: Vec::new(),
    }
}

/// The `side` of a `vn build` output directory (`vn-bundle/1`: `bundle.json`, `vn-resource.toml`, files under
/// `<side>/`, `events.json`) as a [`LoadRequest`]: the manifest as built, the side's files at their paths inside the
/// side (`sim/src/sim/main.luau` → `src/sim/main.luau`), no approval, and the declared net events of `events.json`
/// parsed by the runtime's own bounded parser (`vn_runtime_core::declared::parse`; none if the build wrote no such
/// file). `Err` names what the runtime or the reader refused.
pub fn built_request(out: &Path, side: &str) -> Result<LoadRequest, String> {
    let bundle_json = std::fs::read_to_string(out.join("bundle.json"))
        .map_err(|e| format!("{}: {e}", out.join("bundle.json").display()))?;
    let b: serde_json::Value =
        serde_json::from_str(&bundle_json).map_err(|e| format!("bundle.json: {e}"))?;
    if b["format"].as_str() != Some("vn-bundle/1") {
        return Err(format!("bundle.json format {:?}", b["format"]));
    }
    let mpath = b["manifest"]["path"].as_str().unwrap_or("vn-resource.toml");
    let text = std::fs::read_to_string(out.join(mpath)).map_err(|e| format!("{mpath}: {e}"))?;
    let manifest = Manifest::parse(&text).map_err(|e| format!("Manifest::parse: {e}"))?;
    let files = b["sides"][side]["files"]
        .as_array()
        .ok_or_else(|| format!("bundle.json has no {side} side"))?;
    let prefix = format!("{side}/");
    let mut modules: Vec<(String, String)> = Vec::new();
    for f in files {
        let p = f["path"].as_str().ok_or("a file without a path")?;
        let inner = p
            .strip_prefix(&prefix)
            .ok_or_else(|| format!("{p} is not under {prefix}"))?;
        let src = std::fs::read_to_string(out.join(p)).map_err(|e| format!("{p}: {e}"))?;
        modules.push((inner.to_owned(), src));
    }
    let bundle = Bundle::new(modules.iter().map(|(p, s)| (p.as_str(), s.as_str())))
        .map_err(|e| format!("Bundle::new: {e}"))?;
    let events_path = out.join(vn_runtime_core::declared::EVENTS_FILE);
    let events = match std::fs::read(&events_path) {
        Ok(bytes) => vn_runtime_core::declared::parse(&bytes)
            .map_err(|e| format!("{}: {e}", events_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", events_path.display())),
    };
    Ok(LoadRequest {
        manifest,
        bundle,
        approval: Approval::default(),
        provenance: None,
        config: BTreeMap::new(),
        events,
    })
}
