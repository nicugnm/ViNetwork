// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic harness: an executor with Luau VMs, a manual clock and the in-memory host fakes
//! (ADR-0004 §j test mode).
#![allow(dead_code)]

use core::time::Duration;
use std::collections::BTreeMap;
use std::rc::Rc;

use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::capability::Approval;
use vn_runtime_core::executor::{Executor, ExecutorConfig, LoadError, LoadRequest, LogLevel};
use vn_runtime_core::fakes::{
    FakeEntities, FakeHttp, FakeKv, FakeLeases, FakeLinks, FakeNet, FakePlugins, FakeServices,
};
use vn_runtime_core::host::{Hosts, ManualClock};
use vn_runtime_core::manifest::{ApiVersion, Manifest};
use vn_runtime_core::provenance::PublisherId;
use vn_runtime_core::schema::EventSchema;
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_luau::LuauFactory;
use vn_types::{NodeId, ResourceId};

pub struct Fakes {
    pub kv: Rc<FakeKv>,
    pub leases: Rc<FakeLeases>,
    pub http: Rc<FakeHttp>,
    pub plugins: Rc<FakePlugins>,
    pub services: Rc<FakeServices>,
    pub links: Rc<FakeLinks>,
    pub net: Rc<FakeNet>,
    pub entities: Rc<FakeEntities>,
}

pub struct Harness {
    pub exec: Executor,
    pub clock: Rc<ManualClock>,
    pub fakes: Fakes,
}

pub fn rid(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

/// Options of a test executor.
#[derive(Clone)]
pub struct Opts {
    pub side: Side,
    pub profile: Profile,
    /// Deterministic fuel per entry; `None` uses the real CPU watchdog.
    pub fuel: Option<u64>,
    /// The adapter's natives (client executors).
    pub natives: Vec<vn_runtime_core::ceiling::NativeDecl>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            side: Side::Sim,
            profile: Profile::Dev,
            fuel: Some(100_000_000),
            natives: Vec::new(),
        }
    }
}

pub fn harness() -> Harness {
    harness_with(Opts::default(), None)
}

pub fn harness_with(opts: Opts, hosts: Option<Hosts>) -> Harness {
    let clock = Rc::new(ManualClock::new(1_800_000_000_000));
    let leases = FakeLeases::new();
    let fakes = Fakes {
        kv: FakeKv::new(Some(leases.clone())),
        leases: leases.clone(),
        http: FakeHttp::new(),
        plugins: FakePlugins::new(Some(leases)),
        services: FakeServices::new(),
        links: FakeLinks::new(),
        net: FakeNet::new(),
        entities: FakeEntities::new(),
    };
    let hosts = hosts.unwrap_or_else(|| Hosts {
        kv: Some(fakes.kv.clone()),
        leases: Some(fakes.leases.clone()),
        links: Some(fakes.links.clone()),
        http: Some(fakes.http.clone()),
        plugins: Some(fakes.plugins.clone()),
        services: Some(fakes.services.clone()),
        net: Some(fakes.net.clone()),
        cluster: None,
        natives: None,
    });
    let cfg = ExecutorConfig {
        side: opts.side,
        node: NodeId::new(1),
        profile: opts.profile,
        host_api: ApiVersion { major: 1, minor: 4 },
        operator: PublisherId("operator".into()),
        call_id_seed: 7,
        fuel: opts.fuel,
        natives: opts.natives.clone(),
    };
    let exec = Executor::new(
        cfg,
        Box::new(LuauFactory::new()),
        hosts,
        clock.clone(),
        fakes.entities.clone(),
    );
    Harness { exec, clock, fakes }
}

/// A manifest for `name` with a sim (or other side) entry `main.luau` and extra TOML.
pub fn manifest(name: &str, side: &str, extra: &str) -> Manifest {
    let entry = match side {
        "service" => {
            "[sides.service.main]\nentry = \"main.luau\"\nplacement = \"singleton\"\n".to_owned()
        }
        s => format!("[sides.{s}]\nentry = \"main.luau\"\n"),
    };
    let text = format!(
        "[resource]\nname = \"{name}\"\nversion = \"1.0.0\"\napi = \"1.0\"\n{entry}{extra}"
    );
    Manifest::parse(&text).unwrap_or_else(|e| panic!("manifest: {e}\n{text}"))
}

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

pub fn request_with_events(
    m: Manifest,
    modules: &[(&str, &str)],
    events: Vec<EventSchema>,
) -> LoadRequest {
    LoadRequest {
        events,
        ..request(m, modules)
    }
}

impl Harness {
    /// Loads a sim resource whose entry module is `src`.
    pub fn load(&self, name: &str, extra: &str, src: &str) -> Result<(), LoadError> {
        let side = self.exec.side().as_str().to_owned();
        self.exec
            .load(request(manifest(name, &side, extra), &[("main.luau", src)]))
    }

    pub fn logs(&self) -> Vec<String> {
        self.exec
            .logs()
            .into_iter()
            .map(|(r, _, m)| format!("{r}: {m}"))
            .collect()
    }

    pub fn errors(&self) -> Vec<String> {
        self.exec
            .logs()
            .into_iter()
            .filter(|(_, l, _)| *l == LogLevel::Error)
            .map(|(r, _, m)| format!("{r}: {m}"))
            .collect()
    }

    pub fn infos(&self, resource: &str) -> Vec<String> {
        self.exec
            .logs()
            .into_iter()
            .filter(|(r, l, _)| r.as_str() == resource && *l == LogLevel::Info)
            .map(|(_, _, m)| m)
            .collect()
    }

    /// Advances virtual time and runs what became due (one tick, then timers and completions).
    pub fn step(&self, d: Duration) {
        self.clock.advance(d);
        self.exec.begin_tick();
        self.exec.pump();
    }

    pub fn assert_clean(&self) {
        let e = self.errors();
        assert!(e.is_empty(), "unexpected errors: {e:#?}");
    }
}
