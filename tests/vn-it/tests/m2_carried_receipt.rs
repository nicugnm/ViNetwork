// SPDX-License-Identifier: MIT OR Apache-2.0
//! W6secu-6 (threat model §9 rev 4.2 audit rule; contracts P6 revision 4.4 "evidence only"): an honest receipt
//! carried to a service method **without** `receipt=` must not raise `val.attest_*`. An honest chain carries receipts
//! there all the time: already spent by the `receipt=` method they were minted for, for another audience, or expired
//! on the way. At `69956f9` every one of these raised `val.attest_invalid` / `val.attest_replay`
//! (`server/vn-services/src/script.rs`, the refusal in the not-required branch), drowning the forged ones. Since
//! wave 7 such a method checks a carried receipt as evidence only (no spend, any audience): a passing one names the
//! asserted player, a failing one leaves the call resource-originated, and only a forgery is a security event
//! (`P6.evidence`).
//!
//! Crate level, with real Luau service VMs, real receipts (`vn-receipt`, a signed key set) and the security events
//! traced on `vn::security` captured by the real writer (`vn-seclog` bridge, memory sink).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use serde_json::Value as Json;
use tracing_subscriber::layer::SubscriberExt as _;
use vn_receipt::{GatewayKey, KeySet, MintRequest, Minter, WallAndMono};
use vn_runtime_core::bundle::Bundle;
use vn_runtime_core::capability::Approval;
use vn_runtime_core::executor::{Executor, ExecutorConfig, LoadRequest};
use vn_runtime_core::fakes::ApiFakes;
use vn_runtime_core::host::ManualClock;
use vn_runtime_core::manifest::Manifest;
use vn_runtime_core::provenance::PublisherId;
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_core::value::Value;
use vn_runtime_core::wire;
use vn_runtime_luau::LuauFactory;
use vn_seclog::{SecLog, SecLogConfig, SecLogLayer, Sink, SystemClock};
use vn_services::script::{ScriptConfig, ScriptServices, SessionDirectory, parse_declarations};
use vn_services::{
    CallId, CallerContext, CallerKind, PartitionId, PartitionLease, ServiceCall, ServiceError,
    ServiceName, partition_of,
};
use vn_types::{LeaseEpoch, NodeId, PlayerId, ResourceId, Role, SessionId, Tick, WorldId};

const WORLD: WorldId = WorldId::new(42);
const T0: u64 = 1_800_000_000_000;
const EVENT: &str = "acme:shop/types.buy-request";
const AUD: &str = "service:acme-shop/orders";

const MANIFEST: &str = r#"
[resource]
name = "acme-shop"
version = "1.0.0"
api = "0.2"
[sides.service.orders]
entry = "orders.luau"
placement = "singleton"
"#;

const DECLS: &str = r#"{ "version": 1, "services": {
  "orders": { "methods": [
    { "name": "echo", "callers": ["sim"] },
    { "name": "buy", "callers": ["sim"], "mutating": true, "receipt": "acme:shop/types.buy-request" }
  ] } } }"#;

/// `echo` answers with the asserted player (`nil` when service-originated); `buy` with the attested one.
const ORDERS: &str = r#"
local vn = require("@vn/service")
vn.services.serve("orders", function(method, args, ctx)
    if method == "buy" then
        return { ok = true, value = "bought for " .. tostring(ctx.attested.player) }
    end
    return { ok = true, value = method .. ":" .. tostring(ctx.player) }
end)
"#;

struct Sessions(HashMap<u64, NodeId>);
impl SessionDirectory for Sessions {
    fn bound_gateway(&self, s: SessionId) -> Option<NodeId> {
        self.0.get(&s.get()).copied()
    }
}

struct World {
    exec: Executor,
    clock: Rc<ManualClock>,
    host: ScriptServices,
    wall: Rc<std::cell::Cell<u64>>,
    mono_ms: Rc<std::cell::Cell<u64>>,
    start: Instant,
    gw: Minter,
    n: u64,
    orders: ServiceName,
}

fn world() -> World {
    let clock = Rc::new(ManualClock::new(T0));
    let fakes = ApiFakes::new();
    let exec = Executor::new(
        ExecutorConfig {
            side: Side::Service,
            node: NodeId::new(5),
            profile: Profile::Dev,
            host_api: vn_runtime_core::HOST_API,
            operator: PublisherId("operator".into()),
            call_id_seed: 7,
            fuel: Some(100_000_000),
            natives: Vec::new(),
        },
        Box::new(LuauFactory::new()),
        fakes.hosts(),
        clock.clone(),
        fakes.entities.clone(),
    );
    let manifest = Manifest::parse(MANIFEST).unwrap();
    exec.load(LoadRequest {
        manifest: manifest.clone(),
        bundle: Bundle::new([("orders.luau", ORDERS)]).unwrap(),
        approval: Approval::default(),
        provenance: None,
        config: BTreeMap::new(),
        events: Vec::new(),
    })
    .unwrap();
    let root = SigningKey::from_bytes(&[1; 32]);
    let wall = Rc::new(std::cell::Cell::new(T0));
    let mono_ms = Rc::new(std::cell::Cell::new(0u64));
    let start = Instant::now();
    let (w2, m2) = (wall.clone(), mono_ms.clone());
    let mut cfg = ScriptConfig::new(NodeId::new(5), WORLD, root.verifying_key().to_bytes());
    cfg.clock = Rc::new(move || WallAndMono {
        wall_ms: w2.get(),
        mono: start + Duration::from_millis(m2.get()),
    });
    let mut host = ScriptServices::new(cfg);
    for d in parse_declarations(&manifest, DECLS.as_bytes(), 8).unwrap() {
        host.register(d).unwrap();
    }
    let orders = ServiceName::new("acme-shop/orders").unwrap();
    let gw = Minter::new(WORLD, NodeId::new(10), &[10; 32]);
    let ks = KeySet {
        version: T0,
        keys: vec![GatewayKey {
            gateway: NodeId::new(10),
            key: gw.public_key(),
            not_before_ms: T0 - 86_400_000,
            not_after_ms: T0 + 86_400_000,
        }],
    }
    .sign_message(&root)
    .unwrap();
    host.install_keyset(&ks).unwrap();
    host.set_sessions(Rc::new(Sessions(HashMap::from([(7, NodeId::new(10))]))));
    host.on_grant(
        &PartitionLease {
            service: orders.clone(),
            partition: PartitionId(0),
            holder: NodeId::new(5),
            lease_epoch: LeaseEpoch::new(3),
        },
        Role::CellManager,
        start,
    )
    .unwrap();
    let mut w = World {
        exec,
        clock,
        host,
        wall,
        mono_ms,
        start,
        gw,
        n: 0,
        orders,
    };
    // The verifier refuses receipts issued before it started for its first ~34 s: a node up for a minute.
    w.advance(60_000);
    w
}

impl World {
    fn now(&self) -> Instant {
        self.start + Duration::from_millis(self.mono_ms.get())
    }
    fn advance(&mut self, ms: u64) {
        self.mono_ms.set(self.mono_ms.get() + ms);
        self.wall.set(self.wall.get() + ms);
        self.clock.advance(Duration::from_millis(ms));
    }
    fn mint(&mut self, audience: &str) -> Vec<u8> {
        let rec = wire::encode_value(&Value::record([("item", Value::str("apple"))]), 256).unwrap();
        let resource = ResourceId::new("acme-shop").unwrap();
        self.gw
            .mint(&MintRequest {
                session: SessionId::new(7).unwrap(),
                player: PlayerId::new(70).unwrap(),
                resource: &resource,
                event_type: EVENT,
                audience,
                record: &rec,
                tick: Tick::new(1),
                now_wall_ms: self.wall.get(),
                lifetime_ms: 30_000,
            })
            .unwrap()
    }
    /// A sim-originated call for player 70 carrying `receipt`.
    fn call(&mut self, method: &str, receipt: Option<Vec<u8>>) -> ServiceCall {
        self.n += 1;
        let mut r = [0u8; 10];
        r[..8].copy_from_slice(&self.n.to_le_bytes());
        ServiceCall {
            call_id: CallId::v7(T0, r),
            service: self.orders.clone(),
            method: method.into(),
            key: Vec::new(),
            args: Vec::new(),
            caller: CallerContext {
                kind: CallerKind::Sim,
                node: NodeId::new(9),
                resource: Some("acme-shop".into()),
                player: PlayerId::new(70).ok(),
                session: SessionId::new(7).ok(),
                entity: None,
                space: None,
            },
            partition: partition_of(&self.orders, b"", 1),
            lease_epoch: LeaseEpoch::new(3),
            deadline: self.now() + Duration::from_secs(20),
            fence: None,
            receipt,
            attempt: 0,
            idem: None,
        }
    }
    fn run(&mut self, c: ServiceCall) -> Result<String, ServiceError> {
        let id = c.call_id;
        let _ = self.host.submit(c, self.now());
        for _ in 0..50 {
            let now = self.now();
            self.host.run(&self.exec, now);
            self.exec.begin_tick();
            self.exec.pump();
            self.host.run(&self.exec, now);
            for done in self.host.take_completions() {
                if done.call_id == id {
                    return done
                        .result
                        .map(|b| String::from_utf8_lossy(&b).into_owned());
                }
            }
        }
        panic!("the call never completed");
    }
}

fn attest_records(lines: &Arc<Mutex<Vec<String>>>) -> Vec<(String, String)> {
    lines
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str::<Json>(l).unwrap())
        .filter(|r| {
            r["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("val.attest"))
        })
        .map(|r| {
            (
                r["type"].as_str().unwrap().to_owned(),
                r["rule"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

#[test]
fn an_honest_receipt_carried_to_a_method_without_receipt_raises_no_security_event() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (log, _t) = SecLog::open(
        SecLogConfig::new(5, "svc-0", "services"),
        Sink::Memory(lines.clone()),
        Arc::new(SystemClock),
    )
    .unwrap();
    let sub = tracing_subscriber::registry().with(SecLogLayer::new(log.clone()));
    let _guard = tracing::subscriber::set_default(sub);
    let mut w = world();

    // The receipt is spent by the method it was minted for, then forwarded to `echo` by the same handler.
    let r = w.mint(AUD);
    let c = w.call("buy", Some(r.clone()));
    assert_eq!(w.run(c).unwrap(), "bought for 70");
    let c = w.call("echo", Some(r));
    assert_eq!(
        w.run(c).unwrap(),
        "echo:70",
        "evidence is not spent: the spent receipt still names the asserted player"
    );
    // A receipt for another audience (the owner's HTTPS backend), forwarded: evidence takes any audience.
    let r = w.mint("https://economy.owner.example");
    let c = w.call("echo", Some(r));
    assert_eq!(w.run(c).unwrap(), "echo:70");
    // A receipt that expired on its way (30 s lifetime plus 2 s skew): no player, no event.
    let r = w.mint(AUD);
    w.advance(32_001);
    let c = w.call("echo", Some(r));
    assert_eq!(
        w.run(c).unwrap(),
        "echo:nil",
        "an expired receipt names no player: resource-originated"
    );
    log.flush();
    assert_eq!(
        attest_records(&lines),
        Vec::<(String, String)>::new(),
        "honest forwarded receipts raised security events"
    );
    assert_eq!(w.host.stats().receipts_refused, 0);

    // A forged receipt (signature bytes flipped) at the same method is still reported.
    let mut r = w.mint(AUD);
    let last = r.len() - 1;
    r[last] ^= 0x55;
    let c = w.call("echo", Some(r));
    assert_eq!(
        w.run(c).unwrap(),
        "echo:nil",
        "it still runs service-originated"
    );
    log.flush();
    let recs = attest_records(&lines);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].0, "val.attest_invalid");
    assert_eq!(recs[0].1, "P6.evidence", "{recs:?}");
}
