// SPDX-License-Identifier: MIT OR Apache-2.0
//! Service-scope scripts in a service executor (real Luau VMs): keyed and singleton placement, one turn per key,
//! dedupe, deadlines, partition loss; P6 receipts checked before invoking (contracts §6 M2 exit: replayed, expired,
//! substituted-argument, cross-audience and foreign-gateway receipts are refused; ADR-0006 §8 also missing,
//! wrong-event and foreign-player); P4 fence admission requested by the service runtime as the receiving host.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use vn_receipt::{GatewayKey, KeySet, KeySetError, MintRequest, Minter, WallAndMono};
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
use vn_services::fence::{
    Actor, Answer, AuthorityConfig, Holder, LeaseAuthority, Mutation, Op, ScopedKey,
};
use vn_services::fence_host::{LocalAuthority, MemJournal, MonotonicClock};
use vn_services::script::{
    ScriptConfig, ScriptServices, ServiceDecl, SessionDirectory, parse_declarations,
};
use vn_services::{
    CallId, CallerContext, CallerKind, PartitionId, PartitionLease, ServiceCall, ServiceError,
    ServiceName, Submitted, partition_of,
};
use vn_types::{
    EntityId, FencedLease, LeaseEpoch, LeaseKey, NodeId, PlayerId, ResourceId, Role, SessionId,
    SpaceId, SpaceKind, SpaceRef, Tick, WorldId,
};

const WORLD: WorldId = WorldId::new(42);
const T0: u64 = 1_800_000_000_000;
// The package rule (contracts revision 4.4 P6): `acme:shop` is resource `acme-shop`.
const EVENT: &str = "acme:shop/types.buy-request";

const MANIFEST: &str = r#"
[resource]
name = "acme-shop"
version = "1.0.0"
api = "0.2"
[sides.service.orders]
entry = "orders.luau"
placement = "keyed"
key = "string"
[sides.service.bank]
entry = "bank.luau"
placement = "singleton"
"#;

const DECLS: &str = r#"{ "version": 1, "services": {
  "orders": { "methods": [
    { "name": "slow", "callers": ["sim"] },
    { "name": "echo", "callers": ["sim", "client"] },
    { "name": "buy", "callers": ["sim", "client"], "mutating": true,
      "receipt": "acme:shop/types.buy-request", "bind": "p.item = item, p.count = count" }
  ] },
  "bank": { "methods": [
    { "name": "collect", "callers": ["sim"], "mutating": true, "fenced": true },
    { "name": "whoami", "callers": ["sim", "client"] },
    { "name": "peek", "callers": ["sim"] }
  ] } } }"#;

/// `orders`: `slow` sleeps 1 s (virtual), logging start and end; `echo` returns the method and the asserted player;
/// `buy` returns the attested player and event type. `bank`: `collect` counts and returns the count; `whoami`
/// returns the asserted player or "service".
const ORDERS: &str = r#"
local vn = require("@vn/service")
vn.services.serve("orders", function(method, args, ctx)
    if method == "slow" then
        vn.log.info("start " .. buffer.tostring(args))
        vn.sleep(1000)
        vn.log.info("end " .. buffer.tostring(args))
        return { ok = true, value = "slow:" .. buffer.tostring(args) }
    elseif method == "buy" then
        vn.log.info("buy ran")
        return { ok = true, value = "bought for " .. tostring(ctx.attested.player) .. " " .. ctx.attested.eventType }
    end
    return { ok = true, value = method .. ":" .. tostring(ctx.player) }
end)
"#;

const BANK: &str = r#"
local vn = require("@vn/service")
local collected = 0
vn.services.serve("bank", function(method, args, ctx)
    if method == "collect" then
        collected += 1
        return { ok = true, value = "collected " .. tostring(collected) .. " epoch " .. tostring(ctx.fence.epoch) }
    elseif method == "peek" then
        return { ok = true, value = tostring(ctx.fence ~= nil) }
    end
    return { ok = true, value = tostring(ctx.player or "service") }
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
    wall: Rc<Cell<u64>>,
    start: Instant,
    mono_ms: Rc<Cell<u64>>,
    gw_a: Minter,
    gw_b: Minter,
    root: SigningKey,
    n: u64,
    orders: ServiceName,
    bank: ServiceName,
    authority: Arc<LocalAuthority>,
}

fn rid(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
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
        bundle: Bundle::new([("orders.luau", ORDERS), ("bank.luau", BANK)]).unwrap(),
        approval: Approval::default(),
        provenance: None,
        config: BTreeMap::new(),
        events: Vec::new(),
    })
    .unwrap();
    let root = SigningKey::from_bytes(&[1; 32]);
    let wall = Rc::new(Cell::new(T0));
    let mono_ms = Rc::new(Cell::new(0u64));
    let start = Instant::now();
    let (w2, m2) = (wall.clone(), mono_ms.clone());
    let mut cfg = ScriptConfig::new(NodeId::new(5), WORLD, root.verifying_key().to_bytes());
    cfg.clock = Rc::new(move || WallAndMono {
        wall_ms: w2.get(),
        mono: start + Duration::from_millis(m2.get()),
    });
    let mut host = ScriptServices::new(cfg);
    let mut names = Vec::new();
    for d in parse_declarations(&manifest, DECLS.as_bytes(), 8).unwrap() {
        names.push(host.register(d).unwrap());
    }
    let orders = ServiceName::new("acme-shop/orders").unwrap();
    let bank = ServiceName::new("acme-shop/bank").unwrap();
    assert!(names.contains(&orders) && names.contains(&bank));
    let gw_a = Minter::new(WORLD, NodeId::new(10), &[10; 32]);
    let gw_b = Minter::new(WORLD, NodeId::new(11), &[11; 32]);
    // Key-set versions are signing instants (contracts P6 "Key-set freshness"): signed a minute before T0.
    let ks = KeySet {
        version: T0 - 60_000,
        keys: [&gw_a, &gw_b]
            .iter()
            .zip([10u32, 11])
            .map(|(m, g)| GatewayKey {
                gateway: NodeId::new(g),
                key: m.public_key(),
                not_before_ms: T0 - 86_400_000,
                not_after_ms: T0 + 86_400_000,
            })
            .collect(),
    }
    .sign_message(&root)
    .unwrap();
    assert_eq!(host.install_keyset(&ks), Ok(T0 - 60_000));
    host.set_sessions(Rc::new(Sessions(HashMap::from([
        (7, NodeId::new(10)),
        (8, NodeId::new(10)),
    ]))));
    // Partition leases from the cell manager: every partition of both services.
    let now = start;
    for p in 0..8 {
        host.on_grant(
            &PartitionLease {
                service: orders.clone(),
                partition: PartitionId(p),
                holder: NodeId::new(5),
                lease_epoch: LeaseEpoch::new(3),
            },
            Role::CellManager,
            now,
        )
        .unwrap();
    }
    host.on_grant(
        &PartitionLease {
            service: bank.clone(),
            partition: PartitionId(0),
            holder: NodeId::new(5),
            lease_epoch: LeaseEpoch::new(3),
        },
        Role::CellManager,
        now,
    )
    .unwrap();
    // A lease authority in this process for the fenced `collect`.
    let journal = Arc::new(MemJournal::new());
    let auth = LeaseAuthority::new(AuthorityConfig {
        partitions: 2,
        ..AuthorityConfig::default()
    });
    let authority = Arc::new(LocalAuthority::new(
        auth,
        journal.clone(),
        Arc::new(MonotonicClock::new(1_000)),
    ));
    for p in 0..2 {
        journal.set_holder(PartitionId(p), LeaseEpoch::new(1));
        authority.grant_partition(PartitionId(p), LeaseEpoch::new(1));
    }
    host.set_authority(authority.clone());
    let mut w = World {
        exec,
        clock,
        host,
        wall,
        start,
        mono_ms,
        gw_a,
        gw_b,
        root,
        n: 0,
        orders,
        bank,
        authority,
    };
    // The verifiers refuse receipts issued before they started (in-memory replay cache) for their first ~34 s;
    // the tests run on a node that has been up for a minute.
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
    fn call_id(&mut self) -> CallId {
        self.n += 1;
        let mut r = [0u8; 10];
        r[..8].copy_from_slice(&self.n.to_le_bytes());
        CallId::v7(T0, r)
    }
    fn call(
        &mut self,
        service: &ServiceName,
        key: &[u8],
        method: &str,
        args: Vec<u8>,
    ) -> ServiceCall {
        let p = if service == &self.bank { 1 } else { 8 };
        ServiceCall {
            call_id: self.call_id(),
            service: service.clone(),
            method: method.into(),
            key: key.to_vec(),
            args,
            caller: CallerContext {
                kind: CallerKind::Sim,
                node: NodeId::new(9),
                resource: Some("acme-shop".into()),
                player: None,
                session: None,
                entity: None,
                space: None,
            },
            partition: partition_of(service, key, p),
            lease_epoch: LeaseEpoch::new(3),
            deadline: self.now() + Duration::from_secs(20),
            fence: None,
            receipt: None,
            attempt: 0,
            idem: None,
        }
    }
    /// Runs the host and the executor until `id` completes (or `rounds` pass).
    fn settle(&mut self, rounds: usize) -> HashMap<CallId, Result<Vec<u8>, ServiceError>> {
        let mut out = HashMap::new();
        for _ in 0..rounds {
            let now = self.now();
            self.host.run(&self.exec, now);
            self.exec.begin_tick();
            self.exec.pump();
            self.host.run(&self.exec, now);
            for c in self.host.take_completions() {
                out.insert(c.call_id, c.result);
            }
        }
        out
    }
    fn mint(
        &mut self,
        gw: char,
        session: u64,
        player: u64,
        audience: &str,
        record: &Value,
        at_wall: u64,
    ) -> Vec<u8> {
        let rec = wire::encode_value(record, 768).unwrap();
        let m = if gw == 'a' {
            &mut self.gw_a
        } else {
            &mut self.gw_b
        };
        m.mint(&MintRequest {
            session: SessionId::new(session).unwrap(),
            player: PlayerId::new(player).unwrap(),
            resource: &ResourceId::new("acme-shop").unwrap(),
            event_type: EVENT,
            audience,
            record: &rec,
            tick: Tick::new(1),
            now_wall_ms: at_wall,
            lifetime_ms: 30_000,
        })
        .unwrap()
    }
    fn logs(&self) -> Vec<String> {
        self.exec.logs().into_iter().map(|(_, _, m)| m).collect()
    }
}

fn text(r: &Result<Vec<u8>, ServiceError>) -> String {
    match r {
        Ok(b) => String::from_utf8_lossy(b).into_owned(),
        Err(e) => format!("ERR {e:?}"),
    }
}

fn buy_record(item: &str, count: f64) -> Value {
    Value::record([("item", Value::str(item)), ("count", Value::Number(count))])
}

fn buy_args(item: &str, count: f64) -> Vec<u8> {
    wire::encode_value(&Value::record([("p", buy_record(item, count))]), 4096).unwrap()
}

const AUD: &str = "service:acme-shop/orders";

// ---- placement and turns ------------------------------------------------------------------------------------------

#[test]
fn keyed_calls_run_one_turn_per_key_and_keys_interleave() {
    let mut w = world();
    let orders = w.orders.clone();
    let a1 = w.call(&orders, b"alice", "slow", b"a1".to_vec());
    let a2 = w.call(&orders, b"alice", "slow", b"a2".to_vec());
    let b1 = w.call(&orders, b"bob", "slow", b"b1".to_vec());
    let (ia1, ia2, ib1) = (a1.call_id, a2.call_id, b1.call_id);
    for c in [a1, a2, b1] {
        assert_eq!(w.host.submit(c, w.now()), Submitted::Queued);
    }
    let r = w.settle(2);
    assert!(
        r.is_empty(),
        "nothing finished before the sleeps: {r:?} {:?}",
        w.logs()
    );
    let logs = w.logs();
    assert!(logs.contains(&"start a1".to_owned()), "{logs:?}");
    assert!(
        logs.contains(&"start b1".to_owned()),
        "other keys interleave: {logs:?}"
    );
    assert!(
        !logs.contains(&"start a2".to_owned()),
        "a2 waits for a1 (one turn per key): {logs:?}"
    );
    w.advance(1_000);
    let r = w.settle(3);
    assert_eq!(text(&r[&ia1]), "slow:a1");
    assert_eq!(text(&r[&ib1]), "slow:b1");
    assert!(w.logs().contains(&"start a2".to_owned()));
    w.advance(1_000);
    let r = w.settle(3);
    assert_eq!(text(&r[&ia2]), "slow:a2");
    // Strict order on the key: a1 ended before a2 started.
    let logs = w.logs();
    let pos = |s: &str| logs.iter().position(|l| l == s).unwrap();
    assert!(pos("end a1") < pos("start a2"), "{logs:?}");
}

#[test]
fn a_singleton_has_one_activation_and_refuses_keys() {
    let mut w = world();
    let bank = w.bank.clone();
    let c = w.call(&bank, b"", "whoami", Vec::new());
    let id = c.call_id;
    assert_eq!(w.host.submit(c, w.now()), Submitted::Queued);
    let r = w.settle(2);
    assert_eq!(
        text(&r[&id]),
        "service",
        "no receipt: the call is service-originated"
    );
    let mut keyed = w.call(&bank, b"k", "whoami", Vec::new());
    keyed.partition = PartitionId(0);
    assert_eq!(
        w.host.submit(keyed, w.now()),
        Submitted::Done(Err(ServiceError::WrongPartition))
    );
}

#[test]
fn retries_are_deduplicated_and_routing_is_checked() {
    let mut w = world();
    let orders = w.orders.clone();
    let c = w.call(&orders, b"k1", "echo", Vec::new());
    let retry = c.clone();
    let id = c.call_id;
    assert_eq!(w.host.submit(c, w.now()), Submitted::Queued);
    assert_eq!(w.host.submit(retry.clone(), w.now()), Submitted::InFlight);
    let r = w.settle(2);
    assert_eq!(text(&r[&id]), "echo:nil");
    assert_eq!(
        w.host.submit(retry, w.now()),
        Submitted::Done(Ok(b"echo:nil".to_vec()))
    );
    // A wrong partition, a stale partition epoch, an undeclared method and a caller kind not allowed are refused.
    let mut wrong = w.call(&orders, b"k1", "echo", Vec::new());
    wrong.partition = PartitionId((wrong.partition.0 + 1) % 8);
    assert_eq!(
        w.host.submit(wrong, w.now()),
        Submitted::Done(Err(ServiceError::WrongPartition))
    );
    let mut stale = w.call(&orders, b"k1", "echo", Vec::new());
    stale.lease_epoch = LeaseEpoch::new(2);
    assert_eq!(
        w.host.submit(stale, w.now()),
        Submitted::Done(Err(ServiceError::StaleLease))
    );
    let undeclared = w.call(&orders, b"k1", "drop-tables", Vec::new());
    assert_eq!(
        w.host.submit(undeclared, w.now()),
        Submitted::Done(Err(ServiceError::UnknownMethod))
    );
    let mut from_client = w.call(&orders, b"k1", "slow", Vec::new());
    from_client.caller.kind = CallerKind::Client;
    assert_eq!(
        w.host.submit(from_client, w.now()),
        Submitted::Done(Err(ServiceError::CallerNotAllowed))
    );
}

#[test]
fn losing_the_partition_cancels_its_turns_and_a_deadline_ends_a_turn() {
    let mut w = world();
    let orders = w.orders.clone();
    let c = w.call(&orders, b"alice", "slow", b"x".to_vec());
    let (id, p) = (c.call_id, c.partition);
    assert_eq!(w.host.submit(c, w.now()), Submitted::Queued);
    w.settle(1);
    w.host
        .on_revoke(&orders, p, LeaseEpoch::new(3), Role::CellManager);
    let r = w.settle(1);
    assert_eq!(r[&id], Err(ServiceError::NotHolder { partition: p }));
    // ... and new calls to the lost partition are refused at once (the caller re-routes).
    let lost = w.call(&orders, b"alice", "slow", b"z".to_vec());
    assert_eq!(
        w.host.submit(lost, w.now()),
        Submitted::Done(Err(ServiceError::NotHolder { partition: p }))
    );
    // Deadline: a turn still sleeping at its deadline is answered DeadlineExceeded (on a key of a partition this
    // node still holds).
    let held_key = (0u32..)
        .map(|i| format!("bob{i}").into_bytes())
        .find(|k| partition_of(&orders, k, 8) != p)
        .unwrap();
    let mut c = w.call(&orders, &held_key, "slow", b"y".to_vec());
    c.deadline = w.now() + Duration::from_millis(500);
    let id = c.call_id;
    assert_eq!(w.host.submit(c, w.now()), Submitted::Queued);
    w.settle(1);
    w.advance(600);
    let r = w.settle(1);
    assert_eq!(r[&id], Err(ServiceError::DeadlineExceeded));
    assert_eq!(w.host.stats().deadline_misses, 1);
}

/// Regression (wave 4b): a turn answered `DeadlineExceeded` kept running in the VM. Its handler woke from its sleep
/// after the deadline and ran the rest of its code, so anything it did then (a KV write, an HTTP call, a log line)
/// committed after the deadline, against contracts §5.2 ("20 s deadline, then no turn commits") and while the next
/// turn of the same key could already run (one non-reentrant activation per key). A cancelled turn never continues.
#[test]
fn a_turn_cancelled_at_its_deadline_never_continues() {
    let mut w = world();
    let orders = w.orders.clone();
    let mut c = w.call(&orders, b"carol", "slow", b"late".to_vec());
    c.deadline = w.now() + Duration::from_millis(500);
    let id = c.call_id;
    assert_eq!(w.host.submit(c, w.now()), Submitted::Queued);
    w.settle(1);
    assert!(
        w.logs().contains(&"start late".to_owned()),
        "{:?}",
        w.logs()
    );
    w.advance(600);
    let r = w.settle(1);
    assert_eq!(r[&id], Err(ServiceError::DeadlineExceeded));
    // The handler's sleep ends 400 ms after the deadline: it must not resume.
    w.advance(1_000);
    w.settle(3);
    assert!(
        !w.logs().contains(&"end late".to_owned()),
        "the cancelled turn ran on after its deadline: {:?}",
        w.logs()
    );
    // The key is free again and a new turn on it runs to completion.
    let next = w.call(&orders, b"carol", "slow", b"next".to_vec());
    let next_id = next.call_id;
    assert_eq!(w.host.submit(next, w.now()), Submitted::Queued);
    w.settle(1);
    w.advance(1_000);
    let r = w.settle(3);
    assert_eq!(text(&r[&next_id]), "slow:next");
    assert!(!w.logs().contains(&"end late".to_owned()));
}

// ---- P6 ------------------------------------------------------------------------------------------------------------

fn client_buy(w: &mut World, receipt: Option<Vec<u8>>, args: Vec<u8>, player: u64) -> ServiceCall {
    let orders = w.orders.clone();
    let mut c = w.call(&orders, b"alice", "buy", args);
    c.caller.kind = CallerKind::Client;
    c.caller.resource = None;
    c.caller.player = Some(PlayerId::new(player).unwrap());
    c.receipt = receipt;
    c
}

fn run_one(w: &mut World, c: ServiceCall) -> Result<Vec<u8>, ServiceError> {
    let id = c.call_id;
    match w.host.submit(c, w.now()) {
        Submitted::Done(r) => r,
        _ => w.settle(2).remove(&id).expect("completed"),
    }
}

#[test]
fn p6_a_valid_receipt_attests_the_player_before_invoking() {
    let mut w = world();
    let r = w.mint('a', 7, 70, AUD, &buy_record("apple", 2.0), w.wall.get());
    let c = client_buy(&mut w, Some(r), buy_args("apple", 2.0), 70);
    assert_eq!(text(&run_one(&mut w, c)), format!("bought for 70 {EVENT}"));
}

#[test]
fn p6_replayed_expired_substituted_cross_audience_and_foreign_gateway_receipts_are_refused() {
    let mut w = world();
    let rule = |r: Result<Vec<u8>, ServiceError>| match r {
        Err(ServiceError::ReceiptRejected { rule }) => rule,
        other => panic!("expected a receipt refusal, got {}", text(&other)),
    };
    // Replayed: spent once, then presented again under another CallId.
    let r = w.mint('a', 7, 70, AUD, &buy_record("apple", 1.0), w.wall.get());
    let first = client_buy(&mut w, Some(r.clone()), buy_args("apple", 1.0), 70);
    assert!(run_one(&mut w, first).is_ok());
    let replay = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, replay)), "P6.single_use");
    // Expired: 30 s lifetime plus 2 s skew.
    let r = w.mint('a', 7, 70, AUD, &buy_record("apple", 1.0), w.wall.get());
    w.advance(32_001);
    let late = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, late)), "P6.exp");
    let now = w.wall.get();
    // Substituted argument: the player clicked "apple" x1, the compromised caller asks for "gold-bar" x1.
    let r = w.mint('a', 7, 70, AUD, &buy_record("apple", 1.0), now);
    let forged = client_buy(&mut w, Some(r), buy_args("gold-bar", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, forged)), "P6.bind");
    // ... or the count.
    let r = w.mint('a', 7, 70, AUD, &buy_record("apple", 1.0), now);
    let forged = client_buy(&mut w, Some(r), buy_args("apple", 100.0), 70);
    assert_eq!(rule(run_one(&mut w, forged)), "P6.bind");
    // Cross-audience: a receipt for the owner's HTTPS backend, or for another service, spent here.
    let r = w.mint(
        'a',
        7,
        70,
        "https://economy.owner.example",
        &buy_record("apple", 1.0),
        now,
    );
    let cross = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, cross)), "P6.audience");
    let r = w.mint(
        'a',
        7,
        70,
        "service:acme-shop/bank",
        &buy_record("apple", 1.0),
        now,
    );
    let cross = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, cross)), "P6.audience");
    // Foreign gateway: session 7 is bound to gateway 10; gateway 11 signs for it.
    let r = w.mint('b', 7, 70, AUD, &buy_record("apple", 1.0), now);
    let foreign = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, foreign)), "P6.bound_gateway");
    // ... and a session nobody bound.
    let r = w.mint('a', 99, 70, AUD, &buy_record("apple", 1.0), now);
    let unknown = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, unknown)), "P6.bound_gateway");
    // Missing receipt; another player's receipt.
    let missing = client_buy(&mut w, None, buy_args("apple", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, missing)), "P6.missing");
    let r = w.mint('a', 8, 80, AUD, &buy_record("apple", 1.0), now);
    let foreign_player = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(rule(run_one(&mut w, foreign_player)), "P6.player");
    assert_eq!(w.host.stats().receipts_refused, 10);
    // None of the refused calls reached the handler: only the first purchase ran.
    let ran = w.logs().iter().filter(|l| l.contains("buy ran")).count();
    assert_eq!(ran, 1, "{:?}", w.logs());
}

#[test]
fn p6_a_retry_under_the_same_call_id_is_not_a_replay() {
    let mut w = world();
    let r = w.mint('a', 7, 70, AUD, &buy_record("apple", 1.0), w.wall.get());
    let c = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    let retry = c.clone();
    assert!(run_one(&mut w, c).is_ok());
    // The reply was lost; the gateway retries with the same CallId: the cached result, nothing runs twice.
    assert_eq!(
        text(&run_one(&mut w, retry)),
        format!("bought for 70 {EVENT}")
    );
    assert_eq!(w.logs().iter().filter(|l| l.contains("buy ran")).count(), 1);
}

/// Key-set rotation (contracts P6: the set `auth` signs under the pinned per-world root, re-fetched ≤60 s; RES-4:
/// a compromised gateway signs until revocation): a newer set without a gateway's key refuses its receipts; an older
/// set (one that still lists the revoked gateway) and a set not signed by the pinned root are never installed.
/// Regression: `ScriptServices::install_keyset` used to accept a verified but older set as its current one and hand it
/// to services registered later.
#[test]
fn p6_key_set_rotation_revokes_a_gateway_and_never_rolls_back() {
    let mut w = world();
    let day = 86_400_000;
    let key_of = |m: &Minter, g: u32| GatewayKey {
        gateway: NodeId::new(g),
        key: m.public_key(),
        not_before_ms: T0 - day,
        not_after_ms: T0 + day,
    };
    // auth publishes version 2 without gateway 10.
    let v2 = KeySet {
        version: T0 - 30_000,
        keys: vec![key_of(&w.gw_b, 11)],
    }
    .sign_message(&w.root)
    .unwrap();
    assert_eq!(w.host.install_keyset(&v2), Ok(T0 - 30_000));
    let r = w.mint('a', 7, 70, AUD, &buy_record("apple", 1.0), w.wall.get());
    let c = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(
        run_one(&mut w, c),
        Err(ServiceError::ReceiptRejected { rule: "P6.signer" })
    );
    // A replayed older set that still lists gateway 10 is refused, and so is a set signed by another key.
    let v1 = KeySet {
        version: T0 - 45_000,
        keys: vec![key_of(&w.gw_a, 10), key_of(&w.gw_b, 11)],
    }
    .sign_message(&w.root)
    .unwrap();
    assert!(matches!(
        w.host.install_keyset(&v1),
        Err(KeySetError::Rollback {
            got: 1_799_999_955_000,
            held: 1_799_999_970_000
        })
    ));
    let forged = KeySet {
        version: T0,
        keys: vec![key_of(&w.gw_a, 10)],
    }
    .sign_message(&SigningKey::from_bytes(&[9; 32]))
    .unwrap();
    assert_eq!(
        w.host.install_keyset(&forged),
        Err(KeySetError::BadSignature)
    );
    let r = w.mint('a', 7, 70, AUD, &buy_record("apple", 1.0), w.wall.get());
    let c = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 70);
    assert_eq!(
        run_one(&mut w, c),
        Err(ServiceError::ReceiptRejected { rule: "P6.signer" })
    );
    // A service registered after the refused sets still gets version 2, not the rolled-back version 1.
    let late = ServiceDecl {
        resource: rid("acme-shop"),
        service: "late".into(),
        placement: vn_services::script::ScriptPlacement::Singleton,
        partitions: 1,
        methods: vec![vn_services::script::MethodDecl {
            name: "m".into(),
            callers: vn_services::Callers::of(&[CallerKind::Sim]),
            mutating: false,
            fenced: false,
            receipt: None,
            binds: Vec::new(),
            resources: vn_services::script::ResourceAcl::ANY,
            args_path: None,
        }],
    };
    w.host.register(late).unwrap();
    assert_eq!(w.host.keyset_version(), Some(T0 - 30_000));
    // gateway 11 (still listed) keeps working.
    let r = w.mint('b', 9, 90, AUD, &buy_record("apple", 1.0), w.wall.get());
    w.host
        .set_sessions(Rc::new(Sessions(HashMap::from([(9, NodeId::new(11))]))));
    let c = client_buy(&mut w, Some(r), buy_args("apple", 1.0), 90);
    assert_eq!(text(&run_one(&mut w, c)), format!("bought for 90 {EVENT}"));
}

#[test]
fn p6_without_a_receipt_a_service_never_asserts_a_player() {
    let mut w = world();
    let orders = w.orders.clone();
    let mut c = w.call(&orders, b"k", "echo", Vec::new());
    c.caller.player = Some(PlayerId::new(70).unwrap());
    assert_eq!(
        text(&run_one(&mut w, c)),
        "echo:nil",
        "asserted player dropped (F-5)"
    );
    let r = w.mint('a', 7, 70, AUD, &buy_record("x", 1.0), w.wall.get());
    let mut c = w.call(&orders, b"k", "echo", Vec::new());
    c.caller.player = Some(PlayerId::new(70).unwrap());
    c.receipt = Some(r);
    assert_eq!(
        text(&run_one(&mut w, c)),
        "echo:70",
        "a verified receipt asserts its player"
    );
}

// ---- P4 ------------------------------------------------------------------------------------------------------------

#[test]
fn p4_fenced_methods_are_admitted_by_the_service_runtime_before_invoking() {
    let mut w = world();
    let bank = w.bank.clone();
    let ped = EntityId::new(31).unwrap();
    let a = SpaceRef::BASE;
    let b = SpaceRef::new(SpaceId::new(4).unwrap(), SpaceKind::Instance).unwrap();
    let key = ScopedKey {
        resource: rid("acme-shop"),
        key: LeaseKey::new("route/4").unwrap(),
    };
    let lease = match w.authority.mutate_now(Mutation {
        call: [7u8; 16],
        key: key.clone(),
        actor: Actor {
            entity: ped,
            space: a,
        },
        op: Op::Acquire {
            holder: Holder::Entity {
                anchor: ped,
                group: vec![ped],
            },
            ttl: Duration::from_secs(60),
            cooldown: Duration::ZERO,
        },
    }) {
        Answer::Granted(l) => l,
        other => panic!("{other:?}"),
    };
    let fenced = |w: &mut World, lease: Option<FencedLease>, space: SpaceRef| {
        let mut c = w.call(&bank, b"", "collect", Vec::new());
        c.caller.entity = Some(ped);
        c.caller.space = Some(space);
        c.fence = lease;
        run_one(w, c)
    };
    // The holder in the active Space: admitted once per call.
    assert_eq!(
        text(&fenced(&mut w, Some(lease.clone()), a)),
        format!("collected 1 epoch {}", lease.epoch.get())
    );
    // The same entity's copy in another Space (split or stale copy): refused before the handler runs.
    assert_eq!(
        fenced(&mut w, Some(lease.clone()), b),
        Err(ServiceError::FenceRefused)
    );
    // A stale epoch; no fence at all; a lease of another resource.
    let mut old = lease.clone();
    old.epoch = vn_types::FenceEpoch::new(lease.epoch.get() - 1);
    assert_eq!(
        fenced(&mut w, Some(old), a),
        Err(ServiceError::FenceRefused)
    );
    assert_eq!(fenced(&mut w, None, a), Err(ServiceError::FenceRefused));
    let mut foreign = lease.clone();
    foreign.resource = rid("other-res");
    assert_eq!(
        fenced(&mut w, Some(foreign), a),
        Err(ServiceError::FenceRefused)
    );
    assert_eq!(w.host.stats().fences_refused, 4);
    assert_eq!(
        text(&fenced(&mut w, Some(lease.clone()), a)),
        format!("collected 2 epoch {}", lease.epoch.get())
    );
}

/// Regression (wave 4): a method that is not `fenced` got the caller's fence in `ctx.fence` although nothing admitted
/// it, so a handler could take its presence as proof of admission. Only admitted fences reach a handler.
#[test]
fn p4_a_method_that_is_not_fenced_never_sees_an_unadmitted_fence() {
    let mut w = world();
    let bank = w.bank.clone();
    let mut c = w.call(&bank, b"", "peek", Vec::new());
    c.fence = Some(FencedLease {
        resource: rid("acme-shop"),
        key: LeaseKey::new("route/4").unwrap(),
        epoch: vn_types::FenceEpoch::new(999),
    });
    assert_eq!(text(&run_one(&mut w, c)), "false");
}

// ---- declarations ---------------------------------------------------------------------------------------------------

#[test]
fn declarations_must_match_the_manifest_and_stay_bounded() {
    let m = Manifest::parse(MANIFEST).unwrap();
    let ok = parse_declarations(&m, DECLS.as_bytes(), 1024).unwrap();
    let orders: &ServiceDecl = ok.iter().find(|d| d.service == "orders").unwrap();
    assert_eq!(orders.partitions, 1024);
    assert_eq!(orders.method("buy").unwrap().binds.len(), 2);
    assert_eq!(
        ok.iter().find(|d| d.service == "bank").unwrap().partitions,
        1
    );
    let missing = r#"{ "version": 1, "services": { "orders": { "methods": [ { "name": "a", "callers": ["sim"] } ] } } }"#;
    assert!(
        parse_declarations(&m, missing.as_bytes(), 8).is_err(),
        "bank undeclared"
    );
    let extra = DECLS.replace("\"bank\"", "\"vault\"");
    assert!(parse_declarations(&m, extra.as_bytes(), 8).is_err());
    let bind_without_receipt = DECLS.replace("\"receipt\": \"acme:shop/types.buy-request\", ", "");
    assert!(parse_declarations(&m, bind_without_receipt.as_bytes(), 8).is_err());
    let no_callers = DECLS.replace("\"callers\": [\"sim\"] },", "\"callers\": [] },");
    assert!(parse_declarations(&m, no_callers.as_bytes(), 8).is_err());
    assert!(parse_declarations(&m, &vec![b' '; 70_000], 8).is_err());
    assert!(parse_declarations(&m, b"{", 8).is_err());
}
