// SPDX-License-Identifier: MIT OR Apache-2.0
//! The guarantees the `economy-safely` example relies on (sdk/examples/economy-safely, non-normative; ADR-0004 §e
//! with an HTTP service in place of a database plugin), end to end through the real `egress` broker, the P4 lease
//! authority (`vn-services`) and an owner service that follows the example's README with the reference receipt
//! verifier (`vn-receipt`):
//!
//! - a click buys at most once: a lost reply retried under the same `Idempotency-Key` gets the stored answer, the same
//!   receipt under a fresh key is a replay (P3, P6);
//! - expired, cross-audience and missing receipts are refused, and the service takes the player, item and count from
//!   the verified record only (no amount ever comes from a script);
//! - a route pays once per lease epoch: of a holder forced across two Spaces only the copy in the active Space gets
//!   past `egress`'s admission (nothing is sent for the other), a stale runner is refused by `egress`, and a call
//!   admitted just before its runner lost the lease (RES-5) is refused by the service's fence floor (P4);
//! - balances are conserved: money moves only by the service's own price and payout tables.

mod common;

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{PUBLIC_A, Pki, RoutingConnector, ScriptedResolver, pki};
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method, Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use vn_egress::net::BoxFuture;
use vn_egress::{
    BrokerConfig, Caller, CredentialStore, Destination, EgressBroker, EgressError, EgressPolicy,
    FenceAdmission, HttpRequest, Principal, PrincipalPolicy,
};
use vn_receipt::{
    GatewayKey, KeySet, MintRequest, Minter, Spend, Verifier, VerifierConfig, WallAndMono,
};
use vn_runtime_core::value::{MapKey, Value};
use vn_runtime_core::wire;
use vn_services::PartitionId;
use vn_services::fence::{
    Actor, Answer, AuthorityConfig, Holder, LeaseAuthority, Mutation, Op, ScopedKey,
};
use vn_services::fence_host::{LocalAuthority, MemJournal, MonotonicClock, admit_fenced};
use vn_types::{
    EntityId, FencedLease, LeaseEpoch, LeaseKey, NodeId, PlayerId, ResourceId, SessionId, SpaceId,
    SpaceKind, SpaceRef, Tick, WorldId,
};

const WORLD: WorldId = WorldId::new(42);
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const AUDIENCE: &str = "https://economy.owner.example";
const RES: &str = "example-economy-safely";
// Receipt v2 (contracts revision 4.4 package rule): the event ids lie in the resource's own package.
const BUY: &str = "example:economy-safely/types.buy-request";
const DELIVER: &str = "example:economy-safely/types.deliver";
/// The service's own tables (the script never sends an amount).
const CATALOG: &[(&str, i64)] = &[("apple", 5)];
const PAYOUTS: &[(i64, i64)] = &[(4, 50)];

// ---- the owner's service (README "The owner's service: what it must do") ------------------------------------------

struct OwnerClock {
    wall_ms: u64,
    mono_ms: u64,
}

struct Owner {
    verifier: Verifier,
    started: Instant,
    clock: Arc<Mutex<OwnerClock>>,
    /// Idempotency key → the stored response body.
    responses: HashMap<String, (u16, String)>,
    /// Lease key → the highest epoch seen.
    floors: HashMap<String, u64>,
    /// (lease key, epoch) already paid.
    paid: HashSet<(String, u64)>,
    balances: HashMap<u64, i64>,
    treasury: i64,
    effects: Vec<String>,
}

fn field<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    let Value::Map(entries) = v else {
        return None;
    };
    let key = MapKey::str(k);
    entries.iter().find(|(kk, _)| *kk == key).map(|(_, v)| v)
}

fn text(v: &Value, k: &str) -> Option<String> {
    match field(v, k)? {
        Value::String(b) => String::from_utf8(b.clone()).ok(),
        _ => None,
    }
}

fn number(v: &Value, k: &str) -> Option<i64> {
    match field(v, k)? {
        Value::Number(n) => Some(*n as i64),
        _ => None,
    }
}

/// base64url without padding (egress's `VN-Receipt` encoding).
fn b64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        });
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// `VN-Fence: <resource>/<percent-encoded key>;epoch=<n>` → (lease key, epoch).
fn parse_fence(f: &str) -> Option<(String, u64)> {
    let (k, e) = f.rsplit_once(";epoch=")?;
    Some((k.to_owned(), e.parse().ok()?))
}

impl Owner {
    fn now(&self) -> WallAndMono {
        let c = self.clock.lock().unwrap();
        WallAndMono {
            wall_ms: c.wall_ms,
            mono: self.started + Duration::from_millis(c.mono_ms),
        }
    }

    /// Step 6: the movement commits together with the stored response for the idempotency key.
    fn commit(&mut self, idem: String, status: u16, body: &str) -> (u16, String) {
        self.responses.insert(idem, (status, body.to_owned()));
        (status, body.to_owned())
    }

    fn handle(&mut self, method: &Method, path: &str, h: &HeaderMap) -> (u16, String) {
        if *method != Method::POST {
            return (405, String::new());
        }
        let header = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(str::to_owned);
        // 1. Idempotency: a key seen before gets its stored response, unchanged, with 200.
        let Some(idem) = header("idempotency-key") else {
            return (400, "idempotency key required".into());
        };
        if let Some((_, body)) = self.responses.get(&idem) {
            return (200, body.clone());
        }
        // 2. Receipt: signature, audience, freshness, single use; player and fields from the verified record only.
        let event = match path {
            "/v1/purchases" => BUY,
            "/v1/deliveries" => DELIVER,
            _ => return (404, String::new()),
        };
        let Some(env) = header("vn-receipt").and_then(|s| b64url(&s)) else {
            return (403, "P6.missing".into());
        };
        let now = self.now();
        let expect = Spend {
            event_type: event,
            bound_gateway: None,
            player: None,
            spend_as: None,
        };
        let v = match self.verifier.verify(&env, &expect, now) {
            Ok(v) => v,
            Err(e) => return (403, e.rule().to_owned()),
        };
        let Ok(rec) = wire::decode_value(&v.record) else {
            return (400, "record".into());
        };
        let player = v.player.get();
        if event == BUY {
            // 4. Amounts from the service's own catalog; 5. balances never go negative.
            let (Some(item), Some(count)) = (text(&rec, "item"), number(&rec, "count")) else {
                return self.commit(idem, 422, "bad record");
            };
            let Some(price) = CATALOG.iter().find(|(i, _)| *i == item).map(|(_, p)| *p) else {
                return self.commit(idem, 422, "unknown item");
            };
            let cost = price * count;
            let bal = self.balances.get(&player).copied().unwrap_or(0);
            if bal < cost {
                return self.commit(idem, 402, "declined");
            }
            self.balances.insert(player, bal - cost);
            self.treasury += cost;
            self.effects.push(format!("buy {player} {item} x{count}"));
            return self.commit(idem, 201, "purchased");
        }
        // 3. Fence: refuse an epoch below the highest seen, and pay one route once per epoch.
        let Some((key, epoch)) = header("vn-fence").and_then(|f| parse_fence(&f)) else {
            return (409, "fence required".into());
        };
        let floor = self.floors.get(&key).copied().unwrap_or(0);
        if epoch < floor || self.paid.contains(&(key.clone(), epoch)) {
            return self.commit(idem, 409, "not-your-job");
        }
        self.floors.insert(key.clone(), epoch);
        let Some(route) = number(&rec, "route") else {
            return self.commit(idem, 422, "bad record");
        };
        let Some(pay) = PAYOUTS.iter().find(|(r, _)| *r == route).map(|(_, p)| *p) else {
            return self.commit(idem, 422, "unknown route");
        };
        self.paid.insert((key, epoch));
        self.treasury -= pay;
        *self.balances.entry(player).or_insert(0) += pay;
        self.effects
            .push(format!("deliver {player} route {route} epoch {epoch}"));
        self.commit(idem, 201, "delivered")
    }
}

async fn owner_server(pki: &Pki, owner: Arc<Mutex<Owner>>) -> SocketAddr {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pki.chain.clone(), pki.key.clone_key())
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let owner = owner.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let (status, body) =
                        owner
                            .lock()
                            .unwrap()
                            .handle(req.method(), req.uri().path(), req.headers());
                    async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    addr
}

// ---- egress admission over the lease authority (what vn-server wires) ---------------------------------------------

/// `egress`'s P4 admission: the caller's acting entity and Space, admitted by the lease authority.
struct LeaseAdmission(Arc<LocalAuthority>);

impl FenceAdmission for LeaseAdmission {
    fn admit<'a>(&'a self, caller: &'a Caller, lease: &'a FencedLease) -> BoxFuture<'a, bool> {
        let (Some(vn_bus::msg::Actor::Entity(entity)), Some(space)) = (caller.actor, caller.space)
        else {
            return Box::pin(async { false });
        };
        admit_fenced(self.0.as_ref(), lease.clone(), entity, space)
    }
}

/// An admission that already happened: stands for a call admitted at the authority just before its runner lost the
/// lease, landing at the service late (RES-5: ≤1 op per (key, epoch, slot), ≤20 s late).
struct AlreadyAdmitted;

impl FenceAdmission for AlreadyAdmitted {
    fn admit<'a>(&'a self, _c: &'a Caller, _l: &'a FencedLease) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

// ---- the world ----------------------------------------------------------------------------------------------------

struct World {
    broker: EgressBroker,
    late: EgressBroker,
    owner: Arc<Mutex<Owner>>,
    clock: Arc<Mutex<OwnerClock>>,
    gateway: Minter,
    authority: Arc<LocalAuthority>,
    rid: ResourceId,
}

impl World {
    async fn start() -> World {
        let root = SigningKey::from_bytes(&[1; 32]);
        let gateway = Minter::new(WORLD, NodeId::new(10), &[10; 32]);
        let clock = Arc::new(Mutex::new(OwnerClock {
            wall_ms: T0,
            // The owner's verifier has been up for a minute (past its start window).
            mono_ms: 60_000,
        }));
        let keyset = KeySet {
            version: T0,
            keys: vec![GatewayKey {
                gateway: NodeId::new(10),
                key: gateway.public_key(),
                not_before_ms: T0 - DAY,
                not_after_ms: T0 + DAY,
            }],
        }
        .sign(&root)
        .unwrap();
        let started = Instant::now();
        let mut verifier = Verifier::new(
            VerifierConfig::new(WORLD, AUDIENCE, root.verifying_key().to_bytes()),
            started,
        );
        verifier.install_keyset(&keyset, T0).unwrap();
        let owner = Arc::new(Mutex::new(Owner {
            verifier,
            started,
            clock: clock.clone(),
            responses: HashMap::new(),
            floors: HashMap::new(),
            paid: HashSet::new(),
            balances: HashMap::from([(70, 100), (80, 0), (90, 0)]),
            treasury: 1_000,
            effects: Vec::new(),
        }));
        let pki = pki(&["economy.owner.example"]);
        let server = owner_server(&pki, owner.clone()).await;
        let resolver = Arc::new(ScriptedResolver::default());
        resolver.set("economy.owner.example", &[&[PUBLIC_A]]);
        let connector = Arc::new(RoutingConnector::new(server));
        let rid = ResourceId::new(RES).unwrap();
        let policy = || {
            let mut p = EgressPolicy::default();
            p.set(
                Principal::Resource(rid.clone()),
                PrincipalPolicy {
                    rate_per_s: 1_000,
                    burst: 1_000,
                    ..PrincipalPolicy::allow([Destination::parse(AUDIENCE).unwrap()])
                },
            )
            .unwrap();
            p
        };
        let journal = Arc::new(MemJournal::new());
        let authority = Arc::new(LocalAuthority::new(
            LeaseAuthority::new(AuthorityConfig {
                partitions: 2,
                ..AuthorityConfig::default()
            }),
            journal.clone(),
            Arc::new(MonotonicClock::new(1_000)),
        ));
        for p in 0..2 {
            journal.set_holder(PartitionId(p), LeaseEpoch::new(1));
            assert!(authority.grant_partition(PartitionId(p), LeaseEpoch::new(1)));
        }
        let config = || BrokerConfig {
            roots: Some(pki.roots.clone()),
            ..BrokerConfig::default()
        };
        let broker = EgressBroker::with_seams(
            config(),
            policy(),
            CredentialStore::new(),
            resolver.clone(),
            connector.clone(),
            Arc::new(LeaseAdmission(authority.clone())),
        )
        .unwrap();
        let late = EgressBroker::with_seams(
            config(),
            policy(),
            CredentialStore::new(),
            resolver,
            connector,
            Arc::new(AlreadyAdmitted),
        )
        .unwrap();
        World {
            broker,
            late,
            owner,
            clock,
            gateway,
            authority,
            rid,
        }
    }

    fn advance(&self, ms: u64) {
        let mut c = self.clock.lock().unwrap();
        c.wall_ms += ms;
        c.mono_ms += ms;
    }

    /// The bound gateway signs a receipt for a player's attested click (P6).
    fn click(
        &mut self,
        session: u64,
        player: u64,
        event: &str,
        audience: &str,
        record: &Value,
    ) -> Vec<u8> {
        let rec = wire::encode_value(record, 768).unwrap();
        let wall = self.clock.lock().unwrap().wall_ms;
        self.gateway
            .mint(&MintRequest {
                session: SessionId::new(session).unwrap(),
                player: PlayerId::new(player).unwrap(),
                resource: &self.rid,
                event_type: event,
                audience,
                record: &rec,
                tick: Tick::new(1),
                now_wall_ms: wall,
                lifetime_ms: 30_000,
            })
            .unwrap()
    }

    fn shop(&self) -> Caller {
        Caller::new(Principal::Resource(self.rid.clone()))
    }

    fn runner(&self, ped: EntityId, space: SpaceRef) -> Caller {
        Caller::acting(Principal::Resource(self.rid.clone()), ped, space)
    }

    async fn post(
        &self,
        broker: &EgressBroker,
        path: &str,
        caller: &Caller,
        receipt: Vec<u8>,
        idem: &str,
        fence: Option<FencedLease>,
    ) -> Result<(u16, String), EgressError> {
        let mut req = HttpRequest::get(format!("{AUDIENCE}{path}"));
        req.method = Method::POST;
        req.idempotent = true;
        req.idempotency_key = Some(idem.to_owned());
        req.receipt = Some(Bytes::from(receipt));
        req.fence = fence;
        let r = broker.fetch(caller, req).await?;
        Ok((r.status, String::from_utf8_lossy(&r.body).into_owned()))
    }

    /// `POST /v1/deliveries` with the receipt and `fence: lease`.
    async fn deliver_with(
        &self,
        broker: &EgressBroker,
        caller: &Caller,
        receipt: Vec<u8>,
        idem: &str,
        lease: &FencedLease,
    ) -> Result<(u16, String), EgressError> {
        let fence = Some(lease.clone());
        self.post(broker, "/v1/deliveries", caller, receipt, idem, fence)
            .await
    }

    fn lease(&self, call: u8, op: Op, ped: EntityId, space: SpaceRef) -> Answer {
        self.authority.mutate_now(Mutation {
            call: [call; 16],
            key: ScopedKey {
                resource: self.rid.clone(),
                key: LeaseKey::new("example-economy-safely.route-4").unwrap(),
            },
            actor: Actor { entity: ped, space },
            op,
        })
    }

    fn balance(&self, player: u64) -> i64 {
        self.owner
            .lock()
            .unwrap()
            .balances
            .get(&player)
            .copied()
            .unwrap_or(0)
    }

    fn total(&self) -> i64 {
        let o = self.owner.lock().unwrap();
        o.treasury + o.balances.values().sum::<i64>()
    }
}

fn buy(item: &str, count: f64) -> Value {
    Value::record([("item", Value::str(item)), ("count", Value::Number(count))])
}

fn deliver(route: f64) -> Value {
    Value::record([("route", Value::Number(route))])
}

fn granted(a: Answer) -> FencedLease {
    match a {
        Answer::Granted(l) => l,
        other => panic!("expected a grant, got {other:?}"),
    }
}

/// `durableKey(lease.key, lease.epoch, "deliver")` stand-in: one idempotency key per lease epoch.
fn deliver_key(l: &FencedLease) -> String {
    format!("{}|{}|deliver", l.key.as_str(), l.epoch.get())
}

#[tokio::test]
async fn a_click_buys_once_and_bad_receipts_buy_nothing() {
    let mut w = World::start().await;
    let total = w.total();
    let shop = w.shop();
    // Player 70 clicks "apple x2" (the service prices it: 2 × 5).
    let r = w.click(7, 70, BUY, AUDIENCE, &buy("apple", 2.0));
    let first = w
        .post(&w.broker, "/v1/purchases", &shop, r.clone(), "buy-1", None)
        .await;
    assert_eq!(first.unwrap(), (201, "purchased".to_owned()));
    assert_eq!(w.balance(70), 90);
    // The reply was lost: the retry carries the same key and receipt and gets the stored answer, no second charge.
    let retry = w
        .post(&w.broker, "/v1/purchases", &shop, r.clone(), "buy-1", None)
        .await;
    assert_eq!(retry.unwrap(), (200, "purchased".to_owned()));
    // A compromised script re-spends the click under a fresh key: the receipt is single-use.
    let replay = w
        .post(&w.broker, "/v1/purchases", &shop, r, "buy-2", None)
        .await;
    assert_eq!(replay.unwrap(), (403, "P6.single_use".to_owned()));
    // A receipt for another audience (the bank plugin), and an expired one, buy nothing.
    let other = w.click(7, 70, BUY, "plugin:acme-bank/shop", &buy("apple", 1.0));
    let cross = w
        .post(&w.broker, "/v1/purchases", &shop, other, "buy-3", None)
        .await;
    assert_eq!(cross.unwrap(), (403, "P6.audience".to_owned()));
    let old = w.click(7, 70, BUY, AUDIENCE, &buy("apple", 1.0));
    w.advance(32_001);
    let expired = w
        .post(&w.broker, "/v1/purchases", &shop, old, "buy-4", None)
        .await;
    assert_eq!(expired.unwrap(), (403, "P6.exp".to_owned()));
    // A receipt of another event (a delivery click) cannot pay for a purchase.
    let wrong = w.click(7, 70, DELIVER, AUDIENCE, &deliver(4.0));
    let mismatch = w
        .post(&w.broker, "/v1/purchases", &shop, wrong, "buy-5", None)
        .await;
    assert_eq!(mismatch.unwrap(), (403, "P6.event".to_owned()));
    // The service's own rule: player 80 cannot afford it.
    let poor = w.click(8, 80, BUY, AUDIENCE, &buy("apple", 1.0));
    let declined = w
        .post(&w.broker, "/v1/purchases", &shop, poor, "buy-6", None)
        .await;
    assert_eq!(declined.unwrap(), (402, "declined".to_owned()));
    assert_eq!(w.balance(70), 90);
    assert_eq!(w.balance(80), 0);
    assert_eq!(w.total(), total, "balances are conserved");
    assert_eq!(
        w.owner.lock().unwrap().effects,
        vec!["buy 70 apple x2".to_owned()]
    );
}

#[tokio::test]
async fn a_route_pays_once_per_epoch_only_to_the_holder_in_the_active_space() {
    let mut w = World::start().await;
    let total = w.total();
    let (ped80, ped90) = (EntityId::new(800).unwrap(), EntityId::new(900).unwrap());
    let a = SpaceRef::new(SpaceId::new(2).unwrap(), SpaceKind::Instance).unwrap();
    let b = SpaceRef::new(SpaceId::new(3).unwrap(), SpaceKind::Instance).unwrap();
    // Player 80's ped takes the route-4 job at the depot in Space 2.
    let job = granted(w.lease(
        1,
        Op::Acquire {
            holder: Holder::Entity {
                anchor: ped80,
                group: vec![ped80],
            },
            ttl: Duration::from_secs(900),
            cooldown: Duration::ZERO,
        },
        ped80,
        a,
    ));
    let idem = deliver_key(&job);
    // The holder is forced across two Spaces (a copy of the ped in Space 3 too); both copies deliver.
    let (in_a, in_b) = (w.runner(ped80, a), w.runner(ped80, b));
    let r_b = w.click(8, 80, DELIVER, AUDIENCE, &deliver(4.0));
    let from_b = w.deliver_with(&w.broker, &in_b, r_b, &idem, &job).await;
    assert_eq!(
        from_b,
        Err(EgressError::StaleLease),
        "refused outside the active Space"
    );
    let r_a = w.click(8, 80, DELIVER, AUDIENCE, &deliver(4.0));
    let from_a = w
        .deliver_with(&w.broker, &in_a, r_a.clone(), &idem, &job)
        .await;
    assert_eq!(from_a.unwrap(), (201, "delivered".to_owned()));
    assert_eq!(w.balance(80), 50);
    // A lost reply retried: the stored answer, paid once.
    let retry = w.deliver_with(&w.broker, &in_a, r_a, &idem, &job).await;
    assert_eq!(retry.unwrap(), (200, "delivered".to_owned()));
    assert_eq!(w.balance(80), 50);
    // Player 80 releases; player 90 takes the job: a higher epoch.
    assert_eq!(
        w.lease(2, Op::Release { epoch: job.epoch }, ped80, a),
        Answer::Released
    );
    let job2 = granted(w.lease(
        3,
        Op::Acquire {
            holder: Holder::Entity {
                anchor: ped90,
                group: vec![ped90],
            },
            ttl: Duration::from_secs(900),
            cooldown: Duration::ZERO,
        },
        ped90,
        a,
    ));
    assert!(job2.epoch > job.epoch);
    let r90 = w.click(9, 90, DELIVER, AUDIENCE, &deliver(4.0));
    let runner90 = w.runner(ped90, a);
    let paid = w
        .deliver_with(&w.broker, &runner90, r90, &deliver_key(&job2), &job2)
        .await;
    assert_eq!(paid.unwrap(), (201, "delivered".to_owned()));
    // The stale runner tries the old epoch again with a fresh click: egress refuses before sending ...
    let stale = w.click(8, 80, DELIVER, AUDIENCE, &deliver(4.0));
    let refused = w
        .deliver_with(&w.broker, &in_a, stale.clone(), "late-1", &job)
        .await;
    assert_eq!(refused, Err(EgressError::StaleLease));
    // ... and a call admitted just before the release that lands late (RES-5) is refused by the fence floor.
    let landed = w.deliver_with(&w.late, &in_a, stale, "late-2", &job).await;
    assert_eq!(landed.unwrap(), (409, "not-your-job".to_owned()));
    assert_eq!(w.balance(80), 50);
    assert_eq!(w.balance(90), 50);
    assert_eq!(w.total(), total, "balances are conserved");
    let effects = w.owner.lock().unwrap().effects.clone();
    assert_eq!(effects.len(), 2, "one payout per epoch: {effects:?}");
}
