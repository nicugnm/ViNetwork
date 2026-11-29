// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end gateway flows: sessions, client-event routing and caps, interest with 1,000 candidates, frame budget
//! and the 20 Hz / 30 Hz decoupling, authority gaps, quarantine hand-off and I1 containment.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::*;
use crate::authority::tests::{World, record, signed_change, token, world};
use crate::authority::{AuthorityLink, Ed25519Verifier};
use crate::events::{EventSchema, encode_event};
use crate::mirror::{EntityFlags, SpawnIn, UpdateIn};
use crate::partition::tests::grid;
use vn_types::AuthorityEpoch;

const GW: NodeId = NodeId::new(900);
const W: WorldId = WorldId::new(42);

struct H {
    gw: Gateway,
    w: World,
    t0: Instant,
}

fn schema(
    type_id: u16,
    target: EventTarget,
    max_bytes: usize,
    rate: f64,
    burst: f64,
    attest: bool,
) -> EventSchema {
    EventSchema {
        type_id,
        name: format!("test/ev{type_id}"),
        target,
        max_bytes,
        rate: Rate::new(rate, burst),
        attest,
    }
}

fn registry() -> EventRegistry {
    let mut r = EventRegistry::new();
    r.register(schema(1, EventTarget::Sim, 64, 10.0, 10.0, false))
        .unwrap();
    r.register(schema(
        2,
        EventTarget::Service {
            service: "acme/shop".into(),
        },
        32,
        5.0,
        5.0,
        false,
    ))
    .unwrap();
    r.register(schema(3, EventTarget::Sim, 16, 50.0, 50.0, true))
        .unwrap();
    r.register(schema(4, EventTarget::Sim, 8, 1000.0, 1000.0, false))
        .unwrap();
    r
}

fn verifier(w: &World) -> Ed25519Verifier {
    Ed25519Verifier {
        cm_key: w.verifier.cm_key,
        cell_keys: w.verifier.cell_keys.clone(),
        ..Ed25519Verifier::default()
    }
}

fn harness() -> H {
    let w = world();
    let t0 = Instant::now();
    let mut gw = Gateway::new(
        GatewayConfig::new(GW, W),
        registry(),
        Box::new(verifier(&w)),
        Box::new(NoTickets),
        [9u8; 32],
        t0,
    );
    // 4 × 4 Cells of 256 m: cell id = column·4 + row + 1.
    let p = grid(4, 256.0);
    let cells: Vec<_> = (1..=16).map(|i| *p.get(CellId::new(i)).unwrap()).collect();
    gw.on_partition(
        &PartitionUpdate {
            version: 1,
            upsert: cells,
            remove: vec![],
        },
        t0,
    );
    H { gw, w, t0 }
}

fn sid(i: u64) -> SessionId {
    SessionId::new(i).unwrap()
}
fn eid(i: u64) -> EntityId {
    EntityId::new(i).unwrap()
}
fn addr(i: u16) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, 1], 20_000 + i))
}

fn hello() -> Hello {
    Hello {
        proto_minor: 0,
        features: 0,
        build: "test".into(),
        adapter_id: 1,
        adapter_version: 1,
        schema_hash: [0; 32],
        reported_k: None,
    }
}

impl H {
    fn at(&self, ms: u64) -> Instant {
        self.t0 + Duration::from_millis(ms)
    }

    fn bind(&mut self, conn: u64, session: u64, now: Instant) {
        self.gw
            .on_connected(ConnId(conn), sid(session), addr(conn as u16), now);
        self.gw.on_hello(ConnId(conn), hello(), now);
        let fx = self.gw.drain_effects();
        assert!(
            fx.iter()
                .any(|e| matches!(e, Effect::SessionBind { session: s, .. } if *s == sid(session)))
        );
        self.gw.on_session_bind(
            ConnId(conn),
            BindResult::Bound {
                player: PlayerId::new(1000 + session).unwrap(),
                class_k: 128,
            },
            now,
        );
    }

    fn spawn_in(
        &self,
        cell: u32,
        e: u64,
        pos: Vec3,
        controller: Option<u64>,
        now_tick: u64,
    ) -> CellDeltaIn {
        CellDeltaIn {
            sender: token(cell),
            sender_node: NodeId::new(cell),
            tick: Tick::new(now_tick),
            spawns: vec![SpawnIn {
                entity: eid(e),
                epoch: AuthorityEpoch::new(1),
                archetype: 7,
                position: pos,
                velocity: Vec3::ZERO,
                heading: 0,
                flags: EntityFlags {
                    player: controller.is_some(),
                    ..EntityFlags::default()
                },
                controller: controller.map(sid),
                owner: controller.map(sid),
            }],
            updates: vec![],
            despawns: vec![],
            authority: vec![],
        }
    }

    /// Places `session`'s player entity `e` in `cell` at `pos` and answers the resulting authority fetch.
    fn place(&mut self, session: u64, e: u64, cell: u32, pos: Vec3, now: Instant) {
        let d = self.spawn_in(cell, e, pos, Some(session), 1);
        self.gw.on_cell_delta(&d, now);
        assert_eq!(self.gw.player_entity(sid(session)), Some(eid(e)));
        self.gw.tick(now);
        let fx = self.gw.drain_effects();
        assert!(
            fx.iter()
                .any(|x| matches!(x, Effect::AuthorityFetch(f) if f.entity == eid(e))),
            "unseen player entity is fetched: {fx:?}"
        );
        self.gw
            .on_authority_record(&record(&self.w, eid(e), 1, cell), now);
        assert_eq!(
            self.gw.authority().holder(eid(e)).unwrap().holder,
            CellId::new(cell)
        );
    }

    fn batches(fx: &[Effect]) -> Vec<&ClientBatch> {
        fx.iter()
            .filter_map(|e| match e {
                Effect::ToCell(b) => Some(b),
                _ => None,
            })
            .collect()
    }

    fn security_types(&mut self) -> Vec<&'static str> {
        self.gw.security.flush_all();
        self.gw
            .security
            .drain()
            .into_iter()
            .map(|e| e.event.ty)
            .collect()
    }
}

#[test]
fn session_lifecycle_bind_refused_invalid_timeout_duplicate() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    assert_eq!(h.gw.session_count(), 1);
    // The Welcome goes out in the client's first frame.
    h.gw.poll_frames(t + Duration::from_millis(60));
    let fx = h.gw.drain_effects();
    let welcome = fx.iter().find_map(|e| match e {
        Effect::Send { conn, frame } if *conn == ConnId(1) => Some(frame.clone()),
        _ => None,
    });
    let welcome = welcome.expect("frame with Welcome");
    assert_eq!(
        welcome.messages.first().map(|(c, m)| (*c, m[0])),
        Some((Channel::Control, 1))
    );
    // Duplicate session id on another connection: refused.
    h.gw.on_connected(ConnId(2), sid(1), addr(2), t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: ConnId(2),
        reason: CloseReason::Duplicate
    }));
    // T12 refusal: closed without a security event.
    h.gw.on_connected(ConnId(3), sid(3), addr(3), t);
    h.gw.on_hello(ConnId(3), hello(), t);
    h.gw.on_session_bind(ConnId(3), BindResult::Refused, t);
    let fx = h.gw.drain_effects();
    assert!(fx.contains(&Effect::Disconnect {
        conn: ConnId(3),
        reason: CloseReason::BindRefused
    }));
    assert!(
        h.security_types().is_empty(),
        "T12 refusal raises no security event"
    );
    // T4 failure: closed with one.
    h.gw.on_connected(ConnId(4), sid(4), addr(4), t);
    h.gw.on_hello(ConnId(4), hello(), t);
    h.gw.on_session_bind(ConnId(4), BindResult::Invalid, t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: ConnId(4),
        reason: CloseReason::BindInvalid
    }));
    assert_eq!(h.security_types(), vec!["net.handshake_reject"]);
    // No Hello within 10 s.
    h.gw.on_connected(ConnId(5), sid(5), addr(5), t);
    h.gw.tick(t + Duration::from_secs(5));
    h.gw.tick(t + Duration::from_secs(11));
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: ConnId(5),
        reason: CloseReason::Timeout
    }));
    assert_eq!(h.gw.session_count(), 1);
}

#[test]
fn client_events_route_to_the_owning_cell_with_attribution() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(250.0, 100.0, 0.0), t);
    h.gw.on_message(ConnId(1), Channel::Events, &encode_event(1, b"hello"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let b = H::batches(&fx);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].cell, CellId::new(1));
    assert_eq!(b[0].lease_epoch, LeaseEpoch::new(1));
    assert_eq!(b[0].gateway, GW);
    let item = &b[0].items[0];
    assert_eq!(item.attribution.session, sid(1));
    assert_eq!(item.attribution.slot, h.gw.session(ConnId(1)).unwrap().slot);
    assert_eq!(
        item.attribution.digest,
        normalised_digest(InputKind::Event(1), b"hello")
    );
    assert_eq!(item.player, PlayerId::new(1001).ok());
    assert_eq!(
        item.kind,
        ItemKind::Event {
            type_id: 1,
            payload: b"hello".to_vec()
        }
    );

    // Handoff 1 → 5 on the +1 path (signed Offer, in bounds, reachable): events follow the entity.
    let mut d = h.spawn_in(5, 999, Vec3::new(300.0, 10.0, 0.0), None, 3);
    d.spawns.clear();
    d.authority.push(signed_change(
        &h.w,
        eid(100),
        2,
        1,
        5,
        Vec3::new(260.0, 100.0, 0.0),
        3,
    ));
    h.gw.on_cell_delta(&d, t);
    assert_eq!(
        h.gw.authority().holder(eid(100)).unwrap().holder,
        CellId::new(5)
    );
    h.gw.on_message(ConnId(1), Channel::Events, &encode_event(1, b"after"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let b = H::batches(&fx);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].cell, CellId::new(5));

    // client->service events go to the service router keyed by PlayerId.
    h.gw.on_message(ConnId(1), Channel::Events, &encode_event(2, b"buy"), t);
    let fx = h.gw.drain_effects();
    let svc = fx
        .iter()
        .find_map(|e| match e {
            Effect::ToService(s) => Some(s.clone()),
            _ => None,
        })
        .expect("service event");
    assert_eq!(svc.service, "acme/shop");
    assert_eq!(svc.key, 1001u64.to_le_bytes().to_vec());
    assert_eq!(svc.attribution.session, sid(1));
    assert_eq!(h.gw.stats().events_to_cells, 2);
    assert_eq!(h.gw.stats().events_to_services, 1);
}

#[test]
fn event_caps_types_sizes_rates_attest() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(10.0, 10.0, 0.0), t);
    // Unknown type, oversize payload, truncated envelope: rejected with val/net events.
    h.gw.on_message(ConnId(1), Channel::Events, &encode_event(77, b"x"), t);
    h.gw.on_message(ConnId(1), Channel::Events, &encode_event(1, &[0u8; 65]), t);
    h.gw.on_message(ConnId(1), Channel::Events, &[1], t);
    // Rate: type 1 allows a burst of 10.
    for _ in 0..12 {
        h.gw.on_message(ConnId(1), Channel::Events, &encode_event(1, b"ok"), t);
    }
    // Attest cap: ≤2/s even though the type's own rate is 50/s.
    for _ in 0..4 {
        h.gw.on_message(ConnId(1), Channel::Events, &encode_event(3, b"a"), t);
    }
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let routed: usize = H::batches(&fx).iter().map(|b| b.items.len()).sum();
    assert_eq!(routed, 10 + 2);
    let types = h.security_types();
    assert!(types.contains(&"val.idl_reject"));
    assert!(types.contains(&"net.decode_error"));
    assert!(types.contains(&"net.cap_exceeded"));
    // 3 malformed + 2 over rate + 2 over the attest cap.
    assert_eq!(h.gw.stats().inputs_rejected, 7);
    // A client sending on BULK is kicked (protocol), and a reliable message above 16 KB too.
    h.bind(2, 2, t);
    h.gw.on_message(ConnId(2), Channel::Bulk, b"x", t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: ConnId(2),
        reason: CloseReason::Protocol
    }));
    h.bind(3, 3, t);
    h.gw.on_message(ConnId(3), Channel::Events, &vec![0u8; 16 * 1024 + 1], t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: ConnId(3),
        reason: CloseReason::Protocol
    }));
}

#[test]
fn sustained_excess_kicks_after_ten_seconds() {
    let mut h = harness();
    h.bind(1, 1, h.t0);
    // 200 datagrams per second: the first 120 pass, then drops every 5 ms; kick at 10 s of sustained excess.
    let mut kicked = None;
    for ms in (0..12_000u64).step_by(5) {
        let now = h.at(ms);
        h.gw.on_datagram(ConnId(1), 100, now);
        if h.gw.drain_effects().contains(&Effect::Disconnect {
            conn: ConnId(1),
            reason: CloseReason::CapExceeded,
        }) {
            kicked = Some(ms);
            break;
        }
    }
    let ms = kicked.expect("kicked");
    // Drops start when the 120-datagram burst is spent at 200 pps against a 60/s refill (≈857 ms); the kick
    // follows 10 s of uninterrupted excess.
    assert!((10_800..=10_900).contains(&ms), "{ms}");
    assert!(h.security_types().contains(&"net.cap_exceeded"));
}

#[test]
fn inputs_wait_for_an_authority_gap_then_route_or_expire() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(250.0, 100.0, 0.0), t);
    // Three transfers happen outside our view; the fourth arrives as a jump: a gap, no security event.
    let mut d = h.spawn_in(14, 999, Vec3::ZERO, None, 300);
    d.spawns.clear();
    d.authority.push(signed_change(
        &h.w,
        eid(100),
        5,
        13,
        14,
        Vec3::new(800.0, 300.0, 0.0),
        300,
    ));
    h.gw.on_cell_delta(&d, t);
    assert!(h.gw.authority().holder(eid(100)).is_none());
    // An event now waits.
    h.gw.on_message(ConnId(1), Channel::Events, &encode_event(1, b"wait"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert!(H::batches(&fx).is_empty());
    assert!(
        fx.iter()
            .any(|e| matches!(e, Effect::AuthorityFetch(f) if f.entity == eid(100)))
    );
    // The cell manager answers: holder 14, epoch 5. The buffered event routes there.
    h.gw.on_authority_record(
        &record(&h.w, eid(100), 5, 14),
        t + Duration::from_millis(100),
    );
    h.gw.tick(t + Duration::from_millis(100));
    let fx = h.gw.drain_effects();
    let b = H::batches(&fx);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].cell, CellId::new(14));
    assert!(
        h.security_types().is_empty(),
        "gaps and fetches raise no security event"
    );
    // Another gap; this time no answer arrives within 2 s: the input expires (at-most-once, §5.2).
    let mut d = h.spawn_in(15, 999, Vec3::ZERO, None, 400);
    d.spawns.clear();
    d.authority.push(signed_change(
        &h.w,
        eid(100),
        9,
        3,
        15,
        Vec3::new(800.0, 600.0, 0.0),
        400,
    ));
    h.gw.on_cell_delta(&d, t + Duration::from_millis(200));
    h.gw.on_message(
        ConnId(1),
        Channel::Events,
        &encode_event(1, b"late"),
        t + Duration::from_millis(200),
    );
    h.gw.tick(t + Duration::from_millis(2300));
    assert!(H::batches(&h.gw.drain_effects()).is_empty());
    assert_eq!(h.gw.stats().inputs_expired, 1);
}

#[test]
fn forged_plus_one_raises_an_event_and_captures_nothing() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(250.0, 100.0, 0.0), t);
    let mut c = signed_change(&h.w, eid(100), 2, 5, 5, Vec3::new(260.0, 100.0, 0.0), 2);
    c.previous = CellId::new(1); // correct previous, but signed by the claimant itself
    assert!(matches!(c.link, AuthorityLink::Offer(_)));
    let mut d = h.spawn_in(5, 999, Vec3::ZERO, None, 2);
    d.spawns.clear();
    d.authority.push(c);
    h.gw.on_cell_delta(&d, t);
    h.gw.on_message(ConnId(1), Channel::Events, &encode_event(1, b"x"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert!(H::batches(&fx).is_empty(), "nothing routed to the claimant");
    assert!(h.security_types().contains(&"repl.pair_violation"));
    // The cell manager confirms the true holder; the waiting event goes there.
    h.gw.on_authority_record(&record(&h.w, eid(100), 1, 1), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert_eq!(H::batches(&fx)[0].cell, CellId::new(1));
}

#[test]
fn owner_updates_only_for_owned_entities_and_rate_limited() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(10.0, 10.0, 0.0), t);
    // Another entity nearby that the session does not own.
    let d = h.spawn_in(1, 200, Vec3::new(20.0, 10.0, 0.0), None, 2);
    h.gw.on_cell_delta(&d, t);
    let t = t + Duration::from_millis(300); // next interest selection
    h.gw.tick(t);
    let _ = h.gw.drain_effects();
    let s = h.gw.session(ConnId(1)).unwrap();
    let own_slot = s.view.slot_of(eid(100)).expect("own entity in view");
    let other_slot = s.view.slot_of(eid(200)).expect("other entity in view");
    let owner_msg = |slot: ClientSlot, seq: u16| {
        let mut m = vec![0u8];
        m.extend_from_slice(&slot.pack12().to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&seq.to_le_bytes());
        m.extend_from_slice(&[0xAB; 20]);
        m
    };
    for seq in 0..40u16 {
        h.gw.on_message(ConnId(1), Channel::OwnerInput, &owner_msg(own_slot, seq), t);
    }
    h.gw.on_message(ConnId(1), Channel::OwnerInput, &owner_msg(other_slot, 1), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let items: Vec<&BatchItem> = H::batches(&fx)
        .iter()
        .flat_map(|b| b.items.iter())
        .collect();
    assert_eq!(items.len(), 33, "up_hz × 1.1 burst");
    assert!(
        items
            .iter()
            .all(|i| matches!(&i.kind, ItemKind::Owner { entity, .. } if *entity == eid(100)))
    );
    assert!(h.security_types().contains(&"val.ownership_revoked"));
}

#[test]
fn interest_over_1000_candidates_fills_k_within_budget() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    let centre = Vec3::new(512.0, 512.0, 0.0);
    h.place(1, 1, 11, centre, t); // cell 11: x 512..768, y 512..768
    // 1,000 other entities on a spiral out to ~600 m, each reported by the Cell that contains it.
    let p = h.gw.partition().clone();
    let mut spawned_in_map = 0;
    let mut within_r = 0;
    for i in 0..1000u64 {
        let r = 5.0 + i as f32 * 0.6;
        let a = i as f32 * 2.399_963;
        let pos = Vec3::new(centre.x + r * a.cos(), centre.y + r * a.sin(), 0.0);
        // The 4 × 4 map is 1,024 m wide; the outer spiral leaves it and has no Cell.
        let Some(cell) = p.cell_at(SpaceId::BASE, pos) else {
            continue;
        };
        let d = h.spawn_in(cell.cell.get(), 10 + i, pos, None, 2);
        h.gw.on_cell_delta(&d, t);
        spawned_in_map += 1;
        if r <= 400.0 {
            within_r += 1;
        }
    }
    assert_eq!(h.gw.mirror().len(), spawned_in_map + 1);
    assert!(
        spawned_in_map > 800 && within_r > 600,
        "{spawned_in_map} {within_r}"
    );
    // Subscriptions cover the Cells within R + 25 + 100 m.
    h.gw.tick(t);
    let subs = h.gw.subscriptions();
    assert!(subs.contains(&CellId::new(11)));
    assert!(subs.len() >= 4);
    // Run 8 s of world ticks (30 Hz) and frames (20 Hz).
    let mut max_frame = 0usize;
    let mut spawned = 0usize;
    for ms in (0..8000u64).step_by(5) {
        let now = h.at(ms);
        if ms % 33 == 0 {
            h.gw.tick(now);
        }
        h.gw.poll_frames(now);
        for e in h.gw.drain_effects() {
            if let Effect::Send { conn, frame } = e {
                assert_eq!(conn, ConnId(1));
                max_frame = max_frame.max(frame.total());
                spawned += frame
                    .messages
                    .iter()
                    .filter(|(c, m)| *c == Channel::Control && m[0] == 2)
                    .count();
            }
        }
    }
    let s = h.gw.session(ConnId(1)).unwrap();
    assert_eq!(s.view.len(), 128, "K = 128");
    assert_eq!(spawned, 128, "every visible entity was spawned once");
    assert!(max_frame <= 1638, "frame budget: {max_frame}");
    for v in s.view.visible() {
        assert!(v.distance <= 425.0);
    }
}

#[test]
fn frames_are_20_hz_regardless_of_the_30_hz_tick() {
    let mut h = harness();
    let t = h.t0;
    for c in 1..=3u64 {
        h.bind(c, c, t);
        h.place(c, 100 + c, 1, Vec3::new(10.0 * c as f32, 10.0, 0.0), t);
    }
    let _ = h.gw.drain_effects();
    let mut frames = std::collections::HashMap::<ConnId, Vec<Instant>>::new();
    // 2 s with Cell deltas at 30 Hz for the first second only, frames polled every 1 ms.
    for ms in 0..2000u64 {
        let now = h.at(ms);
        if ms < 1000 && ms % 33 == 0 {
            let tick = ms / 33 + 2;
            let d = CellDeltaIn {
                sender: token(1),
                sender_node: NodeId::new(1),
                tick: Tick::new(tick),
                spawns: vec![],
                updates: (1..=3)
                    .map(|c| UpdateIn {
                        entity: eid(100 + c),
                        position: Vec3::new(10.0 * c as f32 + ms as f32 / 1000.0, 10.0, 0.0),
                        velocity: Vec3::new(1.0, 0.0, 0.0),
                        heading: 0,
                        owner: None,
                    })
                    .collect(),
                despawns: vec![],
                authority: vec![],
            };
            h.gw.on_cell_delta(&d, now);
            h.gw.tick(now);
        }
        h.gw.poll_frames(now);
        for e in h.gw.drain_effects() {
            if let Effect::Send { conn, .. } = e {
                frames.entry(conn).or_default().push(now);
            }
        }
    }
    assert_eq!(h.gw.stats().frames, 3 * 40, "40 frames per client in 2 s");
    for (conn, times) in frames {
        let gaps: Vec<Duration> = times.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(
            gaps.iter()
                .all(|g| *g >= Duration::from_millis(49) && *g <= Duration::from_millis(51)),
            "{conn:?}: {gaps:?}"
        );
    }
}

#[test]
fn fault_report_quarantines_attributed_sessions_and_drops_the_digest() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.bind(2, 2, t);
    h.place(1, 101, 1, Vec3::new(10.0, 10.0, 0.0), t);
    h.place(2, 102, 1, Vec3::new(20.0, 10.0, 0.0), t);
    let poison = encode_event(1, b"poison");
    h.gw.on_message(ConnId(1), Channel::Events, &poison, t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let item = H::batches(&fx)[0].items[0].clone();
    // The Cell faulted applying it and reports the attribution back.
    h.gw.on_fault_report(
        &FaultReport {
            cell: CellId::new(1),
            sessions: vec![item.attribution.session],
            digest: Some(item.attribution.digest),
        },
        t,
    );
    let fx = h.gw.drain_effects();
    assert!(fx.contains(&Effect::Disconnect {
        conn: ConnId(1),
        reason: CloseReason::Quarantine
    }));
    assert!(fx.iter().any(|e| matches!(e, Effect::SessionClosed { session, reason: CloseReason::Quarantine, .. } if *session == sid(1))));
    assert!(
        h.gw.session(ConnId(2)).is_some(),
        "only the attributed session"
    );
    assert!(h.security_types().contains(&"flt.quarantine"));
    // F-7: the same input from another session is dropped for 30 min; other inputs pass.
    h.gw.on_message(ConnId(2), Channel::Events, &poison, t);
    h.gw.on_message(ConnId(2), Channel::Events, &encode_event(1, b"fine"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let items: Vec<_> = H::batches(&fx)
        .iter()
        .flat_map(|b| b.items.clone())
        .collect();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].kind,
        ItemKind::Event {
            type_id: 1,
            payload: b"fine".to_vec()
        }
    );
}

#[test]
fn a_panic_in_one_item_drops_only_that_connection() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.bind(2, 2, t);
    h.place(1, 101, 1, Vec3::new(10.0, 10.0, 0.0), t);
    h.place(2, 102, 1, Vec3::new(20.0, 10.0, 0.0), t);
    h.gw.inject_panic_type = Some(4);
    h.gw.on_message(ConnId(1), Channel::Events, &encode_event(4, b"boom"), t);
    let fx = h.gw.drain_effects();
    assert!(fx.contains(&Effect::Disconnect {
        conn: ConnId(1),
        reason: CloseReason::Panic
    }));
    assert_eq!(h.gw.stats().panics, 1);
    assert!(h.security_types().contains(&"flt.quarantine"));
    // The other session keeps working.
    h.gw.on_message(ConnId(2), Channel::Events, &encode_event(1, b"ok"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert_eq!(H::batches(&fx).len(), 1);
}

#[test]
fn rebind_candidate_supersede_and_promotion_through_the_gateway() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    let conn_tag = u64::from(h.gw.session(ConnId(1)).unwrap().slot.index);
    // Pre-AEAD: wrong conn_tag or generation are refused with net.rebind_reject.
    assert!(matches!(
        h.gw.on_rebind_precheck(sid(1), conn_tag + 1, 0, 10, t),
        RebindOutcome::Dropped(_)
    ));
    assert!(matches!(
        h.gw.on_rebind_precheck(sid(1), conn_tag, 3, 10, t),
        RebindOutcome::Dropped(_)
    ));
    assert_eq!(
        h.gw.on_rebind_precheck(sid(1), conn_tag, 0, 10, t),
        RebindOutcome::Proceed
    );
    let a = addr(50);
    let b = addr(51);
    h.gw.on_rebind_verified(sid(1), a, 7, 10, 160, t);
    let fx = h.gw.drain_effects();
    let first = fx.iter().find_map(|e| match e {
        Effect::PathChallenge { addr, value, .. } => Some((*addr, *value)),
        _ => None,
    });
    let (to_a, value_a) = first.expect("challenge to the candidate");
    assert_eq!(to_a, a);
    // A newer REBIND from b supersedes a.
    assert_eq!(
        h.gw.on_rebind_precheck(sid(1), conn_tag, 0, 11, t),
        RebindOutcome::Proceed
    );
    h.gw.on_rebind_verified(sid(1), b, 8, 11, 160, t);
    let fx = h.gw.drain_effects();
    let value_b = fx
        .iter()
        .find_map(|e| match e {
            Effect::PathChallenge { addr, value, .. } if *addr == b => Some(*value),
            _ => None,
        })
        .expect("challenge to b");
    // a's echo no longer promotes; b's does.
    h.gw.on_path_response(ConnId(1), a, 7, value_a, t);
    assert!(
        !h.gw
            .drain_effects()
            .iter()
            .any(|e| matches!(e, Effect::PathPromoted { .. }))
    );
    // Retransmitted challenges follow the 0 / 250 / 750 ms schedule.
    h.gw.tick(t + Duration::from_millis(260));
    assert!(
        h.gw.drain_effects()
            .iter()
            .any(|e| matches!(e, Effect::PathChallenge { addr, .. } if *addr == b))
    );
    h.gw.on_path_response(ConnId(1), b, 8, value_b, t + Duration::from_millis(300));
    let fx = h.gw.drain_effects();
    assert!(fx.contains(&Effect::PathPromoted {
        conn: ConnId(1),
        from: addr(1),
        to: b,
        generation: 1
    }));
    let types = h.security_types();
    assert!(types.contains(&"net.rebind_reject"));
    assert!(types.contains(&"net.rebind_supersede"));
    assert!(types.contains(&"net.path_promote_fail"));
}
