// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end gateway flows: sessions, client-event routing and caps, interest with 1,000 candidates, frame budget
//! and the 20 Hz / 30 Hz decoupling, authority gaps, quarantine hand-off and I1 containment.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::*;
use crate::authority::tests::{World, record_for, signed_change, token, world};
use crate::authority::{AuthorityLink, Ed25519Verifier};
use crate::encode::{OwnerRecord, encode_owner_chunk, kinematics};
use crate::events::{EventSchema, encode_event};
use crate::mirror::{EntityFlags, SpawnIn, UpdateIn};
use crate::partition::tests::grid;
use vn_proto::control::{decode_message, open_envelope, types as ctl};
use vn_types::codec::SchemaVersion;
use vn_types::{AuthorityEpoch, ClientSlot};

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
        version: SchemaVersion::new(1),
    }
}

/// Script event type ids live in `0x3000..=0x6FFF` (vn-proto registry); tests name them 1, 2, 3 …
const fn ty(i: u16) -> u16 {
    0x3000 + i
}

/// A client event on the wire (vn-proto B1 envelope, version 1).
fn ev(i: u16, payload: &[u8]) -> Vec<u8> {
    encode_event(ty(i), SchemaVersion::new(1), payload)
}

/// The transport handle of test connection `i`.
fn cid(i: u64) -> ClientId {
    ClientId::new(u32::try_from(i).unwrap(), 0)
}

/// Token user data naming this world and `session` (T4).
fn ud(session: u64) -> [u8; 256] {
    VnUserData {
        world_id: W,
        session_id: sid(session),
        proto_minor: 0,
        group: 0,
    }
    .encode()
}

fn registry() -> EventRegistry {
    let mut r = EventRegistry::new();
    r.register(schema(ty(1), EventTarget::Sim, 64, 10.0, 10.0, false))
        .unwrap();
    r.register(schema(
        ty(2),
        EventTarget::Service {
            service: "acme/shop".into(),
        },
        32,
        5.0,
        5.0,
        false,
    ))
    .unwrap();
    r.register(schema(ty(3), EventTarget::Sim, 16, 50.0, 50.0, true))
        .unwrap();
    r.register(schema(ty(4), EventTarget::Sim, 8, 1000.0, 1000.0, false))
        .unwrap();
    r
}

fn verifier(w: &World) -> Ed25519Verifier {
    Ed25519Verifier {
        cm_key: w.verifier.cm_key,
        cell_keys: w.verifier.cell_keys.clone(),
        node_keys: w.verifier.node_keys.clone(),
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
        build: 1,
        adapter_id: BoundedString::try_from("mock").unwrap(),
        adapter_version: 1,
        schema_hash: [0; 32],
    }
}

impl H {
    fn at(&self, ms: u64) -> Instant {
        self.t0 + Duration::from_millis(ms)
    }

    fn bind(&mut self, conn: u64, session: u64, now: Instant) {
        self.gw.on_connected(
            cid(conn),
            sid(session),
            addr(conn as u16),
            &ud(session),
            now,
        );
        // The Hello arrives as a CONTROL message (vn-proto envelope).
        let hello_msg = vn_proto::control::seal_envelope(&hello()).unwrap();
        self.gw
            .on_message(cid(conn), ChannelId::Control, &hello_msg, now);
        let fx = self.gw.drain_effects();
        assert!(
            fx.iter()
                .any(|e| matches!(e, Effect::SessionBind { session: s, .. } if *s == sid(session)))
        );
        self.gw.on_session_bind(
            cid(conn),
            BindResult::Bound {
                player: PlayerId::new(1000 + session).unwrap(),
                class_k: 128,
            },
            None,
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
                ownership_epoch: vn_types::OwnershipEpoch::ZERO,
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
        let req = fx
            .iter()
            .find_map(|x| match x {
                Effect::AuthorityFetch(f) if f.entity == eid(e) => Some(f.request),
                _ => None,
            })
            .unwrap_or_else(|| panic!("unseen player entity is fetched: {fx:?}"));
        self.gw
            .on_authority_record(&record_for(&self.w, req, eid(e), 1, cell), now);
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
        Effect::Send { conn, frame } if *conn == cid(1) => Some(frame.clone()),
        _ => None,
    });
    let welcome = welcome.expect("frame with Welcome");
    let (ch, msg) = welcome.messages.first().unwrap();
    assert_eq!(*ch, ChannelId::Control);
    let w = decode_message::<Welcome>(&open_envelope(msg).unwrap()).unwrap();
    assert_eq!(w.ticket(), None, "no REBIND configured: all-zero ticket");
    assert_eq!(w.up_hz, 20);
    // A token for another world (or another session) is refused at CONNECTED (T4).
    let mut other = ud(9);
    other[4] ^= 1;
    h.gw.on_connected(cid(9), sid(9), addr(9), &other, t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(9),
        reason: CloseReason::UserData
    }));
    h.gw.on_connected(cid(9), sid(9), addr(9), &ud(8), t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(9),
        reason: CloseReason::UserData
    }));
    assert_eq!(h.security_types(), vec!["net.handshake_reject"]);
    // Duplicate session id on another connection: refused.
    h.gw.on_connected(cid(2), sid(1), addr(2), &ud(1), t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(2),
        reason: CloseReason::Duplicate
    }));
    // T12 refusal: closed without a security event.
    h.gw.on_connected(cid(3), sid(3), addr(3), &ud(3), t);
    h.gw.on_hello(cid(3), hello(), t);
    h.gw.on_session_bind(cid(3), BindResult::Refused, None, t);
    let fx = h.gw.drain_effects();
    assert!(fx.contains(&Effect::Disconnect {
        conn: cid(3),
        reason: CloseReason::BindRefused
    }));
    assert!(
        h.security_types().is_empty(),
        "T12 refusal raises no security event"
    );
    // T4 failure: closed with one.
    h.gw.on_connected(cid(4), sid(4), addr(4), &ud(4), t);
    h.gw.on_hello(cid(4), hello(), t);
    h.gw.on_session_bind(cid(4), BindResult::Invalid, None, t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(4),
        reason: CloseReason::BindInvalid
    }));
    assert_eq!(h.security_types(), vec!["net.handshake_reject"]);
    // No Hello within 10 s.
    h.gw.on_connected(cid(5), sid(5), addr(5), &ud(5), t);
    h.gw.tick(t + Duration::from_secs(5));
    h.gw.tick(t + Duration::from_secs(11));
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(5),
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
    h.gw.on_message(cid(1), ChannelId::Events, &ev(1, b"hello"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let b = H::batches(&fx);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].cell, CellId::new(1));
    assert_eq!(b[0].lease_epoch, LeaseEpoch::new(1));
    assert_eq!(b[0].gateway, GW);
    let item = &b[0].items[0];
    assert_eq!(item.attribution.session, sid(1));
    assert_eq!(item.attribution.slot, h.gw.session(cid(1)).unwrap().slot);
    assert_eq!(
        item.attribution.digest,
        normalised_digest(InputKind::Event(ty(1)), b"hello")
    );
    assert_eq!(item.player, PlayerId::new(1001).ok());
    assert_eq!(
        item.kind,
        ItemKind::Event {
            type_id: ty(1),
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
    h.gw.on_message(cid(1), ChannelId::Events, &ev(1, b"after"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let b = H::batches(&fx);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].cell, CellId::new(5));

    // client->service events go to the service router keyed by PlayerId.
    h.gw.on_message(cid(1), ChannelId::Events, &ev(2, b"buy"), t);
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
    h.gw.on_message(cid(1), ChannelId::Events, &ev(77, b"x"), t);
    h.gw.on_message(cid(1), ChannelId::Events, &ev(1, &[0u8; 65]), t);
    h.gw.on_message(cid(1), ChannelId::Events, &[1], t);
    // Rate: type 1 allows a burst of 10.
    for _ in 0..12 {
        h.gw.on_message(cid(1), ChannelId::Events, &ev(1, b"ok"), t);
    }
    // Attest cap: ≤2/s even though the type's own rate is 50/s.
    for _ in 0..4 {
        h.gw.on_message(cid(1), ChannelId::Events, &ev(3, b"a"), t);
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
    h.gw.on_message(cid(2), ChannelId::Bulk, b"x", t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(2),
        reason: CloseReason::Protocol
    }));
    h.bind(3, 3, t);
    h.gw.on_message(cid(3), ChannelId::Events, &vec![0u8; 16 * 1024 + 1], t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(3),
        reason: CloseReason::Protocol
    }));
}

#[test]
fn sustained_excess_kicks_after_ten_seconds() {
    // Packet-level caps (pps, bytes, OWNER/INPUT bytes) are vn-net's (tests in core/vn-net/tests/ratelimit.rs);
    // the gateway's own sustained-excess rule covers per-type IDL rates and attest caps above the transport.
    let mut h = harness();
    h.bind(1, 1, h.t0);
    h.place(1, 100, 1, Vec3::new(10.0, 10.0, 0.0), h.t0);
    // Type 1 allows 10/s (burst 10); 50 events per second keep it over the rate continuously.
    let mut kicked = None;
    for ms in (0..12_000u64).step_by(20) {
        let now = h.at(ms);
        h.gw.on_message(cid(1), ChannelId::Events, &ev(1, b"spam"), now);
        if h.gw.drain_effects().contains(&Effect::Disconnect {
            conn: cid(1),
            reason: CloseReason::CapExceeded,
        }) {
            kicked = Some(ms);
            break;
        }
    }
    let ms = kicked.expect("kicked");
    // Drops start once the burst of 10 is spent (≈250 ms at 50/s against a 10/s refill); the kick follows 10 s of
    // uninterrupted excess.
    assert!((10_000..=10_400).contains(&ms), "{ms}");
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
    h.gw.on_message(cid(1), ChannelId::Events, &ev(1, b"wait"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert!(H::batches(&fx).is_empty());
    let req = fx
        .iter()
        .find_map(|e| match e {
            Effect::AuthorityFetch(f) if f.entity == eid(100) => Some(f.request),
            _ => None,
        })
        .expect("fetch emitted for gap");
    // The cell manager answers: holder 14, epoch 5. The buffered event routes there.
    h.gw.on_authority_record(
        &record_for(&h.w, req, eid(100), 5, 14),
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
        cid(1),
        ChannelId::Events,
        &ev(1, b"late"),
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
    c.previous = Some(CellId::new(1)); // correct previous, but signed by the claimant itself
    assert!(matches!(c.link, AuthorityLink::Committed(_)));
    let mut d = h.spawn_in(5, 999, Vec3::ZERO, None, 2);
    d.spawns.clear();
    d.authority.push(c);
    h.gw.on_cell_delta(&d, t);
    h.gw.on_message(cid(1), ChannelId::Events, &ev(1, b"x"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert!(H::batches(&fx).is_empty(), "nothing routed to the claimant");
    assert!(h.security_types().contains(&"repl.pair_violation"));
    let req = fx
        .iter()
        .find_map(|e| match e {
            Effect::AuthorityFetch(f) if f.entity == eid(100) => Some(f.request),
            _ => None,
        })
        .expect("fetch emitted after violation");
    // The cell manager confirms the true holder; the waiting event goes there.
    h.gw.on_authority_record(&record_for(&h.w, req, eid(100), 1, 1), t);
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
    let s = h.gw.session(cid(1)).unwrap();
    let own_slot = s.view.slot_of(eid(100)).expect("own entity in view");
    let other_slot = s.view.slot_of(eid(200)).expect("other entity in view");
    let q = h.gw.config().kin_quant;
    let state = q
        .quantize(&kinematics(
            Vec3::new(10.5, 10.0, 0.0),
            Vec3::new(1.0, 0.0, 0.0),
            3,
        ))
        .unwrap();
    let owner_chunk = |slot: ClientSlot, seq: u16| {
        encode_owner_chunk(
            &[OwnerRecord {
                slot,
                ownership_epoch: 0,
                owner_seq: seq,
                state,
            }],
            &q,
            1150,
        )
        .unwrap()
    };
    for seq in 0..40u16 {
        h.gw.on_chunk(cid(1), chunk_type::OWNER, &owner_chunk(own_slot, seq), t);
    }
    h.gw.on_chunk(cid(1), chunk_type::OWNER, &owner_chunk(other_slot, 1), t);
    // A malformed OWNER chunk is refused as a decode error, never routed.
    h.gw.on_chunk(cid(1), chunk_type::OWNER, &[1, 0xFF], t);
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
    // The record forwarded to the Cell is the canonical vn-repl keyframe record of the reported state.
    let ItemKind::Owner {
        record, owner_seq, ..
    } = &items[0].kind
    else {
        unreachable!()
    };
    assert_eq!(*owner_seq, 0);
    let mut r = vn_repl::bits::BitReader::new(record);
    assert_eq!(
        vn_repl::delta::decode_kin_delta(&mut r, &q, None).unwrap(),
        state
    );
    let types = h.security_types();
    assert!(types.contains(&"val.ownership_revoked"));
    assert!(types.contains(&"net.decode_error"));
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
                assert_eq!(conn, cid(1));
                max_frame = max_frame.max(frame.total());
                spawned += frame
                    .messages
                    .iter()
                    .filter(|(ch, m)| {
                        *ch == ChannelId::Control
                            && open_envelope(m)
                                .is_ok_and(|e| e.ty == vn_proto::replctl::types::SPAWN)
                    })
                    .count();
            }
        }
    }
    let s = h.gw.session(cid(1)).unwrap();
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
    let mut frames = std::collections::HashMap::<ClientId, Vec<Instant>>::new();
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
                        ownership_epoch: None,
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
    let poison = ev(1, b"poison");
    h.gw.on_message(cid(1), ChannelId::Events, &poison, t);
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
        conn: cid(1),
        reason: CloseReason::Quarantine
    }));
    assert!(fx.iter().any(|e| matches!(e, Effect::SessionClosed { session, reason: CloseReason::Quarantine, .. } if *session == sid(1))));
    assert!(
        h.gw.session(cid(2)).is_some(),
        "only the attributed session"
    );
    assert!(h.security_types().contains(&"flt.quarantine"));
    // F-7: the same input from another session is dropped for 30 min; other inputs pass.
    h.gw.on_message(cid(2), ChannelId::Events, &poison, t);
    h.gw.on_message(cid(2), ChannelId::Events, &ev(1, b"fine"), t);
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
            type_id: ty(1),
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
    h.gw.inject_panic_type = Some(ty(4));
    h.gw.on_message(cid(1), ChannelId::Events, &ev(4, b"boom"), t);
    let fx = h.gw.drain_effects();
    assert!(fx.contains(&Effect::Disconnect {
        conn: cid(1),
        reason: CloseReason::Panic
    }));
    assert_eq!(h.gw.stats().panics, 1);
    assert!(h.security_types().contains(&"flt.quarantine"));
    // The other session keeps working.
    h.gw.on_message(cid(2), ChannelId::Events, &ev(1, b"ok"), t);
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert_eq!(H::batches(&fx).len(), 1);
}

#[test]
fn promotion_sends_a_fresh_route_ticket_and_moves_the_session() {
    // Path validation itself (candidate, supersede, 3×, promotion) is vn-net's (core/vn-net/tests/rebind.rs); the
    // gateway follows the promotion and hands the client its next ticket on CONTROL.
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.gw.poll_frames(t + Duration::from_millis(60));
    let _ = h.gw.drain_effects();
    h.gw.on_path_promoted(cid(1), addr(51), Some([0x5A; 74]));
    assert_eq!(h.gw.session(cid(1)).unwrap().addr, addr(51));
    h.gw.poll_frames(t + Duration::from_millis(200));
    let fx = h.gw.drain_effects();
    let msgs: Vec<_> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Send { frame, .. } => Some(frame.messages.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    let ticket = msgs
        .iter()
        .find_map(|(ch, m)| {
            let env = open_envelope(m).ok()?;
            (*ch == ChannelId::Control && env.ty == ctl::ROUTE_TICKET)
                .then(|| decode_message::<RouteTicketMsg>(&env).ok())
                .flatten()
        })
        .expect("RouteTicket on CONTROL");
    assert_eq!(ticket.ticket, [0x5A; 74]);
}

#[test]
fn control_rules_before_and_after_bind() {
    let mut h = harness();
    let t = h.t0;
    // Before BOUND, events are dropped (no Hello yet), a garbage Hello is a protocol violation.
    h.gw.on_connected(cid(1), sid(1), addr(1), &ud(1), t);
    h.gw.on_message(cid(1), ChannelId::Events, &ev(1, b"early"), t);
    assert_eq!(h.gw.stats().inputs_rejected, 1);
    h.gw.on_message(cid(1), ChannelId::Control, &[0x01, 0x00, 0x01, 0xFF], t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(1),
        reason: CloseReason::Protocol
    }));
    // After BOUND: a second Hello, or a server-only type (Spawn) from the client, is a protocol violation.
    h.bind(2, 2, t);
    let hello2 = vn_proto::control::seal_envelope(&hello()).unwrap();
    h.gw.on_message(cid(2), ChannelId::Control, &hello2, t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(2),
        reason: CloseReason::Protocol
    }));
    h.bind(3, 3, t);
    let spawn = vn_proto::control::seal_envelope(&vn_proto::replctl::Despawn {
        slot: ClientSlot::new(1, 0).unwrap(),
    })
    .unwrap();
    h.gw.on_message(cid(3), ChannelId::Control, &spawn, t);
    assert!(h.gw.drain_effects().contains(&Effect::Disconnect {
        conn: cid(3),
        reason: CloseReason::Protocol
    }));
    // TIMESYNC: the client's clock and interpolation delay are kept and echoed at 2 Hz.
    h.bind(4, 4, t);
    let mut ts = Vec::new();
    ts.extend_from_slice(&777u32.to_le_bytes());
    ts.extend_from_slice(&5u32.to_le_bytes());
    ts.extend_from_slice(&0u16.to_le_bytes());
    ts.push(200); // 400 ms → clamped to 200
    ts.extend_from_slice(&0u32.to_le_bytes());
    h.gw.on_chunk(cid(4), chunk_type::TIMESYNC, &ts, t);
    assert_eq!(
        h.gw.session(cid(4)).unwrap().interp_delay(),
        Duration::from_millis(200)
    );
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert!(fx.iter().any(|e| matches!(
        e,
        Effect::TimeSync { conn, client_time_us: 777, .. } if *conn == cid(4)
    )));
    h.gw.tick(t + Duration::from_millis(100));
    assert!(
        !h.gw
            .drain_effects()
            .iter()
            .any(|e| matches!(e, Effect::TimeSync { conn, .. } if *conn == cid(4))),
        "no faster than every 500 ms"
    );
    // BUDGET capacity hint lowers K, never raises it above the class K.
    h.gw.on_chunk(cid(4), chunk_type::BUDGET, &64u16.to_le_bytes(), t);
    assert_eq!(h.gw.session(cid(4)).unwrap().k, 64);
    h.gw.on_chunk(cid(4), chunk_type::BUDGET, &1000u16.to_le_bytes(), t);
    assert_eq!(h.gw.session(cid(4)).unwrap().k, 128);
}

#[test]
fn snapshots_turn_into_deltas_once_acknowledged() {
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(100.0, 100.0, 0.0), t);
    // A second entity the client does not own, 20 m away (T0: snapshot every frame).
    let d = h.spawn_in(1, 200, Vec3::new(120.0, 100.0, 0.0), None, 1);
    h.gw.on_cell_delta(&d, t);
    let mut ages = Vec::new();
    let mut hist = std::collections::HashMap::new();
    let mut acked = 0u64;
    let mut next_token = 0u64;
    for ms in (0..3000u64).step_by(5) {
        let now = h.at(ms);
        if ms % 33 == 0 {
            let d = CellDeltaIn {
                sender: token(1),
                sender_node: NodeId::new(1),
                tick: Tick::new(ms / 33 + 2),
                spawns: vec![],
                updates: [100u64, 200]
                    .iter()
                    .map(|&e| UpdateIn {
                        entity: eid(e),
                        position: Vec3::new(e as f32 + ms as f32 / 500.0, 100.0, 0.0),
                        velocity: Vec3::new(2.0, 0.0, 0.0),
                        heading: 0,
                        owner: None,
                        ownership_epoch: None,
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
            if let Effect::Send { conn, frame } = e {
                for sc in &frame.snapshots {
                    // Decode the chunk the way the client does (records are not self-delimiting).
                    let q = h.gw.config().kin_quant;
                    let mut r = vn_repl::bits::BitReader::new(&sc.records);
                    for _ in 0..sc.count {
                        let hdr = vn_repl::delta::RecordHeader::decode(&mut r).unwrap();
                        let base = hist
                            .entry(hdr.slot)
                            .or_insert_with(vn_repl::delta::ReceivedHistory::new)
                            .baseline(Tick::new(u64::from(sc.tick)), hdr.baseline_age)
                            .unwrap();
                        let st =
                            vn_repl::delta::decode_kin_delta(&mut r, &q, base.as_ref()).unwrap();
                        hist.get_mut(&hdr.slot)
                            .unwrap()
                            .insert(Tick::new(u64::from(sc.tick)), st);
                        ages.push(hdr.baseline_age);
                    }
                    r.finish().unwrap();
                    // An ideal client: every chunk is acknowledged.
                    next_token += 1;
                    h.gw.on_snapshot_sent(conn, sc.id, Some(SendToken(next_token)));
                    h.gw.on_delivered(conn, SendToken(next_token));
                    acked += 1;
                }
            }
        }
    }
    // Two entities at their tier rates (T1/T2 for slow movers, ADR-0003 §D9) for 3 s.
    assert!(ages.len() >= 30, "{}", ages.len());
    assert_eq!(ages[0], 0, "first record is a keyframe");
    let deltas = ages.iter().filter(|a| **a > 0).count();
    assert!(
        deltas * 10 >= ages.len() * 8,
        "≥80% deltas: {deltas}/{}",
        ages.len()
    );
    assert!(ages.iter().all(|a| *a <= 31));
    assert_eq!(h.gw.stats().snapshots_acked, acked);
    assert_eq!(h.gw.session(cid(1)).unwrap().acked_snapshots(), acked);
}

/// The replication CONTROL messages `conn` received in `fx`, decoded: `(type, slot, epoch or flags)`.
fn replctl_msgs(fx: &[Effect], conn: ClientId) -> Vec<(u16, ClientSlot, u16)> {
    use vn_proto::replctl::{OwnershipGrant, OwnershipRevoke, Spawn};
    fx.iter()
        .filter_map(|e| match e {
            Effect::Send { conn: c, frame } if *c == conn => Some(frame.messages.clone()),
            _ => None,
        })
        .flatten()
        .filter(|(ch, _)| *ch == ChannelId::Control)
        .filter_map(|(_, m)| {
            let env = open_envelope(&m).ok()?;
            if let Ok(s) = decode_message::<Spawn>(&env) {
                return Some((env.ty.get(), s.slot, u16::from(s.flags)));
            }
            if let Ok(g) = decode_message::<OwnershipGrant>(&env) {
                return Some((env.ty.get(), g.slot, g.ownership_epoch));
            }
            if let Ok(r) = decode_message::<OwnershipRevoke>(&env) {
                return Some((env.ty.get(), r.slot, r.ownership_epoch));
            }
            None
        })
        .collect()
}

#[test]
fn ownership_grants_follow_spawns_and_owner_changes_and_gate_owner_records() {
    use vn_proto::replctl::types as rc;
    use vn_types::OwnershipEpoch;
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(10.0, 10.0, 0.0), t);
    let pos = Vec3::new(20.0, 10.0, 0.0);
    let d = h.spawn_in(1, 200, pos, None, 2);
    h.gw.on_cell_delta(&d, t);
    let t = t + Duration::from_millis(300);
    h.gw.tick(t);
    h.gw.poll_frames(t);
    let fx = h.gw.drain_effects();
    let s = h.gw.session(cid(1)).unwrap();
    let own = s.view.slot_of(eid(100)).unwrap();
    let other = s.view.slot_of(eid(200)).unwrap();
    let msgs = replctl_msgs(&fx, cid(1));
    // Own avatar: Spawn(SELF|OWNED) then OwnershipGrant at the Cell's epoch, in that order; the other entity: a
    // plain Spawn and no grant.
    let spawn_at = msgs
        .iter()
        .position(|m| m.0 == rc::SPAWN.get() && m.1 == own)
        .unwrap();
    let grant_at = msgs
        .iter()
        .position(|m| *m == (rc::OWNERSHIP_GRANT.get(), own, 0))
        .unwrap();
    assert!(spawn_at < grant_at, "{msgs:?}");
    assert!(
        msgs.iter()
            .any(|m| m.0 == rc::SPAWN.get() && m.1 == other && m.2 == 0)
    );
    assert!(!msgs.iter().any(|m| m.0 != rc::SPAWN.get() && m.1 == other));

    let update = |tick: u64, owner: Option<Option<u64>>, epoch: Option<u16>| CellDeltaIn {
        sender: token(1),
        sender_node: NodeId::new(1),
        tick: Tick::new(tick),
        spawns: vec![],
        updates: vec![UpdateIn {
            entity: eid(200),
            position: pos,
            velocity: Vec3::ZERO,
            heading: 0,
            owner: owner.map(|o| o.map(sid)),
            ownership_epoch: epoch.map(OwnershipEpoch::new),
        }],
        despawns: vec![],
        authority: vec![],
    };
    let next = |h: &mut H, d: CellDeltaIn, ms: u64| {
        let at = t + Duration::from_millis(ms);
        h.gw.on_cell_delta(&d, at);
        h.gw.poll_frames(at);
        replctl_msgs(&h.gw.drain_effects(), cid(1))
    };
    // The Cell grants entity 200 to session 1 at epoch 3: one OwnershipGrant, sent as the change arrives.
    let m = next(&mut h, update(3, Some(Some(1)), Some(3)), 400);
    assert_eq!(m, vec![(rc::OWNERSHIP_GRANT.get(), other, 3)]);
    // The same delta again changes nothing: no duplicate grant.
    let m = next(&mut h, update(3, Some(Some(1)), Some(3)), 500);
    assert!(m.is_empty(), "{m:?}");

    // OWNER records must echo the granted epoch; a stale one is dropped silently (in-flight before a re-grant).
    let q = h.gw.config().kin_quant;
    let state = q.quantize(&kinematics(pos, Vec3::ZERO, 0)).unwrap();
    let chunk = |epoch: u16| {
        encode_owner_chunk(
            &[OwnerRecord {
                slot: other,
                ownership_epoch: epoch,
                owner_seq: 1,
                state,
            }],
            &q,
            1150,
        )
        .unwrap()
    };
    let at = t + Duration::from_millis(550);
    let rejected = h.gw.stats().inputs_rejected;
    h.gw.on_chunk(cid(1), chunk_type::OWNER, &chunk(2), at);
    assert_eq!(h.gw.stats().inputs_rejected, rejected + 1);
    let accepted = h.gw.stats().owner_updates;
    h.gw.on_chunk(cid(1), chunk_type::OWNER, &chunk(3), at);
    assert_eq!(h.gw.stats().owner_updates, accepted + 1);
    assert!(!h.security_types().contains(&"val.ownership_revoked"));

    // A re-grant to the same owner (epoch only) is a new grant.
    let m = next(&mut h, update(4, None, Some(4)), 600);
    assert_eq!(m, vec![(rc::OWNERSHIP_GRANT.get(), other, 4)]);
    // Revocation: OwnershipRevoke naming the epoch the client holds; its OWNER records are refused from now on.
    let m = next(&mut h, update(5, Some(None), Some(5)), 700);
    assert_eq!(m, vec![(rc::OWNERSHIP_REVOKE.get(), other, 4)]);
    let at = t + Duration::from_millis(750);
    h.gw.on_chunk(cid(1), chunk_type::OWNER, &chunk(4), at);
    assert!(h.security_types().contains(&"val.ownership_revoked"));
    // Nothing more to revoke.
    let m = next(&mut h, update(6, Some(None), Some(6)), 800);
    assert!(m.is_empty(), "{m:?}");
}

/// T4code-10: the Cell's ladder messages reach the client. A Correction from the entity's verified holder goes out
/// on CONTROL as `replctl::Correction` for the slot and the granted epoch; one from a Cell that does not hold the
/// entity, or for another ownership epoch, is refused. A revoke and a re-grant from the holder become
/// `OwnershipRevoke`/`OwnershipGrant`; a Kick from the holder disconnects the session.
#[test]
fn cell_session_control_reaches_the_client_only_from_the_holder() {
    use vn_proto::replctl::{Correction, types as rc};
    use vn_types::OwnershipEpoch;
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(10.0, 10.0, 0.0), t);
    let t = t + Duration::from_millis(300);
    h.gw.tick(t);
    h.gw.poll_frames(t);
    let _ = h.gw.drain_effects();
    let slot =
        h.gw.session(cid(1))
            .unwrap()
            .view
            .slot_of(eid(100))
            .unwrap();
    let kin = kinematics(Vec3::new(12.0, 10.0, 0.0), Vec3::new(1.0, 0.0, 0.0), 0);
    let correction = |epoch: u16| CellControl::Correction {
        session: sid(1),
        entity: eid(100),
        ownership_epoch: OwnershipEpoch::new(epoch),
        owner_seq: 41,
        kin,
    };
    let corrections = |fx: &[Effect]| -> Vec<Correction> {
        fx.iter()
            .filter_map(|e| match e {
                Effect::Send { conn, frame } if *conn == cid(1) => Some(frame.messages.clone()),
                _ => None,
            })
            .flatten()
            .filter(|(ch, _)| *ch == ChannelId::Control)
            .filter_map(|(_, m)| {
                let env = open_envelope(&m).ok()?;
                (env.ty == rc::CORRECTION).then(|| decode_message::<Correction>(&env).ok())?
            })
            .collect()
    };
    let flush = |h: &mut H, ms: u64| {
        let at = t + Duration::from_millis(ms);
        h.gw.poll_frames(at);
        h.gw.drain_effects()
    };
    // From a Cell that is not the verified holder: refused, nothing sent.
    let refused = h.gw.stats().cell_controls_refused;
    assert!(!h.gw.on_cell_control(token(2), &correction(0), t));
    assert_eq!(h.gw.stats().cell_controls_refused, refused + 1);
    // For an epoch the client does not hold: refused.
    assert!(!h.gw.on_cell_control(token(1), &correction(7), t));
    assert!(corrections(&flush(&mut h, 400)).is_empty());
    // From the holder at the granted epoch: one CONTROL Correction with the slot, epoch, sequence and state.
    assert!(h.gw.on_cell_control(token(1), &correction(0), t));
    let sent = corrections(&flush(&mut h, 500));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        (sent[0].slot, sent[0].ownership_epoch, sent[0].owner_seq),
        (slot, 0, 41)
    );
    let q = h.gw.config().kin_quant;
    let expected = canonical_record(&q, &q.quantize(&kin).unwrap());
    assert_eq!(sent[0].record.as_slice(), expected.as_slice());

    // Revoke, then re-grant at a later epoch, from the holder.
    assert!(h.gw.on_cell_control(
        token(1),
        &CellControl::OwnershipRevoke {
            session: sid(1),
            entity: eid(100),
        },
        t
    ));
    let m = replctl_msgs(&flush(&mut h, 600), cid(1));
    assert_eq!(m, vec![(rc::OWNERSHIP_REVOKE.get(), slot, 0)]);
    assert!(!h.gw.on_cell_control(
        token(3),
        &CellControl::OwnershipGrant {
            session: sid(1),
            entity: eid(100),
            epoch: OwnershipEpoch::new(2),
        },
        t
    ));
    assert!(h.gw.on_cell_control(
        token(1),
        &CellControl::OwnershipGrant {
            session: sid(1),
            entity: eid(100),
            epoch: OwnershipEpoch::new(2),
        },
        t
    ));
    let m = replctl_msgs(&flush(&mut h, 700), cid(1));
    assert_eq!(m, vec![(rc::OWNERSHIP_GRANT.get(), slot, 2)]);

    // A Kick from a non-holder is refused; from the holder it disconnects with a security event.
    let kick = CellControl::Kick {
        session: sid(1),
        reason: "V8.vel".to_owned(),
    };
    assert!(!h.gw.on_cell_control(token(2), &kick, t));
    assert!(h.gw.session(cid(1)).is_some());
    assert!(h.gw.on_cell_control(token(1), &kick, t));
    let fx = h.gw.drain_effects();
    assert!(
        fx.iter()
            .any(|e| matches!(e, Effect::Disconnect { conn, .. } if *conn == cid(1))),
        "{fx:?}"
    );
    assert!(h.security_types().contains(&"val.kick"));
}

#[test]
fn script_events_are_declared_validated_rate_limited_and_routed_and_the_resource_list_follows_welcome()
 {
    use crate::scripts::ScriptRegistry;
    use vn_runtime_core::schema::{
        Direction, EventSchema as Declared, Field, FieldType, RecordSchema,
    };
    use vn_runtime_core::value::Value;
    use vn_runtime_core::wire::{self, ResourceEntry, ResourceList, ScriptEvent};

    let res = vn_types::ResourceId::new("acme-app").unwrap();
    let say = Declared::new(
        "acme:app/types.say",
        Direction::ClientToSim,
        1,
        2,
        64,
        RecordSchema::new(
            "say",
            vec![Field::new("text", FieldType::String { max_len: 8 })],
        ),
    )
    .unwrap();
    let line = Declared::new(
        "acme:app/types.line",
        Direction::SimToClient,
        0,
        0,
        64,
        RecordSchema::new(
            "line",
            vec![Field::new("text", FieldType::String { max_len: 8 })],
        ),
    )
    .unwrap();
    let events = vec![say, line];
    let mut h = harness();
    let t = h.t0;
    h.gw.set_script_events(ScriptRegistry::from_declared([(&res, events.as_slice())]));
    let list = ResourceList {
        origin: "https://127.0.0.1:4443".into(),
        resources: vec![ResourceEntry {
            name: res.clone(),
            manifest: [3; 32],
            approved: vec![],
        }],
    };
    let sealed_list = wire::seal_resource_list(&list).unwrap();
    h.gw.set_resource_list(Some(sealed_list.clone()));
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(250.0, 100.0, 0.0), t);
    let msg = |event: &str, text: &str| {
        ScriptEvent {
            resource: res.clone(),
            event: event.into(),
            payload: Value::record([("text", Value::str(text))]),
        }
        .seal_c2s()
        .unwrap()
    };
    // A declared client->sim event reaches the player's Cell with its encoded payload.
    h.gw.on_message(
        cid(1),
        ChannelId::Events,
        &msg("acme:app/types.say", "hi"),
        t,
    );
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    let b = H::batches(&fx);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].cell, CellId::new(1));
    let ItemKind::Script {
        resource,
        event,
        payload,
        receipt,
    } = &b[0].items[0].kind
    else {
        panic!("{:?}", b[0].items[0].kind);
    };
    assert_eq!((resource, event.as_str()), (&res, "acme:app/types.say"));
    assert_eq!(
        wire::decode_value(payload).unwrap(),
        Value::record([("text", Value::str("hi"))])
    );
    assert!(receipt.is_none(), "not an attest event");
    // Undeclared, the wrong direction, an invalid payload, another resource: refused, nothing routed.
    for bad in [
        msg("acme:app/types.nope", "hi"),
        msg("acme:app/types.line", "hi"),
        msg("acme:app/types.say", "far too long"),
        ScriptEvent {
            resource: vn_types::ResourceId::new("other").unwrap(),
            event: "acme:app/types.say".into(),
            payload: Value::record([("text", Value::str("hi"))]),
        }
        .seal_c2s()
        .unwrap(),
    ] {
        h.gw.on_message(cid(1), ChannelId::Events, &bad, t);
    }
    // Burst 2: the second passes, the third is rate-limited.
    h.gw.on_message(
        cid(1),
        ChannelId::Events,
        &msg("acme:app/types.say", "a"),
        t,
    );
    h.gw.on_message(
        cid(1),
        ChannelId::Events,
        &msg("acme:app/types.say", "b"),
        t,
    );
    h.gw.tick(t);
    let fx = h.gw.drain_effects();
    assert_eq!(
        H::batches(&fx).iter().map(|b| b.items.len()).sum::<usize>(),
        1
    );
    assert_eq!(h.gw.stats().script_events_in, 2);
    assert_eq!(h.gw.stats().script_events_refused, 5);
    let types = h.security_types();
    assert!(types.contains(&"val.idl_reject"), "{types:?}");
    assert!(types.contains(&"net.cap_exceeded"), "{types:?}");
    // Server -> client: the sealed event goes out on EVENTS; the resource list follows Welcome on CONTROL.
    let down = ScriptEvent {
        resource: res.clone(),
        event: "acme:app/types.line".into(),
        payload: Value::record([("text", Value::str("yo"))]),
    }
    .seal_s2c()
    .unwrap();
    assert!(h.gw.send_script_event(sid(1), &down));
    assert!(!h.gw.send_script_event(sid(7), &down), "unknown session");
    h.gw.poll_frames(t + Duration::from_millis(60));
    let fx = h.gw.drain_effects();
    let msgs: Vec<_> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Send { conn, frame } if *conn == cid(1) => Some(frame.messages.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    let control: Vec<_> = msgs
        .iter()
        .filter(|(ch, _)| *ch == ChannelId::Control)
        .collect();
    // Welcome, then the resource list, then whatever the placement sent (spawn, ownership grant).
    assert!(control.len() >= 2, "{control:?}");
    assert_eq!(open_envelope(&control[0].1).unwrap().ty, ctl::WELCOME);
    assert_eq!(control[1].1, sealed_list);
    assert_eq!(control.iter().filter(|(_, m)| *m == sealed_list).count(), 1);
    assert!(
        msgs.iter()
            .any(|(ch, m)| *ch == ChannelId::Events && *m == down)
    );
    assert_eq!(h.gw.stats().resource_lists, 1);
    // A new list (hot reload) goes to the bound client at once.
    h.gw.set_resource_list(Some(sealed_list));
    assert_eq!(h.gw.stats().resource_lists, 2);
}

/// An empty frame of `cell` (the Cell publishes a delta every tick and leaves unchanged entities out).
fn empty_delta(cell: u32, tick: u64) -> CellDeltaIn {
    CellDeltaIn {
        sender: token(cell),
        sender_node: NodeId::new(cell),
        tick: Tick::new(tick),
        spawns: vec![],
        updates: vec![],
        despawns: vec![],
        authority: vec![],
    }
}

#[test]
fn an_idle_entity_of_a_live_cell_stays_mirrored_and_its_owner_records_are_accepted() {
    // W3code-4 regression: the mirror dropped every entity without an update for `mirror_stale` (5 s), but a Cell
    // omits unchanged entities from its frames. An idle client's own ped was pruned after 5 s and every owner update
    // it sent afterwards raised `val.ownership_revoked` / `D9.owner_only` (the M2 demo's idle scripted client).
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(10.0, 10.0, 0.0), t);
    // An idle entity in a Cell that stops publishing altogether (its worker died): pruned as before.
    let d = h.spawn_in(2, 300, Vec3::new(300.0, 10.0, 0.0), None, 1);
    h.gw.on_cell_delta(&d, t);
    let stale = h.gw.config().mirror_stale;
    // Cell 1 keeps sending empty frames for twice the staleness window; Cell 2 is silent.
    let mut now = t;
    let mut tick = 2;
    while now < t + stale * 2 {
        now += Duration::from_millis(100);
        tick += 3;
        h.gw.on_cell_delta(&empty_delta(1, tick), now);
        h.gw.tick(now);
        let _ = h.gw.drain_effects();
    }
    assert!(
        h.gw.mirror().get(eid(100)).is_some(),
        "the idle ped of a live Cell was pruned"
    );
    assert!(
        h.gw.mirror().get(eid(300)).is_none(),
        "an entity of a silent Cell is still pruned"
    );
    // The idle client's owner record for its own ped is routed, not refused.
    let own_slot =
        h.gw.session(cid(1))
            .unwrap()
            .view
            .slot_of(eid(100))
            .unwrap();
    let q = h.gw.config().kin_quant;
    let state = q
        .quantize(&kinematics(Vec3::new(10.0, 10.0, 0.0), Vec3::ZERO, 3))
        .unwrap();
    let chunk = encode_owner_chunk(
        &[OwnerRecord {
            slot: own_slot,
            ownership_epoch: 0,
            owner_seq: 9,
            state,
        }],
        &q,
        1150,
    )
    .unwrap();
    let _ = h.security_types();
    h.gw.on_chunk(cid(1), chunk_type::OWNER, &chunk, now);
    h.gw.tick(now);
    let fx = h.gw.drain_effects();
    let routed = H::batches(&fx)
        .iter()
        .flat_map(|b| b.items.iter())
        .any(|i| matches!(&i.kind, ItemKind::Owner { entity, .. } if *entity == eid(100)));
    assert!(routed, "the idle owner's record was not routed: {fx:?}");
    assert!(
        !h.security_types().contains(&"val.ownership_revoked"),
        "an honest idle owner raised D9.owner_only"
    );
}

#[test]
fn owner_records_buffered_in_a_gap_collapse_to_the_newest_one_per_entity() {
    // W3code-3: Cells recovered after a cell-manager or store restart received every owner record buffered during
    // the gap in one burst, which the recovered entity's fresh send clock counted as a flood (`D8.rate` against an
    // honest client). An owner record is the entity's whole state: only the newest one is forwarded.
    let mut h = harness();
    let t = h.t0;
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(250.0, 100.0, 0.0), t);
    // A jump in the authority chain: a gap until the cell manager answers.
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
    let slot =
        h.gw.session(cid(1))
            .unwrap()
            .view
            .slot_of(eid(100))
            .unwrap();
    let q = h.gw.config().kin_quant;
    // 30 owner records at 30 Hz while the holder is unknown, then one event (events are never collapsed).
    let mut now = t;
    for seq in 1..=30u16 {
        now = t + Duration::from_millis(33 * u64::from(seq));
        let state = q
            .quantize(&kinematics(Vec3::new(250.0, 100.0, 0.0), Vec3::ZERO, 3))
            .unwrap();
        let chunk = encode_owner_chunk(
            &[OwnerRecord {
                slot,
                ownership_epoch: 0,
                owner_seq: seq,
                state,
            }],
            &q,
            1150,
        )
        .unwrap();
        h.gw.on_chunk(cid(1), chunk_type::OWNER, &chunk, now);
    }
    h.gw.on_message(cid(1), ChannelId::Events, &ev(1, b"keep"), now);
    assert!(h.gw.stats().owner_superseded >= 28, "{:?}", h.gw.stats());
    let req =
        h.gw.authority()
            .pending_request(eid(100))
            .expect("pending fetch for entity 100");
    h.gw.on_authority_record(&record_for(&h.w, req, eid(100), 5, 14), now);
    h.gw.tick(now);
    let fx = h.gw.drain_effects();
    let items: Vec<&ItemKind> = H::batches(&fx)
        .iter()
        .flat_map(|b| b.items.iter().map(|i| &i.kind))
        .collect();
    let owner_seqs: Vec<u16> = items
        .iter()
        .filter_map(|k| match k {
            ItemKind::Owner { owner_seq, .. } => Some(*owner_seq),
            _ => None,
        })
        .collect();
    assert_eq!(
        owner_seqs,
        vec![30],
        "only the newest owner record: {items:?}"
    );
    assert!(
        items.iter().any(|k| matches!(k, ItemKind::Event { .. })),
        "the buffered event is still delivered: {items:?}"
    );
}

/// P6 (wave 5): an accepted `@vn attest` script event carries the gateway's receipt over the attested record (the
/// routed payload bytes), which the reference verifier accepts under a key set naming this gateway; above the attest
/// cap the event is still delivered, without a receipt (runtime-architect ruling).
#[test]
fn attest_script_events_carry_a_verifiable_receipt_and_over_the_cap_go_without_one() {
    use crate::scripts::ScriptRegistry;
    use vn_runtime_core::schema::{
        Direction, EventSchema as Declared, Field, FieldType, RecordSchema,
    };
    use vn_runtime_core::value::Value;
    use vn_runtime_core::wire::ScriptEvent;

    let res = vn_types::ResourceId::new("acme-app").unwrap();
    let mut buy = Declared::new(
        "acme:app/types.buy",
        Direction::ClientToSim,
        20,
        20,
        64,
        RecordSchema::new(
            "buy",
            vec![Field::new("item", FieldType::String { max_len: 8 })],
        ),
    )
    .unwrap();
    buy.attest = Some("service:acme-app/orders".into());
    let mut h = harness();
    let t = h.t0;
    h.gw.set_script_events(ScriptRegistry::from_declared([(
        &res,
        std::slice::from_ref(&buy),
    )]));
    // Before a signer is installed: delivered without a receipt.
    h.bind(1, 1, t);
    h.place(1, 100, 1, Vec3::new(250.0, 100.0, 0.0), t);
    let msg = |item: &str| {
        ScriptEvent {
            resource: res.clone(),
            event: "acme:app/types.buy".into(),
            payload: Value::record([("item", Value::str(item))]),
        }
        .seal_c2s()
        .unwrap()
    };
    let receipts = |h: &mut H, t: Instant| -> Vec<(Vec<u8>, Option<Box<vn_bus::msg::Receipt>>)> {
        h.gw.tick(t);
        let fx = h.gw.drain_effects();
        H::batches(&fx)
            .iter()
            .flat_map(|b| b.items.iter())
            .filter_map(|i| match &i.kind {
                ItemKind::Script {
                    payload, receipt, ..
                } => Some((payload.clone(), receipt.clone())),
                _ => None,
            })
            .collect()
    };
    h.gw.on_message(cid(1), ChannelId::Events, &msg("a"), t);
    let r = receipts(&mut h, t);
    assert_eq!(r.len(), 1);
    assert!(r[0].1.is_none(), "no signer installed yet");
    assert_eq!(h.gw.stats().receipts_unavailable, 1);

    // With the gateway's signer: a receipt over exactly the routed record bytes.
    let seed = [7u8; 32];
    let t = t + Duration::from_secs(2);
    h.gw.set_receipt_minter(vn_receipt::Minter::resuming(W, GW, &seed, 41));
    let gw_key = h.gw.receipt_public_key().unwrap();
    h.gw.on_message(cid(1), ChannelId::Events, &msg("b"), t);
    let r = receipts(&mut h, t);
    assert_eq!(r.len(), 1);
    let (record, receipt) = r.into_iter().next().unwrap();
    let receipt = *receipt.expect("an attest event carries a receipt");
    assert_eq!(receipt.attest_seq, 42, "resumes after the high-water mark");
    assert_eq!((receipt.gateway, receipt.world), (GW, W));
    assert_eq!(receipt.player, PlayerId::new(1001).unwrap());
    assert_eq!(receipt.audience.as_str(), "service:acme-app/orders");
    // Receipt v2 (R0-1): the declaring resource is the registry key the event was routed under.
    assert_eq!(receipt.resource, res);
    // The sim rebuilds the envelope from the routed payload; the reference verifier accepts it.
    let env = vn_receipt::ReceiptEnvelope { receipt, record }
        .encode()
        .unwrap();
    let root = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
    let now_ms = system_wall_ms();
    let set = vn_receipt::KeySet {
        version: now_ms,
        keys: vec![vn_receipt::GatewayKey {
            gateway: GW,
            key: gw_key,
            not_before_ms: now_ms - 60_000,
            not_after_ms: now_ms + 86_400_000,
        }],
    };
    let mut v = vn_receipt::Verifier::new(
        vn_receipt::VerifierConfig::new(
            W,
            "service:acme-app/orders",
            root.verifying_key().to_bytes(),
        ),
        Instant::now() - Duration::from_secs(5),
    );
    v.install_keyset(&set.sign(&root).unwrap(), now_ms).unwrap();
    let ok = v
        .verify(
            &env,
            &vn_receipt::Spend {
                event_type: "acme:app/types.buy",
                bound_gateway: Some(GW),
                player: None,
                spend_as: None,
            },
            vn_receipt::WallAndMono::now(),
        )
        .unwrap();
    assert_eq!(
        vn_runtime_core::wire::decode_value(&ok.record).unwrap(),
        Value::record([("item", Value::str("b"))])
    );

    // Over the attest cap (2/s, burst 2): every event is delivered, the ones over the cap without a receipt.
    let t = t + Duration::from_secs(5);
    for item in ["c", "d", "e", "f"] {
        h.gw.on_message(cid(1), ChannelId::Events, &msg(item), t);
    }
    let r = receipts(&mut h, t);
    assert_eq!(
        r.len(),
        4,
        "over the cap is delivered (ruling), never dropped"
    );
    assert_eq!(r.iter().filter(|(_, rc)| rc.is_some()).count(), 2);
    assert_eq!(h.gw.stats().receipts_over_cap, 2);
    assert_eq!(h.gw.stats().receipts_minted, 3);
}
