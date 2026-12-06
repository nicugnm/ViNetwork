// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test doubles for bus users: in-memory views, a recording security sink and one sample of every catalogue type.
//!
//! Not for production wiring. Role crates use these in their own tests until `vn-cell-manager` and `vn-auth`
//! implement [`LeaseView`], [`SessionView`] and [`AssignmentView`] for real.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};

use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedString, BoundedVec, CellId, CellLeaseToken,
    EntityId, EntityIdBlock, EntityIdBlockIndex, FenceEpoch, FencedLease, InteriorId, LayerGroupId,
    LayerIndex, LeaseEpoch, LeaseKey, NodeId, OwnershipEpoch, PlayerId, RegionId, ResourceId,
    SessionId, SpaceId, SpaceRef, Tick, UnixMillis, Vec3, WorldId,
};

use crate::authz::{AssignmentView, LeaseHolder, LeaseView, SessionView};
use crate::msg::*;
use crate::security::{SecurityEvent, SecurityEventKind, SecuritySink};

fn guard<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// In-memory lease, session and assignment views.
#[derive(Debug, Default)]
pub struct StaticViews {
    leases: Mutex<HashMap<CellId, LeaseHolder>>,
    sessions: Mutex<HashMap<SessionId, NodeId>>,
    hosted: Mutex<HashSet<(NodeId, ResourceId)>>,
    actors: Mutex<HashSet<(NodeId, Actor)>>,
}

impl StaticViews {
    /// Empty views (deny everything).
    pub fn new() -> Self {
        Self::default()
    }
    /// Sets the current lease of a Cell.
    pub fn set_lease(&self, cell: CellId, holder: NodeId, lease_epoch: LeaseEpoch) {
        guard(&self.leases).insert(
            cell,
            LeaseHolder {
                holder,
                lease_epoch,
            },
        );
    }
    /// Forgets a Cell.
    pub fn remove_lease(&self, cell: CellId) {
        guard(&self.leases).remove(&cell);
    }
    /// Binds a session to a gateway.
    pub fn bind_session(&self, session: SessionId, gateway: NodeId) {
        guard(&self.sessions).insert(session, gateway);
    }
    /// Assigns a resource to a node.
    pub fn host_resource(&self, node: NodeId, resource: ResourceId) {
        guard(&self.hosted).insert((node, resource));
    }
    /// Lets a node act for an actor.
    pub fn act_for(&self, node: NodeId, actor: Actor) {
        guard(&self.actors).insert((node, actor));
    }
}

impl LeaseView for StaticViews {
    fn cell_lease(&self, cell: CellId) -> Option<LeaseHolder> {
        guard(&self.leases).get(&cell).copied()
    }
}
impl SessionView for StaticViews {
    fn bound_gateway(&self, session: SessionId) -> Option<NodeId> {
        guard(&self.sessions).get(&session).copied()
    }
}
impl AssignmentView for StaticViews {
    fn hosts_resource(&self, node: NodeId, resource: &ResourceId) -> bool {
        guard(&self.hosted).contains(&(node, resource.clone()))
    }
    fn acts_for(&self, node: NodeId, actor: Actor) -> bool {
        guard(&self.actors).contains(&(node, actor))
    }
}

/// A security sink that records every event.
#[derive(Debug, Default)]
pub struct RecordingSink {
    events: Mutex<Vec<SecurityEvent>>,
}

impl RecordingSink {
    /// An empty sink.
    pub fn new() -> Self {
        Self::default()
    }
    /// Every event so far.
    pub fn events(&self) -> Vec<SecurityEvent> {
        guard(&self.events).clone()
    }
    /// Events of one kind.
    pub fn count(&self, kind: SecurityEventKind) -> usize {
        guard(&self.events)
            .iter()
            .filter(|e| e.kind == kind)
            .count()
    }
    /// Forgets recorded events.
    pub fn clear(&self) {
        guard(&self.events).clear();
    }
}

impl SecuritySink for RecordingSink {
    fn emit(&self, event: &SecurityEvent) {
        guard(&self.events).push(event.clone());
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Samples
// ---------------------------------------------------------------------------------------------------------------

fn eid(n: u64) -> EntityId {
    EntityId::new(n).unwrap_or(EntityId::MIN)
}
fn sid(n: u64) -> SessionId {
    SessionId::new(n).unwrap_or(SessionId::MIN)
}
fn pid(n: u64) -> PlayerId {
    PlayerId::new(n).unwrap_or(PlayerId::MIN)
}
fn bytes<const N: usize>(n: usize, fill: u8) -> BoundedBytes<N> {
    BoundedBytes::new(vec![fill; n.min(N)]).unwrap_or_default()
}
fn text<const N: usize>(s: &str) -> BoundedString<N> {
    BoundedString::try_from(s).unwrap_or_default()
}
fn bvec<T, const N: usize>(v: Vec<T>) -> BoundedVec<T, N> {
    let mut out = BoundedVec::empty();
    for x in v {
        if out.try_push(x).is_err() {
            break;
        }
    }
    out
}
// Test doubles may panic on constant inputs that are valid by construction.
#[allow(clippy::expect_used)]
fn resource(name: &str) -> ResourceId {
    ResourceId::new(name).expect("sample resource names are valid")
}

/// The world id used by the samples.
pub const SAMPLE_WORLD: WorldId = WorldId::new(0xab);

/// A sample fencing token.
pub const fn sample_token(cell: u32, epoch: u32) -> CellLeaseToken {
    CellLeaseToken {
        cell: CellId::new(cell),
        lease_epoch: LeaseEpoch::new(epoch),
    }
}

fn sig(fill: u8) -> Signature {
    Signature([fill; 64])
}

#[allow(clippy::expect_used)]
fn aabb() -> Aabb {
    Aabb::new(
        Vec3::new(-100.0, -100.0, -50.0),
        Vec3::new(100.0, 100.0, 500.0),
    )
    .expect("min <= max on every axis")
}

/// A sample receipt from `gateway` for `session`.
pub fn sample_receipt(gateway: NodeId, session: SessionId, player: PlayerId) -> Receipt {
    Receipt {
        world: SAMPLE_WORLD,
        gateway,
        session,
        player,
        resource: resource("shop"),
        event_type: text("shop:buy"),
        audience: text("plugin:db/orders"),
        payload_digest: Digest32([3; 32]),
        attest_seq: 41,
        tick: Tick::new(900),
        exp: UnixMillis::new(1_800_000_000_000),
        sig: sig(0x5a),
    }
}

fn sample_record(entity: u64, epoch: u32) -> vn_repl::EntityRecord {
    let mut r = vn_repl::EntityRecord::new(
        eid(entity),
        3,
        Kinematics {
            pos: Vec3::new(10.5, -3.25, 7.0),
            vel: Vec3::new(1.0, 0.0, 0.0),
            yaw: 0.5,
            flags: 1,
        },
        Tick::new(1200),
    );
    r.authority_epoch = AuthorityEpoch::new(epoch);
    r.owner = Some(sid(9));
    r.ownership_epoch = OwnershipEpoch::new(3);
    r.owner_seq = 17;
    r
}

/// A sample signed Offer header from `source` (signed by node 10) to `target` at epoch 4.
pub fn sample_signed_offer(entity: u64, source: CellLeaseToken, target: CellId) -> SignedOffer {
    SignedOffer {
        header: OfferHeader {
            entity: eid(entity),
            epoch: AuthorityEpoch::new(4),
            source,
            target: sample_token(target.get(), 1),
            decision: Some(DecisionId::new(77)),
            attempt: 1,
        },
        signer: NodeId::new(10),
        signature: sig(0xa1),
    }
}

/// A sample Offer from `source` (node 10) to `target`.
pub fn sample_offer(entity: u64, source: CellLeaseToken, target: CellId) -> Offer {
    let signed = sample_signed_offer(entity, source, target);
    let mut o = Offer::new(
        signed,
        sample_record(entity, 4),
        Vec3::new(1.0, 0.0, 0.0),
        Tick::new(1234),
        &[
            (Vec3::new(9.5, -3.25, 7.0), Tick::new(1230)),
            (Vec3::new(10.5, -3.25, 7.0), Tick::new(1234)),
        ],
        bvec(vec![SignedOffer {
            header: OfferHeader {
                entity: eid(entity),
                epoch: AuthorityEpoch::new(3),
                source: sample_token(source.cell.get().wrapping_add(7), 1),
                target: source,
                decision: None,
                attempt: 3,
            },
            signer: NodeId::new(11),
            signature: sig(0xa0),
        }]),
    );
    o.unit = bvec(vec![
        eid(entity.saturating_add(1)),
        eid(entity.saturating_add(2)),
    ]);
    o.timers = bytes(20, 0x71);
    o.links = bytes(8, 0x11);
    o.attach = bytes(2, 0);
    o
}

/// A sample `AuthorityChanged` held by `holder` (the frame's token must equal it).
pub fn sample_authority_changed(
    entity: u64,
    holder: CellLeaseToken,
    previous: CellId,
) -> AuthorityChanged {
    AuthorityChanged {
        entity: eid(entity),
        epoch: AuthorityEpoch::new(5),
        holder,
        previous: Some(previous),
        position: Vec3::new(1.0, 2.0, 3.0),
        tick: Tick::new(1235),
        link: AuthorityLink::Committed(vn_repl::CommittedLink {
            header: OfferHeader {
                entity: eid(entity),
                epoch: AuthorityEpoch::new(4),
                source: sample_token(previous.get(), 2),
                target: holder,
                decision: None,
                attempt: 1,
            },
            signer: NodeId::new(11),
            commit: sig(0xa1),
        }),
    }
}

fn sample_resolve() -> Resolve {
    Resolve {
        body: ResolveBody {
            entity: eid(50),
            epoch: AuthorityEpoch::new(9),
            winner: sample_token(3, 4),
            decision: DecisionId::new(1001),
        },
        signature: sig(0xcc),
    }
}

fn centity(entity: u64, epoch: u32, inbound: InboundLink) -> vn_repl::checkpoint::CheckpointEntity {
    let lineage = match inbound {
        InboundLink::Offer(o) => bvec(vec![o]),
        _ => Lineage::empty(),
    };
    vn_repl::checkpoint::CheckpointEntity {
        record: sample_record(entity, epoch),
        inbound,
        lineage,
    }
}

/// A sample checkpoint batch written by node 10 under `cell`.
pub fn sample_batch(cell: CellLeaseToken) -> CheckpointBatch {
    let other = CellId::new(cell.cell.get().wrapping_add(1));
    CheckpointBatch {
        cell: cell.cell,
        auth_space: AuthSpaceId::new(1),
        lease_epoch: cell.lease_epoch,
        tick: Tick::new(150),
        writer: NodeId::new(10),
        entities: bvec(vec![
            centity(60, 0, InboundLink::Fresh),
            centity(
                61,
                5,
                InboundLink::Offer(sample_signed_offer(61, sample_token(2, 1), cell.cell)),
            ),
            centity(62, 9, InboundLink::Resolve(sample_resolve())),
            centity(63, 2, InboundLink::Decision(DecisionId::new(4))),
        ]),
        offer_copies: bvec(vec![OfferCopy {
            offer: sample_signed_offer(70, cell, other),
            record: sample_record(70, 4),
            inbound: InboundLink::Fresh,
            lineage: Lineage::empty(),
            commit: Some(vn_repl::Signature64([0x5c; 64])),
        }]),
        tombstones: bvec(vec![Tombstone {
            entity: eid(80),
            authority_epoch: AuthorityEpoch::new(3),
            tick: Tick::new(140),
        }]),
    }
}

/// A sample `CellDelta` of `token`'s Cell at `tick` with `upserts` entity updates (components of 64 fields each)
/// and `changes` authority changes.
pub fn sample_delta(token: CellLeaseToken, tick: u64, upserts: usize, changes: u64) -> CellDelta {
    let comp = vn_repl::ComponentValue {
        id: 1,
        version: 1,
        values: bvec((0..64).collect()),
        last_writer: None,
    };
    CellDelta {
        cell: token.cell,
        lease_epoch: token.lease_epoch,
        tick: Tick::new(tick),
        prev_tick: Tick::new(tick.saturating_sub(1)),
        upserts: bvec(
            (0..upserts)
                .map(|i| EntityUpdate {
                    entity: eid(1000_u64.saturating_add(i as u64)),
                    mask: 3,
                    kin: vn_repl::QuantKin::default(),
                    components: bvec(vec![comp.clone()]),
                })
                .collect(),
        ),
        removed: BoundedVec::empty(),
        authority: bvec(
            (0..changes)
                .map(|i| {
                    sample_authority_changed(
                        100_u64.saturating_add(i),
                        token,
                        CellId::new(token.cell.get().wrapping_add(1)),
                    )
                })
                .collect(),
        ),
    }
}

/// A sample RESYNC keyframe of `token`'s Cell at `tick`.
pub fn sample_keyframe(token: CellLeaseToken, tick: u64) -> Resync {
    Resync {
        cell: token.cell,
        lease_epoch: token.lease_epoch,
        tick: Tick::new(tick),
        entries: bvec(vec![KeyframeEntry {
            entity: eid(42),
            epoch: AuthorityEpoch::new(5),
            previous: Some(CellId::new(token.cell.get().wrapping_add(1))),
            link: None,
            kin: vn_repl::QuantKin::default(),
            components: BoundedVec::empty(),
        }]),
    }
}

fn sample_kin() -> Kinematics {
    Kinematics {
        pos: Vec3::new(1.5, 0.5, 0.0),
        vel: Vec3::new(0.0, 2.0, 0.0),
        yaw: 1.0,
        flags: 0,
    }
}

/// One sample of every catalogue type (property tests, conformance, benches). Tokens in samples use cell 1,
/// lease epoch 2 where a body must agree with the header.
pub fn sample_messages() -> Vec<BusMessage> {
    let token = sample_token(1, 2);
    let cell1 = CellId::new(1);
    let cell2 = CellId::new(2);
    let node = NodeId::new(10);
    let lease = FencedLease {
        resource: resource("shop"),
        key: lease_key("vault:1"),
        epoch: FenceEpoch::new(12),
    };
    let receipt = sample_receipt(NodeId::new(20), sid(5), pid(6));
    vec![
        sample_offer(42, token, cell2).into(),
        Accept {
            entity: eid(42),
            epoch: AuthorityEpoch::new(5),
            attempt: 2,
        }
        .into(),
        Have {
            entity: eid(42),
            epoch: AuthorityEpoch::new(5),
            attempt: 2,
        }
        .into(),
        Refused {
            entity: eid(42),
            epoch: AuthorityEpoch::new(4),
            attempt: 2,
            reason: RefuseReason::PairCheck,
        }
        .into(),
        Query {
            entity: eid(42),
            epoch: AuthorityEpoch::new(4),
            attempt: 2,
        }
        .into(),
        Defer {
            entity: eid(42),
            epoch: AuthorityEpoch::new(4),
            attempt: 2,
            retry_after_ms: 250,
        }
        .into(),
        Commit {
            entity: eid(42),
            epoch: AuthorityEpoch::new(4),
            attempt: 2,
            commit: sig(0xc0),
        }
        .into(),
        Cancelled {
            entity: eid(42),
            epoch: AuthorityEpoch::new(4),
            attempt: 2,
        }
        .into(),
        sample_authority_changed(42, token, cell2).into(),
        sample_resolve().into(),
        AuthorityFetch {
            entity: eid(42),
            anchor: Some((AuthorityEpoch::new(3), cell2)),
            request: FetchId(12),
            claim: None,
        }
        .into(),
        AuthorityRecord {
            body: AuthorityRecordBody {
                entity: eid(42),
                epoch: AuthorityEpoch::new(5),
                holder: token,
                decision: DecisionId::new(8),
                request: FetchId(12),
            },
            signature: sig(0xcd),
        }
        .into(),
        AuthorityQuery { entity: eid(42) }.into(),
        // The largest answer form (an Offering whose proof is an uncommitted Offer), to exercise the cap.
        AuthorityAnswer {
            entity: eid(42),
            answer: AnswerKind::Offering {
                epoch: AuthorityEpoch::new(4),
                offer: sample_signed_offer(42, token, cell2),
                proof: vn_repl::InboundLink::Offer(sample_signed_offer(42, token, cell2)),
            },
        }
        .into(),
        CellFenced {
            cell: cell2,
            lease_epoch: LeaseEpoch::new(7),
            named: bvec(vec![eid(42), eid(43)]),
        }
        .into(),
        RtjReturn {
            fenced: sample_token(2, 7),
            reports: bvec(vec![
                LiveReport {
                    cell: cell1,
                    entity: eid(42),
                    state: LiveState::Offering {
                        offer: sample_signed_offer(42, token, cell2),
                        record: sample_record(42, 4),
                        inbound: InboundLink::Fresh,
                        lineage: Lineage::empty(),
                    },
                },
                LiveReport {
                    cell: cell1,
                    entity: eid(43),
                    state: LiveState::Passed {
                        link: {
                            let o = sample_signed_offer(43, sample_token(2, 7), cell1);
                            vn_repl::authority::CommittedLink {
                                header: o.header,
                                signer: o.signer,
                                commit: o.signature,
                            }
                        },
                        lineage: bvec(vec![sample_signed_offer(43, sample_token(2, 7), cell1)]),
                    },
                },
                LiveReport {
                    cell: cell1,
                    entity: eid(44),
                    state: LiveState::Arriving {
                        offer: sample_signed_offer(44, sample_token(2, 7), cell1),
                        record: sample_record(44, 5),
                        lineage: bvec(vec![sample_signed_offer(44, sample_token(2, 7), cell1)]),
                    },
                },
            ]),
        }
        .into(),
        AuthorityEscalate {
            offer: sample_signed_offer(42, token, cell2),
            side: EscalateSide::Source,
        }
        .into(),
        SweepResult {
            cell: token,
            seq: 3,
            actions: bvec(vec![
                SweepAction::Activate {
                    record: Box::new(sample_record(50, 7)),
                    resolve: sample_resolve(),
                    ack_to: bvec(vec![cell2]),
                    was: ReportedState::ABSENT,
                },
                SweepAction::Drop {
                    entity: eid(51),
                    upto: AuthorityEpoch::new(3),
                    cancel: true,
                    was: ReportedState {
                        kind: ReportedKind::Offering,
                        epoch: AuthorityEpoch::new(3),
                        attempt: 2,
                    },
                },
                SweepAction::ReleaseCopy {
                    entity: eid(52),
                    upto: AuthorityEpoch::new(3),
                    was: ReportedState::ABSENT,
                },
                SweepAction::Discard {
                    entity: eid(53),
                    attempt: 4,
                    was: ReportedState {
                        kind: ReportedKind::Arriving,
                        epoch: AuthorityEpoch::new(4),
                        attempt: 4,
                    },
                },
            ]),
        }
        .into(),
        SweepAck {
            cell: token,
            seq: 3,
            nacks: bvec(vec![LiveReport {
                cell: token.cell,
                entity: eid(42),
                state: LiveState::Active {
                    epoch: AuthorityEpoch::new(4),
                    inbound: InboundLink::Fresh,
                    record: sample_record(42, 4),
                    lineage: Lineage::empty(),
                },
            }]),
        }
        .into(),
        AuthorityRelay {
            cell: token,
            entity: eid(42),
            epoch: AuthorityEpoch::new(4),
            attempt: 2,
            verdict: RelayVerdict::Commit {
                commit: sample_signed_offer(42, token, cell2).signature,
            },
        }
        .into(),
        ForwardedOwner {
            session: sid(9),
            player: pid(6),
            gateway: NodeId::new(20),
            entity: eid(42),
            ownership_epoch: OwnershipEpoch::new(3),
            owner_seq: 18,
            kin: sample_kin(),
            received: Tick::new(1236),
        }
        .into(),
        ArrivalCheckpointed {
            entity: eid(42),
            epoch: AuthorityEpoch::new(5),
        }
        .into(),
        Spawn {
            entity: eid(90),
            epoch: AuthorityEpoch::new(1),
            position: Vec3::new(0.5, 0.5, 0.0),
            archetype: 3,
            state: bytes(64, 9),
        }
        .into(),
        Ghost {
            entity: eid(91),
            epoch: AuthorityEpoch::new(5),
            tick: Tick::new(10),
            kin: sample_kin(),
            speed: 2.0,
            changed: Some(sample_authority_changed(91, token, cell2)),
        }
        .into(),
        GhostDrop { entity: eid(91) }.into(),
        Despawn {
            entity: eid(92),
            epoch: AuthorityEpoch::new(3),
            reason: DespawnReason::OutOfScope,
        }
        .into(),
        CellDelta {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(2),
            tick: Tick::new(2000),
            prev_tick: Tick::new(1999),
            upserts: bvec(vec![EntityUpdate {
                entity: eid(42),
                mask: 1,
                kin: vn_repl::QuantKin::default(),
                components: BoundedVec::empty(),
            }]),
            removed: bvec(vec![eid(43)]),
            authority: bvec(vec![sample_authority_changed(42, token, cell2)]),
        }
        .into(),
        Resync {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(2),
            tick: Tick::new(2001),
            entries: bvec(vec![
                KeyframeEntry {
                    entity: eid(42),
                    epoch: AuthorityEpoch::new(5),
                    previous: Some(cell2),
                    link: Some(AuthorityLink::Resolve(sample_resolve())),
                    kin: vn_repl::QuantKin::default(),
                    components: BoundedVec::empty(),
                },
                KeyframeEntry {
                    entity: eid(45),
                    epoch: AuthorityEpoch::new(1),
                    previous: None,
                    link: None,
                    kin: vn_repl::QuantKin::default(),
                    components: BoundedVec::empty(),
                },
            ]),
        }
        .into(),
        CellSubscribe {
            cells: bvec(vec![cell1, cell2]),
            from_tick: Tick::new(1999),
        }
        .into(),
        CellUnsubscribe {
            cells: bvec(vec![cell2]),
        }
        .into(),
        DamageIntent {
            source: eid(42),
            target: eid(43),
            tick: Tick::new(5),
            kind: 2,
            magnitude: 12.5,
            point: Vec3::new(1.0, 1.0, 1.0),
        }
        .into(),
        AreaDamageIntent {
            source: eid(42),
            tick: Tick::new(5),
            center: Vec3::new(3.0, 3.0, 0.0),
            radius: 6.0,
            kind: 4,
            magnitude: 30.0,
        }
        .into(),
        ClaimQuery {
            claim: 7,
            source: eid(42),
            target: eid(43),
            kind: 1,
            view_tick: Tick::new(4),
            data: bytes(16, 1),
        }
        .into(),
        ClaimAnswer {
            claim: 7,
            accepted: true,
            data: bytes(4, 2),
        }
        .into(),
        EntityMessage {
            from: Some(eid(42)),
            to: eid(43),
            resource: resource("chat"),
            kind: text("say"),
            payload: bytes(20, 3),
        }
        .into(),
        ClientBatch {
            session: sid(5),
            tick: Tick::new(77),
            items: bvec(vec![
                ClientItem::OwnerUpdate {
                    entity: eid(42),
                    ownership_epoch: OwnershipEpoch::new(1),
                    owner_seq: 9,
                    record: bytes(40, 4),
                },
                ClientItem::Claim {
                    kind: 2,
                    payload: bytes(24, 5),
                },
                ClientItem::Event {
                    resource: resource("shop"),
                    event: text("buy"),
                    payload: bytes(100, 6),
                    receipt: Some(Box::new(receipt.clone())),
                },
                ClientItem::Input {
                    payload: bytes(8, 7),
                },
            ]),
        }
        .into(),
        ClientDelivery {
            sessions: bvec(vec![sid(5), sid(6)]),
            channel: ClientChannel::Events,
            resource: Some(resource("shop")),
            payload: bytes(64, 8),
        }
        .into(),
        Correction {
            session: sid(5),
            entity: eid(9),
            ownership_epoch: OwnershipEpoch::new(3),
            owner_seq: 0xFFFE,
            kin: sample_kin(),
        }
        .into(),
        OwnershipGrant {
            session: sid(5),
            entity: eid(9),
            epoch: OwnershipEpoch::new(4),
        }
        .into(),
        OwnershipRevoke {
            session: sid(5),
            entity: eid(9),
            epoch: OwnershipEpoch::new(5),
        }
        .into(),
        Kick {
            session: sid(6),
            reason: BoundedString::new("V8.vel".to_owned()).unwrap_or_default(),
        }
        .into(),
        CheckpointWrite {
            batch: sample_batch(token),
        }
        .into(),
        CheckpointWriteResult {
            cell: cell1,
            tick: Tick::new(150),
            outcome: WriteOutcome::Invalid {
                reason: text("position outside dilated bounds"),
            },
        }
        .into(),
        CheckpointRecover {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(2),
        }
        .into(),
        CheckpointRecovered {
            cell: cell1,
            batch: Some(sample_batch(token)),
        }
        .into(),
        CheckpointLatest {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(2),
            fenced: true,
        }
        .into(),
        CheckpointLatestResult {
            cell: cell1,
            floor: Some(LeaseEpoch::new(2)),
            batch: Some(sample_batch(token)),
        }
        .into(),
        CheckpointOpen {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(3),
        }
        .into(),
        SweepClosed {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(2),
        }
        .into(),
        CheckpointControlAck {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(2),
        }
        .into(),
        ServiceCall {
            call_id: CallId::from_parts(1_800_000_000_000, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
            target: resource("shop"),
            service: text("orders"),
            method: text("place"),
            ctx: CallerContext {
                resource: Some(resource("shop-ui")),
                side: ScriptSide::Sim,
                actor: Some(Actor::Player(pid(6))),
                space: Some(SpaceRef::BASE),
            },
            receipt: Some(receipt.clone()),
            attested_record: Some(bytes(30, 1)),
            fence: Some(lease.clone()),
            args: bytes(200, 2),
            key: Some(bytes(8, 3)),
            attempt: 1,
            idem: Some(text("order-77")),
        }
        .into(),
        ServiceReply {
            call_id: CallId::from_parts(1_800_000_000_000, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
            result: ServiceResult::Err {
                code: 409,
                message: text("conflict"),
            },
        }
        .into(),
        BusPing { nonce: 99 }.into(),
        BusPong { nonce: 99 }.into(),
        BusError {
            code: BusErrorCode::Busy,
            detail: text("queue full"),
        }
        .into(),
        NodeHeartbeat {
            seq: 3,
            tick: Tick::new(90),
            wall: UnixMillis::new(1_800_000_000_000),
            tick_offset_us: -1200,
        }
        .into(),
        HeartbeatAck {
            seq: 3,
            tick: Tick::new(91),
            renewed: 4,
            world_rx_us: 3_033_000,
            world_tx_us: 3_033_050,
            horizon: Tick::new(2_700),
        }
        .into(),
        CellLeaseGrant {
            cell: cell1,
            auth_space: AuthSpaceId::new(1),
            interior: Some(InteriorId::new(5)),
            bounds: aabb(),
            holder: node,
            lease_epoch: LeaseEpoch::new(2),
            continuity_epoch: LeaseEpoch::new(2),
            map_version: 40,
            mode: GrantMode::Recover,
        }
        .into(),
        CellLeaseRevoke {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(2),
            reason: RevokeReason::Migration,
        }
        .into(),
        CellLeaseRelease {
            cell: cell1,
            lease_epoch: LeaseEpoch::new(2),
            reason: ReleaseReason::Faulted,
        }
        .into(),
        CellLoadReport {
            entries: bvec(vec![CellLoadEntry {
                cell: cell1,
                entities: 42,
                tick_p99_us: 3200,
            }]),
        }
        .into(),
        PartitionLeaseGrant {
            partition: 513,
            holder: node,
            lease_epoch: LeaseEpoch::new(1),
            map_version: 41,
        }
        .into(),
        PartitionMapDelta {
            version: 42,
            base_version: 41,
            changes: bvec(vec![
                MapChange::CellLease {
                    cell: cell1,
                    auth_space: AuthSpaceId::new(1),
                    interior: None,
                    bounds: aabb(),
                    holder: node,
                    lease_epoch: LeaseEpoch::new(2),
                    continuity_epoch: LeaseEpoch::new(1),
                },
                MapChange::CellRemoved { cell: cell2 },
                MapChange::Partition {
                    partition: 513,
                    holder: node,
                    lease_epoch: LeaseEpoch::new(1),
                },
            ]),
        }
        .into(),
        LayerTableDelta {
            version: 3,
            groups: bvec(vec![LayerGroupEntry {
                group: LayerGroupId::new(1),
                layers: bvec(vec![LayerEntry {
                    index: LayerIndex::BASE,
                    space: SpaceId::BASE,
                    state: LayerState::Open,
                    regions: bvec(vec![RegionLayer {
                        region: RegionId::new(4),
                        auth_space: AuthSpaceId::new(1),
                    }]),
                }]),
            }]),
        }
        .into(),
        PlaceDecision {
            body: PlaceDecisionBody {
                decision: DecisionId::new(500),
                entities: bvec(vec![eid(42), eid(43)]),
                target: SpaceRef::BASE,
                cause: 1,
                tick: Tick::new(80),
            },
            sig: sig(0xdd),
        }
        .into(),
        FenceCheck {
            lease: lease.clone(),
            actor: eid(42),
            space: SpaceRef::BASE,
        }
        .into(),
        FenceCheckResult {
            verdict: FenceVerdict::WrongSpace,
        }
        .into(),
        FencedLeaseRecord {
            lease: lease.clone(),
            holder: eid(42),
            active_space: SpaceId::BASE,
            expires: UnixMillis::new(1_800_000_060_000),
            version: 2,
        }
        .into(),
        EntityIdBlockRequest {}.into(),
        EntityIdBlockGrant {
            block: EntityIdBlock {
                index: EntityIdBlockIndex::new(7).unwrap_or(EntityIdBlockIndex::FIRST),
                node,
                grant_tick: Tick::new(30),
            },
        }
        .into(),
        EntityIdBlockNotice {
            block: EntityIdBlock {
                index: EntityIdBlockIndex::new(8).unwrap_or(EntityIdBlockIndex::FIRST),
                node: NodeId::new(11),
                grant_tick: Tick::new(31),
            },
        }
        .into(),
        CertDenyList {
            version: 5,
            nodes: bvec(vec![NodeId::new(66), NodeId::new(67)]),
        }
        .into(),
        LeaseMutate {
            call: CallId::from_parts(1_800_000_000_000, [3; 10]),
            key: ScopedLeaseKey {
                resource: resource("shop"),
                key: lease_key("vault:1"),
            },
            actor: eid(42),
            space: SpaceRef::BASE,
            op: LeaseOp::Acquire {
                holder: HolderComponent::Entity {
                    anchor: eid(42),
                    group: bvec(vec![eid(42), eid(43)]),
                },
                ttl_ms: 30_000,
                cooldown_ms: 0,
            },
        }
        .into(),
        LeaseAnswer {
            call: CallId::from_parts(1_800_000_000_000, [3; 10]),
            outcome: LeaseOutcome::Granted {
                lease: lease.clone(),
            },
        }
        .into(),
        LeaseLookup {
            key: ScopedLeaseKey {
                resource: resource("shop"),
                key: lease_key("vault:1"),
            },
        }
        .into(),
        LeaseLookupResult {
            outcome: LeaseLookupOutcome::Held {
                lease: lease.clone(),
                active_space: SpaceRef::BASE,
                expires_in_ms: 29_000,
                holder: HolderComponent::Scene {
                    members: bvec(vec![eid(42), eid(44)]),
                },
            },
        }
        .into(),
        LeaseHolderCheck {
            entity: eid(42),
            space: SpaceRef::BASE,
        }
        .into(),
        LeaseHolderCheckResult {
            verdict: HolderVerdict::Live,
        }
        .into(),
        SessionBind {
            session: sid(5),
            token_hmac: Digest32([9; 32]),
            proto_minor: 1,
            features: 0b101,
            build: text("vn-mock-client 0.0.0"),
            adapter: text("mock"),
            adapter_version: text("0.0.0"),
            schema_hash: Digest32([4; 32]),
        }
        .into(),
        SessionBindResult {
            session: sid(5),
            outcome: BindOutcome::Bound { player: pid(6) },
        }
        .into(),
        Evict {
            session: sid(5),
            reason: EvictReason::Kick,
        }
        .into(),
        SessionRecord {
            session: sid(5),
            player: pid(6),
            gateway: NodeId::new(20),
            state: SessionState::Active,
            version: 1,
        }
        .into(),
        ReceiptKeySet {
            version: 8,
            keys: bvec(vec![ReceiptKey {
                gateway: NodeId::new(20),
                public_key: [6; 32],
                not_before: UnixMillis::new(1_800_000_000_000),
                not_after: UnixMillis::new(1_800_086_400_000),
            }]),
            sig: sig(0xee),
        }
        .into(),
        ReceiptKeyAnnounce {
            public_key: [7; 32],
            not_before: UnixMillis::new(1_800_000_000_000),
            not_after: UnixMillis::new(1_800_090_000_000),
        }
        .into(),
        CertRenewRequest {
            csr: bytes(300, 0x30),
        }
        .into(),
        CertIssued {
            chain: bvec(vec![bytes(400, 0x30), bytes(380, 0x30)]),
        }
        .into(),
        TimeProbe {
            seq: 11,
            t1_mono_us: 1_000_000,
        }
        .into(),
        TimeProbeAck {
            seq: 11,
            t1_mono_us: 1_000_000,
            t2_world_us: 2_000_000,
            t3_world_us: 2_000_020,
            horizon: Tick::new(9_000),
        }
        .into(),
        HostRegister {
            host: sample_host_id(),
            advertise: text("127.0.0.1:7443"),
            failure_domain: text("az-1"),
            roles: vn_types::RoleSet::of(&[vn_types::Role::CellWorker, vn_types::Role::Gateway]),
            config_digest: [0x11; 32],
            lock_digest: [0x22; 32],
            boot_nonce: 99,
        }
        .into(),
        HostRegisterAck {
            accepted: true,
            reason: text(""),
            membership_version: 3,
            assignment_version: 2,
            denylist_version: 1,
        }
        .into(),
        HostAllocNode {
            host: sample_host_id(),
            roles: vn_types::RoleSet::single(vn_types::Role::CellWorker),
            pubkey: [0x33; 32],
            dedicated_target: text(""),
        }
        .into(),
        HostAllocNodeAck {
            node: NodeId::new(40),
            membership_version: 4,
        }
        .into(),
        HostIssueCert {
            host: sample_host_id(),
            node: NodeId::new(40),
            roles: vn_types::RoleSet::single(vn_types::Role::CellWorker),
            csr_der: bytes(200, 0x30),
        }
        .into(),
        HostIssueCertAck {
            cert_der: bytes(400, 0x30),
            not_after_ms: UnixMillis::new(1_800_086_400_000),
        }
        .into(),
        HostChildExited {
            host: sample_host_id(),
            node: NodeId::new(40),
            reason: text("signal 9"),
        }
        .into(),
        MembershipPush {
            version: 4,
            artefact: crate::membership::SignedArtefact {
                signer: NodeId::new(1),
                body: vec![0xaa; 32],
                signature: [0xbb; 64],
            },
        }
        .into(),
        AssignmentPush {
            version: 3,
            artefact: crate::membership::SignedArtefact {
                signer: NodeId::new(1),
                body: vec![0xcc; 32],
                signature: [0xdd; 64],
            },
        }
        .into(),
        SignedDenyListPush {
            version: 2,
            artefact: crate::membership::SignedArtefact {
                signer: NodeId::new(1),
                body: vec![0xee; 16],
                signature: [0xff; 64],
            },
        }
        .into(),
        RaftAppendEntries {
            group_kind: RaftGroupKind::StorePartition,
            group_id: 0,
            payload: bytes(128, 0x10),
        }
        .into(),
        RaftAppendReply {
            group_kind: RaftGroupKind::StorePartition,
            group_id: 0,
            payload: bytes(32, 0x11),
        }
        .into(),
        RaftVote {
            group_kind: RaftGroupKind::ConsensusLog,
            group_id: 0,
            payload: bytes(64, 0x12),
        }
        .into(),
        RaftVoteReply {
            group_kind: RaftGroupKind::ConsensusLog,
            group_id: 0,
            payload: bytes(32, 0x13),
        }
        .into(),
        RaftSnapshotChunk {
            group_kind: RaftGroupKind::StorePartition,
            group_id: 1,
            snapshot_id: text("snap-0001"),
            meta_payload: bytes(64, 0x14),
            offset: 0,
            total_bytes: 256,
            done: true,
            chunk_sha256: [0x44; 32],
            data: bytes(256, 0x15),
        }
        .into(),
        RaftSnapshotAck {
            group_kind: RaftGroupKind::StorePartition,
            group_id: 1,
            next_offset: 256,
            accepted: true,
            response_payload: bytes(32, 0x16),
        }
        .into(),
        StoreRedirect {
            partition: 0,
            leader: Some(NodeId::new(2)),
            term: 5,
        }
        .into(),
        FrontAuthRequest {
            call: sample_call_id(1),
            op: 1,
            payload: bytes(64, 0x20),
        }
        .into(),
        FrontAuthResponse {
            call: sample_call_id(1),
            status: 200,
            payload: bytes(64, 0x21),
        }
        .into(),
        HookCallRequest {
            call: sample_call_id(2),
            target: text("resource:core-auth"),
            hook: text("on_connect"),
            payload: bytes(64, 0x22),
        }
        .into(),
        HookCallResponse {
            call: sample_call_id(2),
            status: 0,
            payload: bytes(32, 0x23),
        }
        .into(),
        IdemClaimRequest {
            resource: resource("shop"),
            key: text("order:123"),
            request_hash: [0x55; 32],
            ttl_ms: 60_000,
        }
        .into(),
        IdemClaimResponse {
            outcome: IdemOutcome::Claimed,
            cached_reply: bytes(0, 0),
        }
        .into(),
        IdemReleaseRequest {
            resource: resource("shop"),
            key: text("order:123"),
            succeeded: true,
            reply: bytes(32, 0x24),
        }
        .into(),
        IdemReleaseResponse { recorded: true }.into(),
    ]
}

#[allow(clippy::expect_used)]
fn sample_host_id() -> vn_types::HostId {
    vn_types::HostId::from_digest_prefix(&[0x5a; 32]).expect("non-zero host id")
}

fn sample_call_id(tag: u8) -> CallId {
    CallId::from_parts(1_800_000_000_000, [tag; 10])
}

#[allow(clippy::expect_used)]
fn lease_key(key: &str) -> LeaseKey {
    LeaseKey::new(key).expect("sample lease keys are valid")
}
