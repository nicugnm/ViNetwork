// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-27 (threat model §10, gate M1): checkpoint batch decode, write validation and the cold-start merge
//! (`vn-store` with `vn-repl`'s C6 rules; `vn-cell-manager`'s cold-start plan; contracts C1-C6, ADR-0008 §D4).
//!
//! Three modes:
//! 1. **Decode.** `decode_batch` is total on any bytes; an accepted batch re-encodes to bytes that decode to a
//!    batch with the same encoding.
//! 2. **Write validation and the store core.** The fuzzer builds a sequence of batches for Cell 1 (held by node
//!    1 at lease epoch E) with honest and forged parts: foreign writers and Cells, wrong lease epochs and authority
//!    spaces, positions out of the dilated bounds or not finite, duplicate ids, entities whose inbound link is
//!    forged (junk signatures, unknown decisions, Offers signed by the wrong node or for another target, epoch
//!    jumps that are not "+1 with the correct previous", fresh ids outside the writer's block) and recoveries that
//!    raise the fence. Oracle: an accepted batch has the holder as writer, the lease epoch and authority space of
//!    the lease, a stamp above the stored one and above the fence, every record inside the dilated bounds, no
//!    duplicate, and no non-carried entity whose link the harness forged. The store core then acknowledges it, its
//!    stored stamps and fence floors never go backwards, and `Recover` returns the latest stored batch.
//! 3. **Cold-start merge.** Fuzzer-built candidate sets of the shape the store produces (one batch per Cell);
//!    oracle: decisions only name committed candidates; a Resolve
//!    epoch is above every candidate's epoch; the plan does not depend on candidate order; and "highest epoch
//!    wins" is never applied: adding an unlinked record with a higher epoch but older evidence to a Keep turns it
//!    into a contested Resolve at the original Cell, never a Keep of the newcomer.
#![no_main]

use std::collections::{BTreeMap, HashMap, HashSet};

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use vn_cell_manager::cold_start::{
    self, Candidate, CandidateKind, EntityDecision, LinkKind, ResolveReason,
};
use vn_fuzz::mac64;
use vn_repl::schema::Kinematics;
use vn_repl::{DecisionId, Digest32, OfferSigner, Resolve, ResolveBody, Signature64};
use vn_store::checkpoint::{
    Aabb, CheckpointBatch, CheckpointCore, CheckpointEntity, EntityRecord, IdBlocks, InboundLink,
    LeaseHistory, LeaseView, LinkVerifier, OfferHeader, SignedOffer, StoreCommand, StoreResponse,
    ValidationInput, decode_batch, encode_batch, validate_batch,
};
use vn_types::{
    AuthSpaceId, AuthorityEpoch, BoundedBytes, BoundedVec, CellId, CellLeaseToken, EntityId,
    EntityIdBlock, EntityIdBlockIndex, LeaseEpoch, NodeId, Tick, Vec3,
};

const CM: u64 = 0xc0ffee;
const DILATION: f32 = 32.0;
const BLOCK1_FIRST: u64 = 65_536;

fn node_secret(n: NodeId) -> u64 {
    0x5ec0_0000 + u64::from(n.get())
}

struct Signer(NodeId);
impl OfferSigner for Signer {
    fn node(&self) -> NodeId {
        self.0
    }
    fn sign(&self, d: &Digest32) -> Signature64 {
        Signature64(mac64(node_secret(self.0), &d.0))
    }
}

struct World {
    decisions: HashSet<(u64, u64, u32)>,
}
impl IdBlocks for World {
    fn block_for(&self, entity: EntityId) -> Option<EntityIdBlock> {
        (EntityIdBlockIndex::of(entity).get() == 1).then(|| EntityIdBlock {
            index: EntityIdBlockIndex::of(entity),
            node: NodeId::new(1),
            grant_tick: Tick::new(0),
        })
    }
}
impl LeaseHistory for World {
    fn holder_at(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId> {
        // Cell 2 was held by node 2 at epoch 1 (it hands entities to Cell 1); Cell 1 by node 1 at every epoch.
        match (cell.get(), lease_epoch.get()) {
            (2, 1) => Some(NodeId::new(2)),
            (1, _) => Some(NodeId::new(1)),
            _ => None,
        }
    }
}
impl LinkVerifier for World {
    fn node_signed(&self, node: NodeId, digest: &Digest32, sig: &Signature64) -> bool {
        sig.0 == mac64(node_secret(node), &digest.0)
    }
    fn cm_signed(&self, digest: &Digest32, sig: &Signature64) -> bool {
        sig.0 == mac64(CM, &digest.0)
    }
    fn decision(&self, decision: DecisionId, entity: EntityId, cell: CellId) -> bool {
        self.decisions
            .contains(&(decision.0, entity.get(), cell.get()))
    }
}

#[derive(Arbitrary, Debug)]
struct Ent {
    id: u8,
    pos: u8,
    epoch: u8,
    link: u8,
    spawned_ago: u8,
    junk: u8,
}

#[derive(Arbitrary, Debug)]
struct Batch {
    cell: u8,
    writer: u8,
    lease: u8,
    space: u8,
    tick: u16,
    ents: Vec<Ent>,
    carry: bool,
    recover_before: Option<u8>,
}

/// Builds one entity; returns it and whether the harness forged its link (a forged link must never be accepted
/// unless the entity is carried unchanged from the previous batch).
fn entity(e: &Ent, tick: Tick, w: &mut World) -> Option<(CheckpointEntity, bool)> {
    let fresh_range = !e.id.is_multiple_of(3);
    let id = EntityId::new(if fresh_range {
        BLOCK1_FIRST + u64::from(e.id % 16)
    } else {
        1 + u64::from(e.id % 16)
    })
    .ok()?;
    let pos = match e.pos % 6 {
        0 => Vec3::new(50.0, 50.0, 50.0),
        1 => Vec3::new(-31.0, 50.0, 50.0),
        2 => Vec3::new(131.5, 99.0, 1.0),
        3 => Vec3::new(-40.0, 50.0, 50.0),
        4 => Vec3::new(50.0, 300.0, 50.0),
        _ => Vec3::new(f32::NAN, 0.0, 0.0),
    };
    let kin = Kinematics {
        pos,
        vel: Vec3::new(0.0, 0.0, 0.0),
        yaw: 0.0,
        flags: 0,
    };
    let spawned_at = Tick::new(tick.get().saturating_sub(u64::from(e.spawned_ago) * 10));
    let mut record = EntityRecord::new(id, 1, kin, spawned_at);
    let k = u32::from(e.epoch % 4);
    let (inbound, lineage, forged) = match e.link % 8 {
        // Fresh at epoch 0: honest only for an id of node 1's block.
        0 => {
            record.authority_epoch = AuthorityEpoch::ZERO;
            (InboundLink::Fresh, Vec::new(), !fresh_range)
        }
        // Fresh claimed at a later epoch: forged.
        1 => {
            record.authority_epoch = AuthorityEpoch::new(k + 1);
            (InboundLink::Fresh, Vec::new(), true)
        }
        // Honest Offer from Cell 2 (node 2, lease 1) at k; the record sits at k + 1.
        2 | 3 => {
            let o = OfferHeader {
                entity: id,
                epoch: AuthorityEpoch::new(k),
                source: CellLeaseToken {
                    cell: CellId::new(2),
                    lease_epoch: LeaseEpoch::new(1),
                },
                target: CellLeaseToken {
                    cell: CellId::new(1),
                    lease_epoch: LeaseEpoch::new(1),
                },
                decision: None,
                attempt: 1,
            }
            .sign(&Signer(NodeId::new(2)));
            // link 3: an epoch jump (k + 2) on an honest Offer.
            let jump = e.link % 8 == 3;
            record.authority_epoch = AuthorityEpoch::new(if jump { k + 2 } else { k + 1 });
            (InboundLink::Offer(o), vec![o], jump)
        }
        // An Offer signed by the wrong node, or with a junk signature, or for another target.
        4 => {
            let header = OfferHeader {
                entity: id,
                epoch: AuthorityEpoch::new(k),
                source: CellLeaseToken {
                    cell: CellId::new(2),
                    lease_epoch: LeaseEpoch::new(1),
                },
                target: CellLeaseToken {
                    cell: CellId::new(if e.junk.is_multiple_of(2) { 1 } else { 3 }),
                    lease_epoch: LeaseEpoch::new(1),
                },
                decision: None,
                attempt: 1,
            };
            let o = match e.junk % 3 {
                0 => header.sign(&Signer(NodeId::new(3))),
                1 => SignedOffer {
                    header,
                    signer: NodeId::new(2),
                    signature: Signature64([e.junk; 64]),
                },
                _ => header.sign(&Signer(NodeId::new(2))),
            };
            // Only the honestly signed Offer to Cell 1 is genuine.
            let genuine = e.junk % 3 == 2 && e.junk.is_multiple_of(2);
            record.authority_epoch = AuthorityEpoch::new(k + 1);
            (InboundLink::Offer(o), vec![o], !genuine)
        }
        // A cm decision, recorded (honest) or not (forged).
        5 => {
            let d = 500 + u64::from(e.junk % 4);
            let honest = e.junk.is_multiple_of(2);
            if honest {
                w.decisions.insert((d, id.get(), 1));
            }
            record.authority_epoch = AuthorityEpoch::new(k);
            (
                InboundLink::Decision(DecisionId(d)),
                Vec::new(),
                !honest && !w.decisions.contains(&(d, id.get(), 1)),
            )
        }
        // A cm Resolve placing the entity in Cell 1 at its epoch, signed (honest) or not.
        6 => {
            let body = ResolveBody {
                entity: id,
                epoch: AuthorityEpoch::new(k + 2),
                winner: CellLeaseToken {
                    cell: CellId::new(1),
                    lease_epoch: LeaseEpoch::new(1),
                },
                decision: DecisionId(900),
            };
            let honest = e.junk.is_multiple_of(2);
            let signature = if honest {
                Signature64(mac64(CM, &body.digest().0))
            } else {
                Signature64([e.junk; 64])
            };
            record.authority_epoch = AuthorityEpoch::new(k + 2);
            (
                InboundLink::Resolve(Resolve { body, signature }),
                Vec::new(),
                !honest,
            )
        }
        // An honest Offer whose lineage is missing (the inbound Offer must end the lineage).
        _ => {
            let o = OfferHeader {
                entity: id,
                epoch: AuthorityEpoch::new(k),
                source: CellLeaseToken {
                    cell: CellId::new(2),
                    lease_epoch: LeaseEpoch::new(1),
                },
                target: CellLeaseToken {
                    cell: CellId::new(1),
                    lease_epoch: LeaseEpoch::new(1),
                },
                decision: None,
                attempt: 1,
            }
            .sign(&Signer(NodeId::new(2)));
            record.authority_epoch = AuthorityEpoch::new(k + 1);
            (InboundLink::Offer(o), Vec::new(), true)
        }
    };
    let lineage = BoundedVec::new(lineage).ok()?;
    Some((
        CheckpointEntity {
            record,
            inbound,
            lineage,
        },
        forged,
    ))
}

fn in_dilated(p: Vec3) -> bool {
    let lo = -DILATION;
    let hi = 100.0 + DILATION;
    p.is_finite()
        && (lo..=hi).contains(&p.x)
        && (lo..=hi).contains(&p.y)
        && (lo..=hi).contains(&p.z)
}

fn writes(batches: Vec<Batch>, lease_e: u8) {
    let mut w = World {
        decisions: HashSet::new(),
    };
    let e = LeaseEpoch::new(u32::from(lease_e % 3) + 1);
    let lease = LeaseView {
        holder: NodeId::new(1),
        lease_epoch: e,
        auth_space: AuthSpaceId::new(1),
        bounds: match Aabb::new(Vec3::new(0.0, 0.0, 0.0), Vec3::new(100.0, 100.0, 100.0)) {
            Some(b) => b,
            None => panic!("harness bounds"),
        },
        dilation_m: DILATION,
    };
    // Cell 2 (the neighbour): node 2 at lease epoch 1. The store looks the lease up by the batch's Cell.
    let lease2 = LeaseView {
        holder: NodeId::new(2),
        lease_epoch: LeaseEpoch::new(1),
        auth_space: AuthSpaceId::new(1),
        bounds: match Aabb::new(Vec3::new(100.0, 0.0, 0.0), Vec3::new(200.0, 100.0, 100.0)) {
            Some(b) => b,
            None => panic!("harness bounds"),
        },
        dilation_m: DILATION,
    };
    let mut core = CheckpointCore::new();
    let mut prev: Option<CheckpointBatch> = None;
    let mut floor: Option<LeaseEpoch> = None;
    let mut index = 0u64;
    let now = Tick::new(100_000);
    for b in batches.into_iter().take(12) {
        index += 1;
        if let Some(f) = b.recover_before {
            let le = LeaseEpoch::new(u32::from(f % 5));
            let r = core.apply_command(
                index,
                &StoreCommand::Recover {
                    cell: CellId::new(1),
                    lease_epoch: le,
                },
            );
            let StoreResponse::Recovered { floor: got, batch } = r else {
                panic!("Recover answered {r:?}");
            };
            if floor.is_some_and(|old| got < old) || got < le {
                panic!("fence floor went back: {floor:?} -> {got:?} (asked {le:?})");
            }
            floor = Some(got);
            let back = batch.and_then(|bb| decode_batch(bb.as_slice()).ok());
            if back.as_ref().map(encode_batch).and_then(Result::ok)
                != prev.as_ref().map(encode_batch).and_then(Result::ok)
            {
                panic!("Recover did not return the latest stored batch");
            }
            index += 1;
        }
        let tick = Tick::new(50_000 + u64::from(b.tick));
        let mut ents = Vec::new();
        let mut forged = HashMap::new();
        if b.carry
            && let Some(p) = &prev
        {
            for c in p.entities.iter().take(8) {
                ents.push(c.clone());
                forged.insert(c.record.id, false);
            }
        }
        for x in b.ents.iter().take(12) {
            if let Some((ce, f)) = entity(x, tick, &mut w) {
                forged.insert(
                    ce.record.id,
                    f || forged.get(&ce.record.id).copied().unwrap_or(false),
                );
                ents.push(ce);
            }
        }
        let Ok(entities) = BoundedVec::new(ents) else {
            continue;
        };
        let batch = CheckpointBatch {
            cell: CellId::new(if b.cell.is_multiple_of(4) { 2 } else { 1 }),
            auth_space: AuthSpaceId::new(if b.space.is_multiple_of(5) { 2 } else { 1 }),
            lease_epoch: LeaseEpoch::new(if b.lease.is_multiple_of(4) {
                e.get() + 1
            } else {
                e.get()
            }),
            tick,
            writer: NodeId::new(if b.writer.is_multiple_of(4) { 3 } else { 1 }),
            entities,
            offer_copies: BoundedVec::empty(),
            tombstones: BoundedVec::empty(),
        };
        let for_cell1 = batch.cell == CellId::new(1);
        let input = ValidationInput {
            writer: NodeId::new(1),
            lease: Some(if for_cell1 { &lease } else { &lease2 }),
            floor: if for_cell1 { floor } else { None },
            prev: if for_cell1 { prev.as_ref() } else { None },
            ids: &w,
            history: &w,
            links: &w,
            now,
        };
        if validate_batch(&batch, &input).is_err() {
            continue;
        }
        // Accepted: check everything the rules promise.
        if batch.writer != lease.holder
            || batch.lease_epoch != lease.lease_epoch
            || batch.auth_space != lease.auth_space
        {
            panic!(
                "accepted a batch from a foreign writer, lease or authority space: {:?}",
                (batch.writer, batch.lease_epoch, batch.auth_space)
            );
        }
        if batch.cell != CellId::new(1) {
            panic!("accepted a batch for a Cell the writer does not hold");
        }
        if floor.is_some_and(|f| batch.lease_epoch < f) {
            panic!("accepted a batch below the fence");
        }
        if let Some(p) = &prev
            && batch.stamp() <= p.stamp()
        {
            panic!("accepted a stale stamp");
        }
        let prev_epochs: HashMap<EntityId, AuthorityEpoch> = prev
            .as_ref()
            .map(|p| {
                p.entities
                    .iter()
                    .map(|c| (c.record.id, c.record.authority_epoch))
                    .collect()
            })
            .unwrap_or_default();
        let mut seen = HashSet::new();
        for c in batch.entities.iter() {
            let r = &c.record;
            if !seen.insert(r.id) {
                panic!("accepted a duplicate entity {r:?}");
            }
            if !in_dilated(r.kin.pos) {
                panic!(
                    "accepted a record outside the dilated bounds: {:?}",
                    r.kin.pos
                );
            }
            let carried = prev_epochs.get(&r.id) == Some(&r.authority_epoch);
            if !carried && forged.get(&r.id).copied().unwrap_or(true) {
                panic!(
                    "accepted a forged or epoch-jumped record: {:?} link {:?}",
                    r.id, c.inbound
                );
            }
        }
        let bytes = match encode_batch(&batch)
            .ok()
            .and_then(|v| BoundedBytes::new(v).ok())
        {
            Some(b) => b,
            None => panic!("an accepted batch does not encode"),
        };
        let stored = prev.as_ref().map(CheckpointBatch::stamp);
        let r = core.apply_command(
            index,
            &StoreCommand::Write {
                writer: NodeId::new(1),
                prev: stored,
                batch: bytes,
            },
        );
        match r {
            StoreResponse::Ack { stamp, .. } if stamp == batch.stamp() => {}
            other => panic!("the store core refused a validated batch: {other:?}"),
        }
        prev = Some(batch);
    }
}

#[derive(Arbitrary, Debug, Clone, Copy)]
struct Cand {
    entity: u8,
    cell: u8,
    lease: u8,
    tick: u8,
    epoch: u8,
    kind: u8,
    src: u8,
    k: u8,
}

fn candidate(c: &Cand) -> Option<Candidate> {
    let epoch = AuthorityEpoch::new(u32::from(c.epoch % 8));
    let kind = match c.kind % 6 {
        0 => CandidateKind::Record {
            link: LinkKind::Held,
        },
        1 => CandidateKind::Record {
            link: LinkKind::Fresh,
        },
        2 => CandidateKind::Record {
            link: LinkKind::Offer {
                source: CellId::new(u32::from(c.src % 4) + 1),
                epoch: AuthorityEpoch::new(u32::from(c.k % 8)),
                digest: [c.k; 32],
            },
        },
        3 => CandidateKind::Record {
            link: LinkKind::Resolve {
                decision_id: u64::from(c.k % 4),
            },
        },
        // An Offer copy always targets another Cell (validate_batch: `h.target != batch.cell`).
        4 => CandidateKind::OfferCopy {
            target: CellId::new((u32::from(c.cell % 5) + u32::from(c.src % 3)) % 5 + 1),
            digest: [c.k; 32],
        },
        _ => CandidateKind::Tombstone,
    };
    Some(Candidate {
        entity: EntityId::new(u64::from(c.entity % 3) + 1).ok()?,
        cell: CellId::new(u32::from(c.cell % 5) + 1),
        lease_epoch: LeaseEpoch::new(u32::from(c.lease % 3) + 1),
        batch_tick: Tick::new(u64::from(c.tick) + 10),
        epoch,
        kind,
    })
}

fn merge(cands: Vec<Cand>, rotate: u8) {
    // Cells 1..=4 are committed at lease epoch 2; Cell 5 is unknown.
    let leases: BTreeMap<CellId, LeaseEpoch> = (1..=4)
        .map(|c| (CellId::new(c), LeaseEpoch::new(2)))
        .collect();
    let decisions = |d: u64| -> Option<(EntityId, AuthorityEpoch, CellId)> {
        Some((
            EntityId::new(d % 3 + 1).ok()?,
            AuthorityEpoch::new(5),
            CellId::new((d % 4) as u32 + 1),
        ))
    };
    // Only candidate sets the store can produce: one committed batch per Cell (one batch tick and lease epoch per
    // Cell) and, within a batch, at most one record or tombstone per entity (validate_batch refuses a tombstone
    // beside a record). A tombstone beside an Offer copy of the same entity is still generated although
    // validate_batch now refuses it too: `plan` must be order-independent on any input (regression input
    // fuzz/artifacts/fz27_checkpoint/cold-start-order-dependent.bin).
    let mut batch_of: HashMap<CellId, (Tick, LeaseEpoch)> = HashMap::new();
    let mut held: HashSet<(EntityId, CellId)> = HashSet::new();
    let all: Vec<Candidate> = cands
        .iter()
        .take(24)
        .filter_map(candidate)
        .filter_map(|mut c| {
            let (t, l) = *batch_of
                .entry(c.cell)
                .or_insert((c.batch_tick, c.lease_epoch));
            c.batch_tick = t;
            c.lease_epoch = l;
            let one_per_batch = matches!(
                c.kind,
                CandidateKind::Record { .. } | CandidateKind::Tombstone
            );
            (!one_per_batch || held.insert((c.entity, c.cell))).then_some(c)
        })
        .collect();
    let plan = cold_start::plan(&leases, &all, &decisions);
    let committed = |c: &Candidate| leases.get(&c.cell).is_some_and(|l| c.lease_epoch <= *l);
    for (ig, _) in &plan.ignored {
        if committed(ig) {
            panic!("a committed candidate was ignored: {ig:?}");
        }
    }
    for (entity, d) in &plan.decisions {
        let mine: Vec<&Candidate> = all
            .iter()
            .filter(|c| c.entity == *entity && committed(c))
            .collect();
        if mine.is_empty() {
            panic!("decision for {entity:?} without a committed candidate");
        }
        match d {
            EntityDecision::Keep { cell, epoch } => {
                if !mine.iter().any(|c| {
                    c.cell == *cell
                        && c.epoch == *epoch
                        && matches!(c.kind, CandidateKind::Record { .. })
                }) {
                    panic!("Keep {cell:?}@{epoch:?} names no committed record of {entity:?}");
                }
            }
            EntityDecision::Resolve { cell, epoch, .. } => {
                if !mine.iter().any(|c| c.cell == *cell) {
                    panic!("Resolve into {cell:?}, where {entity:?} has no candidate");
                }
                if mine.iter().any(|c| c.epoch >= *epoch) {
                    panic!("Resolve epoch {epoch:?} is not above every candidate of {entity:?}");
                }
            }
            EntityDecision::Dead => {}
        }
    }
    // Order independence.
    let mut rot = all.clone();
    if !rot.is_empty() {
        let n = usize::from(rotate) % rot.len();
        rot.rotate_left(n);
        rot.reverse();
    }
    let plan2 = cold_start::plan(&leases, &rot, &decisions);
    if plan2.decisions != plan.decisions {
        panic!(
            "the plan depends on candidate order:\n{:?}\n{:?}\ncandidates {all:#?}",
            plan.decisions, plan2.decisions
        );
    }
    // Never "highest epoch wins": an unlinked newcomer with a higher epoch and older evidence turns a Keep into a
    // contested Resolve at the original Cell.
    for (entity, d) in &plan.decisions {
        let EntityDecision::Keep { cell, epoch: _ } = *d else {
            continue;
        };
        let mine: Vec<&Candidate> = all
            .iter()
            .filter(|c| c.entity == *entity && committed(c))
            .collect();
        let max = mine.iter().map(|c| c.epoch.get()).max().unwrap_or(0);
        let oldest = mine.iter().map(|c| c.batch_tick.get()).min().unwrap_or(0);
        if oldest == 0 {
            continue;
        }
        // Cell 4 at lease 1 is committed; skip if the entity already has a candidate there.
        if mine.iter().any(|c| c.cell == CellId::new(4)) {
            continue;
        }
        let newcomer = Candidate {
            entity: *entity,
            cell: CellId::new(4),
            lease_epoch: LeaseEpoch::new(1),
            batch_tick: Tick::new(oldest - 1),
            epoch: AuthorityEpoch::new(max + 1),
            kind: CandidateKind::Record {
                link: LinkKind::Fresh,
            },
        };
        let mut with = all.clone();
        with.push(newcomer);
        let p3 = cold_start::plan(&leases, &with, &decisions);
        match p3.decisions.get(entity) {
            Some(EntityDecision::Resolve {
                cell: c,
                reason: ResolveReason::Contested,
                epoch,
            }) if *c == cell && epoch.get() > max + 1 => {}
            other => panic!(
                "a higher-epoch unlinked record changed Keep({cell:?}) into {other:?} (highest epoch must not win)"
            ),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            if let Ok(b) = decode_batch(rest) {
                let enc = encode_batch(&b)
                    .unwrap_or_else(|e| panic!("a decoded batch does not encode: {e:?}"));
                let again = decode_batch(&enc)
                    .unwrap_or_else(|e| panic!("own encoding does not decode: {e:?}"));
                if encode_batch(&again).ok() != Some(enc) {
                    panic!("batch encoding is not stable");
                }
            }
        }
        1 => {
            let mut u = Unstructured::new(rest);
            let e: u8 = u.arbitrary().unwrap_or(0);
            let batches: Vec<Batch> = u.arbitrary().unwrap_or_default();
            writes(batches, e);
        }
        _ => {
            let mut u = Unstructured::new(rest);
            let rot: u8 = u.arbitrary().unwrap_or(0);
            let cands: Vec<Cand> = u.arbitrary().unwrap_or_default();
            merge(cands, rot);
        }
    }
});
