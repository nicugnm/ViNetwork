// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cold-start recovery (contracts C6; ADR-0008 §D4 as revised in r4.1; ADR-0003 §D7 rule (e)).
//!
//! A cold start (any whole-world restart, crash or restore) treats every Cell as fenced: each is granted a new
//! lease_epoch and recovers through `CheckpointRecover`. **Authority comes from the Raft-committed lease table plus
//! the latest validated batch of each committed (cell, lease_epoch), never from batch contents alone.** Per EntityId:
//!
//! 1. candidates whose (cell, lease_epoch) the committed lease table does not cover are ignored;
//! 2. one candidate → its Cell (a record keeps its epoch, no Resolve; an Offer copy restores at the source with a
//!    Resolve; a tombstone means the entity stays despawned);
//! 3. several → **pair evidence** eliminates candidates:
//!    - a record at *k* + 1 whose inbound link is the source's signed Offer at *k* beats that Offer copy and every
//!      other candidate of the source at ≤ *k* (the source gave the entity away at *k*);
//!    - an Offer copy from A to B at *k* is beaten by any candidate of B at ≥ *k* + 1 (B validated an inbound link
//!      at write time to hold it at *k* + 1, contracts C6);
//!    - a Cell's own Offer copy or tombstone at *k* beats only the same Cell's record at ≤ *k*;
//!    - a record carrying a recorded `Resolve` at epoch *r* beats every candidate below *r*;
//! 4. anything still contested goes to the A4 sweep: the newest committed evidence wins (ADR-0003 §D7 rule (d);
//!    ties by lowest CellId) and gets `Resolve{max verified + 2}`; if that evidence is a tombstone the entity stays
//!    despawned.
//!
//! **"Highest epoch wins" is never applied**: epochs only order candidates along verified pair links. Entities
//! created < C before a crash and never checkpointed stay lost (RES-16).

use std::collections::BTreeMap;

use vn_types::{AuthorityEpoch, CellId, EntityId, LeaseEpoch, Tick};

/// How a checkpointed record arrived (mirror of the store's `InboundLink`, verified at write time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// Held at the same epoch in the Cell's previous batch.
    Held,
    /// Fresh id of the writer's node.
    Fresh,
    /// The source's signed Offer at `epoch` (the record is at `epoch + 1`).
    Offer {
        /// Source Cell.
        source: CellId,
        /// Offered epoch *k*.
        epoch: AuthorityEpoch,
        /// Offer digest.
        digest: [u8; 32],
    },
    /// A cm decision id (PlaceDecision, teleport epoch).
    Decision {
        /// Decision id.
        decision_id: u64,
    },
    /// A cm Resolve.
    Resolve {
        /// Decision id.
        decision_id: u64,
    },
}

/// What a candidate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateKind {
    /// An entity record.
    Record {
        /// Its inbound link.
        link: LinkKind,
    },
    /// A retained Offer copy this Cell sent (the candidate epoch is the offered *k*).
    OfferCopy {
        /// Target Cell.
        target: CellId,
        /// Offer digest.
        digest: [u8; 32],
    },
    /// A despawn tombstone.
    Tombstone,
}

/// One appearance of an entity in a committed, write-time validated checkpoint batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// The entity.
    pub entity: EntityId,
    /// The batch's Cell.
    pub cell: CellId,
    /// The batch's lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// The batch tick (recency of the committed evidence).
    pub batch_tick: Tick,
    /// The candidate's authority epoch (records, tombstones) or offered epoch *k* (Offer copies).
    pub epoch: AuthorityEpoch,
    /// What it is.
    pub kind: CandidateKind,
}

/// The decision for one entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityDecision {
    /// The Cell keeps the entity at its recorded epoch; no Resolve needed (A4: intact state resumes).
    Keep {
        /// The Cell.
        cell: CellId,
        /// The epoch.
        epoch: AuthorityEpoch,
    },
    /// The Cell restores the entity (from its record or Offer copy) and keeps it RECOVERING until a `Resolve` at
    /// `epoch` (= max verified + 2) arrives.
    Resolve {
        /// The winner.
        cell: CellId,
        /// The Resolve epoch.
        epoch: AuthorityEpoch,
        /// Why a Resolve is needed.
        reason: ResolveReason,
    },
    /// The entity stays despawned.
    Dead,
}

/// Why an entity needs a Resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveReason {
    /// Only the source's Offer copy survived: the target never checkpointed the entity (ADR-0003 §D7 (b)).
    RestoreFromOffer,
    /// Several candidates survived pair evidence: the A4 sweep decided.
    Contested,
}

/// Why candidates were ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    /// The Cell is not in the committed lease table.
    UnknownCell,
    /// The batch's lease epoch exceeds the committed lease epoch.
    UncommittedLease,
}

/// The cold-start plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColdStartPlan {
    /// One decision per entity.
    pub decisions: BTreeMap<EntityId, EntityDecision>,
    /// Ignored candidates with the reason.
    pub ignored: Vec<(Candidate, IgnoreReason)>,
}

impl ColdStartPlan {
    /// Entities that need a Resolve.
    pub fn resolves(&self) -> impl Iterator<Item = (EntityId, CellId, AuthorityEpoch)> + '_ {
        self.decisions.iter().filter_map(|(e, d)| match d {
            EntityDecision::Resolve { cell, epoch, .. } => Some((*e, *cell, *epoch)),
            _ => None,
        })
    }
}

/// Looks up a recorded `Resolve` decision: `(entity, epoch, winner)`.
pub trait DecisionLookup {
    /// The Resolve recorded under `decision_id`, if any.
    fn resolve(&self, decision_id: u64) -> Option<(EntityId, AuthorityEpoch, CellId)>;
}

impl<F> DecisionLookup for F
where
    F: Fn(u64) -> Option<(EntityId, AuthorityEpoch, CellId)>,
{
    fn resolve(&self, decision_id: u64) -> Option<(EntityId, AuthorityEpoch, CellId)> {
        self(decision_id)
    }
}

/// True if `a` beats `b` by verified pair evidence (both for the same entity).
fn beats(a: &Candidate, b: &Candidate, decisions: &dyn DecisionLookup) -> bool {
    if a == b {
        return false;
    }
    match a.kind {
        CandidateKind::Record { link } => {
            match link {
                // B's record at k+1 linked to A's Offer at k beats A's candidates at ≤ k.
                LinkKind::Offer {
                    source,
                    epoch,
                    digest,
                } => {
                    if b.cell == source && a.epoch.is_pair_successor_of(epoch) && b.epoch <= epoch {
                        return match b.kind {
                            CandidateKind::OfferCopy { digest: d, .. } => {
                                d == digest || b.epoch < epoch
                            }
                            CandidateKind::Record { .. } => true,
                            CandidateKind::Tombstone => false,
                        };
                    }
                }
                // A recorded Resolve at r placed the entity here: it beats everything below r.
                LinkKind::Resolve { decision_id } => {
                    if let Some((entity, epoch, winner)) = decisions.resolve(decision_id)
                        && entity == a.entity
                        && winner == a.cell
                        && epoch == a.epoch
                        && b.epoch < epoch
                    {
                        return true;
                    }
                }
                LinkKind::Held | LinkKind::Fresh | LinkKind::Decision { .. } => {}
            }
            // Any candidate of B at ≥ k+1 beats A's Offer copy to B at k.
            offer_superseded_by(a, b)
        }
        CandidateKind::Tombstone => {
            // A tombstone at k beats only the same Cell's record at ≤ k (and Offer copies to its own Cell).
            (b.cell == a.cell
                && matches!(b.kind, CandidateKind::Record { .. })
                && b.epoch <= a.epoch)
                || offer_superseded_by(a, b)
        }
        CandidateKind::OfferCopy { .. } => {
            // A Cell's Offer copy at k beats its own record at ≤ k (it gave the entity away after holding it).
            (b.cell == a.cell
                && matches!(b.kind, CandidateKind::Record { .. })
                && b.epoch <= a.epoch)
                || offer_superseded_by(a, b)
        }
    }
}

/// True if `b` is an Offer copy to `a`'s Cell at k and `a` sits at ≥ k + 1.
fn offer_superseded_by(a: &Candidate, b: &Candidate) -> bool {
    match b.kind {
        CandidateKind::OfferCopy { target, .. } => target == a.cell && a.epoch > b.epoch,
        _ => false,
    }
}

/// Plans the cold start. `leases` is the committed lease table: Cell → current lease epoch.
pub fn plan(
    leases: &BTreeMap<CellId, LeaseEpoch>,
    candidates: &[Candidate],
    decisions: &dyn DecisionLookup,
) -> ColdStartPlan {
    let mut out = ColdStartPlan::default();
    let mut by_entity: BTreeMap<EntityId, Vec<Candidate>> = BTreeMap::new();
    for c in candidates {
        match leases.get(&c.cell) {
            None => out.ignored.push((*c, IgnoreReason::UnknownCell)),
            Some(committed) if c.lease_epoch > *committed => {
                out.ignored.push((*c, IgnoreReason::UncommittedLease))
            }
            Some(_) => by_entity.entry(c.entity).or_default().push(*c),
        }
    }
    for (entity, cands) in by_entity {
        let survivors: Vec<&Candidate> = cands
            .iter()
            .filter(|b| !cands.iter().any(|a| beats(a, b, decisions)))
            .collect();
        let decision = decide(&cands, &survivors);
        tracing::debug!(
            entity = entity.get(),
            candidates = cands.len(),
            survivors = survivors.len(),
            ?decision,
            "cold-start decision"
        );
        out.decisions.insert(entity, decision);
    }
    out
}

fn resolve_epoch(all: &[Candidate]) -> Option<AuthorityEpoch> {
    let max = all.iter().map(|c| c.epoch).max()?;
    AuthorityEpoch::resolve_after(max).ok()
}

/// The last tie-break of a contested decision: a tombstone (the despawn the holder decided) over a record over an
/// Offer copy (a copy is only evidence of a transfer in flight); within one kind the link (or the copy's target and
/// digest) makes the order total.
fn kind_rank(kind: CandidateKind) -> (u8, u8, u64, u64, [u8; 32]) {
    match kind {
        CandidateKind::Tombstone => (3, 0, 0, 0, [0; 32]),
        CandidateKind::Record { link } => {
            let (l, a, b, d) = match link {
                LinkKind::Held => (0, 0, 0, [0; 32]),
                LinkKind::Fresh => (1, 0, 0, [0; 32]),
                LinkKind::Offer {
                    source,
                    epoch,
                    digest,
                } => (2, u64::from(source.get()), u64::from(epoch.get()), digest),
                LinkKind::Decision { decision_id } => (3, decision_id, 0, [0; 32]),
                LinkKind::Resolve { decision_id } => (4, decision_id, 0, [0; 32]),
            };
            (2, l, a, b, d)
        }
        CandidateKind::OfferCopy { target, digest } => (1, 0, u64::from(target.get()), 0, digest),
    }
}

fn decide(all: &[Candidate], survivors: &[&Candidate]) -> EntityDecision {
    let live: Vec<&&Candidate> = survivors
        .iter()
        .filter(|c| !matches!(c.kind, CandidateKind::Tombstone))
        .collect();
    match (survivors.len(), live.as_slice()) {
        // Only tombstones survive: the entity was despawned.
        (n, []) if n > 0 => EntityDecision::Dead,
        // Exactly one surviving candidate.
        (1, [only]) => match only.kind {
            CandidateKind::Record { .. } => EntityDecision::Keep {
                cell: only.cell,
                epoch: only.epoch,
            },
            CandidateKind::OfferCopy { .. } => match resolve_epoch(all) {
                Some(epoch) => EntityDecision::Resolve {
                    cell: only.cell,
                    epoch,
                    reason: ResolveReason::RestoreFromOffer,
                },
                None => EntityDecision::Dead,
            },
            CandidateKind::Tombstone => EntityDecision::Dead,
        },
        // Contested (or every candidate beaten, which only inconsistent evidence produces): A4 sweep over the
        // survivors, or over everything if nothing survived.
        _ => {
            let pool: Vec<&Candidate> = if survivors.is_empty() {
                all.iter().collect()
            } else {
                survivors.to_vec()
            };
            // A total order (FZ-27 reproducer cold-start-order-dependent): the newest batch, then the lowest Cell,
            // then the highest authority epoch, then the kind; before, a (tick, Cell) tie between a tombstone and an
            // Offer copy of one batch was broken by iteration order (Dead in one order, Resolve in the other).
            let newest = pool.iter().max_by(|a, b| {
                a.batch_tick
                    .cmp(&b.batch_tick)
                    .then(b.cell.cmp(&a.cell))
                    .then(a.epoch.cmp(&b.epoch))
                    .then(kind_rank(a.kind).cmp(&kind_rank(b.kind)))
            });
            match (newest, resolve_epoch(all)) {
                (Some(n), _) if matches!(n.kind, CandidateKind::Tombstone) => EntityDecision::Dead,
                (Some(n), Some(epoch)) => EntityDecision::Resolve {
                    cell: n.cell,
                    epoch,
                    reason: ResolveReason::Contested,
                },
                _ => EntityDecision::Dead,
            }
        }
    }
}
