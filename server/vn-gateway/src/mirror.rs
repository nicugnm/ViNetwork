// SPDX-License-Identifier: MIT OR Apache-2.0
//! Entity mirrors from Cell streams (contracts A2: gateways hold mirrors, never authority; ADR-0003 rev 4 §D2, §D9).
//!
//! A mirror is what the gateway shows clients: position, server-derived velocity, archetype, flags, owner. It
//! accepts state only from a Cell whose lease is current and whose bounds (dilated by H) contain the reported
//! position, preferring the verified authority holder when the authority view knows it. Recovery may take
//! *validated kinematic fields* from mirrors (A2); gameplay fields never come from here.
//!
//! The mirror keeps a uniform grid per Space (128 m `[INVENTED]`) so interest selection touches only nearby
//! entities (per-client cost O(K), never O(players), ADR-0003 design rules).
//!
//! Local shim of the decoded Cell stream: `vn-bus` `CellDelta` carries `vn-repl`-encoded records; the edge child
//! decodes them into [`CellDeltaIn`] (NEEDS: `vn-repl` record decoder export).

use std::collections::HashMap;
use std::time::Instant;

use vn_types::{
    AuthorityEpoch, CellId, CellLeaseToken, EntityId, NodeId, OwnershipEpoch, SessionId, SpaceId,
    Tick, Vec3,
};

use crate::authority::AuthorityChanged;
use crate::idhash::{EntityMap, IdBuild};
use crate::partition::{LeaseCheck, PartitionView};

/// Grid cell size of the mirror index.
pub const GRID_M: f32 = 128.0;

/// Entity flags the gateway needs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntityFlags {
    /// A player's ped.
    pub player: bool,
    /// Hidden or spectator: removed server-side from every view (ADR-0003 §D9 leak minimisation).
    pub hidden: bool,
    /// Proxy-eligible (aircraft above 150 m AGL, flagged landmarks).
    pub proxy: bool,
}

/// A spawn (or first sight) of an entity in a Cell stream.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpawnIn {
    /// Entity.
    pub entity: EntityId,
    /// Authority epoch.
    pub epoch: AuthorityEpoch,
    /// Archetype (adapter-defined).
    pub archetype: u32,
    /// Position.
    pub position: Vec3,
    /// Server-derived velocity.
    pub velocity: Vec3,
    /// Heading, 1/256 turns.
    pub heading: u8,
    /// Flags.
    pub flags: EntityFlags,
    /// The session controlling it (a player's ped).
    pub controller: Option<SessionId>,
    /// The simulation owner (a client), if any.
    pub owner: Option<SessionId>,
    /// The Cell's ownership epoch for `owner` (bumped on every grant; carried in `OwnershipGrant`/`Revoke` and
    /// echoed in the owner's OWNER records). Meaningless without an owner.
    pub ownership_epoch: OwnershipEpoch,
}

/// A kinematic update.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UpdateIn {
    /// Entity.
    pub entity: EntityId,
    /// Position.
    pub position: Vec3,
    /// Server-derived velocity.
    pub velocity: Vec3,
    /// Heading, 1/256 turns.
    pub heading: u8,
    /// New simulation owner, if it changed (`Some(None)` = revoked).
    pub owner: Option<Option<SessionId>>,
    /// New ownership epoch, if it changed (a re-grant to the same owner changes only this).
    pub ownership_epoch: Option<OwnershipEpoch>,
}

/// One decoded Cell stream message per (cell, tick).
#[derive(Debug, Clone, PartialEq)]
pub struct CellDeltaIn {
    /// The sender's fencing token.
    pub sender: CellLeaseToken,
    /// The sender's node (for the unseen-id rule).
    pub sender_node: NodeId,
    /// Tick.
    pub tick: Tick,
    /// Spawns.
    pub spawns: Vec<SpawnIn>,
    /// Kinematic updates.
    pub updates: Vec<UpdateIn>,
    /// Despawns.
    pub despawns: Vec<EntityId>,
    /// Authority changes of the tick.
    pub authority: Vec<AuthorityChanged>,
}

/// A mirrored entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Mirrored {
    /// Entity.
    pub entity: EntityId,
    /// Space (from the reporting Cell).
    pub space: SpaceId,
    /// Reporting Cell.
    pub cell: CellId,
    /// Archetype.
    pub archetype: u32,
    /// Position.
    pub position: Vec3,
    /// Server-derived velocity.
    pub velocity: Vec3,
    /// Heading.
    pub heading: u8,
    /// Flags.
    pub flags: EntityFlags,
    /// Controlling session.
    pub controller: Option<SessionId>,
    /// Simulation owner.
    pub owner: Option<SessionId>,
    /// Ownership epoch of `owner`.
    pub ownership_epoch: OwnershipEpoch,
    /// Tick of the state.
    pub tick: Tick,
    /// When the gateway last accepted an update.
    pub updated: Instant,
}

fn grid_key(space: SpaceId, p: Vec3) -> (SpaceId, i32, i32) {
    let gx = (p.x / GRID_M).floor();
    let gy = (p.y / GRID_M).floor();
    // Positions are finite (decoders refuse non-finite floats); clamp so the cast is defined for any finite value.
    #[allow(clippy::cast_possible_truncation)]
    let k = (
        space,
        gx.clamp(-1.0e6, 1.0e6) as i32,
        gy.clamp(-1.0e6, 1.0e6) as i32,
    );
    k
}

/// The mirror table.
#[derive(Debug, Default)]
pub struct Mirror {
    entities: EntityMap<Mirrored>,
    grid: HashMap<(SpaceId, i32, i32), Vec<EntityId>, IdBuild>,
    /// When each Cell's stream last delivered an accepted frame. A Cell publishes a delta every tick but leaves out
    /// unchanged entities (`vn_cell_worker` stream: masked upserts), so an entity's own `updated` says nothing about
    /// an idle entity: its Cell's last frame does (W3code-4).
    cells_heard: HashMap<CellId, Instant, IdBuild>,
    max_entities: usize,
    rejected: u64,
}

impl Mirror {
    /// An empty mirror holding at most `max_entities`.
    pub fn new(max_entities: usize) -> Self {
        Self {
            max_entities,
            ..Self::default()
        }
    }

    /// Number of mirrored entities.
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Updates refused by the bounds/lease checks.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    /// The mirrored entity.
    pub fn get(&self, e: EntityId) -> Option<&Mirrored> {
        self.entities.get(&e)
    }

    fn grid_remove(&mut self, key: (SpaceId, i32, i32), e: EntityId) {
        if let Some(v) = self.grid.get_mut(&key) {
            if let Some(i) = v.iter().position(|x| *x == e) {
                v.swap_remove(i);
            }
            if v.is_empty() {
                self.grid.remove(&key);
            }
        }
    }

    fn set_position(
        &mut self,
        e: EntityId,
        space: SpaceId,
        old: Option<(SpaceId, Vec3)>,
        new: Vec3,
    ) {
        let new_key = grid_key(space, new);
        if let Some((os, op)) = old {
            let old_key = grid_key(os, op);
            if old_key == new_key {
                return;
            }
            self.grid_remove(old_key, e);
        }
        self.grid.entry(new_key).or_default().push(e);
    }

    /// Whether `sender` may report `position` (lease current, inside its bounds dilated by `h`).
    pub fn admissible(
        partition: &PartitionView,
        sender: CellLeaseToken,
        position: Vec3,
        h: f32,
    ) -> Option<SpaceId> {
        if partition.lease(sender.cell, sender.lease_epoch) != LeaseCheck::Current {
            return None;
        }
        let c = partition.get(sender.cell)?;
        c.bounds.dilate(h).contains(position).then_some(c.space)
    }

    /// Applies a spawn; `preferred_holder` is the verified authority holder if known.
    pub fn spawn(
        &mut self,
        partition: &PartitionView,
        sender: CellLeaseToken,
        tick: Tick,
        s: &SpawnIn,
        preferred_holder: Option<CellId>,
        now: Instant,
    ) -> bool {
        if preferred_holder.is_some_and(|h| h != sender.cell) {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        }
        let Some(space) = Self::admissible(partition, sender, s.position, 0.0) else {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        };
        let old = self.entities.get(&s.entity).map(|m| (m.space, m.position));
        if old.is_none() && self.entities.len() >= self.max_entities {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        }
        self.entities.insert(
            s.entity,
            Mirrored {
                entity: s.entity,
                space,
                cell: sender.cell,
                archetype: s.archetype,
                position: s.position,
                velocity: s.velocity,
                heading: s.heading,
                flags: s.flags,
                controller: s.controller,
                owner: s.owner,
                ownership_epoch: s.ownership_epoch,
                tick,
                updated: now,
            },
        );
        self.set_position(s.entity, space, old, s.position);
        true
    }

    /// Applies a kinematic update; `h` is the hysteresis for the bounds check.
    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &mut self,
        partition: &PartitionView,
        sender: CellLeaseToken,
        tick: Tick,
        u: &UpdateIn,
        preferred_holder: Option<CellId>,
        h: f32,
        now: Instant,
    ) -> bool {
        if preferred_holder.is_some_and(|holder| holder != sender.cell) {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        }
        let Some(space) = Self::admissible(partition, sender, u.position, h) else {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        };
        let Some(m) = self.entities.get_mut(&u.entity) else {
            return false;
        };
        if tick < m.tick {
            return false; // out of order
        }
        let old = (m.space, m.position);
        m.space = space;
        m.cell = sender.cell;
        m.position = u.position;
        m.velocity = u.velocity;
        m.heading = u.heading;
        if let Some(owner) = u.owner {
            m.owner = owner;
        }
        if let Some(epoch) = u.ownership_epoch {
            m.ownership_epoch = epoch;
        }
        m.tick = tick;
        m.updated = now;
        self.set_position(u.entity, space, Some(old), u.position);
        true
    }

    /// Removes an entity (despawn by its reporting Cell or the verified holder).
    pub fn despawn(
        &mut self,
        sender: CellId,
        e: EntityId,
        preferred_holder: Option<CellId>,
    ) -> bool {
        let Some(m) = self.entities.get(&e) else {
            return false;
        };
        let allowed = preferred_holder.map_or(m.cell == sender, |h| h == sender);
        if !allowed {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        }
        let key = grid_key(m.space, m.position);
        self.entities.remove(&e);
        self.grid_remove(key, e);
        true
    }

    /// Entities of `space` within `radius` (horizontal) of `pos`, in grid order.
    pub fn near(
        &self,
        space: SpaceId,
        pos: Vec3,
        radius: f32,
    ) -> impl Iterator<Item = &Mirrored> + '_ {
        let (_, gx0, gy0) = grid_key(space, Vec3::new(pos.x - radius, pos.y - radius, 0.0));
        let (_, gx1, gy1) = grid_key(space, Vec3::new(pos.x + radius, pos.y + radius, 0.0));
        let r2 = radius * radius;
        (gx0..=gx1)
            .flat_map(move |gx| (gy0..=gy1).map(move |gy| (space, gx, gy)))
            .filter_map(move |k| self.grid.get(&k))
            .flat_map(|v| v.iter())
            .filter_map(move |e| self.entities.get(e))
            .filter(move |m| m.position.distance_squared_xy(pos) <= r2)
    }

    /// The Cell `cell` delivered an accepted frame now (its lease is current): every entity it reports and did not
    /// remove is still there, changed or not.
    pub fn heard_from(&mut self, cell: CellId, now: Instant) {
        self.cells_heard.insert(cell, now);
    }

    /// Drops entities neither updated nor covered by a frame of their reporting Cell since `older_than` (the Cell
    /// stopped publishing, or the gateway stopped hearing it). An idle entity of a live Cell is never dropped: the
    /// Cell's stream omits unchanged entities (W3code-4: an idle player's own ped was pruned after 5 s and every
    /// owner update it sent afterwards was refused as `D9.owner_only`).
    pub fn prune(&mut self, older_than: Instant) -> Vec<EntityId> {
        let stale: Vec<EntityId> = self
            .entities
            .values()
            .filter(|m| {
                m.updated < older_than
                    && self
                        .cells_heard
                        .get(&m.cell)
                        .is_none_or(|t| *t < older_than)
            })
            .map(|m| m.entity)
            .collect();
        for e in &stale {
            if let Some(m) = self.entities.remove(e) {
                self.grid_remove(grid_key(m.space, m.position), *e);
            }
        }
        // Cells no longer heard and holding nothing are forgotten (bounded by the partition's Cells anyway).
        let held: std::collections::HashSet<CellId> =
            self.entities.values().map(|m| m.cell).collect();
        self.cells_heard
            .retain(|c, t| *t >= older_than || held.contains(c));
        stale
    }

    /// Iterates every mirrored entity.
    pub fn iter(&self) -> impl Iterator<Item = &Mirrored> + '_ {
        self.entities.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::tests::grid;
    use vn_types::LeaseEpoch;

    fn tok(c: u32) -> CellLeaseToken {
        CellLeaseToken {
            cell: CellId::new(c),
            lease_epoch: LeaseEpoch::new(1),
        }
    }

    fn spawn(e: u64, x: f32, y: f32) -> SpawnIn {
        SpawnIn {
            entity: EntityId::new(e).unwrap(),
            epoch: AuthorityEpoch::new(1),
            archetype: 1,
            position: Vec3::new(x, y, 0.0),
            velocity: Vec3::ZERO,
            heading: 0,
            flags: EntityFlags::default(),
            controller: None,
            owner: None,
            ownership_epoch: OwnershipEpoch::ZERO,
        }
    }

    #[test]
    fn bounds_and_grid_queries() {
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut m = Mirror::new(10_000);
        // Cell 1 covers (0..256, 0..256).
        assert!(m.spawn(&p, tok(1), Tick::new(1), &spawn(1, 10.0, 10.0), None, t));
        assert!(
            !m.spawn(&p, tok(1), Tick::new(1), &spawn(2, 300.0, 10.0), None, t),
            "outside sender bounds"
        );
        assert!(
            !m.spawn(
                &p,
                tok(5),
                Tick::new(1),
                &spawn(3, 300.0, 10.0),
                Some(CellId::new(1)),
                t
            ),
            "not the holder"
        );
        assert!(m.spawn(&p, tok(5), Tick::new(1), &spawn(3, 300.0, 10.0), None, t));
        assert_eq!(
            m.near(SpaceId::BASE, Vec3::new(0.0, 0.0, 0.0), 50.0)
                .count(),
            1
        );
        assert_eq!(
            m.near(SpaceId::BASE, Vec3::new(0.0, 0.0, 0.0), 400.0)
                .count(),
            2
        );
        // Update moves it across grid cells; the index follows.
        let u = UpdateIn {
            entity: EntityId::new(1).unwrap(),
            position: Vec3::new(250.0, 250.0, 0.0),
            velocity: Vec3::ZERO,
            heading: 3,
            owner: None,
            ownership_epoch: None,
        };
        assert!(m.update(&p, tok(1), Tick::new(2), &u, None, 32.0, t));
        assert_eq!(
            m.near(SpaceId::BASE, Vec3::new(0.0, 0.0, 0.0), 50.0)
                .count(),
            0
        );
        assert_eq!(
            m.near(SpaceId::BASE, Vec3::new(250.0, 250.0, 0.0), 1.0)
                .count(),
            1
        );
        // Out-of-order updates are ignored.
        assert!(!m.update(&p, tok(1), Tick::new(1), &u, None, 32.0, t));
        assert!(m.despawn(CellId::new(1), EntityId::new(1).unwrap(), None));
        assert_eq!(m.len(), 1);
        assert_eq!(m.prune(t + std::time::Duration::from_secs(1)).len(), 1);
        assert!(m.is_empty());
    }
}
