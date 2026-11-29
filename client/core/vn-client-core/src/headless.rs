// SPDX-License-Identifier: MIT OR Apache-2.0
//! A pure-Rust, headless [`GameAdapter`]: an entity table and a local player, no game, no C ABI.
//!
//! For Rust hosts that drive the core without a Game Adapter library: `vn-bot` (one bot = one [`ClientCore`] + one
//! `HeadlessAdapter` + one mock-world agent) and tests. The host plays "the game": it moves the local player with
//! [`HeadlessAdapter::set_local_transform`] between pumps, exactly as a game would move the player's ped.
//! Every capability it offers is trivially [CONFIRMED] (it is its own world); no game fact is involved.
//!
//! [`ClientCore`]: crate::ClientCore

use std::collections::BTreeMap;

use crate::abi::*;
use crate::adapter::{AdapterError, Caps, EntityKind, GameAdapter, Handle};
use crate::math::Transform;

/// Most entities the table holds [INVENTED] (the core mirrors at most `session::MAX_ENTITIES`).
pub const MAX_ENTITIES: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct Entry {
    kind: EntityKind,
    model: u64,
    transform: Transform,
}

/// The headless adapter.
#[derive(Debug, Clone)]
pub struct HeadlessAdapter {
    local: Handle,
    local_transform: Transform,
    entities: BTreeMap<Handle, Entry>,
    next: Handle,
    /// Spawn calls served.
    pub spawns: u64,
    /// Despawn calls served.
    pub despawns: u64,
}

impl Default for HeadlessAdapter {
    fn default() -> Self {
        Self::new(Transform::default())
    }
}

impl HeadlessAdapter {
    /// An adapter whose local player starts at `t`.
    pub fn new(t: Transform) -> Self {
        Self {
            local: 1,
            local_transform: t,
            entities: BTreeMap::new(),
            next: 2,
            spawns: 0,
            despawns: 0,
        }
    }

    /// Moves the local player (the "game" does this; call between pumps).
    pub fn set_local_transform(&mut self, t: Transform) {
        self.local_transform = t;
    }

    /// The local player's transform (after the core applied corrections, if it owns the avatar).
    pub fn local_transform(&self) -> Transform {
        self.local_transform
    }

    /// Spawned (non-local) entities.
    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    /// Kind, model and transform of a spawned entity.
    pub fn entity(&self, h: Handle) -> Option<(EntityKind, u64, Transform)> {
        self.entities
            .get(&h)
            .map(|e| (e.kind, e.model, e.transform))
    }

    /// Removes an entity behind the core's back (tests: "the game lost it").
    pub fn lose(&mut self, h: Handle) -> bool {
        self.entities.remove(&h).is_some()
    }
}

fn caps_mask() -> u64 {
    [
        VN_CAP_LOCAL_PLAYER,
        VN_CAP_ENTITY_PED,
        VN_CAP_ENTITY_VEHICLE,
        VN_CAP_ENTITY_OBJECT,
        VN_CAP_TRANSFORM_READ,
        VN_CAP_TRANSFORM_WRITE,
        VN_CAP_VELOCITY,
    ]
    .iter()
    .fold(0, |m, c| m | cap_bit(*c))
}

impl GameAdapter for HeadlessAdapter {
    fn caps(&self) -> Caps {
        let m = caps_mask();
        Caps {
            supported: m,
            confirmed: m,
        }
    }

    fn spawn(
        &mut self,
        kind: EntityKind,
        model: u64,
        t: &Transform,
        _remote: bool,
    ) -> Result<Handle, AdapterError> {
        if !t.is_finite() || model == 0 {
            return Err(AdapterError(VN_E_INVALID_ARGUMENT));
        }
        if self.entities.len() >= MAX_ENTITIES {
            return Err(AdapterError(VN_E_LIMIT));
        }
        let h = self.next;
        self.next = self.next.saturating_add(1);
        self.entities.insert(
            h,
            Entry {
                kind,
                model,
                transform: *t,
            },
        );
        self.spawns = self.spawns.saturating_add(1);
        Ok(h)
    }

    fn despawn(&mut self, h: Handle) -> Result<(), AdapterError> {
        if h == self.local {
            return Err(AdapterError(VN_E_INVALID_ARGUMENT));
        }
        match self.entities.remove(&h) {
            Some(_) => {
                self.despawns = self.despawns.saturating_add(1);
                Ok(())
            }
            None => Err(AdapterError(VN_E_NOT_FOUND)),
        }
    }

    fn get_transform(&mut self, h: Handle) -> Result<Transform, AdapterError> {
        if h == self.local {
            return Ok(self.local_transform);
        }
        self.entities
            .get(&h)
            .map(|e| e.transform)
            .ok_or(AdapterError(VN_E_NOT_FOUND))
    }

    fn set_transform(&mut self, h: Handle, t: &Transform) -> Result<(), AdapterError> {
        if !t.is_finite() {
            return Err(AdapterError(VN_E_INVALID_ARGUMENT));
        }
        if h == self.local {
            self.local_transform = *t;
            return Ok(());
        }
        match self.entities.get_mut(&h) {
            Some(e) => {
                e.transform = *t;
                Ok(())
            }
            None => Err(AdapterError(VN_E_NOT_FOUND)),
        }
    }

    fn local_player(&mut self) -> Result<Handle, AdapterError> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_types::Vec3;

    #[test]
    fn table_semantics() {
        let mut a = HeadlessAdapter::new(Transform::at(Vec3::new(1.0, 2.0, 3.0)));
        assert!(a.caps().has(VN_CAP_TRANSFORM_WRITE));
        assert_eq!(a.caps().supported, a.caps().confirmed);
        let lp = a.local_player().unwrap();
        assert_eq!(a.get_transform(lp).unwrap().position.x, 1.0);
        let h = a
            .spawn(EntityKind::Vehicle, 5, &Transform::default(), true)
            .unwrap();
        assert_ne!(h, lp);
        assert_eq!(a.entity(h).unwrap().1, 5);
        a.set_transform(h, &Transform::at(Vec3::new(9.0, 0.0, 0.0)))
            .unwrap();
        assert_eq!(a.get_transform(h).unwrap().position.x, 9.0);
        assert_eq!(a.despawn(lp), Err(AdapterError(VN_E_INVALID_ARGUMENT)));
        a.despawn(h).unwrap();
        assert_eq!(a.despawn(h), Err(AdapterError(VN_E_NOT_FOUND)));
        assert_eq!(a.get_transform(h), Err(AdapterError(VN_E_NOT_FOUND)));
        let bad = Transform::at(Vec3::new(f32::NAN, 0.0, 0.0));
        assert!(a.set_transform(lp, &bad).is_err());
        assert!(
            a.spawn(EntityKind::Ped, 0, &Transform::default(), true)
                .is_err()
        );
    }
}
