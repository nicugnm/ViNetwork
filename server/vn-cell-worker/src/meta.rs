// SPDX-License-Identifier: MIT OR Apache-2.0
//! Entity metadata on the Cell stream (ADR-0002 §D9 Cell → gateway; contracts A2 "gateways hold mirrors").
//!
//! A [`vn_repl::CellDelta`] carries kinematics and components, but a gateway also needs each entity's archetype,
//! simulation owner, ownership epoch, authority epoch and controlling session to build `Spawn`, `OwnershipGrant` and
//! `OwnershipRevoke` for its clients. The Cell publishes them as one framework-reserved component,
//! [`META_COMPONENT`], whenever an entity is new to the stream or any of these fields changed, and in every keyframe.
//!
//! The controlling session of a player's avatar is itself a framework component ([`CONTROLLER_COMPONENT`]) in the
//! entity record, so it travels in Offers and checkpoints with the entity.
//!
//! Component ids `0xFF00..=0xFFFF` are reserved for the framework `[INVENTED]`; the value layout is `[INVENTED]`
//! (NEEDS: network-architect to record it in spec/net.md or replace it with dedicated stream fields).

use vn_repl::ComponentValue;
use vn_repl::record::EntityRecord;
use vn_types::{AuthorityEpoch, BoundedVec, OwnershipEpoch, SessionId};

/// The stream metadata component (`[INVENTED]` id in the framework range).
pub const META_COMPONENT: u16 = 0xFF00;
/// The controlling session of a player avatar, kept in the entity record (`[INVENTED]` id).
pub const CONTROLLER_COMPONENT: u16 = 0xFF01;
/// First framework-reserved component id.
pub const FRAMEWORK_COMPONENTS: u16 = 0xFF00;

/// Number of `u32` fields in [`META_COMPONENT`].
const META_FIELDS: usize = 7;

/// What a stream subscriber needs besides kinematics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityMeta {
    /// Archetype (opaque to the framework).
    pub archetype: u32,
    /// The simulation owner, if any.
    pub owner: Option<SessionId>,
    /// The ownership epoch of `owner`.
    pub ownership_epoch: OwnershipEpoch,
    /// The authority epoch at the publishing Cell.
    pub authority_epoch: AuthorityEpoch,
    /// The controlling session (a player's avatar), if any.
    pub controller: Option<SessionId>,
}

fn split(s: Option<SessionId>) -> (u32, u32) {
    let v = s.map_or(0, SessionId::get);
    #[allow(clippy::cast_possible_truncation)]
    let lo = v as u32;
    let hi = u32::try_from(v >> 32).unwrap_or(u32::MAX);
    (lo, hi)
}

fn join(lo: u32, hi: u32) -> Option<SessionId> {
    let v = (u64::from(hi) << 32) | u64::from(lo);
    SessionId::new(v).ok()
}

impl EntityMeta {
    /// The metadata of `record`.
    pub fn of(record: &EntityRecord) -> Self {
        Self {
            archetype: record.archetype,
            owner: record.owner,
            ownership_epoch: record.ownership_epoch,
            authority_epoch: record.authority_epoch,
            controller: controller_of(record),
        }
    }

    /// As a stream component with change version `version`.
    pub fn to_component(&self, version: u32) -> ComponentValue {
        let (olo, ohi) = split(self.owner);
        let (clo, chi) = split(self.controller);
        let values = vec![
            self.archetype,
            olo,
            ohi,
            u32::from(self.ownership_epoch.get()),
            self.authority_epoch.get(),
            clo,
            chi,
        ];
        ComponentValue {
            id: META_COMPONENT,
            version,
            values: BoundedVec::new(values).unwrap_or_default(),
            last_writer: None,
        }
    }

    /// Decodes a [`META_COMPONENT`] value; `None` for any other id or a malformed value (untrusted input).
    pub fn from_component(c: &ComponentValue) -> Option<Self> {
        if c.id != META_COMPONENT || c.values.len() != META_FIELDS {
            return None;
        }
        let v = c.values.as_slice();
        let get = |i: usize| v.get(i).copied();
        Some(Self {
            archetype: get(0)?,
            owner: join(get(1)?, get(2)?),
            ownership_epoch: OwnershipEpoch::new(u16::try_from(get(3)?).ok()?),
            authority_epoch: AuthorityEpoch::new(get(4)?),
            controller: join(get(5)?, get(6)?),
        })
    }

    /// Finds and decodes the metadata component in `components`.
    pub fn find(components: &[ComponentValue]) -> Option<Self> {
        components
            .iter()
            .find(|c| c.id == META_COMPONENT)
            .and_then(Self::from_component)
    }
}

/// The record component naming `session` as the controller of a player avatar.
pub fn controller_component(session: SessionId) -> ComponentValue {
    let (lo, hi) = split(Some(session));
    ComponentValue {
        id: CONTROLLER_COMPONENT,
        version: 1,
        values: BoundedVec::new(vec![lo, hi]).unwrap_or_default(),
        last_writer: None,
    }
}

/// The controlling session recorded in `record`, if any.
pub fn controller_of(record: &EntityRecord) -> Option<SessionId> {
    let c = record
        .components
        .iter()
        .find(|c| c.id == CONTROLLER_COMPONENT)?;
    let v = c.values.as_slice();
    match v {
        [lo, hi] => join(*lo, *hi),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_repl::Kinematics;
    use vn_types::{EntityId, Tick};

    #[test]
    fn meta_round_trips_and_refuses_malformed_values() {
        let mut r = EntityRecord::new(
            EntityId::new(7).unwrap(),
            (1 << 24) | 5,
            Kinematics::default(),
            Tick::new(1),
        );
        r.owner = Some(SessionId::new((3u64 << 32) | 9).unwrap());
        r.ownership_epoch = OwnershipEpoch::new(4);
        r.authority_epoch = AuthorityEpoch::new(2);
        r.components = BoundedVec::new(vec![controller_component(
            SessionId::new((7u64 << 40) | 5).unwrap(),
        )])
        .unwrap();
        let m = EntityMeta::of(&r);
        assert_eq!(m.controller, SessionId::new((7u64 << 40) | 5).ok());
        let c = m.to_component(3);
        assert_eq!(EntityMeta::from_component(&c), Some(m));
        assert_eq!(EntityMeta::find(std::slice::from_ref(&c)), Some(m));

        let mut bad = c.clone();
        bad.values = BoundedVec::new(vec![1, 2]).unwrap();
        assert_eq!(EntityMeta::from_component(&bad), None);
        let mut big_epoch = c.clone();
        let mut v = big_epoch.values.as_slice().to_vec();
        v[3] = 70_000;
        big_epoch.values = BoundedVec::new(v).unwrap();
        assert_eq!(EntityMeta::from_component(&big_epoch), None);
        let mut other = c;
        other.id = 1;
        assert_eq!(EntityMeta::from_component(&other), None);
    }

    #[test]
    fn no_owner_is_zero() {
        let r = EntityRecord::new(
            EntityId::new(1).unwrap(),
            1,
            Kinematics::default(),
            Tick::new(0),
        );
        let m = EntityMeta::of(&r);
        assert_eq!(m.owner, None);
        assert_eq!(m.controller, None);
        assert_eq!(EntityMeta::from_component(&m.to_component(1)), Some(m));
    }
}
