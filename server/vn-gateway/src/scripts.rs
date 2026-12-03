// SPDX-License-Identifier: MIT OR Apache-2.0
//! Script net events on the client wire's provisional messages (`vn_runtime_core::wire`: `ResourceList` 0x8101 on
//! CONTROL, `ScriptEvent` 0x8102 on EVENTS; `[INVENTED]` until `vn-proto` assigns the `0x3000..=0x6FFF` script ids).
//!
//! **Client → server:** a `ScriptEvent` names its resource and event (the event's schema id). The gateway accepts it
//! only if the world loaded that resource and it declares the event `client->sim` ([`ScriptRegistry`], from each
//! bundle's `events.json`); the payload must fit the declared `max-bytes`, validate against the declared record (P1:
//! shape, sizes, ranges; validation is not authorization) and respect the per-(session, event) rate and burst. Then it
//! goes to the authority Cell of the session's player entity as a `ClientItem::Event` (ADR-0002 §D9 row 1), where the
//! sim executor validates it again before a handler runs. `client->service` events are refused until the services
//! child exists.
//!
//! **Server → client:** executors send sealed `ScriptEvent`s in `ClientDelivery`; the gateway queues them on the
//! session's EVENTS channel unchanged (reliable within a session, contracts §5.2). The world's `ResourceList` is sent on
//! CONTROL right after `Welcome` and again whenever it changes (hot reload).

use std::collections::HashMap;
use std::sync::Arc;

use vn_runtime_core::schema::{Direction, EventSchema};
use vn_types::ResourceId;

/// Most declared client events in one world `[INVENTED]` (bounds the per-session bucket maps too).
pub const MAX_SCRIPT_EVENTS: usize = 4096;

/// The client → server script events the world's resources declare.
#[derive(Debug, Default, Clone)]
pub struct ScriptRegistry {
    by: HashMap<(ResourceId, String), Arc<EventSchema>>,
    dropped: usize,
}

impl ScriptRegistry {
    /// An empty registry (every script event is refused).
    pub fn new() -> Self {
        Self::default()
    }

    /// The registry of `resources`' declared events. Only `client->*` events are kept; beyond
    /// [`MAX_SCRIPT_EVENTS`] the rest are dropped (and logged).
    ///
    /// **Package rule** (contracts revision 4.4 P6, fix-plan R0-1 (b)): an event whose id is not in its declaring
    /// resource's own package (`<ns>:<name>/<interface>.<item>` for resource `<ns>-<name>`), and every declaration of
    /// an id that two resources declare, is dropped with an error and counted ([`ScriptRegistry::dropped`]): the
    /// gateway never routes or signs for it. The world loader refuses such a resource before it gets here; this is
    /// the gateway's own fail-closed check, because the receipt it mints names the registry key as the declaring
    /// resource.
    pub fn from_declared<'a>(
        resources: impl IntoIterator<Item = (&'a ResourceId, &'a [EventSchema])>,
    ) -> Self {
        let mut by = HashMap::new();
        let mut owners: HashMap<String, ResourceId> = HashMap::new();
        let mut duplicated: Vec<String> = Vec::new();
        let mut dropped = 0usize;
        for (r, events) in resources {
            for e in events.iter().filter(|e| e.dir.from_client()) {
                if let Err(why) = vn_runtime_core::schema::check_event_id(r, &e.name) {
                    dropped = dropped.saturating_add(1);
                    tracing::error!(resource = %r, event = %e.name, error = %why, "script event outside its resource's package: dropped, never routed or attested (P6 package rule)");
                    continue;
                }
                if let Some(first) = owners.get(&e.name) {
                    if first != r {
                        tracing::error!(resource = %r, other = %first, event = %e.name, "script event declared by two resources: every declaration dropped (P6 package rule)");
                        duplicated.push(e.name.clone());
                    }
                    continue;
                }
                if by.len() >= MAX_SCRIPT_EVENTS {
                    tracing::warn!(resource = %r, event = %e.name, "script event registry full: event dropped");
                    continue;
                }
                owners.insert(e.name.clone(), r.clone());
                by.insert((r.clone(), e.name.clone()), Arc::new(e.clone()));
            }
        }
        for id in duplicated {
            if let Some(r) = owners.get(&id)
                && by.remove(&(r.clone(), id.clone())).is_some()
            {
                dropped = dropped.saturating_add(1);
            }
        }
        Self { by, dropped }
    }

    /// Declarations dropped by the package rule (foreign package or declared twice).
    pub fn dropped(&self) -> usize {
        self.dropped
    }

    /// The declaration of `event` of `resource`, if the world declares it `client->*`.
    pub fn get(&self, resource: &ResourceId, event: &str) -> Option<&Arc<EventSchema>> {
        self.by.get(&(resource.clone(), event.to_owned()))
    }

    /// Declared events.
    pub fn len(&self) -> usize {
        self.by.len()
    }

    /// True if no resource declares a client event.
    pub fn is_empty(&self) -> bool {
        self.by.is_empty()
    }
}

/// Where a declared client event goes.
pub fn routes_to_sim(schema: &EventSchema) -> bool {
    schema.dir == Direction::ClientToSim
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_runtime_core::schema::{Field, FieldType, RecordSchema};

    fn ev(name: &str, dir: Direction) -> EventSchema {
        EventSchema::new(
            name,
            dir,
            1,
            1,
            32,
            RecordSchema::new(
                "r",
                vec![Field::new("n", FieldType::Int { min: 0, max: 3 })],
            ),
        )
        .unwrap()
    }

    #[test]
    fn only_client_events_are_registered() {
        let r = ResourceId::new("acme-app").unwrap();
        let events = vec![
            ev("acme:app/t.up", Direction::ClientToSim),
            ev("acme:app/t.down", Direction::SimToClient),
        ];
        let reg = ScriptRegistry::from_declared([(&r, events.as_slice())]);
        assert_eq!(reg.len(), 1);
        assert!(
            reg.get(&r, "acme:app/t.up")
                .is_some_and(|s| routes_to_sim(s))
        );
        assert!(reg.get(&r, "acme:app/t.down").is_none());
        assert!(
            reg.get(&ResourceId::new("other").unwrap(), "acme:app/t.up")
                .is_none()
        );
    }

    /// R0-1 (b) (W6secu-3): the registry drops an event declared in another resource's package and every declaration
    /// of an id two resources declare, so the gateway never routes or mints a receipt for them. Before the fix the
    /// thief's look-alike was registered under (thief, id) and the gateway signed its receipts.
    #[test]
    fn foreign_package_and_duplicated_events_are_dropped() {
        let owner = ResourceId::new("acme-app").unwrap();
        let thief = ResourceId::new("test-thief").unwrap();
        let mine = vec![ev("acme:app/t.up", Direction::ClientToSim)];
        let stolen = vec![
            ev("acme:app/t.up", Direction::ClientToSim),
            ev("acme:app/t.other", Direction::ClientToSim),
            ev("test:thief/t.own", Direction::ClientToSim),
        ];
        let reg =
            ScriptRegistry::from_declared([(&owner, mine.as_slice()), (&thief, stolen.as_slice())]);
        assert!(reg.get(&thief, "acme:app/t.up").is_none());
        assert!(reg.get(&thief, "acme:app/t.other").is_none());
        assert!(reg.get(&thief, "test:thief/t.own").is_some());
        // The owner's own declaration survives: the thief's copy was refused for its package first.
        assert!(reg.get(&owner, "acme:app/t.up").is_some());
        assert_eq!(reg.dropped(), 2);
        // A versioned id or a malformed one is dropped too.
        let bad = vec![
            ev("acme:app@1.0.0/t.up", Direction::ClientToSim),
            ev("acme:app/t", Direction::ClientToSim),
        ];
        let reg = ScriptRegistry::from_declared([(&owner, bad.as_slice())]);
        assert!(reg.is_empty());
        assert_eq!(reg.dropped(), 2);
    }
}
