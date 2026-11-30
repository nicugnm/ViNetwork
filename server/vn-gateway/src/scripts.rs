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
}

impl ScriptRegistry {
    /// An empty registry (every script event is refused).
    pub fn new() -> Self {
        Self::default()
    }

    /// The registry of `resources`' declared events. Only `client->*` events are kept; beyond
    /// [`MAX_SCRIPT_EVENTS`] the rest are dropped (and logged).
    pub fn from_declared<'a>(
        resources: impl IntoIterator<Item = (&'a ResourceId, &'a [EventSchema])>,
    ) -> Self {
        let mut by = HashMap::new();
        for (r, events) in resources {
            for e in events.iter().filter(|e| e.dir.from_client()) {
                if by.len() >= MAX_SCRIPT_EVENTS {
                    tracing::warn!(resource = %r, event = %e.name, "script event registry full: event dropped");
                    continue;
                }
                by.insert((r.clone(), e.name.clone()), Arc::new(e.clone()));
            }
        }
        Self { by }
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
}
