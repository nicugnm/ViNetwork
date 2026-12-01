// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client batches to Cells and events to services (ADR-0002 rev 4 §D9 receiver table row 1: "ClientBatch (owner
//! updates, claims, events, receipts) | gateway | session bound to it (T12); owner updates only for entities the
//! session owns").
//!
//! One batch per (Cell, gateway tick), bounded in items and bytes; every item carries its [`Attribution`]. The
//! batch carries the gateway's view of the Cell's lease epoch (B7) so a fenced Cell's replacement can refuse stale
//! routing. Local shim of the `vn-bus` ClientBatch body (NEEDS: exported type).

use std::collections::BTreeMap;

use vn_types::{CellId, EntityId, LeaseEpoch, NodeId, OwnershipEpoch, PlayerId, SessionId, Tick};

use crate::attribution::Attribution;

/// Largest batch, items `[INVENTED]`.
pub const MAX_BATCH_ITEMS: usize = 4096;
/// Largest batch, payload bytes `[INVENTED]`.
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;

/// What an item carries.
#[derive(Debug, Clone, PartialEq)]
pub enum ItemKind {
    /// A validated `client->sim` event.
    Event {
        /// Event type.
        type_id: u16,
        /// Payload.
        payload: Vec<u8>,
    },
    /// A validated `client->sim` script event of the provisional script wire ([`crate::scripts`]).
    Script {
        /// The declaring resource.
        resource: vn_types::ResourceId,
        /// The event (its schema id).
        event: String,
        /// The payload value, encoded with `vn_runtime_core::wire::encode_value`.
        payload: Vec<u8>,
        /// The gateway's receipt for an `@vn attest` event (P6); its attested record is `payload`.
        receipt: Option<Box<vn_bus::msg::Receipt>>,
    },
    /// An owner update for an entity the session owns.
    Owner {
        /// Entity.
        entity: EntityId,
        /// The client's ownership epoch (the Cell checks it is current).
        ownership_epoch: OwnershipEpoch,
        /// The client's sequence (latest wins).
        owner_seq: u16,
        /// The record (validated by the Cell, V8 and ADR-0003 §D8).
        record: Vec<u8>,
    },
    /// An INPUT record for the session's player entity.
    Input {
        /// Raw INPUT body.
        body: Vec<u8>,
    },
    /// A CLAIMS message.
    Claim {
        /// Raw claim body.
        body: Vec<u8>,
    },
}

impl ItemKind {
    fn bytes(&self) -> usize {
        match self {
            ItemKind::Event { payload, .. } => payload.len().saturating_add(2),
            ItemKind::Script { event, payload, .. } => {
                payload.len().saturating_add(event.len()).saturating_add(64)
            }
            ItemKind::Owner { record, .. } => record.len().saturating_add(14),
            ItemKind::Input { body } | ItemKind::Claim { body } => body.len(),
        }
    }
}

/// One item.
#[derive(Debug, Clone, PartialEq)]
pub struct BatchItem {
    /// Who sent it (Q1).
    pub attribution: Attribution,
    /// The session's PlayerId.
    pub player: Option<PlayerId>,
    /// Gateway tick at receipt (the Cell derives Δt from the server receive tick, ADR-0003 §D8).
    pub received: Tick,
    /// Content.
    pub kind: ItemKind,
}

/// A batch for one Cell.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientBatch {
    /// Sending gateway.
    pub gateway: NodeId,
    /// Target Cell.
    pub cell: CellId,
    /// The Cell's lease epoch as the gateway knows it.
    pub lease_epoch: LeaseEpoch,
    /// Gateway tick of the batch.
    pub tick: Tick,
    /// Items in arrival order.
    pub items: Vec<BatchItem>,
}

/// A `client->service` event to route by the services' partition map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEvent {
    /// Service name.
    pub service: String,
    /// Routing key (PlayerId bytes at M1).
    pub key: Vec<u8>,
    /// Event type.
    pub type_id: u16,
    /// Payload.
    pub payload: Vec<u8>,
    /// Attribution.
    pub attribution: Attribution,
    /// The session's PlayerId.
    pub player: Option<PlayerId>,
}

/// Accumulates items per Cell until the next flush.
#[derive(Debug, Default)]
pub struct BatchBuilder {
    batches: BTreeMap<CellId, (ClientBatch, usize)>,
    dropped: u64,
}

impl BatchBuilder {
    /// Adds an item for `cell`; false (dropped and counted) when the batch is full.
    pub fn push(
        &mut self,
        gateway: NodeId,
        cell: CellId,
        lease_epoch: LeaseEpoch,
        tick: Tick,
        item: BatchItem,
    ) -> bool {
        let (b, bytes) = self.batches.entry(cell).or_insert_with(|| {
            (
                ClientBatch {
                    gateway,
                    cell,
                    lease_epoch,
                    tick,
                    items: Vec::new(),
                },
                0,
            )
        });
        let n = item.kind.bytes();
        if b.items.len() >= MAX_BATCH_ITEMS || bytes.saturating_add(n) > MAX_BATCH_BYTES {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        *bytes = bytes.saturating_add(n);
        b.items.push(item);
        true
    }

    /// Takes the batches.
    pub fn flush(&mut self) -> Vec<ClientBatch> {
        std::mem::take(&mut self.batches)
            .into_values()
            .map(|(b, _)| b)
            .collect()
    }

    /// Items dropped because a batch was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Items currently queued for `session` (tests and diagnostics).
    pub fn items_for(&self, session: SessionId) -> usize {
        self.batches
            .values()
            .map(|(b, _)| {
                b.items
                    .iter()
                    .filter(|i| i.attribution.session == session)
                    .count()
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::{InputDigest, InputSlot};

    #[test]
    fn per_cell_batches_and_caps() {
        let mut b = BatchBuilder::default();
        let s = SessionId::new(1).unwrap();
        let item = |n: usize| BatchItem {
            attribution: Attribution {
                session: s,
                slot: InputSlot {
                    index: 0,
                    generation: 0,
                },
                digest: InputDigest([0; 16]),
            },
            player: None,
            received: Tick::new(1),
            kind: ItemKind::Event {
                type_id: 1,
                payload: vec![0; n],
            },
        };
        let g = NodeId::new(9);
        assert!(b.push(
            g,
            CellId::new(1),
            LeaseEpoch::new(1),
            Tick::new(1),
            item(10)
        ));
        assert!(b.push(
            g,
            CellId::new(2),
            LeaseEpoch::new(3),
            Tick::new(1),
            item(10)
        ));
        assert!(b.push(
            g,
            CellId::new(1),
            LeaseEpoch::new(1),
            Tick::new(1),
            item(10)
        ));
        assert_eq!(b.items_for(s), 3);
        assert!(!b.push(
            g,
            CellId::new(1),
            LeaseEpoch::new(1),
            Tick::new(1),
            item(MAX_BATCH_BYTES)
        ));
        assert_eq!(b.dropped(), 1);
        let out = b.flush();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].items.len(), 2);
        assert_eq!(out[1].lease_epoch, LeaseEpoch::new(3));
        assert!(b.flush().is_empty());
    }
}
