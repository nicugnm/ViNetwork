// SPDX-License-Identifier: MIT OR Apache-2.0
//! The message-type registry: one `u16` id space for every framed or persisted ViNetwork message (contracts §3.3 B1,
//! ADR-0002 rev 4 §D5 "CONTROL messages", §D8, §D9; ADR-0008 §D4).
//!
//! Every message that crosses a process boundary or is written to disk is `| type u16 | ver u8 | body |` (B1),
//! whatever carries it (the client wire, the bus, the store). One registry keeps those ids disjoint, so a body can
//! never be decoded as another schema by accident, and so a reader that sees an id can name its owner.
//!
//! # Ranges `[INVENTED]` (to be recorded in `spec/net.md`)
//!
//! | Range | Plane | Owner | Contents |
//! |---|---|---|---|
//! | `0x0001..=0x00FF` | client wire | `vn-proto::control` | transport CONTROL: Hello, Welcome, RouteTicket, RelaySet, Drain, Kick |
//! | `0x0100..=0x01FF` | client wire | `vn-proto::replctl` | replication CONTROL: Spawn, Despawn, OwnershipGrant/Revoke, Correction, Teleport |
//! | `0x0200..=0x02FF` | client wire | CLAIMS (`vn-repl`, gateway) | ShotFired, HitClaim, Interact, Promote (M2) |
//! | `0x0300..=0x0FFF` | client wire | reserved | future framework client messages |
//! | `0x1000..=0x2FFF` | bus | `vn-bus` catalogue | every bus message (sub-ranges below) |
//! | `0x3000..=0x6FFF` | client wire | IDL (ADR-0006, M2) | generated script net events (EVENTS channel) |
//! | `0x7000..=0x70FF` | replication bodies | `vn-repl` | stream and A3 bodies carried inside bus messages or signed |
//! | `0x7100..=0x71FF` | persisted | `vn-store` | at-rest schemas (checkpoint batches, backup manifests) |
//! | `0x7200..=0x7FFF` | reserved | — | future persisted schemas |
//! | `0x8000..=0xFFFF` | extension | — | optional extensions; receivers skip what they do not know |
//!
//! Bus sub-ranges follow the `vn-bus` catalogue as built in wave 1: `0x10xx` authority (A3/A4), `0x11xx` entity
//! streams, `0x12xx` gateway traffic, `0x13xx` store, `0x14xx` services, `0x1Fxx` system, `0x20xx` control plane,
//! `0x21xx` `auth` session control, `0x22xx` certificates.
//!
//! # Replication schemas
//!
//! [`REPLICATION_SCHEMAS`] assigns ids and versions to the replication bodies network-architect owns the layout of
//! (wave-1 NEEDS of B3/B4): `CellDelta`, `Keyframe`, `CheckpointBatch`, the Offer terms and their digest,
//! `Resolve` and `AuthorityRecord`. Codecs live with their owners (`vn-repl`, `vn-store`); this table is the
//! single place their wire identity is defined. Digests are SHA-256 over `domain ‖ body` ([`DigestSpec`]); the
//! domain tags are those `vn-repl` already uses (the Offer digest is also `vn-bus`'s, byte-identical).
//!
//! Not decided here (left to network-architect, recorded under NEEDS): a fresh entity's initial authority epoch
//! (wave-1 code assumes 0) and the convergence of the three wave-1 signing schemes for Resolve/AuthorityRecord
//! (`vn-repl` digest, `vn-bus` raw domain-tagged bytes, `vn-cell-manager` `vinetwork/cm/…` tags).

use vn_types::codec::{MessageType, SchemaVersion};

/// Which plane a range belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Plane {
    /// Client ↔ gateway reliable channels (CONTROL, EVENTS, CLAIMS …).
    ClientWire,
    /// The cluster bus (in-process or mTLS).
    Bus,
    /// Replication bodies carried opaque inside bus messages, or signed.
    Replication,
    /// Written to disk by the store.
    Persisted,
    /// Reserved: refused until assigned.
    Reserved,
    /// Optional extensions.
    Extension,
}

/// One range of the id space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeRange {
    /// Short name.
    pub name: &'static str,
    /// First id.
    pub start: u16,
    /// Last id (inclusive).
    pub end: u16,
    /// Plane.
    pub plane: Plane,
    /// The crate (or process) that owns the ids in this range.
    pub owner: &'static str,
}

impl TypeRange {
    /// True if `ty` lies in this range.
    pub const fn contains(&self, ty: u16) -> bool {
        ty >= self.start && ty <= self.end
    }
}

/// Transport CONTROL messages.
pub const TRANSPORT: TypeRange = TypeRange {
    name: "transport-control",
    start: 0x0001,
    end: 0x00FF,
    plane: Plane::ClientWire,
    owner: "vn-proto::control",
};
/// Replication CONTROL messages (Spawn, Despawn, …).
pub const REPLICATION_CONTROL: TypeRange = TypeRange {
    name: "replication-control",
    start: 0x0100,
    end: 0x01FF,
    plane: Plane::ClientWire,
    owner: "vn-proto::replctl",
};
/// CLAIMS.
pub const CLAIMS: TypeRange = TypeRange {
    name: "claims",
    start: 0x0200,
    end: 0x02FF,
    plane: Plane::ClientWire,
    owner: "vn-repl (claims, M2)",
};
/// Reserved client-wire ids.
pub const CLIENT_RESERVED: TypeRange = TypeRange {
    name: "client-reserved",
    start: 0x0300,
    end: 0x0FFF,
    plane: Plane::Reserved,
    owner: "vn-proto",
};
/// Every bus message (wave-1 NEEDS of B2: reserved for the `vn-bus` catalogue).
pub const BUS: TypeRange = TypeRange {
    name: "bus",
    start: 0x1000,
    end: 0x2FFF,
    plane: Plane::Bus,
    owner: "vn-bus::msg",
};
/// IDL-generated script events (M2, ADR-0006).
pub const SCRIPT_EVENTS: TypeRange = TypeRange {
    name: "script-events",
    start: 0x3000,
    end: 0x6FFF,
    plane: Plane::ClientWire,
    owner: "vn-idl (M2)",
};
/// Replication bodies (stream deltas, keyframes, A3 bodies).
pub const REPLICATION_BODIES: TypeRange = TypeRange {
    name: "replication-bodies",
    start: 0x7000,
    end: 0x70FF,
    plane: Plane::Replication,
    owner: "vn-repl",
};
/// Persisted schemas (store).
pub const PERSISTED: TypeRange = TypeRange {
    name: "persisted",
    start: 0x7100,
    end: 0x71FF,
    plane: Plane::Persisted,
    owner: "vn-store",
};
/// Reserved persisted ids.
pub const PERSISTED_RESERVED: TypeRange = TypeRange {
    name: "persisted-reserved",
    start: 0x7200,
    end: 0x7FFF,
    plane: Plane::Reserved,
    owner: "vn-proto",
};
/// Optional extensions.
pub const EXTENSION: TypeRange = TypeRange {
    name: "extension",
    start: 0x8000,
    end: 0xFFFF,
    plane: Plane::Extension,
    owner: "—",
};

/// Every range, ascending and contiguous from `0x0001` to `0xFFFF` (id 0 is never valid).
pub const RANGES: [TypeRange; 10] = [
    TRANSPORT,
    REPLICATION_CONTROL,
    CLAIMS,
    CLIENT_RESERVED,
    BUS,
    SCRIPT_EVENTS,
    REPLICATION_BODIES,
    PERSISTED,
    PERSISTED_RESERVED,
    EXTENSION,
];

/// The range of `ty` (`None` for id 0).
pub fn range_of(ty: u16) -> Option<&'static TypeRange> {
    RANGES.iter().find(|r| r.contains(ty))
}

/// A digest over a schema body: `SHA-256(domain ‖ canonical body)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestSpec {
    /// Domain separation tag (NUL-terminated ASCII).
    pub domain: &'static [u8],
}

/// One registered schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaEntry {
    /// Its own id (in [`REPLICATION_BODIES`] or [`PERSISTED`]).
    pub ty: MessageType,
    /// Current version N (readers accept N and N−1, B1).
    pub version: SchemaVersion,
    /// Name (logs, tooling).
    pub name: &'static str,
    /// Encoded body cap in bytes; larger bodies are refused before decoding.
    pub max_len: usize,
    /// The crate path of the codec.
    pub codec: &'static str,
    /// The bus message that carries the body, if it travels on the bus.
    pub carried_in: Option<u16>,
    /// The digest signed over the body, if any.
    pub digest: Option<DigestSpec>,
}

/// Replication and persisted schema ids.
pub mod ids {
    use vn_types::codec::MessageType;

    /// A Cell's per-tick delta body (`vn_repl::stream::CellDelta`).
    pub const CELL_DELTA: MessageType = MessageType::new(0x7001);
    /// A RESYNC keyframe body (`vn_repl::stream::Keyframe`).
    pub const KEYFRAME: MessageType = MessageType::new(0x7002);
    /// The Offer terms a source Cell signs (`vn_repl::authority::OfferHeader`).
    pub const OFFER_TERMS: MessageType = MessageType::new(0x7003);
    /// A cell-manager Resolve body (`vn_repl::authority::ResolveBody`).
    pub const RESOLVE: MessageType = MessageType::new(0x7004);
    /// A cell-manager AuthorityRecord body (`vn_repl::authority::AuthorityRecordBody`).
    pub const AUTHORITY_RECORD: MessageType = MessageType::new(0x7005);
    /// A Cell's checkpoint batch (`vn_repl::checkpoint::CheckpointBatch`; B4's provisional 0x7101 kept).
    pub const CHECKPOINT_BATCH: MessageType = MessageType::new(0x7101);
    /// A backup manifest (`vn_store`; B4's provisional 0x7102 kept).
    pub const BACKUP_MANIFEST: MessageType = MessageType::new(0x7102);
}

/// Bus message ids that carry or sign replication bodies (from the `vn-bus` wave-1 catalogue).
pub mod bus_ids {
    /// `vn_bus::msg::Offer`.
    pub const OFFER: u16 = 0x1001;
    /// `vn_bus::msg::AuthorityChanged`.
    pub const AUTHORITY_CHANGED: u16 = 0x1007;
    /// `vn_bus::msg::Resolve`.
    pub const RESOLVE: u16 = 0x1008;
    /// `vn_bus::msg::AuthorityFetch`.
    pub const AUTHORITY_FETCH: u16 = 0x1009;
    /// `vn_bus::msg::AuthorityRecord`.
    pub const AUTHORITY_RECORD: u16 = 0x100A;
    /// `vn_bus::msg::CellDelta`.
    pub const CELL_DELTA: u16 = 0x1104;
    /// `vn_bus::msg::Resync` (the RESYNC keyframe).
    pub const RESYNC: u16 = 0x1105;
    /// `vn_bus::msg::ClientBatch`.
    pub const CLIENT_BATCH: u16 = 0x1201;
    /// `vn_bus::msg::CheckpointWrite`.
    pub const CHECKPOINT_WRITE: u16 = 0x1301;
}

/// Offer digest domain (shared by `vn-repl` and `vn-bus`, byte-identical in wave 1).
pub const OFFER_DIGEST_DOMAIN: &[u8] = b"vn-bus/offer-digest/v1\0";
/// Resolve digest domain (`vn-repl`).
pub const RESOLVE_DIGEST_DOMAIN: &[u8] = b"vinetwork/a4/resolve/v1\0";
/// AuthorityRecord digest domain (`vn-repl`).
pub const AUTHORITY_RECORD_DIGEST_DOMAIN: &[u8] = b"vinetwork/a3/authority-record/v1\0";

const V1: SchemaVersion = SchemaVersion::new(1);
/// `vn_repl::stream::MAX_FRAME_BYTES` (4 MiB).
const STREAM_MAX: usize = 4 << 20;
/// ADR-0008 §D4 batch sizing (≤ 8 MiB).
const BATCH_MAX: usize = 8 << 20;

/// The replication and persisted schemas (wave-1 NEEDS of B3 and B4).
pub const REPLICATION_SCHEMAS: [SchemaEntry; 7] = [
    SchemaEntry {
        ty: ids::CELL_DELTA,
        version: V1,
        name: "repl.CellDelta",
        max_len: STREAM_MAX,
        codec: "vn_repl::stream::CellDelta",
        carried_in: Some(bus_ids::CELL_DELTA),
        digest: None,
    },
    SchemaEntry {
        ty: ids::KEYFRAME,
        version: V1,
        name: "repl.Keyframe",
        max_len: STREAM_MAX,
        codec: "vn_repl::stream::Keyframe",
        carried_in: Some(bus_ids::RESYNC),
        digest: None,
    },
    SchemaEntry {
        ty: ids::OFFER_TERMS,
        version: V1,
        name: "repl.OfferTerms",
        max_len: 512,
        codec: "vn_repl::authority::OfferHeader",
        carried_in: Some(bus_ids::OFFER),
        digest: Some(DigestSpec {
            domain: OFFER_DIGEST_DOMAIN,
        }),
    },
    SchemaEntry {
        ty: ids::RESOLVE,
        version: V1,
        name: "repl.Resolve",
        max_len: 256,
        codec: "vn_repl::authority::ResolveBody",
        carried_in: Some(bus_ids::RESOLVE),
        digest: Some(DigestSpec {
            domain: RESOLVE_DIGEST_DOMAIN,
        }),
    },
    SchemaEntry {
        ty: ids::AUTHORITY_RECORD,
        version: V1,
        name: "repl.AuthorityRecord",
        max_len: 256,
        codec: "vn_repl::authority::AuthorityRecordBody",
        carried_in: Some(bus_ids::AUTHORITY_RECORD),
        digest: Some(DigestSpec {
            domain: AUTHORITY_RECORD_DIGEST_DOMAIN,
        }),
    },
    SchemaEntry {
        ty: ids::CHECKPOINT_BATCH,
        version: V1,
        name: "store.CheckpointBatch",
        max_len: BATCH_MAX,
        codec: "vn_repl::checkpoint::CheckpointBatch",
        carried_in: Some(bus_ids::CHECKPOINT_WRITE),
        digest: None,
    },
    SchemaEntry {
        ty: ids::BACKUP_MANIFEST,
        version: V1,
        name: "store.BackupManifest",
        max_len: 1 << 20,
        codec: "vn_store (backup manifest)",
        carried_in: None,
        digest: None,
    },
];

/// The registered replication/persisted schema with id `ty`.
pub fn schema(ty: MessageType) -> Option<&'static SchemaEntry> {
    REPLICATION_SCHEMAS.iter().find(|s| s.ty == ty)
}

/// True if a client may send a message of type `ty` on a reliable channel (transport CONTROL, CLAIMS and script
/// events only; replication CONTROL is server → client).
pub fn client_may_send(ty: u16) -> bool {
    TRANSPORT.contains(ty) || CLAIMS.contains(ty) || SCRIPT_EVENTS.contains(ty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{Drain, Hello, Kick, RouteTicketMsg, Welcome};
    use crate::replctl::{Correction, Despawn, OwnershipGrant, OwnershipRevoke, Spawn};
    use vn_types::codec::Versioned;

    #[test]
    fn ranges_are_contiguous_and_cover_every_nonzero_id() {
        assert_eq!(RANGES[0].start, 1);
        assert_eq!(RANGES[RANGES.len() - 1].end, u16::MAX);
        for w in RANGES.windows(2) {
            assert!(w[0].start <= w[0].end);
            assert_eq!(u32::from(w[0].end) + 1, u32::from(w[1].start), "{w:?}");
        }
        assert!(range_of(0).is_none());
        assert_eq!(range_of(0x1201).map(|r| r.plane), Some(Plane::Bus));
        assert_eq!(range_of(0x2FFF).map(|r| r.name), Some("bus"));
        assert_eq!(range_of(0x3000).map(|r| r.name), Some("script-events"));
    }

    #[test]
    fn schemas_are_unique_and_in_their_ranges() {
        for (i, a) in REPLICATION_SCHEMAS.iter().enumerate() {
            let r = range_of(a.ty.get()).unwrap();
            assert!(
                matches!(r.plane, Plane::Replication | Plane::Persisted),
                "{a:?}"
            );
            if let Some(carrier) = a.carried_in {
                assert_eq!(range_of(carrier).map(|r| r.plane), Some(Plane::Bus));
            }
            assert!(a.max_len > 0);
            for b in &REPLICATION_SCHEMAS[i + 1..] {
                assert_ne!(a.ty, b.ty);
            }
        }
        assert_eq!(schema(ids::CHECKPOINT_BATCH).unwrap().max_len, 8 << 20);
        assert!(schema(MessageType::new(0x7FFF)).is_none());
    }

    #[test]
    fn digest_domains_are_distinct_and_nul_terminated() {
        let d = [
            OFFER_DIGEST_DOMAIN,
            RESOLVE_DIGEST_DOMAIN,
            AUTHORITY_RECORD_DIGEST_DOMAIN,
        ];
        for (i, a) in d.iter().enumerate() {
            assert_eq!(a.last(), Some(&0));
            for b in &d[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    fn in_range<T: Versioned>(r: &TypeRange) {
        assert!(
            r.contains(T::TYPE.get()),
            "{} not in {}",
            T::TYPE.get(),
            r.name
        );
    }

    #[test]
    fn vn_proto_messages_live_in_their_ranges() {
        in_range::<Hello>(&TRANSPORT);
        in_range::<Welcome>(&TRANSPORT);
        in_range::<RouteTicketMsg>(&TRANSPORT);
        in_range::<Drain>(&TRANSPORT);
        in_range::<Kick>(&TRANSPORT);
        in_range::<Spawn>(&REPLICATION_CONTROL);
        in_range::<Despawn>(&REPLICATION_CONTROL);
        in_range::<OwnershipGrant>(&REPLICATION_CONTROL);
        in_range::<OwnershipRevoke>(&REPLICATION_CONTROL);
        in_range::<Correction>(&REPLICATION_CONTROL);
        assert!(client_may_send(Hello::TYPE.get()));
        assert!(!client_may_send(Spawn::TYPE.get()));
        assert!(!client_may_send(0x1201));
        assert!(client_may_send(0x3000));
    }
}
