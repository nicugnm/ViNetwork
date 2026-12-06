// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bus message catalogue (contracts §3.3 B1; ADR-0002 §D9; ADR-0003 §D3, §D7; ADR-0008 §D4).
//!
//! Every type is a versioned, size-capped schema (`type u16, ver u8`, [`vn_types::Versioned`]) with a canonical,
//! panic-free codec, plus a static authorization rule ([`crate::authz::Rule`]) declared next to it.
//!
//! | Range | Family | Module |
//! |---|---|---|
//! | `0x10xx` | authority transfer, fetch, Resolve, fencing, RTJ | [`authority`] |
//! | `0x11xx` | entity streams: Spawn, Ghost, Despawn, CellDelta, RESYNC, damage, claims, `e.send` | [`entity`] |
//! | `0x12xx` | gateway data: ClientBatch, ClientDelivery; Cell → gateway Correction, OwnershipGrant/Revoke, Kick | [`session`] |
//! | `0x13xx` | checkpoints | [`store`] |
//! | `0x14xx` | resource service and plugin calls | [`service`] |
//! | `0x1Fxx` | link: ping, generic error | [`system`] |
//! | `0x20xx` | cell-manager control plane | [`control`] |
//! | `0x21xx` | `auth` sessions and receipt keys | [`session`] |
//! | `0x22xx` | `ca` certificate renewal | [`control`] |
//! | `0x23xx` | multi-host fabric registration, NodeId/cert issuance, signed snapshots | [`cluster`] |
//! | `0x24xx` | bus-backed Raft replication (`store` and `cell-manager`) and redirects | [`raft`] |
//! | `0x25xx` | cross-host `front ↔ auth`, `auth ↔ hooks`, and `services ↔ store` lanes | [`lanes`] |
//!
//! NEEDS: `vn-proto` owns the type-id registry (vn-types docs); it should reserve `0x1000..=0x2FFF` for the bus.

#[macro_use]
mod macros;

pub mod authority;
pub mod cluster;
pub mod common;
pub mod control;
pub mod entity;
pub mod lanes;
pub mod raft;
pub mod service;
pub mod session;
pub mod store;
pub mod system;

pub use authority::*;
pub use cluster::*;
pub use common::*;
pub use control::*;
pub use entity::*;
pub use lanes::*;
pub use raft::*;
pub use service::*;
pub use session::*;
pub use store::*;
pub use system::*;

use vn_types::codec::{decode_versioned, encode_versioned};
use vn_types::{
    CellId, CellLeaseToken, DecodeError, EncodeError, MessageType, Role, SchemaVersion, Versioned,
};

use crate::authz::{AuthzViews, Denial, Routed, Rule};
use crate::frame::FrameHeader;
use crate::identity::PeerIdentity;

/// A catalogue type: versioned, routed, convertible to and from [`BusMessage`].
pub trait Message:
    Versioned
    + Routed
    + Into<BusMessage>
    + TryFrom<BusMessage, Error = BusMessage>
    + Clone
    + Send
    + Sync
    + 'static
{
}
impl<T> Message for T where
    T: Versioned
        + Routed
        + Into<BusMessage>
        + TryFrom<BusMessage, Error = BusMessage>
        + Clone
        + Send
        + Sync
        + 'static
{
}

/// A request type and its response type (the rule's `Kind::Request`).
pub trait Request: Message {
    /// The response type.
    type Response: Message;
}

macro_rules! catalogue {
    ($( $v:ident ),* $(,)?) => {
        /// Every message of the bus catalogue, decoded.
        #[derive(Debug, Clone, PartialEq)]
        #[non_exhaustive]
        pub enum BusMessage {
            $(
                #[doc = concat!("[`", stringify!($v), "`]")]
                $v($v),
            )*
        }

        impl BusMessage {
            /// The message type id.
            pub fn message_type(&self) -> MessageType {
                match self { $( BusMessage::$v(_) => <$v as Versioned>::TYPE, )* }
            }

            /// The type's static rule.
            pub fn rule(&self) -> &'static Rule {
                match self { $( BusMessage::$v(_) => &<$v as Routed>::RULE, )* }
            }

            /// Decodes a body of type `ty` at version `ver` (size cap, B1 window, no trailing bytes).
            pub fn decode(
                ty: MessageType,
                ver: SchemaVersion,
                body: &[u8],
            ) -> Result<Self, DecodeError> {
                $(
                    if ty == <$v as Versioned>::TYPE {
                        return decode_versioned::<$v>(ver, body).map(BusMessage::$v);
                    }
                )*
                Err(DecodeError::UnknownMessageType(ty.get()))
            }

            /// Encodes the body at the current version.
            pub fn encode_body(&self) -> Result<Vec<u8>, EncodeError> {
                match self { $( BusMessage::$v(m) => encode_versioned(m), )* }
            }

            /// The current schema version of the type.
            pub fn version(&self) -> SchemaVersion {
                match self { $( BusMessage::$v(_) => <$v as Versioned>::VERSION, )* }
            }
        }

        $(
            impl From<$v> for BusMessage {
                fn from(m: $v) -> Self {
                    BusMessage::$v(m)
                }
            }

            impl TryFrom<BusMessage> for $v {
                type Error = BusMessage;
                fn try_from(m: BusMessage) -> Result<Self, BusMessage> {
                    match m {
                        BusMessage::$v(x) => Ok(x),
                        other => Err(other),
                    }
                }
            }
        )*

        /// Every rule, in catalogue order.
        pub static RULES: &[Rule] = &[ $( <$v as Routed>::RULE, )* ];
    };
}

catalogue! {
    // authority
    Offer, Accept, Have, Refused, Query, Defer, AuthorityChanged, Resolve, AuthorityFetch, AuthorityRecord,
    AuthorityQuery, AuthorityAnswer, CellFenced, RtjReturn, AuthorityEscalate, SweepResult, ForwardedOwner,
    ArrivalCheckpointed, Commit, Cancelled, SweepAck, AuthorityRelay,
    // entity streams
    Spawn, Ghost, GhostDrop, Despawn, CellDelta, Resync, CellSubscribe, CellUnsubscribe, DamageIntent,
    AreaDamageIntent, ClaimQuery, ClaimAnswer, EntityMessage,
    // gateway data
    ClientBatch, ClientDelivery, Correction, OwnershipGrant, OwnershipRevoke, Kick,
    // checkpoints
    CheckpointWrite, CheckpointWriteResult, CheckpointRecover, CheckpointRecovered, CheckpointLatest,
    CheckpointLatestResult, CheckpointOpen, SweepClosed, CheckpointControlAck,
    // services
    ServiceCall, ServiceReply,
    // link
    BusPing, BusPong, BusError,
    // cell-manager control plane
    NodeHeartbeat, HeartbeatAck, TimeProbe, TimeProbeAck, CellLoadReport, CellLeaseGrant,
    CellLeaseRevoke,
    CellLeaseRelease, PartitionLeaseGrant, PartitionMapDelta, LayerTableDelta, PlaceDecision,
    FenceCheck, FenceCheckResult, FencedLeaseRecord, EntityIdBlockRequest, EntityIdBlockGrant,
    EntityIdBlockNotice, CertDenyList,
    // P4 lease authority (wave 5)
    LeaseMutate, LeaseAnswer, LeaseLookup, LeaseLookupResult, LeaseHolderCheck, LeaseHolderCheckResult,
    // auth
    SessionBind, SessionBindResult, Evict, SessionRecord, ReceiptKeySet, ReceiptKeyAnnounce,
    // ca
    CertRenewRequest, CertIssued,
    // multi-host fabric (M3, ADR-0014)
    HostRegister, HostRegisterAck, HostAllocNode, HostAllocNodeAck, HostIssueCert, HostIssueCertAck,
    HostChildExited, MembershipPush, AssignmentPush, SignedDenyListPush,
    // bus-backed Raft replication (M3 WP-2)
    RaftAppendEntries, RaftAppendReply, RaftVote, RaftVoteReply, RaftSnapshotChunk, RaftSnapshotAck,
    StoreRedirect,
    // cross-host lanes (M3 WP-4)
    FrontAuthRequest, FrontAuthResponse, HookCallRequest, HookCallResponse, IdemClaimRequest,
    IdemClaimResponse, IdemReleaseRequest, IdemReleaseResponse,
}

/// The static rule of a message type, if it is in the catalogue.
pub fn rule_for(ty: MessageType) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.ty == ty)
}

/// Everything a body-level check may consult.
#[derive(Debug, Clone, Copy)]
pub struct BodyCtx<'a> {
    /// This node.
    pub local: &'a PeerIdentity,
    /// The sender (from its certificate, or the identity the in-process bus attached).
    pub sender: &'a PeerIdentity,
    /// The frame header.
    pub header: &'a FrameHeader,
    /// Lease, session and assignment views.
    pub views: &'a AuthzViews,
}

fn mismatch(field: &'static str) -> Denial {
    Denial::BodyMismatch { field }
}

/// A Cell-to-Cell message addressed to the sender's own Cell is malformed.
fn not_to_self(header: &FrameHeader, to: CellId) -> bool {
    header.lease.is_some_and(|t| t.cell == to)
}

fn token_is(header: &FrameHeader, cell: CellId, lease_epoch: vn_types::LeaseEpoch) -> bool {
    header.lease == Some(CellLeaseToken { cell, lease_epoch })
}

impl BusMessage {
    /// Body-level bindings that need decoded fields (B4, TD5, T12): body tokens equal to the header token, grants
    /// addressed to this node, sessions bound to the sending gateway, caller contexts bound to assignment.
    pub fn check_body(&self, ctx: &BodyCtx<'_>) -> Result<(), Denial> {
        let header = ctx.header;
        match self {
            BusMessage::Offer(m) => {
                let h = &m.offer.header;
                if header.lease != Some(h.source) {
                    return Err(mismatch("Offer.source"));
                }
                if h.target.cell == h.source.cell {
                    return Err(mismatch("Offer.target"));
                }
                // H6-6: the frame is addressed to exactly the lease the signed header names.
                if header.to != Some(h.target) {
                    return Err(mismatch("Offer.target lease"));
                }
                if m.offer.signer != ctx.sender.node() {
                    return Err(mismatch("Offer.signer"));
                }
                Ok(())
            }
            BusMessage::AuthorityChanged(m) => {
                if header.lease == Some(m.holder) {
                    Ok(())
                } else {
                    Err(mismatch("AuthorityChanged.holder"))
                }
            }
            BusMessage::CellDelta(m) => {
                if !token_is(header, m.cell, m.lease_epoch) {
                    return Err(mismatch("CellDelta.cell"));
                }
                if m.authority.iter().all(|a| header.lease == Some(a.holder)) {
                    Ok(())
                } else {
                    Err(mismatch("CellDelta.authority.holder"))
                }
            }
            BusMessage::Resync(m) => {
                if token_is(header, m.cell, m.lease_epoch) {
                    Ok(())
                } else {
                    Err(mismatch("Resync.cell"))
                }
            }
            BusMessage::AuthorityEscalate(m) => match m.side {
                // The source escalates its own Offer (it signed it).
                EscalateSide::Source
                    if header.lease == Some(m.offer.header.source)
                        && m.offer.signer == ctx.sender.node() =>
                {
                    Ok(())
                }
                // The target escalates an arrival addressed to its lease (rev 4.2 §3.2 item 5).
                EscalateSide::Target if header.lease == Some(m.offer.header.target) => Ok(()),
                EscalateSide::Source => Err(mismatch("AuthorityEscalate.offer.source")),
                EscalateSide::Target => Err(mismatch("AuthorityEscalate.offer.target")),
            },
            BusMessage::SweepAck(m) => {
                if header.lease == Some(m.cell) && m.nacks.iter().all(|r| r.cell == m.cell.cell) {
                    Ok(())
                } else {
                    Err(mismatch("SweepAck.cell"))
                }
            }
            BusMessage::Ghost(m) => match &m.changed {
                _ if header.to.is_some_and(|t| not_to_self(header, t.cell)) => {
                    Err(mismatch("Ghost.to"))
                }
                Some(c) if header.lease != Some(c.holder) || c.entity != m.entity => {
                    Err(mismatch("Ghost.changed"))
                }
                _ => Ok(()),
            },
            // Cell-addressed types (H6-6): a Cell never addresses itself (the header token is the receiver).
            BusMessage::Accept(_)
            | BusMessage::Have(_)
            | BusMessage::Refused(_)
            | BusMessage::Query(_)
            | BusMessage::Defer(_)
            | BusMessage::Commit(_)
            | BusMessage::Cancelled(_)
            | BusMessage::ForwardedOwner(_)
            | BusMessage::ArrivalCheckpointed(_)
            | BusMessage::GhostDrop(_) => {
                if header.to.is_some_and(|t| not_to_self(header, t.cell)) {
                    Err(mismatch("to"))
                } else {
                    Ok(())
                }
            }
            BusMessage::RtjReturn(m) => {
                // Reports name the sender's Cells only; the cell manager checks each Cell's lease holder.
                if m.reports.iter().all(|r| r.cell != m.fenced.cell) {
                    Ok(())
                } else {
                    Err(mismatch("RtjReturn.reports.cell"))
                }
            }
            BusMessage::CheckpointWrite(m) => {
                if !token_is(header, m.batch.cell, m.batch.lease_epoch) {
                    Err(mismatch("CheckpointWrite.batch"))
                } else if m.batch.writer != ctx.sender.node() {
                    Err(mismatch("CheckpointWrite.batch.writer"))
                } else {
                    Ok(())
                }
            }
            BusMessage::CheckpointRecover(m) => {
                if token_is(header, m.cell, m.lease_epoch) {
                    Ok(())
                } else {
                    Err(mismatch("CheckpointRecover"))
                }
            }
            BusMessage::CellLeaseRelease(m) => {
                if token_is(header, m.cell, m.lease_epoch) {
                    Ok(())
                } else {
                    Err(mismatch("CellLeaseRelease"))
                }
            }
            BusMessage::CellLeaseGrant(m) => {
                if m.holder == ctx.local.node() {
                    Ok(())
                } else {
                    Err(mismatch("CellLeaseGrant.holder"))
                }
            }
            BusMessage::PartitionLeaseGrant(m) => {
                if m.holder == ctx.local.node() {
                    Ok(())
                } else {
                    Err(mismatch("PartitionLeaseGrant.holder"))
                }
            }
            BusMessage::EntityIdBlockGrant(m) => {
                if m.block.node == ctx.local.node() {
                    Ok(())
                } else {
                    Err(mismatch("EntityIdBlockGrant.block.node"))
                }
            }
            BusMessage::ClientBatch(m) => check_client_batch(ctx, m),
            BusMessage::ServiceCall(m) => {
                check_caller(ctx, &m.ctx, m.receipt.as_ref(), m.idem.is_some())
            }
            // P4 / TD5: a lease call names a key in a resource's namespace; only a host of that resource may use it.
            BusMessage::LeaseMutate(LeaseMutate { key, .. })
            | BusMessage::LeaseLookup(LeaseLookup { key }) => {
                if ctx
                    .views
                    .assignment
                    .hosts_resource(ctx.sender.node(), &key.resource)
                {
                    Ok(())
                } else {
                    Err(Denial::Assignment {
                        what: "lease of a resource not hosted by the sender",
                    })
                }
            }
            BusMessage::EntityMessage(m) => {
                if ctx
                    .views
                    .assignment
                    .hosts_resource(ctx.sender.node(), &m.resource)
                {
                    Ok(())
                } else {
                    Err(Denial::Assignment {
                        what: "resource not hosted by the sender",
                    })
                }
            }
            BusMessage::MembershipPush(m) => {
                if m.artefact.signer == ctx.sender.node() {
                    Ok(())
                } else {
                    Err(mismatch("MembershipPush.artefact.signer"))
                }
            }
            BusMessage::AssignmentPush(m) => {
                if m.artefact.signer == ctx.sender.node() {
                    Ok(())
                } else {
                    Err(mismatch("AssignmentPush.artefact.signer"))
                }
            }
            BusMessage::SignedDenyListPush(m) => {
                if m.artefact.signer == ctx.sender.node() {
                    Ok(())
                } else {
                    Err(mismatch("SignedDenyListPush.artefact.signer"))
                }
            }
            BusMessage::IdemClaimRequest(IdemClaimRequest { resource, .. })
            | BusMessage::IdemReleaseRequest(IdemReleaseRequest { resource, .. }) => {
                if ctx
                    .views
                    .assignment
                    .hosts_resource(ctx.sender.node(), resource)
                {
                    Ok(())
                } else {
                    Err(Denial::Assignment {
                        what: "idempotency key of a resource not hosted by the sender",
                    })
                }
            }
            _ => Ok(()),
        }
    }

    /// The version that must strictly increase per receiver, for `monotonic` types (B11).
    pub fn monotonic_version(&self) -> Option<u64> {
        match self {
            BusMessage::PartitionMapDelta(m) => Some(m.version),
            BusMessage::LayerTableDelta(m) => Some(m.version),
            BusMessage::CertDenyList(m) => Some(m.version),
            BusMessage::ReceiptKeySet(m) => Some(m.version),
            BusMessage::MembershipPush(m) => Some(m.version),
            BusMessage::AssignmentPush(m) => Some(m.version),
            BusMessage::SignedDenyListPush(m) => Some(m.version),
            _ => None,
        }
    }
}

fn check_client_batch(ctx: &BodyCtx<'_>, m: &ClientBatch) -> Result<(), Denial> {
    let gateway = ctx.sender.node();
    if ctx.views.sessions.bound_gateway(m.session) != Some(gateway) {
        return Err(Denial::SessionNotBound { session: m.session });
    }
    for item in m.items.iter() {
        // Receipt v2 (`spec/net.md` N-A1): it names the item's own resource (the registry key it was minted under).
        if let ClientItem::Event {
            resource,
            receipt: Some(r),
            ..
        } = item
            && (r.gateway != gateway
                || r.session != m.session
                || r.world != ctx.local.world()
                || r.resource != *resource)
        {
            return Err(mismatch("ClientBatch.items.receipt"));
        }
    }
    Ok(())
}

/// TD5 / P6 / B12 binding of an asserted caller context to the sender. `owner_key`: the call carries an owner
/// idempotency key (`ServiceCall.idem`), which a gateway-relayed client call never may (P3: a client cannot choose
/// an owner key).
fn check_caller(
    ctx: &BodyCtx<'_>,
    caller: &CallerContext,
    receipt: Option<&Receipt>,
    owner_key: bool,
) -> Result<(), Denial> {
    let sender = ctx.sender;
    let node = sender.node();
    // ADR-0014 §D2: never authorize by `domain == edge` alone; only `Role::Gateway` relays client calls.
    if sender.has_role(Role::Gateway) {
        // A client-originated call relayed by the session's bound gateway (P6: gateways attach a receipt).
        if caller.resource.is_some() {
            return Err(Denial::Assignment {
                what: "a gateway cannot assert a resource",
            });
        }
        if owner_key {
            return Err(Denial::Assignment {
                what: "a gateway-relayed client call carries no owner idempotency key",
            });
        }
        if caller.side != ScriptSide::Client {
            return Err(Denial::Assignment {
                what: "a gateway relays only client-side calls",
            });
        }
        let r = receipt.ok_or(Denial::Assignment {
            what: "client call without a receipt",
        })?;
        if r.gateway != node || r.world != ctx.local.world() {
            return Err(Denial::Assignment {
                what: "receipt of another gateway or world",
            });
        }
        if ctx.views.sessions.bound_gateway(r.session) != Some(node) {
            return Err(Denial::SessionNotBound { session: r.session });
        }
        return match caller.actor {
            None => Ok(()),
            Some(Actor::Player(p)) if p == r.player => Ok(()),
            Some(_) => Err(Denial::Assignment {
                what: "actor differs from the receipt's player",
            }),
        };
    }
    // A script host asserts only resources it hosts and actors it holds or has a receipt for.
    let resource = caller.resource.as_ref().ok_or(Denial::Assignment {
        what: "script call without a resource",
    })?;
    if !ctx.views.assignment.hosts_resource(node, resource) {
        return Err(Denial::Assignment {
            what: "resource not hosted by the sender",
        });
    }
    if caller.side == ScriptSide::Client {
        return Err(Denial::Assignment {
            what: "a script host cannot assert the client side",
        });
    }
    // B12 (contracts revision 4.4): the side follows the sender certificate's roles — `cell-worker` → sim,
    // `services` → service (a node holding both may assert either); plugin hosts and core roles assert none.
    let side_given = match caller.side {
        ScriptSide::Sim => sender.has_role(vn_types::Role::CellWorker),
        ScriptSide::Service => sender.has_role(vn_types::Role::Services),
        ScriptSide::Client => false,
    };
    if !side_given {
        return Err(Denial::Assignment {
            what: "B12: side not given by the sender's roles",
        });
    }
    match caller.actor {
        None => Ok(()),
        Some(actor @ Actor::Player(p)) => {
            let by_receipt = receipt.is_some_and(|r| r.player == p && r.world == ctx.local.world());
            if by_receipt || ctx.views.assignment.acts_for(node, actor) {
                Ok(())
            } else {
                Err(Denial::Assignment {
                    what: "player not bound to the sender",
                })
            }
        }
        Some(actor @ Actor::Entity(_)) => {
            if ctx.views.assignment.acts_for(node, actor) {
                Ok(())
            } else {
                Err(Denial::Assignment {
                    what: "entity not held by the sender",
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::{Kind, LeaseRule, Plane, StreamClass};
    use std::collections::HashSet;
    use vn_types::Role;

    #[test]
    fn type_ids_are_unique_and_rules_consistent() {
        let mut seen = HashSet::new();
        for r in RULES {
            assert!(
                seen.insert(r.ty),
                "duplicate type id {:?} ({})",
                r.ty,
                r.name
            );
            assert!(
                !r.senders.is_empty() && !r.receivers.is_empty(),
                "{}",
                r.name
            );
            assert_eq!(rule_for(r.ty), Some(r));
            if let Kind::Request { response } = r.kind {
                let resp = rule_for(response).expect("response type in catalogue");
                assert_eq!(resp.kind, Kind::Response, "{} → {}", r.name, resp.name);
            }
            if r.stream != StreamClass::None {
                assert_eq!(
                    r.lease,
                    LeaseRule::Required,
                    "{}: tick streams are per cell",
                    r.name
                );
            }
        }
        assert_eq!(seen.len(), RULES.len());
        assert!(rule_for(MessageType::new(0xFFFF)).is_none());
    }

    #[test]
    fn relays_have_no_control_plane_rpcs() {
        // B11: "Relays have no control-plane RPCs; they receive only signed snapshots over their link."
        for r in RULES {
            if r.plane == Plane::Control {
                assert!(
                    !r.senders.contains(Role::Relay),
                    "{} admits relay senders",
                    r.name
                );
                assert!(
                    !r.receivers.contains(Role::Relay),
                    "{} admits relay receivers",
                    r.name
                );
            }
        }
    }

    #[test]
    fn b11_role_table() {
        let only = |name: &str| RULES.iter().find(|r| r.name == name).unwrap();
        assert_eq!(only("CellLeaseGrant").receivers, crate::authz::CELL_WORKER);
        assert_eq!(
            only("PartitionLeaseGrant").receivers,
            crate::authz::SERVICES
        );
        for name in ["Resolve", "AuthorityRecord", "AuthorityQuery"] {
            assert_eq!(only(name).senders, crate::authz::CELL_MANAGER, "{name}");
        }
        assert_eq!(only("CertRenewRequest").receivers, crate::authz::CA);
        assert_eq!(only("CertIssued").senders, crate::authz::CA);
        assert_eq!(only("Offer").senders, crate::authz::CELL_WORKER);
        assert_eq!(only("AuthorityRecord").kind, Kind::Response);
    }
}
