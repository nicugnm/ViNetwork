// SPDX-License-Identifier: MIT OR Apache-2.0
//! Receiver-side authorization (contracts §3.3 B4, B11, TD5, T12; ADR-0002 §D9 receiver table; threat model FZ-6).
//!
//! Every catalogue type carries a static [`Rule`] (declared next to the type in [`crate::msg`]). A receiving link
//! applies, **before decoding the body** (FZ-6 "role/domain checks precede handling"):
//!
//! 1. the frame kind matches the rule (one-way, request or response) — [`check_kind`];
//! 2. the sender's certificate identity (never a body field) holds an allowed role in its declared domain —
//!    [`check_sender`]; deny-listed certificates close the link (B11);
//! 3. this node holds an allowed receiving role — [`check_receiver`];
//! 4. authority-bearing types carry `(cell, lease_epoch)` and it is the sender's **current** lease per the
//!    cell manager's replicated map ([`LeaseView`], [`check_lease`]); a token newer than the receiver's map waits ≤1 s
//!    for the map delta (ADR-0002 §D9 gap paragraph);
//!
//! and after decoding: body-level bindings ([`crate::msg::BusMessage::check_body`]: session bound to the sending
//! gateway, caller context bound to assignment, body tokens equal to the header token, grants addressed to this node)
//! and monotonic versions of cell-manager snapshots.
//!
//! What the bus does **not** decide (needs per-entity state; owned by `vn-repl` and the receiving role): pair
//! continuity and the +1/gap rules of A3, "sender = the entity's current authority", unseen-id block checks, owner
//! updates only for owned entities, Offer/Resolve/AuthorityRecord signature verification. The bus provides the
//! canonical signing inputs ([`crate::msg::Offer::digest`] and friends) for those checks.
//!
//! Views default to **deny** ([`AuthzViews::deny_all`]): a node that has not wired its cell-manager mirror refuses
//! every authority-bearing message (fail closed, TD4 spirit).

use std::sync::Arc;

use vn_types::{
    CellId, CellLeaseToken, LeaseEpoch, MessageType, NodeId, ResourceId, Role, RoleSet, SessionId,
};

use crate::frame::RpcMeta;
use crate::identity::PeerIdentity;
use crate::msg::Actor;
use crate::security::SecurityEventKind;

/// Which plane a type belongs to (B6). Control frames use a separate, prioritised send lane on a link, so a data
/// backlog never delays heartbeats or fencing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Plane {
    /// Data plane (ADR-0002 §D9 "one connection per ordered pair, per-link FIFO").
    Data,
    /// Control plane (leases, map, fencing, decisions, enrollment, sessions).
    Control,
}

/// The frame kind a type must travel as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// One-way message.
    Oneway,
    /// Request; the answer is `response` or [`crate::msg::BusError`].
    Request {
        /// The response type.
        response: MessageType,
    },
    /// Only valid as the answer to this receiver's own request (e.g. A3: "an AuthorityRecord is accepted only as the
    /// answer to the receiver's own fetch").
    Response,
}

/// Lease requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseRule {
    /// No fencing token; the AUTHORITY flag must be absent.
    None,
    /// Authority-bearing (B7): the header carries the sender's `(cell, lease_epoch)` and it must be current.
    Required,
}

/// Tick-stream class for the RESYNC rule (ADR-0002 §D9: "a subscriber >3 ticks behind gets RESYNC").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamClass {
    /// Not part of a per-cell tick stream.
    None,
    /// One message per (cell, subscriber, tick); dropped and replaced by a keyframe when the subscriber lags.
    TickDelta,
    /// The RESYNC keyframe that replaces dropped deltas.
    Keyframe,
}

/// Delivery semantics the bus gives the type (contracts §5.2, B3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Delivery {
    /// At-most-once: lost on link failure, never replayed by the bus (B3).
    AtMostOnce,
    /// At-least-once across attempts with one CallId until the deadline (`Bus::call_at_least_once`); receivers dedupe
    /// on the CallId (P3).
    AtLeastOnce,
    /// One request attempt with a deadline; the caller decides about retries.
    Rpc,
}

/// The static authorization and routing rule of one message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rule {
    /// Message type.
    pub ty: MessageType,
    /// Type name (diagnostics).
    pub name: &'static str,
    /// Plane.
    pub plane: Plane,
    /// Frame kind.
    pub kind: Kind,
    /// Roles allowed to send it (checked against the sender certificate).
    pub senders: RoleSet,
    /// Roles allowed to receive it (checked against this node).
    pub receivers: RoleSet,
    /// Lease requirement.
    pub lease: LeaseRule,
    /// Tick-stream class.
    pub stream: StreamClass,
    /// True if the body carries a version that must strictly increase per receiver (B11 row "monotonic version").
    pub monotonic: bool,
    /// Delivery semantics.
    pub delivery: Delivery,
    /// The governing clauses.
    pub clause: &'static str,
    /// Cell-addressed (ADR-0003 rev 4.2, H6-6): the frame header carries the receiving Cell's `(to_cell,
    /// to_lease_epoch)`.
    pub addressed: bool,
}

/// Every role.
pub const ANY_ROLE: RoleSet = RoleSet::of(&Role::ALL);
/// Every role except `relay`: relays have no control-plane RPCs and receive only signed snapshots over their link
/// (B11; ADR-0002 §D2.2).
pub const NON_RELAY: RoleSet = RoleSet::of(&[
    Role::Gateway,
    Role::Front,
    Role::Egress,
    Role::Assets,
    Role::Voice,
    Role::Host,
    Role::CellWorker,
    Role::Services,
    Role::PluginHost,
    Role::CellManager,
    Role::Ca,
    Role::Auth,
    Role::Store,
    Role::Mgmt,
]);
/// Script-domain roles that host resource code.
pub const SCRIPT_HOSTS: RoleSet =
    RoleSet::of(&[Role::CellWorker, Role::Services, Role::PluginHost]);
/// `cell-worker` only.
pub const CELL_WORKER: RoleSet = RoleSet::single(Role::CellWorker);
/// `cell-manager` only.
pub const CELL_MANAGER: RoleSet = RoleSet::single(Role::CellManager);
/// `gateway` only.
pub const GATEWAY: RoleSet = RoleSet::single(Role::Gateway);
/// `front` only.
pub const FRONT: RoleSet = RoleSet::single(Role::Front);
/// `egress` only.
pub const EGRESS: RoleSet = RoleSet::single(Role::Egress);
/// `host` agent only (ADR-0014 §D2).
pub const HOST: RoleSet = RoleSet::single(Role::Host);
/// `plugin-host` only.
pub const PLUGIN_HOST: RoleSet = RoleSet::single(Role::PluginHost);
/// `auth` only.
pub const AUTH: RoleSet = RoleSet::single(Role::Auth);
/// `ca` only.
pub const CA: RoleSet = RoleSet::single(Role::Ca);
/// `store` only.
pub const STORE: RoleSet = RoleSet::single(Role::Store);
/// `services` only.
pub const SERVICES: RoleSet = RoleSet::single(Role::Services);
/// Roles that participate in Raft replication groups (`store` partitions and `cell-manager` ConsensusLog).
pub const RAFT_PEERS: RoleSet = RoleSet::of(&[Role::Store, Role::CellManager]);
/// Roles that execute connection hooks (`services` and `plugin-host`; M3 WP-4/WP-5).
pub const HOOK_HOSTS: RoleSet = RoleSet::of(&[Role::Services, Role::PluginHost]);
/// Roles that claim/release store-backed idempotency keys (`services` and `plugin-host`).
pub const SERVICES_OR_PLUGIN: RoleSet = RoleSet::of(&[Role::Services, Role::PluginHost]);

// ---------------------------------------------------------------------------------------------------------------
// Views: the surfaces other crates implement (cell-manager map mirror, auth session table, assignment)
// ---------------------------------------------------------------------------------------------------------------

/// The current holder of a cell lease, as the receiver's copy of the replicated partition map says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeaseHolder {
    /// The node holding the lease.
    pub holder: NodeId,
    /// Its lease epoch.
    pub lease_epoch: LeaseEpoch,
}

/// The cell-manager lease API surface a receiver consults (ADR-0003 §D3 replicated partition map). `vn-cell-manager`
/// implements it over its committed lease table (`vn_cell_manager::CmLeaseView`); other roles use
/// [`crate::MapMirror`]; tests may use [`crate::testing::StaticViews`].
pub trait LeaseView: Send + Sync {
    /// The current lease of `cell`, or `None` if this receiver's map does not know the cell.
    fn cell_lease(&self, cell: CellId) -> Option<LeaseHolder>;
}

/// The `auth` session surface (T12: exactly one gateway per session).
pub trait SessionView: Send + Sync {
    /// The gateway node bound to `session`, if any.
    fn bound_gateway(&self, session: SessionId) -> Option<NodeId>;
}

/// The cell-manager assignment surface (TD5: principals are bound to assignment).
pub trait AssignmentView: Send + Sync {
    /// True if the assignment says `node` hosts `resource`.
    fn hosts_resource(&self, node: NodeId, resource: &ResourceId) -> bool;
    /// True if `node` may act for `actor` (it holds the actor's authority Cell, TD5).
    fn acts_for(&self, node: NodeId, actor: Actor) -> bool;
}

/// A view that knows nothing: every lease is unknown, no session is bound, nothing is assigned (fail closed).
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAll;

impl LeaseView for DenyAll {
    fn cell_lease(&self, _cell: CellId) -> Option<LeaseHolder> {
        None
    }
}
impl SessionView for DenyAll {
    fn bound_gateway(&self, _session: SessionId) -> Option<NodeId> {
        None
    }
}
impl AssignmentView for DenyAll {
    fn hosts_resource(&self, _node: NodeId, _resource: &ResourceId) -> bool {
        false
    }
    fn acts_for(&self, _node: NodeId, _actor: Actor) -> bool {
        false
    }
}

/// The views a bus consults.
#[derive(Clone)]
pub struct AuthzViews {
    /// Cell leases (cell-manager map mirror).
    pub leases: Arc<dyn LeaseView>,
    /// Session bindings (auth).
    pub sessions: Arc<dyn SessionView>,
    /// Resource and actor assignment (cell manager).
    pub assignment: Arc<dyn AssignmentView>,
}

impl AuthzViews {
    /// Views that deny everything that needs them.
    pub fn deny_all() -> Self {
        Self {
            leases: Arc::new(DenyAll),
            sessions: Arc::new(DenyAll),
            assignment: Arc::new(DenyAll),
        }
    }
    /// All three views from one object.
    pub fn from_one<V>(v: Arc<V>) -> Self
    where
        V: LeaseView + SessionView + AssignmentView + 'static,
    {
        Self {
            leases: v.clone(),
            sessions: v.clone(),
            assignment: v,
        }
    }
}

impl core::fmt::Debug for AuthzViews {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthzViews")
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------------------------------------------

/// Why a frame was refused by authorization.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Denial {
    /// Sender role not allowed.
    #[error("sender roles {got:?} may not send {ty}")]
    Role {
        /// Type name.
        ty: &'static str,
        /// Sender roles.
        got: RoleSet,
    },
    /// Sender role allowed, but not in its certificate domain.
    #[error("sender domain does not match an allowed role for {ty}")]
    Domain {
        /// Type name.
        ty: &'static str,
    },
    /// This node may not receive the type.
    #[error("this node's roles may not receive {ty}")]
    Misrouted {
        /// Type name.
        ty: &'static str,
    },
    /// Frame kind disagrees with the type.
    #[error("{ty} sent with the wrong frame kind")]
    Kind {
        /// Type name.
        ty: &'static str,
    },
    /// An authority-bearing type without a lease token.
    #[error("{ty} requires a (cell, lease_epoch) token")]
    MissingLease {
        /// Type name.
        ty: &'static str,
    },
    /// A non-authority type with a lease token.
    #[error("{ty} must not carry a lease token")]
    UnexpectedLease {
        /// Type name.
        ty: &'static str,
    },
    /// A Cell-addressed type without the receiver token in the frame header (ADR-0003 rev 4.2, H6-6).
    #[error("{ty} requires the receiving Cell's (to_cell, to_lease_epoch)")]
    MissingAddress {
        /// Type name.
        ty: &'static str,
    },
    /// A type that is not Cell-addressed with a receiver token.
    #[error("{ty} must not carry a receiver token")]
    UnexpectedAddress {
        /// Type name.
        ty: &'static str,
    },
    /// The token's epoch is older than the current lease.
    #[error("stale lease {token:?}: current epoch {current:?}")]
    StaleLease {
        /// The presented token.
        token: CellLeaseToken,
        /// The current epoch.
        current: LeaseEpoch,
    },
    /// The token names a lease the sender does not hold.
    #[error("lease {token:?} is held by {holder:?}, not the sender")]
    NotLeaseHolder {
        /// The presented token.
        token: CellLeaseToken,
        /// The real holder.
        holder: NodeId,
    },
    /// The token never became known within the wait (no security event: the receiver's map may lag).
    #[error("lease {token:?} unknown after waiting for the map")]
    LeaseUnknown {
        /// The presented token.
        token: CellLeaseToken,
    },
    /// A body field contradicts the header or the sender identity.
    #[error("body field {field} contradicts the sender")]
    BodyMismatch {
        /// Field name.
        field: &'static str,
    },
    /// The session is not bound to the sending gateway (T12).
    #[error("session {session:?} is not bound to the sender")]
    SessionNotBound {
        /// The session.
        session: SessionId,
    },
    /// A caller context the sender's assignment does not cover (TD5).
    #[error("caller context not bound to the sender's assignment: {what}")]
    Assignment {
        /// What failed.
        what: &'static str,
    },
    /// A monotonic version did not increase.
    #[error("{ty} version {got} is not above {floor}")]
    VersionRegression {
        /// Type name.
        ty: &'static str,
        /// Version received.
        got: u64,
        /// Highest version seen.
        floor: u64,
    },
}

impl Denial {
    /// The security event this denial raises, if any (`LeaseUnknown` raises none: gaps never emit, A3).
    pub const fn event_kind(&self) -> Option<SecurityEventKind> {
        Some(match self {
            Denial::Role { .. } => SecurityEventKind::RoleDenied,
            Denial::Domain { .. } => SecurityEventKind::DomainDenied,
            Denial::Misrouted { .. } => SecurityEventKind::Misrouted,
            Denial::Kind { .. }
            | Denial::MissingLease { .. }
            | Denial::UnexpectedLease { .. }
            | Denial::MissingAddress { .. }
            | Denial::UnexpectedAddress { .. } => SecurityEventKind::KindViolation,
            Denial::StaleLease { .. } | Denial::NotLeaseHolder { .. } => {
                SecurityEventKind::StaleLease
            }
            Denial::LeaseUnknown { .. } => return None,
            Denial::BodyMismatch { .. } => SecurityEventKind::BodyMismatch,
            Denial::SessionNotBound { .. } => SecurityEventKind::SessionDenied,
            Denial::Assignment { .. } => SecurityEventKind::AssignmentDenied,
            Denial::VersionRegression { .. } => SecurityEventKind::VersionRegression,
        })
    }

    /// The governing clause.
    pub fn clause(&self) -> &'static str {
        match self {
            Denial::Role { .. } | Denial::Domain { .. } | Denial::Misrouted { .. } => "B4/B11",
            Denial::Kind { .. } | Denial::MissingLease { .. } | Denial::UnexpectedLease { .. } => {
                "B1/B7"
            }
            Denial::MissingAddress { .. } | Denial::UnexpectedAddress { .. } => {
                "B7; ADR-0003 rev 4.2 H6-6"
            }
            Denial::StaleLease { .. }
            | Denial::NotLeaseHolder { .. }
            | Denial::LeaseUnknown { .. } => "B4/A3",
            Denial::BodyMismatch { .. } => "B4",
            Denial::SessionNotBound { .. } => "T12",
            // A caller-side assignment check (contracts B12, rev 4.4 R0-6) names its own rule.
            Denial::Assignment { what } if what.starts_with("B12:") => "B12",
            Denial::Assignment { .. } => "TD5",
            Denial::VersionRegression { .. } => "B11",
        }
    }
}

/// Frame kind and lease-flag consistency.
pub fn check_kind(rule: &Rule, rpc: &RpcMeta, has_lease: bool) -> Result<(), Denial> {
    let ok = matches!(
        (rule.kind, rpc),
        (Kind::Oneway, RpcMeta::None)
            | (Kind::Request { .. }, RpcMeta::Request { .. })
            | (Kind::Response, RpcMeta::Response { .. })
    );
    if !ok {
        return Err(Denial::Kind { ty: rule.name });
    }
    match (rule.lease, has_lease) {
        (LeaseRule::Required, false) => Err(Denial::MissingLease { ty: rule.name }),
        (LeaseRule::None, true) => Err(Denial::UnexpectedLease { ty: rule.name }),
        _ => Ok(()),
    }
}

/// Receiver addressing (ADR-0003 rev 4.2, H6-6): a Cell-addressed type carries the receiving Cell's token in the frame
/// header and no other type does. Whether this node holds that token **now** is checked where its Cells live (the cell
/// worker drops a frame for another lease, silently, and counts it); the bus refuses only the malformed combinations.
pub fn check_addressed(rule: &Rule, has_to: bool) -> Result<(), Denial> {
    match (rule.addressed, has_to) {
        (true, false) => Err(Denial::MissingAddress { ty: rule.name }),
        (false, true) => Err(Denial::UnexpectedAddress { ty: rule.name }),
        _ => Ok(()),
    }
}

/// The sender holds an allowed role, and that role belongs to the sender's certificate domain (B4, TD1).
pub fn check_sender(rule: &Rule, sender: &PeerIdentity) -> Result<(), Denial> {
    if !rule.senders.intersects(sender.roles()) {
        return Err(Denial::Role {
            ty: rule.name,
            got: sender.roles(),
        });
    }
    if !sender
        .roles()
        .iter()
        .any(|r| rule.senders.contains(r) && r.domain() == sender.domain())
    {
        return Err(Denial::Domain { ty: rule.name });
    }
    Ok(())
}

/// This node holds an allowed receiving role.
pub fn check_receiver(rule: &Rule, local: &PeerIdentity) -> Result<(), Denial> {
    if rule.receivers.intersects(local.roles()) {
        Ok(())
    } else {
        Err(Denial::Misrouted { ty: rule.name })
    }
}

/// Outcome of a lease check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseStatus {
    /// The token is the sender's current lease.
    Current,
    /// Refused (stale epoch or foreign holder).
    Denied(LeaseDenied),
    /// The receiver's map does not know the cell or this epoch yet: wait ≤1 s for the map delta.
    Unknown,
}

/// A definite lease refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseDenied {
    /// The token's epoch is below the current one.
    Stale {
        /// Current epoch.
        current: LeaseEpoch,
    },
    /// The lease at this epoch is held by another node.
    NotHolder {
        /// The holder.
        holder: NodeId,
    },
}

impl LeaseDenied {
    /// As a [`Denial`].
    pub const fn into_denial(self, token: CellLeaseToken) -> Denial {
        match self {
            LeaseDenied::Stale { current } => Denial::StaleLease { token, current },
            LeaseDenied::NotHolder { holder } => Denial::NotLeaseHolder { token, holder },
        }
    }
}

/// Checks a fencing token against the receiver's map: current epoch **and** held by the sender's node.
pub fn check_lease(view: &dyn LeaseView, token: CellLeaseToken, sender: NodeId) -> LeaseStatus {
    match view.cell_lease(token.cell) {
        None => LeaseStatus::Unknown,
        Some(l) if token.lease_epoch < l.lease_epoch => LeaseStatus::Denied(LeaseDenied::Stale {
            current: l.lease_epoch,
        }),
        Some(l) if token.lease_epoch > l.lease_epoch => LeaseStatus::Unknown,
        Some(l) if l.holder != sender => {
            LeaseStatus::Denied(LeaseDenied::NotHolder { holder: l.holder })
        }
        Some(_) => LeaseStatus::Current,
    }
}

/// Implemented by every catalogue type: its static rule (generated next to the type by `bus_message!`).
pub trait Routed {
    /// The rule.
    const RULE: Rule;
}
