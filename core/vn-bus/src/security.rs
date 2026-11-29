// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security events raised by the bus (threat model §9; contracts §5.14).
//!
//! The bus never logs message bodies. Each event names the peer by its certificate identity, the message type and
//! the clause that refused it. The host routes events to its child log through a [`SecuritySink`]; flood control
//! (aggregation per (type, subject) per 10 s, ≤200 events/s per child) is the sink's job (threat model §9).
//!
//! Event types use the threat model's catalogue where one fits (`net.decode_error`, `repl.stale_lease`,
//! `node.cert_revoked`). The `bus.*` types are **proposed** additions (NEEDS: security-engineer), because the catalogue
//! has no family for receiver-side role, domain, assignment and routing denials yet. Writers refuse unknown types, so
//! these must be added before the security-event writer lands.

use core::fmt;

use vn_types::{MessageType, NodeId, RoleSet};

/// Severity (threat model §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// What the bus refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityEventKind {
    /// A frame or body failed to decode (`net.decode_error`).
    DecodeError,
    /// A stale or foreign `(cell, lease_epoch)` (`repl.stale_lease`).
    StaleLease,
    /// A deny-listed certificate (`node.cert_revoked`).
    CertRevoked,
    /// A certificate whose identity is invalid or unexpected at link setup (`bus.cert_invalid`, proposed).
    CertInvalid,
    /// The sender's role may not send this type (`bus.role_denied`, proposed).
    RoleDenied,
    /// The sender's role is right but its certificate domain is not (`bus.domain_denied`, proposed).
    DomainDenied,
    /// This node's roles may not receive this type (`bus.misrouted`, proposed).
    Misrouted,
    /// Frame kind (request/response/one-way) disagrees with the type (`bus.kind_violation`, proposed).
    KindViolation,
    /// Body fields contradict the sender's identity or lease token (`bus.body_mismatch`, proposed).
    BodyMismatch,
    /// A session not bound to the sending gateway (T12; `bus.session_denied`, proposed).
    SessionDenied,
    /// A caller context not bound to the sender's assignment (TD5; `bus.assignment_denied`, proposed).
    AssignmentDenied,
    /// A monotonic snapshot or delta went backwards (`bus.version_regression`, proposed).
    VersionRegression,
    /// A response of the wrong type for a pending request (`bus.bad_response`, proposed).
    BadResponse,
}

impl SecurityEventKind {
    /// The `<family>.<name>` type string.
    pub const fn as_type(self) -> &'static str {
        match self {
            SecurityEventKind::DecodeError => "net.decode_error",
            SecurityEventKind::StaleLease => "repl.stale_lease",
            SecurityEventKind::CertRevoked => "node.cert_revoked",
            SecurityEventKind::CertInvalid => "bus.cert_invalid",
            SecurityEventKind::RoleDenied => "bus.role_denied",
            SecurityEventKind::DomainDenied => "bus.domain_denied",
            SecurityEventKind::Misrouted => "bus.misrouted",
            SecurityEventKind::KindViolation => "bus.kind_violation",
            SecurityEventKind::BodyMismatch => "bus.body_mismatch",
            SecurityEventKind::SessionDenied => "bus.session_denied",
            SecurityEventKind::AssignmentDenied => "bus.assignment_denied",
            SecurityEventKind::VersionRegression => "bus.version_regression",
            SecurityEventKind::BadResponse => "bus.bad_response",
        }
    }

    /// Default severity `[INVENTED]` (config may not lower `High`, threat model §9).
    pub const fn severity(self) -> Severity {
        match self {
            SecurityEventKind::DecodeError | SecurityEventKind::Misrouted => Severity::Low,
            SecurityEventKind::KindViolation
            | SecurityEventKind::BadResponse
            | SecurityEventKind::VersionRegression
            | SecurityEventKind::StaleLease => Severity::Medium,
            SecurityEventKind::CertRevoked
            | SecurityEventKind::CertInvalid
            | SecurityEventKind::RoleDenied
            | SecurityEventKind::DomainDenied
            | SecurityEventKind::BodyMismatch
            | SecurityEventKind::SessionDenied
            | SecurityEventKind::AssignmentDenied => Severity::High,
        }
    }
}

impl fmt::Display for SecurityEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_type())
    }
}

/// One refused frame or peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    /// What happened.
    pub kind: SecurityEventKind,
    /// The governing clause (`B4`, `B11`, `A3`, `TD5`, `T12`, ...).
    pub rule: &'static str,
    /// The peer's certificate node, if known.
    pub peer: Option<NodeId>,
    /// The peer's certificate roles.
    pub peer_roles: RoleSet,
    /// The message type, if the header decoded.
    pub msg_type: Option<MessageType>,
    /// Bounded detail (≤256 bytes, never body bytes).
    pub detail: String,
}

impl SecurityEvent {
    /// Maximum detail length in bytes.
    pub const MAX_DETAIL: usize = 256;

    /// Builds an event, truncating `detail` on a character boundary.
    pub fn new(
        kind: SecurityEventKind,
        rule: &'static str,
        peer: Option<NodeId>,
        peer_roles: RoleSet,
        msg_type: Option<MessageType>,
        detail: impl Into<String>,
    ) -> Self {
        let mut detail = detail.into();
        if detail.len() > Self::MAX_DETAIL {
            let mut cut = Self::MAX_DETAIL;
            while cut > 0 && !detail.is_char_boundary(cut) {
                cut = cut.saturating_sub(1);
            }
            detail.truncate(cut);
        }
        Self {
            kind,
            rule,
            peer,
            peer_roles,
            msg_type,
            detail,
        }
    }
}

/// Receives the bus's security events. Implementations MUST NOT block (logging never blocks a tick, §9).
pub trait SecuritySink: Send + Sync + 'static {
    /// Records one event.
    fn emit(&self, event: &SecurityEvent);
}

/// The default sink: a `tracing` event on target `vn::security`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TracingSecuritySink;

impl SecuritySink for TracingSecuritySink {
    fn emit(&self, event: &SecurityEvent) {
        tracing::warn!(
            target: "vn::security",
            r#type = event.kind.as_type(),
            sev = ?event.kind.severity(),
            rule = event.rule,
            peer = ?event.peer,
            peer_roles = ?event.peer_roles,
            msg_type = ?event.msg_type,
            detail = %event.detail,
            "bus security event"
        );
    }
}
