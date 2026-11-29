// SPDX-License-Identifier: MIT OR Apache-2.0
//! The script-visible error model (ADR-0006 §1 `result<T, E>`: TS throws `VnError<E>` with case subclasses, Luau raises
//! `error(VnError)`).
//!
//! A [`VnError`] is plain data so it can cross VM boundaries (exports, host completions) without sharing a heap. Its
//! message is capped at [`crate::limits::ERROR_MESSAGE_MAX_BYTES`]: hostile scripts and hosts cannot grow it.

use core::fmt;

use crate::limits::ERROR_MESSAGE_MAX_BYTES;

/// The error class a script sees. Names follow ADR-0006 §1 (`CapabilityError`, `NotAuthorityError`,
/// `StaleLeaseError`, `TimeoutError`, `LockedError`) plus the runtime's own classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorKind {
    /// The capability is not granted, so the API does not resolve (ADR-0006 §1 profile).
    Capability,
    /// A write without authority (ADR-0004 SR4).
    NotAuthority,
    /// A fenced operation with a stale `(key, epoch)` (P4).
    StaleLease,
    /// The SR5 deadline passed.
    Timeout,
    /// A locked component cannot move (L11).
    Locked,
    /// A value failed validation (P1, §5.13).
    Validation,
    /// The entry ran out of CPU or memory budget (§5.10).
    Budget,
    /// The operation was refused by policy (rate limits, refused targets, ACLs).
    Denied,
    /// The target does not exist.
    NotFound,
    /// A compare-and-set or version conflict.
    Conflict,
    /// A rate limit was hit.
    RateLimited,
    /// The host could not serve the call right now.
    Unavailable,
    /// The host faulted while serving the call (the VM is tainted, contracts A6).
    HostFault,
    /// An error raised by script code.
    Script,
}

impl ErrorKind {
    /// The class name scripts see.
    pub const fn class_name(self) -> &'static str {
        match self {
            ErrorKind::Capability => "CapabilityError",
            ErrorKind::NotAuthority => "NotAuthorityError",
            ErrorKind::StaleLease => "StaleLeaseError",
            ErrorKind::Timeout => "TimeoutError",
            ErrorKind::Locked => "LockedError",
            ErrorKind::Validation => "ValidationError",
            ErrorKind::Budget => "BudgetError",
            ErrorKind::Denied => "DeniedError",
            ErrorKind::NotFound => "NotFoundError",
            ErrorKind::Conflict => "ConflictError",
            ErrorKind::RateLimited => "RateLimitError",
            ErrorKind::Unavailable => "UnavailableError",
            ErrorKind::HostFault => "HostFaultError",
            ErrorKind::Script => "ScriptError",
        }
    }

    /// Parses a class name back (used when an error crosses a VM boundary as data).
    pub fn from_class_name(name: &str) -> Option<Self> {
        const ALL: [ErrorKind; 14] = [
            ErrorKind::Capability,
            ErrorKind::NotAuthority,
            ErrorKind::StaleLease,
            ErrorKind::Timeout,
            ErrorKind::Locked,
            ErrorKind::Validation,
            ErrorKind::Budget,
            ErrorKind::Denied,
            ErrorKind::NotFound,
            ErrorKind::Conflict,
            ErrorKind::RateLimited,
            ErrorKind::Unavailable,
            ErrorKind::HostFault,
            ErrorKind::Script,
        ];
        ALL.into_iter().find(|k| k.class_name() == name)
    }
}

/// A script-visible error: a class and a bounded message.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VnError {
    kind: ErrorKind,
    message: String,
}

impl VnError {
    /// Builds an error; the message is truncated at a character boundary to
    /// [`ERROR_MESSAGE_MAX_BYTES`].
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: truncate_utf8(message.into(), ERROR_MESSAGE_MAX_BYTES),
        }
    }
    /// Shorthand for [`ErrorKind::Capability`].
    pub fn capability(what: impl fmt::Display) -> Self {
        Self::new(
            ErrorKind::Capability,
            format!("capability not granted: {what}"),
        )
    }
    /// Shorthand for [`ErrorKind::Validation`].
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Validation, message)
    }
    /// Shorthand for [`ErrorKind::Denied`].
    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Denied, message)
    }
    /// The class.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
    /// The message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for VnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.class_name(), self.message)
    }
}

impl std::error::Error for VnError {}

/// Truncates `s` to at most `max` bytes on a UTF-8 character boundary.
pub fn truncate_utf8(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    s.truncate(cut);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_names_round_trip() {
        for k in [
            ErrorKind::Capability,
            ErrorKind::StaleLease,
            ErrorKind::HostFault,
            ErrorKind::Script,
        ] {
            assert_eq!(ErrorKind::from_class_name(k.class_name()), Some(k));
        }
        assert_eq!(ErrorKind::from_class_name("Nope"), None);
    }

    #[test]
    fn messages_are_capped_on_char_boundaries() {
        let long = "é".repeat(1000);
        let e = VnError::new(ErrorKind::Script, long);
        assert!(e.message().len() <= ERROR_MESSAGE_MAX_BYTES);
        assert!(e.message().chars().all(|c| c == 'é'));
        assert_eq!(
            VnError::capability("kv").to_string(),
            "CapabilityError: capability not granted: kv"
        );
    }
}
