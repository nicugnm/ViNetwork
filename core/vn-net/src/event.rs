// SPDX-License-Identifier: MIT OR Apache-2.0
//! Types shared by the server and client endpoints: datagrams to send, security events, disconnect reasons.

use std::net::SocketAddr;

use vn_proto::fragment::ReassemblyBudget;

/// A datagram to send.
#[derive(Clone, PartialEq, Eq)]
pub struct Transmit {
    /// Destination.
    pub to: SocketAddr,
    /// Bytes (a complete netcode or VNR datagram).
    pub data: Vec<u8>,
}

impl core::fmt::Debug for Transmit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Transmit")
            .field("to", &self.to)
            .field("len", &self.data.len())
            .finish()
    }
}

/// Security event kinds of the threat model's `net` family (`spec/threat-model.md` §8 event schema).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityKind {
    /// A token that authenticated was refused (consumed token presented again, client id already connected).
    HandshakeReject,
    /// A REBIND with a valid ticket was refused (stale sequence, rate, unknown session, wrong tag/generation).
    RebindReject,
    /// A pending candidate was superseded by a newer REBIND.
    RebindSupersede,
    /// A PATH response did not promote (mismatch, rate limit).
    PathPromoteFail,
    /// Inbound caps exceeded for the sustained window (§5.11): kicked.
    CapExceeded,
    /// An authenticated packet failed to decode or violated channel rules: disconnected.
    DecodeError,
}

impl SecurityKind {
    /// Stable event name (`net.<name>`).
    pub const fn name(self) -> &'static str {
        match self {
            SecurityKind::HandshakeReject => "net.handshake_reject",
            SecurityKind::RebindReject => "net.rebind_reject",
            SecurityKind::RebindSupersede => "net.rebind_supersede",
            SecurityKind::PathPromoteFail => "net.path_promote_fail",
            SecurityKind::CapExceeded => "net.cap_exceeded",
            SecurityKind::DecodeError => "net.decode_error",
        }
    }
}

/// A security event. Emitted only **after** validation (a token or key was proven), never for unauthenticated
/// garbage, so spoofed floods cannot flood the security log (§D10 item 4); the server additionally rate-limits
/// emission and counts what it suppresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    /// Kind.
    pub kind: SecurityKind,
    /// Session (netcode client id) when known.
    pub session: Option<u64>,
    /// Source address of the offending datagram.
    pub addr: SocketAddr,
    /// Short machine-readable detail.
    pub detail: &'static str,
}

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisconnectReason {
    /// No packet for the token's timeout (10 s).
    TimedOut,
    /// The peer sent a disconnect.
    PeerDisconnected,
    /// The local application disconnected it.
    Local,
    /// Inbound caps exceeded for 10 s (§5.11).
    CapExceeded,
    /// Protocol violation (malformed VNP, window, reassembly).
    ProtocolViolation,
    /// The peer did not drain or overflowed bounded queues.
    Overloaded,
    /// Kicked as the largest consumer under gateway-wide reassembly pressure (§D6).
    ReassemblyPressure,
}

/// The gateway-wide reassembly budget (§D6: 64 MB, sheds the newest, then kicks the largest consumers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalReassemblyBudget {
    used: usize,
    cap: usize,
    shed: u64,
}

impl GlobalReassemblyBudget {
    /// A budget of `cap` bytes.
    pub const fn new(cap: usize) -> Self {
        Self {
            used: 0,
            cap,
            shed: 0,
        }
    }

    /// Bytes in use.
    pub const fn used(&self) -> usize {
        self.used
    }

    /// Fragments shed so far.
    pub const fn shed_count(&self) -> u64 {
        self.shed
    }
}

impl ReassemblyBudget for GlobalReassemblyBudget {
    fn try_charge(&mut self, bytes: usize) -> bool {
        match self.used.checked_add(bytes) {
            Some(n) if n <= self.cap => {
                self.used = n;
                true
            }
            _ => {
                self.shed = self.shed.saturating_add(1);
                false
            }
        }
    }

    fn release(&mut self, bytes: usize) {
        self.used = self.used.saturating_sub(bytes);
    }
}
