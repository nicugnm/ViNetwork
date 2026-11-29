// SPDX-License-Identifier: MIT OR Apache-2.0
//! Session records on top of the `vn-net` server (ADR-0002 rev 4 §D3, §D4 "Gateway address" machine; contracts
//! T4, T12).
//!
//! `vn-net` owns NONE → HALF_OPEN → CONNECTED (netcode handshake, token, history, AEAD). The gateway's session
//! table takes over at CONNECTED: `Hello` → `SessionBind{session_id, token_hmac}` to `auth` (which checks Hello
//! against the `/join` record, T4, and lets the first bind win, T12) → BOUND → `Welcome`. A refused bind closes the
//! connection **without** a security event (late first attempt, stolen token); an invalid bind closes it **with**
//! one. Anything idle in CONNECTED or binding for 10 s closes.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_types::{EntityId, PlayerId, SessionId, SpaceId, Vec3};

use crate::attribution::{Attribution, InputSlot};
use crate::batch::ItemKind;
use crate::bucket::TokenBucket;
use crate::caps::InboundLimiter;
use crate::events::SessionEventRates;
use crate::frame::{DownBudget, OutQueues};
use crate::interest::ClientView;
use crate::paths::PathState;
use crate::types::ConnId;

/// The client's `Hello` (decoded by `vn-proto`; fields per ADR-0002 §D3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Protocol minor version.
    pub proto_minor: u16,
    /// Feature bits.
    pub features: u64,
    /// Signed client build id.
    pub build: String,
    /// Adapter id.
    pub adapter_id: u32,
    /// Adapter version.
    pub adapter_version: u32,
    /// Component schema hash.
    pub schema_hash: [u8; 32],
    /// The client's reported K (only clamped to its adapter class, L2).
    pub reported_k: Option<u16>,
}

/// `auth`'s answer to `SessionBind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindResult {
    /// Bound to this gateway.
    Bound {
        /// The session's PlayerId.
        player: PlayerId,
        /// The adapter class's K from the server table (L2).
        class_k: u16,
    },
    /// T12: the session is already bound elsewhere (no security event).
    Refused,
    /// Hello does not match the `/join` record, or the token was minted without one (T4): security event.
    Invalid,
}

/// Why a connection closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// Handshake or bind did not finish in time.
    Timeout,
    /// Sustained inbound excess (§5.11).
    CapExceeded,
    /// Protocol violation (direction, size, state).
    Protocol,
    /// T12 refusal.
    BindRefused,
    /// T4 failure.
    BindInvalid,
    /// Attributed fault (Q2).
    Quarantine,
    /// The gateway's containment unit caught a panic while handling this session's input (I1).
    Panic,
    /// No session capacity.
    Full,
    /// The same session id is already connected here.
    Duplicate,
    /// The client disconnected.
    ClientGone,
    /// The client cannot keep up with reliable traffic (queues full).
    Backlog,
}

impl CloseReason {
    /// Kick reason code for the CONTROL `Kick` message `[INVENTED]` numbering.
    pub fn code(self) -> u8 {
        match self {
            CloseReason::Timeout => 1,
            CloseReason::CapExceeded => 2,
            CloseReason::Protocol => 3,
            CloseReason::BindRefused => 4,
            CloseReason::BindInvalid => 5,
            CloseReason::Quarantine => 6,
            CloseReason::Panic => 7,
            CloseReason::Full => 8,
            CloseReason::Duplicate => 9,
            CloseReason::ClientGone => 10,
            CloseReason::Backlog => 11,
        }
    }
}

/// Session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// netcode CONNECTED, waiting for Hello.
    Connected {
        /// Since.
        since: Instant,
    },
    /// SessionBind sent.
    Binding {
        /// Since.
        since: Instant,
    },
    /// Bound; Welcome sent.
    Bound,
}

/// An input waiting for its target's authority to become known (≤2 s, ADR-0003 §D7 "gateways buffer an unknown
/// entity's owner updates ≤2 s").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingItem {
    /// When it arrived.
    pub at: Instant,
    /// The entity whose authority Cell it goes to.
    pub target: EntityId,
    /// Attribution.
    pub attribution: Attribution,
    /// Content.
    pub kind: ItemKind,
}

/// One session.
#[derive(Debug)]
pub struct Session {
    /// Connection.
    pub conn: ConnId,
    /// Session id (netcode client id).
    pub session: SessionId,
    /// Client address (logs only).
    pub addr: SocketAddr,
    /// State.
    pub state: SessionState,
    /// PlayerId once bound.
    pub player: Option<PlayerId>,
    /// Input slot (attribution).
    pub slot: InputSlot,
    /// The player's entity, once placed.
    pub entity: Option<EntityId>,
    /// The player's Space (never sent to the client, L10).
    pub space: SpaceId,
    /// Effective K (min(128, class K)).
    pub k: usize,
    /// Camera forward from INPUT.
    pub forward: Option<Vec3>,
    pub(crate) limiter: InboundLimiter,
    pub(crate) rates: SessionEventRates,
    pub(crate) view: ClientView,
    pub(crate) queues: OutQueues,
    pub(crate) down: DownBudget,
    pub(crate) pacing: Duration,
    pub(crate) next_frame: Instant,
    pub(crate) next_interest: Instant,
    pub(crate) pending: VecDeque<PendingItem>,
    pub(crate) owner_rates: HashMap<EntityId, TokenBucket>,
    pub(crate) paths: PathState,
}
