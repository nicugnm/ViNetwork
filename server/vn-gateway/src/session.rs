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

use vn_types::{EntityId, OwnershipEpoch, PlayerId, SessionId, SpaceId, Tick, Vec3};

use crate::attribution::{Attribution, InputSlot};
use crate::batch::ItemKind;
use crate::bucket::TokenBucket;
use crate::caps::InboundLimiter;
use crate::encode::SnapshotEncoder;
use crate::events::SessionEventRates;
use crate::frame::{DownBudget, OutQueues};
use crate::interest::ClientView;
use crate::types::ClientId;

/// The client's `Hello` (`vn-proto` CONTROL message, ADR-0002 §D3).
pub use vn_proto::control::Hello;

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
    /// The token's user data names another world or session (T4).
    UserData,
    /// The gateway is shutting down or draining.
    Shutdown,
    /// The authority Cell's movement ladder kicked the session (ADR-0003 §D8: 10 failures per 60 s).
    Validation,
    /// `auth` evicted the session (bus `Evict`: a management kick, the account's session cap, an expiry).
    Evicted,
    /// `auth` evicted the session because its client resumed it through `/resume` (T5).
    Resumed,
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
            CloseReason::UserData => 12,
            CloseReason::Shutdown => 13,
            CloseReason::Validation => 14,
            CloseReason::Evicted => 15,
            CloseReason::Resumed => 16,
        }
    }

    /// The `vn-proto` Kick reason the client sees.
    pub fn kick_reason(self) -> vn_proto::control::KickReason {
        use vn_proto::control::KickReason;
        match self {
            CloseReason::CapExceeded | CloseReason::Backlog => KickReason::CapExceeded,
            CloseReason::Timeout | CloseReason::Protocol | CloseReason::UserData => {
                KickReason::ProtocolViolation
            }
            CloseReason::BindRefused
            | CloseReason::BindInvalid
            | CloseReason::Full
            | CloseReason::Duplicate => KickReason::SessionRefused,
            CloseReason::Quarantine | CloseReason::Panic => KickReason::Quarantined,
            CloseReason::ClientGone | CloseReason::Validation | CloseReason::Evicted => {
                KickReason::Kicked
            }
            // The session continues elsewhere: this connection is refused, the client does not retry it.
            CloseReason::Resumed => KickReason::SessionRefused,
            CloseReason::Shutdown => KickReason::Shutdown,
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
    /// Connection (the `vn-net` client handle).
    pub conn: ClientId,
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
    /// `OwnershipGrant`s sent to this client and not revoked: entity → ownership epoch (in-view entities only,
    /// so bounded by K). OWNER records must echo the granted epoch.
    pub(crate) granted: HashMap<EntityId, OwnershipEpoch>,
    /// Protocol minor the client's Hello named (Welcome negotiates down from it, §D8).
    pub(crate) proto_minor: u16,
    /// The adapter class's K from `auth` (L2); the client's BUDGET hint may only lower it.
    pub(crate) class_k: usize,
    /// Snapshot deltas against acked baselines.
    pub(crate) snap: SnapshotEncoder,
    /// Latest client TIMESYNC clock (echoed back in ours) and its interpolation delay (ms, clamped 66-200).
    pub(crate) client_time_us: u32,
    pub(crate) interp_delay_ms: u16,
    pub(crate) next_timesync: Instant,
    /// The last tick this client saw a snapshot of.
    pub(crate) last_snapshot_tick: Option<Tick>,
}

impl Session {
    /// Interpolation delay the client reported (ms, clamped to 66-200, V8).
    pub fn interp_delay(&self) -> Duration {
        Duration::from_millis(u64::from(self.interp_delay_ms))
    }

    /// Snapshot baselines acknowledged so far (diagnostics, tests).
    pub fn acked_snapshots(&self) -> u64 {
        self.snap.acked()
    }
}
