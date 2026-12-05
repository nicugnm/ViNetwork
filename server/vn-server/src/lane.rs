// SPDX-License-Identifier: MIT OR Apache-2.0
//! Auth lanes: the gateway ↔ `auth` and `front` ↔ `auth` traffic the bus catalogue does not carry yet
//! (`[INVENTED]` interim, NEEDS network-architect for catalogue types).
//!
//! | Direction | Message | Meaning |
//! |---|---|---|
//! | gateway → auth | [`LaneMsg::Ended`] | a session's connection closed at this gateway (`vn_gateway::Effect::SessionClosed`) |
//! | gateway → auth | [`LaneMsg::Live`] | every session the gateway holds now (liveness and reconciliation, in parts) |
//! | auth → gateway | [`LaneMsg::TokenKeys`] | the `/join` connect-token keys the gateway accepts (T3) |
//! | front → auth | [`LaneMsg::Call`] | a parsed `/join`, `/join/poll`, `/resume` or nonce request (`vn_front::AuthUpstream`) |
//! | auth → front | [`LaneMsg::Reply`] | its answer |
//! | auth ↔ services | [`LaneMsg::Hook`] / [`LaneMsg::HookReply`] | owner login hooks J3/J4 (`crate::hook_lane`) |
//! | services ↔ store | [`LaneMsg::IdemClaim`] / [`LaneMsg::IdemAnswer`] | durable idempotency keys, P3 (`crate::idem_lane`) |
//!
//! **Transport.** In the production layout a lane is a `SOCK_SEQPACKET` pair the supervisor creates and passes to
//! exactly the two children (`crate::control::Msg::Lane`, `SCM_RIGHTS`), like a bus link but without mTLS: the
//! inherited descriptor is the authentication, and both ends are on one host (a cluster of one; a distributed world
//! needs the catalogue types). In the one-process layout a lane is a pair of bounded in-memory channels.
//!
//! **Bounds** (the peer is not trusted: `front` and the edge are edge domain, TMR-6): messages are JSON of at most
//! [`MAX_LANE_MESSAGE`] bytes with unknown fields refused; each direction queues at most [`LANE_QUEUE`] messages;
//! sends never block (a full lane drops and counts); a peer that sends [`MAX_MALFORMED`] unreadable messages is cut
//! off. Every byte field is length-checked again when it is converted into the role's own types.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// Largest lane message (bytes of JSON) `[INVENTED]`.
pub const MAX_LANE_MESSAGE: usize = 128 * 1024;
/// Messages queued per direction `[INVENTED]`.
pub const LANE_QUEUE: usize = 1024;
/// Most sessions in one [`LaneMsg::Live`] part `[INVENTED]` (≈ 20 bytes of JSON each).
pub const MAX_LIVE_PART: usize = 4096;
/// Most parts of one live report (10,000 sessions per gateway need 3) `[INVENTED]`.
pub const MAX_LIVE_PARTS: u16 = 16;
/// Unreadable messages before the reader stops reading a lane `[INVENTED]`.
pub const MAX_MALFORMED: u64 = 16;
/// Most connect-token keys in a [`LaneMsg::TokenKeys`] (current, prepared, previous).
pub const MAX_TOKEN_KEYS: usize = 4;
/// Largest identity proof (`vn_auth` `MAX_PROOF` is 8 KiB).
const MAX_PROOF: usize = 16 * 1024;
/// Largest connect token, resume ticket or byte field of an answer.
const MAX_BLOB: usize = 4096;
/// Largest string field.
const MAX_TEXT: usize = 1024;

/// One lane message (see the module table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "t")]
pub enum LaneMsg {
    /// gateway → auth: the connection of `session` closed here.
    Ended {
        /// The session.
        session: u64,
    },
    /// gateway → auth: part of the gateway's live-session report `seq` (`last` closes it).
    Live {
        /// Report number (increases).
        seq: u64,
        /// Part index within the report.
        part: u16,
        /// The last part.
        last: bool,
        /// Sessions (≤ [`MAX_LIVE_PART`]).
        sessions: Vec<u64>,
    },
    /// auth → gateway: connect-token keys of `/join` tokens (≤ [`MAX_TOKEN_KEYS`]; empty without a front).
    TokenKeys {
        /// 32-byte keys.
        keys: Vec<[u8; 32]>,
    },
    /// front → auth: a request.
    Call {
        /// Request id (echoed).
        id: u64,
        /// The request.
        call: FrontCall,
    },
    /// auth → front: an answer.
    Reply {
        /// The request id.
        id: u64,
        /// The answer.
        reply: FrontAnswer,
    },
    /// auth → services: an owner login hook call (J3 / J4; `crate::hook_lane`).
    Hook {
        /// Request id (echoed).
        id: u64,
        /// The call.
        call: crate::hook_lane::HookCall,
    },
    /// services → auth: a deferral update (not final) or the answer of hook call `id`.
    HookReply {
        /// The request id.
        id: u64,
        /// The reply.
        reply: crate::hook_lane::HookReply,
    },
    /// services → store: claim an owner idempotency key as the last check before a call's turn (P3 revision 4.4,
    /// `crate::idem_lane`). Scope (calling resource, target service, key); the calling resource's quota and horizon.
    IdemClaim {
        /// Request id (echoed).
        id: u64,
        /// The calling resource (bound to the sender by the bus, TD5).
        resource: String,
        /// The target service (`<resource>/<service>`).
        scope: String,
        /// The owner key (≤ 64 B).
        key: Vec<u8>,
        /// The calling resource's quota of live keys.
        quota: u64,
        /// The calling resource's horizon (ms).
        horizon_ms: u64,
    },
    /// services → store: release the claim of a call answered "not run" before its turn started (no answer).
    IdemRelease {
        /// The calling resource.
        resource: String,
        /// The target service.
        scope: String,
        /// The owner key.
        key: Vec<u8>,
    },
    /// store → services: the claim's outcome.
    IdemAnswer {
        /// The request id.
        id: u64,
        /// Fresh, seen, full or failed.
        outcome: crate::idem_lane::IdemOutcome,
    },
}

/// A `front` request, as `vn_front` parsed it (re-checked at `auth`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "k")]
pub enum FrontCall {
    /// The signed receipt key set (`GET /v1/receipt-keys`, P6).
    ReceiptKeys,
    /// A fresh nonce (`resume`: for `/resume`).
    Nonce {
        /// Client address.
        peer: IpAddr,
        /// A resume nonce.
        resume: bool,
    },
    /// `/join`.
    Join {
        /// Client address.
        peer: IpAddr,
        /// Provider id.
        provider: String,
        /// Proof.
        proof: Vec<u8>,
        /// Nonce (32 bytes).
        nonce: Vec<u8>,
        /// Resume key (32 bytes).
        resume_key: Vec<u8>,
        /// Client build.
        build: String,
        /// How long auth may wait before answering pending (ms).
        wait_ms: u64,
    },
    /// `/join/poll`.
    Poll {
        /// Client address.
        peer: IpAddr,
        /// Join id (16 bytes).
        join_id: Vec<u8>,
        /// Wait (ms).
        wait_ms: u64,
    },
    /// `/resume`.
    Resume {
        /// Client address.
        peer: IpAddr,
        /// Ticket.
        ticket: Vec<u8>,
        /// Next resume key (32 bytes).
        next_key: Vec<u8>,
        /// Nonce (32 bytes).
        nonce: Vec<u8>,
        /// Signature (64 bytes).
        signature: Vec<u8>,
    },
}

/// An admission on the lane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionWire {
    /// SessionId.
    pub session: u64,
    /// PlayerId.
    pub player: u64,
    /// Connect token.
    pub connect_token: Vec<u8>,
    /// Resume ticket.
    pub resume_ticket: Vec<u8>,
    /// Ticket id (16 bytes).
    pub ticket_id: Vec<u8>,
    /// Ticket expiry (Unix ms).
    pub ticket_expires_ms: u64,
}

/// A refusal on the lane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalWire {
    /// Wire reason.
    pub reason: String,
    /// Message.
    pub message: Option<String>,
    /// Retry hint (ms).
    pub retry_after_ms: Option<u64>,
}

/// `auth`'s answer on the lane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "k")]
pub enum FrontAnswer {
    /// The signed receipt key set (`vn_receipt::KeySet::sign` bytes, ≤ 64 KiB + 128).
    ReceiptKeys {
        /// The encoded, signed `ReceiptKeySet`.
        signed: Vec<u8>,
    },
    /// A nonce.
    Nonce {
        /// 32 bytes.
        value: Vec<u8>,
        /// Lifetime (ms).
        expires_ms: u64,
    },
    /// Admitted (join, poll).
    Admitted {
        /// The admission.
        admission: AdmissionWire,
    },
    /// Pending (join, poll).
    Pending {
        /// Join id (16 bytes).
        join_id: Vec<u8>,
        /// 0 checking, 1 deferred, 2 wait-listed.
        progress: u8,
        /// Deferral message.
        message: Option<String>,
        /// Wait-list position.
        position: u32,
    },
    /// Denied (join, poll).
    Denied {
        /// The refusal.
        refusal: RefusalWire,
    },
    /// Unknown join id.
    UnknownJoin,
    /// Resumed.
    Resumed {
        /// The admission.
        admission: AdmissionWire,
    },
    /// Resume refused.
    ResumeDenied {
        /// The refusal.
        refusal: RefusalWire,
    },
    /// `auth` could not answer.
    Unavailable {
        /// Why.
        why: String,
    },
}

/// A lane failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaneError {
    /// The peer's queue is full (the message was dropped).
    #[error("lane full")]
    Full,
    /// The lane is closed.
    #[error("lane closed")]
    Closed,
    /// The message is too large or does not encode.
    #[error("lane message too large")]
    TooLarge,
}

/// Lane counters (relaxed).
#[derive(Debug, Default)]
pub struct LaneStats {
    /// Messages sent.
    pub sent: AtomicU64,
    /// Messages dropped on a full or closed lane.
    pub dropped: AtomicU64,
    /// Messages received.
    pub received: AtomicU64,
    /// Unreadable messages received.
    pub malformed: AtomicU64,
}

#[derive(Debug, Clone)]
enum Tx {
    Mem(mpsc::Sender<LaneMsg>),
    #[cfg(unix)]
    Uds(Arc<std::os::fd::OwnedFd>),
}

/// The sending half of a lane (clonable, never blocks).
#[derive(Debug, Clone)]
pub struct LaneTx {
    tx: Tx,
    stats: Arc<LaneStats>,
}

impl LaneTx {
    /// Sends `m` without waiting.
    pub fn send(&self, m: &LaneMsg) -> Result<(), LaneError> {
        let r = match &self.tx {
            Tx::Mem(tx) => tx.try_send(m.clone()).map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => LaneError::Full,
                mpsc::error::TrySendError::Closed(_) => LaneError::Closed,
            }),
            #[cfg(unix)]
            Tx::Uds(fd) => uds_send(fd, m),
        };
        match &r {
            Ok(()) => self.stats.sent.fetch_add(1, Ordering::Relaxed),
            Err(_) => self.stats.dropped.fetch_add(1, Ordering::Relaxed),
        };
        r
    }

    /// True if the peer end is gone (in-memory lanes only; a socket lane reports it at the next send).
    pub fn is_closed(&self) -> bool {
        match &self.tx {
            Tx::Mem(tx) => tx.is_closed(),
            #[cfg(unix)]
            Tx::Uds(_) => false,
        }
    }
}

/// One end of a lane.
#[derive(Debug)]
pub struct Lane {
    /// Sending half.
    pub tx: LaneTx,
    /// Received messages (bounded); `None` from `recv` when the peer closed.
    pub rx: mpsc::Receiver<LaneMsg>,
    /// Counters of this end.
    pub stats: Arc<LaneStats>,
}

/// Two connected in-memory lane ends (the one-process layout and tests).
pub fn mem_pair() -> (Lane, Lane) {
    let (a_tx, b_rx) = mpsc::channel(LANE_QUEUE);
    let (b_tx, a_rx) = mpsc::channel(LANE_QUEUE);
    let (sa, sb) = (
        Arc::new(LaneStats::default()),
        Arc::new(LaneStats::default()),
    );
    (
        Lane {
            tx: LaneTx {
                tx: Tx::Mem(a_tx),
                stats: sa.clone(),
            },
            rx: a_rx,
            stats: sa,
        },
        Lane {
            tx: LaneTx {
                tx: Tx::Mem(b_tx),
                stats: sb.clone(),
            },
            rx: b_rx,
            stats: sb,
        },
    )
}

/// Encodes `m` (bounded).
pub fn encode(m: &LaneMsg) -> Result<Vec<u8>, LaneError> {
    let v = serde_json::to_vec(m).map_err(|_| LaneError::TooLarge)?;
    if v.len() > MAX_LANE_MESSAGE {
        return Err(LaneError::TooLarge);
    }
    Ok(v)
}

/// Decodes one message (total: anything else is an error, never a panic).
pub fn decode(b: &[u8]) -> Option<LaneMsg> {
    if b.len() > MAX_LANE_MESSAGE {
        return None;
    }
    serde_json::from_slice(b).ok()
}

#[cfg(unix)]
fn uds_send(fd: &std::os::fd::OwnedFd, m: &LaneMsg) -> Result<(), LaneError> {
    use rustix::net::SendFlags;
    #[cfg(target_os = "linux")]
    let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
    #[cfg(not(target_os = "linux"))]
    let flags = SendFlags::DONTWAIT;
    let bytes = encode(m)?;
    match rustix::net::send(fd, &bytes, flags) {
        Ok(n) if n == bytes.len() => Ok(()),
        Ok(_) => Err(LaneError::TooLarge),
        Err(rustix::io::Errno::AGAIN) => Err(LaneError::Full),
        Err(_) => Err(LaneError::Closed),
    }
}

/// A lane over an inherited `SOCK_SEQPACKET` descriptor: a reader thread decodes into the bounded queue (it waits
/// while the queue is full, so the peer's non-blocking sends fail and count instead of growing memory).
#[cfg(unix)]
pub fn from_fd(fd: std::os::fd::OwnedFd, name: &str) -> std::io::Result<Lane> {
    use std::os::fd::AsFd;
    let fd = Arc::new(fd);
    let (tx, rx) = mpsc::channel(LANE_QUEUE);
    let stats = Arc::new(LaneStats::default());
    let (rfd, rstats, label) = (fd.clone(), stats.clone(), name.to_owned());
    std::thread::Builder::new()
        .name(format!("lane-{name}"))
        .spawn(move || {
            let mut buf = vec![0u8; MAX_LANE_MESSAGE + 1];
            loop {
                let n = match rustix::net::recv(
                    rfd.as_fd(),
                    &mut buf[..],
                    rustix::net::RecvFlags::empty(),
                ) {
                    Ok((0, _)) => break,
                    Ok((n, _)) => n,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => break,
                };
                let msg = if n > MAX_LANE_MESSAGE {
                    None
                } else {
                    buf.get(..n).and_then(decode)
                };
                match msg {
                    Some(m) => {
                        rstats.received.fetch_add(1, Ordering::Relaxed);
                        if tx.blocking_send(m).is_err() {
                            break;
                        }
                    }
                    None => {
                        let bad = rstats.malformed.fetch_add(1, Ordering::Relaxed) + 1;
                        tracing::warn!(target: "security", r#type = "lane.malformed", action = "drop", lane = %label, count = bad, "unreadable lane message dropped");
                        if bad >= MAX_MALFORMED {
                            tracing::warn!(target: "security", r#type = "lane.malformed", action = "close", lane = %label, "lane closed after repeated unreadable messages");
                            break;
                        }
                    }
                }
            }
            tracing::debug!(lane = %label, "lane reader ended");
        })?;
    Ok(Lane {
        tx: LaneTx {
            tx: Tx::Uds(fd),
            stats: stats.clone(),
        },
        rx,
        stats,
    })
}

// ---- conversions between the lane and vn-front's seam ------------------------------------------------------------

fn arr<const N: usize>(v: &[u8]) -> Option<[u8; N]> {
    <[u8; N]>::try_from(v).ok()
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn short(s: &str, max: usize) -> bool {
    s.len() <= max
}

/// `s` without control characters, cut to [`MAX_TEXT`] bytes (a peer's free text before it reaches a log or a
/// client).
pub fn short_text(s: &str) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).collect();
    if out.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

impl AdmissionWire {
    fn from_front(a: &vn_front::Admission) -> Self {
        Self {
            session: a.session,
            player: a.player,
            connect_token: a.connect_token.clone(),
            resume_ticket: a.resume_ticket.clone(),
            ticket_id: a.ticket_id.to_vec(),
            ticket_expires_ms: a.ticket_expires_ms,
        }
    }
    fn to_front(&self) -> Option<vn_front::Admission> {
        (self.connect_token.len() <= MAX_BLOB && self.resume_ticket.len() <= MAX_BLOB)
            .then_some(())?;
        Some(vn_front::Admission {
            session: self.session,
            player: self.player,
            connect_token: self.connect_token.clone(),
            resume_ticket: self.resume_ticket.clone(),
            ticket_id: arr(&self.ticket_id)?,
            ticket_expires_ms: self.ticket_expires_ms,
        })
    }
}

impl RefusalWire {
    fn from_front(r: &vn_front::Refusal) -> Self {
        Self {
            reason: r.reason.clone(),
            message: r.message.clone(),
            retry_after_ms: r.retry_after.map(ms),
        }
    }
    fn to_front(&self) -> Option<vn_front::Refusal> {
        (short(&self.reason, 64) && self.message.as_deref().is_none_or(|m| short(m, MAX_TEXT)))
            .then_some(())?;
        Some(vn_front::Refusal {
            reason: self.reason.clone(),
            message: self.message.clone(),
            retry_after: self.retry_after_ms.map(Duration::from_millis),
        })
    }
}

impl FrontAnswer {
    /// The lane form of a join answer.
    pub fn from_join(r: &vn_front::JoinReply) -> Self {
        match r {
            vn_front::JoinReply::Admitted(a) => FrontAnswer::Admitted {
                admission: AdmissionWire::from_front(a),
            },
            vn_front::JoinReply::Pending { join_id, progress } => {
                let (progress, message, position) = match progress {
                    vn_front::Progress::Checking => (0, None, 0),
                    vn_front::Progress::Deferred(m) => (1, Some(m.clone()), 0),
                    vn_front::Progress::Waitlisted { position } => (2, None, *position),
                };
                FrontAnswer::Pending {
                    join_id: join_id.to_vec(),
                    progress,
                    message,
                    position,
                }
            }
            vn_front::JoinReply::Denied(d) => FrontAnswer::Denied {
                refusal: RefusalWire::from_front(d),
            },
            vn_front::JoinReply::UnknownJoin => FrontAnswer::UnknownJoin,
        }
    }

    /// The lane form of a resume answer.
    pub fn from_resume(r: &vn_front::ResumeReply) -> Self {
        match r {
            vn_front::ResumeReply::Resumed(a) => FrontAnswer::Resumed {
                admission: AdmissionWire::from_front(a),
            },
            vn_front::ResumeReply::Denied(d) => FrontAnswer::ResumeDenied {
                refusal: RefusalWire::from_front(d),
            },
        }
    }

    /// As a join answer (`None`: not one, or a field out of bounds).
    pub fn to_join(&self) -> Option<vn_front::JoinReply> {
        Some(match self {
            FrontAnswer::Admitted { admission } => {
                vn_front::JoinReply::Admitted(admission.to_front()?)
            }
            FrontAnswer::Pending {
                join_id,
                progress,
                message,
                position,
            } => vn_front::JoinReply::Pending {
                join_id: arr(join_id)?,
                progress: match progress {
                    0 => vn_front::Progress::Checking,
                    1 => {
                        let m = message.clone().unwrap_or_default();
                        short(&m, MAX_TEXT).then_some(())?;
                        vn_front::Progress::Deferred(m)
                    }
                    2 => vn_front::Progress::Waitlisted {
                        position: *position,
                    },
                    _ => return None,
                },
            },
            FrontAnswer::Denied { refusal } => vn_front::JoinReply::Denied(refusal.to_front()?),
            FrontAnswer::UnknownJoin => vn_front::JoinReply::UnknownJoin,
            _ => return None,
        })
    }

    /// As a resume answer.
    pub fn to_resume(&self) -> Option<vn_front::ResumeReply> {
        Some(match self {
            FrontAnswer::Resumed { admission } => {
                vn_front::ResumeReply::Resumed(admission.to_front()?)
            }
            FrontAnswer::ResumeDenied { refusal } => {
                vn_front::ResumeReply::Denied(refusal.to_front()?)
            }
            _ => return None,
        })
    }
}

/// A checked `/join` from the lane.
#[derive(Debug, Clone)]
pub struct CheckedJoin {
    /// Client address.
    pub peer: IpAddr,
    /// The request as `vn_front` would have handed it over.
    pub join: vn_front::ForwardedJoin,
    /// Wait.
    pub wait: Duration,
}

/// A checked `/resume` from the lane.
#[derive(Debug, Clone)]
pub struct CheckedResume {
    /// Client address.
    pub peer: IpAddr,
    /// The request.
    pub resume: vn_front::ForwardedResume,
}

/// Longest wait a front may ask `auth` for (vn-front's longest is the 20 s poll) `[INVENTED]`.
pub const MAX_WAIT: Duration = Duration::from_secs(25);

impl FrontCall {
    /// The lane form of a join.
    pub fn join(peer: IpAddr, j: &vn_front::ForwardedJoin, wait: Duration) -> Self {
        FrontCall::Join {
            peer,
            provider: j.provider.clone(),
            proof: j.proof.clone(),
            nonce: j.nonce.to_vec(),
            resume_key: j.resume_key.to_vec(),
            build: j.build.clone(),
            wait_ms: ms(wait),
        }
    }

    /// The lane form of a resume.
    pub fn resume(peer: IpAddr, r: &vn_front::ForwardedResume) -> Self {
        FrontCall::Resume {
            peer,
            ticket: r.ticket.clone(),
            next_key: r.next_key.to_vec(),
            nonce: r.nonce.to_vec(),
            signature: r.signature.to_vec(),
        }
    }

    /// A join, checked (`None`: a field out of bounds; `auth` checks the content again).
    pub fn checked_join(&self) -> Option<CheckedJoin> {
        let FrontCall::Join {
            peer,
            provider,
            proof,
            nonce,
            resume_key,
            build,
            wait_ms,
        } = self
        else {
            return None;
        };
        (short(provider, 64) && proof.len() <= MAX_PROOF && short(build, 64)).then_some(())?;
        Some(CheckedJoin {
            peer: *peer,
            join: vn_front::ForwardedJoin {
                provider: provider.clone(),
                proof: proof.clone(),
                nonce: arr(nonce)?,
                resume_key: arr(resume_key)?,
                build: build.clone(),
            },
            wait: Duration::from_millis(*wait_ms).min(MAX_WAIT),
        })
    }

    /// A resume, checked.
    pub fn checked_resume(&self) -> Option<CheckedResume> {
        let FrontCall::Resume {
            peer,
            ticket,
            next_key,
            nonce,
            signature,
        } = self
        else {
            return None;
        };
        (ticket.len() <= MAX_BLOB).then_some(())?;
        Some(CheckedResume {
            peer: *peer,
            resume: vn_front::ForwardedResume {
                ticket: ticket.clone(),
                next_key: arr(next_key)?,
                nonce: arr(nonce)?,
                signature: arr(signature)?,
            },
        })
    }
}

/// Assembles a gateway's live-session report from its parts (bounded; a new `seq` restarts it).
#[derive(Debug, Default)]
pub struct LiveAssembler {
    seq: Option<u64>,
    next_part: u16,
    sessions: Vec<u64>,
}

impl LiveAssembler {
    /// Adds one part; returns the whole report when `last` closes it. Out-of-order or oversized reports are dropped.
    pub fn add(&mut self, seq: u64, part: u16, last: bool, sessions: Vec<u64>) -> Option<Vec<u64>> {
        if sessions.len() > MAX_LIVE_PART || part >= MAX_LIVE_PARTS {
            *self = Self::default();
            return None;
        }
        if part == 0 {
            self.seq = Some(seq);
            self.next_part = 0;
            self.sessions.clear();
        }
        if self.seq != Some(seq) || self.next_part != part {
            *self = Self::default();
            return None;
        }
        self.sessions.extend(sessions);
        self.next_part = part.saturating_add(1);
        if last {
            self.seq = None;
            self.next_part = 0;
            return Some(std::mem::take(&mut self.sessions));
        }
        None
    }
}

/// Splits a live report into lane parts.
pub fn live_parts(seq: u64, sessions: &[u64]) -> Vec<LaneMsg> {
    let max = MAX_LIVE_PART * usize::from(MAX_LIVE_PARTS);
    let sessions = sessions.get(..sessions.len().min(max)).unwrap_or_default();
    if sessions.is_empty() {
        return vec![LaneMsg::Live {
            seq,
            part: 0,
            last: true,
            sessions: Vec::new(),
        }];
    }
    let chunks: Vec<&[u64]> = sessions.chunks(MAX_LIVE_PART).collect();
    let n = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| LaneMsg::Live {
            seq,
            part: u16::try_from(i).unwrap_or(u16::MAX),
            last: i + 1 == n,
            sessions: c.to_vec(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_and_unknown_or_oversized_input_is_refused() {
        let msgs = vec![
            LaneMsg::Ended { session: 7 },
            LaneMsg::Live {
                seq: 3,
                part: 0,
                last: true,
                sessions: vec![1, 2, 3],
            },
            LaneMsg::TokenKeys {
                keys: vec![[7u8; 32]],
            },
            LaneMsg::Call {
                id: 9,
                call: FrontCall::Nonce {
                    peer: "127.0.0.1".parse().unwrap(),
                    resume: true,
                },
            },
            LaneMsg::Reply {
                id: 9,
                reply: FrontAnswer::Unavailable { why: "x".into() },
            },
        ];
        for m in msgs {
            assert_eq!(decode(&encode(&m).unwrap()), Some(m));
        }
        assert_eq!(decode(br#"{"t":"ended","session":1,"extra":2}"#), None);
        assert_eq!(decode(br#"{"t":"nope"}"#), None);
        assert_eq!(decode(&[0xFF; 10]), None);
        assert_eq!(decode(&vec![b' '; MAX_LANE_MESSAGE + 1]), None);
        let huge = LaneMsg::Live {
            seq: 1,
            part: 0,
            last: true,
            sessions: vec![u64::MAX; 20_000],
        };
        assert_eq!(encode(&huge), Err(LaneError::TooLarge));
    }

    #[test]
    fn live_reports_are_split_and_reassembled_in_order_only() {
        let all: Vec<u64> = (1..=10_000).collect();
        let parts = live_parts(5, &all);
        assert_eq!(parts.len(), 3);
        for p in &parts {
            assert!(encode(p).is_ok(), "every part fits a lane message");
        }
        let mut a = LiveAssembler::default();
        let mut out = None;
        for p in parts.clone() {
            let LaneMsg::Live {
                seq,
                part,
                last,
                sessions,
            } = p
            else {
                unreachable!()
            };
            out = a.add(seq, part, last, sessions);
        }
        assert_eq!(out, Some(all));
        // A missing part drops the report.
        let mut a = LiveAssembler::default();
        let LaneMsg::Live { sessions, .. } = parts[0].clone() else {
            unreachable!()
        };
        assert_eq!(a.add(6, 0, false, sessions), None);
        assert_eq!(a.add(6, 2, true, vec![1]), None);
        assert_eq!(a.add(6, 1, true, vec![1]), None, "reset after a gap");
        // An empty report is one part.
        assert_eq!(
            live_parts(1, &[]),
            vec![LaneMsg::Live {
                seq: 1,
                part: 0,
                last: true,
                sessions: vec![]
            }]
        );
    }

    #[test]
    fn front_calls_and_answers_are_length_checked() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let j = vn_front::ForwardedJoin {
            provider: "device-key".into(),
            proof: vec![1; 64],
            nonce: [2; 32],
            resume_key: [3; 32],
            build: "1".into(),
        };
        let c = FrontCall::join(peer, &j, Duration::from_secs(2));
        assert_eq!(c.checked_join().unwrap().join, j);
        let FrontCall::Join {
            peer,
            provider,
            proof,
            resume_key,
            build,
            wait_ms,
            ..
        } = c
        else {
            unreachable!()
        };
        let bad = FrontCall::Join {
            peer,
            provider,
            proof,
            nonce: vec![2; 31],
            resume_key,
            build,
            wait_ms,
        };
        assert!(bad.checked_join().is_none(), "a 31-byte nonce is refused");
        let a = vn_front::JoinReply::Admitted(vn_front::Admission {
            session: 1 << 40,
            player: 5,
            connect_token: vec![9; 2048],
            resume_ticket: vec![8; 100],
            ticket_id: [1; 16],
            ticket_expires_ms: 99,
        });
        let w = FrontAnswer::from_join(&a);
        assert!(
            encode(&LaneMsg::Reply {
                id: 1,
                reply: w.clone()
            })
            .is_ok()
        );
        assert_eq!(w.to_join(), Some(a));
        assert_eq!(w.to_resume(), None);
        let p = vn_front::JoinReply::Pending {
            join_id: [4; 16],
            progress: vn_front::Progress::Waitlisted { position: 3 },
        };
        assert_eq!(FrontAnswer::from_join(&p).to_join(), Some(p));
    }

    #[tokio::test]
    async fn in_memory_lanes_are_bounded_and_report_a_closed_peer() {
        let (a, mut b) = mem_pair();
        for i in 0..LANE_QUEUE {
            a.tx.send(&LaneMsg::Ended { session: i as u64 }).unwrap();
        }
        assert_eq!(
            a.tx.send(&LaneMsg::Ended { session: 0 }),
            Err(LaneError::Full)
        );
        assert_eq!(a.stats.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(b.rx.recv().await, Some(LaneMsg::Ended { session: 0 }));
        drop(b);
        assert_eq!(
            a.tx.send(&LaneMsg::Ended { session: 0 }),
            Err(LaneError::Closed)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_lanes_carry_messages_and_cut_off_a_peer_that_sends_garbage() {
        let (x, y) = crate::control::pair().unwrap();
        let a = from_fd(x, "a").unwrap();
        let mut b = from_fd(y, "b").unwrap();
        a.tx.send(&LaneMsg::Ended { session: 42 }).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), b.rx.recv())
            .await
            .unwrap();
        assert_eq!(got, Some(LaneMsg::Ended { session: 42 }));
        // Raw garbage on the socket: dropped and counted; after MAX_MALFORMED the reader stops.
        let Tx::Uds(fd) = &a.tx.tx else {
            unreachable!()
        };
        #[cfg(target_os = "linux")]
        let send_flags = rustix::net::SendFlags::NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let send_flags = rustix::net::SendFlags::empty();
        for _ in 0..MAX_MALFORMED {
            rustix::net::send(fd, b"not json", send_flags).unwrap();
        }
        let end = tokio::time::timeout(Duration::from_secs(5), b.rx.recv())
            .await
            .unwrap();
        assert_eq!(end, None, "the lane closed after repeated garbage");
        assert_eq!(b.stats.malformed.load(Ordering::Relaxed), MAX_MALFORMED);
    }
}
