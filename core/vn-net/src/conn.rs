// SPDX-License-Identifier: MIT OR Apache-2.0
//! The VNP connection: channels, reliability, acks, RTT, send budget (ADR-0002 rev 4 §D5-§D7, contracts §5.11).
//!
//! Sans-IO and transport-agnostic: the endpoint hands it authenticated payloads ([`Connection::on_packet`]) and
//! asks it for the next payload to seal ([`Connection::poll_packet`]), passing the netcode sequence that payload
//! will carry. The VNP packet sequence **is** that netcode sequence.
//!
//! # Channels (§D6)
//!
//! - **Reliable ordered** (CONTROL, EVENTS, BULK, CHAT/UI) and **reliable unordered** (STATE, CLAIMS): each
//!   message (or each fragment of a large one) is a reliable unit with a per-channel `msg_seq`; packet acks map
//!   back to units; units are retransmitted after `RTO = srtt + 4·rttvar` (50 ms - 1 s), ×1.5 backoff to 2 s.
//! - **Unreliable sequenced** (`UNREL_SEQ`; OWNER/INPUT): latest wins, stale ones dropped.
//! - **Snapshot** and the other structured chunks (SNAPSHOT, PROXY, OWNER, INPUT, TIMESYNC, BUDGET) are sent
//!   unreliably, never fragmented, and optionally tracked: the caller gets [`ConnEvent::Delivered`] or
//!   [`ConnEvent::Lost`] for a [`SendToken`] (delta baselines, ADR-0003).
//!
//! # Bounds (never trust the peer)
//!
//! - Receive windows: units more than the reorder window (64 server-side) ahead are a protocol violation; the
//!   bytes buffered for reordering plus reassembly never exceed `max_in_flight_bytes` (64 KB server-side).
//! - Reassembly is charged on bytes received and against a shared budget (the gateway-wide 64 MB cap); a
//!   refused charge *sheds* the fragment and the packet is not acknowledged, so the sender retransmits.
//! - The sender respects the peer's limits (window, in-flight bytes, concurrent reassemblies), so an honest
//!   peer never trips them; tripping them is hostile and disconnects.
//! - Overload shows as fewer unreliable chunks (dropped at the end of a flush, reported as `Lost`), never as
//!   unbounded queueing.
//!
//! # Scheduling
//!
//! Packets are filled in the §D6 order (CONTROL → CLAIMS/TIMESYNC → STATE → SNAPSHOT → EVENTS → CHAT → BULK)
//! within the per-client byte budget (§D7). The per-channel *shares* of the §D6 Budget column (STATE ≤ 20 %,
//! SNAPSHOT ≥ 55 %, …) are applied by the gateway's frame builder before it hands data to `vn-net`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use vn_proto::ProtoError;
use vn_proto::ack::{AckTracker, SequenceBuffer, acked_sequences, seq16_newer, widen_seq16};
use vn_proto::channel::{CHANNEL_COUNT, ChannelId, Delivery, Direction, InboundLimits};
use vn_proto::fragment::{
    self, FRAGMENT_SIZE, FragmentHeader, Reassembled, Reassembler, ReassemblyBudget,
    ReassemblyError, ReassemblyLimits,
};
use vn_proto::netcode::{MAC_BYTES, MAX_PAYLOAD_BYTES};
use vn_proto::vnp::{
    self, Chunk, PacketWriter, PathChunk, ReliableChunk, UnreliableSeqChunk, VnpFlags, VnpHeader,
    chunk_type,
};

use crate::limit::{BucketConfig, TokenBucket};

/// Netcode framing around a payload: prefix, up to 8 sequence bytes, tag.
pub const PACKET_OVERHEAD: usize = 1 + 8 + MAC_BYTES;
/// Sent-packet history (packets whose acks we can still map).
pub const SENT_HISTORY: usize = 1024;
/// Maximum queued unreliable chunks per connection [INVENTED].
pub const MAX_PENDING_CHUNKS: usize = 256;

/// Opaque handle for a tracked unreliable send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SendToken(pub u64);

/// Adaptive send budget (§D7: start at the cap; per second, loss > 5% or srtt > 1.5·min_rtt + 20 ms → ×0.75,
/// floor 8 KB/s; 5 s clean → ×1.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetConfig {
    /// Starting and maximum rate (bytes/s).
    pub cap_bytes_per_sec: u64,
    /// Minimum rate (bytes/s).
    pub floor_bytes_per_sec: u64,
    /// Whether the rate adapts to loss and delay.
    pub adaptive: bool,
}

/// Connection configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionConfig {
    /// The direction this side sends in.
    pub direction: Direction,
    /// Limits applied to what the peer sends us.
    pub inbound: InboundLimits,
    /// The peer's limits, respected when sending.
    pub peer_inbound: InboundLimits,
    /// Bytes of reliable data that may wait for sending (all channels).
    pub max_send_queue_bytes: usize,
    /// Undelivered events before the connection is considered overloaded.
    pub max_events: usize,
    /// Send budget.
    pub budget: BudgetConfig,
    /// Peer `ack_delay` values above this are ignored for RTT (V8: the client's frame interval).
    pub max_ack_delay: Duration,
    /// Send an ack-only packet when acks are owed and nothing else is sent for this long.
    pub ack_interval: Duration,
}

impl ConnectionConfig {
    /// The gateway side: sends S→C at ≤ 32 KB/s, accepts client input under §5.11.
    pub const fn server() -> Self {
        Self {
            direction: Direction::ServerToClient,
            inbound: InboundLimits::SERVER,
            peer_inbound: InboundLimits::CLIENT,
            max_send_queue_bytes: 1024 * 1024,
            max_events: 1024,
            budget: BudgetConfig {
                cap_bytes_per_sec: 32 * 1024,
                floor_bytes_per_sec: 8 * 1024,
                adaptive: true,
            },
            max_ack_delay: Duration::from_millis(50),
            ack_interval: Duration::from_millis(0),
        }
    }

    /// The client side: sends C→S at a fixed 15 KB/s, under the gateway's 16 KB/s cap (§5.11). Not adaptive:
    /// §D7 adapts the server's per-client downstream budget, and a client that slowed to 8 KB/s could no longer
    /// deliver a 16 KB message inside the gateway's 2 s reassembly timeout.
    pub const fn client() -> Self {
        Self {
            direction: Direction::ClientToServer,
            inbound: InboundLimits::CLIENT,
            peer_inbound: InboundLimits::SERVER,
            max_send_queue_bytes: 128 * 1024,
            max_events: 4096,
            budget: BudgetConfig {
                cap_bytes_per_sec: 15 * 1024,
                floor_bytes_per_sec: 15 * 1024,
                adaptive: false,
            },
            max_ack_delay: Duration::from_micros(63_750),
            ack_interval: Duration::from_millis(0),
        }
    }
}

/// Something the application (or the endpoint) must handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnEvent {
    /// A reliable or unreliable-sequenced message.
    Message {
        /// Channel.
        channel: ChannelId,
        /// Bytes.
        data: Vec<u8>,
    },
    /// A structured unreliable chunk (SNAPSHOT, PROXY, OWNER, INPUT, TIMESYNC, BUDGET): type and validated body.
    Chunk {
        /// Chunk type ([`vn_proto::vnp::chunk_type`]).
        chunk_type: u8,
        /// Body (already validated by `vn-proto`).
        body: Vec<u8>,
    },
    /// A PATH chunk (handled by the endpoint, never by the application).
    Path(PathChunk),
    /// A tracked unreliable send was acknowledged.
    Delivered(SendToken),
    /// A tracked unreliable send was not sent or not acknowledged.
    Lost(SendToken),
}

/// The peer violated the protocol; the endpoint disconnects it (with a security event server-side).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConnError {
    /// Malformed or forbidden chunk.
    #[error(transparent)]
    Protocol(#[from] ProtoError),
    /// Malformed or oversized fragments.
    #[error(transparent)]
    Reassembly(ReassemblyError),
    /// A reliable unit outside the receive window.
    #[error("reliable unit outside the receive window on {0:?}")]
    Window(ChannelId),
    /// Reorder + reassembly buffers would exceed the in-flight cap.
    #[error("inbound reliable data exceeds {max} bytes in flight")]
    InFlight {
        /// The cap.
        max: usize,
    },
    /// A reassembly did not complete within its timeout (the reliable stream cannot recover).
    #[error("reassembly timed out on {0:?}")]
    ReassemblyTimeout(ChannelId),
    /// More undelivered events than allowed.
    #[error("event queue overflow")]
    Overloaded,
}

/// A send was refused (local error, the connection stays up).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SendError {
    /// The channel does not carry this kind of data in our direction.
    #[error("channel {0:?} does not accept this send in this direction")]
    ChannelNotAllowed(ChannelId),
    /// The message exceeds the channel limit.
    #[error("message of {len} bytes exceeds {max}")]
    TooLarge {
        /// Length.
        len: usize,
        /// Limit.
        max: usize,
    },
    /// The send queue is full.
    #[error("send queue full")]
    QueueFull,
    /// The chunk is malformed or not allowed in this direction.
    #[error(transparent)]
    Protocol(#[from] ProtoError),
    /// No such connection or it is not connected.
    #[error("not connected")]
    NotConnected,
}

// ---------------------------------------------------------------------------------------------------------------
// RTT and budget
// ---------------------------------------------------------------------------------------------------------------

const RTO_MIN_US: u64 = 50_000;
const RTO_MAX_US: u64 = 1_000_000;
const RTO_BACKOFF_MAX_US: u64 = 2_000_000;
const RTO_INITIAL_US: u64 = 250_000;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default)]
struct Rtt {
    srtt_us: Option<u64>,
    rttvar_us: u64,
    min_rtt: Option<(u64, Instant)>,
}

impl Rtt {
    fn sample(&mut self, now: Instant, r: u64) {
        match self.srtt_us {
            None => {
                self.srtt_us = Some(r);
                self.rttvar_us = r / 2;
            }
            Some(s) => {
                let diff = s.abs_diff(r);
                self.rttvar_us = (self.rttvar_us.saturating_mul(3).saturating_add(diff)) / 4;
                self.srtt_us = Some((s.saturating_mul(7).saturating_add(r)) / 8);
            }
        }
        let replace = match self.min_rtt {
            None => true,
            Some((m, at)) => r <= m || now.saturating_duration_since(at) > MIN_RTT_WINDOW,
        };
        if replace {
            self.min_rtt = Some((r, now));
        }
    }

    fn rto_us(&self) -> u64 {
        match self.srtt_us {
            None => RTO_INITIAL_US,
            Some(s) => s
                .saturating_add(self.rttvar_us.saturating_mul(4))
                .clamp(RTO_MIN_US, RTO_MAX_US),
        }
    }

    fn backoff_us(&self, sends: u32) -> u64 {
        let mut d = self.rto_us();
        for _ in 1..sends.min(8) {
            d = d.saturating_mul(3) / 2;
        }
        d.min(RTO_BACKOFF_MAX_US)
    }
}

#[derive(Debug, Clone)]
struct SendBudget {
    cfg: BudgetConfig,
    rate: u64,
    bucket: TokenBucket,
    window_start: Option<Instant>,
    sent: u64,
    lost: u64,
    clean_since: Option<Instant>,
}

fn bucket_for(rate: u64) -> BucketConfig {
    // 100 ms of burst, at least two full datagrams [INVENTED].
    BucketConfig::new(rate, (rate / 10).max(2 * 1225))
}

impl SendBudget {
    fn new(cfg: BudgetConfig) -> Self {
        Self {
            cfg,
            rate: cfg.cap_bytes_per_sec,
            bucket: TokenBucket::new(bucket_for(cfg.cap_bytes_per_sec)),
            window_start: None,
            sent: 0,
            lost: 0,
            clean_since: None,
        }
    }

    fn reset(&mut self) {
        *self = Self::new(self.cfg);
    }

    fn adapt(&mut self, now: Instant, rtt: &Rtt) {
        let start = *self.window_start.get_or_insert(now);
        if now.saturating_duration_since(start) < Duration::from_secs(1) {
            return;
        }
        let lossy = self.sent > 0 && self.lost.saturating_mul(20) > self.sent;
        let delayed = match (rtt.srtt_us, rtt.min_rtt) {
            (Some(s), Some((m, _))) => s > (m.saturating_mul(3) / 2).saturating_add(20_000),
            _ => false,
        };
        if self.cfg.adaptive {
            if lossy || delayed {
                self.rate = (self.rate.saturating_mul(3) / 4).max(self.cfg.floor_bytes_per_sec);
                self.clean_since = None;
            } else {
                let clean = *self.clean_since.get_or_insert(start);
                if now.saturating_duration_since(clean) >= Duration::from_secs(5) {
                    self.rate = (self.rate.saturating_mul(11) / 10).min(self.cfg.cap_bytes_per_sec);
                    self.clean_since = Some(now);
                }
            }
            self.bucket.reconfigure(bucket_for(self.rate));
        }
        self.window_start = Some(now);
        self.sent = 0;
        self.lost = 0;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Reliable channels
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct TxUnit {
    msg_seq: u16,
    frag: Option<FragmentHeader>,
    data: Box<[u8]>,
    sends: u32,
    last_sent: Option<Instant>,
    acked: bool,
}

#[derive(Debug, Default)]
struct TxReliable {
    next_msg_seq: u16,
    next_frag_id: u16,
    units: VecDeque<TxUnit>,
    sent_prefix: usize,
    span_bytes: usize,
    queued_bytes: usize,
}

impl TxReliable {
    fn ack(&mut self, msg_seq: u16) {
        let Some(front) = self.units.front() else {
            return;
        };
        let idx = usize::from(msg_seq.wrapping_sub(front.msg_seq));
        if idx >= self.sent_prefix {
            return;
        }
        if let Some(u) = self.units.get_mut(idx)
            && u.msg_seq == msg_seq
        {
            u.acked = true;
        }
        while self.units.front().is_some_and(|u| u.acked) {
            if let Some(u) = self.units.pop_front() {
                self.sent_prefix = self.sent_prefix.saturating_sub(1);
                self.span_bytes = self.span_bytes.saturating_sub(u.data.len());
                self.queued_bytes = self.queued_bytes.saturating_sub(u.data.len());
            }
        }
    }

    fn active_fragmented(&self) -> usize {
        let mut ids: Vec<u16> = self
            .units
            .iter()
            .take(self.sent_prefix)
            .filter(|u| !u.acked)
            .filter_map(|u| u.frag.map(|f| f.frag_id))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids.len()
    }
}

#[derive(Debug)]
struct RxUnit {
    frag: Option<FragmentHeader>,
    data: Box<[u8]>,
}

#[derive(Debug)]
enum RxReliable {
    Ordered {
        next: u16,
        buf: VecDeque<Option<RxUnit>>,
        buffered: usize,
    },
    Unordered {
        base: u16,
        seen: VecDeque<bool>,
    },
}

#[derive(Debug)]
struct RxChannel {
    rel: Option<RxReliable>,
    reasm: Option<Reassembler>,
    last_unrel: Option<u16>,
}

enum UnitOutcome {
    Accepted,
    Duplicate,
    Shed,
}

// ---------------------------------------------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct SentPacket {
    sent_at: Instant,
    units: Vec<(u8, u16)>,
    tokens: Vec<SendToken>,
}

#[derive(Debug)]
struct PendingChunk {
    encoded: Vec<u8>,
    slot: usize,
    always: bool,
    token: Option<SendToken>,
}

/// Counters of one connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnStats {
    /// Payload packets sent.
    pub packets_sent: u64,
    /// Payload packets received.
    pub packets_received: u64,
    /// Reliable units retransmitted.
    pub retransmits: u64,
    /// Sent packets declared lost.
    pub packets_lost: u64,
    /// Packets not acknowledged because a fragment was shed.
    pub packets_shed: u64,
    /// Duplicate reliable units received.
    pub duplicates: u64,
    /// Stale unreliable-sequenced messages dropped.
    pub stale_dropped: u64,
}

/// One VNP connection.
#[derive(Debug)]
pub struct Connection {
    cfg: ConnectionConfig,
    acks: AckTracker,
    latest_recv_at: Option<Instant>,
    ack_owed_since: Option<Instant>,
    tx: [TxReliable; CHANNEL_COUNT],
    rx: [RxChannel; CHANNEL_COUNT],
    unrel_seq: [u16; CHANNEL_COUNT],
    pending: Vec<PendingChunk>,
    sent: SequenceBuffer<SentPacket>,
    latest_sent: Option<u64>,
    loss_cursor: u64,
    rtt: Rtt,
    budget: SendBudget,
    events: VecDeque<ConnEvent>,
    next_token: u64,
    last_poll_had_chunks: bool,
    stats: ConnStats,
}

fn fill_slot(ch: ChannelId) -> usize {
    ChannelId::FILL_ORDER
        .iter()
        .position(|c| *c == ch)
        .unwrap_or(CHANNEL_COUNT.saturating_sub(1))
}

impl Connection {
    /// A fresh connection.
    pub fn new(cfg: ConnectionConfig) -> Self {
        let peer = cfg.direction.reverse();
        let rx = ChannelId::ALL.map(|ch| {
            let spec = ch.spec();
            let inbound = spec.allowed.permits(peer);
            let rel = match spec.delivery {
                Delivery::ReliableOrdered if inbound => Some(RxReliable::Ordered {
                    next: 0,
                    buf: VecDeque::new(),
                    buffered: 0,
                }),
                Delivery::ReliableUnordered if inbound => Some(RxReliable::Unordered {
                    base: 0,
                    seen: VecDeque::new(),
                }),
                _ => None,
            };
            let reasm = (rel.is_some() && spec.max_message(peer) > FRAGMENT_SIZE)
                .then(|| Reassembler::new(ReassemblyLimits::for_channel(ch, peer)));
            RxChannel {
                rel,
                reasm,
                last_unrel: None,
            }
        });
        Self {
            cfg,
            acks: AckTracker::new(),
            latest_recv_at: None,
            ack_owed_since: None,
            tx: Default::default(),
            rx,
            unrel_seq: [0; CHANNEL_COUNT],
            pending: Vec::new(),
            sent: SequenceBuffer::with_capacity(SENT_HISTORY),
            latest_sent: None,
            loss_cursor: 0,
            rtt: Rtt::default(),
            budget: SendBudget::new(cfg.budget),
            events: VecDeque::new(),
            next_token: 0,
            last_poll_had_chunks: false,
            stats: ConnStats::default(),
        }
    }

    /// Counters.
    pub fn stats(&self) -> ConnStats {
        self.stats
    }

    /// Smoothed RTT, once measured.
    pub fn srtt(&self) -> Option<Duration> {
        self.rtt.srtt_us.map(Duration::from_micros)
    }

    /// Minimum RTT over the last 30 s (V8: the rewind centre uses it, never the peer's ack_delay claims).
    pub fn min_rtt(&self) -> Option<Duration> {
        self.rtt.min_rtt.map(|(m, _)| Duration::from_micros(m))
    }

    /// Current send rate (bytes/s).
    pub fn send_rate(&self) -> u64 {
        self.budget.rate
    }

    /// Bytes held for reordering and reassembly of the peer's reliable data.
    pub fn inbound_buffered(&self) -> usize {
        self.rx
            .iter()
            .map(|c| {
                let reorder = match &c.rel {
                    Some(RxReliable::Ordered { buffered, .. }) => *buffered,
                    _ => 0,
                };
                reorder.saturating_add(c.reasm.as_ref().map_or(0, Reassembler::buffered_bytes))
            })
            .fold(0usize, usize::saturating_add)
    }

    /// Bytes held only by reassemblers (the gateway-wide cap's unit).
    pub fn reassembly_buffered(&self) -> usize {
        self.rx
            .iter()
            .map(|c| c.reasm.as_ref().map_or(0, Reassembler::buffered_bytes))
            .fold(0usize, usize::saturating_add)
    }

    /// Resets RTT and budget after a path change (§D2.5 step 4: "srtt and budget reset").
    pub fn reset_path_state(&mut self) {
        self.rtt = Rtt::default();
        self.budget.reset();
    }

    /// Takes the next event.
    pub fn poll_event(&mut self) -> Option<ConnEvent> {
        self.events.pop_front()
    }

    fn push_event(&mut self, e: ConnEvent) -> Result<(), ConnError> {
        if self.events.len() >= self.cfg.max_events {
            return Err(ConnError::Overloaded);
        }
        self.events.push_back(e);
        Ok(())
    }

    fn token(&mut self) -> SendToken {
        let t = SendToken(self.next_token);
        self.next_token = self.next_token.wrapping_add(1);
        t
    }

    // -----------------------------------------------------------------------------------------------------------
    // Sending
    // -----------------------------------------------------------------------------------------------------------

    /// Queues a reliable message.
    pub fn send_reliable(&mut self, channel: ChannelId, data: &[u8]) -> Result<(), SendError> {
        let spec = channel.spec();
        let dir = self.cfg.direction;
        if !spec.delivery.is_reliable() || !spec.allowed.permits(dir) {
            return Err(SendError::ChannelNotAllowed(channel));
        }
        let max = spec.max_message(dir);
        if data.len() > max {
            return Err(SendError::TooLarge {
                len: data.len(),
                max,
            });
        }
        let queued: usize = self
            .tx
            .iter()
            .map(|t| t.queued_bytes)
            .fold(0usize, usize::saturating_add);
        if queued.saturating_add(data.len()) > self.cfg.max_send_queue_bytes {
            return Err(SendError::QueueFull);
        }
        let tx = self
            .tx
            .get_mut(channel.index())
            .ok_or(SendError::ChannelNotAllowed(channel))?;
        if data.len() <= FRAGMENT_SIZE {
            tx.units.push_back(TxUnit {
                msg_seq: tx.next_msg_seq,
                frag: None,
                data: data.into(),
                sends: 0,
                last_sent: None,
                acked: false,
            });
            tx.next_msg_seq = tx.next_msg_seq.wrapping_add(1);
        } else {
            let frag_id = tx.next_frag_id;
            tx.next_frag_id = tx.next_frag_id.wrapping_add(1);
            for (index, count, bytes) in fragment::split(data)? {
                tx.units.push_back(TxUnit {
                    msg_seq: tx.next_msg_seq,
                    frag: Some(FragmentHeader {
                        frag_id,
                        index,
                        count,
                    }),
                    data: bytes.into(),
                    sends: 0,
                    last_sent: None,
                    acked: false,
                });
                tx.next_msg_seq = tx.next_msg_seq.wrapping_add(1);
            }
        }
        tx.queued_bytes = tx.queued_bytes.saturating_add(data.len());
        Ok(())
    }

    /// Queues an unreliable-sequenced message (`UNREL_SEQ`).
    pub fn send_unreliable(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        track: bool,
    ) -> Result<Option<SendToken>, SendError> {
        let spec = channel.spec();
        let dir = self.cfg.direction;
        if spec.delivery.is_reliable() || !spec.allowed.permits(dir) {
            return Err(SendError::ChannelNotAllowed(channel));
        }
        let max = spec
            .max_message(dir)
            .min(vn_proto::channel::MAX_UNRELIABLE_MESSAGE);
        if data.len() > max {
            return Err(SendError::TooLarge {
                len: data.len(),
                max,
            });
        }
        let i = channel.index();
        let seq = self.unrel_seq.get(i).copied().unwrap_or(0);
        if let Some(s) = self.unrel_seq.get_mut(i) {
            *s = s.wrapping_add(1);
        }
        let chunk = Chunk::UnreliableSeq(UnreliableSeqChunk { channel, seq, data });
        self.queue_chunk(&chunk, fill_slot(channel), false, track)
    }

    /// Queues a structured unreliable chunk (SNAPSHOT, PROXY, OWNER, INPUT, TIMESYNC, BUDGET, PATH, extension).
    /// Reliable and `UNREL_SEQ` chunks must use the dedicated methods.
    pub fn send_chunk(
        &mut self,
        chunk: &Chunk<'_>,
        track: bool,
    ) -> Result<Option<SendToken>, SendError> {
        let (slot, always) = match chunk {
            Chunk::Reliable(_) | Chunk::UnreliableSeq(_) => {
                return Err(SendError::Protocol(ProtoError::Invalid(
                    "use send_reliable/send_unreliable",
                )));
            }
            Chunk::Path(_) => (0, true),
            Chunk::TimeSync(_) | Chunk::Budget(_) => (1, true),
            Chunk::Owner(_) | Chunk::Input(_) => (fill_slot(ChannelId::OwnerInput), false),
            Chunk::Snapshot(_) | Chunk::Proxy(_) | Chunk::Voice(_) => {
                (fill_slot(ChannelId::Snapshot), false)
            }
            Chunk::Extension { .. } => (CHANNEL_COUNT.saturating_sub(1), false),
        };
        if chunk.encoded_len() > MAX_PAYLOAD_BYTES.saturating_sub(vnp::VNP_HEADER_BYTES) {
            return Err(SendError::TooLarge {
                len: chunk.encoded_len(),
                max: MAX_PAYLOAD_BYTES.saturating_sub(vnp::VNP_HEADER_BYTES),
            });
        }
        self.queue_chunk(chunk, slot, always, track)
    }

    fn queue_chunk(
        &mut self,
        chunk: &Chunk<'_>,
        slot: usize,
        always: bool,
        track: bool,
    ) -> Result<Option<SendToken>, SendError> {
        if self.pending.len() >= MAX_PENDING_CHUNKS {
            return Err(SendError::QueueFull);
        }
        let encoded = vnp::encode_chunk(chunk, self.cfg.direction)?;
        let token = track.then(|| self.token());
        self.pending.push(PendingChunk {
            encoded,
            slot,
            always,
            token,
        });
        Ok(token)
    }

    /// True when reliable data or chunks wait to be sent, or an ack is owed.
    pub fn wants_to_send(&self, now: Instant) -> bool {
        !self.pending.is_empty()
            || self.ack_due(now)
            || self.tx.iter().any(|t| self.next_tx_index(t, now).is_some())
    }

    fn ack_due(&self, now: Instant) -> bool {
        self.ack_owed_since
            .is_some_and(|s| now.saturating_duration_since(s) >= self.cfg.ack_interval)
    }

    fn next_tx_index(&self, t: &TxReliable, now: Instant) -> Option<usize> {
        for (i, u) in t.units.iter().enumerate().take(t.sent_prefix) {
            if !u.acked && self.unit_due(u, now) {
                return Some(i);
            }
        }
        (t.sent_prefix < t.units.len()).then_some(t.sent_prefix)
    }

    fn unit_due(&self, u: &TxUnit, now: Instant) -> bool {
        match u.last_sent {
            None => true,
            Some(at) => {
                let wait = Duration::from_micros(self.rtt.backoff_us(u.sends));
                now.saturating_duration_since(at) >= wait
            }
        }
    }

    fn total_span(&self) -> usize {
        self.tx
            .iter()
            .map(|t| t.span_bytes)
            .fold(0usize, usize::saturating_add)
    }

    /// The VNP header this side would send now (for packets built outside [`Connection::poll_packet`], such as
    /// PATH challenges to a candidate path).
    pub fn ack_header(&self, now: Instant) -> VnpHeader {
        let (ack, ack_bits) = self.acks.header().unwrap_or((0, 0));
        let ack_delay = self.latest_recv_at.map_or(0, |t| {
            VnpHeader::ack_delay_from_us(
                u64::try_from(now.saturating_duration_since(t).as_micros()).unwrap_or(u64::MAX),
            )
        });
        VnpHeader {
            ack,
            ack_bits,
            ack_delay,
            flags: VnpFlags::default(),
        }
    }

    /// Records that netcode sequence `sequence` was used by a packet built outside this connection (keeps
    /// ack widening correct; such packets are not tracked for loss).
    pub fn note_sent_sequence(&mut self, sequence: u64) {
        if self.latest_sent.is_none() {
            self.loss_cursor = sequence;
        }
        self.latest_sent = Some(self.latest_sent.map_or(sequence, |l| l.max(sequence)));
    }

    /// Builds the next payload for netcode sequence `sequence`, or `None` when nothing is due or the budget is
    /// exhausted. CONTROL, PATH, TIMESYNC/BUDGET and acks are always served (§D6 "always served").
    pub fn poll_packet(&mut self, now: Instant, sequence: u64) -> Option<Vec<u8>> {
        self.budget.adapt(now, &self.rtt);
        self.detect_loss_by_age(now);
        let (ack, ack_bits) = self.acks.header().unwrap_or((0, 0));
        let ack_delay = self.latest_recv_at.map_or(0, |t| {
            VnpHeader::ack_delay_from_us(
                u64::try_from(now.saturating_duration_since(t).as_micros()).unwrap_or(u64::MAX),
            )
        });
        let header = VnpHeader {
            ack,
            ack_bits,
            ack_delay,
            flags: VnpFlags::default(),
        };
        let mut w = PacketWriter::new(&header, self.cfg.direction).ok()?;
        let mut allowance =
            usize::try_from(self.budget.bucket.available(now)).unwrap_or(usize::MAX);
        allowance = allowance.saturating_sub(PACKET_OVERHEAD.saturating_add(vnp::VNP_HEADER_BYTES));
        let mut units: Vec<(u8, u16)> = Vec::new();
        let mut tokens: Vec<SendToken> = Vec::new();
        let mut span = self.total_span();
        let peer = self.cfg.peer_inbound;

        for slot in 0..CHANNEL_COUNT {
            // Pending structured chunks for this slot.
            let mut i = 0;
            while i < self.pending.len() {
                let Some(p) = self.pending.get(i) else { break };
                if p.slot != slot {
                    i = i.saturating_add(1);
                    continue;
                }
                let len = p.encoded.len();
                let fits_budget = p.always || len <= allowance;
                if fits_budget && w.push_encoded(&p.encoded).unwrap_or(false) {
                    if !p.always {
                        allowance = allowance.saturating_sub(len);
                    }
                    let p = self.pending.swap_remove(i);
                    if let Some(t) = p.token {
                        tokens.push(t);
                    }
                    continue;
                }
                i = i.saturating_add(1);
            }
            // Reliable units of the channel in this slot.
            let Some(&ch) = ChannelId::FILL_ORDER.get(slot) else {
                continue;
            };
            let always = ch == ChannelId::Control;
            let unordered = ch.spec().delivery == Delivery::ReliableUnordered;
            let active_frag = if unordered {
                self.tx
                    .get(ch.index())
                    .map_or(0, TxReliable::active_fragmented)
            } else {
                0
            };
            let backoff_ok = |u: &TxUnit| match u.last_sent {
                None => true,
                Some(at) => {
                    now.saturating_duration_since(at)
                        >= Duration::from_micros(self.rtt.backoff_us(u.sends))
                }
            };
            let Some(tx) = self.tx.get_mut(ch.index()) else {
                continue;
            };
            let front_seq = tx.units.front().map_or(tx.next_msg_seq, |u| u.msg_seq);
            let mut active_frag = active_frag;
            let mut idx = 0usize;
            while idx < tx.units.len() {
                let is_new = idx >= tx.sent_prefix;
                let Some(u) = tx.units.get(idx) else { break };
                if u.acked || (!is_new && !backoff_ok(u)) {
                    idx = idx.saturating_add(1);
                    continue;
                }
                if is_new {
                    let dist = usize::from(u.msg_seq.wrapping_sub(front_seq));
                    if dist >= usize::from(peer.reorder_window) {
                        break;
                    }
                    if span.saturating_add(u.data.len()) > peer.max_in_flight_bytes {
                        break;
                    }
                    if unordered
                        && let Some(f) = u.frag
                        && f.index == 0
                        && active_frag >= peer.max_reassemblies_per_channel
                    {
                        break;
                    }
                }
                let chunk = Chunk::Reliable(ReliableChunk {
                    channel: ch,
                    msg_seq: u.msg_seq,
                    fragment: u.frag,
                    data: &u.data,
                });
                let len = chunk.encoded_len();
                if !always && len > allowance {
                    break;
                }
                if !w.push(&chunk).unwrap_or(false) {
                    break;
                }
                if !always {
                    allowance = allowance.saturating_sub(len);
                }
                let (seq, data_len, frag) = (u.msg_seq, u.data.len(), u.frag);
                if let Some(u) = tx.units.get_mut(idx) {
                    if u.sends > 0 {
                        self.stats.retransmits = self.stats.retransmits.saturating_add(1);
                    }
                    u.sends = u.sends.saturating_add(1);
                    u.last_sent = Some(now);
                }
                if is_new {
                    tx.sent_prefix = tx.sent_prefix.saturating_add(1);
                    tx.span_bytes = tx.span_bytes.saturating_add(data_len);
                    span = span.saturating_add(data_len);
                    if frag.is_some_and(|f| f.index == 0) {
                        active_frag = active_frag.saturating_add(1);
                    }
                }
                units.push((ch as u8, seq));
                idx = idx.saturating_add(1);
            }
        }
        if w.is_empty() && !self.ack_due(now) {
            return None;
        }
        self.last_poll_had_chunks = !w.is_empty();
        let payload = w.finish();
        let cost = payload.len().saturating_add(PACKET_OVERHEAD) as u64;
        if !self.budget.bucket.try_take(now, cost) {
            // Always-served content may overdraw: drain the bucket instead.
            let avail = self.budget.bucket.available(now);
            self.budget.bucket.try_take(now, avail);
        }
        self.ack_owed_since = None;
        self.record_sent(sequence, now, units, tokens);
        self.stats.packets_sent = self.stats.packets_sent.saturating_add(1);
        Some(payload)
    }

    fn record_sent(
        &mut self,
        sequence: u64,
        now: Instant,
        units: Vec<(u8, u16)>,
        tokens: Vec<SendToken>,
    ) {
        if self.latest_sent.is_none() {
            self.loss_cursor = sequence;
        }
        // Every sequence widens acks, but only packets with content are tracked for acks and loss: an
        // ack-only packet is never acknowledged on an idle link and must not count as loss.
        self.latest_sent = Some(self.latest_sent.map_or(sequence, |l| l.max(sequence)));
        if units.is_empty() && tokens.is_empty() && !self.last_poll_had_chunks {
            return;
        }
        self.budget.sent = self.budget.sent.saturating_add(1);
        if let Some((old_seq, old)) = self.sent.insert(
            sequence,
            SentPacket {
                sent_at: now,
                units,
                tokens,
            },
        ) {
            let _ = old_seq;
            self.mark_lost(old);
        }
    }

    fn mark_lost(&mut self, p: SentPacket) {
        self.stats.packets_lost = self.stats.packets_lost.saturating_add(1);
        self.budget.lost = self.budget.lost.saturating_add(1);
        for t in p.tokens {
            let _ = self.push_event(ConnEvent::Lost(t));
        }
    }

    /// Reports every unsent tracked chunk as lost and drops all unsent unreliable chunks ("overload shows as
    /// fewer records, never queueing", §D7). Call after the last [`Connection::poll_packet`] of a flush.
    pub fn end_flush(&mut self) {
        let pending = core::mem::take(&mut self.pending);
        for p in pending {
            if let Some(t) = p.token {
                let _ = self.push_event(ConnEvent::Lost(t));
            }
        }
    }

    fn detect_loss_by_age(&mut self, now: Instant) {
        let Some(latest) = self.latest_sent else {
            return;
        };
        let horizon = Duration::from_micros(self.rtt.rto_us().saturating_mul(2).max(RTO_MAX_US));
        while self.loss_cursor <= latest {
            let seq = self.loss_cursor;
            match self.sent.get(seq) {
                Some(p) if now.saturating_duration_since(p.sent_at) < horizon => break,
                Some(_) => {
                    if let Some(p) = self.sent.remove(seq) {
                        self.mark_lost(p);
                    }
                }
                None => {}
            }
            self.loss_cursor = self.loss_cursor.saturating_add(1);
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // Receiving
    // -----------------------------------------------------------------------------------------------------------

    fn process_acks(&mut self, now: Instant, hdr: &VnpHeader) {
        let Some(latest_sent) = self.latest_sent else {
            return;
        };
        let newest = widen_seq16(hdr.ack, latest_sent);
        for seq in acked_sequences(hdr.ack, hdr.ack_bits, latest_sent) {
            let Some(p) = self.sent.remove(seq) else {
                continue;
            };
            if Some(seq) == newest {
                let delay_us = u64::from(hdr.ack_delay_us());
                let delay = if Duration::from_micros(delay_us) > self.cfg.max_ack_delay {
                    0
                } else {
                    delay_us
                };
                let elapsed = u64::try_from(now.saturating_duration_since(p.sent_at).as_micros())
                    .unwrap_or(u64::MAX);
                self.rtt.sample(now, elapsed.saturating_sub(delay).max(1));
            }
            for (ch, msg_seq) in p.units {
                if let Some(tx) = self.tx.get_mut(usize::from(ch)) {
                    tx.ack(msg_seq);
                }
            }
            for t in p.tokens {
                let _ = self.push_event(ConnEvent::Delivered(t));
            }
        }
        // Packets more than 32 behind the newest ack can no longer be acknowledged: lost.
        if let Some(n) = newest {
            let limit = n.saturating_sub(32);
            while self.loss_cursor < limit {
                if let Some(p) = self.sent.remove(self.loss_cursor) {
                    self.mark_lost(p);
                }
                self.loss_cursor = self.loss_cursor.saturating_add(1);
            }
        }
    }

    /// Handles an authenticated payload carried by netcode packet `sequence`.
    pub fn on_packet(
        &mut self,
        now: Instant,
        sequence: u64,
        payload: &[u8],
        budget: &mut dyn ReassemblyBudget,
    ) -> Result<(), ConnError> {
        let peer = self.cfg.direction.reverse();
        let (hdr, mut chunks) = vnp::parse_packet(payload, peer)?;
        self.stats.packets_received = self.stats.packets_received.saturating_add(1);
        self.process_acks(now, &hdr);
        let mut shed = false;
        let mut eliciting = false;
        while let Some(item) = chunks.next_with_body() {
            let (chunk, body) = item?;
            eliciting = true;
            match chunk {
                Chunk::Reliable(c) => {
                    if let UnitOutcome::Shed = self.on_reliable(now, &c, budget)? {
                        shed = true;
                    }
                }
                Chunk::UnreliableSeq(c) => {
                    let max = c.channel.spec().max_message(peer);
                    if c.data.len() > max {
                        return Err(ConnError::Protocol(ProtoError::MessageTooLarge {
                            len: c.data.len(),
                            max,
                        }));
                    }
                    let Some(rx) = self.rx.get_mut(c.channel.index()) else {
                        continue;
                    };
                    let newer = rx.last_unrel.is_none_or(|l| seq16_newer(c.seq, l));
                    if newer {
                        rx.last_unrel = Some(c.seq);
                        self.push_event(ConnEvent::Message {
                            channel: c.channel,
                            data: c.data.to_vec(),
                        })?;
                    } else {
                        self.stats.stale_dropped = self.stats.stale_dropped.saturating_add(1);
                    }
                }
                Chunk::Path(p) => self.push_event(ConnEvent::Path(p))?,
                Chunk::Extension { .. } => {}
                other => self.push_event(ConnEvent::Chunk {
                    chunk_type: other.type_code(),
                    body: body.to_vec(),
                })?,
            }
        }
        if shed {
            self.stats.packets_shed = self.stats.packets_shed.saturating_add(1);
            return Ok(());
        }
        let was_latest = self.acks.latest().is_none_or(|l| sequence > l);
        if self.acks.record(sequence) && was_latest {
            self.latest_recv_at = Some(now);
        }
        if eliciting && self.ack_owed_since.is_none() {
            self.ack_owed_since = Some(now);
        }
        Ok(())
    }

    fn deliver_unit(
        &mut self,
        now: Instant,
        channel: ChannelId,
        frag: Option<FragmentHeader>,
        data: &[u8],
        budget: &mut dyn ReassemblyBudget,
    ) -> Result<UnitOutcome, ConnError> {
        let Some(f) = frag else {
            self.push_event(ConnEvent::Message {
                channel,
                data: data.to_vec(),
            })?;
            return Ok(UnitOutcome::Accepted);
        };
        let in_flight_before = self.inbound_buffered();
        let max = self.cfg.inbound.max_in_flight_bytes;
        let Some(reasm) = self
            .rx
            .get_mut(channel.index())
            .and_then(|c| c.reasm.as_mut())
        else {
            // The channel's limit is below one fragment: fragments are never valid here.
            return Err(ConnError::Reassembly(ReassemblyError::TooLarge {
                len: FRAGMENT_SIZE.saturating_add(1),
                max: channel.spec().max_message(self.cfg.direction.reverse()),
            }));
        };
        if in_flight_before.saturating_add(data.len()) > max {
            return Err(ConnError::InFlight { max });
        }
        match reasm.insert(now, f, data, budget) {
            Ok(Reassembled::Complete(msg)) => {
                self.push_event(ConnEvent::Message { channel, data: msg })?;
                Ok(UnitOutcome::Accepted)
            }
            Ok(Reassembled::Pending) => Ok(UnitOutcome::Accepted),
            Ok(Reassembled::Duplicate) => Ok(UnitOutcome::Duplicate),
            Err(ReassemblyError::Shed) => Ok(UnitOutcome::Shed),
            Err(e) => Err(ConnError::Reassembly(e)),
        }
    }

    fn on_reliable(
        &mut self,
        now: Instant,
        c: &ReliableChunk<'_>,
        budget: &mut dyn ReassemblyBudget,
    ) -> Result<UnitOutcome, ConnError> {
        let peer = self.cfg.direction.reverse();
        let ch = c.channel;
        if c.fragment.is_none() && c.data.len() > ch.spec().max_message(peer) {
            return Err(ConnError::Protocol(ProtoError::MessageTooLarge {
                len: c.data.len(),
                max: ch.spec().max_message(peer),
            }));
        }
        let window = usize::from(self.cfg.inbound.reorder_window);
        let max_in_flight = self.cfg.inbound.max_in_flight_bytes;
        let in_flight = self.inbound_buffered();
        let Some(rx) = self.rx.get_mut(ch.index()) else {
            return Err(ConnError::Window(ch));
        };
        let Some(rel) = rx.rel.as_mut() else {
            return Err(ConnError::Window(ch));
        };
        match rel {
            RxReliable::Ordered {
                next,
                buf,
                buffered,
            } => {
                let d = c.msg_seq.wrapping_sub(*next);
                if d >= 0x8000 {
                    self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                    return Ok(UnitOutcome::Duplicate);
                }
                let d = usize::from(d);
                if d >= window {
                    return Err(ConnError::Window(ch));
                }
                if d > 0 {
                    if buf.get(d).is_some_and(Option::is_some) {
                        self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                        return Ok(UnitOutcome::Duplicate);
                    }
                    if in_flight.saturating_add(c.data.len()) > max_in_flight {
                        return Err(ConnError::InFlight { max: max_in_flight });
                    }
                    while buf.len() <= d {
                        buf.push_back(None);
                    }
                    if let Some(slot) = buf.get_mut(d) {
                        *slot = Some(RxUnit {
                            frag: c.fragment,
                            data: c.data.into(),
                        });
                        *buffered = buffered.saturating_add(c.data.len());
                    }
                    return Ok(UnitOutcome::Accepted);
                }
                // d == 0: deliver this unit, then everything contiguous behind it.
                match self.deliver_unit(now, ch, c.fragment, c.data, budget)? {
                    UnitOutcome::Shed => return Ok(UnitOutcome::Shed),
                    UnitOutcome::Accepted | UnitOutcome::Duplicate => {}
                }
                self.advance_ordered(now, ch, budget)
            }
            RxReliable::Unordered { base, seen } => {
                let d = c.msg_seq.wrapping_sub(*base);
                if d >= 0x8000 {
                    self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                    return Ok(UnitOutcome::Duplicate);
                }
                let d = usize::from(d);
                if d >= window {
                    return Err(ConnError::Window(ch));
                }
                if seen.get(d).copied().unwrap_or(false) {
                    self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                    return Ok(UnitOutcome::Duplicate);
                }
                match self.deliver_unit(now, ch, c.fragment, c.data, budget)? {
                    UnitOutcome::Shed => return Ok(UnitOutcome::Shed),
                    UnitOutcome::Accepted | UnitOutcome::Duplicate => {}
                }
                if let Some(Some(RxReliable::Unordered { base, seen })) =
                    self.rx.get_mut(ch.index()).map(|r| r.rel.as_mut())
                {
                    while seen.len() <= d {
                        seen.push_back(false);
                    }
                    if let Some(s) = seen.get_mut(d) {
                        *s = true;
                    }
                    while seen.front().copied() == Some(true) {
                        seen.pop_front();
                        *base = base.wrapping_add(1);
                    }
                }
                Ok(UnitOutcome::Accepted)
            }
        }
    }

    /// After delivering the unit at `next`, advances and delivers buffered units in order.
    fn advance_ordered(
        &mut self,
        now: Instant,
        ch: ChannelId,
        budget: &mut dyn ReassemblyBudget,
    ) -> Result<UnitOutcome, ConnError> {
        if let Some(Some(RxReliable::Ordered { next, buf, .. })) =
            self.rx.get_mut(ch.index()).map(|r| r.rel.as_mut())
        {
            *next = next.wrapping_add(1);
            buf.pop_front();
        }
        self.drain_ordered(now, ch, budget)
    }

    /// Delivers buffered in-order units of an ordered channel until a gap (or a shed fragment, which stays
    /// buffered and is retried by [`Connection::update`]: it was already acknowledged, so it will not be resent).
    fn drain_ordered(
        &mut self,
        now: Instant,
        ch: ChannelId,
        budget: &mut dyn ReassemblyBudget,
    ) -> Result<UnitOutcome, ConnError> {
        loop {
            let unit = match self.rx.get_mut(ch.index()).map(|r| r.rel.as_mut()) {
                Some(Some(RxReliable::Ordered { buf, buffered, .. })) => match buf.front_mut() {
                    Some(slot @ Some(_)) => {
                        let u = slot.take();
                        if let Some(u) = &u {
                            *buffered = buffered.saturating_sub(u.data.len());
                        }
                        u
                    }
                    _ => None,
                },
                _ => None,
            };
            let Some(unit) = unit else {
                return Ok(UnitOutcome::Accepted);
            };
            match self.deliver_unit(now, ch, unit.frag, &unit.data, budget)? {
                UnitOutcome::Shed => {
                    // Put it back; it will be retried when the next unit of this channel arrives or on retransmit.
                    if let Some(Some(RxReliable::Ordered { buf, buffered, .. })) =
                        self.rx.get_mut(ch.index()).map(|r| r.rel.as_mut())
                    {
                        *buffered = buffered.saturating_add(unit.data.len());
                        if let Some(front) = buf.front_mut() {
                            *front = Some(unit);
                        }
                    }
                    return Ok(UnitOutcome::Accepted);
                }
                UnitOutcome::Accepted | UnitOutcome::Duplicate => {
                    if let Some(Some(RxReliable::Ordered { next, buf, .. })) =
                        self.rx.get_mut(ch.index()).map(|r| r.rel.as_mut())
                    {
                        *next = next.wrapping_add(1);
                        buf.pop_front();
                    }
                }
            }
        }
    }

    /// Retries shed in-order units and expires reassemblies. A timed-out reassembly breaks a reliable stream, so
    /// it is a connection error.
    pub fn update(
        &mut self,
        now: Instant,
        budget: &mut dyn ReassemblyBudget,
    ) -> Result<(), ConnError> {
        for ch in ChannelId::ALL {
            let stuck = matches!(
                self.rx.get(ch.index()).and_then(|r| r.rel.as_ref()),
                Some(RxReliable::Ordered { buf, .. }) if buf.front().is_some_and(Option::is_some)
            );
            if stuck {
                self.drain_ordered(now, ch, budget)?;
            }
        }
        for ch in ChannelId::ALL {
            if let Some(r) = self.rx.get_mut(ch.index()).and_then(|c| c.reasm.as_mut())
                && r.expire(now, budget) > 0
            {
                return Err(ConnError::ReassemblyTimeout(ch));
            }
        }
        Ok(())
    }

    /// Releases every reassembly byte back to `budget` (connection closed).
    pub fn release(&mut self, budget: &mut dyn ReassemblyBudget) {
        for c in &mut self.rx {
            if let Some(r) = c.reasm.as_mut() {
                r.clear(budget);
            }
        }
    }

    /// Bytes of reliable data waiting to be sent or acknowledged.
    pub fn queued_reliable_bytes(&self) -> usize {
        self.tx
            .iter()
            .map(|t| t.queued_bytes)
            .fold(0usize, usize::saturating_add)
    }

    /// Chunk type helper for callers matching on [`ConnEvent::Chunk`].
    pub const fn is_owner_input(chunk_type_code: u8) -> bool {
        chunk_type_code == chunk_type::OWNER || chunk_type_code == chunk_type::INPUT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_proto::fragment::NoGlobalCap;

    struct Pair {
        s: Connection,
        c: Connection,
        s_seq: u64,
        c_seq: u64,
    }

    impl Pair {
        fn new() -> Self {
            Self {
                s: Connection::new(ConnectionConfig::server()),
                c: Connection::new(ConnectionConfig::client()),
                s_seq: 0,
                c_seq: 0,
            }
        }

        /// One exchange in each direction; `drop_s2c(seq)` decides loss.
        fn step(
            &mut self,
            now: Instant,
            mut drop_s2c: impl FnMut(u64) -> bool,
            mut drop_c2s: impl FnMut(u64) -> bool,
        ) {
            while let Some(p) = self.s.poll_packet(now, self.s_seq) {
                if !drop_s2c(self.s_seq) {
                    self.c
                        .on_packet(now, self.s_seq, &p, &mut NoGlobalCap)
                        .unwrap();
                }
                self.s_seq += 1;
            }
            self.s.end_flush();
            while let Some(p) = self.c.poll_packet(now, self.c_seq) {
                if !drop_c2s(self.c_seq) {
                    self.s
                        .on_packet(now, self.c_seq, &p, &mut NoGlobalCap)
                        .unwrap();
                }
                self.c_seq += 1;
            }
            self.c.end_flush();
        }
    }

    fn drain(c: &mut Connection) -> Vec<ConnEvent> {
        std::iter::from_fn(|| c.poll_event()).collect()
    }

    #[test]
    fn reliable_ordered_under_loss() {
        let mut p = Pair::new();
        let t0 = Instant::now();
        for i in 0..50u32 {
            p.s.send_reliable(ChannelId::Events, &i.to_le_bytes())
                .unwrap();
        }
        let mut got = Vec::new();
        for step in 0..400u64 {
            let now = t0 + Duration::from_millis(step * 20);
            p.step(now, |s| s % 3 == 0, |s| s % 4 == 1);
            for e in drain(&mut p.c) {
                if let ConnEvent::Message { channel, data } = e {
                    assert_eq!(channel, ChannelId::Events);
                    got.push(u32::from_le_bytes(data.try_into().unwrap()));
                }
            }
            if got.len() == 50 {
                break;
            }
        }
        assert_eq!(got, (0..50).collect::<Vec<_>>());
        assert!(p.s.stats().retransmits > 0);
        assert_eq!(p.s.queued_reliable_bytes(), 0);
    }

    #[test]
    fn fragmented_bulk_and_unordered_state() {
        let mut p = Pair::new();
        let t0 = Instant::now();
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        p.s.send_reliable(ChannelId::Bulk, &big).unwrap();
        for i in 0..20u8 {
            p.s.send_reliable(ChannelId::State, &[i; 3000]).unwrap();
        }
        let mut bulk = None;
        let mut states = Vec::new();
        for step in 0..3000u64 {
            let now = t0 + Duration::from_millis(step * 20);
            p.step(now, |s| s % 5 == 2, |_| false);
            for e in drain(&mut p.c) {
                match e {
                    ConnEvent::Message {
                        channel: ChannelId::Bulk,
                        data,
                    } => bulk = Some(data),
                    ConnEvent::Message {
                        channel: ChannelId::State,
                        data,
                    } => states.push(data[0]),
                    _ => {}
                }
            }
            if bulk.is_some() && states.len() == 20 {
                break;
            }
        }
        assert_eq!(bulk.unwrap(), big);
        states.sort_unstable();
        assert_eq!(states, (0..20).collect::<Vec<_>>());
    }

    #[test]
    fn asymmetric_send_limits() {
        let mut c = Connection::new(ConnectionConfig::client());
        assert_eq!(
            c.send_reliable(ChannelId::Bulk, b"x"),
            Err(SendError::ChannelNotAllowed(ChannelId::Bulk))
        );
        assert!(matches!(
            c.send_reliable(ChannelId::Events, &[0; 16 * 1024 + 1]),
            Err(SendError::TooLarge { .. })
        ));
        assert!(c.send_reliable(ChannelId::Events, &[0; 16 * 1024]).is_ok());
        let mut s = Connection::new(ConnectionConfig::server());
        assert!(s.send_reliable(ChannelId::Bulk, &[0; 256 * 1024]).is_ok());
        assert!(s.send_reliable(ChannelId::Claims, b"x").is_err());
    }

    #[test]
    fn hostile_window_and_size_violations() {
        let mut s = Connection::new(ConnectionConfig::server());
        let t0 = Instant::now();
        let mk = |ch, seq: u16, frag, data: &[u8]| {
            let mut w =
                PacketWriter::new(&VnpHeader::default(), Direction::ClientToServer).unwrap();
            assert!(
                w.push(&Chunk::Reliable(ReliableChunk {
                    channel: ch,
                    msg_seq: seq,
                    fragment: frag,
                    data,
                }))
                .unwrap()
            );
            w.finish()
        };
        // Beyond the 64-unit reorder window: violation.
        assert_eq!(
            s.on_packet(
                t0,
                0,
                &mk(ChannelId::Events, 64, None, b"x"),
                &mut NoGlobalCap
            ),
            Err(ConnError::Window(ChannelId::Events))
        );
        // A fragment claiming a 17-fragment message (> 16 KB): violation.
        let mut s = Connection::new(ConnectionConfig::server());
        let f = FragmentHeader {
            frag_id: 0,
            index: 0,
            count: 17,
        };
        assert!(matches!(
            s.on_packet(
                t0,
                0,
                &mk(ChannelId::Events, 0, Some(f), &[0; FRAGMENT_SIZE]),
                &mut NoGlobalCap
            ),
            Err(ConnError::Reassembly(_))
        ));
        // A third concurrent reassembly on an unordered channel: violation.
        let mut s = Connection::new(ConnectionConfig::server());
        for (i, id) in [0u16, 1, 2].iter().enumerate() {
            let f = FragmentHeader {
                frag_id: *id,
                index: 0,
                count: 3,
            };
            let r = s.on_packet(
                t0,
                i as u64,
                &mk(ChannelId::State, i as u16, Some(f), &[0; FRAGMENT_SIZE]),
                &mut NoGlobalCap,
            );
            if i < 2 {
                r.unwrap();
            } else {
                assert!(matches!(
                    r,
                    Err(ConnError::Reassembly(
                        ReassemblyError::TooManyConcurrent { .. }
                    ))
                ));
            }
        }
        // Reassembly timeout (2 s) is fatal for the stream.
        let mut s = Connection::new(ConnectionConfig::server());
        let f = FragmentHeader {
            frag_id: 0,
            index: 0,
            count: 2,
        };
        s.on_packet(
            t0,
            0,
            &mk(ChannelId::State, 0, Some(f), &[0; FRAGMENT_SIZE]),
            &mut NoGlobalCap,
        )
        .unwrap();
        assert!(
            s.update(t0 + Duration::from_millis(1999), &mut NoGlobalCap)
                .is_ok()
        );
        assert_eq!(
            s.update(t0 + Duration::from_secs(2), &mut NoGlobalCap),
            Err(ConnError::ReassemblyTimeout(ChannelId::State))
        );
    }

    #[test]
    fn in_flight_cap_enforced() {
        let mut s = Connection::new(ConnectionConfig::server());
        let t0 = Instant::now();
        // Units 1..=60 buffered while 0 is missing: 60 × 1,150 B > 64 KB.
        let mut err = None;
        for (seq, m) in (1..60u16).enumerate() {
            let seq = seq as u64;
            let mut w =
                PacketWriter::new(&VnpHeader::default(), Direction::ClientToServer).unwrap();
            w.push(&Chunk::Reliable(ReliableChunk {
                channel: ChannelId::Events,
                msg_seq: m,
                fragment: None,
                data: &[0; 1150],
            }))
            .unwrap();
            if let Err(e) = s.on_packet(t0, seq, &w.finish(), &mut NoGlobalCap) {
                err = Some(e);
                break;
            }
        }
        assert_eq!(err, Some(ConnError::InFlight { max: 64 * 1024 }));
    }

    #[test]
    fn shed_fragment_is_not_acked_and_recovers() {
        struct Flaky(u32);
        impl ReassemblyBudget for Flaky {
            fn try_charge(&mut self, _b: usize) -> bool {
                if self.0 > 0 {
                    self.0 -= 1;
                    false
                } else {
                    true
                }
            }
            fn release(&mut self, _b: usize) {}
        }
        let mut c = Connection::new(ConnectionConfig::client());
        let mut s = Connection::new(ConnectionConfig::server());
        let t0 = Instant::now();
        let msg = vec![7u8; 5000];
        c.send_reliable(ChannelId::Events, &msg).unwrap();
        let mut flaky = Flaky(2);
        let mut got = None;
        let (mut cs, mut ss) = (0u64, 0u64);
        for step in 0..200u64 {
            let now = t0 + Duration::from_millis(step * 30);
            while let Some(p) = c.poll_packet(now, cs) {
                s.on_packet(now, cs, &p, &mut flaky).unwrap();
                cs += 1;
            }
            while let Some(p) = s.poll_packet(now, ss) {
                c.on_packet(now, ss, &p, &mut NoGlobalCap).unwrap();
                ss += 1;
            }
            while let Some(e) = s.poll_event() {
                if let ConnEvent::Message { data, .. } = e {
                    got = Some(data);
                }
            }
            if got.is_some() {
                break;
            }
        }
        assert_eq!(got.unwrap(), msg);
        assert!(s.stats().packets_shed >= 1);
    }

    #[test]
    fn unreliable_sequenced_latest_wins_and_tracking() {
        let mut c = Connection::new(ConnectionConfig::client());
        let mut s = Connection::new(ConnectionConfig::server());
        let t0 = Instant::now();
        c.send_unreliable(ChannelId::OwnerInput, b"a", false)
            .unwrap();
        let p0 = c.poll_packet(t0, 0).unwrap();
        c.send_unreliable(ChannelId::OwnerInput, b"b", false)
            .unwrap();
        let p1 = c.poll_packet(t0, 1).unwrap();
        s.on_packet(t0, 1, &p1, &mut NoGlobalCap).unwrap();
        s.on_packet(t0, 0, &p0, &mut NoGlobalCap).unwrap();
        let msgs: Vec<_> = drain(&mut s)
            .into_iter()
            .filter_map(|e| match e {
                ConnEvent::Message { data, .. } => Some(data),
                _ => None,
            })
            .collect();
        assert_eq!(msgs, vec![b"b".to_vec()]);
        assert_eq!(s.stats().stale_dropped, 1);
        // Tracked snapshot: delivered once the client acks it.
        let snap = Chunk::Snapshot(vn_proto::vnp::SnapshotChunk {
            tick: 1,
            count: 0,
            records: &[],
        });
        let tok = s.send_chunk(&snap, true).unwrap().unwrap();
        let p = s.poll_packet(t0, 0).unwrap();
        c.on_packet(t0, 0, &p, &mut NoGlobalCap).unwrap();
        let ack = c.poll_packet(t0 + Duration::from_millis(10), 2).unwrap();
        s.on_packet(t0 + Duration::from_millis(10), 2, &ack, &mut NoGlobalCap)
            .unwrap();
        assert!(drain(&mut s).contains(&ConnEvent::Delivered(tok)));
        assert!(s.srtt().is_some());
        // Client may not send snapshots.
        assert!(c.send_chunk(&snap, false).is_err());
    }

    #[test]
    fn overload_drops_unreliable_not_queues() {
        let mut s = Connection::new(ConnectionConfig::server());
        let t0 = Instant::now();
        let records = vec![0u8; 1000];
        let mut tokens = Vec::new();
        for _ in 0..40 {
            let snap = Chunk::Snapshot(vn_proto::vnp::SnapshotChunk {
                tick: 1,
                count: 1,
                records: &records,
            });
            tokens.push(s.send_chunk(&snap, true).unwrap().unwrap());
        }
        let mut sent = 0;
        let mut seq = 0;
        while s.poll_packet(t0, seq).is_some() {
            sent += 1;
            seq += 1;
        }
        s.end_flush();
        // 32 KB/s cap with a 3.2 KB burst: only a few fit; the rest are reported lost, not queued.
        assert!(sent < 10, "sent {sent}");
        let lost = drain(&mut s)
            .into_iter()
            .filter(|e| matches!(e, ConnEvent::Lost(_)))
            .count();
        assert_eq!(lost + sent, 40);
    }

    #[test]
    fn ack_only_packets_do_not_ping_pong() {
        let mut p = Pair::new();
        let t0 = Instant::now();
        p.s.send_reliable(ChannelId::Control, b"hi").unwrap();
        p.step(t0, |_| false, |_| false);
        let before = (p.s.stats().packets_sent, p.c.stats().packets_sent);
        for i in 1..10u64 {
            p.step(t0 + Duration::from_millis(i * 10), |_| false, |_| false);
        }
        let after = (p.s.stats().packets_sent, p.c.stats().packets_sent);
        assert_eq!(before, after, "idle connection must go quiet");
    }
}
