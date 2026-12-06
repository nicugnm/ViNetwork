// SPDX-License-Identifier: MIT OR Apache-2.0
//! VNP: the ViNetwork packet layout inside a netcode payload (ADR-0002 rev 4 §D5).
//!
//! ```text
//! VNP header: | ack u16 | ack_bits u32 | ack_delay u8 (0.25 ms) | flags u8 (b0 time-sync, b1 budget, b2-7 = 0) | chunks… |
//! chunk:      | type u8 | len varint (1-2 B) | body |
//! ```
//!
//! The packet's own sequence is the netcode sequence (see [`crate::ack`]). Chunk types `0x01..=0x09` are defined
//! here; `0x80..=0xFF` are optional extensions a receiver skips; any other type is a protocol violation
//! (disconnect). Parsing is direction-aware: a chunk or channel the sender may not use is refused, so a client
//! can never inject server-only chunk kinds (SNAPSHOT, PROXY, PATH challenge) and the server never accepts
//! client BULK.
//!
//! Every decoder is bounded and panic-free (ADR-0001 §4 I0); [`MAX_CHUNKS_PER_PACKET`] caps per-packet work.

use vn_types::{Reader, Writer};

use crate::bits::{BitReader, BitWriter};
use crate::channel::{ChannelId, Delivery, Direction};
use crate::error::ProtoError;
use crate::fragment::FragmentHeader;
use crate::netcode::MAX_PAYLOAD_BYTES;

/// Size of the VNP header.
pub const VNP_HEADER_BYTES: usize = 8;
/// Largest chunk body length the 2-byte varint can express (and more than any payload holds).
pub const MAX_CHUNK_BODY: usize = 0x3FFF;
/// Chunks per packet cap [INVENTED]: bounds per-packet work on hostile input.
pub const MAX_CHUNKS_PER_PACKET: usize = 64;
/// Units of `ack_delay` in microseconds (0.25 ms).
pub const ACK_DELAY_UNIT_US: u32 = 250;

/// Chunk type codes (§D5).
pub mod chunk_type {
    /// Reliable message or fragment.
    pub const RELIABLE: u8 = 0x01;
    /// Unreliable sequenced message.
    pub const UNREL_SEQ: u8 = 0x02;
    /// Snapshot (S→C).
    pub const SNAPSHOT: u8 = 0x03;
    /// Far-tier proxies (S→C).
    pub const PROXY: u8 = 0x04;
    /// Owner updates (C→S).
    pub const OWNER: u8 = 0x05;
    /// Input (C→S).
    pub const INPUT: u8 = 0x06;
    /// Time sync (both).
    pub const TIMESYNC: u8 = 0x07;
    /// Budget (both).
    pub const BUDGET: u8 = 0x08;
    /// Path validation (both; candidates only).
    pub const PATH: u8 = 0x09;
    /// Selective-forwarded voice chunk (ADR-0011 §D4, both directions, unreliable, opaque validated Opus payloads).
    pub const VOICE: u8 = 0x0A;
    /// First optional extension type.
    pub const EXTENSION_MIN: u8 = 0x80;
}

/// Maximum bytes of a single `0x0A VOICE` chunk body (ADR-0011 §D4; fits inside one UDP MTU payload).
pub const MAX_VOICE_CHUNK_BYTES: usize = 1024;

/// VNP header flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VnpFlags(u8);

impl VnpFlags {
    /// b0: the packet carries time-sync data.
    pub const TIME_SYNC: u8 = 0b01;
    /// b1: the packet carries budget data.
    pub const BUDGET: u8 = 0b10;
    const RESERVED: u8 = !(Self::TIME_SYNC | Self::BUDGET);

    /// Validates reserved bits (b2-7 must be zero).
    pub const fn new(bits: u8) -> Result<Self, ProtoError> {
        if bits & Self::RESERVED != 0 {
            return Err(ProtoError::Invalid("VNP flags"));
        }
        Ok(Self(bits))
    }

    /// Raw bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// True when every bit of `mask` is set.
    pub const fn has(self, mask: u8) -> bool {
        self.0 & mask == mask
    }
}

/// The VNP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VnpHeader {
    /// Low 16 bits of the most recent packet sequence received from the peer.
    pub ack: u16,
    /// Bit *i*: packet `ack − 1 − i` was received.
    pub ack_bits: u32,
    /// Time between receiving `ack` and sending this packet, in 0.25 ms units (saturating at 63.75 ms).
    pub ack_delay: u8,
    /// Flags.
    pub flags: VnpFlags,
}

impl VnpHeader {
    /// Encodes the header.
    pub fn encode(&self, w: &mut Writer) -> Result<(), ProtoError> {
        w.write_u16(self.ack)?;
        w.write_u32(self.ack_bits)?;
        w.write_u8(self.ack_delay)?;
        w.write_u8(self.flags.bits())?;
        Ok(())
    }

    /// Decodes the header.
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            ack: r.read_u16()?,
            ack_bits: r.read_u32()?,
            ack_delay: r.read_u8()?,
            flags: VnpFlags::new(r.read_u8()?)?,
        })
    }

    /// `ack_delay` as microseconds.
    pub const fn ack_delay_us(&self) -> u32 {
        (self.ack_delay as u32).saturating_mul(ACK_DELAY_UNIT_US)
    }

    /// Converts a delay to header units (saturating).
    pub fn ack_delay_from_us(us: u64) -> u8 {
        u8::try_from(us.checked_div(u64::from(ACK_DELAY_UNIT_US)).unwrap_or(0)).unwrap_or(u8::MAX)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Chunk bodies
// ---------------------------------------------------------------------------------------------------------------

/// `0x01 RELIABLE`: `ch u8 (b7 frag), msg_seq u16, [frag_id u16, idx u8, count u8], data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReliableChunk<'a> {
    /// Channel (reliable channels only).
    pub channel: ChannelId,
    /// Per-channel reliable unit sequence.
    pub msg_seq: u16,
    /// Present for fragments.
    pub fragment: Option<FragmentHeader>,
    /// Message bytes or fragment bytes.
    pub data: &'a [u8],
}

/// `0x02 UNREL_SEQ`: `ch u8, seq u16, data`; latest wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreliableSeqChunk<'a> {
    /// Channel (unreliable channels only).
    pub channel: ChannelId,
    /// Per-channel sequence.
    pub seq: u16,
    /// Message bytes.
    pub data: &'a [u8],
}

/// `0x03 SNAPSHOT` envelope: `tick u32, n u8`, then `n` bit-packed records owned by `vn-repl` (record header:
/// [`crate::snapshot::SnapshotRecordHeader`]). Never fragmented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotChunk<'a> {
    /// Server tick (wire form).
    pub tick: u32,
    /// Number of records.
    pub count: u8,
    /// Bit-packed records (opaque here).
    pub records: &'a [u8],
}

/// `0x04 PROXY`: `n u8`, then `n` × 67-bit [`crate::snapshot::ProxyEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyChunk<'a> {
    /// Number of entries.
    pub count: u8,
    /// Bit-packed entries (validated at parse time).
    pub entries: &'a [u8],
}

impl ProxyChunk<'_> {
    /// Decodes the entries (already validated when the chunk was parsed).
    pub fn iter(&self) -> impl Iterator<Item = crate::snapshot::ProxyEntry> + '_ {
        let mut r = BitReader::new(self.entries);
        (0..self.count).map_while(move |_| crate::snapshot::ProxyEntry::read(&mut r).ok())
    }
}

/// `0x05 OWNER` envelope: `n u8`, then `n` records, each a [`crate::snapshot::OwnerRecordHeader`] followed by a
/// bit-packed record owned by `vn-repl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerChunk<'a> {
    /// Number of records.
    pub count: u8,
    /// Bit-packed records (opaque here).
    pub records: &'a [u8],
}

/// `0x06 INPUT`: `aim 2×12b, camera fwd 2×10b, buttons u16` (60 bits in 8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InputChunk {
    /// Aim, quantised (12 bits each).
    pub aim: [u16; 2],
    /// Camera forward, quantised (10 bits each; ≤ 5 Hz).
    pub camera_fwd: [u16; 2],
    /// Button bits.
    pub buttons: u16,
}

/// Size of an INPUT body.
pub const INPUT_BODY_BYTES: usize = 8;

impl InputChunk {
    fn encode(&self, w: &mut Writer) -> Result<(), ProtoError> {
        let mut b = BitWriter::new(INPUT_BODY_BYTES);
        b.write(u64::from(self.aim[0]), 12)?;
        b.write(u64::from(self.aim[1]), 12)?;
        b.write(u64::from(self.camera_fwd[0]), 10)?;
        b.write(u64::from(self.camera_fwd[1]), 10)?;
        b.write(u64::from(self.buttons), 16)?;
        w.write_raw(b.as_slice())?;
        Ok(())
    }

    fn decode(body: &[u8]) -> Result<Self, ProtoError> {
        if body.len() != INPUT_BODY_BYTES {
            return Err(ProtoError::BadSize {
                what: "INPUT",
                len: body.len(),
            });
        }
        let mut r = BitReader::new(body);
        let out = Self {
            aim: [r.read(12)? as u16, r.read(12)? as u16],
            camera_fwd: [r.read(10)? as u16, r.read(10)? as u16],
            buttons: r.read(16)? as u16,
        };
        r.finish()?;
        Ok(out)
    }
}

/// `0x07 TIMESYNC`: `client_time u32 µs, server_tick u32, tick_phase u16`, then S→C `path_token u32` or
/// C→S `interp_delay u8 (2 ms), echo u32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSync {
    /// Server to client.
    ServerToClient {
        /// Echo of the client's clock (µs).
        client_time_us: u32,
        /// Server tick.
        server_tick: u32,
        /// Phase within the tick.
        tick_phase: u16,
        /// Random per-path liveness token the client echoes (§D2.5 step 5).
        path_token: u32,
    },
    /// Client to server.
    ClientToServer {
        /// Client clock (µs).
        client_time_us: u32,
        /// Last server tick seen.
        server_tick: u32,
        /// Phase within the tick.
        tick_phase: u16,
        /// Interpolation delay in 2 ms units (the server clamps to 66-200 ms, V8).
        interp_delay: u8,
        /// Echo of the last `path_token`.
        echo: u32,
    },
}

/// Body sizes of TIMESYNC per direction.
pub const TIMESYNC_S2C_BYTES: usize = 14;
/// Body size of a C→S TIMESYNC.
pub const TIMESYNC_C2S_BYTES: usize = 15;

impl TimeSync {
    /// Interpolation delay in ms clamped to 66..=200 (§D7, V8); `None` for the server direction.
    pub fn clamped_interp_delay_ms(&self) -> Option<u16> {
        match self {
            TimeSync::ClientToServer { interp_delay, .. } => {
                Some(u16::from(*interp_delay).saturating_mul(2).clamp(66, 200))
            }
            TimeSync::ServerToClient { .. } => None,
        }
    }

    /// Decodes a TIMESYNC body sent by `sender` (the body a `vn-net` `Chunk` event carries), exactly as the packet
    /// walk does: the size must match the direction.
    pub fn decode(sender: Direction, body: &[u8]) -> Result<Self, ProtoError> {
        match parse_chunk_body(chunk_type::TIMESYNC, body, sender)? {
            Chunk::TimeSync(t) => Ok(t),
            _ => Err(ProtoError::Invalid("TIMESYNC")),
        }
    }
}

impl Budget {
    /// Decodes a BUDGET body sent by `sender`; the size must match the direction.
    pub fn decode(sender: Direction, body: &[u8]) -> Result<Self, ProtoError> {
        match parse_chunk_body(chunk_type::BUDGET, body, sender)? {
            Chunk::Budget(b) => Ok(b),
            _ => Err(ProtoError::Invalid("BUDGET")),
        }
    }
}

/// `0x08 BUDGET`: S→C `down_Bps u16 (×16), up_hz u8`; C→S capacity hint `K u16` [INVENTED width].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    /// Server to client.
    ServerToClient {
        /// Downstream budget in units of 16 B/s.
        down_bps_div16: u16,
        /// Owner update rate the client may use.
        up_hz: u8,
    },
    /// Client to server.
    ClientToServer {
        /// Reported entity capacity K (clamped to the adapter class by the server, L2).
        capacity_k: u16,
    },
}

/// `0x09 PATH` kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PathKind {
    /// 0: challenge (S→C, to a candidate path).
    Challenge = 0,
    /// 1: response (C→S, from the candidate path).
    Response = 1,
}

/// `0x09 PATH`: `kind u8, rebind_id u64, value u64` (§D2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PathChunk {
    /// Challenge or response.
    pub kind: PathKind,
    /// The REBIND this belongs to.
    pub rebind_id: u64,
    /// 64-bit CSPRNG challenge value (F14).
    pub value: u64,
}

/// Size of a PATH body.
pub const PATH_BODY_BYTES: usize = 17;

/// One parsed chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chunk<'a> {
    /// `0x01`.
    Reliable(ReliableChunk<'a>),
    /// `0x02`.
    UnreliableSeq(UnreliableSeqChunk<'a>),
    /// `0x03`.
    Snapshot(SnapshotChunk<'a>),
    /// `0x04`.
    Proxy(ProxyChunk<'a>),
    /// `0x05`.
    Owner(OwnerChunk<'a>),
    /// `0x06`.
    Input(InputChunk),
    /// `0x07`.
    TimeSync(TimeSync),
    /// `0x08`.
    Budget(Budget),
    /// `0x09`.
    Path(PathChunk),
    /// `0x0A`: ADR-0011 voice frames (both directions; `1..=MAX_VOICE_CHUNK_BYTES`).
    Voice(&'a [u8]),
    /// `0x80..=0xFF`: optional extension, skipped by receivers that do not know it.
    Extension {
        /// Chunk type.
        ty: u8,
        /// Body.
        body: &'a [u8],
    },
}

impl Chunk<'_> {
    /// The chunk type code.
    pub const fn type_code(&self) -> u8 {
        match self {
            Chunk::Reliable(_) => chunk_type::RELIABLE,
            Chunk::UnreliableSeq(_) => chunk_type::UNREL_SEQ,
            Chunk::Snapshot(_) => chunk_type::SNAPSHOT,
            Chunk::Proxy(_) => chunk_type::PROXY,
            Chunk::Owner(_) => chunk_type::OWNER,
            Chunk::Input(_) => chunk_type::INPUT,
            Chunk::TimeSync(_) => chunk_type::TIMESYNC,
            Chunk::Budget(_) => chunk_type::BUDGET,
            Chunk::Path(_) => chunk_type::PATH,
            Chunk::Voice(_) => chunk_type::VOICE,
            Chunk::Extension { ty, .. } => *ty,
        }
    }

    /// Encoded body length.
    pub fn body_len(&self) -> usize {
        match self {
            Chunk::Reliable(c) => {
                let frag = if c.fragment.is_some() { 4 } else { 0 };
                3usize.saturating_add(frag).saturating_add(c.data.len())
            }
            Chunk::UnreliableSeq(c) => 3usize.saturating_add(c.data.len()),
            Chunk::Snapshot(c) => 5usize.saturating_add(c.records.len()),
            Chunk::Proxy(c) => 1usize.saturating_add(c.entries.len()),
            Chunk::Owner(c) => 1usize.saturating_add(c.records.len()),
            Chunk::Input(_) => INPUT_BODY_BYTES,
            Chunk::TimeSync(TimeSync::ServerToClient { .. }) => TIMESYNC_S2C_BYTES,
            Chunk::TimeSync(TimeSync::ClientToServer { .. }) => TIMESYNC_C2S_BYTES,
            Chunk::Budget(Budget::ServerToClient { .. }) => 3,
            Chunk::Budget(Budget::ClientToServer { .. }) => 2,
            Chunk::Path(_) => PATH_BODY_BYTES,
            Chunk::Voice(b) => b.len(),
            Chunk::Extension { body, .. } => body.len(),
        }
    }

    /// Encoded length including type and length prefix.
    pub fn encoded_len(&self) -> usize {
        chunk_overhead(self.body_len()).saturating_add(self.body_len())
    }

    /// Checks the chunk may be sent by `sender` (the same rules the parser enforces).
    pub fn check_direction(&self, sender: Direction) -> Result<(), ProtoError> {
        let ty = self.type_code();
        let deny = |why| Err(ProtoError::ChunkNotAllowed { chunk: ty, why });
        match self {
            Chunk::Reliable(c) => check_channel(ty, c.channel, sender, true),
            Chunk::UnreliableSeq(c) => check_channel(ty, c.channel, sender, false),
            Chunk::Snapshot(_) | Chunk::Proxy(_) if sender != Direction::ServerToClient => {
                deny("server to client only")
            }
            Chunk::Owner(_) | Chunk::Input(_) if sender != Direction::ClientToServer => {
                deny("client to server only")
            }
            Chunk::TimeSync(TimeSync::ServerToClient { .. })
            | Chunk::Budget(Budget::ServerToClient { .. })
                if sender != Direction::ServerToClient =>
            {
                deny("server variant from client")
            }
            Chunk::TimeSync(TimeSync::ClientToServer { .. })
            | Chunk::Budget(Budget::ClientToServer { .. })
                if sender != Direction::ClientToServer =>
            {
                deny("client variant from server")
            }
            Chunk::Path(p) => match (p.kind, sender) {
                (PathKind::Challenge, Direction::ServerToClient)
                | (PathKind::Response, Direction::ClientToServer) => Ok(()),
                _ => deny("path kind not allowed in this direction"),
            },
            _ => Ok(()),
        }
    }

    /// Writes type, length and body.
    pub fn encode(&self, w: &mut Writer) -> Result<(), ProtoError> {
        let body_len = self.body_len();
        if body_len > MAX_CHUNK_BODY {
            return Err(ProtoError::MessageTooLarge {
                len: body_len,
                max: MAX_CHUNK_BODY,
            });
        }
        w.write_u8(self.type_code())?;
        w.write_varint_u64(body_len as u64)?;
        match self {
            Chunk::Reliable(c) => {
                let frag_bit = if c.fragment.is_some() { 0x80 } else { 0 };
                w.write_u8(c.channel as u8 | frag_bit)?;
                w.write_u16(c.msg_seq)?;
                if let Some(f) = c.fragment {
                    w.write_u16(f.frag_id)?;
                    w.write_u8(f.index)?;
                    w.write_u8(f.count)?;
                }
                w.write_raw(c.data)?;
            }
            Chunk::UnreliableSeq(c) => {
                w.write_u8(c.channel as u8)?;
                w.write_u16(c.seq)?;
                w.write_raw(c.data)?;
            }
            Chunk::Snapshot(c) => {
                w.write_u32(c.tick)?;
                w.write_u8(c.count)?;
                w.write_raw(c.records)?;
            }
            Chunk::Proxy(c) => {
                w.write_u8(c.count)?;
                w.write_raw(c.entries)?;
            }
            Chunk::Owner(c) => {
                w.write_u8(c.count)?;
                w.write_raw(c.records)?;
            }
            Chunk::Input(c) => c.encode(w)?,
            Chunk::TimeSync(TimeSync::ServerToClient {
                client_time_us,
                server_tick,
                tick_phase,
                path_token,
            }) => {
                w.write_u32(*client_time_us)?;
                w.write_u32(*server_tick)?;
                w.write_u16(*tick_phase)?;
                w.write_u32(*path_token)?;
            }
            Chunk::TimeSync(TimeSync::ClientToServer {
                client_time_us,
                server_tick,
                tick_phase,
                interp_delay,
                echo,
            }) => {
                w.write_u32(*client_time_us)?;
                w.write_u32(*server_tick)?;
                w.write_u16(*tick_phase)?;
                w.write_u8(*interp_delay)?;
                w.write_u32(*echo)?;
            }
            Chunk::Budget(Budget::ServerToClient {
                down_bps_div16,
                up_hz,
            }) => {
                w.write_u16(*down_bps_div16)?;
                w.write_u8(*up_hz)?;
            }
            Chunk::Budget(Budget::ClientToServer { capacity_k }) => {
                w.write_u16(*capacity_k)?;
            }
            Chunk::Path(p) => {
                w.write_u8(p.kind as u8)?;
                w.write_u64(p.rebind_id)?;
                w.write_u64(p.value)?;
            }
            Chunk::Voice(body) => {
                if body.is_empty() || body.len() > MAX_VOICE_CHUNK_BYTES {
                    return Err(ProtoError::MessageTooLarge {
                        len: body.len(),
                        max: MAX_VOICE_CHUNK_BYTES,
                    });
                }
                w.write_raw(body)?;
            }
            Chunk::Extension { ty, body } => {
                if *ty < chunk_type::EXTENSION_MIN {
                    return Err(ProtoError::Invalid("extension chunk type"));
                }
                w.write_raw(body)?;
            }
        }
        Ok(())
    }
}

/// Bytes of type + length prefix for a body of `body_len`.
pub const fn chunk_overhead(body_len: usize) -> usize {
    if body_len < 0x80 { 2 } else { 3 }
}

fn check_channel(
    ty: u8,
    channel: ChannelId,
    sender: Direction,
    reliable: bool,
) -> Result<(), ProtoError> {
    let spec = channel.spec();
    if !spec.allowed.permits(sender) {
        return Err(ProtoError::ChunkNotAllowed {
            chunk: ty,
            why: "channel not allowed in this direction",
        });
    }
    let ok = if reliable {
        spec.delivery.is_reliable()
    } else {
        matches!(
            spec.delivery,
            Delivery::UnreliableSequenced | Delivery::Snapshot
        )
    };
    if !ok {
        return Err(ProtoError::ChunkNotAllowed {
            chunk: ty,
            why: "channel delivery does not match chunk",
        });
    }
    Ok(())
}

/// Parses one chunk body of type `ty` sent by `sender`, with the validation the packet walk applies (sizes,
/// direction, channel rules). This is how consumers read the bodies `vn-net` hands up in `Chunk` events
/// (OWNER, INPUT, TIMESYNC, BUDGET) instead of reading byte offsets; a body above [`MAX_PAYLOAD_BYTES`] is refused
/// before any parsing.
pub fn parse_chunk_body<'a>(
    ty: u8,
    body: &'a [u8],
    sender: Direction,
) -> Result<Chunk<'a>, ProtoError> {
    if body.len() > MAX_PAYLOAD_BYTES {
        return Err(ProtoError::BadSize {
            what: "chunk body",
            len: body.len(),
        });
    }
    parse_body(ty, body, sender)
}

fn parse_body<'a>(ty: u8, body: &'a [u8], sender: Direction) -> Result<Chunk<'a>, ProtoError> {
    let chunk = match ty {
        chunk_type::RELIABLE => {
            let mut r = Reader::new(body);
            let ch = r.read_u8()?;
            if ch & 0x78 != 0 {
                return Err(ProtoError::BadChannel(ch));
            }
            let channel = ChannelId::from_u8(ch & 0x07)?;
            let msg_seq = r.read_u16()?;
            let fragment = if ch & 0x80 != 0 {
                Some(FragmentHeader {
                    frag_id: r.read_u16()?,
                    index: r.read_u8()?,
                    count: r.read_u8()?,
                })
            } else {
                None
            };
            let data = r.read_slice(r.remaining())?;
            Chunk::Reliable(ReliableChunk {
                channel,
                msg_seq,
                fragment,
                data,
            })
        }
        chunk_type::UNREL_SEQ => {
            let mut r = Reader::new(body);
            let ch = r.read_u8()?;
            let channel = ChannelId::from_u8(ch)?;
            let seq = r.read_u16()?;
            let data = r.read_slice(r.remaining())?;
            Chunk::UnreliableSeq(UnreliableSeqChunk { channel, seq, data })
        }
        chunk_type::SNAPSHOT => {
            let mut r = Reader::new(body);
            let tick = r.read_u32()?;
            let count = r.read_u8()?;
            let records = r.read_slice(r.remaining())?;
            if count == 0 && !records.is_empty() {
                return Err(ProtoError::Invalid("SNAPSHOT records without count"));
            }
            Chunk::Snapshot(SnapshotChunk {
                tick,
                count,
                records,
            })
        }
        chunk_type::PROXY => {
            let (&count, entries) = body.split_first().ok_or(ProtoError::BadSize {
                what: "PROXY",
                len: 0,
            })?;
            let expected = (usize::from(count) * crate::snapshot::PROXY_ENTRY_BITS).div_ceil(8);
            if entries.len() != expected {
                return Err(ProtoError::BadSize {
                    what: "PROXY",
                    len: body.len(),
                });
            }
            let mut r = BitReader::new(entries);
            for _ in 0..count {
                crate::snapshot::ProxyEntry::read(&mut r)?;
            }
            r.finish()?;
            Chunk::Proxy(ProxyChunk { count, entries })
        }
        chunk_type::OWNER => {
            let (&count, records) = body.split_first().ok_or(ProtoError::BadSize {
                what: "OWNER",
                len: 0,
            })?;
            if count == 0 && !records.is_empty() {
                return Err(ProtoError::Invalid("OWNER records without count"));
            }
            Chunk::Owner(OwnerChunk { count, records })
        }
        chunk_type::INPUT => Chunk::Input(InputChunk::decode(body)?),
        chunk_type::TIMESYNC => {
            let mut r = Reader::new(body);
            let client_time_us = r.read_u32()?;
            let server_tick = r.read_u32()?;
            let tick_phase = r.read_u16()?;
            let ts = match sender {
                Direction::ServerToClient => TimeSync::ServerToClient {
                    client_time_us,
                    server_tick,
                    tick_phase,
                    path_token: r.read_u32()?,
                },
                Direction::ClientToServer => TimeSync::ClientToServer {
                    client_time_us,
                    server_tick,
                    tick_phase,
                    interp_delay: r.read_u8()?,
                    echo: r.read_u32()?,
                },
            };
            r.finish()?;
            Chunk::TimeSync(ts)
        }
        chunk_type::BUDGET => {
            let mut r = Reader::new(body);
            let b = match sender {
                Direction::ServerToClient => Budget::ServerToClient {
                    down_bps_div16: r.read_u16()?,
                    up_hz: r.read_u8()?,
                },
                Direction::ClientToServer => Budget::ClientToServer {
                    capacity_k: r.read_u16()?,
                },
            };
            r.finish()?;
            Chunk::Budget(b)
        }
        chunk_type::PATH => {
            let mut r = Reader::new(body);
            let kind = match r.read_u8()? {
                0 => PathKind::Challenge,
                1 => PathKind::Response,
                _ => return Err(ProtoError::Invalid("PATH kind")),
            };
            let rebind_id = r.read_u64()?;
            let value = r.read_u64()?;
            r.finish()?;
            Chunk::Path(PathChunk {
                kind,
                rebind_id,
                value,
            })
        }
        chunk_type::VOICE => {
            if body.is_empty() || body.len() > MAX_VOICE_CHUNK_BYTES {
                return Err(ProtoError::MessageTooLarge {
                    len: body.len(),
                    max: MAX_VOICE_CHUNK_BYTES,
                });
            }
            Chunk::Voice(body)
        }
        t if t >= chunk_type::EXTENSION_MIN => Chunk::Extension { ty: t, body },
        t => return Err(ProtoError::UnknownChunk(t)),
    };
    chunk.check_direction(sender)?;
    Ok(chunk)
}

/// Iterates over the chunks of a VNP packet. Yields at most one error, then stops.
#[derive(Debug, Clone)]
pub struct ChunkIter<'a> {
    reader: Reader<'a>,
    sender: Direction,
    count: usize,
    done: bool,
}

impl<'a> Iterator for ChunkIter<'a> {
    type Item = Result<Chunk<'a>, ProtoError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.reader.is_empty() {
            return None;
        }
        let result = self.next_inner();
        if result.is_err() {
            self.done = true;
        }
        Some(result)
    }
}

impl<'a> ChunkIter<'a> {
    fn next_inner(&mut self) -> Result<Chunk<'a>, ProtoError> {
        self.next_raw_inner().map(|(c, _)| c)
    }

    fn next_raw_inner(&mut self) -> Result<(Chunk<'a>, &'a [u8]), ProtoError> {
        if self.count >= MAX_CHUNKS_PER_PACKET {
            return Err(ProtoError::TooManyChunks {
                max: MAX_CHUNKS_PER_PACKET,
            });
        }
        self.count = self.count.saturating_add(1);
        let ty = self.reader.read_u8()?;
        let len = self.reader.read_len(MAX_CHUNK_BODY)?;
        let body = self.reader.read_slice(len)?;
        Ok((parse_body(ty, body, self.sender)?, body))
    }

    /// Like [`Iterator::next`], but also returns the raw (validated) chunk body, so a receiver can hand it on
    /// without re-encoding.
    pub fn next_with_body(&mut self) -> Option<Result<(Chunk<'a>, &'a [u8]), ProtoError>> {
        if self.done || self.reader.is_empty() {
            return None;
        }
        let result = self.next_raw_inner();
        if result.is_err() {
            self.done = true;
        }
        Some(result)
    }
}

/// Parses a VNP packet sent by `sender`: header, then a lazy chunk iterator. Collect or walk the iterator to the
/// end to validate the whole packet; the first error ends it.
pub fn parse_packet(
    payload: &[u8],
    sender: Direction,
) -> Result<(VnpHeader, ChunkIter<'_>), ProtoError> {
    if payload.len() < VNP_HEADER_BYTES || payload.len() > MAX_PAYLOAD_BYTES {
        return Err(ProtoError::BadSize {
            what: "VNP packet",
            len: payload.len(),
        });
    }
    let mut reader = Reader::new(payload);
    let header = VnpHeader::decode(&mut reader)?;
    Ok((
        header,
        ChunkIter {
            reader,
            sender,
            count: 0,
            done: false,
        },
    ))
}

/// Builds one VNP packet of at most [`MAX_PAYLOAD_BYTES`].
#[derive(Debug, Clone)]
pub struct PacketWriter {
    w: Writer,
    sender: Direction,
    chunks: usize,
}

impl PacketWriter {
    /// Starts a packet with `header`, sent by `sender`.
    pub fn new(header: &VnpHeader, sender: Direction) -> Result<Self, ProtoError> {
        Self::with_limit(header, sender, MAX_PAYLOAD_BYTES)
    }

    /// Starts a packet with a smaller size limit (e.g. for PATH challenges).
    pub fn with_limit(
        header: &VnpHeader,
        sender: Direction,
        limit: usize,
    ) -> Result<Self, ProtoError> {
        let mut w =
            Writer::with_capacity(limit.min(MAX_PAYLOAD_BYTES), limit.min(MAX_PAYLOAD_BYTES));
        header.encode(&mut w)?;
        Ok(Self {
            w,
            sender,
            chunks: 0,
        })
    }

    /// Bytes still free.
    pub fn remaining(&self) -> usize {
        self.w.limit().saturating_sub(self.w.len())
    }

    /// Bytes written.
    pub fn len(&self) -> usize {
        self.w.len()
    }

    /// True when only the header was written.
    pub fn is_empty(&self) -> bool {
        self.chunks == 0
    }

    /// Number of chunks written.
    pub fn chunk_count(&self) -> usize {
        self.chunks
    }

    /// Appends `chunk` if it fits; returns `Ok(false)` when it does not fit or the chunk cap is reached.
    pub fn push(&mut self, chunk: &Chunk<'_>) -> Result<bool, ProtoError> {
        chunk.check_direction(self.sender)?;
        if self.chunks >= MAX_CHUNKS_PER_PACKET || chunk.encoded_len() > self.remaining() {
            return Ok(false);
        }
        chunk.encode(&mut self.w)?;
        self.chunks = self.chunks.saturating_add(1);
        Ok(true)
    }

    /// Appends a chunk previously encoded with [`encode_chunk`] (type, length and body). The bytes are
    /// re-validated (framing and direction), so a caller cannot smuggle in a malformed chunk. Returns `Ok(false)`
    /// when it does not fit.
    pub fn push_encoded(&mut self, encoded: &[u8]) -> Result<bool, ProtoError> {
        let mut r = Reader::new(encoded);
        let ty = r.read_u8()?;
        let len = r.read_len(MAX_CHUNK_BODY)?;
        let body = r.read_slice(len)?;
        r.finish()?;
        parse_body(ty, body, self.sender)?;
        if self.chunks >= MAX_CHUNKS_PER_PACKET || encoded.len() > self.remaining() {
            return Ok(false);
        }
        self.w.write_raw(encoded)?;
        self.chunks = self.chunks.saturating_add(1);
        Ok(true)
    }

    /// The packet bytes.
    pub fn finish(self) -> Vec<u8> {
        self.w.into_vec()
    }
}

/// Encodes one chunk (type, length, body) after checking it may be sent by `sender`.
pub fn encode_chunk(chunk: &Chunk<'_>, sender: Direction) -> Result<Vec<u8>, ProtoError> {
    chunk.check_direction(sender)?;
    let mut w = Writer::new(chunk.encoded_len());
    chunk.encode(&mut w)?;
    Ok(w.into_vec())
}

/// Largest `data` length of a reliable chunk that fits an empty packet.
pub const fn max_reliable_data(fragment: bool) -> usize {
    let frag = if fragment { 4 } else { 0 };
    MAX_PAYLOAD_BYTES
        .saturating_sub(VNP_HEADER_BYTES)
        .saturating_sub(3 + 3)
        .saturating_sub(frag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fragment::FRAGMENT_SIZE;
    use proptest::prelude::*;

    fn hdr() -> VnpHeader {
        VnpHeader {
            ack: 7,
            ack_bits: 0xF0F0_0001,
            ack_delay: 4,
            flags: VnpFlags::new(VnpFlags::TIME_SYNC).unwrap(),
        }
    }

    fn sample_chunks_s2c() -> Vec<Chunk<'static>> {
        vec![
            Chunk::Reliable(ReliableChunk {
                channel: ChannelId::Control,
                msg_seq: 1,
                fragment: None,
                data: b"hello",
            }),
            Chunk::Reliable(ReliableChunk {
                channel: ChannelId::Bulk,
                msg_seq: 9,
                fragment: Some(FragmentHeader {
                    frag_id: 3,
                    index: 1,
                    count: 4,
                }),
                data: &[1, 2, 3],
            }),
            Chunk::Snapshot(SnapshotChunk {
                tick: 1000,
                count: 2,
                records: &[0xAB, 0xCD],
            }),
            Chunk::TimeSync(TimeSync::ServerToClient {
                client_time_us: 1,
                server_tick: 2,
                tick_phase: 3,
                path_token: 4,
            }),
            Chunk::Budget(Budget::ServerToClient {
                down_bps_div16: 2048,
                up_hz: 20,
            }),
            Chunk::Path(PathChunk {
                kind: PathKind::Challenge,
                rebind_id: 5,
                value: 6,
            }),
            Chunk::Extension {
                ty: 0x90,
                body: &[9, 9],
            },
        ]
    }

    #[test]
    fn round_trip_s2c() {
        let mut pw = PacketWriter::new(&hdr(), Direction::ServerToClient).unwrap();
        let chunks = sample_chunks_s2c();
        for c in &chunks {
            assert!(pw.push(c).unwrap());
        }
        let bytes = pw.finish();
        let (h, it) = parse_packet(&bytes, Direction::ServerToClient).unwrap();
        assert_eq!(h, hdr());
        let parsed: Vec<_> = it.collect::<Result<_, _>>().unwrap();
        assert_eq!(parsed, chunks);
    }

    #[test]
    fn direction_rules() {
        // A client may not send BULK, SNAPSHOT or a PATH challenge; the server may not send CLAIMS or INPUT.
        let mut pw = PacketWriter::new(&hdr(), Direction::ClientToServer).unwrap();
        for c in sample_chunks_s2c().iter().skip(1).take(5) {
            assert!(pw.push(c).is_err(), "{c:?}");
        }
        let claims = Chunk::Reliable(ReliableChunk {
            channel: ChannelId::Claims,
            msg_seq: 0,
            fragment: None,
            data: b"x",
        });
        let mut sw = PacketWriter::new(&hdr(), Direction::ServerToClient).unwrap();
        assert!(sw.push(&claims).is_err());
        assert!(sw.push(&Chunk::Input(InputChunk::default())).is_err());
        // Parser enforces the same: hand-craft a client packet carrying a SNAPSHOT.
        let mut w = Writer::new(1200);
        hdr().encode(&mut w).unwrap();
        Chunk::Snapshot(SnapshotChunk {
            tick: 1,
            count: 0,
            records: &[],
        })
        .encode(&mut w)
        .unwrap();
        let bytes = w.into_vec();
        let (_, mut it) = parse_packet(&bytes, Direction::ClientToServer).unwrap();
        assert!(matches!(
            it.next(),
            Some(Err(ProtoError::ChunkNotAllowed { .. }))
        ));
        assert!(it.next().is_none());
    }

    #[test]
    fn unknown_chunks() {
        let mut bytes = Vec::new();
        let mut w = Writer::new(1200);
        hdr().encode(&mut w).unwrap();
        bytes.extend_from_slice(w.as_slice());
        bytes.extend_from_slice(&[0x85, 0x01, 0xEE]); // extension: skipped
        bytes.extend_from_slice(&[0x0B, 0x00]); // unknown required: violation
        let (_, it) = parse_packet(&bytes, Direction::ClientToServer).unwrap();
        let v: Vec<_> = it.collect();
        assert!(matches!(v[0], Ok(Chunk::Extension { ty: 0x85, .. })));
        assert_eq!(v[1], Err(ProtoError::UnknownChunk(0x0B)));
    }

    #[test]
    fn voice_chunk_round_trips_both_directions_and_rejects_empty() {
        let payload = [0x11u8, 0x01, 0x00, 0x01, 0x04, 0x48, 0xAA, 0xBB, 0xCC];
        for dir in [Direction::ClientToServer, Direction::ServerToClient] {
            let enc = encode_chunk(&Chunk::Voice(&payload), dir).unwrap();
            let mut pkt = Vec::new();
            let mut w = Writer::new(1200);
            hdr().encode(&mut w).unwrap();
            pkt.extend_from_slice(w.as_slice());
            pkt.extend_from_slice(&enc);
            let (_, mut it) = parse_packet(&pkt, dir).unwrap();
            assert_eq!(it.next().unwrap().unwrap(), Chunk::Voice(&payload));
            assert!(it.next().is_none());
            assert!(encode_chunk(&Chunk::Voice(&[]), dir).is_err());
        }
    }

    #[test]
    fn reserved_bits_rejected() {
        assert!(VnpFlags::new(0b100).is_err());
        let mut bytes = vec![0u8; 8];
        bytes[7] = 0x80;
        assert!(parse_packet(&bytes, Direction::ClientToServer).is_err());
        // reliable channel byte with reserved bits
        let mut p = vec![0u8; 8];
        p.extend_from_slice(&[0x01, 0x03, 0x08, 0x00, 0x00]);
        let (_, mut it) = parse_packet(&p, Direction::ClientToServer).unwrap();
        assert_eq!(it.next(), Some(Err(ProtoError::BadChannel(0x08))));
    }

    #[test]
    fn chunk_cap() {
        let mut p = vec![0u8; 8];
        for _ in 0..(MAX_CHUNKS_PER_PACKET + 1) {
            p.extend_from_slice(&[0x80, 0x00]);
        }
        let (_, it) = parse_packet(&p, Direction::ClientToServer).unwrap();
        let v: Vec<_> = it.collect();
        assert_eq!(v.len(), MAX_CHUNKS_PER_PACKET + 1);
        assert!(v.last().unwrap().is_err());
    }

    #[test]
    fn fragment_fits_one_packet() {
        let data = vec![0u8; FRAGMENT_SIZE];
        let mut pw = PacketWriter::new(&hdr(), Direction::ServerToClient).unwrap();
        let c = Chunk::Reliable(ReliableChunk {
            channel: ChannelId::Bulk,
            msg_seq: 0,
            fragment: Some(FragmentHeader {
                frag_id: 0,
                index: 0,
                count: 2,
            }),
            data: &data,
        });
        assert!(pw.push(&c).unwrap());
        assert!(max_reliable_data(true) >= FRAGMENT_SIZE);
    }

    #[test]
    fn encoded_chunks_and_raw_bodies() {
        let c = Chunk::Path(PathChunk {
            kind: PathKind::Response,
            rebind_id: 1,
            value: 2,
        });
        let enc = encode_chunk(&c, Direction::ClientToServer).unwrap();
        assert!(encode_chunk(&c, Direction::ServerToClient).is_err());
        let mut pw = PacketWriter::new(&hdr(), Direction::ClientToServer).unwrap();
        assert!(pw.push_encoded(&enc).unwrap());
        assert!(pw.push_encoded(&enc[..enc.len() - 1]).is_err());
        let bytes = pw.finish();
        let (_, mut it) = parse_packet(&bytes, Direction::ClientToServer).unwrap();
        let (parsed, body) = it.next_with_body().unwrap().unwrap();
        assert_eq!(parsed, c);
        assert_eq!(body.len(), PATH_BODY_BYTES);
        assert!(it.next_with_body().is_none());
    }

    #[test]
    fn input_round_trip_and_bounds() {
        let i = InputChunk {
            aim: [0xFFF, 1],
            camera_fwd: [0x3FF, 0],
            buttons: 0xBEEF,
        };
        let mut pw = PacketWriter::new(&hdr(), Direction::ClientToServer).unwrap();
        assert!(pw.push(&Chunk::Input(i)).unwrap());
        let b = pw.finish();
        let (_, mut it) = parse_packet(&b, Direction::ClientToServer).unwrap();
        assert_eq!(it.next(), Some(Ok(Chunk::Input(i))));
        let bad = InputChunk {
            aim: [0x1000, 0],
            ..i
        };
        let mut pw = PacketWriter::new(&hdr(), Direction::ClientToServer).unwrap();
        assert!(pw.push(&Chunk::Input(bad)).is_err());
    }

    #[test]
    fn interp_delay_clamped() {
        let t = TimeSync::ClientToServer {
            client_time_us: 0,
            server_tick: 0,
            tick_phase: 0,
            interp_delay: 255,
            echo: 0,
        };
        assert_eq!(t.clamped_interp_delay_ms(), Some(200));
    }

    #[test]
    fn typed_body_decoders_match_the_packet_walk() {
        // C→S TIMESYNC: client_time u32, server_tick u32, tick_phase u16, interp_delay u8, echo u32.
        let mut c2s = Vec::new();
        c2s.extend_from_slice(&7u32.to_le_bytes());
        c2s.extend_from_slice(&9u32.to_le_bytes());
        c2s.extend_from_slice(&3u16.to_le_bytes());
        c2s.push(50);
        c2s.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        let t = TimeSync::decode(Direction::ClientToServer, &c2s).unwrap();
        assert_eq!(
            t,
            TimeSync::ClientToServer {
                client_time_us: 7,
                server_tick: 9,
                tick_phase: 3,
                interp_delay: 50,
                echo: 0xDEAD_BEEF,
            }
        );
        assert_eq!(t.clamped_interp_delay_ms(), Some(100));
        // Wrong direction or size: refused, never read by offset.
        assert!(TimeSync::decode(Direction::ServerToClient, &c2s).is_err());
        assert!(TimeSync::decode(Direction::ClientToServer, &c2s[..14]).is_err());
        let mut long = c2s.clone();
        long.push(0);
        assert!(TimeSync::decode(Direction::ClientToServer, &long).is_err());
        // S→C TIMESYNC carries the path token instead.
        let s2c = [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 4, 0, 0, 0];
        assert_eq!(
            TimeSync::decode(Direction::ServerToClient, &s2c),
            Ok(TimeSync::ServerToClient {
                client_time_us: 1,
                server_tick: 2,
                tick_phase: 3,
                path_token: 4,
            })
        );
        // BUDGET both ways.
        assert_eq!(
            Budget::decode(Direction::ClientToServer, &[64, 0]),
            Ok(Budget::ClientToServer { capacity_k: 64 })
        );
        assert!(Budget::decode(Direction::ClientToServer, &[64, 0, 0]).is_err());
        assert_eq!(
            Budget::decode(Direction::ServerToClient, &[1, 2, 20]),
            Ok(Budget::ServerToClient {
                down_bps_div16: 0x0201,
                up_hz: 20,
            })
        );
        // The generic entry point refuses oversized bodies before parsing.
        let huge = vec![0u8; MAX_PAYLOAD_BYTES + 1];
        assert!(parse_chunk_body(chunk_type::OWNER, &huge, Direction::ClientToServer).is_err());
        assert!(matches!(
            parse_chunk_body(chunk_type::OWNER, &[0], Direction::ClientToServer),
            Ok(Chunk::Owner(_))
        ));
    }

    fn arb_chunk_c2s() -> impl Strategy<Value = (u8, Vec<u8>, u16, u8)> {
        (
            0u8..8,
            proptest::collection::vec(any::<u8>(), 0..64),
            any::<u16>(),
            0u8..4,
        )
    }

    proptest! {
        #[test]
        fn parser_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1300), s2c in any::<bool>()) {
            let dir = if s2c { Direction::ServerToClient } else { Direction::ClientToServer };
            if let Ok((_, it)) = parse_packet(&data, dir) {
                for c in it { let _ = c; }
            }
        }

        #[test]
        fn client_packets_round_trip(items in proptest::collection::vec(arb_chunk_c2s(), 0..16)) {
            let mut owned: Vec<(u8, Vec<u8>, u16, u8)> = items;
            let mut pw = PacketWriter::new(&hdr(), Direction::ClientToServer).unwrap();
            let mut pushed = Vec::new();
            for (ch, data, seq, kind) in owned.drain(..) {
                let data: &'static [u8] = Box::leak(data.into_boxed_slice());
                let c = match kind {
                    0 => Chunk::Reliable(ReliableChunk { channel: [ChannelId::Control, ChannelId::State, ChannelId::Events, ChannelId::ChatUi, ChannelId::Claims][usize::from(ch % 5)], msg_seq: seq, fragment: None, data }),
                    1 => Chunk::UnreliableSeq(UnreliableSeqChunk { channel: ChannelId::OwnerInput, seq, data }),
                    2 => Chunk::Owner(OwnerChunk { count: if data.is_empty() { 0 } else { ch.max(1) }, records: data }),
                    _ => Chunk::Path(PathChunk { kind: PathKind::Response, rebind_id: u64::from(seq), value: u64::from(ch) }),
                };
                if pw.push(&c).unwrap() { pushed.push(c); }
            }
            let bytes = pw.finish();
            let (_, it) = parse_packet(&bytes, Direction::ClientToServer).unwrap();
            let parsed: Vec<_> = it.collect::<Result<_, _>>().unwrap();
            prop_assert_eq!(parsed, pushed);
        }
    }
}
