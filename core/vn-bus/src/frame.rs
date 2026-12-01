// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bus frames (ADR-0002 §D9 data-plane layout, contracts §3.3 B1/B7).
//!
//! ```text
//! | len u32 | type u16 | ver u8 | flags u8 | tick u64 | cell u32 | lease_epoch u32 | to_cell u32 | to_lease_epoch u32 |
//! | traceparent 25 B | [rpc] | body |
//! ```
//!
//! - Little-endian. `len` counts every byte **after** the `len` field, so a frame is `4 + len` bytes and the fixed
//!   header is [`HEADER_LEN`] = 57 bytes (49 before ADR-0003 revision 4.2 added the receiver token).
//! - `flags`: [`FrameFlags::AUTHORITY`] says `(cell, lease_epoch)` is the sender's fencing token (B7); without it both
//!   fields MUST be zero. [`FrameFlags::ADDRESSED`] says `(to_cell, to_lease_epoch)` is the receiving Cell's token
//!   (Cell-addressed types, H6-6); without it both fields MUST be zero. [`FrameFlags::REQUEST`] / [`FrameFlags::RESPONSE`] add the `[rpc]` prefix. Unknown bits and
//!   `REQUEST | RESPONSE` are refused, so every header has exactly one encoding.
//! - `traceparent` is the binary W3C trace context: trace-id 16 B, parent span-id 8 B, trace-flags 1 B (version 00
//!   implied). All zero means "no trace".
//! - `[rpc]` (ViNetwork extension inside the frame, not in ADR-0002's table): a request carries
//!   `corr u64 | deadline_ms u32` (relative remaining budget, `1..=`[`MAX_DEADLINE_MS`], so no clock is shared, B8); a
//!   response carries `corr u64`. `corr` is never 0.
//!
//! Decoding never panics and never allocates (it borrows the body); every length is checked against the bytes
//! present and the configured maximum frame size first (ADR-0001 rev 4 §4 I0).

use core::fmt;

use bytes::{BufMut, Bytes, BytesMut};
use vn_types::codec::encode_versioned;
use vn_types::{
    CellId, CellLeaseToken, DecodeError, EncodeError, LeaseEpoch, MessageType, Reader,
    SchemaVersion, Tick, Versioned,
};

/// Bytes of the `len` prefix.
pub const LEN_PREFIX_LEN: usize = 4;
/// Bytes of the fixed header, `len` prefix included (ADR-0002 §D9 + ADR-0003 rev 4.2: 4 + 2 + 1 + 1 + 8 + 4 + 4 + 4 + 4 + 25).
pub const HEADER_LEN: usize = 57;
/// Fixed header bytes after the `len` prefix: the minimum value of `len`.
pub const HEADER_AFTER_LEN: usize = HEADER_LEN - LEN_PREFIX_LEN;
/// Bytes of the binary traceparent.
pub const TRACEPARENT_LEN: usize = 25;
/// Bytes of the request prefix (`corr u64 | deadline_ms u32`).
pub const RPC_REQUEST_PREFIX_LEN: usize = 12;
/// Bytes of the response prefix (`corr u64`).
pub const RPC_RESPONSE_PREFIX_LEN: usize = 8;
/// Largest request deadline a frame may carry: 120 s `[INVENTED]` (the longest contract deadline is the 20 s service
/// call, contracts §5.2). Senders clamp; receivers refuse larger values.
pub const MAX_DEADLINE_MS: u32 = 120_000;
/// Default maximum frame size: an 8 MiB checkpoint batch (ADR-0008 §D4) plus 64 KiB of headroom `[INVENTED]`.
pub const DEFAULT_MAX_FRAME_LEN: usize = 8 * 1024 * 1024 + 64 * 1024;

/// Frame flag bits. Construct through [`FrameHeader`]; decoding validates them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FrameFlags(u8);

impl FrameFlags {
    /// `(cell, lease_epoch)` carries the sender's fencing token (B7).
    pub const AUTHORITY: u8 = 0x01;
    /// The frame is a request; the `[rpc]` prefix is `corr u64 | deadline_ms u32`.
    pub const REQUEST: u8 = 0x02;
    /// The frame is a response; the `[rpc]` prefix is `corr u64`.
    pub const RESPONSE: u8 = 0x04;
    /// `(to_cell, to_lease_epoch)` carries the receiving Cell's token (ADR-0003 rev 4.2, H6-6).
    pub const ADDRESSED: u8 = 0x08;
    const KNOWN: u8 = Self::AUTHORITY | Self::REQUEST | Self::RESPONSE | Self::ADDRESSED;

    /// Validates raw flag bits: no unknown bits, never both REQUEST and RESPONSE.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::KNOWN != 0 {
            return None;
        }
        if bits & Self::REQUEST != 0 && bits & Self::RESPONSE != 0 {
            return None;
        }
        Some(Self(bits))
    }
    /// The raw bits.
    pub const fn bits(self) -> u8 {
        self.0
    }
    /// True if the AUTHORITY bit is set.
    pub const fn authority(self) -> bool {
        self.0 & Self::AUTHORITY != 0
    }
    /// True if the ADDRESSED bit is set.
    pub const fn addressed(self) -> bool {
        self.0 & Self::ADDRESSED != 0
    }
    /// True if the REQUEST bit is set.
    pub const fn request(self) -> bool {
        self.0 & Self::REQUEST != 0
    }
    /// True if the RESPONSE bit is set.
    pub const fn response(self) -> bool {
        self.0 & Self::RESPONSE != 0
    }
}

impl fmt::Debug for FrameFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FrameFlags({:#04x})", self.0)
    }
}

/// Binary W3C trace context (B7): trace-id, parent span-id, trace-flags.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TraceContext {
    /// 16-byte trace id (all zero: none).
    pub trace_id: [u8; 16],
    /// 8-byte parent span id.
    pub span_id: [u8; 8],
    /// W3C trace-flags (bit 0: sampled).
    pub flags: u8,
}

impl TraceContext {
    /// No trace context.
    pub const NONE: TraceContext = TraceContext {
        trace_id: [0; 16],
        span_id: [0; 8],
        flags: 0,
    };

    /// True if this is [`TraceContext::NONE`].
    pub fn is_none(&self) -> bool {
        *self == Self::NONE
    }
}

impl fmt::Debug for TraceContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_none() {
            return f.write_str("TraceContext(none)");
        }
        f.write_str("TraceContext(")?;
        for b in self.trace_id {
            write!(f, "{b:02x}")?;
        }
        f.write_str("-")?;
        for b in self.span_id {
            write!(f, "{b:02x}")?;
        }
        write!(f, "-{:02x})", self.flags)
    }
}

/// The request/response prefix of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RpcMeta {
    /// A one-way message.
    #[default]
    None,
    /// A request: correlation id and the remaining deadline budget in milliseconds.
    Request {
        /// Correlation id (≠ 0), unique per link and direction while pending.
        corr: u64,
        /// Remaining deadline budget, `1..=MAX_DEADLINE_MS`.
        deadline_ms: u32,
    },
    /// A response to the request with the same `corr` on the same link.
    Response {
        /// Correlation id of the request.
        corr: u64,
    },
}

/// A decoded frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameHeader {
    /// Message type (B1).
    pub ty: MessageType,
    /// Schema version (B1).
    pub ver: SchemaVersion,
    /// Sender tick when the frame was built.
    pub tick: Tick,
    /// The sender's `(cell, lease_epoch)` fencing token for authority-bearing messages (B7, A3).
    pub lease: Option<CellLeaseToken>,
    /// The receiving Cell's `(cell, lease_epoch)` on Cell-addressed types (ADR-0003 rev 4.2, H6-6).
    pub to: Option<CellLeaseToken>,
    /// Trace context (B7).
    pub trace: TraceContext,
    /// Request/response prefix.
    pub rpc: RpcMeta,
}

impl FrameHeader {
    /// The flag bits this header encodes to.
    pub const fn flags(&self) -> FrameFlags {
        let mut bits = 0u8;
        if self.lease.is_some() {
            bits |= FrameFlags::AUTHORITY;
        }
        if self.to.is_some() {
            bits |= FrameFlags::ADDRESSED;
        }
        match self.rpc {
            RpcMeta::None => {}
            RpcMeta::Request { .. } => bits |= FrameFlags::REQUEST,
            RpcMeta::Response { .. } => bits |= FrameFlags::RESPONSE,
        }
        FrameFlags(bits)
    }

    /// Encoded length of the fixed header plus the `[rpc]` prefix.
    pub const fn encoded_len(&self) -> usize {
        let rpc = match self.rpc {
            RpcMeta::None => 0,
            RpcMeta::Request { .. } => RPC_REQUEST_PREFIX_LEN,
            RpcMeta::Response { .. } => RPC_RESPONSE_PREFIX_LEN,
        };
        HEADER_LEN.saturating_add(rpc)
    }
}

/// A frame borrowed from a receive buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The header.
    pub header: FrameHeader,
    /// The message body (not yet decoded).
    pub body: &'a [u8],
}

/// Why a frame was refused before its body was looked at.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// Fewer bytes than a fixed header.
    #[error("frame truncated: {len} bytes")]
    Truncated {
        /// Bytes present.
        len: usize,
    },
    /// `len` is smaller than the fixed header.
    #[error("frame length {len} is below the {HEADER_AFTER_LEN}-byte header")]
    TooSmall {
        /// Declared `len`.
        len: usize,
    },
    /// `len` exceeds the link's maximum frame size.
    #[error("frame of {len} bytes exceeds the maximum {max}")]
    TooLarge {
        /// Declared total frame size.
        len: usize,
        /// Configured maximum.
        max: usize,
    },
    /// `len` disagrees with the bytes delivered as one frame.
    #[error("frame length {declared} disagrees with {actual} delivered bytes")]
    LengthMismatch {
        /// `4 + len`.
        declared: usize,
        /// Bytes delivered.
        actual: usize,
    },
    /// Unknown flag bits or `REQUEST | RESPONSE`.
    #[error("invalid frame flags {0:#04x}")]
    InvalidFlags(u8),
    /// `cell`/`lease_epoch` are non-zero without the AUTHORITY flag.
    #[error("lease fields set without the AUTHORITY flag")]
    LeaseFieldsWithoutFlag,
    /// `to_cell`/`to_lease_epoch` are non-zero without the ADDRESSED flag.
    #[error("receiver fields set without the ADDRESSED flag")]
    AddressFieldsWithoutFlag,
    /// The `[rpc]` prefix is cut short.
    #[error("rpc prefix truncated")]
    RpcPrefixTruncated,
    /// Correlation id 0.
    #[error("correlation id 0")]
    ZeroCorrelation,
    /// A request deadline outside `1..=MAX_DEADLINE_MS`.
    #[error("request deadline {0} ms out of range")]
    InvalidDeadline(u32),
}

impl FrameError {
    /// True for framing errors after which a byte stream cannot be re-synchronised (the link closes). The in-process
    /// bus treats them the same way, so both buses behave identically.
    pub const fn is_fatal(&self) -> bool {
        matches!(
            self,
            FrameError::Truncated { .. }
                | FrameError::TooSmall { .. }
                | FrameError::TooLarge { .. }
                | FrameError::LengthMismatch { .. }
        )
    }
}

/// Validates a `len` prefix and returns the total frame size `4 + len`.
pub fn check_len_prefix(prefix: [u8; 4], max_frame_len: usize) -> Result<usize, FrameError> {
    let len = usize::try_from(u32::from_le_bytes(prefix)).unwrap_or(usize::MAX);
    if len < HEADER_AFTER_LEN {
        return Err(FrameError::TooSmall { len });
    }
    let total = len.saturating_add(LEN_PREFIX_LEN);
    if total > max_frame_len {
        return Err(FrameError::TooLarge {
            len: total,
            max: max_frame_len,
        });
    }
    Ok(total)
}

fn map_eof(_: DecodeError) -> FrameError {
    FrameError::RpcPrefixTruncated
}

/// Decodes exactly one frame occupying all of `buf`.
pub fn decode_frame(buf: &[u8], max_frame_len: usize) -> Result<Frame<'_>, FrameError> {
    let prefix: [u8; 4] = buf
        .get(..LEN_PREFIX_LEN)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .ok_or(FrameError::Truncated { len: buf.len() })?;
    let total = check_len_prefix(prefix, max_frame_len)?;
    if total != buf.len() {
        return Err(FrameError::LengthMismatch {
            declared: total,
            actual: buf.len(),
        });
    }
    let rest = buf
        .get(LEN_PREFIX_LEN..)
        .ok_or(FrameError::Truncated { len: buf.len() })?;
    let mut r = Reader::new(rest);
    let truncated = |_: DecodeError| FrameError::Truncated { len: buf.len() };
    let ty = MessageType::new(r.read_u16().map_err(truncated)?);
    let ver = SchemaVersion::new(r.read_u8().map_err(truncated)?);
    let raw_flags = r.read_u8().map_err(truncated)?;
    let flags = FrameFlags::from_bits(raw_flags).ok_or(FrameError::InvalidFlags(raw_flags))?;
    let tick = Tick::new(r.read_u64().map_err(truncated)?);
    let cell = r.read_u32().map_err(truncated)?;
    let lease_epoch = r.read_u32().map_err(truncated)?;
    let to_cell = r.read_u32().map_err(truncated)?;
    let to_lease_epoch = r.read_u32().map_err(truncated)?;
    let trace_id = r.read_array::<16>().map_err(truncated)?;
    let span_id = r.read_array::<8>().map_err(truncated)?;
    let trace_flags = r.read_u8().map_err(truncated)?;
    let lease = if flags.authority() {
        Some(CellLeaseToken {
            cell: CellId::new(cell),
            lease_epoch: LeaseEpoch::new(lease_epoch),
        })
    } else {
        if cell != 0 || lease_epoch != 0 {
            return Err(FrameError::LeaseFieldsWithoutFlag);
        }
        None
    };
    let to = if flags.addressed() {
        Some(CellLeaseToken {
            cell: CellId::new(to_cell),
            lease_epoch: LeaseEpoch::new(to_lease_epoch),
        })
    } else {
        if to_cell != 0 || to_lease_epoch != 0 {
            return Err(FrameError::AddressFieldsWithoutFlag);
        }
        None
    };
    let rpc = if flags.request() {
        let corr = r.read_u64().map_err(map_eof)?;
        let deadline_ms = r.read_u32().map_err(map_eof)?;
        if corr == 0 {
            return Err(FrameError::ZeroCorrelation);
        }
        if deadline_ms == 0 || deadline_ms > MAX_DEADLINE_MS {
            return Err(FrameError::InvalidDeadline(deadline_ms));
        }
        RpcMeta::Request { corr, deadline_ms }
    } else if flags.response() {
        let corr = r.read_u64().map_err(map_eof)?;
        if corr == 0 {
            return Err(FrameError::ZeroCorrelation);
        }
        RpcMeta::Response { corr }
    } else {
        RpcMeta::None
    };
    let body = r.read_slice(r.remaining()).map_err(truncated)?;
    Ok(Frame {
        header: FrameHeader {
            ty,
            ver,
            tick,
            lease,
            to,
            trace: TraceContext {
                trace_id,
                span_id,
                flags: trace_flags,
            },
            rpc,
        },
        body,
    })
}

/// Builds a frame from a header and an already encoded body.
pub fn encode_frame(
    header: &FrameHeader,
    body: &[u8],
    max_frame_len: usize,
) -> Result<Bytes, EncodeError> {
    let total = header.encoded_len().saturating_add(body.len());
    if total > max_frame_len {
        return Err(EncodeError::CapacityExceeded {
            needed: total,
            max: max_frame_len,
        });
    }
    let len = u32::try_from(total.saturating_sub(LEN_PREFIX_LEN)).map_err(|_| {
        EncodeError::CapacityExceeded {
            needed: total,
            max: max_frame_len,
        }
    })?;
    if let RpcMeta::Request { corr, deadline_ms } = header.rpc
        && (corr == 0 || deadline_ms == 0 || deadline_ms > MAX_DEADLINE_MS)
    {
        return Err(EncodeError::InvalidValue { what: "rpc prefix" });
    }
    if let RpcMeta::Response { corr: 0 } = header.rpc {
        return Err(EncodeError::InvalidValue { what: "rpc prefix" });
    }
    let mut out = BytesMut::with_capacity(total);
    out.put_u32_le(len);
    out.put_u16_le(header.ty.get());
    out.put_u8(header.ver.get());
    out.put_u8(header.flags().bits());
    out.put_u64_le(header.tick.get());
    let (cell, lease_epoch) = match header.lease {
        Some(t) => (t.cell.get(), t.lease_epoch.get()),
        None => (0, 0),
    };
    out.put_u32_le(cell);
    out.put_u32_le(lease_epoch);
    let (to_cell, to_lease_epoch) = match header.to {
        Some(t) => (t.cell.get(), t.lease_epoch.get()),
        None => (0, 0),
    };
    out.put_u32_le(to_cell);
    out.put_u32_le(to_lease_epoch);
    out.put_slice(&header.trace.trace_id);
    out.put_slice(&header.trace.span_id);
    out.put_u8(header.trace.flags);
    match header.rpc {
        RpcMeta::None => {}
        RpcMeta::Request { corr, deadline_ms } => {
            out.put_u64_le(corr);
            out.put_u32_le(deadline_ms);
        }
        RpcMeta::Response { corr } => out.put_u64_le(corr),
    }
    out.put_slice(body);
    Ok(out.freeze())
}

/// Per-send metadata the caller supplies (B7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SendMeta {
    /// The sender's current tick.
    pub tick: Tick,
    /// The sender's `(cell, lease_epoch)` for authority-bearing messages.
    pub lease: Option<CellLeaseToken>,
    /// The receiving Cell's `(cell, lease_epoch)` for Cell-addressed messages (ADR-0003 rev 4.2, H6-6).
    pub to: Option<CellLeaseToken>,
    /// Trace context to propagate.
    pub trace: TraceContext,
}

impl SendMeta {
    /// Metadata at `tick` without a lease or trace.
    pub const fn at(tick: Tick) -> Self {
        Self {
            tick,
            lease: None,
            to: None,
            trace: TraceContext::NONE,
        }
    }
    /// Adds the sender's fencing token.
    pub const fn with_lease(mut self, lease: CellLeaseToken) -> Self {
        self.lease = Some(lease);
        self
    }
    /// Addresses the receiving Cell's lease (Cell-addressed types).
    pub const fn with_to(mut self, to: CellLeaseToken) -> Self {
        self.to = Some(to);
        self
    }
    /// Adds a trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }
}

/// Encodes `msg` (serialize-always, B5) into a complete frame.
pub fn encode_message<M: Versioned>(
    msg: &M,
    meta: &SendMeta,
    rpc: RpcMeta,
    max_frame_len: usize,
) -> Result<Bytes, EncodeError> {
    let body = encode_versioned(msg)?;
    let header = FrameHeader {
        ty: M::TYPE,
        ver: M::VERSION,
        tick: meta.tick,
        lease: meta.lease,
        to: meta.to,
        trace: meta.trace,
        rpc,
    };
    encode_frame(&header, &body, max_frame_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(rpc: RpcMeta, lease: Option<CellLeaseToken>) -> FrameHeader {
        FrameHeader {
            ty: MessageType::new(0x1001),
            ver: SchemaVersion::new(1),
            tick: Tick::new(77),
            lease,
            to: None,
            trace: TraceContext {
                trace_id: [7; 16],
                span_id: [9; 8],
                flags: 1,
            },
            rpc,
        }
    }

    #[test]
    fn header_is_57_bytes_and_round_trips() {
        let lease = Some(CellLeaseToken {
            cell: CellId::new(5),
            lease_epoch: LeaseEpoch::new(6),
        });
        for rpc in [
            RpcMeta::None,
            RpcMeta::Request {
                corr: 3,
                deadline_ms: 1000,
            },
            RpcMeta::Response { corr: 3 },
        ] {
            for (l, to) in [
                (None, None),
                (lease, None),
                (
                    lease,
                    Some(CellLeaseToken {
                        cell: CellId::new(8),
                        lease_epoch: LeaseEpoch::new(9),
                    }),
                ),
            ] {
                let h = FrameHeader {
                    to,
                    ..header(rpc, l)
                };
                let f = encode_frame(&h, b"body", DEFAULT_MAX_FRAME_LEN).unwrap();
                assert_eq!(f.len(), h.encoded_len() + 4);
                let d = decode_frame(&f, DEFAULT_MAX_FRAME_LEN).unwrap();
                assert_eq!(d.header, h);
                assert_eq!(d.body, b"body");
            }
        }
        let h = header(RpcMeta::None, None);
        assert_eq!(encode_frame(&h, &[], 1024).unwrap().len(), HEADER_LEN);
    }

    #[test]
    fn refuses_non_canonical_and_hostile_headers() {
        let h = header(RpcMeta::None, None);
        let good = encode_frame(&h, b"x", 1024).unwrap().to_vec();
        // Unknown flag bit.
        let mut bad = good.clone();
        bad[7] = 0x10;
        assert_eq!(
            decode_frame(&bad, 1024),
            Err(FrameError::InvalidFlags(0x10))
        );
        // REQUEST | RESPONSE.
        bad[7] = 0x06;
        assert_eq!(
            decode_frame(&bad, 1024),
            Err(FrameError::InvalidFlags(0x06))
        );
        // Lease fields without the flag.
        let mut bad = good.clone();
        bad[16] = 1;
        assert_eq!(
            decode_frame(&bad, 1024),
            Err(FrameError::LeaseFieldsWithoutFlag)
        );
        // Receiver fields without the ADDRESSED flag (H6-6).
        let mut bad = good.clone();
        bad[24] = 1;
        assert_eq!(
            decode_frame(&bad, 1024),
            Err(FrameError::AddressFieldsWithoutFlag)
        );
        // Length mismatch, too small, too large.
        let mut bad = good.clone();
        bad.push(0);
        assert!(matches!(
            decode_frame(&bad, 1024),
            Err(FrameError::LengthMismatch { .. })
        ));
        assert!(matches!(
            decode_frame(&[3, 0, 0, 0, 1, 2, 3], 1024),
            Err(FrameError::TooSmall { len: 3 })
        ));
        assert!(matches!(
            decode_frame(&good, 40),
            Err(FrameError::TooLarge { .. })
        ));
        assert!(matches!(
            decode_frame(&[1, 2], 1024),
            Err(FrameError::Truncated { len: 2 })
        ));
        // Request with deadline 0 / too large / corr 0.
        for (corr, dl, err) in [
            (1u64, 0u32, FrameError::InvalidDeadline(0)),
            (
                1,
                MAX_DEADLINE_MS + 1,
                FrameError::InvalidDeadline(MAX_DEADLINE_MS + 1),
            ),
            (0, 10, FrameError::ZeroCorrelation),
        ] {
            let mut raw = encode_frame(
                &header(
                    RpcMeta::Request {
                        corr: 9,
                        deadline_ms: 10,
                    },
                    None,
                ),
                &[],
                1024,
            )
            .unwrap()
            .to_vec();
            raw[57..65].copy_from_slice(&corr.to_le_bytes());
            raw[65..69].copy_from_slice(&dl.to_le_bytes());
            assert_eq!(decode_frame(&raw, 1024), Err(err));
        }
        assert!(FrameError::TooLarge { len: 1, max: 0 }.is_fatal());
        assert!(!FrameError::InvalidFlags(0).is_fatal());
    }

    #[test]
    fn encoder_refuses_invalid_rpc_prefix_and_oversize() {
        let h = header(
            RpcMeta::Request {
                corr: 0,
                deadline_ms: 5,
            },
            None,
        );
        assert!(encode_frame(&h, &[], 1024).is_err());
        let h = header(RpcMeta::None, None);
        assert!(encode_frame(&h, &[0; 100], 120).is_err());
    }
}
