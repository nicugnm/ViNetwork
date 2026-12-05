// SPDX-License-Identifier: MIT OR Apache-2.0
//! `0x0A VOICE` wire framing and RFC 6716 Opus TOC byte validation (ADR-0011 §D4).
//!
//! Layout:
//! - C→S `0x0A`: `talk u8 (b0..3 slot mask, b4 start, b5 end, b6..7 = 0) | seq u16 LE | n u8 (1..=3) | n × (len u8 1..=160, opus)`
//! - S→C `0x0A`: `n_src u8 (1..=8) | n_src × (source u8 | flags u8 (b0 start, b1 end, b2..7 = 0) | seq u16 LE | n u8 | n × (len u8, opus))`

/// VNP chunk identifier for channel 8 VOICE (ADR-0011 §D4).
pub const VOICE_CHUNK_TYPE: u8 = 0x0A;
/// Maximum Opus frames carried in one client or per-source voice chunk (`packet_ms` ≤ 60 ms => 3 × 20 ms).
pub const MAX_FRAMES_PER_CHUNK: usize = 3;
/// Maximum admitted single 20 ms CBR Opus frame length in bytes (ADR-0011 §D4).
pub const MAX_OPUS_FRAME_BYTES: usize = 160;
/// Maximum simultaneous speaker sources in one S→C voice chunk (`max_streams` 1..=8).
pub const MAX_SERVER_SOURCES: usize = 8;

/// Validated RFC 6716 Opus TOC configs corresponding to 20 ms frames (ADR-0011 §D4 VF1).
pub const VALID_20MS_TOC_CONFIGS: [u8; 9] = [1, 5, 9, 13, 15, 19, 23, 27, 31];

/// Wire or TOC validation error on a `0x0A VOICE` chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VoiceWireError {
    /// Truncated buffer.
    #[error("voice chunk truncated")]
    Truncated,
    /// Trailing unconsumed bytes after chunk end.
    #[error("voice chunk has trailing bytes")]
    TrailingBytes,
    /// Reserved flag bits were non-zero.
    #[error("voice chunk reserved flag bits must be zero")]
    ReservedFlags,
    /// Frame count outside `1..=3`.
    #[error("voice frame count {0} outside 1..=3")]
    BadFrameCount(u8),
    /// Source count outside `1..=8`.
    #[error("voice source count {0} outside 1..=8")]
    BadSourceCount(u8),
    /// Opus frame length outside `1..=160`.
    #[error("opus frame length {0} outside 1..=160")]
    BadFrameLen(u8),
    /// Opus TOC byte failed RFC 6716 20 ms mono single-frame validation (ADR-0011 §D4).
    #[error("invalid opus TOC byte 0x{0:02x} (must be 20 ms, mono, code 0)")]
    InvalidOpusToc(u8),
    /// Talk slot mask had no bits set (`0`).
    #[error("voice talk slot mask must select at least one slot")]
    EmptySlotMask,
}

/// Validates an RFC 6716 Opus TOC byte per ADR-0011 §D4:
/// - `config` (bits 7..3) ∈ `{1, 5, 9, 13, 15, 19, 23, 27, 31}` (20 ms SILK/Hybrid/CELT)
/// - `s` (bit 2) = `0` (mono)
/// - `c` (bits 1..0) = `0` (code 0: single frame per Opus packet; satisfies R1–R7 by construction)
pub fn validate_opus_toc(toc: u8) -> Result<(), VoiceWireError> {
    let config = toc >> 3;
    let stereo = (toc >> 2) & 0x01;
    let code = toc & 0x03;
    if stereo != 0 || code != 0 || !VALID_20MS_TOC_CONFIGS.contains(&config) {
        return Err(VoiceWireError::InvalidOpusToc(toc));
    }
    Ok(())
}

/// Decoded C→S `0x0A VOICE` chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientVoiceChunk {
    /// 4-bit talk slot mask (`b0..3`, non-zero).
    pub slot_mask: u8,
    /// Spurt start flag (`b4`).
    pub start: bool,
    /// Spurt end flag (`b5`).
    pub end: bool,
    /// 20 ms frame index of the first frame in this chunk.
    pub seq: u16,
    /// 1..=3 validated 20 ms mono single-frame Opus payloads.
    pub frames: Vec<Vec<u8>>,
}

impl ClientVoiceChunk {
    /// Encodes this chunk to wire bytes (without outer VNP chunk header).
    pub fn encode(&self) -> Result<Vec<u8>, VoiceWireError> {
        if self.slot_mask == 0 || (self.slot_mask & 0xF0) != 0 {
            return Err(if self.slot_mask == 0 {
                VoiceWireError::EmptySlotMask
            } else {
                VoiceWireError::ReservedFlags
            });
        }
        let n = u8::try_from(self.frames.len()).unwrap_or(0);
        if n == 0 || usize::from(n) > MAX_FRAMES_PER_CHUNK {
            return Err(VoiceWireError::BadFrameCount(n));
        }
        let mut out =
            Vec::with_capacity(4_usize.saturating_add(self.frames.len().saturating_mul(64)));
        let mut talk = self.slot_mask & 0x0F;
        if self.start {
            talk |= 0x10;
        }
        if self.end {
            talk |= 0x20;
        }
        out.push(talk);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.push(n);
        for f in &self.frames {
            let len = u8::try_from(f.len()).unwrap_or(u8::MAX);
            if f.is_empty() || f.len() > MAX_OPUS_FRAME_BYTES {
                return Err(VoiceWireError::BadFrameLen(len));
            }
            let first = f.first().copied().ok_or(VoiceWireError::BadFrameLen(0))?;
            validate_opus_toc(first)?;
            out.push(len);
            out.extend_from_slice(f);
        }
        Ok(out)
    }

    /// Decodes and validates a C→S `0x0A VOICE` chunk (cheapest checks first; ADR-0011 §D4).
    pub fn decode(bytes: &[u8]) -> Result<Self, VoiceWireError> {
        if bytes.len() < 4 {
            return Err(VoiceWireError::Truncated);
        }
        let talk = *bytes.first().ok_or(VoiceWireError::Truncated)?;
        if (talk & 0xC0) != 0 {
            return Err(VoiceWireError::ReservedFlags);
        }
        let slot_mask = talk & 0x0F;
        if slot_mask == 0 {
            return Err(VoiceWireError::EmptySlotMask);
        }
        let start = (talk & 0x10) != 0;
        let end = (talk & 0x20) != 0;
        let seq_b0 = *bytes.get(1).ok_or(VoiceWireError::Truncated)?;
        let seq_b1 = *bytes.get(2).ok_or(VoiceWireError::Truncated)?;
        let seq = u16::from_le_bytes([seq_b0, seq_b1]);
        let n = *bytes.get(3).ok_or(VoiceWireError::Truncated)?;
        if n == 0 || usize::from(n) > MAX_FRAMES_PER_CHUNK {
            return Err(VoiceWireError::BadFrameCount(n));
        }

        let mut off = 4_usize;
        let mut frames = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let len = *bytes.get(off).ok_or(VoiceWireError::Truncated)?;
            off = off.saturating_add(1);
            if len == 0 || usize::from(len) > MAX_OPUS_FRAME_BYTES {
                return Err(VoiceWireError::BadFrameLen(len));
            }
            let end_off = off.saturating_add(usize::from(len));
            let slice = bytes.get(off..end_off).ok_or(VoiceWireError::Truncated)?;
            let first = slice
                .first()
                .copied()
                .ok_or(VoiceWireError::BadFrameLen(0))?;
            validate_opus_toc(first)?;
            frames.push(slice.to_vec());
            off = end_off;
        }
        if off != bytes.len() {
            return Err(VoiceWireError::TrailingBytes);
        }
        Ok(Self {
            slot_mask,
            start,
            end,
            seq,
            frames,
        })
    }
}

/// One speaker's frames inside an S→C `0x0A VOICE` chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerVoiceSource {
    /// Per-listener source handle (`0..=254`, never exposes `PlayerId` or `SpaceId`).
    pub source: u8,
    /// Spurt start flag (`b0`).
    pub start: bool,
    /// Spurt end flag (`b1`).
    pub end: bool,
    /// 20 ms frame index of the first frame.
    pub seq: u16,
    /// 1..=3 validated Opus frames.
    pub frames: Vec<Vec<u8>>,
}

/// Decoded S→C `0x0A VOICE` chunk carrying 1..=8 active speaker sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerVoiceChunk {
    /// Sources bundled in this datagram.
    pub sources: Vec<ServerVoiceSource>,
}

impl ServerVoiceChunk {
    /// Encodes this S→C voice chunk.
    pub fn encode(&self) -> Result<Vec<u8>, VoiceWireError> {
        let n_src = u8::try_from(self.sources.len()).unwrap_or(0);
        if n_src == 0 || usize::from(n_src) > MAX_SERVER_SOURCES {
            return Err(VoiceWireError::BadSourceCount(n_src));
        }
        let mut out =
            Vec::with_capacity(1_usize.saturating_add(self.sources.len().saturating_mul(110)));
        out.push(n_src);
        for src in &self.sources {
            let n = u8::try_from(src.frames.len()).unwrap_or(0);
            if n == 0 || usize::from(n) > MAX_FRAMES_PER_CHUNK {
                return Err(VoiceWireError::BadFrameCount(n));
            }
            out.push(src.source);
            let mut flags = 0_u8;
            if src.start {
                flags |= 0x01;
            }
            if src.end {
                flags |= 0x02;
            }
            out.push(flags);
            out.extend_from_slice(&src.seq.to_le_bytes());
            out.push(n);
            for f in &src.frames {
                let len = u8::try_from(f.len()).unwrap_or(u8::MAX);
                if f.is_empty() || f.len() > MAX_OPUS_FRAME_BYTES {
                    return Err(VoiceWireError::BadFrameLen(len));
                }
                let first = f.first().copied().ok_or(VoiceWireError::BadFrameLen(0))?;
                validate_opus_toc(first)?;
                out.push(len);
                out.extend_from_slice(f);
            }
        }
        Ok(out)
    }

    /// Decodes an S→C `0x0A VOICE` chunk.
    pub fn decode(bytes: &[u8]) -> Result<Self, VoiceWireError> {
        let n_src = *bytes.first().ok_or(VoiceWireError::Truncated)?;
        if n_src == 0 || usize::from(n_src) > MAX_SERVER_SOURCES {
            return Err(VoiceWireError::BadSourceCount(n_src));
        }
        let mut off = 1_usize;
        let mut sources = Vec::with_capacity(usize::from(n_src));
        for _ in 0..n_src {
            let source = *bytes.get(off).ok_or(VoiceWireError::Truncated)?;
            let flags = *bytes
                .get(off.saturating_add(1))
                .ok_or(VoiceWireError::Truncated)?;
            if (flags & 0xFC) != 0 {
                return Err(VoiceWireError::ReservedFlags);
            }
            let s0 = *bytes
                .get(off.saturating_add(2))
                .ok_or(VoiceWireError::Truncated)?;
            let s1 = *bytes
                .get(off.saturating_add(3))
                .ok_or(VoiceWireError::Truncated)?;
            let n = *bytes
                .get(off.saturating_add(4))
                .ok_or(VoiceWireError::Truncated)?;
            off = off.saturating_add(5);
            if n == 0 || usize::from(n) > MAX_FRAMES_PER_CHUNK {
                return Err(VoiceWireError::BadFrameCount(n));
            }
            let mut frames = Vec::with_capacity(usize::from(n));
            for _ in 0..n {
                let len = *bytes.get(off).ok_or(VoiceWireError::Truncated)?;
                off = off.saturating_add(1);
                if len == 0 || usize::from(len) > MAX_OPUS_FRAME_BYTES {
                    return Err(VoiceWireError::BadFrameLen(len));
                }
                let end_off = off.saturating_add(usize::from(len));
                let slice = bytes.get(off..end_off).ok_or(VoiceWireError::Truncated)?;
                let first = slice
                    .first()
                    .copied()
                    .ok_or(VoiceWireError::BadFrameLen(0))?;
                validate_opus_toc(first)?;
                frames.push(slice.to_vec());
                off = end_off;
            }
            sources.push(ServerVoiceSource {
                source,
                start: (flags & 0x01) != 0,
                end: (flags & 0x02) != 0,
                seq: u16::from_le_bytes([s0, s1]),
                frames,
            });
        }
        if off != bytes.len() {
            return Err(VoiceWireError::TrailingBytes);
        }
        Ok(Self { sources })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_frame(len: usize) -> Vec<u8> {
        // TOC: config 9 (SILK WB 20ms) << 3 = 0x48, mono (0), code 0 -> 0x48.
        let mut f = vec![0xAA; len];
        f[0] = 9 << 3;
        f
    }

    #[test]
    fn client_and_server_voice_chunks_round_trip_and_reject_bad_toc() {
        let c = ClientVoiceChunk {
            slot_mask: 0b0001,
            start: true,
            end: false,
            seq: 42,
            frames: vec![valid_frame(50), valid_frame(50)],
        };
        let wire = c.encode().unwrap();
        assert_eq!(ClientVoiceChunk::decode(&wire), Ok(c));

        // Reject stereo TOC bit (s=1) and non-20ms config (config=0 is 10ms).
        assert!(validate_opus_toc((9 << 3) | 0x04).is_err());
        assert!(validate_opus_toc(0 << 3).is_err());
        assert!(validate_opus_toc((9 << 3) | 0x01).is_err());

        let s = ServerVoiceChunk {
            sources: vec![ServerVoiceSource {
                source: 7,
                start: true,
                end: false,
                seq: 100,
                frames: vec![valid_frame(50)],
            }],
        };
        let sw = s.encode().unwrap();
        assert_eq!(ServerVoiceChunk::decode(&sw), Ok(s));
    }
}
