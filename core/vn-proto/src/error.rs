// SPDX-License-Identifier: MIT OR Apache-2.0
//! Errors of the wire layer. Every variant is a normal outcome for hostile input (ADR-0001 rev 4 §4 I0).

use vn_types::{DecodeError, EncodeError};

/// A datagram, chunk or token failed structural validation, or could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtoError {
    /// A field-level decode error from the shared codec.
    #[error(transparent)]
    Decode(#[from] DecodeError),
    /// An encode error (only caps can fail when encoding our own values).
    #[error(transparent)]
    Encode(#[from] EncodeError),
    /// The datagram or body has a size that is impossible for its kind.
    #[error("{what}: invalid size {len}")]
    BadSize {
        /// What was being parsed.
        what: &'static str,
        /// Size found.
        len: usize,
    },
    /// The low nibble of a netcode prefix byte is not a packet type (≥ 7).
    #[error("invalid netcode packet type {0}")]
    BadPacketType(u8),
    /// The high nibble of a netcode prefix byte is outside `[1, 8]`.
    #[error("invalid sequence byte count {0}")]
    BadSequenceBytes(u8),
    /// Sequence `2^64 − 1` is reserved by replay protection (netcode 1.03).
    #[error("reserved sequence number")]
    ReservedSequence,
    /// The packet type is never accepted by this receiver (netcode 1.03 "Reading Encrypted Packets").
    #[error("packet type {0} is not accepted by this receiver")]
    WrongReceiver(u8),
    /// The version info is not `"NETCODE 1.03\0"`.
    #[error("version info mismatch")]
    VersionMismatch,
    /// The protocol id differs from ours (ADR-0002 §D8).
    #[error("protocol id mismatch")]
    ProtocolMismatch,
    /// A chunk type below `0x80` that this version does not know (ADR-0002 §D5: disconnect).
    #[error("unknown required chunk type {0:#04x}")]
    UnknownChunk(u8),
    /// A chunk that is not allowed in this direction or on this channel.
    #[error("chunk {chunk:#04x} not allowed here: {why}")]
    ChunkNotAllowed {
        /// Chunk type.
        chunk: u8,
        /// Why it was refused.
        why: &'static str,
    },
    /// More chunks in one packet than the per-packet cap.
    #[error("more than {max} chunks in one packet")]
    TooManyChunks {
        /// The cap.
        max: usize,
    },
    /// A channel byte names no channel of the v1 table or has reserved bits set.
    #[error("invalid channel byte {0:#04x}")]
    BadChannel(u8),
    /// A field has a value outside its domain.
    #[error("invalid value for {0}")]
    Invalid(&'static str),
    /// Padding that must be zero is not.
    #[error("non-zero padding in {0}")]
    NonZeroPadding(&'static str),
    /// A message is larger than its channel allows in this direction (§5.11).
    #[error("message of {len} bytes exceeds the limit {max}")]
    MessageTooLarge {
        /// Message length.
        len: usize,
        /// Limit.
        max: usize,
    },
}

impl ProtoError {
    /// Short, stable label for metrics and security events (threat model `net.decode_error`).
    pub const fn label(&self) -> &'static str {
        match self {
            ProtoError::Decode(_) => "decode",
            ProtoError::Encode(_) => "encode",
            ProtoError::BadSize { .. } => "bad_size",
            ProtoError::BadPacketType(_) => "bad_packet_type",
            ProtoError::BadSequenceBytes(_) => "bad_sequence_bytes",
            ProtoError::ReservedSequence => "reserved_sequence",
            ProtoError::WrongReceiver(_) => "wrong_receiver",
            ProtoError::VersionMismatch => "version_mismatch",
            ProtoError::ProtocolMismatch => "protocol_mismatch",
            ProtoError::UnknownChunk(_) => "unknown_chunk",
            ProtoError::ChunkNotAllowed { .. } => "chunk_not_allowed",
            ProtoError::TooManyChunks { .. } => "too_many_chunks",
            ProtoError::BadChannel(_) => "bad_channel",
            ProtoError::Invalid(_) => "invalid_value",
            ProtoError::NonZeroPadding(_) => "nonzero_padding",
            ProtoError::MessageTooLarge { .. } => "message_too_large",
        }
    }
}
