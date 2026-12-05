// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-voice: selective-forwarding voice role (ADR-0011; M5)
//!
//! - **No audio codec in any server binary** (ADR-0011 §D2): parses only the `0x0A VOICE` wire chunk and the
//!   RFC 6716 Opus TOC byte (20 ms mono single-frame CBR validation).
//! - **Dual-side V6 audibility** (`sfu`): checked on both the speaker's and listener's voice role mirrors,
//!   enforcing strict `SpaceId` isolation across layers (L10).
//! - **Never records or stores audio** (contracts §5.8).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]
#![warn(missing_docs)]

pub mod sfu;
pub mod wire;

pub use sfu::{
    ChannelConfig, ChannelFloor, ChannelId, DeliveryDecision, ListenerSelection, ProximityState,
    TalkSlotBinding, VoiceConfig, VoiceReject, VoiceSfu, block_token,
};
pub use wire::{
    ClientVoiceChunk, MAX_FRAMES_PER_CHUNK, MAX_OPUS_FRAME_BYTES, MAX_SERVER_SOURCES,
    ServerVoiceChunk, ServerVoiceSource, VOICE_CHUNK_TYPE, VoiceWireError, validate_opus_toc,
};
