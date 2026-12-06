// SPDX-License-Identifier: MIT OR Apache-2.0
//! Co-located `voice` selective-forwarding unit (SFU) inside the `edge` process (ADR-0011; M5).
//!
//! - **Zero audio codec in `vn-server`** (ADR-0011 §D2): delegates wire framing, RFC 6716 Opus TOC validation,
//!   dual-side V6 audibility, unlinkable HMAC block tokens, and dominant-speaker Top-N selection to [`vn_voice`].
//! - **Per-listener opaque source handles** (`0..=254`): clients never learn speaker `PlayerId` or `SpaceId` from
//!   voice packets.
//! - **Strict `SpaceId` isolation** (V1/L10): players in different layers never hear each other in proximity.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use vn_types::{PlayerId, SpaceId, Vec3};
use vn_voice::{
    ChannelConfig, ChannelId, ClientVoiceChunk, DeliveryDecision, ProximityState, ServerVoiceChunk,
    ServerVoiceSource, TalkSlotBinding, VoiceConfig, VoiceReject, VoiceSfu, VoiceWireError,
};

/// Error returned when an inbound `0x0A VOICE` chunk cannot be forwarded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VoiceEdgeError {
    /// Malformed wire framing or invalid RFC 6716 Opus TOC byte.
    #[error("voice wire error: {0}")]
    Wire(#[from] VoiceWireError),
    /// Ingress policy, talk-slot, spurt, rate, or moderation rejection.
    #[error("voice ingress rejected: {0}")]
    Reject(#[from] VoiceReject),
}

/// Live atomic counters for the co-located voice SFU.
#[derive(Debug, Default)]
pub struct VoiceCounters {
    /// Validated C→S `0x0A VOICE` chunks accepted.
    pub chunks_in: AtomicU64,
    /// Encoded S→C `0x0A VOICE` chunks forwarded to listeners.
    pub chunks_out: AtomicU64,
    /// Inbound chunks rejected by wire validation or ingress policy.
    pub rejected: AtomicU64,
}

/// Co-located voice SFU state hosted inside [`super::EdgeNode`].
#[derive(Debug)]
pub struct VoiceEdge {
    sfu: VoiceSfu,
    /// Last known moderation & range parameters per player so 5 Hz position updates preserve them.
    states: HashMap<PlayerId, ProximityState>,
    /// Per-listener opaque source handle table (`listener -> (speaker -> handle 0..=254)`).
    source_handles: HashMap<PlayerId, HashMap<PlayerId, u8>>,
    /// Next candidate handle per listener.
    next_handle: HashMap<PlayerId, u8>,
}

impl VoiceEdge {
    /// Creates a new co-located voice SFU with `config` and per-world block-token key `k_block`.
    pub fn new(config: VoiceConfig, k_block: [u8; 32]) -> Self {
        Self {
            sfu: VoiceSfu::new(config, k_block),
            states: HashMap::new(),
            source_handles: HashMap::new(),
            next_handle: HashMap::new(),
        }
    }

    /// Creates a voice SFU with default ADR-0011 settings and a freshly generated `k_block`.
    pub fn with_random_key() -> Self {
        Self::new(VoiceConfig::default(), rand::random())
    }

    /// Registers or updates a bound player's spatial & moderation mirror.
    pub fn upsert_player(&mut self, player: PlayerId, state: ProximityState) {
        self.states.insert(player, state);
        self.sfu.upsert_player(player, state);
    }

    /// Updates a player's live `(space, position)` at 5 Hz while preserving range and moderation flags (ADR-0011 §D5).
    pub fn update_position(&mut self, player: PlayerId, space: SpaceId, position: Vec3) {
        let mut st = self.states.get(&player).copied().unwrap_or(ProximityState {
            space,
            position,
            range_m: VoiceConfig::default().default_range_m,
            hidden_or_spectator: false,
            server_muted: false,
            server_deafened: false,
        });
        st.space = space;
        st.position = position;
        self.upsert_player(player, st);
    }

    /// Convenience helper registering a newly bound player at `(space, position)` with default range.
    pub fn register_bound(&mut self, player: PlayerId, space: SpaceId, position: Vec3) {
        self.upsert_player(
            player,
            ProximityState {
                space,
                position,
                range_m: VoiceConfig::default().default_range_m,
                hidden_or_spectator: false,
                server_muted: false,
                server_deafened: false,
            },
        );
    }

    /// Removes a disconnected player from the SFU and all listener source-handle maps.
    pub fn remove_player(&mut self, player: PlayerId) {
        self.sfu.remove_player(player);
        self.states.remove(&player);
        self.source_handles.remove(&player);
        self.next_handle.remove(&player);
        for map in self.source_handles.values_mut() {
            map.remove(&player);
        }
    }

    /// Binds one of a player's 4 talk slots (`0..4`).
    pub fn bind_slot(
        &mut self,
        player: PlayerId,
        slot_idx: usize,
        binding: Option<TalkSlotBinding>,
    ) -> bool {
        self.sfu.bind_slot(player, slot_idx, binding)
    }

    /// Creates a script-owned voice channel.
    pub fn create_channel(&mut self, config: ChannelConfig) -> bool {
        self.sfu.create_channel(config)
    }

    /// Adds or updates a player's membership in `channel`.
    pub fn set_channel_member(
        &mut self,
        channel: ChannelId,
        player: PlayerId,
        speak: bool,
        listen: bool,
        priority: u8,
    ) -> bool {
        self.sfu
            .set_channel_member(channel, player, speak, listen, priority)
    }

    /// Registers a persisted unlinkable block token (`HMAC-SHA-256(k_block, listener || speaker)[..16]`).
    pub fn add_block_token(&mut self, listener: PlayerId, token: [u8; 16]) {
        self.sfu.add_block_token(listener, token);
    }

    /// Sets or clears a session-local mute for `listener` against `speaker`.
    pub fn set_local_mute(&mut self, listener: PlayerId, speaker: PlayerId, muted: bool) {
        self.sfu.set_local_mute(listener, speaker, muted);
    }

    /// Allocates or fetches an opaque `0..=254` source handle for `(listener, speaker)`.
    fn handle_for(&mut self, listener: PlayerId, speaker: PlayerId) -> u8 {
        let map = self.source_handles.entry(listener).or_default();
        if let Some(&h) = map.get(&speaker) {
            return h;
        }
        let next = self.next_handle.entry(listener).or_insert(0);
        let assigned = *next;
        *next = if assigned >= 254 {
            0
        } else {
            assigned.saturating_add(1)
        };
        map.insert(speaker, assigned);
        assigned
    }

    /// Decodes, validates, and routes one inbound C→S `0x0A VOICE` chunk from `speaker` at `now_ms`.
    ///
    /// Enforces dual-side V6 audibility (speaker-side target selection + listener-side V6 re-verification + Top-N
    /// stream cap) and returns `(listener, encoded_server_voice_chunk)` pairs ready for unreliable UDP delivery.
    pub fn route_client_chunk(
        &mut self,
        speaker: PlayerId,
        raw_chunk: &[u8],
        now_ms: u64,
        counters: &VoiceCounters,
    ) -> Result<Vec<(PlayerId, Vec<u8>)>, VoiceEdgeError> {
        let chunk = match ClientVoiceChunk::decode(raw_chunk) {
            Ok(c) => c,
            Err(e) => {
                counters.rejected.fetch_add(1, Ordering::Relaxed);
                return Err(VoiceEdgeError::Wire(e));
            }
        };
        let (wants_proximity, admitted_channels) =
            match self.sfu.validate_ingress(speaker, &chunk, now_ms) {
                Ok(v) => v,
                Err(e) => {
                    counters.rejected.fetch_add(1, Ordering::Relaxed);
                    return Err(VoiceEdgeError::Reject(e));
                }
            };
        counters.chunks_in.fetch_add(1, Ordering::Relaxed);

        // Speaker-side V6 audibility evaluation.
        let targets =
            self.sfu
                .evaluate_sender_targets(speaker, wants_proximity, &admitted_channels);

        let mut deliveries = Vec::with_capacity(targets.len());
        for decision in targets {
            let listener = decision.listener;
            // Listener-side V6 re-verification (dual-side enforcement; ADR-0011 §D5) + Top-N selection.
            let Some(verified): Option<DeliveryDecision> = self.sfu.check_pair_audibility(
                speaker,
                listener,
                wants_proximity,
                &admitted_channels,
                false,
            ) else {
                continue;
            };
            let selection = self.sfu.select_listener_streams(&[(speaker, verified)]);
            if !selection.selected.contains(&speaker) {
                continue;
            }
            let handle = self.handle_for(listener, speaker);
            let out_chunk = ServerVoiceChunk {
                sources: vec![ServerVoiceSource {
                    source: handle,
                    start: chunk.start,
                    end: chunk.end,
                    seq: chunk.seq,
                    frames: chunk.frames.clone(),
                }],
            };
            if let Ok(encoded) = out_chunk.encode() {
                counters.chunks_out.fetch_add(1, Ordering::Relaxed);
                deliveries.push((listener, encoded));
            }
        }
        Ok(deliveries)
    }
}
