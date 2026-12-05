// SPDX-License-Identifier: MIT OR Apache-2.0
//! Dual-side V6 audibility, script-owned voice channels & talk slots, unlinkable HMAC block tokens,
//! dominant-speaker Top-N selection, and ingress abuse caps (ADR-0011 §D4–§D7; M5).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use vn_types::{PlayerId, SpaceId, Vec3};

use crate::wire::ClientVoiceChunk;

/// Script-owned voice channel identifier (`1..=ID53_MAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelId(u64);

impl ChannelId {
    /// Creates a non-zero channel id.
    pub const fn new(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Raw value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Floor control mode on a script channel (ADR-0011 §D5/§D8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelFloor {
    /// Any number of speakers may talk concurrently (subject to listener Top-N).
    Open,
    /// Single active speaker at a time (first spurt wins; others see `VoiceFloor` busy).
    Single,
}

/// Channel creation parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelConfig {
    /// Channel id.
    pub id: ChannelId,
    /// Floor control mode.
    pub floor: ChannelFloor,
    /// Maximum listeners (`<= 512` normal, `<= 10_000` broadcast).
    pub max_listeners: u32,
}

/// Server-side binding for one of the 4 player talk slots (ADR-0011 §D5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TalkSlotBinding {
    /// True if pressing this slot transmits to proximity audience.
    pub proximity: bool,
    /// Up to 4 channels bound to this slot.
    pub channels: Vec<ChannelId>,
    /// Optional per-slot spurt limit override in seconds (`<= max_spurt_s_hard`).
    pub max_spurt_s: Option<u32>,
}

/// World voice configuration (`[voice]`; ADR-0011 §D3–§D5 `[INVENTED]` defaults).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VoiceConfig {
    /// Default proximity range in metres (10 m; ADR-0011 rev 2).
    pub default_range_m: f32,
    /// World cap on proximity range in metres (50 m; hard cap 100 m).
    pub max_range_m: f32,
    /// Distance hysteresis added to keep active proximity audible (+2 m).
    pub range_hysteresis_m: f32,
    /// Maximum concurrent streams delivered to one listener (`1..=8`, default 4).
    pub max_streams: usize,
    /// Maximum frames/s per speaker (55; ADR-0011 §D4).
    pub max_frames_per_sec: u32,
    /// Maximum payload bytes/s per speaker (6,000; ADR-0011 §D4).
    pub max_bytes_per_sec: u32,
    /// Default spurt limit in seconds (60 s; ADR-0011 §D3).
    pub max_spurt_s: u32,
    /// Hard override cap on spurt limit (600 s; ADR-0011 §D3).
    pub max_spurt_s_hard: u32,
    /// Required silence gap between spurts in milliseconds (300 ms; ADR-0011 rev 2).
    pub spurt_gap_ms: u64,
    /// Maximum proximity audience fan-out per speaker (256; ADR-0011 §D5).
    pub max_proximity_audience: usize,
    /// Maximum channel memberships per player (16; ADR-0011 §D5).
    pub max_memberships_per_player: usize,
    /// Hold limit in seconds before a proximity-only stream yields to an equal-priority waiter (8 s; ADR-0011 rev 2).
    pub proximity_hold_yield_s: u64,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            default_range_m: 10.0,
            max_range_m: 50.0,
            range_hysteresis_m: 2.0,
            max_streams: 4,
            max_frames_per_sec: 55,
            max_bytes_per_sec: 6_000,
            max_spurt_s: 60,
            max_spurt_s_hard: 600,
            spurt_gap_ms: 300,
            max_proximity_audience: 256,
            max_memberships_per_player: 16,
            proximity_hold_yield_s: 8,
        }
    }
}

/// Live spatial & visibility mirror of one player on a gateway/voice role.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProximityState {
    /// Authoritative `SpaceId` (strictly separates layers and instances; V1/L10).
    pub space: SpaceId,
    /// World position.
    pub position: Vec3,
    /// Speaker proximity range in metres (clamped to `max_range_m`).
    pub range_m: f32,
    /// True if entity is hidden or spectating (never audible in proximity; ADR-0011 §D5).
    pub hidden_or_spectator: bool,
    /// Server-side moderation mute (`tx_ok = false`).
    pub server_muted: bool,
    /// Server-side moderation deafen (`rx_ok = false`).
    pub server_deafened: bool,
}

/// Reasons a client voice packet or forwarding attempt was refused (ADR-0011 §D4/§D7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VoiceReject {
    /// Speaker is server-muted.
    #[error("speaker is server-muted")]
    ServerMuted,
    /// Client pressed a talk slot not bound by the server.
    #[error("talk slot is not bound")]
    UnboundSlot,
    /// Per-speaker frame or byte rate exceeded (`>55 frames/s` or `>6 KB/s`).
    #[error("voice ingress rate exceeded")]
    RateExceeded,
    /// Spurt exceeded `max_spurt_s` or restarted before `spurt_gap_ms`.
    #[error("voice spurt limit exceeded")]
    SpurtLimit,
    /// Sequence number did not advance within the spurt window.
    #[error("voice sequence out of order")]
    BadSequence,
    /// Listener side rejected delivery because V6 audibility or block rules do not hold.
    #[error("listener side refused voice delivery")]
    ListenerRejected,
}

/// Computes an unlinkable 16-byte persistent block token `HMAC-SHA-256(k_block, listener || speaker)[0..16]`
/// (ADR-0011 §D7). Unlinkable across worlds and listeners.
pub fn block_token(k_block: &[u8; 32], listener: PlayerId, speaker: PlayerId) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(k_block)
        .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
    mac.update(&listener.get().to_be_bytes());
    mac.update(&speaker.get().to_be_bytes());
    let full = mac.finalize().into_bytes();
    let mut out = [0_u8; 16];
    if let Some(prefix) = full.get(..16) {
        out.copy_from_slice(prefix);
    }
    out
}

/// Audibility match result for one `(speaker, listener)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryDecision {
    /// Target listener.
    pub listener: PlayerId,
    /// True if audible via V6 proximity.
    pub via_proximity: bool,
    /// Matching script channels.
    pub via_channels: Vec<ChannelId>,
    /// Highest effective priority class (`100` proximity default, channel member priority `0..=250`).
    pub priority: u8,
    /// Distance in millimetres (`u32::MAX` if channel-only).
    pub distance_mm: u32,
}

/// Top-N stream selection output for one listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerSelection {
    /// Selected active speakers (length `<= config.max_streams`).
    pub selected: Vec<PlayerId>,
}

#[derive(Debug, Clone, Default)]
struct ChannelMember {
    speak: bool,
    listen: bool,
    priority: u8,
}

#[derive(Debug, Clone)]
struct ChannelState {
    config: ChannelConfig,
    members: BTreeMap<PlayerId, ChannelMember>,
    floor_holder: Option<PlayerId>,
}

#[derive(Debug, Clone, Default)]
struct SpeakerIngressState {
    window_start_ms: u64,
    frames_in_window: u32,
    bytes_in_window: u32,
    spurt_start_ms: Option<u64>,
    last_spurt_end_ms: Option<u64>,
    last_seq: Option<u16>,
}

/// Stateful selective-forwarding unit enforcing ADR-0011 ingress validation, dual-side V6 audibility,
/// channels/talk-slots, unlinkable block tokens, and Top-N listener selection.
#[derive(Debug, Clone)]
pub struct VoiceSfu {
    config: VoiceConfig,
    k_block: [u8; 32],
    players: HashMap<PlayerId, ProximityState>,
    slots: HashMap<PlayerId, [Option<TalkSlotBinding>; 4]>,
    channels: BTreeMap<ChannelId, ChannelState>,
    blocks: HashMap<PlayerId, HashSet<[u8; 16]>>,
    local_mutes: HashMap<PlayerId, HashSet<PlayerId>>,
    ingress: HashMap<PlayerId, SpeakerIngressState>,
}

impl VoiceSfu {
    /// Creates a new SFU with world `config` and per-world block-token key `k_block`.
    pub fn new(config: VoiceConfig, k_block: [u8; 32]) -> Self {
        Self {
            config,
            k_block,
            players: HashMap::new(),
            slots: HashMap::new(),
            channels: BTreeMap::new(),
            blocks: HashMap::new(),
            local_mutes: HashMap::new(),
            ingress: HashMap::new(),
        }
    }

    /// Updates a player's spatial & moderation mirror state (fed at 5 Hz + immediate removals on Space change).
    pub fn upsert_player(&mut self, player: PlayerId, state: ProximityState) {
        self.players.insert(player, state);
        // Default slot 0 to proximity if unbound (ADR-0011 §D5).
        self.slots.entry(player).or_insert_with(|| {
            [
                Some(TalkSlotBinding {
                    proximity: true,
                    channels: Vec::new(),
                    max_spurt_s: None,
                }),
                None,
                None,
                None,
            ]
        });
    }

    /// Removes a player on disconnect, cleaning channel memberships and floor locks.
    pub fn remove_player(&mut self, player: PlayerId) {
        self.players.remove(&player);
        self.slots.remove(&player);
        self.blocks.remove(&player);
        self.local_mutes.remove(&player);
        self.ingress.remove(&player);
        for ch in self.channels.values_mut() {
            ch.members.remove(&player);
            if ch.floor_holder == Some(player) {
                ch.floor_holder = None;
            }
        }
    }

    /// Binds one of a player's 4 talk slots (`0..4`).
    pub fn bind_slot(
        &mut self,
        player: PlayerId,
        slot_idx: usize,
        binding: Option<TalkSlotBinding>,
    ) -> bool {
        let Some(arr) = self.slots.get_mut(&player) else {
            return false;
        };
        let Some(slot) = arr.get_mut(slot_idx) else {
            return false;
        };
        *slot = binding;
        true
    }

    /// Creates a script-owned voice channel.
    pub fn create_channel(&mut self, config: ChannelConfig) -> bool {
        if self.channels.contains_key(&config.id) {
            return false;
        }
        self.channels.insert(
            config.id,
            ChannelState {
                config,
                members: BTreeMap::new(),
                floor_holder: None,
            },
        );
        true
    }

    /// Adds or updates a player's membership in `channel` (enforcing `max_listeners` and `max_memberships_per_player`).
    pub fn set_channel_member(
        &mut self,
        channel: ChannelId,
        player: PlayerId,
        speak: bool,
        listen: bool,
        priority: u8,
    ) -> bool {
        let current_memberships = self
            .channels
            .values()
            .filter(|c| c.members.contains_key(&player))
            .count();
        let Some(ch) = self.channels.get_mut(&channel) else {
            return false;
        };
        let already = ch.members.contains_key(&player);
        if !already && current_memberships >= self.config.max_memberships_per_player {
            return false;
        }
        if !already
            && listen
            && ch.members.values().filter(|m| m.listen).count()
                >= usize::try_from(ch.config.max_listeners).unwrap_or(usize::MAX)
        {
            return false;
        }
        ch.members.insert(
            player,
            ChannelMember {
                speak,
                listen,
                priority,
            },
        );
        true
    }

    /// Registers a persisted block token for `listener` (from `VoiceBlock` scope 0; ADR-0011 §D7).
    pub fn add_block_token(&mut self, listener: PlayerId, token: [u8; 16]) {
        self.blocks.entry(listener).or_default().insert(token);
    }

    /// Sets a session-only local mute (`VoiceBlock` scope 1), freeing the listener's stream slot.
    pub fn set_local_mute(&mut self, listener: PlayerId, speaker: PlayerId, muted: bool) {
        let set = self.local_mutes.entry(listener).or_default();
        if muted {
            set.insert(speaker);
        } else {
            set.remove(&speaker);
        }
    }

    /// True if `listener` has blocked or locally muted `speaker`.
    pub fn is_blocked_or_muted(&self, listener: PlayerId, speaker: PlayerId) -> bool {
        if self
            .local_mutes
            .get(&listener)
            .is_some_and(|s| s.contains(&speaker))
        {
            return true;
        }
        let tok = block_token(&self.k_block, listener, speaker);
        self.blocks
            .get(&listener)
            .is_some_and(|set| set.contains(&tok))
    }

    /// Validates an incoming C→S `0x0A VOICE` chunk against ingress caps, bound talk slots, spurt limits,
    /// sequence progression, and server mute (ADR-0011 §D4).
    pub fn validate_ingress(
        &mut self,
        speaker: PlayerId,
        chunk: &ClientVoiceChunk,
        now_ms: u64,
    ) -> Result<(bool, Vec<ChannelId>), VoiceReject> {
        let p = self.players.get(&speaker).ok_or(VoiceReject::ServerMuted)?;
        if p.server_muted {
            return Err(VoiceReject::ServerMuted);
        }

        // Check bound talk slots and collect union of targets + smallest spurt limit.
        let slot_arr = self.slots.get(&speaker).ok_or(VoiceReject::UnboundSlot)?;
        let mut wants_proximity = false;
        let mut target_channels = BTreeSet::new();
        let mut spurt_limit_s = self.config.max_spurt_s;
        let mut any_bound = false;
        for bit in 0..4_usize {
            if (chunk.slot_mask & (1_u8 << bit)) != 0 {
                let Some(Some(binding)) = slot_arr.get(bit) else {
                    return Err(VoiceReject::UnboundSlot);
                };
                any_bound = true;
                if binding.proximity {
                    wants_proximity = true;
                }
                for &ch in &binding.channels {
                    target_channels.insert(ch);
                }
                if let Some(ov) = binding.max_spurt_s {
                    let capped = ov.min(self.config.max_spurt_s_hard);
                    spurt_limit_s = spurt_limit_s.min(capped);
                }
            }
        }
        if !any_bound {
            return Err(VoiceReject::UnboundSlot);
        }

        // Rate bucket (1 s window with 2 s burst tolerance).
        let state = self.ingress.entry(speaker).or_default();
        if now_ms.saturating_sub(state.window_start_ms) >= 1_000 {
            state.window_start_ms = now_ms;
            state.frames_in_window = 0;
            state.bytes_in_window = 0;
        }
        let chunk_frames = u32::try_from(chunk.frames.len()).unwrap_or(u32::MAX);
        let chunk_bytes: u32 = chunk
            .frames
            .iter()
            .map(|f| u32::try_from(f.len()).unwrap_or(u32::MAX))
            .fold(0_u32, u32::saturating_add);
        let next_frames = state.frames_in_window.saturating_add(chunk_frames);
        let next_bytes = state.bytes_in_window.saturating_add(chunk_bytes);
        if next_frames > self.config.max_frames_per_sec.saturating_mul(2)
            || next_bytes > self.config.max_bytes_per_sec.saturating_mul(2)
        {
            return Err(VoiceReject::RateExceeded);
        }
        state.frames_in_window = next_frames;
        state.bytes_in_window = next_bytes;

        // Spurt start/gap/duration & sequence checks.
        if chunk.start {
            if let Some(last_end) = state.last_spurt_end_ms
                && now_ms.saturating_sub(last_end) < self.config.spurt_gap_ms
            {
                return Err(VoiceReject::SpurtLimit);
            }
            state.spurt_start_ms = Some(now_ms);
            state.last_seq = Some(chunk.seq);
        } else {
            if let Some(prev) = state.last_seq {
                let delta = chunk.seq.wrapping_sub(prev);
                if delta == 0 || delta > 64 {
                    return Err(VoiceReject::BadSequence);
                }
            }
            state.last_seq = Some(chunk.seq);
            let start_ms = *state.spurt_start_ms.get_or_insert(now_ms);
            let max_ms = u64::from(spurt_limit_s).saturating_mul(1_000);
            if !chunk.end && now_ms.saturating_sub(start_ms) > max_ms {
                return Err(VoiceReject::SpurtLimit);
            }
        }
        if chunk.end {
            state.last_spurt_end_ms = Some(now_ms);
            state.spurt_start_ms = None;
            for ch in self.channels.values_mut() {
                if ch.floor_holder == Some(speaker) {
                    ch.floor_holder = None;
                }
            }
        }

        // Apply single-floor channel arbitration.
        let mut admitted_channels = Vec::new();
        for ch_id in target_channels {
            if let Some(ch) = self.channels.get_mut(&ch_id)
                && ch.members.get(&speaker).is_some_and(|m| m.speak)
            {
                match ch.config.floor {
                    ChannelFloor::Open => admitted_channels.push(ch_id),
                    ChannelFloor::Single => {
                        if ch.floor_holder.is_none() || ch.floor_holder == Some(speaker) {
                            if !chunk.end {
                                ch.floor_holder = Some(speaker);
                            }
                            admitted_channels.push(ch_id);
                        }
                    }
                }
            }
        }

        Ok((wants_proximity, admitted_channels))
    }

    /// Evaluates the V6 `hears(listener, speaker)` predicate (ADR-0011 §D5) for a single pair.
    /// Called on BOTH the speaker's voice role (privacy) and the listener's voice role (injection defense).
    pub fn check_pair_audibility(
        &self,
        speaker: PlayerId,
        listener: PlayerId,
        wants_proximity: bool,
        speaker_channels: &[ChannelId],
        already_audible: bool,
    ) -> Option<DeliveryDecision> {
        if speaker == listener {
            return None;
        }
        let sp = self.players.get(&speaker)?;
        let lp = self.players.get(&listener)?;
        if sp.server_muted || lp.server_deafened || self.is_blocked_or_muted(listener, speaker) {
            return None;
        }

        let mut via_proximity = false;
        let mut distance_mm = u32::MAX;
        let mut best_priority = 0_u8;

        // V6 proximity: strict SpaceId equality (different layers NEVER hear each other, L10),
        // non-hidden/spectator, within range (+ hysteresis if already audible).
        if wants_proximity
            && !sp.hidden_or_spectator
            && !lp.hidden_or_spectator
            && sp.space == lp.space
        {
            let dx = f64::from(sp.position.x) - f64::from(lp.position.x);
            let dy = f64::from(sp.position.y) - f64::from(lp.position.y);
            let dz = f64::from(sp.position.z) - f64::from(lp.position.z);
            let dist = (dx * dx + dy * dy + dz * dz).sqrt();
            let base_range = f64::from(sp.range_m.clamp(0.0, self.config.max_range_m));
            let limit = if already_audible {
                base_range + f64::from(self.config.range_hysteresis_m)
            } else {
                base_range
            };
            if dist <= limit {
                via_proximity = true;
                distance_mm = (dist * 1000.0).clamp(0.0, f64::from(u32::MAX)) as u32;
                best_priority = 100; // Proximity default priority class (ADR-0011 §D5).
            }
        }

        // Script-owned channels are world-scoped (LP C4: reach across layers without exposing Space/position).
        let mut via_channels = Vec::new();
        for &ch_id in speaker_channels {
            if let Some(ch) = self.channels.get(&ch_id)
                && let Some(sm) = ch.members.get(&speaker)
                && sm.speak
                && ch.members.get(&listener).is_some_and(|lm| lm.listen)
            {
                via_channels.push(ch_id);
                best_priority = best_priority.max(sm.priority);
            }
        }

        if via_proximity || !via_channels.is_empty() {
            Some(DeliveryDecision {
                listener,
                via_proximity,
                via_channels,
                priority: best_priority,
                distance_mm,
            })
        } else {
            None
        }
    }

    /// Computes all eligible listeners for `speaker` (capped at `max_proximity_audience` nearest for proximity).
    pub fn evaluate_sender_targets(
        &self,
        speaker: PlayerId,
        wants_proximity: bool,
        speaker_channels: &[ChannelId],
    ) -> Vec<DeliveryDecision> {
        let mut prox_only = Vec::new();
        let mut channel_matches = Vec::new();
        for &listener in self.players.keys() {
            if let Some(dec) = self.check_pair_audibility(
                speaker,
                listener,
                wants_proximity,
                speaker_channels,
                false,
            ) {
                if dec.via_channels.is_empty() {
                    prox_only.push(dec);
                } else {
                    channel_matches.push(dec);
                }
            }
        }
        prox_only.sort_by_key(|d| (d.distance_mm, d.listener));
        prox_only.truncate(self.config.max_proximity_audience);
        channel_matches.extend(prox_only);
        channel_matches
    }

    /// Selects up to `config.max_streams` active speakers for `listener` (dominant-speaker Top-N; ADR-0011 §D5).
    /// Orders by: (1) priority class (descending), (2) nearer first (`distance_mm` ascending), (3) speaker id.
    pub fn select_listener_streams(
        &self,
        candidates: &[(PlayerId, DeliveryDecision)],
    ) -> ListenerSelection {
        let mut ranked: Vec<&(PlayerId, DeliveryDecision)> = candidates.iter().collect();
        ranked.sort_by(|a, b| {
            b.1.priority
                .cmp(&a.1.priority)
                .then_with(|| a.1.distance_mm.cmp(&b.1.distance_mm))
                .then_with(|| a.0.cmp(&b.0))
        });
        let selected = ranked
            .into_iter()
            .take(self.config.max_streams)
            .map(|(pid, _)| *pid)
            .collect();
        ListenerSelection { selected }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_chunk(seq: u16, start: bool, end: bool) -> ClientVoiceChunk {
        let mut frame = vec![0x55; 50];
        frame[0] = 9 << 3;
        ClientVoiceChunk {
            slot_mask: 0b0001,
            start,
            end,
            seq,
            frames: vec![frame],
        }
    }

    #[test]
    fn v6_isolates_different_layers_while_channels_bridge_worlds_and_blocks_apply() {
        let mut sfu = VoiceSfu::new(VoiceConfig::default(), [0xAB; 32]);
        let s1 = SpaceId::new(1).unwrap();
        let s2 = SpaceId::new(2).unwrap();
        let alice = PlayerId::new(1).unwrap();
        let bob_same_layer = PlayerId::new(2).unwrap();
        let carol_other_layer = PlayerId::new(3).unwrap();
        let dave_far = PlayerId::new(4).unwrap();

        sfu.upsert_player(
            alice,
            ProximityState {
                space: s1,
                position: Vec3::new(0.0, 0.0, 0.0),
                range_m: 10.0,
                hidden_or_spectator: false,
                server_muted: false,
                server_deafened: false,
            },
        );
        sfu.upsert_player(
            bob_same_layer,
            ProximityState {
                space: s1,
                position: Vec3::new(5.0, 0.0, 0.0),
                range_m: 10.0,
                hidden_or_spectator: false,
                server_muted: false,
                server_deafened: false,
            },
        );
        sfu.upsert_player(
            carol_other_layer,
            ProximityState {
                space: s2, // Different layer at exact same coordinates!
                position: Vec3::new(0.5, 0.0, 0.0),
                range_m: 10.0,
                hidden_or_spectator: false,
                server_muted: false,
                server_deafened: false,
            },
        );
        sfu.upsert_player(
            dave_far,
            ProximityState {
                space: s1,
                position: Vec3::new(50.0, 0.0, 0.0),
                range_m: 10.0,
                hidden_or_spectator: false,
                server_muted: false,
                server_deafened: false,
            },
        );

        let (prox, chs) = sfu
            .validate_ingress(alice, &valid_chunk(1, true, false), 1_000)
            .unwrap();
        assert!(prox);
        assert!(chs.is_empty());

        // Proximity hears ONLY Bob (same SpaceId & <= 10 m); Carol in SpaceId(2) MUST NOT hear Alice!
        let targets = sfu.evaluate_sender_targets(alice, prox, &chs);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].listener, bob_same_layer);
        assert!(targets[0].via_proximity);

        // Unlinkable block token suppresses Alice for Bob.
        let tok = block_token(&[0xAB; 32], bob_same_layer, alice);
        sfu.add_block_token(bob_same_layer, tok);
        assert!(sfu.evaluate_sender_targets(alice, prox, &chs).is_empty());

        // Script-owned radio channel bridges Alice (Space 1) -> Carol (Space 2) without leaking Space data.
        let radio = ChannelId::new(100).unwrap();
        assert!(sfu.create_channel(ChannelConfig {
            id: radio,
            floor: ChannelFloor::Single,
            max_listeners: 512,
        }));
        assert!(sfu.set_channel_member(radio, alice, true, true, 180));
        assert!(sfu.set_channel_member(radio, carol_other_layer, false, true, 100));
        assert!(sfu.bind_slot(
            alice,
            0,
            Some(TalkSlotBinding {
                proximity: true,
                channels: vec![radio],
                max_spurt_s: None,
            })
        ));
        let (prox2, chs2) = sfu
            .validate_ingress(alice, &valid_chunk(2, false, false), 1_040)
            .unwrap();
        let targets2 = sfu.evaluate_sender_targets(alice, prox2, &chs2);
        assert_eq!(targets2.len(), 1);
        assert_eq!(targets2[0].listener, carol_other_layer);
        assert!(!targets2[0].via_proximity);
        assert_eq!(targets2[0].via_channels, vec![radio]);
    }

    #[test]
    fn ingress_enforces_spurt_limit_and_gap_and_top_n_caps_streams() {
        let mut sfu = VoiceSfu::new(VoiceConfig::default(), [0x11; 32]);
        let s1 = SpaceId::new(1).unwrap();
        let p1 = PlayerId::new(1).unwrap();
        sfu.upsert_player(
            p1,
            ProximityState {
                space: s1,
                position: Vec3::new(0.0, 0.0, 0.0),
                range_m: 10.0,
                hidden_or_spectator: false,
                server_muted: false,
                server_deafened: false,
            },
        );
        // Start spurt at t=1000ms -> OK.
        assert!(
            sfu.validate_ingress(p1, &valid_chunk(1, true, false), 1_000)
                .is_ok()
        );
        // Past 60 s spurt limit -> SpurtLimit.
        assert_eq!(
            sfu.validate_ingress(p1, &valid_chunk(2, false, false), 62_000),
            Err(VoiceReject::SpurtLimit)
        );
        // End spurt at t=62_000, immediately restart at t=62_100 (< 300 ms gap) -> SpurtLimit.
        assert!(
            sfu.validate_ingress(p1, &valid_chunk(3, false, true), 62_000)
                .is_ok()
        );
        assert_eq!(
            sfu.validate_ingress(p1, &valid_chunk(4, true, false), 62_100),
            Err(VoiceReject::SpurtLimit)
        );
        // Restart after >= 300 ms silence -> OK.
        assert!(
            sfu.validate_ingress(p1, &valid_chunk(4, true, false), 62_400)
                .is_ok()
        );

        // Top-N caps 6 active speakers down to 4 (highest priority + nearest).
        let cands: Vec<(PlayerId, DeliveryDecision)> = (1..=6_u64)
            .map(|i| {
                (
                    PlayerId::new(i).unwrap(),
                    DeliveryDecision {
                        listener: PlayerId::new(99).unwrap(),
                        via_proximity: true,
                        via_channels: vec![],
                        priority: if i == 6 { 180 } else { 100 },
                        distance_mm: (i as u32) * 1000,
                    },
                )
            })
            .collect();
        let sel = sfu.select_listener_streams(&cands);
        assert_eq!(
            sel.selected,
            vec![
                PlayerId::new(6).unwrap(),
                PlayerId::new(1).unwrap(),
                PlayerId::new(2).unwrap(),
                PlayerId::new(3).unwrap(),
            ]
        );
    }
}
