# ADR-0011: Voice — proximity audibility (V6) and script-controlled audiences (role `voice`, crate `vn-voice`)

- Status: **Proposed** (rev 1). Date: 2026-12-01. Author: network-architect. Reviewers: chief-architect (accepts; owns
  the contract deltas), security-engineer (T4: privacy, decoder exposure, abuse, DoS), server-engineer (gateway
  co-location, bus), client-engineer (client core voice), runtime-architect and scripting-engineer (`vn:voice` IDL,
  capabilities, hooks), qa-engineer (simulation plan), gameplay-designer (default values).
- Binding inputs: D2, D3, D4, D9, D10, D11; `spec/contracts.md` rev 3 (§2.3 V1-V6, §2.5, §3.1, §3.3 B1/B2/B5, §5.2,
  §5.5, §5.8, §5.11, §5.12, §5.14, §5.15, §6 M5); ADR-0002 rev 4.1 (§D5-§D7, §D9 "Voice (own ADR)", §D10); ADR-0003
  rev 4.1 (§D9 interest and tiers, §D12 capacity); ADR-0004 (§c.3, §h capabilities); ADR-0006 (WIT profile, `@vn`
  tags); `spec/threat-model.md` v0. Rules are cited, not restated.
- **This ADR changes contracts.** Until chief-architect accepts the "Contract deltas" section, contracts wins and this
  ADR is not implementable. Notable: ADR-0002 §D9 sketched "voice-scoped tokens through relays"; this ADR replaces that
  with voice riding the existing game session (§D2, Option B rejected).
- Tags: `[CONFIRMED](URL, date)`, `[ASSUMED]`, `[UNKNOWN]`; our numbers are `[INVENTED]` defaults in `voice.toml` /
  world config `[voice]`. No game fact is used; GTA VI audio is behind the adapter (Q-031).

## Plain answers
1. **Does the framework ship voice?** Yes: the transport, a selective-forwarding unit (SFU), the V6 audibility rule and
   moderation primitives. Owners decide radio, phone calls, intercoms, ranges and policy through scripts (D11). Owners
   could not build it themselves: client scripts may not open sockets (contracts §5.12), worlds must not expose player
   IPs (§5.15), and V6 needs Space and attachment data that L10 hides from everyone but the framework.
2. **Where does it run?** Voice rides the player's **existing game session** (same netcode keys, relays, REBIND,
   resume) as VNP chunk `0x0A VOICE`. A `voice` role is co-located with **each gateway** in the edge child. It has no
   port, no token and no listener of its own. Voice roles forward to each other over the mTLS bus, push-only.
3. **Who hears whom?** The server decides the audible set: proximity (V6 mutual visibility within the speaker's range)
   or membership of a script channel through a talk slot the server bound. It is checked **twice**, by the speaker's
   voice role (privacy) and by the listener's (injection). Clients decode, mix, attenuate and spatialize. **Servers
   never mix and never decode audio.**
4. **Cost (assumption set A, §D6):** while talking ≈3.0 KB/s up; listening ≈3.3 KB/s per active speaker, at most
   ≈11.4 KB/s (4 streams), outside the 32 KB/s game cap. At 50k players ≈+1.0 Gbit/s egress (+8%) and ≈+0.26 Mpps
   (+9.5%) on relays.

## Context

| # | Fact | Tag |
|---|---|---|
| VF1 | Opus: 6-510 kbit/s; frames of 2.5, 5, 10, 20, 40 and 60 ms; algorithmic delay 5-65.2 ms; SILK adds 5 ms look-ahead plus ≤1.5 ms for resampling; sweet spots at 20 ms are 16-20 kbit/s for WB speech and 28-40 for FB speech; in-band FEC re-encodes important speech at a lower bitrate into a *subsequent* packet; DTX sends one frame per 400 ms; the TOC byte is `config(5) s(1) c(2)`, with 20 ms configs 1, 5, 9 (SILK NB/MB/WB), 13, 15 (Hybrid) and 19, 23, 27, 31 (CELT); well-formedness rules R1-R7; frames ≤1,275 B | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc6716.txt §2, §2.1.1, §2.1.7, §2.1.9, §3.1, §3.4, 2026-12-01) |
| VF2 | Encrypted VBR voice leaks content through packet sizes (known phrases recognised); VBR SHOULD NOT be used for sensitive content; VAD leaks talk timing; RECOMMENDED: a random end-of-spurt overhang with a half-life of "a few hundred milliseconds" | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc6562.txt §1-§4, 2026-12-01) |
| VF3 | ITU-T G.114: most users are "very satisfied" when mouth-to-ear delay is ≤200 ms; quality degrades rapidly above that | [CONFIRMED secondary](https://en.wikipedia.org/wiki/Latency_(audio), 2026-12-01) |
| VF4 | FiveM (design reference only, D9): voice was Mumble-based. In its Enhanced build Mumble is deprecated for a **server-owned** voice API (non-spatial, spatial-within-maxDistance, custom and temporary channels; the server owns membership, mute and deaf; members are removed on disconnect). Legacy Mumble "allows client-controlled voice channels. Any client can join any channel and listen to any conversation". An optional external voice server exists. Voice chat is off by default (`sv_voiceChat` false). Client bitrate range 16-128 kbit/s, default 48 kbit/s. Submixes give radio effects through the game's audio engine | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/voice/, https://docs.fivem.net/docs/server-manual/server-commands/, 2026-12-01) |
| VF5 | Mumble: clients register whisper targets 1-30 on the control channel and tag voice packets with them; senders may append a float[3] position for client-side positional audio | [CONFIRMED](https://github.com/mumble-voip/mumble/blob/master/docs/dev/network-protocol/voice_data.md, 2026-12-01) |
| VF6 | alt:V had server `VoiceChannel(isSpatial, maxDistance)` with add, remove, mute, priority and filter. RageMP had a server-side `enableVoiceTo(target)` listen edge per player pair. Both platforms shut down in 2026 (Q-001 note) | [CONFIRMED](https://docs.altv.mp/js/api/alt-server.VoiceChannel.html, 2026-12-01; https://web.archive.org/web/20241207234704/https://wiki.rage.mp/index.php?title=Player::enableVoiceTo) |
| VF7 | Jitsi Videobridge caps the streams per receiver (LastN), ordered by speech activity, dominant speaker first | [CONFIRMED](https://github.com/jitsi/jitsi-videobridge/blob/master/doc/allocation.md, 2026-12-01) |
| VF8 | Discord DAVE: end-to-end encrypted SFU calls via an MLS group in which the voice gateway acts as delivery and authentication service; senders encrypt encoded frames; deployed from 2024-09 | [CONFIRMED](https://github.com/discord/dave-protocol/blob/main/protocol.md, v1.1, 2026-12-01) |
| VF9 | libopus is BSD-3-Clause and is fuzzed in OSS-Fuzz (libFuzzer, AFL, honggfuzz; ASan, UBSan, MSan). CVE-2017-0381: SILK NLSF information disclosure. CVE-2026-63633: an integrator sized the wrong output buffer for `opus_decode` | [CONFIRMED](https://github.com/xiph/opus/blob/main/COPYING, https://github.com/google/oss-fuzz/blob/master/projects/opus/project.yaml, https://nvd.nist.gov, 2026-12-01) |
| VF10 | Crates: `opus` 0.4.0 (MIT/Apache-2.0) over `opusic-sys` 0.7 (BSD-3-Clause, bundles libopus); `cpal` 0.18.2 (Apache-2.0); `nnnoiseless` 0.5.2 (BSD-3-Clause); `str0m` 0.26.0 and `webrtc` 0.21.2 (MIT/Apache); pure-Rust Opus: `opus-decoder` 0.1.1 (MIT OR Apache-2.0), `opus-pure` 0.2.6, `rusty-opus` 1.2.1, `opus-rs` 0.1.42 (BSD-3-Clause), all first published in 2026; `neteq` 1.0.4. ViSQOL is Apache-2.0. All are on the `deny.toml` allow-list; maturity of the 2026 crates is [UNKNOWN] (Q-032) | [CONFIRMED](https://crates.io/api/v1/crates/, https://api.github.com/repos/google/visqol, 2026-12-01) |

**Internal inputs.** ADR-0003 §D9 already puts "voice within 30 m" in tier T0 and §D12 excludes voice from the
32 KB/s budget. ADR-0002 relays are packet-bound (2.75 Mpps at 50k). V6 makes proximity voice audible iff mutually
visible. ADR-0004 §c.3: voice follows visibility and is unaffected by handoffs and hot reload. §5.12 makes the
microphone consent-gated. §5.8 forbids recording voice. LP C4 makes phone, radio and chat channels world-scoped.

**Forces.** (1) D11: the framework provides mechanism, owners provide gameplay. (2) V6 and L10: hearing someone
invisible leaks layering. (3) D2: relays and gateways are packet-bound, and crowds of 2k-5k exist (D4). (4) Any player's
frames reach other players' game processes (asset A1), and a hostile world must not reach the microphone (T-19).
(5) Never record (§5.8). (6) Everything must be testable with the mock adapter (D1).

## Options

**O1 Who ships voice** (D11)

| Option | Verdict |
|---|---|
| a. Nothing: owners integrate a third-party voice service | **rejected**: client resources cannot open sockets (§5.12); an external service learns player IPs and cannot apply V6 without Space data (L10); FiveM's client-controlled channels show the eavesdropping result (VF4) |
| b. Transport only; scripts set every listen edge (VF6 RageMP pattern) | **rejected for proximity**: sim scripts would recompute O(neighbours) edges at 5 Hz for 50k players, and one script bug leaks layers. Kept for channels |
| **c. Transport + SFU + V6 proximity + generic script audiences (channels, talk slots) + moderation primitives** | **chosen**: matches the server-owned model shipped prior art converged on (VF4, VF6), without gameplay |
| d. Built-in radio, phone or 911 systems | **rejected** (D11 F2; LP C4 marks them owner territory) |

**O2 Media path**

| Criterion | **A. Game session + voice role per gateway** | B. Voice token + dedicated SFU nodes via relays | C. WebRTC SFU (DTLS-SRTP, ICE) | D. Embedded Mumble-protocol server | E. P2P |
|---|---|---|---|---|---|
| New handshake, token, resume, REBIND path | none | a second of each | DTLS + ICE + TURN-like relays | TLS control + UDP crypto, own auth | n/a |
| Exposure | none new (relays only) | relays (second flow) | ICE candidates leak addresses unless relay-only | a second public port | player IPs (forbidden, §5.15) |
| Relay packets at 50k | +0.26 Mpps (coalesced, §D6) | ≥ +0.5 Mpps (no coalescing) | as B | as B | — |
| V6 data | gateway mirror already holds it | must be streamed to SFUs | must be streamed | the client positions itself (VF5): leaks | — |
| Failure coupling | voice fails with its gateway (resume ≤5 s) | independent | independent | independent | — |
| New parser and crypto surface | one chunk and a few messages | a second netcode session | large (DTLS, SRTP, ICE, SDP) | large | — |
| Verdict | **chosen** | rejected; it remains the scale-out shape (§D2) | rejected (revisit for browser UI) | rejected (D9; VF4 security lesson) | rejected |

F. **Spatially sharded voice nodes per Region**: rejected. A Region holds ≤5,000 players (R3), borders would need
SFU cascades, and every border crossing would rebind voice (G3 forbids visible effects).

**O3 Mixing.** **SFU with client mixing: chosen.** MCU server mixing is rejected: a server decoder in an edge role, one
encode per listener (≈5,000 encodes for one crowd [ASSUMED ≥50 per core]), +20-40 ms of server jitter buffering, and
no per-source spatialization, mute or volume. A hybrid "crowd bed" mix is rejected for M5 (revisit trigger).

**O4 Where audibility is computed.** (a) Cells (ADR-0003 §D9 wording): they would need a new cell → voice stream per
pair. (b) Listener side only, pull: a compromised gateway could subscribe to anyone. (c) Speaker side only, push: a
compromised gateway could push to anyone. **(d) Both sides on gateway mirrors, push, delivered iff both agree:
chosen.** One V1/V2/portal predicate from `vn-spatial` is evaluated by each gateway's interest pass on the uncapped
candidate set.

**O5 Codec.** **Opus CBR 20 ms: chosen** (VF1). Opus VBR is rejected because off-site relays may be third-party and VF2
applies. Neural codecs were not evaluated (revisit).

## Decision

### D1 Scope (D11)
- **Framework:** capture and playback in the client core; the codec; the VOICE wire; the SFU (`vn-voice`); the V6
  proximity rule; channels and talk slots as generic audience primitives; mutes, blocks, the report hook and
  speaking-state events; caps, metrics, conformance and the mock path.
- **Owners, through scripts:** whether voice is on; ranges and curves; radio, phone, intercom and broadcast designs;
  who may speak where; moderation policy; bans (J5); any UI.
- **Never:** recording or storing audio; audio access for scripts (PCM in or out) on any side; server-side decoding or
  mixing; transmission the player did not trigger.

### D2 Topology
```
 speaker ─UDP game session (+0x0A VOICE)─► relay ─► gateway G1 ══in-process bus══ voice V1 ─┐ push-only VoiceForward
 listener ◄─UDP same session as its game data── relay ◄─ gateway G2 ══in-process══ voice V2 ◄┘ (mTLS bus, batched 10 ms)
 cells ── deltas ──► gateway mirrors ── interest pass ──► VoiceNeighbours (uncapped, V1/V2/portal, ≤ max_range) ──► voice
 auth ── SessionRoute{session, PlayerId, gateway} ──► every voice role ;  record authority ── voice directory ──► every voice role
```
- **One voice role per gateway**, in the same edge child, linked over in-process bus links (B5). `vn-voice` depends
  only on `core/*` and `vn-bus`, and `vn-gateway` does not depend on it; `vn-server` composes both (B2). The voice role
  has no listener, token or key beyond its child certificate and the block-token key (§D7). **Scale-out shape:**
  voice roles MAY later run on their own nodes over the same messages (one extra on-site hop) if §D12 shows gateway CPU
  is the limit.
- **Push only:** a voice role forwards only frames of its own gateway's sessions and never requests others' audio. It
  is a selective forwarder: it parses our headers and the Opus TOC byte and nothing else.
- **Cells never touch voice frames** (tick budget §5.10 unchanged); they only receive `voice.speakingChanged`
  metadata (§D8).
- **No codec code in any server binary.** A CI check fails if `opus`, `opusic-sys` or any Opus crate enters the
  dependency tree of `vn-server` or any server role.

### D3 Codec and the client pipeline
| Parameter | Default [INVENTED] | Range / note |
|---|---|---|
| Codec | Opus, application VOIP, mono, 48 kHz I/O | VF1 |
| Frame | 20 ms | only 20 ms TOC configs are accepted (§D4) |
| Rate | **CBR** 20 kbit/s = 50 B per frame | 12-40 kbit/s per world; VBR refused (VF2) |
| Packetization `packet_ms` | **40** (2 frames per datagram) | 20 (low latency, ≈3× the extra packets, §D6) or 60 |
| FEC | in-band, `packet_loss_perc = max(5, measured uplink loss %)` | VF1; PLC for the rest |
| DTX | off; the transmit gate sends nothing outside talk spurts | VF1 |
| Gate | push-to-talk per talk slot (default); voice activation only if the player opts in, and only for slot 0 | §D7 |
| Spurt end | random overhang, exponential, half-life 200 ms, cap 600 ms | VF2 |

- **Capture** (client core, after consent): device → resample to 48 kHz → high-pass → AGC → optional noise suppression
  (`nnnoiseless`, measured, Q-034) → gate → encode → `VOICE` chunk in the next datagram. While transmitting, the core's
  send loop runs at `packet_ms` and merges due OWNER/INPUT data into those datagrams. Acoustic echo cancellation is
  deferred (headsets assumed, Q-034).
- **Playback, per source:** jitter buffer → decode (FEC from the next packet, else PLC) → **loudness normaliser and
  limiter** (max +12 dB gain, −1 dBFS ceiling; scripts cannot disable it) → spatializer → effect preset → mixer →
  device.
  - The spatializer computes distance gain from the server-sent range and rolloff using the speaker entity's
    **locally known** position (snapshots, never a sender-supplied position, unlike VF5), with equal-power panning by
    azimuth to the camera.
  - Effect presets: `none`, `radio`, `phone`, `muffled`.
  - Decoder output buffers are sized for the Opus maximum (120 ms = 5,760 samples per channel at 48 kHz, VF9).
- **Jitter buffer:** target = clamp(2 × jitter p95 + 10 ms, 20, 160) ms, re-planned at each spurt start (the `start`
  flag). Within a spurt, late frames use FEC or PLC. A backlog above target + 80 ms drops ≤1 frame per 200 ms. A
  proximity source's buffer is **flushed when its entity despawns**: a Space change shows as a despawn (L10), so no
  buffered audio from before the change plays.
- **Audio I/O** behind a `VoiceAudio` trait. Backends: `os` (`cpal`: WASAPI, CoreAudio, ALSA); `mock` (§D10); and
  `adapter`, reserved for adapter capabilities `VOICE_OUTPUT_3D` and `VOICE_INPUT` (game 3D audio and submixes as in
  VF4), [UNKNOWN] for GTA VI (Q-031). Audio threads never call the adapter (ADR-0005 §6); the pump copies the listener
  pose and source positions into a lock-free snapshot each frame.
- **Library:** libopus via `opus` → `opusic-sys` (client only, VF10), pinned. It joins the §5.19 engine watch and the
  72 h / 7 day patch SLA. A memory-safe decoder replaces it on the receive path once Q-032 qualifies one.

### D4 Wire (inside the netcode payload; byte layouts and vectors go to `spec/net.md`)
- **Negotiation:** a Hello/Welcome feature bit `voice`. A peer that did not negotiate it never receives `0x0A` (unknown
  chunk types <0x80 disconnect, ADR-0002 §D5).
- **Channel 8 VOICE**: unreliable, newest-first, never retransmitted or fragmented, both directions; chunk `0x0A`.
```
 C→S 0x0A: | talk u8: b0-3 slot mask, b4 start, b5 end, b6-7 = 0 | seq u16 (20 ms index of the first frame) | n u8 (1-3) |
           | n × (len u8 (1-160), opus frame) |                              → 108 B for 2 × 50 B frames (incl. chunk header)
 S→C 0x0A: | n_src u8 (1-8) | n_src × ( source u8 | flags u8: b0 start, b1 end, b2-7 = 0 | seq u16 | n u8 | n × (len u8, opus) ) |
                                                                              → 107 B per source per 40 ms
```
- **Ingress validation, cheapest first** (the voice role; failures increment counters and, past thresholds, emit
  `voice.*` security events):
  1. Feature negotiated; chunk length consistent; 1 ≤ n ≤ 3; each len 1-160.
  2. TOC config ∈ {1, 5, 9, 13, 15, 19, 23, 27, 31} (20 ms), s = 0 (mono), c = 0 (one frame per Opus packet), which
     satisfies R1-R7 by construction (VF1).
  3. Per-session bucket: ≤55 frames/s and ≤6 KB/s, 2 s burst.
  4. Slot mask ⊆ the server-bound slots.
  5. seq increasing within a spurt (window 64).
  6. Spurt ≤ `max_spurt_s` (60 s), then ≥1 s of silence is required.
  7. Server mute.
  - 10 s of sustained excess → kick and security event (§5.11 pattern).
- **CONTROL** (registry range `0x0300-0x031F`, today "reserved for future framework client messages"):

| Id | Message | Dir | Body |
|---|---|---|---|
| 0x0300 | VoiceConfig | S→C | enabled, packet_ms, bitrate, fec floor, max_streams, 4 × slot {bound, label ≤32 B}, server mute and deaf flags |
| 0x0301 | VoiceSource | S→C | source u8, map or unmap, reasons {proximity → wire entity id; channel handles + member tag ≤32 B}, range_dm u16, rolloff u8, gain u8 (/128), effect u8 |
| 0x0302 | VoiceChannelView | S→C | handle u16, op, label ≤32 B, kind, rights (speak, listen), floor, effect |
| 0x0303 | VoiceFloor | S→C | channel handle, busy |
| 0x0304 | VoiceBlock | C→S | source u8 or block token (16 B), on/off; ≤256 per session |
| 0x0305 | VoiceStats | C→S | every 5 s: loss ‰, late ‰, jitter p95 ms, playout delay ms |
| 0x0306 | VoiceConsent | C→S | granted, denied or unavailable; ≤1/s |

- **Ids:** source handle u8 per listener session (0-254; reused ≥2 s after unmap); channel handle u16 per session.
  **Never on the wire:** ChannelId, PlayerId of others, SpaceId or any position in voice messages (L10). Proximity
  sources name only the wire entity id the client already has.
- **Scheduling and budget (ADR-0002 §D6-§D7):**
  - Fill order: CONTROL → CLAIMS/TIMESYNC → **VOICE** → STATE → SNAPSHOT → EVENTS → CHAT → BULK.
  - VOICE draws a **voice sub-budget** = min(demand, `down_cap` 12 KB/s, 40% of the client's current budget); the
    budget controller governs game + voice together.
  - Under congestion the listener's N drops (4 → 2 → 1) before snapshot tiers shrink below their reserve.
  - Voice items older than 60 ms at the gateway are dropped, never queued.
  - A voice item rides a game datagram due within 5 ms, else it goes alone.

### D5 Audibility (V6), selection, audiences
```
 hears(L, S) ⇔ tx_ok(S) ∧ rx_ok(L) ∧ ¬block(L, S) ∧ ( prox(S, L) ∧ proximity ∈ targets(S, slots)
                                                     ∨ ∃ ch : speak(S, ch) ∧ ch ∈ targets(S, slots) ∧ listen(L, ch) )
 prox(S, L) ⇔ MV(S, L) ∧ |p_S − p_L| ≤ range(S)    (stays audible until range + 2 m; range ≤ max_range_m)
 MV = the V1/V2/portal predicate of vn-spatial on the gateway mirror, BEFORE the K cap; Instances never; hidden or
      spectator entities never (ADR-0003 §D9)
```
- **Two checks.** The speaker's voice role evaluates `hears` to pick destination gateways and listener hints. The
  listener's voice role re-evaluates it on its own mirror and directory and delivers only if both hold, so the
  conservative intersection wins at the margins.
  - The listener side also verifies, from the `SessionRoute` stream, that S's session is bound to the sending gateway.
  - Margin disagreements are metrics. Repeated refusals beyond the slack (Space mismatch, or distance > range + 25 m,
    3 times in 10 s) raise `voice.forward_reject`.
- **Freshness.** Gateways send `VoiceNeighbours` at 5 Hz, plus **immediate** removals on despawn, Space change,
  interior or Instance transitions, mutes, deafs and membership changes. The rule: no frame is delivered to L after
  L's gateway processed the delta that ended MV(S, L), and the client flushes on despawn (§D3). Range changes take
  effect within ≤500 ms p99 [INVENTED].
- **Layers.** Different layers never hear each other (V1); group edges follow V2 attachments symmetrically; shared
  interiors need the same home Space through portals. An internal border (G3) is a handoff: **no audio cut** (§D12
  VA6).
- **Channels are world-scoped** (LP C4: they reach every layer and Instance). Their sources carry no entity id or
  position, so the framework leaks no Space data. What players say on a channel can still reveal location; that is the
  owner's design (documented).
- **Talk slots** (4 [INVENTED]):
  - Slot 0 defaults to `{proximity}`. Server scripts bind each slot to `{proximity?, ≤4 channels, label}`.
  - The player chooses the keys (core settings). A frame goes to the union of the targets of the slots pressed.
  - The client cannot name a target and cannot transmit on an unbound slot (unlike VF5's client-registered targets).
- **Dedupe:** one stream per (listener, speaker). VoiceSource lists all reasons. The client renders positionally when
  a proximity reason exists, else non-positionally with the channel effect; owner client scripts may override this
  locally.
- **Selection per listener (top-N, VF7):**
  - N = `max_streams` (4; 1-8).
  - Order: (1) streams already held keep their slot until their spurt ends; (2) priority class (member priority u8,
    proximity default 100), where preemption needs ≥ +50; (3) nearer first; (4) earlier spurt start.
  - Client-reported loudness is never used, so a liar cannot win slots.
  - `floor = single` channels deliver one speaker per channel per listener (first spurt wins) and send `VoiceFloor`
    busy to the speakers that voice role hosts. This is per-listener floor control without cross-gateway arbitration
    [INVENTED, revisit].
- **Interest coupling:** a speaker selected into L's streams counts as "interacting" for L (T0 within 50 m, else T1;
  ADR-0003 §D9), so the client has its position.
- **Audience caps [INVENTED]:**
  - Range: default 15 m, `max_range_m` 50 m (hard cap 100 m).
  - Proximity audience: ≤256 nearest per speaker.
  - Channel listeners: ≤512, or ≤10,000 with `voice.broadcast`.
  - Per player: ≤16 memberships.
  - Channel operations: ≤100/s per resource (burst 200) and ≤10/s per target player.

### D6 Budget (planning model; [INVENTED] defaults, [ASSUMED] usage until Q-033 and §D12 replace them)
Packet overhead of an extra datagram is 56 B on IPv4 (28 IP/UDP + ≈4 netcode prefix and sequence + 16 tag + 8 VNP).
`packet_ms` = 40; CBR 20 kbit/s.

| Per client | Bytes | Rate | KB/s |
|---|---|---|---|
| Up: VOICE chunk (2 + 4 + 2 × 51) | 108 | 25/s | 2.70 |
| Up: extra datagrams (voice cadence 25 vs `up_hz` 20) | 56 | 5/s | 0.28 |
| **Up while talking** (pps ≤30, inside §5.11's 60 pps; voice cap 6 KB/s beside the 16 KB/s) | | | **≈3.0** |
| Down: per active source | 107 | 25/s | 2.68 |
| Down: chunk header + extra datagrams (≈40% not coalesced) | 3 + 56 | 25/s + ≈10/s | 0.64 |
| **Down, 1 / 2 / 4 sources** (cap 12 KB/s, outside the 32 KB/s game cap of ADR-0003 §D12) | | | **3.3 / 6.0 / 11.4** |
| 20 ms mode, 1 / 4 sources (≈25 more pps each way) | | | ≈4.5 / ≈13.3 |

**Assumption set A [ASSUMED]:** 15% of players talking at any instant (τ); 0.8 active audible sources per client on
average, radio channels included; 45% of clients hearing at least one source.

| World | 2k (cluster of one) | 10k | 25k | 50k |
|---|---|---|---|---|
| Voice up | 0.9 MB/s | 4.5 MB/s | 11 MB/s | 22.5 MB/s (0.18 Gbit/s) |
| Voice down (vs game egress) | 4.9 MB/s (39 Mbit/s) | 0.19 Gbit/s | 0.49 Gbit/s | **0.97 Gbit/s (+7.6% of 12.8)** |
| Extra relay packets (vs 2.75 Mpps at 50k) | 10k pps | 52k | 130k | **0.26 Mpps (+9.5%)**; 20 ms mode ≈0.75 Mpps (+27%) |
| Cross-gateway bus (≈4 remote gateways per speaker packet at 12 gateways, ≈130 B) | 0 (one gateway) | ≈0.04-0.08 Gbit/s (2-3 gateways) | ≈0.29 Gbit/s (5 gateways, ≈3 remote) | ≈0.78 Gbit/s total, ≈65 Mbit/s per gateway each way; ≤13.2k batched messages/s |
| Worst bound: every client at the cap | 24 MB/s | 0.96 Gbit/s | 2.4 Gbit/s | 4.8 Gbit/s |

| Crowd (D4), default 15 m range | Players within 15 m | Active (τ) | Streams delivered (N = 4) | Down per listener |
|---|---|---|---|---|
| Layered hot spot at ADR-0003's cap (1,500 per 250 m per layer ≈ 7,640/km²) | 5.4 | 0.81 | ≈0.8 | ≈2.5 KB/s |
| 5,000 unlayered within 250 m (`l_max = 1`, worst) | 18 | 2.7 | ≈2.5 (cap binds 14% of the time) | ≈7.3 KB/s |
| Same crowd, 40 m shout | 128 | 19 | 4 | 11.4 KB/s; audience 128 ≤ 256 |

- Layers cut audible density linearly and V6 keeps them apart. Voice never feeds the P metric, so it never opens a
  layer. For one gateway with the unlayered 5k crowd: ≈125k datagrams/s and ≈37 MB/s, ≈0.4 core at ≈3 µs per datagram
  [ASSUMED].
- **Gateway CPU** [ASSUMED]: ≈35 µs per client-second at set A, against ≈400 µs for game traffic (≈+9%). The gate is
  ≤ +25% (§D12).

| Mouth-to-ear (40 ms mode; speaker and listener RTT 60 ms each, jitter p95 10 ms) | ms |
|---|---|
| Capture device buffer [ASSUMED] | 10 |
| Frame + SILK look-ahead + resampling (VF1) | 26.5 |
| Packetization wait (mean / worst frame) | 10 / 20 |
| Encode and send | ≤2 |
| Uplink + downlink one-way (RTT/2 each) | 60 |
| Voice role → peer voice role on site; coalescing | ≤2; ≤5 |
| Jitter buffer (2 × 10 + 10) | 30 |
| Decode, mix, output buffer | ≈11 |
| **Total (mean / worst frame)** | **≈157 / ≈167**; at RTT 100 each ≈197 / 207; 20 ms mode ≈146 at RTT 60 |

Target (VF3): **p95 ≤200 ms with both RTTs ≤80 ms and jitter p95 ≤15 ms** in 40 ms mode. Worlds that need lower
latency choose 20 ms and pay the packets.

### D7 Security and privacy
- **Encryption:** hop by hop. Client ↔ gateway uses the netcode AEAD (ChaCha20-Poly1305); voice role ↔ voice role uses
  bus mTLS (B6); relays see only ciphertext. **No end-to-end encryption at M5:** proximity audiences churn at 5 Hz, and
  the operator is the only possible MLS delivery and authentication service (VF8), so E2EE would not protect against
  the operator without out-of-band verification. MLS for script channels (phone calls) is a revisit item.
  - Honest statement, shown in the consent prompt and the DPA template: **the world's servers relay voice in plaintext
    and could technically record it** (TMR-9, Q-035).
- **Never recorded by the framework (§5.8), structurally:**
  - No server decoder (CI check).
  - No script API carries audio on any side: clients get only levels, never PCM; servers get only speaking metadata.
  - `vn-capture` strips VOICE payloads and `VoiceForward` frames, keeping sizes and timing.
  - No log, metric or security event holds payload bytes.
  - Client voice buffers are excluded from opt-in crash dumps.
  - Voice metrics are per gateway with no player labels.
  - Speaking events and reports are personal data under the DPA template.
- **Microphone and hot mic (T-19):**
  - Capture belongs to the client core, after the core-drawn per-world consent prompt (§5.12: topmost, 500 ms input
    ignore, ≤30 days).
  - A visible indicator shows whenever frames leave.
  - Transmission happens only while the player holds a talk key or has opted into voice activation. Scripts can
    restrict transmission (mutes, unbound slots) but never start it.
  - Release clients grant `dev` worlds no consent tier, so no voice; dev client builds may enable it for local testing.
  - The resource `microphone` capability (raw access) is unchanged and is not needed for voice.
- **Abuse:**
  - Ingress caps and the spurt limit (§D4).
  - The listener-side loudness normaliser and limiter (§D3), which is robust because it never trusts the speaker.
  - Per-source local volume and mute.
  - Listener **blocks**, applied at the listener's voice role. To persist them, the client stores opaque **block
    tokens** `HMAC(k_block, listener PlayerId ‖ speaker PlayerId)[0..16]`: unlinkable across listeners and worlds, and
    matched by the voice role when a speaker first becomes audible. `k_block` is per world, held by voice roles, for
    the world's lifetime.
  - Owner mutes and deafens (`voice.moderate`, audited).
  - Report hook: metadata only, with the source handle resolved server-side so a client cannot name a player.
- **Amplification (T-50):** one frame-packet fans out to ≤256 proximity listeners, or channel caps; per-listener N;
  `voice.broadcast` for large channels; per gateway-pair bus caps; channel-operation rate limits. Cross-gateway cost is
  O(gateways) per frame, local fan-out O(listeners).
- **Traffic analysis at third-party relays (T-52):** CBR, a random spurt overhang and coalescing with game data
  (VF2). The talk-start time still leaks (TMR-11).
- **Decoder exposure (T-47):** every player's frames reach listeners' libopus inside the game process (A1).
  Mitigations: ingress allows only 20 ms mono code-0 frames ≤160 B; libopus is under OSS-Fuzz (VF9) and our client
  target FZ-30; the 120 ms output buffers; the engine watch and patch SLA; a pure-Rust decoder later (Q-032). Residual
  TMR-10.
- **Compromised gateway or voice role (T-51, RES-4 class):**
  - Push-only plus the SessionRoute binding check plus the listener re-check bound it.
  - It hears only its own sessions and what other voice roles legitimately push to them.
  - It can inject audio only to its own sessions, or as its own sessions; it could already forge their inputs.
- **Security events**, family `voice` (threat-model §9): `frame_reject`, `rate_exceeded`, `spurt_limit`,
  `slot_reject`, `forward_reject`, `route_mismatch` (high), `mute_applied` (info, resource + subject), `report` (info,
  metadata).
- **Threat-model deltas** (security-engineer owns them; FZ-28/29/30 are proposed ids):
  - Threats: T-46 cross-layer or forged-target eavesdropping; T-47 crafted frames against the decoder; T-48 hot mic,
    loudness and floor hogging; T-49 hostile world vs microphone and recording; T-50 amplification; T-51 compromised
    voice role; T-52 relay traffic analysis; T-53 resources surveilling talk patterns or abusing moderation.
  - Residuals: TMR-9 operator-side recording; TMR-10 libopus in the game process; TMR-11 talk-timing metadata.
  - Fuzz targets:
    - FZ-28: VOICE decode and ingress. Oracle: only valid 20 ms mono code-0 frames pass; decode∘encode round-trips.
    - FZ-29: stateful voice role with a hostile peer. Oracle: a frame reaches L only if the model's `hears` holds at
      both ends.
    - FZ-30: the client receive path (VOICE, CONTROL, jitter buffer, libopus under ASan).

### D8 Scripting surface (WIT, ADR-0006 profile; gates elided)
Sketch only: an inline `/** @vn … */` on a field or parameter stands for the `///` line form of ADR-0006 §2. `vn idl
lint` and the W11 parse check run on the real `sdk/api/voice.wit` in slice V0.
```wit
package vn:voice@1.0.0;
interface types {
  /// @vn open
  enum effect { other, none, radio, phone, muffled }
  enum rolloff { linear, inverse, none }
  enum floor { open, single }
  /// @vn open
  enum channel-kind { other, radio, phone, group, broadcast }
  /// @vn open
  variant voice-error { other, not-found, not-owner, limit, not-permitted }
}
/// @vn server-only capability=voice.proximity
interface proximity {
  use vn:types/core@1.0.0.{player-id};
  use types.{effect, rolloff, voice-error};
  /// range-m is capped by world config `voice.max_range_m`.
  record proximity-opts { /** @vn range=0..100 */ range-m: f32, rolloff: rolloff, /** @vn range=0..2 */ gain: f32, effect: effect }
  /// @vn mutating errors=value
  set: async func(player: player-id, opts: proximity-opts) -> result<_, voice-error>;
  get: func(player: player-id) -> option<proximity-opts>;
}
/// Channels belong to the creating resource; others use its exports.
/// @vn server-only capability=voice.channels
interface channels {
  use vn:types/core@1.0.0.{player-id};
  use types.{effect, floor, channel-kind, voice-error};
  /// @vn safe-int
  type channel-id = u64;
  /// More than world `voice.channel_max_listeners` needs the function grant voice.broadcast.
  record channel-opts { kind: channel-kind, floor: floor, effect: effect, /** @vn max-len=32 */ label: string, max-listeners: u32 }
  /// tag: shown with the speaker's audio (e.g. a callsign); never a PlayerId.
  record member-opts { speak: bool, listen: bool, priority: u8, /** @vn max-len=32 */ tag: option<string> }
  record talk-binding { proximity: bool, /** @vn max-len=4 */ channels: list<channel-id>, /** @vn max-len=32 */ label: string }
  /// @vn mutating errors=value
  create: async func(opts: channel-opts) -> result<channel-id, voice-error>;
  /// @vn mutating
  destroy: async func(ch: channel-id);
  /// @vn mutating errors=value
  add-member: async func(ch: channel-id, player: player-id, opts: member-opts) -> result<_, voice-error>;
  /// @vn mutating
  remove-member: async func(ch: channel-id, player: player-id);
  /// @vn max-results=1024
  members: async func(ch: channel-id) -> list<tuple<player-id, member-opts>>;
  /// slot 0..3; slot 0 defaults to { proximity }.
  /// @vn mutating errors=value
  bind-talk-slot: async func(player: player-id, slot: u8, binding: talk-binding) -> result<_, voice-error>;
}
/// Audited; enforced at the speaker's (mute) or listener's (deafen) voice role.
/// @vn server-only capability=voice.moderate
interface moderation {
  use vn:types/core@1.0.0.{player-id, time-ms};
  use channels.{channel-id};
  variant scope { all, proximity, channel(channel-id) }
  record report { reporter: player-id, reported: player-id, reason: u8, note: string, at: time-ms,
    proximity: bool, channel: option<channel-id> }
  /// @vn mutating
  mute: async func(player: player-id, s: scope, ttl-s: u32);
  /// @vn mutating
  deafen: async func(player: player-id, s: scope, ttl-s: u32);
  /// @vn mutating
  clear: async func(player: player-id, s: scope);
}
/// @vn server-only capability=voice.observe
interface observe {
  use vn:types/core@1.0.0.{player-id};
  enum consent { granted, denied, unavailable }
  is-speaking: func(player: player-id) -> bool;
  consent-of: func(player: player-id) -> consent;
}
/// Client, always available: local rendering only; no PCM, no transmit control.
interface client {
  use vn:types/core@1.0.0.{entity-id};
  use types.{effect, channel-kind};
  variant source-kind { proximity(entity-id), channel(tuple<u16, option<string>>) }
  record source { handle: u16, kind: list<source-kind> }
  record channel-view { handle: u16, label: string, kind: channel-kind, can-speak: bool, can-listen: bool }
  record slot-view { slot: u8, label: string, bound: bool, transmitting: bool }
  sources: func() -> list<source>;
  channels: func() -> list<channel-view>;
  slots: func() -> list<slot-view>;
  set-volume: func(handle: u16, /** @vn range=0..2 */ gain: f32);
  set-effect: func(handle: u16, e: effect);
  set-local-mute: func(handle: u16, muted: bool);
  /// Gateway-side block for this session (§D7); the core persists its token.
  block: func(handle: u16, on: bool);
  /// 0..1 speech level after decode, or of the local microphone after the gate; never samples.
  level: func(handle: option<u16>) -> f32;
}
interface report {
  /// The reporter's voice role resolves `source` to the speaker; deduped per (reporter, speaker) per 60 s.
  /// @vn net-event dir=client->service rate=1/s burst=3 max-bytes=300
  record voice-report { source: u16, /** @vn range=0..15 */ reason: u8, /** @vn max-len=256 */ note: string }
}
```
- **Capabilities** (ADR-0004 §h rows): `voice.proximity`; `voice.channels` (with the function-level grant
  `voice.broadcast`); `voice.moderate` (audited; security event `voice.mute_applied`); `voice.observe` (speaking and
  consent metadata, personal data). The client interface `vn:voice/client` sits in the "always" class, local only.
- **Hooks** (§5.5 rows):
  - `voice.speakingChanged{player, speaking, slots}` on sim (the ped's authority executor) and subscribed services.
    Debounced: start after 100 ms of frames, stop after the spurt end and overhang; ≤4 transitions/s per player. Sent
    only if a resource holding `voice.observe` subscribed.
  - `voice.consentChanged{player, state}`.
  - `voice.reported{report}` to subscribed resources holding `voice.moderate`, with the gateway receipt (P6), so owner
    backends can verify the reporter.
- **Delivery classes** (§5.2): directory writes are at-least-once under one CallId (P3) and keep the last committed
  value; `voice.speakingChanged` is at-most-once; the report is a `client->service` event.
- **Example, non-normative** (TS; Luau is the same with `vn.voice.*`):
  `const ch = await voice.channels.create({ kind: "radio", floor: "single", effect: "radio", label: "Dispatch",
  maxListeners: 64 }); await voice.channels.addMember(ch, p, { speak: true, listen: true, priority: 150, tag: "Unit 12"
  }); await voice.channels.bindTalkSlot(p, 1, { proximity: false, channels: [ch], label: "Radio" });`

### D9 Voice directory (framework state)
- **What:** framework-owned world-scope replicated records (ADR-0004 §c.2 record authority) in the reserved namespace
  `vn.voice`. They hold channels {id, owner resource, opts}, memberships {(channel, player) → opts} and per-player
  {proximity opts, talk-slot bindings, mutes and deafens with expiry}.
- **Writers and readers:** only the `vn:voice` host functions write them (capability plus TD5 binding). Every voice
  role reads them; clients never do.
- **Size and rate [INVENTED]:** ≈10 MB per voice role at 50k; ≤2,000 updates/s world-wide.
- **Consistency:** last committed value, so an authority crash may revert ≤C = 5 s (the documented soft-state duty:
  scripts re-assert on `player.joined`). A gap in the deltas triggers a snapshot resubscribe.
- **Lifetimes:**
  - Memberships end with the player's session (VF4 behaviour).
  - Channels survive hot reload (ADR-0004 §c.3) and are destroyed on `resource.stop` without a restart.
  - Per-session handles live only in the voice role.
- **SessionRoute:** `auth` publishes `{session_id, PlayerId, gateway_id, gen}` on bind and unbind (T12) to every
  voice role of the world.

### D10 Client core and mock client (testable without the game, D1)
- **`vn-client-core::voice`:** capture, codec, packetizer, jitter buffers, normaliser, spatializer, effects, mixer,
  consent state and settings (talk keys per slot, voice activation, devices, per-world block tokens). It is driven by
  `vn_core_pump` for positions and by its own audio and net threads; the client budget is ≤1 ms per frame at N = 4
  [INVENTED; measured].
- **Mock audio backend:** `MockVoiceSource` (deterministic tones per bot, or a WAV fixture) and `MockVoiceSink`
  (decoded metrics, in test builds only).
- **`vn-bot` marker mode (load and conformance without libopus):**
  - Frames are CBR-sized, carry a valid 20 ms TOC, and encode (speaker tag, seq, send µs) in the payload. The SFU never
    decodes, so it handles them like real frames.
  - Receiving bots log (source, speaker tag, seq, latency) against the mockworld oracle.
- **Codec mode:** a few `vn-mock-client` instances run real libopus over netem for loss, FEC and PLC metrics, plus an
  optional nightly ViSQOL score (VF10).
- Release clients contain no sink that writes audio to disk.

### D11 Failure modes
| Failure | Effect | Recovery / target |
|---|---|---|
| Speaker's or listener's gateway crash | voice for its sessions stops; remote sources end on a 300 ms spurt timeout | `/resume` as for game (≤5 s p95); bindings come from the directory; handles are re-mapped |
| Voice-role panic on an item | caught per item (I0/I1), attributed to the speaker session (Q1) | repeats → that session's voice is off for 10 min and quarantine follows Q2 |
| Bus link loss between two voice roles | audio between their sessions stops; game unaffected | redial; `voice_peer_down` metric; alert after >5 s |
| Directory authority restart | ≤C of changes may revert | resubscribe snapshot; scripts re-assert |
| Relay loss, REBIND | none for voice (same session) | ADR-0002 §D2.5 |
| Audio device lost, consent revoked | stops transmitting; `voice.consentChanged{unavailable \| denied}` | reopen the device |

### D12 Test and simulation plan (with qa-engineer; `tests/sim/voice`, marker mode unless noted)
- **Audibility conformance** (each also in the cheat-bot isolation suite):

| Id | Check |
|---|---|
| VA1 | Range edges, hysteresis, range changes ≤500 ms |
| VA2 | Co-located layers: 0 frames cross |
| VA3 | Space change mid-spurt: 0 frames to old-layer listeners after their despawn delta; flushed client buffers |
| VA4 | V2 asymmetric attachments at group edges (needs M4) |
| VA5 | Portals with the same and with different home Spaces; Instances; spectators |
| VA6 | Internal-border handoffs: 0 frames lost to handoff (extends S17) |
| VA7 | Channels across layers and Instances; listen-only and speak-only; removal ≤500 ms; `floor = single` |
| VA8 | Forged or unbound slot bits and source handles: refused |
| VA9 | Mute, deafen, block and block tokens |
| VA10 | Hostile peer voice role: wrong listeners, foreign speakers, routes → 0 delivered; `route_mismatch` raised |
| VA11 | Speaker and listeners spread over 3 gateways give the same outcome as one gateway |
| VA12 | Gateway kill and resume |
| VA13 | Top-N, preemption, spurt limit against an always-talking bot |

- **Latency and loss:**
  - VL1: netem RTT 20/60/100/200 ms, jitter 5/20 ms, loss 0/1/5/10%. Reports network-to-playout p50 and p95 plus the
    fixed device terms. Gate: §D6 target.
  - VL2 (codec mode): normal, FEC and PLC frame shares per loss level, and the ViSQOL trend.
- **Load:**
  - VN1: cluster of one with 2,000 bots, set A. Gateway CPU per client-second +≤25%; tick p99 unchanged.
  - VN2: 5,000 bots in one spot, unlayered, then layered (M4). Per-listener bytes ≤ cap; N respected; bus bytes vs
    §D6.
  - VN3: 10k bots on ≥3 gateways. Cross-gateway rate and latency vs the model.
  - VN4 (attacks): voice flood from 1,000 sybils; malformed frames; report spam; channel-operation spam from a hostile
    resource; broadcast amplification.
  - Chaos: gateway kill, a bus partition between two voice roles, a directory authority restart, REBIND during speech.
- **Static checks:** the CI "no Opus in server binaries" check; `vn-capture` stripping test; FZ-28, FZ-29, FZ-30
  running; `vn idl lint` on `vn:voice`.

### D13 Implementation slices (M5; owners per `01-agents.md`)
| Slice | Content | Owner | Exit |
|---|---|---|---|
| V0 | `spec/net.md`: VOICE chunk, CONTROL `0x0300-0x0306`, bus `0x15xx`, vectors; contract deltas accepted; `vn:voice` WIT in `sdk/api` | network-architect, runtime-architect, chief-architect | accepted, lint green |
| V1 | `vn-proto` voice codecs; `server/vn-voice` ingress, neighbours, single-gateway routing and delivery; gateway `VoiceNeighbours` and scheduler hook; `vn-bot` marker mode | server-engineer, qa-engineer | VA1-VA3, VA5, VA6, VA8, VA13; FZ-28 |
| V2 | SessionRoute from `auth`; directory records; channels, talk slots, mutes, blocks; cross-gateway `VoiceForward` | server-engineer, scripting-engineer | VA7, VA9-VA12; FZ-29 |
| V3 | `vn-client-core::voice` (codec, jitter buffer, normaliser, spatializer, `mock` and `os` backends, consent and indicator hooks); `vn-mock-client` codec mode | client-engineer | VL1, VL2; FZ-30 |
| V4 | `vn:voice` host functions, capabilities, hooks, report flow; non-normative radio and phone example in Luau and TS on both sides; templates set `voice.enabled = true` | scripting-engineer | M2-style example tests green |
| V5 | security events, `vn-capture` stripping, `vn doctor` voice checks, threat-model deltas, VN1-VN4, chaos, T4 review | security-engineer, qa-engineer, tooling-engineer | VN gates; no finding above Medium |

VA4 and the layered half of VN2 need the M4 placer. Before M4 they run with Instances, interiors and scripted Space
changes.

## Consequences
- **Positive:**
  - No new port, token, handshake or REBIND path; voice inherits relays, attack mode, resume and the ≤3× path rule.
  - V6 holds on both ends from one predicate.
  - Servers stay free of codecs and mixing, and recording has no framework path.
  - Packets grow ≈+9.5% at 50k thanks to coalescing.
  - Owners get server-owned channels and talk slots without gameplay baked in.
  - Everything is testable with marker-mode bots and the mock audio backend.
- **Negative:**
  - Gateways carry voice CPU and bytes, and a gateway crash cuts voice with game.
  - Every speaker frame crosses up to (gateways − 1) bus links.
  - Per-listener floor control can briefly disagree between listeners.
  - libopus is C code parsing remote input in the game process (TMR-10).
  - No E2EE, so the operator can technically record (TMR-9).
  - The 40 ms default costs ≈20 ms of latency against 20 ms packets.
  - The gateway must expose its uncapped neighbour sets to the voice role.
- **Follow-ups:** `spec/net.md` voice sections; threat-model rows; ADR-0002 §D5/§D6/§D9 and ADR-0003 §D9 amendments on
  acceptance; ADR-0005 capability bits once Q-031 is answered; DPA template and consent text.
- **Revisit if:** gateway CPU exceeds +25% (split voice roles onto their own nodes); VL1 misses its target (default to
  20 ms); TMR-10 grows (pure-Rust decoder, Q-032); owners need positional channel emitters (a channel rendered at an
  entity, audible under MV and range); owners need server-originated audio (pre-encoded Ogg Opus assets, no server
  decoder); E2EE for phone channels (MLS, VF8); browser UI voice (Option C); crowd-bed mixing.

## Contract deltas (chief-architect; contracts unchanged until accepted)
1. **§3.1 `voice` row:**
   - Does: SFU, V6 audience, no decoding.
   - Holds: directory replica, `k_block`.
   - Domain: edge.
   - Exposure: "co-located with each gateway in the edge child, reached only through that gateway's sessions; no
     listener or token; MAY run on own nodes later".
   - Drop "deferred ADR".
2. **§4.1:** `vn-voice` milestone M5; client core gains `voice`; `vn-capture` strips voice payloads.
3. **ADR-0002 (owner: network-architect, applied on acceptance):**
   - §D5: chunk `0x0A VOICE` both ways.
   - §D6: channel 8 VOICE and its place in the fill order.
   - §D7: the voice sub-budget.
   - §D8: Hello/Welcome feature bit `voice`.
   - §D9: "voice-scoped tokens through relays" becomes "voice rides the game session".
4. **§5.11:** separate voice caps up (≤55 frames/s, ≤6 KB/s, frame ≤160 B, spurt ≤60 s) inside the 60 pps cap; down
   cap 12 KB/s beside the 32 KB/s game cap.
5. **Registry:**
   - Client CONTROL `0x0300-0x031F` voice.
   - Bus range `0x15xx` voice plane: 0x1501 VoiceIngress, 0x1502 VoiceEgress, 0x1503 VoiceNeighbours, 0x1504
     VoiceForward, 0x1505 VoiceSpeaking, 0x1506 VoiceBudget.
   - `SessionRoute` in `0x21xx`, published by `auth` to all voice roles.
6. **§2.3 V6 note and ADR-0003 §D9:**
   - The voice audible set is the shared V1/V2/portal predicate evaluated by gateways on the uncapped candidate set at
     both ends (this replaces "Cell-side visibility bounds voice" for voice only).
   - A voice-selected speaker counts as interacting for tiering.
   - Cell → gateway deltas mark player peds with their PlayerId (internal bus only).
7. **§2.5 ids:**
   - ChannelId: u64 < 2^53, random, server scripts only.
   - Channel handle: u16 per session, own client.
   - Voice source handle: u8 per session, own client.
   - Block token: 16 B, own client.
8. **§5.5 hooks:** `voice.speakingChanged`, `voice.consentChanged`, `voice.reported`.
9. **§5.7 key table:** `k_block`, per world, voice roles, world lifetime.
10. **§5.8:**
    - No codec in server binaries (CI).
    - No audio API for scripts.
    - Voice stripped from captures and dumps.
    - Speaking and report metadata are personal data.
    - The consent text discloses server-side relaying.
11. **§5.12 and ADR-0004 §h:**
    - Server capabilities `voice.proximity`, `voice.channels` (+ `voice.broadcast`), `voice.moderate` (audited),
      `voice.observe`.
    - `vn:voice/client` always available.
    - Framework voice capture uses the core consent prompt; the `microphone` resource capability is unchanged.
12. **§5.15:** voice amplification bounds (§D5 caps).
13. **§5.19:** libopus joins the engine watch and the patch SLA.
14. **§6 M5 row:** "voice ADR" becomes "voice per ADR-0011: VA1-VA13 (VA4 after M4), VL1, VN1-VN4, FZ-28..30".
15. **World config `[voice]`:** `enabled` (framework default **false**; templates true; VF4 precedent), `packet_ms`,
    `bitrate_kbps`, `fec_loss_perc`, `max_streams`, `default_range_m`, `max_range_m`, `max_audience`, `max_spurt_s`,
    `channel_max_listeners`, `broadcast_max_listeners`, `down_cap_kbps`, `up_cap_kbps`.

## Revision history
- rev 1 (2026-12-01): first draft (network-architect). Open questions Q-031 to Q-035 added to `04-open-questions.md`.
