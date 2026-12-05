# ADR-0011: Voice — proximity audibility (V6) and script-controlled audiences (role `voice`, crate `vn-voice`)

- Status: **Proposed** (rev 2, 2026-12-02: defaults per Q-0004, codec and usage per Q-0005, the ten WIT fixes of
  ADR-0006 revision 4.2, fuzz ids FZ-31..FZ-33; see "Revision history"). **Acceptance (2026-12-03, rev 2.1): blocked
  only on security-engineer's delta review of rev 2** (§D3 libopus on untrusted frames and the shadow decoder, §D6/§D10/§D12
  aggregate telemetry as personal data or not, FZ-33 with the differential oracle); the three rev 2 additions are
  ratified. Date: 2026-12-01. Author: network-architect. Reviewers: chief-architect (accepts; owns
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
| VF9 | libopus is BSD-3-Clause and is fuzzed in OSS-Fuzz (libFuzzer, AFL, honggfuzz; ASan, UBSan, MSan). NVD lists two decoder-core entries in ≈13 years: CVE-2013-0899 (integer overflow in the padding handling of `opus_packet_parse_impl`, before 1.0.2) and CVE-2017-0381 (SILK `NLSF_stabilize` information disclosure, as shipped in Android). GitHub lists no security advisories for `xiph/opus`. **Correction (rev 2):** CVE-2026-63633 is a FreeRDP bug (an integrator sized the wrong output buffer), not libopus; CVE-2022-47021 is in `opusfile`. OSS-Fuzz finds are usually fixed without a CVE, so NVD undercounts [ASSUMED] | [CONFIRMED](https://github.com/xiph/opus/blob/main/COPYING, https://github.com/google/oss-fuzz/blob/master/projects/opus/project.yaml, https://services.nvd.nist.gov/rest/json/cves/2.0, https://github.com/xiph/opus/security/advisories, 2026-12-01; Q-0005) |
| VF10 | Crates: `opus` 0.4.0 (MIT/Apache-2.0) over `opusic-sys` 0.7 (BSD-3-Clause, bundles libopus); `cpal` 0.18.2 (Apache-2.0); `nnnoiseless` 0.5.2 (BSD-3-Clause); `str0m` 0.26.0 and `webrtc` 0.21.2 (MIT/Apache); `neteq` 1.0.4. ViSQOL is Apache-2.0. Pure-Rust Opus, all first published in 2026 (rev 2, Q-0005): `opus-rs` 0.1.42 (BSD-3-Clause; `#![forbid(unsafe_code)]`; 22 fuzz targets incl. 8 differential vs libopus; decoder FEC and PLC; 40+ releases); `opus-decoder` 0.1.1 (MIT OR Apache-2.0, a port of BSD-3 libopus so the BSD notice stays; forbid unsafe; no fuzzing; last push 2026-07); `rusty-opus` 1.2.1 (BSD-3-Clause; 192 `unsafe` SIMD blocks) and `opus-pure` 0.2.6 (BSD-3-Clause; 134 `unsafe`), both unsafe-SIMD; `ruopus` 0.1.2 (MIT). Conformance claims are the authors' and not reproduced by us. RustSec has no entry for any of them or for `opus`/`opusic-sys`; RUSTSEC-2026-0150 (unmaintained) concerns `audiopus_sys`, not our `opusic-sys`. All licences are on the `deny.toml` allow-list | [CONFIRMED](https://crates.io/api/v1/crates/, https://github.com/RustSec/advisory-db, https://api.github.com/repos/google/visqol, 2026-12-01; Q-0005) |
| VF11 | Usage (rev 2, Q-0005): one public TeamSpeak server used by gamers, 3 months: 90% of talk spurts <5.4 s, 90% of silences <70.11 s, modal group 5, largest 24 (≈7% duty per logged-in user if exponential [ASSUMED derivation]); conversational models put a participant at ≈40% talk inside a conversation. No public data exists for RP/freeroam servers on any platform | [CONFIRMED](https://www.cs.du.edu/~chrisg/publications/papp-sigmetrics08.pdf, 2026-12-01); RP data [UNKNOWN] (Q-033) |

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
| Gate | push-to-talk per talk slot (default), as **hold or toggle (latch)** per slot, keyboard or gamepad; voice activation only if the player opts in, and only for slot 0 (with a "use a headset" note) | §D7; every mode is player-triggered (§D1) |
| Spurt end | random overhang, exponential, half-life 200 ms, cap 600 ms | VF2 |
| Spurt limit (rev 2) | `max_spurt_s` 60 s per spurt, then `spurt_gap_ms` **300 ms** of silence (was 1 s; range 250-1,000); a slot binding may raise its own limit up to `max_spurt_s_hard` (600 s) through a separate, capability-gated function (§D8) | Q-0004 §4; the hot-mic bound stays 60 s by default, the abuse bound is the 55 frames/s bucket |
| Noise suppression (rev 2) | client-local setting, the owner cannot force it, the server never sees it; **default ON only if the Q-034 measurement passes** (speech-onset loss <3% on a quiet-speech clip and CPU inside the 1 ms/frame budget [INVENTED thresholds]), else OFF; a local **raw/music mode** turns off suppression, AGC and the high-pass | Q-0004 §8; Q-034 |

- **Capture** (client core, after consent): device → resample to 48 kHz → high-pass → AGC → noise suppression
  (`nnnoiseless`, default per the row above) → gate → encode → `VOICE` chunk in the next datagram. While
  transmitting, the core's send loop runs at `packet_ms` and merges due OWNER/INPUT data into those datagrams. Acoustic
  echo cancellation is deferred (headsets assumed, Q-034).
- **Spurt roll-over (rev 2):** 10 s before a slot's limit the core shows "transmit limit in 10 s"; at the limit it
  sends `end`, waits `spurt_gap_ms` and starts a new spurt (`start`) while the key is still held, so a long speech
  loses ≤300 ms instead of being cut. The server's rule is unchanged: a spurt longer than its limit is refused.
- **Local settings (rev 2, client core; no script can change them):** "effects off" (always honoured, accessibility),
  optional core-generated squelch and roger tones for the `radio` preset (no PCM reaches scripts), hold/toggle per
  slot, gamepad bindings, noise suppression on/off, raw/music mode.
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
- **Library (rev 2, Q-0005):** decoding goes through a client-core **`VoiceDecoder` trait** (decode one admitted
  20 ms frame, decode FEC from the next frame, PLC; output buffers of the Opus maximum) with two backends:
  - `libopus` via `opus` → `opusic-sys` (client only, VF10), pinned: **the default at M5**. It joins the §5.19 engine
    watch and the 72 h / 7 day patch SLA. The encoder is always libopus.
  - `pure-rust`: **`opus-rs`** is the qualification candidate (fallback `opus-decoder`; the unsafe-SIMD crates are not
    candidates, VF10). It is built behind a cargo feature and runs at M5 only in **shadow mode** (decodes the same
    frames, discards the output, reports differences and panics as metrics) in `vn-mock-client` and opt-in test builds.
  - **Gate to make `pure-rust` the receive-path default** (all eight, [INVENTED] thresholds for network-architect and
    security-engineer): (1) our CI runs the RFC 8251 vectors with `opus_compare`, 12/12 pass; (2) differential test vs
    libopus over every packet shape ingress admits (TOC configs 1, 5, 9, 13, 15, 19, 23, 27, 31; len 1-160; mono;
    code 0) and loss patterns: samples within `opus_compare`, identical reject decisions; (3) FZ-33 runs the candidate
    ≥72 CPU-hours with zero panics, hangs or non-finite output, seeded from libopus's OSS-Fuzz corpus; (4) ViSQOL
    delta ≤0.1 MOS-LQO vs libopus at 1/5/10% loss (VL2); (5) CPU ≤1.5× libopus at N = 4; (6) decode runs inside
    `catch_unwind` on the audio thread and a panic drops the source, not the process (the client profile must not be
    `panic = "abort"` for that crate, client-engineer confirms [ASSUMED]); (7) pinned, vendored, `cargo vet`-audited
    by us, upstream ≥2 maintainers or our own fork; (8) ≥6 months of public history after our vector run. **No switch
    before 2027-06.**
  - The CI "no codec in server binaries" check covers every Opus crate, pure Rust included (§D2).
  - If the gate slips, a sandboxed libopus (separate process or WASM) is the alternative to spike (Q-0005 alt. 3).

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
  6. Spurt ≤ the slot's limit (`max_spurt_s` 60 s, or the binding's override ≤ `max_spurt_s_hard` 600 s; with several
     slots pressed, the smallest limit among them), then ≥ `spurt_gap_ms` (300 ms) of silence is required (rev 2).
  7. Server mute.
  - 10 s of sustained excess → kick and security event (§5.11 pattern).
- **CONTROL** (registry range `0x0300-0x031F`, today "reserved for future framework client messages"):

| Id | Message | Dir | Body |
|---|---|---|---|
| 0x0300 | VoiceConfig | S→C | enabled, packet_ms, bitrate, fec floor, max_streams, spurt_gap_ms, 4 × slot {bound, label ≤32 B, max_spurt_s u16}, server mute and deaf flags; with `enabled = false` the client shows "voice is not enabled on this server" (rev 2) |
| 0x0301 | VoiceSource | S→C | source u8, map or unmap, reasons {proximity → wire entity id; channel handles + member tag ≤32 B}, range_dm u16, rolloff u8, gain u8 (/128), effect u8 |
| 0x0302 | VoiceChannelView | S→C | handle u16, op, label ≤32 B, kind, rights (speak, listen), floor, effect |
| 0x0303 | VoiceFloor | S→C | channel handle, busy |
| 0x0304 | VoiceBlock | C→S | source u8 or block token (16 B), on/off, scope u8 (0 = block, persisted by the core as a token; 1 = **local mute**, this session only, never persisted; rev 2); ≤256 per session. Both scopes free the listener's stream slot at its voice role (§D5) |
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
  - Rev 2: 4 slots stay fixed at M5 (the wire mask has 4 bits). A slot's spurt limit is raised only through
    `talk-limits.set-spurt-limit` (§D8). A phone call needs no extra key: the script binds slot 0 to {proximity, call
    channel} for the call's duration (stated in the non-normative example).
- **Dedupe:** one stream per (listener, speaker). VoiceSource lists all reasons. The client renders positionally when
  a proximity reason exists, else non-positionally with the channel effect; owner client scripts may override this
  locally.
- **Selection per listener (top-N, VF7):**
  - N = `max_streams` (4; 1-8). **`max_streams` vs `down_cap` (rev 2):** the world loader computes the per-source
    downlink cost from `bitrate_kbps` and `packet_ms` as in §D6 (≈2.7 KB/s at the defaults, plus ≈0.6 KB/s chunk and
    datagram overhead) and refuses a start or reload where `max_streams` × cost + overhead exceeds `down_cap_kbps`.
    At the defaults, 12 KB/s (96 kbit/s) admits N ≤ 4; N = 6 needs ≥16.8 KB/s (≈135 kbit/s), N = 8 ≥22.2 KB/s
    (≈178 kbit/s) [computed from §D6]. The 40%-of-budget bound (§D4) still applies at run time.
  - Candidates exclude every source the listener blocked **or muted locally** (`VoiceBlock` scope 1, §D4): a local
    mute frees the slot at the listener's voice role (rev 2; Q-0004 §3).
  - Order: (1) streams already held keep their slot until their spurt ends, except that a **proximity-only** stream
    (no channel reason) that has held its slot for ≥ `max_hold_s` (**8 s**) of one spurt yields to a waiting
    proximity stream of the same or a higher priority class (nearest waiting first; rev 2); (2) priority class (member
    priority, proximity default 100), where preemption needs ≥ +50; (3) nearer first; (4) earlier spurt start.
  - Client-reported loudness is never used, so a liar cannot win slots.
  - `floor = single` channels deliver one speaker per channel per listener (first spurt wins) and send `VoiceFloor`
    busy to the speakers that voice role hosts. This is per-listener floor control without cross-gateway arbitration
    [INVENTED, revisit].
- **Interest coupling:** a speaker selected into L's streams counts as "interacting" for L (T0 within 50 m, else T1;
  ADR-0003 §D9), so the client has its position.
- **Audience caps [INVENTED]:**
  - Range: default **10 m** (rev 2, Q-0004 §1: normal talk; was 15 m), `max_range_m` 50 m (hard cap 100 m). Owners
    set whisper, talk and shout per player through `voice.proximity`; templates ship a non-normative 3-mode example
    (≈3 / 10 / 30 m).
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
average, radio channels included; 45% of clients hearing at least one source. Rev 2 (VF11, Q-0005): τ = 15% sits
between the measured ≈7% (all logged-in users of one TeamSpeak server, 2008) and the ≈40% of a participant inside a
conversation; no RP data exists. The 0.8 and 45% figures are [UNKNOWN] products of density and τ, computed at the
old 15 m range (the 10 m default lowers them). The tables below are planning values; §D12 replaces them with a τ
sweep and opt-in aggregate telemetry.

| World | 2k (cluster of one) | 10k | 25k | 50k |
|---|---|---|---|---|
| Voice up | 0.9 MB/s | 4.5 MB/s | 11 MB/s | 22.5 MB/s (0.18 Gbit/s) |
| Voice down (vs game egress) | 4.9 MB/s (39 Mbit/s) | 0.19 Gbit/s | 0.49 Gbit/s | **0.97 Gbit/s (+7.6% of 12.8)** |
| Extra relay packets (vs 2.75 Mpps at 50k) | 10k pps | 52k | 130k | **0.26 Mpps (+9.5%)**; 20 ms mode ≈0.75 Mpps (+27%) |
| Cross-gateway bus (≈4 remote gateways per speaker packet at 12 gateways, ≈130 B) | 0 (one gateway) | ≈0.04-0.08 Gbit/s (2-3 gateways) | ≈0.29 Gbit/s (5 gateways, ≈3 remote) | ≈0.78 Gbit/s total, ≈65 Mbit/s per gateway each way; ≤13.2k batched messages/s |
| Worst bound: every client at the cap | 24 MB/s | 0.96 Gbit/s | 2.4 Gbit/s | 4.8 Gbit/s |

| Crowd (D4), default **10 m** range (rev 2) | Players within 10 m | Active (τ = 15%) | Streams delivered (N = 4) | Down per listener |
|---|---|---|---|---|
| Layered hot spot at ADR-0003's cap (1,500 per 250 m per layer ≈ 7,640/km²) | 2.4 | 0.36 | ≈0.36 | ≈1.1 KB/s |
| 5,000 unlayered within 250 m (`l_max = 1`, worst) | 8.0 | 1.2 | ≈1.2 (cap binds 0.8% of the time) | ≈3.5 KB/s |
| Same crowd at the rev-1 15 m range (for comparison) | 18 | 2.7 | ≈2.5 (cap binds 14%) | ≈7.3 KB/s |
| Same crowd, 40 m shout | 128 | 19 | 4 | 11.4 KB/s; audience 128 ≤ 256 |

[computed: density × πr²; active ~ Poisson(τ × players); "cap binds" = P(active ≥ 5); bytes scaled from the rev-1 rows
at ≈2.9-3.1 KB/s per delivered stream.]

- Layers cut audible density linearly and V6 keeps them apart. Voice never feeds the P metric, so it never opens a
  layer. For one gateway with the unlayered 5k crowd at the rev-1 15 m range: ≈125k datagrams/s and ≈37 MB/s, ≈0.4 core
  at ≈3 µs per datagram [ASSUMED]; at 10 m the bytes fall to ≈18 MB/s [computed], datagrams less (not modelled).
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
  - Ingress caps and the spurt limit (§D4); raising a slot's spurt limit is a separate audited function with its own
    capability `voice.long-spurt` (§D8), bounded by `max_spurt_s_hard`.
  - Slot hogging: the 8 s hold limit for proximity streams and local mute freeing the slot (§D5).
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
  target FZ-33 (with a differential oracle against the `pure-rust` backend and a shadow-decode mode); the 120 ms
  output buffers; decode inside panic containment that drops the source; the engine watch and patch SLA; the
  `pure-rust` receive path once its §D3 gate passes (not before 2027-06). Residual TMR-10.
- **Compromised gateway or voice role (T-51, RES-4 class):**
  - Push-only plus the SessionRoute binding check plus the listener re-check bound it.
  - It hears only its own sessions and what other voice roles legitimately push to them.
  - It can inject audio only to its own sessions, or as its own sessions; it could already forge their inputs.
- **Security events**, family `voice` (threat-model §9): `frame_reject`, `rate_exceeded`, `spurt_limit`,
  `slot_reject`, `forward_reject`, `route_mismatch` (high), `mute_applied` (info, resource + subject), `report` (info,
  metadata).
- **Threat-model deltas** (security-engineer owns them; the threat model holds them as T-46..T-53, TMR-9..TMR-11 and
  **FZ-31..FZ-33**, renumbered in rev 2 from this ADR's FZ-28..FZ-30, which ADR-0007 took):
  - Threats: T-46 cross-layer or forged-target eavesdropping; T-47 crafted frames against the decoder; T-48 hot mic,
    loudness and floor hogging; T-49 hostile world vs microphone and recording; T-50 amplification; T-51 compromised
    voice role; T-52 relay traffic analysis; T-53 resources surveilling talk patterns or abusing moderation.
  - Residuals: TMR-9 operator-side recording; TMR-10 libopus in the game process; TMR-11 talk-timing metadata.
  - Fuzz targets:
    - FZ-31: VOICE decode and ingress. Oracle: only valid 20 ms mono code-0 frames pass; decode∘encode round-trips.
    - FZ-32: stateful voice role with a hostile peer. Oracle: a frame reaches L only if the model's `hears` holds at
      both ends.
    - FZ-33: the client receive path (VOICE, CONTROL, jitter buffer, each `VoiceDecoder` backend; libopus under ASan).
      Oracles: bounded buffers, no memory error, no panic escaping the containment, finite output; differential
      (rev 2): `pure-rust` vs libopus on every admitted frame agree within `opus_compare` and on rejects.

### D8 Scripting surface (WIT, ADR-0006 profile)
Sketch in the ADR-0006 profile. Rev 2 applies the ten fixes of ADR-0006 revision 4.2 ("ADR-0011 D8 against this
profile"): (1) `vn:voice` joins the API train and every item is gated `@unstable(feature = vn-voice)` until the voice
slices ship (written on each interface below, elided on members); (2) tags on `///` lines, parameter tags as
`@vn param=<name>`; (3) every number bounded; (4) `finite` on floats; (5) no tuples, `members` paged; (6)
`create-broadcast` with its own capability; (7) `rolloff` and `floor` open with `other` first; (8) reads of state held
at the voice role are `async`; (9) hooks as registrations with a dispatch interface; (10) client lists bounded and
labels rendered as text only. `vn idl lint` and the W11 parse check run on the real `sdk/api/voice.wit` in slice V0.
```wit
package vn:voice@0.2.0;   // the train's version at slice V0 (ADR-0006 §4.5), not 1.0.0

/// Shared by the server interfaces and `client`.
@unstable(feature = vn-voice)
interface types {
  /// @vn open
  enum effect { other, none, radio, phone, muffled }
  /// @vn open
  enum rolloff { other, linear, inverse, none }
  /// @vn open
  enum floor { other, open, single }
  /// @vn open
  enum channel-kind { other, radio, phone, group, broadcast }
  /// @vn open
  variant voice-error { other, not-found, not-owner, limit, not-permitted }
}

/// @vn server-only capability=voice.proximity
@unstable(feature = vn-voice)
interface proximity {
  use vn:types/core@0.2.0.{player-id};
  use types.{effect, rolloff, voice-error};
  record proximity-opts {
    /// Capped by world config `voice.max_range_m`.
    /// @vn range=0..100 finite
    range-m: f32,
    rolloff: rolloff,
    /// @vn range=0..2 finite
    gain: f32,
    effect: effect,
  }
  /// @vn mutating errors=value
  set: async func(player: player-id, opts: proximity-opts) -> result<_, voice-error>;
  /// Reads the voice directory (§D9) at its record authority, so it is async (fix 8).
  get: async func(player: player-id) -> option<proximity-opts>;
}

/// Channels belong to the creating resource; others use its exports.
/// @vn server-only capability=voice.channels
@unstable(feature = vn-voice)
interface channels {
  use vn:types/core@0.2.0.{player-id};
  use types.{effect, floor, channel-kind, voice-error};
  /// @vn safe-int
  type channel-id = u64;
  record channel-opts {
    kind: channel-kind,
    floor: floor,
    effect: effect,
    /// @vn max-len=32
    label: string,
    /// `create` refuses more than world `voice.channel_max_listeners`; `create-broadcast` allows up to
    /// `voice.broadcast_max_listeners`.
    /// @vn range=1..10000
    max-listeners: u32,
  }
  record member-opts {
    speak: bool,
    listen: bool,
    /// Proximity streams rank at 100; preemption needs +50 (§D5).
    /// @vn range=0..250
    priority: u8,
    /// Shown with the speaker's audio (e.g. a callsign); never a PlayerId.
    /// @vn max-len=32
    tag: option<string>,
  }
  record member {
    player: player-id,
    opts: member-opts,
  }
  /// @vn options
  record page-opts {
    /// @vn max-len=512
    cursor: option<string>,
    /// @vn range=1..1024
    limit: option<u32>,
  }
  record member-page {
    members: list<member>,
    /// @vn max-len=512
    cursor: option<string>,
  }
  record talk-binding {
    proximity: bool,
    /// @vn max-len=4
    channels: list<channel-id>,
    /// @vn max-len=32
    label: string,
  }
  /// @vn mutating errors=value
  create: async func(opts: channel-opts) -> result<channel-id, voice-error>;
  /// Channels above `voice.channel_max_listeners` (fix 6: a per-function grant, not a value-dependent one).
  /// @vn mutating errors=value capability=voice.broadcast
  create-broadcast: async func(opts: channel-opts) -> result<channel-id, voice-error>;
  /// @vn mutating
  destroy: async func(ch: channel-id);
  /// @vn mutating errors=value
  add-member: async func(ch: channel-id, player: player-id, opts: member-opts) -> result<_, voice-error>;
  /// @vn mutating
  remove-member: async func(ch: channel-id, player: player-id);
  /// @vn max-results=1024
  members: async func(ch: channel-id, opts: option<page-opts>) -> result<member-page, voice-error>;
  /// Slot 0 defaults to { proximity }.
  /// @vn mutating errors=value
  /// @vn param=slot range=0..3
  bind-talk-slot: async func(player: player-id, slot: u8, binding: talk-binding) -> result<_, voice-error>;
}

/// Raising a slot's spurt limit weakens the hot-mic bound (§D7), so it is its own audited function and capability
/// (rev 2, Q-0004 §4).
/// @vn server-only capability=voice.long-spurt
@unstable(feature = vn-voice)
interface talk-limits {
  use vn:types/core@0.2.0.{player-id};
  use types.{voice-error};
  /// `none` restores world `max_spurt_s`; above world `max_spurt_s_hard` → `limit`.
  /// @vn mutating errors=value
  /// @vn param=slot range=0..3
  /// @vn param=max-spurt-s range=1..3600
  set-spurt-limit: async func(player: player-id, slot: u8, max-spurt-s: option<u32>) -> result<_, voice-error>;
}

/// Audited; enforced at the speaker's (mute) or listener's (deafen) voice role.
/// @vn server-only capability=voice.moderate
@unstable(feature = vn-voice)
interface moderation {
  use vn:types/core@0.2.0.{player-id, time-ms};
  use channels.{channel-id};
  variant scope { all, proximity, channel(channel-id) }
  record report {
    reporter: player-id,
    reported: player-id,
    /// @vn range=0..15
    reason: u8,
    /// @vn max-len=256
    note: string,
    at: time-ms,
    proximity: bool,
    channel: option<channel-id>,
  }
  /// @vn mutating
  /// @vn param=ttl-s range=1..86400
  mute: async func(player: player-id, s: scope, ttl-s: u32);
  /// @vn mutating
  /// @vn param=ttl-s range=1..86400
  deafen: async func(player: player-id, s: scope, ttl-s: u32);
  /// @vn mutating
  clear: async func(player: player-id, s: scope);
}

/// @vn server-only capability=voice.observe
@unstable(feature = vn-voice)
interface observe {
  use vn:types/core@0.2.0.{player-id};
  enum consent { granted, denied, unavailable }
  /// Async for the same reason as `proximity.get`.
  is-speaking: async func(player: player-id) -> bool;
  consent-of: async func(player: player-id) -> consent;
}

/// Hook registrations (§5.5 pattern; fix 9).
/// @vn server-only
@unstable(feature = vn-voice)
interface voice-hooks {
  use vn:types/core@0.2.0.{handler, subscription};
  /// On sim (the ped's authority executor) and on subscribed services; needs `voice.observe`.
  /// @vn hook=voice.speakingChanged handler=fn:voice-dispatch.on-speaking-changed capability=voice.observe
  on-speaking-changed: func(fn: handler) -> subscription;
  /// @vn hook=voice.consentChanged handler=fn:voice-dispatch.on-consent-changed capability=voice.observe
  on-consent-changed: func(fn: handler) -> subscription;
  /// Service side only; needs `voice.moderate`.
  /// @vn hook=voice.reported handler=fn:voice-dispatch.on-reported capability=voice.moderate
  on-reported: func(fn: handler) -> subscription;
}

/// Host -> script deliveries of voice hooks.
/// @vn server-only
@unstable(feature = vn-voice)
interface voice-dispatch {
  use vn:types/core@0.2.0.{player-id, receipt};
  use observe.{consent};
  use moderation.{report};
  record speaking-changed {
    player: player-id,
    speaking: bool,
    /// Bit mask of the talk slots pressed.
    /// @vn range=0..15
    slots: u8,
  }
  record consent-changed {
    player: player-id,
    state: consent,
  }
  on-speaking-changed: func(ev: speaking-changed);
  on-consent-changed: func(ev: consent-changed);
  /// With the reporter's gateway receipt (P6), so owner backends can verify the reporter.
  on-reported: func(r: report, receipt: receipt);
}

/// Client, always available: local rendering only; no PCM, no transmit control. Labels and tags are server-supplied
/// text, rendered by the client core as text only (fix 10).
@unstable(feature = vn-voice)
interface client {
  use vn:types/core@0.2.0.{entity-id};
  use types.{effect, channel-kind};
  record channel-source {
    handle: u16,
    /// @vn max-len=32
    tag: option<string>,
  }
  variant source-kind { proximity(entity-id), channel(channel-source) }
  record source {
    handle: u16,
    kind: list<source-kind>,
  }
  record channel-view {
    handle: u16,
    label: string,
    kind: channel-kind,
    can-speak: bool,
    can-listen: bool,
  }
  record slot-view {
    slot: u8,
    label: string,
    bound: bool,
    transmitting: bool,
    max-spurt-s: u32,
  }
  /// @vn max-results=255
  sources: func() -> list<source>;
  /// @vn max-results=16
  channels: func() -> list<channel-view>;
  /// @vn max-results=4
  slots: func() -> list<slot-view>;
  /// @vn param=gain range=0..2 finite
  set-volume: func(handle: u16, gain: f32);
  set-effect: func(handle: u16, e: effect);
  /// Local mute; also frees this listener's stream slot for this session (`VoiceBlock` scope 1, §D5; rev 2).
  set-local-mute: func(handle: u16, muted: bool);
  /// Gateway-side block for this session (§D7); the core persists its token.
  block: func(handle: u16, on: bool);
  /// 0..1 speech level after decode, or of the local microphone after the gate; never samples.
  level: func(handle: option<u16>) -> f32;
}

@unstable(feature = vn-voice)
interface report {
  /// The reporter's voice role resolves `source` to the speaker; deduped per (reporter, speaker) per 60 s.
  /// @vn net-event dir=client->service rate=1/s burst=3 max-bytes=300
  record voice-report {
    /// A voice source handle (u8 on the wire).
    /// @vn range=0..254
    source: u16,
    /// @vn range=0..15
    reason: u8,
    /// @vn max-len=256
    note: string,
  }
}
```
- **Capabilities** (ADR-0004 §h rows): `voice.proximity`; `voice.channels` (with the function-level grant
  `voice.broadcast` on `create-broadcast`); `voice.long-spurt` (rev 2: `talk-limits.set-spurt-limit`, audited with resource,
  subject, slot and value; proposed info event `voice.limit_changed`, catalogued in slice V5); `voice.moderate` (audited; security event `voice.mute_applied`);
  `voice.observe` (speaking and consent metadata, personal data). The client interface `vn:voice/client` sits in the
  "always" class, local only (no explicit capability = client baseline, ADR-0006 profile).
- **Hooks** (§5.5 rows), registered through `voice-hooks` and delivered through `voice-dispatch` (rev 2, fix 9):
  - `voice.speakingChanged{player, speaking, slots}` on sim (the ped's authority executor) and subscribed services.
    Debounced: start after 100 ms of frames, stop after the spurt end and overhang; ≤4 transitions/s per player. Sent
    only if a resource holding `voice.observe` subscribed.
  - `voice.consentChanged{player, state}` (needs `voice.observe`).
  - `voice.reported{report}` on the **service side** to subscribed resources holding `voice.moderate`, with the
    gateway receipt (P6), so owner backends can verify the reporter.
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
  - **Talk model (rev 2, Q-0005; [INVENTED], synthetic, never quoted as measured behaviour):** a per-bot ON/OFF Markov
    source with exponential durations, talk mean 2.3 s (capped by the slot's spurt limit), silence mean = talk mean ×
    (1 − τ)/τ, plus the §D3 overhang. Profiles: `idle` τ = 7%, **`planning` τ = 15% (default)**, `busy` 30%,
    `conversation` 40% with group coupling, `stress` 100% (VA13, VN4). Groups of {2: 20%, 3: 25%, 5: 35%, 8: 15%,
    24: 5%}; inside a group a bot starts with reduced probability while another speaks (target double talk ≈6%);
    70% of groups spatially clustered (proximity), 30% on a radio channel.
- **Codec mode:** a few `vn-mock-client` instances run real libopus over netem for loss, FEC and PLC metrics, plus an
  optional nightly ViSQOL score (VF10); with the `pure-rust` feature they also run the §D3 shadow decode and report
  its differences.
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
| VA13 | Top-N, preemption, spurt limit against an always-talking bot; rev 2: the 8 s hold limit lets a waiting proximity source in; a local mute frees the slot within one `VoiceNeighbours` period; a slot override above `max_spurt_s_hard` or without `voice.long-spurt` is refused; roll-over loses ≤ `spurt_gap_ms` |
| VA14 | (rev 2) `max_streams` × per-source cost > `down_cap_kbps` refuses start and reload; `enabled = false` gives the startup log line, the `vn doctor` finding and the client message |

- **Latency and loss:**
  - VL1: netem RTT 20/60/100/200 ms, jitter 5/20 ms, loss 0/1/5/10%. Reports network-to-playout p50 and p95 plus the
    fixed device terms. Gate: §D6 target.
  - VL2 (codec mode): normal, FEC and PLC frame shares per loss level, and the ViSQOL trend.
- **Load:**
  - VN1: cluster of one with 2,000 bots, set A. Gateway CPU per client-second +≤25%; tick p99 unchanged.
  - VN2: 5,000 bots in one spot, unlayered, then layered (M4). Per-listener bytes ≤ cap; N respected; bus bytes vs
    §D6.
  - **τ sweep (rev 2):** VN1 and VN2 run at τ ∈ {7, 15, 30, 40}% × the §D6 crowd rows (10 m and 40 m) and report
    per-listener audible sources (mean, p99, share capped at N), listener bytes and gateway CPU, so §D6 becomes a
    function of τ instead of one point (benchmark request to qa-engineer; no number in §D6 is a measurement).
  - **Telemetry (rev 2, replaces set A when ≥3 worlds report):** opt-in, aggregate per gateway per minute, no player
    labels, suppressed below a minimum population [INVENTED: 50]: talking/online ratio histogram, audible-source count
    per listener (0..N), spurt duration histogram, share of time on channels. Whether this is personal data is for
    security-engineer and the DPA owner (Q-033).
  - VN3: 10k bots on ≥3 gateways. Cross-gateway rate and latency vs the model.
  - VN4 (attacks): voice flood from 1,000 sybils; malformed frames; report spam; channel-operation spam from a hostile
    resource; broadcast amplification.
  - Chaos: gateway kill, a bus partition between two voice roles, a directory authority restart, REBIND during speech.
- **Static checks:** the CI "no Opus in server binaries" check (every Opus crate, pure Rust included); `vn-capture`
  stripping test; FZ-31, FZ-32, FZ-33 running; `vn idl lint` on `vn:voice`.
- **Decoder qualification (rev 2):** the §D3 eight-point gate as a CI job on the `pure-rust` feature (RFC 8251
  vectors, differential run, FZ-33 hours, VL2 ViSQOL delta, CPU ratio, panic containment); report only until 2027-06.

### D13 Implementation slices (M5; owners per `01-agents.md`)
| Slice | Content | Owner | Exit |
|---|---|---|---|
| V0 | `spec/net.md`: VOICE chunk, CONTROL `0x0300-0x0306`, bus `0x15xx`, vectors; contract deltas accepted; `vn:voice` WIT in `sdk/api` | network-architect, runtime-architect, chief-architect | accepted, lint green |
| V1 | `vn-proto` voice codecs; `server/vn-voice` ingress, neighbours, single-gateway routing and delivery; gateway `VoiceNeighbours` and scheduler hook; `vn-bot` marker mode with the talk model | server-engineer, qa-engineer | VA1-VA3, VA5, VA6, VA8, VA13; FZ-31 |
| V2 | SessionRoute from `auth`; directory records; channels, talk slots, spurt overrides, mutes, blocks and local mutes; cross-gateway `VoiceForward` | server-engineer, scripting-engineer | VA7, VA9-VA12, VA14; FZ-32 |
| V3 | `vn-client-core::voice` (`VoiceDecoder` with `libopus` and the `pure-rust` shadow feature, jitter buffer, normaliser, spatializer, `mock` and `os` backends, consent and indicator hooks, local settings, roll-over); `vn-mock-client` codec mode | client-engineer | VL1, VL2; FZ-33 |
| V4 | `vn:voice` host functions, capabilities, hooks, report flow; non-normative radio and phone example in Luau and TS on both sides; templates per Q-0004 §7 (`rp`, `events` on with the 3-mode range example; `racing` on with a team channel and a short range; minigame templates may stay off) | scripting-engineer | M2-style example tests green |
| V5 | security events, `vn-capture` stripping, `vn doctor` voice checks (incl. "voice disabled"), threat-model deltas, VN1-VN4 with the τ sweep, chaos, T4 review | security-engineer, qa-engineer, tooling-engineer | VN gates; no finding above Medium |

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
  - libopus is C code parsing remote input in the game process (TMR-10) at least until the `pure-rust` gate passes
    (not before 2027-06).
  - No E2EE, so the operator can technically record (TMR-9).
  - The 40 ms default costs ≈20 ms of latency against 20 ms packets.
  - The gateway must expose its uncapped neighbour sets to the voice role.
- **Follow-ups:** `spec/net.md` voice sections; threat-model rows; ADR-0002 §D5/§D6/§D9 and ADR-0003 §D9 amendments on
  acceptance; ADR-0005 capability bits once Q-031 is answered; DPA template and consent text. Rev 2: **positional
  channel emitters** (a channel rendered at an entity, audible under MV and range, for stage and PA audio; LP R17) are
  a **P1 item right after M5**, not a revisit trigger; until then a non-positional `broadcast` channel serves venues.
  Also after M5: the `megaphone` effect (open enum) and core squelch tones if not in V3.
- **Revisit if:** gateway CPU exceeds +25% (split voice roles onto their own nodes); VL1 misses its target (default to
  20 ms); TMR-10 grows (bring the `pure-rust` switch forward if its gate passes, or spike a sandboxed libopus); owners
  need server-originated audio (pre-encoded Ogg Opus assets, no server decoder); E2EE for phone channels (MLS, VF8);
  browser UI voice (Option C); crowd-bed mixing; telemetry shows τ or audible-source counts far from set A; more than
  4 talk slots are needed (a new `voice` feature-bit version widens the mask).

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
4. **§5.11:** separate voice caps up (≤55 frames/s, ≤6 KB/s, frame ≤160 B, spurt ≤60 s by default and ≤
   `max_spurt_s_hard` with `voice.long-spurt`, then ≥300 ms silence) inside the 60 pps cap; down cap 12 KB/s beside
   the 32 KB/s game cap, and `max_streams` consistent with it (§D5).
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
    - Server capabilities `voice.proximity`, `voice.channels` (+ `voice.broadcast` on `create-broadcast`),
      `voice.long-spurt` (audited, rev 2), `voice.moderate` (audited), `voice.observe`.
    - `vn:voice/client` always available.
    - Framework voice capture uses the core consent prompt; the `microphone` resource capability is unchanged.
12. **§5.15:** voice amplification bounds (§D5 caps).
13. **§5.19:** libopus joins the engine watch and the patch SLA; the `pure-rust` decoder joins it when it ships.
14. **§6 M5 row:** "voice ADR" becomes "voice per ADR-0011: VA1-VA14 (VA4 after M4), VL1, VN1-VN4 with the τ sweep,
    FZ-31..33".
15. **World config `[voice]`:** `enabled` (framework default **false**; templates per §D13 V4; VF4 precedent; when
    false: a startup log line "voice disabled (set [voice] enabled = true)", a `vn doctor` info finding and the client
    message, rev 2), `packet_ms`, `bitrate_kbps`, `fec_loss_perc`, `max_streams` (1-8, checked against
    `down_cap_kbps`), `default_range_m` (**10**), `max_range_m`, `max_audience`, `max_spurt_s` (60),
    `max_spurt_s_hard` (600, ≤3,600), `spurt_gap_ms` (300, 250-1,000), `max_hold_s` (8), `channel_max_listeners`,
    `broadcast_max_listeners`, `down_cap_kbps` (kbit/s; 96 = 12 KB/s), `up_cap_kbps`. All [INVENTED].

## Security delta review of rev 2 (2026-12-03, security-engineer, S2-security, T3)

**Verdict: nothing blocks acceptance.** Acceptance is conditional on the text edits C1-C5 below, which chief-architect
writes into the accepting revision. None needs a design round or changes the wire, the bus messages or the WIT
signatures. The threat-model side is already applied in `spec/threat-model.md` rev 4.3 (T-47 is E1, TMR-10 bound,
FZ-33 oracle, `voice.limit_changed` catalogued as an audit type in §9 and in `core/vn-seclog`).

1. **§D3 libopus on untrusted frames (T-47, TMR-10): accepted as the M5 default.** Ingress narrows decoder input to one
   code-0 mono 20 ms frame of ≤160 B, which removes the multi-frame and padding paths of the packet parser (the
   CVE-2013-0899 class, VF9). Every audible player still chooses up to 159 payload bytes, so T-47 is E1 (any player in
   range or on a shared channel). `catch_unwind` contains only the `pure-rust` backend; nothing in process contains a
   libopus memory bug. The shadow decoder adds no release-client surface, because it runs only in `vn-mock-client` and
   opt-in test builds.
   - **C1:** the client core applies the §D4 frame filter to every S→C VOICE frame before any decoder (TOC config set,
     s = 0, c = 0, len 1-160, n 1-3, n_src 1-8), drops and counts a failing frame, and leaves decoder state unchanged.
     Ingress runs on the server, so frames from a hostile world (AC2) or a compromised gateway or voice role (AC5)
     never passed it. Without C1 they reach libopus's full packet parser (T-18 class).
   - **C4:** shadow-mode difference reports carry counts, TOC configs and lengths only. They never carry the payload of
     a real player's frame, because that payload is voice content (§5.8). Frames from `MockVoiceSource` and
     marker-mode bots are exempt.
   - R1 (recommended): if the M5 public release comes before the `pure-rust` switch, run the sandboxed-libopus spike
     (Q-0005 alt. 3: WASM in process or a decoder process) in slice V3. Adopt it if it costs ≤2× CPU and ≤1 ms per
     frame [INVENTED].
   - R2 (recommended): release libopus without assertion aborts, because an assert would let any player crash every
     listener's game [ASSUMED: libopus assertions are off unless enabled at configure time]. Build it with the
     platform's hardening flags. Check the vendored source against the upstream release digest. The §5.19 watch
     tracks the version `opusic-sys` bundles.
2. **Aggregate voice telemetry (§D6, §D10, §D12, Q-033): personal data as specified in rev 2.** The input (speaking
   metadata) is personal data (§D7), and computing the aggregates is the operator's processing of it. The rev 2 output
   (per gateway, per minute, histograms, a population threshold only) singles players out: a bin with a count of 1
   (one 55 s spurt, one listener with N sources) at one gateway in one minute points to a person for anyone who knows
   who was there. The operator always knows that, and so can an audience that knows where a streamer plays. Minute
   series also link one outlier across time.
   - **C3:** the export counts as anonymous statistics only if all of (a)-(f) hold:
     (a) world level, with no gateway ids;
     (b) windows of ≥15 min [INVENTED];
     (c) every bin with a count <10 [INVENTED] merged or suppressed, and the population threshold of 50 kept;
     (d) fixed bin edges, and no minimum, maximum or percentile that describes one player;
     (e) no channel labels, ids or tags;
     (f) opt-in by the operator, off by default, and sent only where the operator chooses. The project receives
     nothing (D3), so "≥3 worlds report" means operators who choose to share.
   - Under (a)-(f) the DPA template lists the export as "statistics derived from speaking metadata, no personal
     data". Otherwise it is personal data with the security-event retention defaults. [ASSUMED] reading of GDPR
     Art. 4(1) and Recital 26 (not fetched this session). The DPA owner (human) confirms.
3. **FZ-33 differential oracle:** recorded in threat model §10 FZ-33, rev 4.3. These fail the run: accept/reject
   disagreement between backends, different sample counts, non-finite or out-of-range output, a rejected frame that
   changes later output, a panic escaping containment, any sanitizer report (a separate MSan run covers disclosure
   bugs, the CVE-2017-0381 class). Sample distance beyond `opus_compare` is recorded, not failed, because decoders
   are not bit-exact on random payloads. Gate point (2) judges distance on speech-derived frames. No payload leaves
   the fuzz host.
4. **Other rev 2 deltas.**
   - **C2 (T-48):** spurt roll-over applies only while a hold key is physically held. A latched (toggle) slot
     un-latches at its limit and needs a new press. Voice activation ends the spurt at the limit, as it does at
     silence. As written, roll-over in latch mode transmits indefinitely without a user action, which voids the 60 s
     hot-mic bound that rev 2 says it keeps.
   - **C5:** `talk-limits.set-spurt-limit` counts toward the §D5 channel-operation limits (≤100/s per resource, ≤10/s
     per target player) and returns `limit` over them. Every accepted call writes an unaggregated audit record
     (`voice.limit_changed`), so an unlimited function would let a resource crowd out its child's security events
     (threat model §9 rev 4.3 rule).
   - R3 (recommended): limit `VoiceBlock` toggles to ≤4/s per session [INVENTED], because each toggle re-runs selection
     at the listener's voice role.
   - The 8 s hold limit, local mute, `max_streams` against `down_cap`, `enabled = false` and the WIT fixes raise no
     security objection.

## Revision history
- rev 1 (2026-12-01): first draft (network-architect). Open questions Q-031 to Q-035 added to `04-open-questions.md`.
- rev 2 (2026-12-02, network-architect, wave 7 N3; still **Proposed**):
  - Defaults from `questions/0004-voice-defaults.md`: proximity range 10 m (§D5, §D6 crowd table recomputed);
    `max_streams` checked against `down_cap_kbps` at load (§D5); local mute frees the stream slot (`VoiceBlock` scope
    1); 8 s hold limit for proximity streams; per-slot spurt override up to `max_spurt_s_hard` through the new
    `voice.long-spurt` function, silence gap 300 ms and client roll-over (§D3, §D4); hold/toggle, gamepad, "effects
    off", raw/music mode; noise suppression default gated on the Q-034 measurement; diagnostics when voice is off;
    template presets; positional channel emitters promoted to P1 after M5.
  - Codec and usage from `questions/0005-voice-opus-and-usage.md`: `VoiceDecoder` trait, libopus the M5 default,
    `opus-rs` behind the eight-point gate (no switch before 2027-06) in shadow mode meanwhile (§D3); VF9 corrected
    (CVE-2026-63633 is FreeRDP; CVE-2013-0899 added; no GitHub advisories), VF10 extended, VF11 added; set A tagged
    against measured data; `vn-bot` talk model and τ sweep; aggregate telemetry as the replacement for set A (§D6,
    §D10, §D12).
  - §D8 WIT reworked for the ten fixes of ADR-0006 revision 4.2 (train version and `vn-voice` gate, `///` tags and
    `param=`, bounds, `finite`, paged `members` and record instead of tuple, `create-broadcast`, open `rolloff`/
    `floor`, async reads, hook registrations with `voice-dispatch`, bounded client lists and text-only labels).
  - Fuzz targets renumbered FZ-28..FZ-30 → **FZ-31..FZ-33** to match `spec/threat-model.md` (ADR-0007 holds 28..30);
    FZ-33 gains the differential oracle. New conformance row VA14.
- rev 2.1 (2026-12-03, chief-architect; still **Proposed**): ratified, so acceptance needs no further design round on
  them: (1) capability `voice.long-spurt` — server-only, audited per call (resource, subject, slot, value), bounded by
  `max_spurt_s_hard` (build cap 3,600 s), never in the client ceiling; (2) the `[voice]` world-config keys of contract
  delta 15 with their [INVENTED] defaults, `enabled = false` by default (D11: voice is an owner choice) and
  `max_streams` checked against `down_cap_kbps` at load; (3) event `voice.limit_changed` — an **audit** record (one per
  `set-spurt-limit` call, never aggregated, per the threat model §9 audit rule), catalogued by security-engineer with
  slice V5, not a security event. Blocker for acceptance: security-engineer's review of the rev 2 deltas (§D3 decoder
  choice and TMR-10, the telemetry privacy classification asked by N3, FZ-33's oracle). M5 scope: no schedule
  pressure. On a clean review chief-architect accepts and applies contract deltas 1-15.
