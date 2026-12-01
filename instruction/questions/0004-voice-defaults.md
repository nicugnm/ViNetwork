# Q-0004: voice-defaults

- Asked by: orchestrator (for network-architect, ADR-0011 rev 1)   Routed to: gameplay-designer   Date: 2026-12-01
- Tier T2-light, advisory. The ADR is NOT edited. network-architect decides; chief-architect accepts contract deltas.

## Question
Sanity-check the [INVENTED] defaults in ADR-0011 from the viewpoint of server owners and players: proximity range 15 m with a
50 m script cap, 4 talk slots, 4 streams per listener, 60 s spurt limit, effect presets, push-to-talk default, voice off in
the framework and on in templates, and Q-034 (noise suppression). Scenarios: RP city (radio, phone), freeroam, racing, heist
crews, large events and crowds with layers (D4). D11: the framework ships safe mechanism defaults; owners tune gameplay.

## Answer (verdicts)

| Default | Verdict | One-line reason |
|---|---|---|
| Range 15 m | **Change to 10 m**, stay configurable | 15 m is a "raised voice", not "normal talk"; crowds and bars get noisy and costly |
| Cap 50 m (hard 100) | **Keep**, configurable | covers shout, megaphone, vehicle PA; stages need channels, not range |
| 4 talk slots | **Keep** (fixed at M5) | enough for proximity, radio, call, spare; the wire mask has 4 bits |
| 4 streams (range 1-8) | **Keep 4**; fix the range/`down_cap` mismatch | human comprehension limit; N>4 exceeds the 12 KB/s cap |
| 60 s spurt limit | **Keep default; add per-slot override** and a warning | hosts, DJs and performers hit it; stuck keys are the risk it covers |
| Presets none/radio/phone/muffled | **Keep**; add local "effects off" and squelch tones; `megaphone` later | enum is already open |
| Push-to-talk default | **Keep**; add local toggle/latch mode | privacy and hot-mic (T-19); accessibility |
| Voice off in framework, on in templates | **Keep**; add loud diagnostics | FiveM precedent (VF4); zero surface for owners who do not want voice |
| Noise suppression (Q-034) | **Default ON, local setting, measured gate**; raw/music mode toggle | PTT does not remove fan noise; RNNoise can clip whispers and music |

## Per-default analysis

All numbers below are [INVENTED] unless tagged. I cite no GTA VI fact. Prior-art defaults I recall from FiveM resources are
[ASSUMED] and not used as evidence.

### 1. Proximity range 15 m, cap 50 m (hard 100)
- Scenarios. RP bar or street scene with 20-30 people: at 15 m everyone hears every conversation, and the 4-stream cap then
  silently drops the speaker you want (the ADR table gives 18 players within 15 m in an unlayered 5k crowd; area scales with
  r^2, so 10 m gives ~8). Freeroam: talking to a friend in the next car works at 10 m. Racing: proximity is useless at speed,
  so the range does not matter, because racing uses a team channel. Heist crew: stealth wants a short range; a guard 12 m away
  must not hear the crew. Events: crowd shouting at 30-40 m is in the ADR's own crowd table.
- Options. (A) Keep 15 m: matches the budget model; noisy. (B) **10 m**: "normal talking"; the budget gets about 55% fewer
  audible neighbours. (C) Keep 15 m and rely on templates to set modes.
- **Recommendation: B.** Owners set per-player `range-m` through `voice.proximity` for whisper, talk and shout. The templates
  should ship a non-normative 3-mode example (about 3 / 10 / 30 m, [INVENTED]). Update the ADR §D6 crowd table (it is built
  on 15 m, so the numbers only get better).
- Cap: keep `max_range_m` 50 and the hard cap 100. A script cannot out-shout the cap, which also bounds amplification (T-50).
  Owners with big open venues raise the world cap up to 100 knowingly.
- **Gap for events.** Stage and PA audio for 200+ players needs a speaker that is audible by position. ADR "Revisit" lists
  "positional channel emitters" as a revisit item. LP §C4/R17 (projected live performer, venues) makes this a core event
  scenario, so I suggest promoting it to P1 after M5. Until then a non-positional `broadcast` channel works (everyone in
  the venue hears the same level).

### 2. Four talk slots
- Mapping. RP city: slot 0 proximity (plus the active phone-call channel, because slot targets are a union), 1 radio, 2 second
  radio or dispatch, 3 megaphone or PA. Heist: 0 proximity, 1 crew. Racing: 0 proximity, 1 team. Four covers all of these.
- Options. (A) keep 4; (B) make it configurable (up to 8); (C) one slot plus script-selected "active channel".
- **Recommendation: A for M5.** Do not make it a world setting: the wire has a 4-bit slot mask (`b0-3`) and `b6-7` are
  reserved, and an owner-chosen N changes client keybind UI. Note a future `voice` feature-bit version could widen it.
- Add: a **hold or toggle (latch)** option per slot in client settings (accessibility, long radio use). It remains
  player-triggered, so it does not break the "never transmit without the player" rule (§D1).
- Phone calls: a call does not need its own PTT key. Script binds slot 0 = {proximity, call channel} for the call's
  duration, so the player talks normally. State this in the non-normative example.

### 3. Max 4 streams per listener
- Four simultaneous voices is about the limit of comprehension; the ADR's priority (+50 preemption) puts radio over a
  bystander, which RP wants. Heist crews of 6 in one channel rarely have more than 3 overlapping speakers.
- Problems found.
  1. `max_streams` allows 1-8, but `down_cap` is 12 KB/s and 4 sources already cost 11.4 KB/s. N = 5-8 cannot work unless
     the cap rises. Either restrict to 1-6 with a matching `down_cap_kbps` rule, or document that N>4 needs a higher cap.
  2. A locally muted source (`client.set-local-mute`) still occupies a server-side stream slot. A griefer talking 60 s
     continuously beside a crowd takes a slot from every listener who only muted him locally. **Requirement:** local mute
     (and any per-source block) must free the slot (a session-scoped `VoiceBlock` without persisting).
  3. Held streams keep their slot until the spurt ends; with a 60 s spurt, four trolls can hold all four slots in a
     proximity crowd. The +50 priority rule defends only script-prioritised audio. Mitigation, [INVENTED]: cap the time one
     proximity stream may *hold* a slot against waiting streams (for example 8 s of continuous talk, then a nearer or
     newer waiting source may preempt).
- **Recommendation: keep 4**, fix items 1-3.

### 4. 60 s continuous talk limit (then at least 1 s silence)
- Scenarios where it bites: event host, DJ or singer, race commentator, GM or storyteller monologue, a radio operator
  holding the key through pauses. Scenario it protects: stuck PTT key, voice activation tripped by a music loop or game audio.
- Options. (A) keep 60 s everywhere; (B) keep 60 s as the world default and let a script raise it per slot binding up to a
  world hard max (for example 600 s); (C) raise the global default to 300 s.
- **Recommendation: B.** The default stays 60 s (safe hot-mic bound). A `talk-binding` gets an optional `max-spurt-s`,
  bounded by world config `max_spurt_s_hard`; raising it needs the `voice.broadcast` grant or a separate function grant (it
  weakens the abuse bound). The client shows a "transmit limit in 10 s" indicator, and rolls over without losing words:
  when the limit nears, the client core sends `end` and a new `start` after the server's minimum gap. Reduce the required
  silence from 1 s to about 250-300 ms [INVENTED] so the roll-over is nearly inaudible; the real abuse bound is the
  per-session 55 frames/s bucket.

### 5. Effect presets (none, radio, phone, muffled)
- RP expects radio squelch and a phone sound. `muffled` needs the listener's relation (speaker in a closed vehicle heard from
  outside, but not from inside it). The ADR gives proximity effect per *speaker*, so for the vehicle case a client resource
  must `set-effect(handle, muffled)` per source locally; that is allowed (D5 "owner client scripts may override locally"). Say so
  in the example.
- **Keep the four.** Add (a) a player setting "effects off" (hearing impairment, poor headsets; local, always honoured);
  (b) core-generated squelch and roger beeps for `radio`, optional, local, no PCM to scripts; (c) `megaphone` as a later
  open-enum value (a loud, band-limited, gain-limited sound that still passes the normaliser). Do not make presets
  parametrised at M5.

### 6. Push-to-talk default
- Keep. RP radio and phone flows are PTT-centred; hot-mic risk (T-19) and consent argue for it. Voice activation is opt-in,
  slot 0 only, and AEC is deferred, so show a "use a headset" note when it is turned on.
- Add: gamepad binding for talk keys (racing and controller players), hold/toggle (above), and an on-screen transmit
  indicator that is already required.

### 7. Voice off in the framework, on in templates
- Scenario. A new owner who builds from scratch gets no voice and no hint why. A test or text-only world should expose no
  voice surface (consent prompt, decoder, +8% egress at 50k).
- Options. (A) keep off; (B) on by default, consent still required; (C) off, with loud diagnostics.
- **Recommendation: C.** Keep `enabled = false`. Add: a startup log line "voice disabled (set [voice] enabled = true)",
  a `vn doctor` finding, and a client-side message "voice is not enabled on this server" (not a silent absence). Make
  templates differ: `rp` and `events` ship voice on with the 3-mode example; `racing` ships voice on with a team channel
  and a small proximity range; `minigame` templates may leave it off. This is mechanism plus examples, so D11 holds.

### 8. Noise suppression (Q-034)
- Facts. `nnnoiseless` 0.5.2, BSD-3-Clause, is a Rust port of RNNoise [CONFIRMED](ADR-0011 VF10, crates.io, 2026-12-01).
  That it can clip very quiet speech and distort music is [ASSUMED] from RNNoise's design as a speech denoiser; measure it.
- Scenarios. PTT players in a room with a fan or a mechanical keyboard: suppression clearly helps and removes complaints
  that owners cannot fix. Whisper mode in RP (very quiet speech) and singers, DJs, instruments: suppression and AGC hurt.
- Options. (A) default on; (B) default off; (C) on by default for ordinary speech, off in a local "raw/music" mode.
- **Recommendation: C.** It is a client-local setting, the owner cannot force it, and it never affects what the server
  sees. Gate the default on the Q-034 measurement: ON if speech onset loss on a quiet-speech clip is under about 3% and the
  CPU is inside the 1 ms/frame budget [INVENTED thresholds]; otherwise OFF. A "raw" toggle disables suppression, AGC and the
  high-pass for performers. No AEC: the voice-activation headset note above covers it.

## Requirements for engineering (prioritised; owner of each decision stays with network-architect)

P0 (before ADR acceptance; edits to numbers or one sentence)
1. Change `default_range_m` to 10 and update the §D6 crowd table (archetype: RP city, freeroam, heist).
2. Resolve the `max_streams` range against `down_cap`: limit to 1-6 or tie `down_cap_kbps` to N (all archetypes).
3. Local mute and block free the stream slot (RP city, crowds; abuse).

P1 (before the first public world with voice)
4. Slot-hold time limit against waiting proximity streams (about 8 s) (crowds, events).
5. Per-binding `max-spurt-s` up to a world hard max, with a grant; silence gap 250-300 ms; "limit nearing" indicator and
   roll-over (events, RP hosts, radio).
6. Client settings: hold/toggle per slot, gamepad bindings, "effects off", "raw/music mode", noise suppression on/off
   (RP, racing, events).
7. Diagnostics for voice disabled: startup log, `vn doctor`, client message (all archetypes).
8. Templates: `rp`, `events`, `racing` voice presets as non-normative examples (3-mode range, radio and call slot binding,
   racing team channel) (RP, racing, events).

P2
9. Positional channel emitters for stage and PA audio (events; LP R17); `megaphone` effect; radio squelch tones.
10. Q-034 measurement run (quiet-speech clip, music clip, CPU) before choosing the NS default; Q-033 usage data (RP archetype).

## Tags
Claims tagged [CONFIRMED](source) / [ASSUMED] / [INVENTED]. Every default and threshold above is [INVENTED] and should be
validated by the VN and VL gates and by early-world telemetry (Q-033). Confidence: med for 1, 3, 7; med-low for the NS default (needs measurement).
