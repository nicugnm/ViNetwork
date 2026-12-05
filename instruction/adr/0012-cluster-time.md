# ADR-0012: Cluster time — one world timeline, ratified for one host and extended across hosts (M3)

- Status: **Accepted** (rev 1.1, 2026-12-03, chief-architect; contract deltas 1-10 and 12 applied in contracts revision
  4.5; delta 11 applied in ADR-0003 §D3/§D13 and ADR-0008 §D6, ADR-0004 SR9 already cites it; ADR-0002 §D5/§D9
  (revision 4.3) and `spec/net.md` done by network-architect on 2026-12-03). Date: 2026-12-01. Author: network-architect. Reviewers: chief-architect (accepts; owns
  the contract deltas), server-engineer (implementation owner, H1a-clock), security-engineer (T-43, clock attacks),
  qa-engineer (simulation plan), runtime-architect (`vn.time`, ADR-0004 SR9).
- Number: 0012 is the next free number. 0009 (UI) and 0010 (legal) stay reserved by the ADR queue in
  `02-architecture.md`; 0011 is voice.
- Ratifies wave 4b's H1a-clock fix for W3code-1 [CRITICAL] / T4code-22 (`../handoff/wave4/H1a-clock.md`), and specifies
  the M3 cross-host extension the fix leaves open ("the epoch is valid on one host only").
- Binding inputs: D2, D3, D11; `spec/contracts.md` rev 3 (§2.5 Tick, §2.6, §3.1 `cell-manager` "tick epoch", §3.3 B1,
  B8, §3.4 A3/A4, §3.5 C1/C3/C6, §3.6 S6, §5.4, §5.7, §5.9); ADR-0002 rev 4.1 (§D3, §D5 TIMESYNC, §D7, §D9, §D10);
  ADR-0003 rev 4.1 (§D3 "Clocks (B8)", §D13); ADR-0004 SR9; ADR-0008 §D4, §D6; `spec/threat-model.md` (T-31, T-43, T-44,
  F-4). Rules are cited, not restated.
- **This ADR changes contracts** (§2.5 Tick, B8, A3, C6, S6, §5.4, §5.7, §5.9). Until chief-architect accepts the
  "Contract deltas" section, contracts wins. The implemented single-host design already deviates from §2.5
  (`floor((t − t0) × 30)`); this ADR is the record of that deviation.
- Tags: `[CONFIRMED](source)`, `[ASSUMED]`, `[UNKNOWN]`, `[INVENTED]` (our numbers; tunables below), `[computed]`. No
  game fact is used.

## Plain answers

1. **What is a tick now?** A position on the world's single **cluster timeline**, owned by the cell manager (the
   *reference*; from M4, the Raft leader). It advances with the reference's monotonic clock. It is **not**
   `(wall − t0) × 30`: wall-clock steps never move it, downtime is not counted, and a restarted world resumes ≈30-60 s
   beyond the last tick ever issued.
2. **How does a process get it?** Same host: from the published `ClusterEpoch` (the host `CLOCK_MONOTONIC` at world
   position 0) plus its own `CLOCK_MONOTONIC` reading, exact to well under a millisecond (implemented). Other hosts
   (M3): from a four-timestamp exchange piggybacked on the existing 1 Hz node heartbeat, with an error bound of
   half the round trip, corrected by the same bounded slew (decided here, not implemented).
3. **What do the clocks protect?** Liveness and window widths only: lease timers, the id-block issue window, RTJ
   retention, gap timers, rewind. **Safety rests on epochs**: lease epochs, fence floors, `(lease_epoch, tick)` stamp
   order, A3 links and Resolve ids. No acceptance of cluster-internal state reads the wall clock, and no process ever
   adopts a peer's tick.
4. **Where is wall time still used?** For display (t0), record timestamps, backup age, and credentials that leave the
   cluster (connect tokens, route and resume tickets, receipts, certificates, CallId ages), each with an explicit skew
   rule.
5. **New obligations.** A **horizon** (the committed clock mark, carried in heartbeat answers) that no process ticks
   beyond, so "ticks never repeat across a restart" holds unconditionally. B8's drift check moves from the slewed
   timeline to the raw oscillator, so routine cross-host corrections no longer read as drift.

## Context

### Problem and evidence

| # | Evidence | Tag |
|---|---|---|
| E1 | Each child anchored its tick clock once to `wall − t0` at its own start, then free-ran on `CLOCK_MONOTONIC` (`TickClock::anchored(Instant::now(), wall() − t0)`, then dev.rs:84 / child.rs:555) | [CONFIRMED](`../handoff/wave3.md` W3code-1) |
| E2 | On this project's WSL2 build host, `CLOCK_REALTIME` steps against `CLOCK_MONOTONIC`: +1.7 to +1.9 s about every 31 s (wave 3); +0.50 to +0.68 s about every 32 s (wave 4b) | [CONFIRMED](`../handoff/wave3.md` W3code-1; `../handoff/wave4/H1a-clock.md` "Host probe"; host observation, not a general fact) |
| E3 | Consequence: a worker restarted > 30 s after world start ran ahead of the store, which refused every batch as "in the future" (`MAX_FUTURE_SKEW` 1 s): 128-613 refusals, entities lost on a second kill, 4 of 24 clients locked out | [CONFIRMED](`../handoff/wave3.md` W3code-1, W3code-6) |
| E4 | The same root cause at the edge: token expiry checked against a start-anchored wall clock stopped admissions ≈1 min after start (W3code-2, fixed in `core/vn-net/src/wallclock.rs`) | [CONFIRMED](`../handoff/wave3.md` W3code-2; `core/vn-net/src/wallclock.rs`) |
| E5 | After the fix: two binary runs with real wall steps (+6.43 s by t = 294 s), two worker kills each: 0 store refusals, same census set, RTO 41-61 ms. One B8 warning of −7.4 ms at a replacement's first heartbeat (an unfiltered first sample, see F5) | [CONFIRMED](`../handoff/wave4/H1a-clock.md` "Verified"; not re-run by me) |
| E6 | Cost of the derived clock: `cluster_now` 32.4 ns vs `fixed_now` 19.4 ns; `host_sample` 45.3 ns (bench profile, WSL2) | [CONFIRMED](`../handoff/wave4/H1a-clock.md` bench table) |

### What is implemented (read from code, 2026-12-01; uncommitted parts noted in H1a)

- `core/vn-types/src/time.rs`: `ClusterEpoch` (packed u64: tag `0xC1` bits 63-56, tick rate 55-48, origin ms + 2^47
  in 47-0; zero and plain wall-clock ms refused), `Timeline` (pure; `world(t) = base + (t − anchor) + c(t)`, `c` slews
  at ≤ `MAX_SLEW_PPM`, forward errors > 1 s step), `ClusterClock` (`Copy` handle over one leaked `Mutex<Timeline>`).
- `server/vn-cell-manager`: the timeline starts at 0 for a new world (re-based when t0 is logged), resumes at
  `max_logged_tick()` (≥ the `ClockMark`) after a restart, `publish_epoch` re-bases the cm on the epoch it publishes,
  `adopt_epoch` takes the supervisor's hand-back (refused below `mark − CLOCK_MARK_LEAD`), `maintain_clock_mark` keeps a
  committed `ClockMark` 30-60 s ahead (100 ms poll, one append per ≈30 s). `observe_clock` (B8) compares node timeline
  positions with the cm's; drift is the slope of that offset (`clocks.rs`).
- `server/vn-cell-worker`: `TickClock` modes Fixed / Cluster / Reference; `host_sample()` = `CLOCK_MONOTONIC` on Unix,
  **process-local elsewhere**; heartbeat answers (whole cm ticks) feed `observe_reference` (tolerance 1 tick); the B8
  sample is read from the clock, not the simulation tick. The self-fence is measured **in ticks** (`worker.rs`
  `SELF_FENCE_AFTER = TickSpan::from_secs(4)`, from the tick the last ack was processed).
- `server/vn-store`: acceptance = lease view + fence floor + `(lease_epoch, tick)` stamp order (lease epoch compared
  first, `vn-types` `CheckpointStamp`) + C6 rules; the one clock check, `batch.tick ≤ now + 1 s`, reads the store's
  cluster tick, never behind the cm's frame ticks.
- `server/vn-server/src/clock.rs`: one-process layout runs every role on the cm's timeline; the `cm` child adopts then
  publishes in `Ready.t0_ms`; `store` and `sim` children refuse to start without an epoch.

### Platform facts (none re-fetched this session; Q-036 asks research-analyst to confirm with sources)

| # | Fact | Tag |
|---|---|---|
| P1 | Linux `CLOCK_MONOTONIC` is not stepped by `settimeofday` but is slewed by NTP (`adjtime`); `CLOCK_MONOTONIC_RAW` is not slewed; neither counts suspend, `CLOCK_BOOTTIME` does (clock_gettime(2)) | [ASSUMED] |
| P2 | Linux time namespaces (5.6+) can offset `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` per namespace (time_namespaces(7)); container runtimes do not create one by default | [ASSUMED] |
| P3 | Rust `Instant` is `CLOCK_MONOTONIC` on Linux, `QueryPerformanceCounter` on Windows, `CLOCK_UPTIME_RAW` on macOS; QPC is consistent across processes of one Windows host | [ASSUMED] |
| P4 | Guest `CLOCK_MONOTONIC` across a hypervisor pause or live migration either stops or jumps, depending on the hypervisor and clocksource | [UNKNOWN] |
| P5 | NTP's four-timestamp exchange: offset θ = ((T2 − T1) + (T3 − T4)) / 2, delay δ = (T4 − T1) − (T3 − T2), true offset within θ ± δ/2; the minimum-delay sample of a window is the best estimate (RFC 5905 §8, §10) | [ASSUMED] |
| P6 | Hybrid logical clocks keep `max(physical, received)` plus a logical counter; a node receiving a far-future timestamp is dragged forward unless messages beyond a drift bound ε are rejected (Kulkarni et al., OPODIS 2014) | [ASSUMED] |
| P7 | Crystal oscillators in servers are typically within ±10-100 ppm | [ASSUMED] |

## Options

**O1 Same-host anchor.** (a) `wall − t0` per process: the defect (E1-E3). (b) Every child queries the cm at start:
one RPC, error = one-way delay. (c) **The cm publishes the host-monotonic reading at world position 0; children add
their own reading** (implemented): exact, no RPC, no wall clock. (d) Shared memory page with the cm's timeline: exact,
but a cross-domain shared mapping (TD1/B10) for no gain over (c). **Chosen: (c).**

**O2 Cross-host anchor (M3).**

| Criterion | A. Offset estimation against the reference over the bus (NTP-style, on heartbeats) | B. Reference metronome / tick lease (cm emits tick starts or leases tick ranges) | C. Hybrid logical clocks | D. Require OS time sync (NTP/PTP) and use wall or TAI | E. Per-host time agent (supervisor syncs, publishes a host epoch) |
|---|---|---|---|---|---|
| Common 30 Hz schedule for transfers, rewind, interpolation | yes, within the bound | yes, ± network jitter | **no**: orders events, schedules nothing | yes if synced | yes |
| Depends on cm liveness tick by tick | no (free-runs; horizon bounds it) | **yes**: a slow cm slows the world | no | no | no |
| A Byzantine child moves others' clocks | no (the reference is never corrected by children) | no | **yes** (max-merge drags everyone, P6) | no | no |
| Host-agnostic (D3) | yes | yes | yes | **no**: operator config; E2 shows hosts step | yes |
| Fits the trust split | yes | yes | yes | yes | **no**: the I5 supervisor has no bus link or roles |
| Cost at 50k (≈200 nodes) | +≈25 B per heartbeat and per answer, 1 Hz: ≈19 KB/s of payload at the cm | 30 Hz × 200 = 6,000 msg/s from the cm, or lease traffic | +12 B per message | 0 | small |
| Precision | ± δ/2: sub-ms on a LAN [ASSUMED; Q-037] | ± one-way jitter of a loaded TCP link | n/a | ms-level [ASSUMED] | as A |
| M4 failover | followers track the leader the same way | the new leader restarts the metronome | n/a | n/a | as A |

**Chosen: A**, plus B's idea used only as an *upper bound* (the horizon, D5). C is rejected for ticks; it may be
reconsidered for cross-node trace ordering only. D stays an optional quality improvement that the framework never
requires (but see D9: credentials still need roughly agreeing wall clocks).

**O3 Restart continuity.** (a) Resume at `wall − t0`: wall-dependent, can run backwards (rejected). (b) **Resume
beyond a committed high-water mark (`ClockMark`), downtime not counted** (implemented). (c) (b) plus a forward-only
skip by the wall-measured downtime, so `vn.time.now()` tracks real time across restarts: harmless when the wall clock
is wrong backwards (the mark wins), but a wall clock wrong forwards skips arbitrarily, and it brings the wall clock back
into tick placement. **Chosen: (b)**; revisit (c) only if owners show a need that `vn.time.wall()` cannot meet.
(d) Adopt the running timeline from live children after a cm restart: they are script/edge domain, so their clock
would become the reference (rejected); adoption comes only from the supervisor's hand-back (same host) or, in M4,
from follower voters (core domain).

**O4 Drift check vs slew.** (a) Keep drift on timeline offsets (implemented): a node that slews 5 % shows 50,000 ppm
and is refused leases plus a `clock_drift` security event; acceptable while slews are rare on one host, wrong across
hosts, where small corrections are routine. (b) **Measure drift on raw monotonic progress and judge timeline offset
separately** (chosen). (c) Exempt nodes while they slew: hides a broken oscillator behind the correction (rejected).

## Decision

### D1 One timeline per world
- World time `w` (µs or ns since t0 on the cluster timeline) is owned by the **reference**: the cell manager; from M4
  the Raft leader. Tick = `floor(w × 30)` (`TICK_HZ` is a build constant and part of the published anchor).
- The reference's own timeline is never corrected by any other process. Every other process holds a *derived* timeline
  that it corrects against the reference. The one-process layout runs every role on the reference timeline itself
  (`TickClock::reference`).
- t0 (`UnixMillis` in `InitWorld`) is the world's creation time, for display. No tick is derived from it.
- Timers (lease TTLs, heartbeat cadence, RTO, retries) run on the local monotonic `Instant`, never on the wall clock.
  World time is for stamping and simulation scheduling. (The worker's self-fence still runs on ticks today; D7 bounds
  that and moves it to `Instant` by M3.)

### D2 Same-host anchor (ratified as implemented)
- The `cm` publishes `ClusterEpoch{origin_ms, tick_hz}` in `Ready` after adopting (D4), and re-bases itself on the
  published value so that it reads exactly what its children read. The supervisor forwards it verbatim in every later
  `ChildSpec`. A child derives `Timeline::from_epoch(epoch, host_sample())`. Packed form as implemented (tag `0xC1`).
  A missing value, a wall-clock t0 or a foreign tick rate fails a `store` or `sim` start.
- Agreement on one host: ≤ 1 ms by construction [computed: the origin's ms rounding is absorbed by the cm's re-base;
  the `host_sample` pairing error is sub-µs], not yet measured directly (B8 offsets include one-way delay, E5).
- Precondition: one shared host monotonic clock. On Linux, `CLOCK_MONOTONIC` without per-child time namespaces (P2).
  **On Windows and macOS this does not hold today**: `host_sample` is process-local, so a child of the child layout is
  mis-anchored by its start delay until its first heartbeat answer corrects it (step if > 1 s, else a slew of up to
  20 s). Production on Windows uses the child layout (contracts §3.2), so F3 is required before any Windows world
  leaves dev. Under D6 the first answer corrects any mis-anchor, so this becomes a precision issue rather than a
  correctness one.
- M3 adds a host identity to the anchor record (v2: `origin_ms i64, tick_hz u8, host_boot_id [16]u8`, Linux
  `/proc/sys/kernel/random/boot_id` [ASSUMED path]). A child whose boot id differs ignores the anchor and uses D6. The
  field rename `t0_ms` → `epoch` (H1b's) lands with it.

### D3 Corrections (ratified; numbers in "Tunables")
- A derived timeline is corrected only from the reference's answers. Forward errors > `STEP_FORWARD_AFTER` (1 s) step
  at once (ticks skip). Every other error, including every backward one, slews at ≤ `MAX_SLEW_PPM` (5 %), replacing a
  correction in progress. One correction is clamped to `MAX_CORRECTION` (1 h).
- **Ticks never repeat within a process:** the timeline's slope stays within 1 ± 0.05; steps go only forward;
  `rebase` happens only before a process serves (cm open/adopt). The driver issues `next = now + 1` and never runs a
  tick twice. Exceptions are listed in D6 (lease-less rebase) and are logged.
- Single host: answers carry whole cm ticks, so the tolerance is one tick (`REFERENCE_TOLERANCE`). Epoch-derived
  clocks never need a correction there; the path exists for mis-anchors (F3) and a cm that adopted a different
  timeline. Cross-host precision needs µs answers (D6).

### D4 Restart continuity (ratified, with one ordering fix)
- **ClockMark:** the reference keeps a committed `ClockMark` at ≥ `CLOCK_MARK_RENEW` (30 s) and ≤ `CLOCK_MARK_LEAD`
  (60 s) ahead of its timeline. A restarted reference resumes at `max_logged_tick()` (≥ the mark), so the world skips
  ≈30-60 s and the downtime is not counted. An older log without marks resumes once at
  `max(max_logged_tick, wall − t0)` (legacy path only).
- **Sources of continuity, in priority order:** (1) the supervisor's hand-back of the last published anchor (same host;
  accepted only if it puts the timeline at or above `mark − CLOCK_MARK_LEAD`, which refuses another boot's or world's
  anchor; implemented); (2) from M4, a follower voter's tracked estimate (D8); (3) the committed mark. Never a script-
  or edge-domain process (O3 (d)).
- **Ordering fix (F2):** `CellManager::open` logs `FenceAll{tick}` (and possibly a mark) on the *resumed* timeline
  before `cm_epoch` adopts the hand-back, so log ticks are not monotone in log order across a cm restart. Today the
  `FenceAll` tick feeds only `max_logged_tick` (a later resume skips a little further), so the effect is harmless, but
  adoption moves into `open`, before any tick-bearing command. Rule: **no reader may assume logged ticks are monotone
  in log order**; only the mark is monotone (it only rises).
- The mark exceeds the id-block issue window + grace (10 s + 2 s, §2.5 and A3) and the self-fence (4 s) [computed:
  30 s > 12 s], so after any restart every pre-restart id block is closed and every pre-restart lease self-fenced.
- **Restore (S6):** the timeline is a counter like ADR-0008 §D6's ids. Resume at `max(manifest cm/store ticks,
  --from-live mark) + 31.5 × (age + 24 h) × 2` ticks (cap = 30 Hz × (1 + 5 % slew)). Ticks issued after the snapshot
  are then never reissued unless the restore host's wall clock is wrong by more than that slack. Today `restore_image`
  resumes at `max(cm_tick, store_tick)` only (F8).

### D5 Horizon: no process ticks beyond the committed mark (new; required for M3, recommended now)
- Gap today: the mark is a promise nothing enforces. The cm renews leases without log appends, so a cm whose
  ConsensusLog cannot append keeps acknowledging heartbeats while processes tick and checkpoint past the mark. A
  whole-world crash then resumes *below* ticks already stamped. Stamp order still holds (the lease epoch is the major
  key, §D10), so no batch is mis-accepted. But I2 fails, and so do world-time journals (P4 cooldowns end at journaled
  world time) and owner data holding ticks.
- **Rule:** the reference adds the committed mark to every heartbeat answer as `horizon`. A process clamps every tick
  it reads to `horizon − 1` and enters HELD when clamped; it never stamps an outbound message with a tick ≥ its
  horizon. The reference acknowledges lease renewals only while `mark − now ≥ MIN_HORIZON_LEAD` (10 s) and clamps its
  own timeline at the mark. A reference that cannot commit marks therefore stops renewing, and every lease self-fences
  before any process reaches the mark [computed: 10 s > 4 s self-fence + 0.9 s ack timeout + 1 tick]. The store
  additionally refuses `batch.tick ≥ horizon` (belt and braces; counted, no security event).
- Same host: the hand-back and the horizon need no extra message. Cross-host: the horizon also bounds how far a
  partitioned or broken host can run ahead (≤ 60 s).

### D6 Cross-host anchor and correction (M3)

**Exchange on the existing heartbeat** (contracts §5.4: 1 Hz per node; B1: readers accept N and N−1):
```
 node: raw monotonic m(·), derived timeline n(·)              reference: timeline w(·)
  t1: n1 = n(t1) ── NodeHeartbeat v2 {seq, n1, mono_us = m(t1), n4' = n at receipt of ack seq−1, seq−1} ──►
                                                                           t2: w2 = w(t2); renew; B8 bookkeeping
  t4: n4 = n(t4) ◄── HeartbeatAck v2 {seq, tick, w2, w3, horizon} ─────────── t3: w3 = w(t3)
  θ = ((w2 − n1) + (w3 − n4)) / 2   (reference − node; > 0: node behind)
  δ = (m(t4) − m(t1)) − (w3 − w2)   (network round trip, cm processing excluded)   true θ ∈ [θ − δ/2, θ + δ/2]
```

| Message (bus control plane, `type` from the existing control range; numbers assigned in `spec/net.md`) | v2 fields added | Size (max) |
|---|---|---|
| `NodeHeartbeat` 0x2001 v2 | `mono_us u64` (raw local monotonic, arbitrary per-process origin); `prev_ack_rx_us i64` (n4 of the previous ack, `i64::MIN` if none); `prev_seq u64`; `sync u8` (D6 state). Kept: `seq, tick, tick_offset_us` (= n1), `wall` (diagnostics only, D9) | 28 → 53 B body (`max` 32 → 64) |
| `HeartbeatAck` 0x2002 v2 | `world_rx_us i64` (w2); `world_tx_us i64` (w3); `horizon u64` (committed mark). Kept: `seq, tick` (= w3 in ticks, for v1 readers), `renewed` | 20 → 44 B body (`max` 32 → 48) |
| `TimeProbe` / `TimeProbeAck` (new) | probe `{probe_id u64, mono_us u64}`; answer `{probe_id, world_rx_us, world_tx_us, horizon}`; renews nothing; any enrolled node; ≤16/s per node, ≤2,000/s total at the reference [INVENTED] | 16 / 32 B |

- **Filter:** the node keeps the last `FILTER_SAMPLES` (8) samples. The estimate is the minimum-δ sample, and its
  error bound is `E = δ_min/2 + age × MAX_DRIFT_PPM`. It corrects (D3 rules) only when `|θ| > max(E,
  XHOST_TOLERANCE)` (500 µs). The cm computes the same θ, δ from the same four values, so it does not need the
  node's self-assessment, and keeps its existing minimum-delay buckets for the offset estimate (replacing the
  one-way `TODO(M3)` in `clocks.rs`).
- **Steady state** [computed from P7 and the bounds]: at ≤1,000 ppm and 1 Hz the offset stays ≤ ≈1.5 ms worst case
  and ≈0.6 ms typical. The qualification bound is 5 ms (= B8's warning). Transfer alignment (freeze ≤2 ticks) and
  rewind (30 Hz pose history, 33 ms) tolerate both. The real δ distribution on a loaded mTLS bus is to be measured,
  not assumed (Q-037, N2/N3).
- **State machine** (per process; reported in `sync`):
```
 same host, anchor valid ──────────────► ANCHORED ◄── probe burst (≤8 probes in ≤1 s, min δ) ◄── UNSYNCED ◄── other host
                                            │ an answer with |θ| + E ≤ QUALIFY_BOUND
                                            ▼
                                        QUALIFIED ── |θ| + E > QUALIFY_BOUND on 2 answers ──► DEGRADED
                                            ▲ ◄───────────────── back within ─────────────────────┘ (keeps its leases,
                                            │                                                         gets no new ones)
 any ── timeline reaches horizon ──► HELD (reads clamp to horizon − 1; leases long self-fenced, D5)
 HELD ── answer with a higher horizon ──► ANCHORED (forward step)
 any, while ahead by > FENCE_AHEAD (500 ms):
     cell-worker: self-fence every Cell ──► rebase to the reference (logged clock.rebase_back) ──► ANCHORED
     gateway:     rebase + TIMESYNC resync flag to its clients (they flush interpolation, ADR-0002 §D5 delta)
     store, services, plugin hosts: slew only (they stamp nothing a peer orders by tick; the store follows cm frames)
```
- **Qualification gate (cm):** a new Cell or partition lease goes only to a node that reports QUALIFIED, whose
  cm-side `|θ| + E ≤ QUALIFY_BOUND`, and whose raw drift is ≤ 1,000 ppm (D7). Existing leases are never revoked for
  clock reasons; the node's own fence rules act.
- `FENCE_AHEAD` (500 ms) < the store's `MAX_FUTURE_SKEW` (1 s), so a lease holder is fenced and rebased before its
  batches can be refused as future (the W3code-1 lesson: never a refusal repeated forever).
- Relays have no cluster clock (no control-plane RPCs, B11); their route tickets use wall-time expiry (D9).

### D7 B8 drift, slew and lease timing
- **Drift is the raw oscillator:** the slope of `mono_us(node) − mono(cm)` over ≥ `DRIFT_WINDOW` (10 s), with the
  existing minimum-delay buckets. Slewing never shows up in it. Timeline offset is judged separately (warning at 5 ms,
  qualification in D6). On one host both raw clocks are the same clock, so drift is 0 by construction and a slewing
  child shows as an offset, not as drift (fixes O4 (a)).
- **Reference suspect:** if ≥ 50 % of nodes on ≥ 2 other hosts show the same-signed drift > 1,000 ppm, the fault is the
  reference's oscillator. The cm raises `clock.reference_suspect` (operator alert) and does not refuse leases on drift.
  Lease safety tolerates far more (next bullet).
- **Lease safety under slew** [computed]: today the worker self-fences 4 s *of its timeline* after the tick it
  processed the last ack. The ack arrives ≤ 0.9 s (`heartbeat_timeout`) after the cm acknowledged. The worst real time
  to self-fence is 0.9 + 4 / (1 − 0.05) / (1 − 0.001) + 0.033 ≈ 5.15 s < 6 s (`REASSIGN_AFTER`, measured on the cm's
  `Instant`). Margin ≈ 0.85 s; safe while `MAX_SLEW_PPM` < ≈210,000 (4 / (1 − s) < 5.067). Forward steps and forward
  slew only fence earlier. The same arithmetic bounds a reference oscillator running fast: safe below ≈21 %.
  **By M3 the self-fence moves to the local `Instant` (F7)**, as B8's wording already says. The slew term then
  disappears (≈4.94 s).
- **Reference liveness rule (M3, F7):** the cm reassigns a node's Cells only after `REASSIGN_AFTER` on its monotonic
  clock **and** after it has itself run continuously for that long (no gap > 1 s between its own poll iterations). A
  pause or forward jump of the reference's clock then never shortens a holder's window (T-43). Data is fenced
  regardless (D10); this bounds the duplicate-*activity* window.

### D8 Failure modes

| Failure | Behaviour | Ticks | Leases / data |
|---|---|---|---|
| Wall clock steps on any host | no effect on ticks, leases or acceptance; token checks per `wallclock.rs`; wall-skew report (D9) | unaffected | unaffected |
| Child restart (same host) | anchor from the hand-back | exact | normal recovery |
| `cm` restart, children alive (same host) | hand-back adopted (D4, F2) | continuous | A4 re-grant |
| Whole-world restart, power cut | resume at the mark | skip ≈30-60 s; downtime not counted | cold start (C6) |
| ConsensusLog cannot append | (today) marks lapse silently. (D5) renewals stop at 10 s before the mark; every node self-fences, then HELD | never ≥ mark | all fenced; recover when the log recovers |
| Partition node ↔ reference (M3) | self-fence at 4 s; free-run at ≤ oscillator error; HELD at the horizon; on heal: probe, forward step, requalify | skip on heal | swept, recovered |
| Asymmetric path or high RTT | E = δ/2 grows; never mis-corrected beyond it; not qualified above 5 ms | bounded | no new leases |
| Reference host paused, monotonic stopped (P4) | remote processes are ahead by the pause P: ≤ 500 ms slew; beyond, holders self-fence and rebase, gateways rebase with a client resync. First defence: the reference steps forward by the pause it measures on a second host clock (`CLOCK_BOOTTIME`), capped at the horizon (Q-036) | per process: never repeats (except the logged rebase) | pause > 4 s fences everything anyway |
| Reference monotonic jumps forward | every node is behind: forward step; the liveness rule stops mass reassignment | skip | safe |
| Reference oscillator off > 1,000 ppm | common-mode drift: `reference_suspect`, no drift refusals | rate off ≤ oscillator error | safe to ≈21 % |
| Child host oscillator off > 1,000 ppm | refused new leases (raw drift); slew keeps it on time up to 5 % | correct | keeps current leases |
| Child host clock stops, jumps or runs back | Stop: the node emits nothing (no ticks, no heartbeats) and the cm reassigns after 6 s. On resume its old `(cell, lease_epoch)` is refused, and it self-fences on its first answer or refusal (`cell.rs` zombie path); its own timers cannot see the stop, even after F7. Jump forward: early fence (safe), then requalify. Back: the monotone guard (F4) and the driver's `next` keep its ticks from repeating | never repeats | safe by fencing |
| `cm` host reboot (M3, one voter) | no hand-back: resume at the mark; remote processes (≤ horizon) step forward | skip ≤ 60 s + downtime | cold-start path |
| `cm` leader failover, 3 voters (M4) | each follower voter tracks the leader by `TimeProbe` (D6). The new leader continues at `max(its estimate, last non-mark logged tick + 1)`, else at the mark | continuous within ε, else skip ≤ 60 s | Raft |
| Restore from backup | D4 restore formula | skip ≥ 48 h + 2 × age | S6 |
| Windows or macOS child layout (today) | process-local `host_sample`: mis-anchor until the first answer (F3) | first second off by the child's start delay | early checkpoints carry stale ticks; stamp order safe |

### D9 Wall time: what it is still used for

| Use | Where | Rule |
|---|---|---|
| World creation time t0 (display), `monotonic_ms` seed (t0 + timeline: id/version seeds that rise across restarts) | `InitWorld`, `CmBus` | never placed into a tick |
| Record timestamps: security events and logs (`ts` UTC next to `tick`), audit log, session records, backup manifest | everywhere | ordering inside one world run uses `tick`; across restarts, `ts` |
| Backup age at restore | `vn-store` `backup.rs` | future snapshots refused (fail closed); also feeds D4's restore advance |
| Connect tokens and route tickets | `auth` mints; gateway and relay check | **current** wall clock at every check (W3code-2, `wallclock.rs`): expired = no skew; ceiling = lifetime + `max_clock_skew_secs` (2 s); restart rule = no skew; purge floor against backward steps |
| Resume tickets (≤24 h), receipt `exp` (≤30 s, P6), receipt key-set validity | `auth`, `vn-receipt` | skew 2 s in code (`vn-receipt`); contracts F-4 allows ≤5 s; aligned in `spec/net.md` |
| Certificates (notBefore/notAfter) | `vn-ca`, rustls | notBefore back-dated 60 s (`vn-ca` `DEFAULT_BACKDATE`) |
| P3 CallId ages (UUIDv7 time), KV dedupe watermark | `vn-kv` (ADR-0008 §D7) | outside this ADR; listed for completeness |

- These are credentials and artefacts that leave the cluster, so they need **roughly agreeing wall clocks between
  `auth`, gateways and verifiers** (≤ 2 s). That is the one place an operator's time sync matters. The framework does
  not require it but measures it. The cm compares each node's heartbeat `wall` with its own, adjusted by the D6 delay,
  and exports `node_wall_skew_ms`. `vn doctor` warns above 1 s (`WALL_SKEW_WARN`), and above the token skew it names
  the effect: fresh tokens are refused.

### D10 Security
- **Threat:** a Byzantine child (script domain, or edge for gateways) lies about time: its heartbeat positions, its
  `mono_us`, or the ticks it stamps. The same holds for an attacker with root on a worker host who manipulates its
  clocks.
- **What it can do:**
  - Make *itself* qualified or disqualified.
  - Stamp ticks up to 1 s ahead (accepted) or behind on the frames, batches and Offers it sends, within its own
    authority. That gives jittery interpolation or rewind for entities it already holds, which a Byzantine holder can
    corrupt anyway (RES-18).
- **What it cannot do:**
  - **Move anyone else's clock.** The reference is never corrected by a child; children correct only from the
    reference; the store follows only the configured cm's frames (implemented); adoption never takes a child's value
    (D4).
  - **Capture or block.** Store acceptance compares `(lease_epoch, tick)` with the lease epoch first, so an inflated
    tick under epoch *e* cannot block the next holder at *e* + 1. The fence floor refuses a fenced writer after
    `Recover`. C6 and A3 are epoch and link rules, never "latest tick wins".
- **New receiver rule (A3 delta, F9):** a receiver never adopts a sender's tick. Every tick-dependent check (the
  id-block issue window + 2 s, the 2 s gap timer, RTJ retention, RESYNC lag) uses the receiver's own timeline or
  cm-logged ticks. An authority-bearing frame or batch stamped > `MAX_FUTURE_SKEW` (1 s) ahead of the receiver's
  clock is refused and counted. A `repl.future_tick` event is rate-limited and raised only while the sender's
  cm-measured offset is within the qualification bound (an honest node out of sync raises nothing).
- **What fencing still protects if every clock assumption fails:** no checkpoint from a fenced writer after `Recover`;
  no duplicate authority (A3 pair continuity, gap fetches, A4 Resolve with unseen decision ids); no "highest epoch
  wins". Clock faults widen *liveness* windows (dual activity ≤ 4 s before map propagation, T-43) and window widths
  (id blocks, RTJ). They never widen acceptance of state.
- **Wall-clock attacks** (NTP spoofing of a gateway or `auth` host): a forward step expires tokens early (DoS). A
  backward step cannot revive a purged token (purge floor). They never affect ticks or leases. Monitoring as in D9.
- The threat model gains: T-43 gets the liveness rule and the horizon; a row for "Byzantine time stamps" points to D10.
  Owner: security-engineer.

### D11 Invariants guaranteed, and what is not guaranteed

| Id | Guaranteed | Holds | Evidence |
|---|---|---|---|
| I1 | Per process, ticks strictly increase: never repeat, never run back | now (driver `next`, slope ≥ 0.95, forward-only steps, rebase only before serving). M3 exception: the logged lease-less rebase (D6). F4 adds a guard against OS clocks that run back | `world_never_runs_back`, `start_of_is_the_first_instant_of_the_tick` |
| I2 | Every tick issued after a world restart exceeds every tick stamped before it | now only while marks commit (D5 gap); unconditional with D5; across a restore per D4's formula | `a_restarted_cm_resumes_at_the_clock_mark_and_never_repeats_a_tick` |
| I3 | Qualified processes agree: ≤ 1 ms on one host; ≤ `QUALIFY_BOUND` across hosts | one host now; cross-host with D6 | `processes_started_at_different_times_agree_whatever_the_wall_clock_does`; M3 T1 |
| I4 | No acceptance of cluster-internal state depends on wall time | now | wall-step seam tests (below) |
| I5 | Lease safety holds under slew and drift: worst self-fence ≈5.15 s < 6 s | now (computed); ≈4.94 s after F7 | M3 T4 |
| I6 | No process adopts a peer's tick; the reference is never corrected by a child | now for clocks and the store; receivers after F9 | `the_reference_clock_is_never_steered`; M3 T7 |

**Not guaranteed:**
- N1 A tick is not a date. `tick / 30 ≠ wall − t0` after any restart or wall step.
- N2 The tick rate equals real time only approximately: within 5 % while a correction slews, and within the
  oscillator error across hosts.
- N3 Downtime is not counted, and a restart skips ≈30-60 s.
- N4 Ticks may repeat across a restore if the restore host's wall clock is wrong by more than 24 h + age.
- N5 Cross-host agreement is a bound, not equality. Unqualified processes may be further off; they get no new leases.
- N6 A tick is not a unique id or a cross-restart ordering key; use CallIds (P3) and `ts`.
- N7 Clock checks do not stop a Byzantine holder from mis-stamping, within ±1 s, data it is authoritative for.

### D12 Consequences of `tick ≠ (wall − t0) × 30`
- **Scripts (ADR-0004 SR9, contracts §5.9):** `vn.time.now()` is world time: monotonic, approximately real-rate, does
  not count downtime and skips ≈30-60 s at a whole-world restart (more after a restore).
  - Tick-based timers and P4 cooldowns (journaled in world time) that span a restart fire or end up to that skip early
    in running time, and later in wall time by the downtime.
  - Timers due inside the skipped span fire at recovery.
  - Anything that must keep a real-time deadline across restarts, or appear in an owner database, uses
    `vn.time.wall()`.
  - The SDK docs and the TS/Luau typings say so (runtime-architect).
- **Clients:** within a session a gateway's tick may slew by ≤ 5 %, so client interpolation estimates the rate from
  TIMESYNC instead of assuming exactly 30 Hz. Whole-world restarts end sessions anyway. M3 adds a TIMESYNC `resync`
  flag (D6).
- **Telemetry:** every record carries `ts` (wall, UTC) and `tick`. Neither is derived from the other.
  - Dashboards plot by `ts`; cross-node ordering inside a run uses `tick` (within ε).
  - New metrics per node: `clock_offset_us`, `clock_error_us`, `clock_slew_pending_us`, `clock_steps_total`,
    `clock_rebase_back_total`, `clock_drift_ppm` (raw), `clock_sync_state`, `clock_horizon_lead_s`,
    `node_wall_skew_ms`.
  - World level: `tick_skip_ticks` at a restart.
- **Contracts §2.5:** the Tick row and B8 change (Contract deltas). §2.6 is untouched: the anchor is not a fencing
  epoch, and the vocabulary card says so.

## Tunables (`[INVENTED]` unless marked; build constants are safety-coupled, the rest go to `[cluster.time]`)

| Constant | Value | Kind | Coupling / reason |
|---|---|---|---|
| `TICK_HZ` | 30 | build, in the anchor | ADR-0002 §D7 |
| `MAX_SLEW_PPM` | 50,000 (5 %) | build | safe below ≈210,000 (D7) [computed]; implemented |
| `STEP_FORWARD_AFTER` | 1 s | build | = `MAX_FUTURE_SKEW`; implemented |
| `MAX_CORRECTION` | 3,600 s | build | bounds one wrong answer; implemented |
| `REFERENCE_TOLERANCE` | 1 tick (same host) | build | whole-tick v1 answers; implemented |
| `XHOST_TOLERANCE` | 500 µs | config | below the 5 ms warning, above LAN δ/2 [ASSUMED] |
| `CLOCK_MARK_LEAD` / `CLOCK_MARK_RENEW` | 60 s / 30 s | build | renew > 12 s id window and > `MIN_HORIZON_LEAD`; implemented |
| `MIN_HORIZON_LEAD` | 10 s | build | > 4 s + 0.9 s + 1 tick (D5) [computed] |
| `MAX_FUTURE_SKEW` | 1 s | build | store and receivers; implemented in the store |
| `FENCE_AHEAD` | 500 ms | build | < `MAX_FUTURE_SKEW` |
| `QUALIFY_BOUND` | 5 ms | config | = B8 warning (`OFFSET_WARN_US`) |
| `FILTER_SAMPLES`, probe burst | 8 samples; ≤8 probes in ≤1 s | config | NTP-style minimum-delay filter |
| `MAX_DRIFT_PPM`, `DRIFT_WINDOW`, `BUCKET`, `WARN_EVERY` | 1,000 ppm; 10 s; 2 s; 30 s | config | B8; implemented (drift input changes, D7) |
| Reference suspect | ≥ 50 % of nodes on ≥ 2 hosts | config | D7 |
| Reassignment liveness | 6 s continuous, poll gaps ≤ 1 s | build | D7, T-43 |
| `MAX_CUT_SKEW_TICKS` | 30 | build | ADR-0008 §D6 "skew > 1 s retried"; implemented |
| Restore tick cap | 31.5 ticks/s in ADR-0008's `cap × (age + 24 h) × 2` | build | D4 |
| `max_clock_skew_secs` (tokens), receipt skew, CA back-date, `DETECT_WINDOW_SECS` | 2 s; 2 s; 60 s; 60 s | config | D9; implemented |
| `WALL_SKEW_WARN` | 1 s | config | half the token skew |
| Heartbeat, `heartbeat_timeout` | 1 s; 900 ms | config | §5.4; enter D7's bound |
| `TimeProbe` rate | ≤16/s per node, ≤2,000/s total | config | D6 |

## Test plan (with qa-engineer)

**Existing regression tests** (H1a, run green on Linux by H1a; not re-run by me):
- `vn-types` `time::tests`: `epoch_packs_and_refuses_wall_clock_values`,
  `epoch_rounds_the_origin_down_so_the_world_never_runs_back`,
  `processes_started_at_different_times_agree_whatever_the_wall_clock_does`,
  `behind_steps_forward_ahead_slews_back_and_ticks_never_repeat`, `a_reference_on_the_same_timeline_never_corrects`,
  `cluster_clock_copies_share_corrections`, proptests `start_of_is_the_first_instant_of_the_tick` and
  `world_never_runs_back`.
- `vn-cell-manager` `tests/clocks.rs`: `the_cm_tick_ignores_wall_clock_steps`,
  `a_restarted_cm_resumes_at_the_clock_mark_and_never_repeats_a_tick`, `a_restarted_cm_adopts_the_running_clusters_epoch`,
  `drifting_nodes_are_refused_leases_until_they_recover`, `the_b8_timeline_is_anchored_after_t0_is_logged`.
- `vn-cell-manager` `tests/cluster_seam.rs`: `inproc_wall_steps_restarted_workers_keep_checkpointing_and_a_second_kill_restores_all`,
  `uds_wall_steps_restarted_workers_keep_checkpointing_and_a_second_kill_restores_all`, control
  `inproc_control_wall_anchored_replacements_are_refused_and_lose_entities`,
  `inproc_a_store_with_a_lagging_clock_refuses_no_honest_batch`,
  `inproc_store_restart_with_runtime_peer_updates_keeps_checkpointing_and_recovering`.
- `vn-cell-worker`: `driver::tests::epoch_clocks_agree_and_heartbeats_correct_only_real_errors`,
  `children_derive_only_from_a_published_epoch`, `the_reference_clock_is_never_steered`;
  `bus_binding::tests::heartbeat_b8_samples_read_the_clock_not_the_simulation_tick`.
- `vn-server`: `clock::tests::ticking_children_need_a_published_epoch`.
- `core/vn-net` `tests/wallclock.rs` and `wallclock::tests::rules_match_the_table` (W3code-2).

**Still owed at the binary level (W3code-6, not done):** in `server/vn-server/tests/children.rs`, kill a worker after
≥100 s (≥3 wall steps on this host). Assert zero `checkpoint batch refused` after recovery, that the victim hosted
entities before each kill, and that a second kill of the replacement restores the same census set.

**Before M3 (single host, with F1-F5):**

| # | Test | Pass |
|---|---|---|
| S1 | Horizon: block ConsensusLog appends (fault-injected engine) while 2 workers run | renewals stop ≥ 10 s before the mark; no stamped tick ≥ mark (bus capture); after a power cut the resumed ticks exceed every stamped tick; property test over random append-stall schedules |
| S2 | cm restart with hand-back | `FenceAll` and every later log record carry ticks on the adopted timeline (F2) |
| S3 | Windows child layout (Windows CI host, RES-7 machine) | a replacement child agrees with the cm within 1 ms at its first heartbeat (fails today, F3) |
| S4 | Monotone guard | an injected `Instant` source that runs back 1 s: no reader of any role sees a lower tick (F4) |
| S5 | B8 drift on raw `mono_us` | a child slewing 900 ms is not flagged; a child whose raw clock runs +1,500 ppm is (F5) |
| S6 | Restore | backup at T, run 10 min, restore: resumed tick > every tick before the restore, with and without `--from-live` (F8) |

**M3 gate (cross-host; `tests/sim` with an injected per-host clock model and bus netem):**

| # | Scenario | Pass |
|---|---|---|
| T1 | 3 simulated hosts, rates 1 ± 500 ppm, offsets ±1 h, link delay 0.1-2 ms with asymmetry up to 3:1 and jitter | all QUALIFIED in ≤ 2 s; \|θ_true\| ≤ E always; p99 \|θ_true\| ≤ 1 ms; 0 false drift flags |
| T2 | Oscillator +800 / +1,500 ppm; a correction of 900 ms in progress | only +1,500 ppm refused new leases; slewing never flagged as drift |
| T3 | Partitions node ↔ cm of 3 s, 10 s, 120 s, and one-way (cm → node lost) | self-fence at 4 s; HELD at the horizon; requalify ≤ 2 s after heal; no tick ≥ horizon stamped |
| T4 | Reference pause (SIGSTOP) of 0.5 s, 3 s and 10 s; injected forward jump of +10 s of the reference's monotonic clock | no reassignment before 6 s of continuous cm liveness after the last ack; 0 store acceptances from a fenced writer; holders ahead > 500 ms fence and rebase; gateway clients resync once |
| T5 | M4: kill the leader of 3 voters under load | new leader within ε of the old timeline; no node steps back; skip ≤ `QUALIFY_BOUND` (≤ 60 s only when no follower estimate exists) |
| T6 | Byzantine worker (adversarial build): bogus heartbeat positions; stamps +0.9 s, +5 s, +1 h and −10 s on deltas, Offers and batches | only its own leases are affected; > 1 s refused at the store and receivers; honest nodes' correction counts unchanged; no honest `repl.future_tick` events |
| T7 | Broken child host clock: +3 % rate, then stop for 5 s, jump +20 s, run back 1 s | fence or requalify as D8; I1 holds in every process |
| T8 | Same-host and cross-host children mixed, with the cm restarted, then the cm host rebooted | continuity by hand-back; after the reboot one skip ≤ 60 s + downtime; I2 holds |
| T9 | Wall-skew monitoring: `auth` host wall +3 s | `node_wall_skew_ms` reports it; `vn doctor` warns; the tick and leases are unaffected |

- **Formal:** a small `spec/tla/ClusterTime.tla` next to `Authority.tla`. It models reference restarts, the mark,
  the horizon, appends that stall and lease-less rebases, with invariant `NoTickReissued` (I2), `PerProcessMonotone`
  (I1) and a mutant without the horizon that must fail. Owner: network-architect, after H6.
- **Benchmarks requested (not assumed):** δ distribution on the mTLS bus, idle and with the cm at its N3 load
  (≤2,000 fenced checks/s), on bare metal and on a VM, labelled. This yields `XHOST_TOLERANCE` and `QUALIFY_BOUND`
  (Q-037). Cost of v2 heartbeats at 200 nodes. `TimeProbe` storm at 2,000/s.

## Contract deltas (for chief-architect; `spec/contracts.md` is not edited here)

1. **§0 vocabulary card**, new row: **Cluster time / world time**: the world's single timeline owned by the cell
   manager (reference), from which ticks derive; its **time anchor** (`ClusterEpoch`) is not an epoch in the §2.6
   sense. Do not say "wall − t0".
2. **§2.5 Tick row:** "u64 (u32 wire) | the cell manager: `floor(w × 30)`, w = world time on the cluster timeline
   (B8): advances with the reference's monotonic clock, resumes beyond the committed ClockMark after any restart
   (downtime not counted), never derived from the wall clock; t0 in the ConsensusLog is display only | strictly
   increasing per process; beyond every pre-restart tick; restore advances it like ids (S6) | scripts".
3. **§3.1 `cell-manager` row:** "tick epoch" → "cluster time reference (anchor, ClockMark, horizon)".
4. **§3.3 B8**, replace with: "Timers and leases use local monotonic time. World time follows the cell manager's
   reference timeline: on its host through the published anchor on the shared monotonic clock; elsewhere through the
   heartbeat four-timestamp exchange (error ≤ δ/2). Corrections slew ≤ 5 % and step only forward (> 1 s). No process
   adopts a peer's tick, and the reference is never corrected by a child. Heartbeat answers carry the committed horizon
   (ClockMark), beyond which no process ticks; the reference renews leases only while the horizon leads by ≥ 10 s.
   Drift (≤ 1,000 ppm [INVENTED]) is measured on raw monotonic progress; a node gets new leases only while its offset
   bound is ≤ 5 ms [INVENTED] (warn at 5 ms). One world is one site."
5. **§3.4 A3**, add: "Tick-dependent checks (id-block window, gap timer, RTJ, RESYNC) use the receiver's clock or
   cm-logged ticks, never the sender's stamp; authority-bearing frames stamped > 1 s ahead of the receiver are refused."
6. **§3.5 C6:** "the tick is not in the future" → "the batch tick is ≤ the store's world time + 1 s and below the
   horizon; the store's world time follows the cell manager's frames, never the wall clock".
7. **§3.6 S6:** add "the cluster timeline is advanced like the counters (ADR-0008 §D6, 31.5 ticks/s)".
8. **§5.4 Node sessions:** add "the self-fence runs on local monotonic time (until M3 on world time, safe while
   slew < 21 % [computed]); the cell manager reassigns only after 6 s of its own continuous liveness".
9. **§5.7**, new T13: "Wall time is used only at the credential boundary: token, ticket, receipt and certificate checks
   read the current wall clock with explicit skew (tokens and receipts 2 s, certificates back-dated 60 s); `auth`,
   gateways and verifiers need wall clocks within that skew, which the cell manager measures (`vn doctor`)." Align F-4's
   "≤5 s" with the implemented 2 s.
10. **§5.9:** "`vn.time.now()` is world time (§2.5): monotonic, approximately real-rate, not counting downtime,
    skipping ≈30-60 s at a world restart; persisted real-time deadlines use `vn.time.wall()`."
11. **ADR edits** (chief-architect, after acceptance):
    - ADR-0003 §D3 "Clocks (B8)" line → cite ADR-0012; §D13 `cm` loss row → "timeline continues via hand-back (one
      host) or follower estimate (≥3 voters), else skips ≤ 60 s".
    - ADR-0002 §D9 control plane: heartbeat v2 fields and `TimeProbe`; §D5 TIMESYNC: `resync` flag (M3).
    - ADR-0004 SR9: link §5.9.
    - ADR-0008 §D6: Tick in the counter list.
    - `spec/net.md`: message layouts and version notes (B1).
12. **§6 build order / M3 gate:** add D5, D6 and T1-T9; Windows child layout gated on F3.

## Follow-ups (implementation owners; none done here)

| Id | What | Owner | When |
|---|---|---|---|
| F1 | Horizon: `HeartbeatAck.horizon`, clamp in `ClusterClock`/`TickClock`, HELD state, cm renew rule, store `batch.tick < horizon` | server-engineer | before M3; recommended now |
| F2 | Adopt the hand-back inside `CellManager::open` (option), before `FenceAll` logs a tick | server-engineer | next cm change |
| F3 | `host_sample` on Windows (QPC, P3) and macOS (pairing with `Instant`'s clock) | server-engineer | before any Windows child-layout world |
| F4 | Monotone guard: `ClusterClock` keeps a high-water tick for every reader | server-engineer | small, now |
| F5 | B8 v2: drift on `mono_us`, offset from four timestamps, no warning on an unprimed first bucket (E5's −7.4 ms) | server-engineer | M3 (F5's warning part now) |
| F6 | Cross-host exchange, `TimeProbe`, state machine, qualification gate in the grant path, anchor v2 with boot id | server-engineer | M3 |
| F7 | Self-fence on `Instant`; cm reassignment liveness rule | server-engineer | M3 |
| F8 | Restore tick advance in the `vn restore` wiring (`restore_image` resume argument) | H1b integrator | with `vn restore` |
| F9 | Receiver tick-window rule (A3 delta) in gateways, cell workers, store | server-engineer | M3 |
| F10 | `node_wall_skew_ms` from heartbeat `wall`; `vn doctor` check; D12 metrics | server-engineer, tooling-engineer | M3 |
| F11 | SDK docs and typings for `vn.time.now()` semantics (D12) | runtime-architect, scripting-engineer | M2 docs |

## Consequences
- **Positive:**
  - Ticks no longer depend on any wall clock, on any host. The defect class behind W3code-1 and W3code-2 is closed
    by construction, and the store's acceptance never consults time beyond a 1 s plausibility bound.
  - One mechanism covers one host (exact, free), many hosts (≈19 KB/s of payload at the cm at 50k) and M4 failover.
  - Byzantine children cannot move anyone's clock.
- **Negative:**
  - World time is not wall time, which owners must learn (N1-N3).
  - Restarts skip ≈30-60 s; restores skip ≥ 48 h.
  - Cross-host precision depends on bus RTT that is not yet measured (Q-037).
  - The reference-pause case relies on hypervisor behaviour that is [UNKNOWN] (Q-036).
  - Two heartbeat message versions coexist during upgrade (B1).
- **Revisit if:**
  - Measured δ/2 on a loaded bus exceeds 2.5 ms.
  - Owners need real-time-tracking world time across restarts (O3 (c)).
  - A platform lacks a host-wide monotonic clock.
  - M4 shows follower estimates are worse than `QUALIFY_BOUND`.

## Revision history
- rev 1 (2026-12-01): first version; ratifies H1a-clock and specifies M3/M4 cross-host time.
- rev 1.1 (2026-12-03, chief-architect): **Accepted.** Reviews on record: security-engineer T4 on §D10 and T-43
  ("sound"; T-43a and `repl.future_tick` added, `handoff/wave6/R2-security-review.md`), runtime-architect on δ10 / SR9
  (`handoff/wave5/RA-rulings.md`), server-engineer implementation of the single-host part (H1a, F1/F2/F4/F5). No game
  fact is used; the platform facts P1-P7 stay [ASSUMED] and gate only what they touch (Q-036: D2 on Windows and macOS
  via F3, the reference-pause rule of D8; Q-037: the cross-host tunables of D6), both before M3. Contract deltas 1-10
  and 12 applied in contracts revision 4.5. Delta 11: ADR-0003 §D3 clocks line and §D13 `cm` row, ADR-0008 §D6 counter
  list done; ADR-0004 SR9 already cites this ADR; ADR-0002 §D9 (heartbeat v2, `TimeProbe`), §D5 (`resync` flag) and
  `spec/net.md` layouts are network-architect's. Delta 9's F-4 alignment (receipt skew "≤5 s" → 2 s) is
  security-engineer's (threat model).
- 2026-12-03 (network-architect, wave 8 N4): delta 11 finished. ADR-0002 revision 4.3 (§D5 TIMESYNC `flags` b0
  `resync`, S→C 14 → 15 B; §D9 heartbeat v2 and `TimeProbe`); `spec/net.md`: `NodeHeartbeat` v2 (cap 32 → 64, cm-first
  rollout), `TimeProbe` 0x2017 / `TimeProbeAck` 0x2018, `HeartbeatAck` v2 ratified, VNP draft log entry for TIMESYNC.
  Layouts only; F5/F6 (M3) implement them.
