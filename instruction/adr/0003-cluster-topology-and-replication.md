# ADR-0003: Cluster topology, Regions, layer groups, Cells and replication for one world of up to 50,000 players

- Status: **Proposed** (revision 4.1) until the round-4 T4 sign-off on `spec/threat-model.md` v0 (contracts §5.19).
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see
  `reviews/2026-11-29-review-r4.md`. Revision 4.1 applies them (changelog at the end).
- Reviews: r1 `reviews/2026-11-28-review-0001-0006.md`, r2 `reviews/2026-11-28-review-r2.md`, r3
  `reviews/2026-11-29-review-r3.md` (red team: changes required; security: accept with edits).
- Date: 2026-11-28 (rev 1-3), 2026-11-29 (rev 4). Author: network-architect. Reviewers: chief-architect (acceptance),
  security-engineer, server-engineer, runtime-architect, qa-engineer (simulation), gameplay-designer (values).
- Binding inputs: `spec/contracts.md` rev 3 (§0; §1; §2.1-§2.6; §3.1-§3.6; §5.2-§5.5 incl. P1-P9; §5.10; §5.14; §6) and
  D1-D11; rules are cited, not restated. Policy values: `design/layering-policy.md` rev 2 (LP). Transport: ADR-0002
  rev 4. Process model: ADR-0001 rev 4 §4.
- Tags: `[CONFIRMED](URL, date)`, `[ASSUMED]`, `[UNKNOWN]`; chosen numbers are `[INVENTED]` defaults in `regions.toml`,
  `layering.toml`, `cluster.toml`, `validation.toml`. Every GTA VI number is an adapter or data input.

## Plain answers
1. **One world, up to 50,000 players (D2)**, is a cluster players see as one server. It starts as one process tree
   (cluster of one) and grows by enrolling nodes on the same code paths, consensus included. 50k is the **design
   target, gated at M4/N6**; no GTA platform has exceeded 2,048 slots (F1), so 2k per box and 10k per small cluster are
   the M3 gates. Capacity is stated in cores, RAM and NIC speed (D3).
2. **Sharded by counties/regions (D2):** shards are **Regions**, static polygons in one County, district-sized where
   dense (R3). Cells carry CPU inside them.
3. **Crowds get copies, never queues (D4).** The copy unit is a **layer group** (e.g. a metro) with one layer count;
   copy seams sit only at chokepoint group edges. Scripts, voice and chat see logical **Spaces**; all base layers form
   one world-wide base Space. Hot spots inside a group fill through venues, approach seams and predictive placement
   (§D5). A full world refuses joins at login with retry (J4).

## Context

| # | Fact | Tag |
|---|---|---|
| F1 | FiveM: 1-2,048 slots; record 1,410 on one box (2022); culling radius 424 units; a separate ambient-ownership grid per routing bucket | [CONFIRMED](https://docs.fivem.net/docs/server-manual/server-commands/, https://docs.fivem.net/docs/scripting-reference/onesync/, 2026-11-28) |
| F2 | FiveM's GTA V sync code: 81 sync-node structs in 14 trees (size proxy only, D9) | [CONFIRMED](citizenfx/fivem SyncTrees_Five.h, 2026-11-28) |
| F3 | BigWorld: non-overlapping cells resized for load; ghosts near borders | [CONFIRMED](https://howarduong.github.io/github.io/doc/html/server_overview/ch04.html, 2026-11-28) |
| F4 | New World: 7 hubs each own two non-adjacent cells; 2,500 players, 7,000+ AI per world | [CONFIRMED](https://aws.amazon.com/blogs/gametech/the-unique-architecture-behind-amazon-games-seamless-mmo-new-world/, 2022-04-06) |
| F6 | Leonida land ≈80-90 km²; 60% of 50k players in a 14 km² core ≈ 2,100 players/km² | [ASSUMED] (questions/0001) |
| F7 | GW2 megaserver: as many map copies as needed, placed at map entry by a weighted score | [CONFIRMED](https://www.guildwars2.com/en/news/introducing-the-megaserver-system/, 2014-04-02) |
| F8 | WoW layering keeps grouped or fighting players but "will forcibly move people" at a layer's maximum | [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396, 2023-12-15) |
| F9 | No shipped game re-layers players continuously in a seamless world at vehicle speed | [ASSUMED] (research/density-layering.md) |
| F10 | GTA VI is console-only (2026-11-19); world units, client budget K, damage, interiors and collision unknown | [CONFIRMED] / [UNKNOWN] (Q-016, Q-017, Q-027) |
| F11 | WoW retail sharding: "players may notice NPCs momentarily disappear"; off by default on RP realms | [CONFIRMED secondary](https://warcraft.wiki.gg/wiki/Sharding_(term), 2026-11-28) |
| F12 | Second Life: a region crossing is "a rather brittle operation" | [CONFIRMED](https://wiki.secondlife.com/wiki/Region_crossing, 2026-11-28) |
| F13 | openraft 0.10.1: `initialize` on one node, `add_learner`, `change_membership`, `transfer_leader` | [CONFIRMED](https://docs.rs/openraft/0.10.1/openraft/raft/struct.Raft.html, 2026-11-29) |

Design rules: per-client cost O(K), never O(players); per-cell cost O(reals + ghosts); Cells, Region borders,
authority spaces and layers are invisible to clients; every decision that moves a player has one decider.

## Options

| Question | Options | Chosen | Why |
|---|---|---|---|
| Client connection | one gateway per session; connect to cells | **one gateway** | seams invisible; DDoS surface = relays |
| Authority partition | County shards; static grid; pure dynamic; **Regions + dynamic Cells** | **Regions + Cells** | honours D2; a County shard holds ~30k (F6) |
| Physics | **owner client simulates, server validates**; server physics; headless game | **owner client** | the others disagree with the game or are [UNKNOWN] |
| Copy unit | whole world; per Region; **layer group**; dynamic bubbles | **layer group** | seams at chokepoints; bubbles rejected (W9): seams through dense streets |
| Hot spots in a group | more group splits; forced moves; **venues + seams + predictive placement** | **the latter** | G4 forbids non-chokepoint edges; forced moves only above the hard cap |
| Script identity | Space = Region-layer; **logical Space + AuthSpaceId** | **logical** | internal crossings invisible to scripts, voice, chat |
| Consensus | WAL then openraft; **openraft, one voter from M1** | **openraft** | same code paths (D2, F13) |
| Ambient | networked; local; **density switch** | **switch** (§D10) | keeps dense layers within K |

## Decision

### D1 World model, Spaces, data and ids
- Hierarchy (§2.1): **World → Region → layer group → layer i → Region-layer (R, i) → Cell → Entity.** Logical Spaces
  (SpaceId u64 < 2^53) are what scripts, placer, locks, leases and scopes see; authority spaces (AuthSpaceId u64) carry
  cell leases, partition keys and checkpoints; neither is reused (§2.5):

| Space (`SpaceRef.kind`) | Authority spaces | Lifetime |
|---|---|---|
| base (`base`, SpaceId 1) | (R, 0) for every Region | permanent |
| layer (g, i ≥ 1) | (R, i) for every R ∈ g; Cells leased lazily | open → drain (§D5) |
| shared-interior copy (`interior`) | one per copy | while the interior needs copies |
| Instance (`instance`) | one | script or operator |

- **Data** (`data/<world>/regions.toml`; the repo ships only `data/mockworld`, R5): `[[region]]`, `[[layer_group]]`
  (regions, l_max, preset, approach_strip_m), `[[interior]]` (portals, mode, copies_max), `[[chokepoint]]`,
  `[[occluder]]`, `[[venue]]`, `[[approach_seam]]`. **CI validator:** R1; no land point where ≥4 Regions meet; seams
  cross highways at large angles; G4 at every edge of a group with `l_max > 1` (else merge); R3; V9; G7; spawns, venues
  and interior entrances ≥300 m from group edges.
- **Partition key** `(AuthSpaceId, interior 0 | InteriorId for per_layer interiors, cell path)`; a Cell is a k-d leaf
  clipped to its Region (R2).
- **Shared interiors (default):** each occupant records a **home Space**; through portals only pairs with the same home
  Space see each other (V1); entry and exit are Space changes (L5(d)); the placer picks the exit Space (normally home;
  role hints MAY steer it, L0; locks per L11). One Cell per copy, co-hosted with its main portal's base Cell.
- **Instances:** one Cell, packed many per worker, entered and left only through the transfer machine;
  placement does not apply, locks do; match lobbies are Instances (L6). Aircraft and boats live in the Region below.

### D2 Roles and data flow (contracts §3.1)
```
 internet ─UDP, TCP 443─► relays (game, web) ◄══ links dialled out by gateways and front (ADR-0002 §D2)
 ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ site: private network, mTLS bus (ADR-0002 §D9) ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─
 gateway (edge): AEAD, channels, interest, V2 filter, P metric, wire ids, receipts, session    front (edge) ─► auth
      ▲ deltas per (cell, tick) + AuthorityChanged       │ client batches routed by the partition map
 cell-worker × k (script): authority, validation, ownership, ghosts, checkpoints   services, plugin-host (script)
      ▲ node sessions, leases, map, layer table, PlaceDecision, Resolve, fenced checks │ checkpoints, KV, lock records
 core children: cell-manager (openraft, placer, lease authority), ca, auth, store, mgmt
```
- One gateway per session; only gateway loss or drain changes it (via `/resume`). Production runs every role in the
  ADR-0001 I5 children, each world under its own OS user (B10).
- Owner-update path: relay → gateway → cell worker (next tick, mean 17 ms) → delta → frame builder (mean 25 ms) → relay
  → observer: ≈42 ms server-side plus relay hops and 100 ms interpolation.

### D3 Cell manager (A3-A5, §5.4)
- **Cell lease** `{CellId, AuthSpaceId, interior, bounds, holder NodeId, lease_epoch}`: `GRANTED → ACTIVE → REVOKING →
  RELEASED` or `ACTIVE → EXPIRED → FENCED`. **Planned migration:** freeze at tick n (≤2 ticks), ship snapshot and queued
  input; the new holder starts at lease_epoch + 1; the map update makes gateways resubscribe.
- **Node sessions:** a 1 s heartbeat renews all of a node's leases; TTL 5 s; self-fence after 4 s unacknowledged;
  reassignment ≥6 s after the last ack. Clocks (B8): drift ≤1,000 ppm; per-node tick offset (warn at 5 ms).
- **Budgets at 50k:** ≈200 node sessions (153 cell-worker children + ≈45 others [ASSUMED]) and heartbeats/s (budget
  1,000); ≤1,000 log appends/s; ≤1,000 placer decisions/s (≈405 expected); ≤2,000 fenced checks/s and ≤2,000
  authority fetches/s [INVENTED; N3].
- **Replicated partition map** (versioned deltas): Cell leases, the **layer table** `{LayerGroupId → [(layer i,
  SpaceId, OPEN | DRAINING, [(RegionId, AuthSpaceId)])]}`, interior-copy and Instance tables, and a **signed decision
  stream** (PlaceDecision ids, teleport epochs, Resolves) that receivers use as A3 decision links. Entity location
  comes from `AuthorityChanged` plus cm-answered fetches over the forwarding chain (§D7); no entity directory.
- **Lazy Region-layers (G5):** Cells of (R, i) are leased only while a layer-i entity is within interest + ghost lead of
  R, released after 60 s empty. **Ids:** EntityId blocks of 2^16 per creating process, high-water mark logged first,
  grant tick recorded, ≤10 s of issuance per block (§2.5); no id reused, also across restore (S6); t0 in the log.
- **ConsensusLog = openraft from M1:** one voter in a cluster of one; `vn cluster voters add` = `add_learner` →
  `change_membership`; moves `transfer_leader`. It holds grants, revocations, expiries, map, layer-table and
  fenced-lease changes, membership and high-water marks, never renewals. Storage is ADR-0008's (S5), pinned exactly,
  with Jepsen-style chaos before M3 (RES-12). Restarts: §D13.
- **Placement:** Regions spread across nodes by load, then a hot group's extra layers, then a hot Region-layer's Cells;
  hot Cells of one authority space go to different workers (F4).

### D4 Cells: static first, dynamic later
- **M1-M3 static partition** from `seed_splits`; a new layer copies its Regions' base partition; empty Cells cost ≈0.
  **M4 split/merge** only after a static partition fails a benchmark: split when p95 tick exceeds 70% of the engine
  budget or 600 player-equivalents for 10 s; merge below 35% for 60 s; ≥30 s between changes and ≤4 migrations per
  node [INVENTED]. Cells never cross Region borders; minimum edge 128 m (tests 64 m); cells and ghosts as in F3.
- At 1.5 µs per real and 0.3 µs per ghost (G = 100 m) the hot worker's load vs W = 400 m is 0.32 / 0.13 / 0.07 at
  200 / 100 / 50 m while total work grows ×1.28 / ×2.08 / ×4.64. The real crowd limits are cross-seam contacts (+1
  tick), ghost fan-out, ped handoff churn and gateway candidate selection: the secondary triggers L2(b).

### D5 Layers per layer group (contracts L0-L12, G1-G7)
- **One decider (L3):** the placer decides every Space change and group-edge attachment (V3); internal crossings need
  no decision (G3). Gamemodes steer it only with links, locks, affinity tags and role hints (L0, P5). Players see
  nothing (L10); operators see layers, pressure maps and the move log through `mgmt`.
- **Inputs (1 Hz):** gateways compute per client **P = N(150 m) / K_eff** over entities visible to it and send
  histograms per (group, layer, 250 m square) (≈30 KB/s at 50k). **K_eff** = min(k_ref 128, p25 of class K), ≥64 unless
  the class declares lower; class K comes from a server table keyed by signed build and adapter id/version (Hello);
  reported K is only clamped to its class; probation accounts and outliers are excluded (L2). Cells send secondary
  costs and engagement links (L4: held by the authority Cell, migrated with the entity; combat links only from
  validated damage; scene and pull links need the caller's Space or acceptance; a component moves as one).
- **Locks (L11):** the sim host fails `instances.move` and server teleports of a locked entity with `LockedError`
  unless the caller holds `instances.move.locked` and moves the whole component; the placer re-checks every request
  against the lock graph. At disconnect the **placer** writes the lock record to the store from the session and the
  last checkpointed lock state; the Cell updates it at linger end; recovery restores from it, so a Cell crash or a
  compromised script child cannot skip it. A locked reconnect restores the last Space unless it is retired or
  DRAINING; then the placer picks one, preferring the linked entities' Space. Interiors and Instances inherit locks.
- **Fenced leases (P4).** The cell manager stores `Lease{resource, key, epoch u64, holder: scene | entity, active
  SpaceId, ttl, cooldown_until}` (grants logged, renewals in memory). At acquire the sender must host the acquirer's
  authority Cell (TD5); the active Space is the acquirer's; a scene holder pins the members present. The placer tracks
  the Space of every player and lease-holding entity; a PlaceDecision moving a lease holder commits the new active
  Space **in the same log entry**. If the LP emergency step splits a component, the active Space stays with the part
  holding the acquirer (else the largest) and the rest fail checks. **Check:** one linearizable leader read (read index,
  batched per 1 ms [INVENTED]) of (key, epoch) current ∧ actor ∈ holder ∧ actor's Space = active Space; targets also
  reject epochs below the highest seen per key. A check admitted just before a move lands ≤20 s later (RES-5).
- **Open (L2):** p75(P) ≥ 1.0 for 60 s over the group or over any hot spot (a 250 m square with ≥ k_ref players), or a
  secondary cost over budget for 60 s; ≤1 open/close per group per 5 min; `l_max` 16. `rp_city` is gameplay-designer's
  (RES-17); RP realms keep sharding off by default (F11), so announced events use pinned scenes and reservations.
  Opening allocates SpaceId (g, i) and one AuthSpaceId per Region.
- **Fill** toward P = 0.8 **at the destination** (G5, LP weights; weighted entry placement as in F7); through-traffic (server-derived speed >25 m/s) goes to
  the sparsest admissible layer; affinity may exceed the target by 25%. A player in a locally thin layer (P < 0.3
  while a denser admissible one there is below target) consolidates at its next S0-S2 moment.
- **Hot-spot fill (V7(c), L5(f), RES-1).** Internal crossings are no placement moment, so a layer opened for an
  open-air hot spot fills only at L5 moments. Mechanisms, preferred first: (1) **authored venues** with S0 gates for
  planned hot spots (own copy units, LP data); (2) **approach seams** `[[approach_seam]] hot_spot, geometry, class = S0 |
  S1` (stairs, gates, occluders, tunnel mouths), whose inbound crossing is a Space-change moment; (3) **predictive
  approach placement**: each 1 Hz pass projects the server-derived path (V8, 60 s horizon [INVENTED]) of unengaged
  components ≥150 m outside an **active** hot spot (layer 0's copy above target) and re-places those heading in at their
  next S1/S2 moment into the layer with most headroom *at the hot spot*; spawns, joins, respawns and interior exits
  within 400 m of it use destination fill too. All count as system moves (L8) and obey L11. **Expected effect
  [UNKNOWN]:** ≈148 players stand within 150 m at core density (F6), so S2 rarely holds and most fill must come from S1,
  seams and venues. L13 measures V7(c) (≥80% of hot-spot players above layer 0's target reach an extra layer without S3
  or a forced move; caps exceeded ≤5% of event time). If missed at M4: more authored seams and venues, an S3 opt-in for
  hot-spot approaches; never a queue.
- **Moves (L5, L8):** only at LP safe moments (S2 = no non-component entity within 150 m in either Space for 3 s; S3
  opt-in); never while engaged or locked except whole, as a lone passenger, below 300 m AGL, in a pinned scene or within
  10 s of an S0 move.
- **Deferred admission (L7, V4):** the target Cell checks bodies within 10 m of the component **not mutually visible
  with it before**; until clear, authority stays at the source (≤300 m past the edge inside its hysteresis [INVENTED])
  and the pair stays invisible; nudges after 20 s per L7; at the 300 m limit it is admitted and the overlap counted.
  A no-collision adapter capability (Q-027) skips the wait.
- **Drain (L7):** a layer whose projected post-merge P is ≤0.6 at every hot spot for 10 min (minimum life 20 min) turns
  DRAINING: no arrivals; `space.closing{deadline}` lets gamemodes persist their own state; players move at S0-S2 (S3
  after 30 min if enabled). Entities follow a data-declared drain policy: `migrate` with their component,
  `relocate_base` (base Space at the spot or the nearest free one) or `despawn` (default for transient ones). Then the
  Cells and ids retire; never a mass retirement. **L12:** gamemode-flagged persistent entities stay in the base Space and
  are projected read-only into the group's layers.
- **Overload ladder (L6):** degrade interest → stop assigning to the hot layer and open one under `l_max` → accelerate
  unengaged moves → split components at sub-part safe moments (never a vehicle or `unsplittable` link) → above the
  **hard cap**, forced faded whole-component moves with an alert (F8). Hard cap per Region-layer ≥1.2 × the R3 peak
  (6,000 at 50k); hot-spot cap 1,500 players within 250 m per layer [INVENTED]. No queue at any step.

### D6 Borders, cross-edge visibility, speed (G3, V1-V9)
- **Internal borders:** a Cell handoff (`"handoff"`) inside one Space: no decision, hook, component drop, voice or chat
  change; Cells of (R, i) and (R', i) are ordinary neighbours for ghosts and subscriptions.
- **Group edges (V2, V3):** each strip entity has one `attach(e, g')` per other group its interest circle meets
  (vectors ≤4 × {LayerGroupId u16, layer u8} in bus records, only in strips). Edge Cells get ghosts from every
  neighbour layer and apply the predicate; gateways subscribe to attached layers and filter per client. The placer sets
  `attach` at strip entry (alignment map for strangers, one target per engaged component, bystander follow near
  chases). The capsule is clipped to R and never attaches beyond it (V9). A non-player entity takes attachments from its
  simulation owner, chosen from viewers in its own Space where possible; server-frozen entities keep theirs.
- **Crossing (V4):** authority transfer into `attach(e, g')`; a Space change unless both sides are base layers; obeys
  L11 and deferred admission; on entry `attach(e, g)` defaults to the layer it left, so a quarry never vanishes.
- **Blind strip (V7(a), RES-2):** the alignment map attaches all single-group entities at one spot to one layer, so a
  crosser from an unmapped layer meets up to **100%** of the far strip's population unseen before; the mean over
  crossers is 1 − min(L, M)/max(L, M) [ASSUMED arithmetic]. L10 budgets the **worst crosser class** at the chokepoint's
  real density: p95 ≤2 deferred admissions per crossing, ≤1 overlap per 1,000 crossings [INVENTED]. V7(b) is in L9.
- **Interactions (V5):** mutual visibility at the claim tick, target EntityId, per-kind reach (3 m for pickups and hand
  interactions) and line of sight where available. `AreaDamageIntent` goes to every overlapping Cell of the source's
  Space and, across edges, of every layer of g'; receivers apply the source's visibility.
- **Speed:** the attachment group (vehicle, occupants, towed, carried, script state) migrates atomically; the owner keeps
  simulating. With server-derived v_d: H = max(32 m, 0.5 s × v_d), ghost lead max(100 m, 2 s × v_d), strip widening by
  the capsule after 1 s; no second transfer before the first commits (F12). 70 m/s: H 35 m, lead 140 m; 250 m/s: 125, 500.

### D7 Authority, ownership, epochs and the transfer machine (A1-A6, C1-C5)
- **Epochs (A3):** `lease_epoch` fences Cells. `authority_epoch` (u32) obeys **pair continuity**: the Offer carries k,
  the accepting Cell issues exactly k + 1, the source accepts only k + 1; it jumps only by a signed `Resolve` carried in
  the winner's next `AuthorityChanged{entity, epoch, holder, previous, link}`. `ownership_epoch` (u16) changes only on
  OwnershipGrant/Revoke. Third parties accept +1 only with dilated bounds, reachability and a decision link, and fetch
  everything else from the cell manager (receiver table and gap rule ADR-0002 §D9); "highest epoch wins" is never a
  rule.
```
 per (entity, cell): ABSENT | GHOST | ACTIVE | OFFERING | RECOVERING
 A (ACTIVE @k) on crossing past H | PlaceDecision(space, id) | interior or Instance transition: ACTIVE→OFFERING, RTJ_out
 ── Offer{e, k, unit, state@n, owner, ownership_epoch, owner_seq, components, timers, links, attach, decision_id, sig_A} ──► B
 ── later owner updates for e on the same ordered link ──►
                                 B: pair check, bounds or decision_id, deferred admission; not admissible → Defer: A stays @k
                                 admissible → ACTIVE @k+1, RTJ_in, keeps sig_A as e's inbound link; A keeps a forwarding entry
                                 AuthorityChanged{e, k+1, B, previous A, link = sig_A | decision_id} in delta(n+1) → gateways route to B
 ◄── Accept{e, k+1} ── A: OFFERING→GHOST | ABSENT; stragglers ≤1 s; Offer copy kept until B's checkpoint has e AND ≥ RTJ retention
```
- **Timeouts:** 500 ms without Accept → `Query{e, k}`; `Have(k+1)` counts as Accept; `Refused` → A returns to ACTIVE @k;
  no answer in 1 s → A escalates to the cell manager (A4), stays OFFERING (updates buffered ≤2 s; observers extrapolate
  ≤250 ms, then hold).
- **Forwarding chain and cm fetch (A3):** beyond the RTJ each Cell keeps `entity → (k+1, target Cell, signed Offer
  digest)` for 60 s [INVENTED] (≈130 B each). Only the cell manager sends `AuthorityQuery{e}` (B11), so Byzantine Cells
  cannot scan. On `AuthorityFetch{e, anchor}` from a receiver the cm follows `Holder{e, epoch}` / `Moved{e, k+1, Y,
  sig}` answers from the receiver's last verified holder, ≤8 hops, checking each signature against the lease table;
  if that chain is broken it corroborates the claimant with its pair instead (the claimant's inbound link plus the
  predecessor's `Moved`) and checks the claimant's dilated bounds. It answers with a signed `AuthorityRecord{e, epoch,
  holder, holder lease_epoch, decision id}`; unprovable or conflicting claims go to A4. Over the fetch budget receivers
  keep e unknown and retry with backoff; gateways buffer an unknown entity's owner updates ≤2 s.
- **Recovery (C1-C4, A4):** C = 5 s; each Cell keeps a recent-transfer journal (RTJ) for **12 s**, outgoing entries with
  Offer copies. On fencing Cell X the cell manager broadcasts `CellFenced{X, lease_epoch}`; within 500 ms every worker
  returns its RTJ entries naming X. One winner per entity: (a) e left X for live Y that holds it → Y; (b) e came to X
  from live Y → X' restores e from X's checkpoint if it holds e at ≥ that epoch, else from Y's Offer copy; (c) Y
  escalated an Offer to X with no Accept → Y; (d) several parties fenced → pair evidence over their committed
  checkpoints and Offer copies (contracts C6); (e) whole-world crash or restore → the same rules over checkpoint
  batches, which carry Offer copies and tombstones and were bounds- and link-checked at write time (contracts C3, C6;
  ADR-0008 §D4): pair evidence first, else Resolve. The winner gets `Resolve{e, epoch = max verified + 2, winner, winner
  lease_epoch, decision id}`; replacements keep entities RECOVERING (no writes, no publishing) until Resolve. A FAULTED
  Cell surrenders its lease at once. Same in-process.
- **Safety (C5):** no duplicate authority, no lost entity: every entity in a committed checkpoint batch (record or Offer
  copy) or retained Offer copy exists in exactly one Cell after recovery, whole-world crashes included. An entity
  created < C before a crash and never transferred may be lost (RES-16, ≤5 s). Recovery takes gameplay fields only from
  checkpoints or Offer copies; gateway mirrors give validated kinematic hints (≤ v_max × elapsed × 1.1 + 1 m). Before
  scripts run on `entity.arrived{recovered}`, entity leases are re-checked (P4) and stale copies despawn. Owner data
  outside the framework is never touched.
- **Proof obligation (before M3):** TLA+ of transfer, sweep, Resolve, the +1 checks, the gap rule and the cm fetch with
  both safety properties, a **Byzantine lease holder** (incl. "+1 with correct previous" and epoch inflation),
  **partial observers**, **message loss** (at-most-once links, RESYNC) and a **whole-world crash with a Byzantine
  checkpoint writer**, plus liveness (an honest observer converges once the cm answers its fetch) and the bound (a
  Byzantine holder affects honest receivers only for entities it held or, colluding, inside its dilated bounds, RES-18);
  `loom` on the code. Chaos: kill X at 0.5C and 0.9C after an arrival, B between AuthorityChanged and Accept, A after
  Offer, both, X during a sweep; ≥3 transfers outside a gateway's subscription and a whole-world power cut with a
  poisoned batch (M1).
- **Ownership** (authority Cell, 5 Hz with hysteresis): a player's ped by its client; a driven vehicle by its driver; a
  driverless moving vehicle or object keeps its last owner within 150 m while connected; promoted NPCs by the promoter;
  re-homing candidates have the entity in T0/T1, score = RTT + 10 ms × owned + cheat penalty, ≤16 non-player entities
  per client; gamemode-flagged persistent parked entities are server-frozen, never re-homed.

### D8 Validation (owner-client physics; `validation.toml`, [INVENTED])
- **Server-derived velocity (V8):** v_d = EMA (α 0.5) of accepted Δp/Δt over ≥3 updates (before that, walking speed). A
  reported velocity off by > max(2 m/s, 25%) is a movement failure, except within 200 ms of a validated contact or
  teleport. v_d drives capsule, strips, ghost lead, H, spawn budget, fill, predictive placement, collision damage and
  `up_hz`; reported velocity only drives extrapolation.
- **Movement** (failure → reject + Correction; revoke ownership at 5 failures per 60 s, kick + security event at 10): Δt
  from the server receive tick; ≤35 updates/s; path budget per 1 s ≤ v_max × 1.10 + 1 m, single update ≤
  2·v_max·Δt + 0.5 m; on foot, climb above the jump profile >0.5 s, airborne >3 s without ≈g, or z below the adapter's ground
  minimum → reject; interiors only via portals; vehicle limits per model class; unoccupied entities change velocity
  only with a collider within 5 m; teleports only by the server API (L11); static blockers if the adapter has them.
- **Shots:** every trigger pull is `ShotFired` (server weapon and ammo, rate ≤ ×1.1 per 1 s); `HitClaim` references a
  ShotFired of the last 100 ms; origin = the server's shooter pose at view_tick + muzzle (hint accepted within 1 m);
  the server derives zone (capsules +0.3 m) and damage. Review telemetry, never auto-ban: headshot and range hit
  ratios, aim snaps, reaction times, high RTT, jitter or srtt − min_rtt divergence with high accuracy.
- **Rewind (V8):** rtt_c = min(srtt, min_rtt over 30 s + 2 × min(jitter p95, 50 ms)); d = reported interp_delay
  (66-200 ms, ≤1 change per 5 s) clamped to max(100, 66 + 2 × min(jitter p95, 50)) ms; centre = newest tick sent by
  t_claim − rtt_c − d, never more than 50 ms behind the min_rtt version; `ack_delay` above the client's frame interval
  is ignored. The claim must lie within ±(50 ms + min(jitter p95, 50 ms)), ≤±100 ms, and not be newer than anything
  sent by t_claim − srtt/2; outside → nearest edge; cap 500 ms. Needed rewind: mean 242 / 292 / 342 ms, worst 383 / 433
  / 483 ms at RTT 100 / 150 / 200 ms; pose history 1 s at 30 Hz per entity and ghost.

| Damage class | Sources | Authority |
|---|---|---|
| D1 shooter-claimed | bullets, melee | shooter's Cell validates; target's Cell applies via `DamageIntent` |
| D2 server-known | networked projectiles, explosions (`AreaDamageIntent`), fires, kill volumes | the Cell |
| D3 server-derived | falls from validated vertical speed; collisions from both v_d → max(report, estimate); zone fire/water | the Cell |
| D4 owner-reported residual | anything not derivable | only *more* than derived; deficit metric; threat-model residual |

Regeneration is server-only. Disconnected peds linger damageable 30 s (60 s engaged; reconnect does not refresh it).
**Promote:** archetype in the pushed ambient set, ≤50 m from the promoter, within its speed, never weapons or
explosives, ≤2 per s per client plus quotas, demoted after 60 s idle.

### D9 Interest management (gateways)
- **Shape:** circle R = 400 m plus a forward capsule along v_d (v_d × 3 s, ≤600 m, width 60 m) after 1 s of consistent
  v_d, clipped to R for attachment. **Candidates:** the client's Space in every Region of its group, attached layers,
  portals (same home Space), L12 projections; never other layers, copies or Instances.
- **Tiers:** T0 ≤50 m or interacting (validated aim, damage in 5 s, same vehicle or party, voice within 30 m): 20 Hz,
  ~24 slots; T1 50-150 m: 10 Hz, ~40; T2 150-400 m and capsule: 4 Hz, ~64; T3 proxies 1 Hz. **K = min(128, class K)**
  (GTA VI K [UNKNOWN], F10; the mock takes 8-256).
- **Priority accumulator:** p += w_tier × (1 + 0.5·in_frustum + 1.0·interacting + v_d/30 + 2.0·approaching with
  time-to-contact <3 s); emit by descending p within budget; sending resets p; nothing starves >1 s; enter at R, leave
  at R + 25 m, dwell ≥2 s.
- **Collision envelope:** anything with time-to-contact ≤2 s or within 30 m MUST be spawned; spawn budget min(60, 20 +
  0.6 × v_d) per s, compact; needed 17 / 33 / 58 per s at 20 / 40 / 70 m/s in an unlayered 50k core (10 / 19 / 34 at
  target fill).
- **Proxies:** only aircraft above 150 m AGL and flagged landmarks (`blip | imposter | spawned | none`; spawned count
  against K).
- **Leak minimisation:** components default to `replicate=owner`; others' gameplay fields only at T0; hidden and
  spectator entities removed server-side; isolation at gateways; wire ids permuted; PlayerIds and display names only.
  **Cell-side visibility** (V1-V2 within a radius, no K cap) bounds V5, voice, local chat and spatial APIs (V6). A
  cheat-bot test asserts no out-of-policy record ever arrives, also for a stationary client forging 200 m/s. Positional
  ESP inside R is an accepted residual.

### D10 Ambient population: density switch
`ambient.mode = networked | local | auto` per Region (default `auto`). Networked: **ambient owners** on a 128 m grid per
Space (F1 precedent), capped, counted against K and P. Local: each client spawns ambient from pushed density and
archetypes, suppressed within 40 m of other players' vehicles and paths, promoted on interaction. Auto goes local in a
square when networked density exceeds 50% of the K budget (hysteresis 10%, dwell 60 s) [INVENTED]. Capabilities
`ambient_density_control`, `local_entity_suppression`, `deterministic_seeded_population`: [UNKNOWN], mocked.

### D11 State, primitives, hooks (contracts §1, §2.4, §5.2-§5.5)
- Cells hold only Space-scoped dynamic state (entities, components, timers, records they author); a Cell crash rolls
  back ≤C of it. The framework holds **no owner value** (contracts F2): gamemodes keep money, items or progress in
  their own DB via P7/P8 on P3 keys, P4 leases and P6 receipts (contracts F6, non-normative), world-scoped if copied.
- **Hooks (§5.5):** `"handoff"` for internal and base-to-base crossings; `spaceChanging`/`spaceChanged` and
  `space-change=drop` only on real Space changes; `space.closing` on drain or close; Cell faults and VM restarts (A6)
  surface only as `entity.arrived{recovered}`.
- **Scopes:** `entity`, `space`, `region`, `world`, `local`. On the world-wide base Space `net.emitSpace` is refused and
  `space` writes are ≤1/s per resource, replicated only to subscribing executors (§2.4).

### D12 Capacity model (planning inputs; [ASSUMED] or [INVENTED] until benchmarks replace them)
**Kinematic records** (bit-packed, delta vs acked baseline; 21 bits per horizontal axis = 20.97 km at 1 cm): ped ≈12 B
(combat ≈16), vehicle ≈20 B, average 16 B; passengers cost 0. **Rich state:** change-driven component deltas on STATE;
the mock's `gta-class` schema (F2 proxy: ped ≈12, vehicle ≈14 components) makes benchmarks pay it.

| Per client, downstream | light | typical (dense) | heavy (dense, fast, rich) |
|---|---|---|---|
| Kinematic: T0 24 × 20 Hz + T1 40 × 10 + T2 64 × 4 = 1,136 records/s × 16 B | 18.2 KB/s | 18.2 | 18.2 |
| Rich state | 0.6 | 1.8 | 4.2 |
| Spawns (rate × compact size) | 4 × 128 B = 0.5 | 12 × 192 B = 2.3 | 30 × 256 B = 7.7 |
| Proxies + reliable (events, replicated state records, chat) | 1.8 | 3.0 | 3.5 |
| Framing (pps × 56 B) | 1.1 | 1.2 | 1.7 |
| **Total** (cap 32 KB/s, 24-64; up ≈25 pps, ≈2.7 KB/s; voice excluded) | **≈22 KB/s** | **≈26.5** | **≈35** |

**Layers per group:** fill target P = 0.8 (≈1,450 entities/km², full-detail radius ≈168 m). The core group (≈7 district
Regions, 60% of players) needs L_g = 1 / 3 / 8 / 15 at 2k / 10k / 25k / 50k if its open-air hot spots (5× core density)
belong to it, 1 / 1 / 2 / 3 if they are venues; ordinary core streets need 1 / 1 / 2 / 3 populated layers either way;
other groups stay single. ≈45 of the core's ≈105 Region-layers hold Cells at 50k; the 1.10 overhead factor is [ASSUMED].

| World totals | 10k | 25k | 50k |
|---|---|---|---|
| Egress at 32 KB/s (24-45); relay links add ≈4-5% | 2.56 Gbit/s | 6.4 Gbit/s | 12.8 Gbit/s, 5,760 GB/h |
| Ingress / client packets | 0.22 Gbit/s / 0.55 Mpps | 0.54 / 1.38 | 1.08 / 2.75 Mpps |
| Networked entities (1 NPC per player) / moving (60%) | 20k / 12k | 50k / 30k | 100k / 60k |
| Player-equivalents ((players + 0.33 × others) × 1.25 ghosts × 1.10) | 18.3k | 45.7k | 91.4k |
| Cell workers at 600 PE (400-1,000 by script cost) | 31 (19-46) | 77 (46-115) | 153 (92-229) |
| Bus cell → gateway (full fan-out, ×1.3 rich) | 0.24 Gbit/s | 1.5 | 6.0 (≈0.5 per gateway) |
| Handoffs/s (30% driving 20 m/s through ~600 m Cells; peds 1.5 m/s through ~300 m) | ≈135 | ≈340 | ≈675 |
| Space changes/s (edge crossing per driver per 10 min, interior per 5 min, Instance per 15 min, spawn per 24 min, system ≤1 per 10 min) | ≈73 | ≈183 | ≈365 |
| Placer decisions/s (+≈1.5 attachments per edge crossing; budget 1,000) | ≈80 | ≈200 | ≈405 |
| Node sessions = heartbeats/s (budget 1,000) | ≈50 | ≈110 | ≈200 |
| Checkpoints into the framework store (C = 5 s, ≤4 KB per player, C2) | 2,000 rec/s, 8 MB/s | 5,000, 20 MB/s | 10,000, 40 MB/s |

Checkpoints are ≤1 batched write per Cell per interval (≈25 / 60 / 120 per s at ≈4 Cells per worker [ASSUMED]) on
their own path ahead of KV (C2, P9); a 2,000-player cluster of one writes ≤400 records/s, ≤1.6 MB/s. ADR-0008 picks the
engine; N0/N1 measure it.

| Node class (D3) [ASSUMED until §D15] | S: 8 cores, 16 GB, 1 GbE | M: 16 cores, 64 GB, 10 GbE | L: 32 cores, 128 GB, 25 GbE |
|---|---|---|---|
| game relay (half kept for floods) | 1,200 clients | 12,000 | 30,000 |
| gateway (≈400 µs CPU per client-second, ≈150 KB RAM, + receipts) | 2,000 | 5,000 (target 10,000 at ≤50%) | 10,000 |
| cell workers per node (cores − 2; ≤1.2 GB each) | 6 | 14 | 30 |

| Reference topology (spares N + max(1, ⌈0.2N⌉)) | 10k | 25k | 50k |
|---|---|---|---|
| Game relays (M) + web relays | 2 + 1, web 2 | 3 + 1, web 2 | 5 + 1 (or 42 + 9 S), web 3, plus reserves |
| Gateways (M) | 2 + 1 | 5 + 1 | 10 + 2 |
| Cell-worker nodes | 3 + 1 M (or 2 + 1 L) | 6 + 2 M (or 3 + 1 L) | 11 + 3 M (or 6 + 2 L) |
| Core: `cm` voters, `ca`, `auth`, `store`, `mgmt`, `front` | 2-3 M, 1 or 3 voters | 3-4 M, 3 voters | 3 voters + 3-4 M (store replicas, ADR-0008) |
| Cluster of one (one M node) | 14 workers by default; the 2,000-player M3 gate needs ≈7 (3,660 PE / 600) and reports its count | — | — |

### D13 Failure modes (targets [INVENTED]; contracts §5.14; children per ADR-0001 I5)

| Failure | Detection | Recovery | Target |
|---|---|---|---|
| Cell panic (caught) | `catch_unwind` per tick | FAULTED → lease surrendered → sweep → rehydrate; tainted VMs restart (A6); quarantine per Q1-Q4 (attribution stack; unattributed faults quarantine nobody until ≤3-sender digests intersect; poison data frozen, not its victims) | ≤2 s one host, ≤6 s distributed |
| Uncatchable abort | supervisor or heartbeat loss | the child restarts; `cm` reads its untrusted ring and quarantines only sessions it hosted (Q5); scoped safe mode (Q6) | ≤30 s |
| Cell worker or node crash | heartbeats stop; silent stream for 3 ticks | fence after TTL; sweep with Offer copies; Resolve; checkpoint + hints | ≤6-8 s; ≤C transient; 0 lost |
| Gateway (edge) crash | client silence 3 s | `/resume` via `auth` to another gateway of the group; peds linger; spawn set resent (~8 KB) | ≤5 s p95 |
| Relay crash, flood, link loss | silence 1 s; link keep-alive | validated REBIND; attributed replacement; links redialled | ≤2 s; ≤5 s under Attack C |
| Split-brain lease | lease epochs | self-fence at 4 s; reassignment ≥6 s; A3 everywhere | never two writers |
| `cm` loss | acks stop | one voter: nodes self-fence at 4 s; the supervisor restarts `cm`; log replay; holders with intact fenced Cell state are re-granted at lease_epoch + 1 without rehydration (A4); in-flight transfers go through the sweep. ≥3 voters: election | ≈10-20 s one voter [ASSUMED]; <2 s with 3 |
| `store` loss | write errors | checkpoint, KV and lock writes stall and retry; Cells keep ticking; Offer copies stay until checkpoints are acknowledged (C3), ≤160 MB per minute world-wide at 50k | restart ≤5 s |
| `auth`, `front`, `ca`, `egress`, `mgmt` loss | supervisor | `/join`, `/resume`, SessionBind, HTTPS, enrollment or management pause; live sessions continue | ≤2 s |
| Supervisor loss | service manager | all children die (parent-death signal, job object); restart from the store | service-manager RTO |
| Gateway ↔ Cells partition | missing streams 5 s | `Drain` → `/resume` elsewhere | ≤7 s |
| Rolling update | — | ≥2 hosts and ≥3 voters: drain gateways, migrate Cells, `transfer_leader`, §5.6, bus N/N−1; a cluster of one restarts its tree | zero downtime only with ≥2 hosts |
| Reconnect storm | — | backoff 0-30 s with jitter; ≥5k issuances/s; ≥2k handshakes/s per gateway | 50k re-admitted ≤60 s |
| Hot group or Region-layer | p95 tick > 20 ms or P triggers | split (M4) → move Cells → open layer → §D5 ladder → send-rate degradation; never a queue | p99 < 15 ms in 30 s |

### D14 Start as one, grow on the same code paths (D2, contracts §3.2)

| Stage | What changes | What does not |
|---|---|---|
| 0 Cluster of one (`vn-server run`) | one host, own OS user (B10): minimal supervisor; core `cm` (one voter), `store`, `auth`, `ca`, `mgmt`; edge `edge` (relay + gateway), `front`, `egress`; script `sim-N` (`max(2, cores − 2)`), `svc-N`, `plugin-N`; UDS mTLS | messages, lease, transfer and placer machines, validation, interest, consensus, store |
| 1 Split by Region | enroll cell-worker nodes (B11); migrate whole Regions by `CellMigrate` | same, over the network |
| 2 Split by layer | a hot group's extra layers lease Cells elsewhere | same |
| 3 Split by Cell | a hot Region-layer's Cells spread out; split/merge from M4 | same |
| 4 Move roles | config: relays, gateways, service and plugin hosts, store replicas join live; commands: `vn cluster voters add`, planned failover of `auth` or `store` (`/join` pauses ≤10 s); no DB migration exists | same binary |

CI runs stage 0 with `bus.serialize = always`, ≥2 workers, 64 m Cells, forced splits, K = 8, the production child
layout, a mockworld with a multi-Region group and a second group (G7), and fault injection incl. 0.5C/0.9C kills and the
gap test.

### D15 Build order and simulation plan (contracts §6; with qa-engineer)
- **M1:** cluster of one, `vn-mock-client` + `vn-bot` on `vn-mockworld`; static Regions, groups (base Space only) and
  Cells; the full §D7 machine between ≥2 workers; one-voter openraft; checkpoints, RTJ. Exit: 0 duplicate and 0 lost
  under 0.5C/0.9C chaos; the gap test (≥3 transfers outside a gateway's subscription, correct routing on return, no
  security event); a link-less "+1" and a poisoned checkpoint batch capture nothing; a whole-world power cut loses no
  checkpointed entity; core-child kills within RTO. **M2:** scripting; I5 layout; P1-P9 conformance (P4 split holder,
  stale copy). **M3:** distributed; 2,000 bots per box (worker count reported); 10k on a small cluster; 0 duplicate and
  0 lost in 10^6 transfers under chaos; TLA+ (Byzantine holder, partial observers, loss); ADR-0002 Attacks C, E', F;
  copy-seam prototype at vehicle speed (RES-2). **M4:** layers, drain, attachments, deferred admission, predictive
  placement, split/merge, 3 voters; 2k and 5k crowds with no queue; L10 and L13 within budget; 50k bots gated at N6.
- **Benchmarks** (replace §D12; bare metal gates; VM, container, Windows labelled): N0 cluster of one, 200 bots, store
  latency; N1 2,000 bots per M node (walk, drive 20/40/70 m/s, fly 250 m/s, fights; 0 unspawned within 30 m; per-PE
  cost; checkpoint load); N2 multi-process, one host (transfer p99 < 3 ticks, 0 duplicate, 0 lost, honest hit rejects
  below 1% at RTT 150 ms, 20 ms jitter); N3 10k bots, 60% in the core, 2,000 fenced checks/s; N4 failover, rolling
  update, reconnect storm; N5 10k soak 4 h; N6 50k bots, layers, crowds.
- **Scenarios** (`tests/sim`): S1 uniform; S2 60% in core; S3 2,000 within 100 m; S4 5,000 crowd (no queue); S5 200
  vehicles at 70 m/s across borders and an edge; S6 50 aircraft at 250 m/s; S7 50v50 across a border and an edge; S8 kill
  a worker mid-fight with lease holders and KV writers (no double fenced op, no stale copy acting); S9 kill a gateway;
  S10 kill `cm` (1 and 3 voters; intact holders resume); S11 2%/5% loss + 30 ms jitter; S12 50k reconnect storm; S13 kill
  B between AuthorityChanged and Accept; S14 kill A after Offer; S15 cheat bot (movement, backtrack, wall shots, promote
  spam, out-of-policy records, stationary velocity forgery, inflated interp_delay, ack withholding); S16 0.5C/0.9C kills;
  S17 streams across borders (0 hooks, drops, voice cuts); S18 gap test at scale. Layers: L1-L9 from LP; **L10** blind
  strip, worst crosser class; **L11** lock escapes (Instance, teleport, interior exit, 20 min offline, Cell crash in
  linger, reconnect into DRAINING: 0); **L12** split holder (members forced into two Spaces: exactly one fenced op);
  **L13** a 5× open-air hot spot with 10% of a large group: open, fill by venues, seams and prediction, drain; reports
  both V7(c) shares; **L14** 25% sybils report K = 8: no layer opens.
- **Metrics:** tick p50/p99; gateway µs per client-second; bytes, pps, transfer p99; duplicate and lost (0); observer
  error p95 (< 0.5 m peds); honest hit rejects; unspawned within 30 m; moves while engaged (0); lock escapes (0); L10/L13
  figures; placer, heartbeat and fenced-check rates.

## Consequences
- **Positive:** Regions are the shards of one world while the dense core is one copy unit, so seams leave the
  streets; Cells and layer groups stay invisible; no queue anywhere; one binary and consensus path from a PC to 50k;
  recovery proven against duplication and loss, without false alarms for observers that miss transfers; leases fence
  to one Space without economy semantics.
- **Negative:** a large control plane (sessions, placer, attachments, sweep, forwarding, lock records, fenced checks);
  copy seams at vehicle speed lack precedent (F9, RES-2); hot-spot fill depends on authored seams and may miss budget
  (RES-1); thin layers wait for safe moments; owner-client physics allows plausible cheats and the damage-class D4 residual; local
  ambient breaks shared traffic; a one-voter `cm` restart freezes the world ≈10-20 s.
- **Follow-ups:** `spec/net.md` (bus bodies, transfer, lease, session and forwarding machines, TLA+); ADR-0004/0006
  placement API (`SpaceRef`, links, locks, leases, `LockedError`, scopes); LP rev 2 (venues, approach seams, `rp_city`,
  drain policies); threat model; ADR-0007; ADR-0008 (store, Raft storage, backup); voice ADR; mockworld and validator.
- **Revisit if:** a gateway handles <2,500 clients per 16 cores; a player-equivalent costs >8 µs of engine time; GTA VI
  K is far below 128; RP data contradicts the 60% city share; L10 or L13 miss budgets; the store cannot take C2.

## Revision history
Rev 1 and the rev 2/rev 3 changelogs are superseded; their outcomes are in the "Earlier findings: status" tables of the
r2 and r3 reviews and were removed here for length.

## Revision 4 — 2026-11-29
Against contracts rev 3 and D1-D11; ids from `reviews/2026-11-29-review-r3.md`. **D11 removed:** E1-E10 and old §D11's
value rules; escrow and value drops in drain and recovery; crew-held `SingletonLease` and its DB check; credit refunds;
built-in `ledger`, `items`, `world`, `chat`, `presence`; `persistence` on SQLite/Postgres, `vn db migrate`; police,
wanted and owned-vehicle wording; old S8 and L12. **Generalized:** singleton leases → P4 fenced leases with the placer;
presence edges → L0 inputs; wanted lock → gamemode locks; owned parked vehicles → flagged persistent entities; drop
claims → V5 reach; drain value rules → drain policies + `space.closing`; persistence → framework store. **Renamed:**
population owners → ambient owners; state bags → replicated state records. **Length:** 57,425 → 48,173 bytes (-16.1%), 521 → 487 lines.

The per-finding table (r3 ids) was removed in revision 4.1 for length; the r4 reviews' "Earlier findings: status"
tables record each outcome against this ADR.

## Revision 4.1 — 2026-11-29
Paragraph fixes from `reviews/2026-11-29-review-r4.md` (no new design round).

| Finding | Resolution |
|---|---|
| RED4-1 / SEC4-2 (major) unchecked +1; gap epoch inflation | §D7: Offers signed (`sig_A`, kept as the inbound link), +1 only with bounds, reachability and link, gaps answered by a cm-signed `AuthorityRecord` after a cm-driven chain walk or pair corroboration, `AuthorityQuery` only from `cm`, Resolve from verified epochs; §D3 signed decision stream and fetch budget; TLA+ Byzantine "+1" and bound property; RES-18 |
| RED4-4 / SEC4-4 whole-world crash; "highest epoch wins" | §D7 Recovery (d) by pair evidence and (e), Safety and proof obligation: checkpoint-carried Offer copies and tombstones, write-time validation and cold start per contracts C6 and ADR-0008 §D4, Byzantine checkpoint writer, M1 power cut with a poisoned batch (§D15) |
