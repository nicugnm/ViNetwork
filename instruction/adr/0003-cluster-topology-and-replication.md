# ADR-0003: Cluster topology, Regions, layer groups, Cells and replication for one world of up to 50,000 players

- Status: **Proposed** (revision 4.3) until the round-4 T4 sign-off on `spec/threat-model.md` v0 (contracts §5.19).
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see
  `reviews/2026-11-29-review-r4.md`. Revision 4.1 applies them (changelog at the end).
- **Revision 4.2 (2026-12-01):** chief-architect ruling on the TLA+ findings H6-1…H6-9 (`spec/tla/README.md`) and
  on three more found while ruling (H6-10…H6-12). It amends §D3, §D7, §D13 and §D15; changed rules carry ⟨H6-n⟩.
  The amendments are **accepted** (cross-cutting; with contracts revision 4.2, ADR-0002 §D9 and ADR-0008 §D4) and
  binding on implementation; the ruling, its evidence and its conditions are "Revision 4.2" at the end.
- **Revision 4.3 (2026-12-01):** chief-architect ruling on the second model round (N1-1…N1-5 of `spec/tla/README.md`)
  and on the arrival promotion found in the implementation. It amends §D7 and §D13; changed rules carry ⟨N1-n⟩.
  **Accepted** with contracts revision 4.3 and ADR-0008 §D4; the ruling is "Revision 4.3" at the end.
- **Revision 4.4 (2026-12-03):** chief-architect ruling on the wave-7 implementation deviations (A5's store gate and
  narrowed re-decision, sent Activates; G2's forced end of an unfinished drain). Amends §D3 and §D7 (⟨rev 4.4⟩).
  The store gate and the live-holder fence are **accepted**; the narrowed re-decision and the sent-Activate rule are
  **accepted provisionally** until the model run in `../handoff/wave8/CA-tla-watch-brief.md` passes. "Revision 4.4"
  at the end.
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
- **Cell lease** `{CellId, AuthSpaceId, interior, bounds, holder NodeId, lease_epoch, continuity_epoch}`: `GRANTED →
  ACTIVE → REVOKING → RELEASED` or `ACTIVE → EXPIRED → FENCED`. **Planned migration:** freeze at tick n (≤2 ticks),
  ship snapshot and queued input; the new holder starts at lease_epoch + 1; the map update makes gateways resubscribe.
  ⟨rev 4.4⟩ **A fence of a live holder** (a drain unfinished after 2 × `migration_timeout`, a result unacknowledged
  after 4 × `report_wait`, a reporter silent after 2 × `report_wait`, a deny-list) ends the lease in the log as a
  fence, never as a planned release: the next grant raises `continuity_epoch`, the store's sweep read pins and
  gates the lease first (`CheckpointLatest{fenced}`, which also refuses later writes under that lease), the holder
  gets `CellLeaseRevoke{Fenced}` and `CellFenced`, and drops a hosted Cell as soon as its map mirror shows that
  lease ended (a third, independent path), and the Cell is swept (§D7) and re-granted only after its sweep decided
  and no earlier than 6 s after the end was committed (the reassignment delay, counted from the commit).
  **`continuity_epoch`** ⟨rev 4.2, H6-11, H6-12⟩ is the lease epoch since which the Cell's state is continuous: set
  by the first grant and by every grant that follows a fence; a planned migration and an intact resume (A4) keep it.
  A signature made under a lease epoch below it is **dead** (§D7 Recovery), and a link that names the Cell as target
  serves only the lease it names or a later one of the same continuity.
- **Node sessions:** a 1 s heartbeat renews all of a node's leases; TTL 5 s; self-fence after 4 s unacknowledged;
  reassignment ≥6 s after the last ack. Clocks (B8): per ADR-0012 (Accepted 2026-12-03): one cluster timeline owned by the cm, drift ≤1,000 ppm on raw monotonic progress, offset bound ≤5 ms for new leases (warn at 5 ms).
- **Budgets at 50k:** ≈200 node sessions (153 cell-worker children + ≈45 others [ASSUMED]) and heartbeats/s (budget
  1,000); ≤1,000 log appends/s; ≤1,000 placer decisions/s (≈405 expected); ≤2,000 fenced checks/s and ≤2,000
  authority fetches/s [INVENTED; N3].
- **Replicated partition map** (versioned deltas): Cell leases, the **layer table** `{LayerGroupId → [(layer i,
  SpaceId, OPEN | DRAINING, [(RegionId, AuthSpaceId)])]}`, interior-copy and Instance tables, and a **signed decision
  stream** (decision records and Resolves) that receivers check A3 links against. ⟨rev 4.2, H6-3⟩ A decision record
  is `{id, kind, entity, k, source (cell, lease_epoch), target cell}`: it authorizes exactly one transfer, the one
  whose Offer header carries its id and matches every bound field. The holder asks for it (it knows k); for a
  placer-initiated move the placer sends the holder its intent and the holder asks. A decision whose k has passed
  is void. Entity location comes from `AuthorityChanged` plus cm-answered fetches over the forwarding chain (§D7); no
  entity directory.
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

### D7 Authority, ownership, epochs and the transfer machine (A1-A6, C1-C6)
Amended by revision 4.2 (2026-12-01; changed rules carry ⟨H6-n⟩) and revision 4.3 (2026-12-01; ⟨N1-n⟩); both
rulings are at the end of this ADR.
Terms: a **Commit** is the source's second signature over its Offer, made when it gives the entity up; a **committed
link** is (Offer header, signer, Commit signature); an entity's **proof** is what established its epoch in its Cell
(a fresh id, a committed link or a Resolve); **ARRIVING** is the target's provisional state between accepting an
Offer and holding its Commit.
- **Epochs (A3):** `lease_epoch` fences Cells; `continuity_epoch` (§D3) dates a Cell's state. `authority_epoch` (u32)
  obeys **pair continuity**: the Offer carries k, the accepting Cell issues exactly k + 1, the source accepts only an
  answer to its own attempt at k + 1 ⟨H6-1⟩, and authority moves when the source signs the Commit ⟨H6-2⟩; the epoch
  jumps only by a signed `Resolve` carried in the winner's next `AuthorityChanged{entity, epoch, holder, previous,
  link}`. `ownership_epoch` (u16) changes only on OwnershipGrant/Revoke. Third parties accept +1 only with dilated
  bounds, reachability and a **committed link** that is not dead, and fetch everything else from the cell manager
  (receiver table and gap rule ADR-0002 §D9); "highest epoch wins" is never a rule.
```
 per (entity, cell): ABSENT | GHOST | ARRIVING | ACTIVE | OFFERING | RECOVERING
 A (ACTIVE @k, proof held) on crossing past H | cm decision bound to (e, k, A, B) | interior or Instance transition:
   ACTIVE→OFFERING, RTJ_out
 ── Offer{e, k, source (A, lease), target (B, lease), decision_id, attempt n, sig_A; unit, state@n, owner,
          ownership_epoch, owner_seq, components, timers, links, attach, A's proof for k, lineage} ──► B
 ── later owner updates for e on the same ordered link ──►
      B: frame addressed to its lease; pair check; A's proof valid and not dead; bounds or decision; deferred admission
         not admissible → Defer | Refused{e, k, n}, final for attempt n: A returns to ACTIVE @k
         admissible → ARRIVING @k+1, RTJ_in: applies forwarded owner updates and is checkpointed;
                      no AuthorityChanged, no publishing, no script or timer for e, no onward Offer
 ◄── Accept{e, k+1, n}, repeated every 8 ticks until the Commit ──
 A, only while OFFERING attempt n: signs Commit = sig_A(commit domain ‖ Offer digest); OFFERING→GHOST | ABSENT;
    the forwarding entry and the Offer copy keep the Commit; stragglers ≤1 s
 ── Commit{e, k, n, sig} ──► B: ARRIVING→ACTIVE @k+1, proof = the committed link
      AuthorityChanged{e, k+1, B, previous A, link = committed link} in B's next delta → gateways route to B
 Offer copy kept until B's checkpoint holds the committed e AND ≥ RTJ retention
```
- **Transfer rules ⟨H6-1, H6-2, H6-6, H6-12⟩.**
  - *Attempt.* `attempt` is a u32 counter per (source cell, lease_epoch), +1 for every Offer that Cell signs, inside
    the signed digest; a retry is a new attempt. Accept, Have, Refused, Defer, Query, Commit and Cancelled name
    (e, k, n). A receiver acts only on its own outstanding or recorded attempt and silently drops anything else (a
    stale answer is honest traffic: a counter, never a security event). A target never accepts an attempt it refused,
    nor one that is not above the highest attempt it has seen from that source lease.
  - *Lease addressing.* Every Cell-to-Cell frame names the receiver's (cell, lease_epoch) (ADR-0002 §D9) and any
    other lease drops it, so a replacement never answers for its predecessor. The Offer digest names the target's
    lease_epoch too: a link serves only the lease it names or a later one of the same continuity (§D3). A source
    whose target lease was superseded stays OFFERING until that lease's sweep result; it never cancels on its own.
    ⟨rev 4.3⟩ A receiver whose verified record names a holder's lease follows that Cell to a later lease of the
    same continuity as soon as its partition map shows it, without a gap: a planned migration or an intact resume
    changes no holder, so neither the next link nor the next Offer of that Cell is refused for its new lease.
  - *Commit point.* The source is the single decision point of its Offer. It returns to ACTIVE only on Refused or
    Defer for its outstanding attempt or on a sweep result; it signs a Commit only while OFFERING that attempt, so
    at most one per (e, k, lease) and always for its highest attempt there. ARRIVING is provisional: without the
    Commit the target is no holder of record (the earlier "no second transfer before the first commits", F12). It
    discards e on `Cancelled{e, k, n}` — sent by a source that holds e again, when a repeated Accept or a sweep
    result finds attempt n no longer outstanding — or on a sweep Drop, and it acknowledges its arrival checkpoint to
    the source (C3) only once it holds the Commit, so the source can re-send the Commit for as long as it is needed.
  - *No promotion* ⟨rev 4.3⟩. An arrival becomes ACTIVE only by the Commit or by a sweep's Activate under a
    Resolve, and ends only by `Cancelled`, the relay's Discard or a sweep's Discard. The fencing of its source
    changes nothing by itself: the entity stays provisional, is reported (C4) and waits for that sweep. A Cell that discards an arrival forgets its
    incoming RTJ entry, and no Cell starts an Offer for an entity whose proof is dead or lacks its Commit.
- **Timeouts:** 500 ms without an answer → `Query{e, k, n}`, repeated every 500 ms; `Have(k+1, n)` counts as Accept;
  `Refused(n)` returns A to ACTIVE @k only if it arrives within 8 s [INVENTED] of the Offer (below the 12 s RTJ
  retention, so a target that accepted and has since forgotten the entry cannot be believed); no answer in 1 s → A
  escalates to the cell manager (A4) and stays OFFERING (updates buffered ≤2 s; observers extrapolate ≤250 ms, then
  hold). A target still without the Commit 1 s after its Accept escalates as well. Between two live Cells the cell
  manager only **relays**: it asks the other side and hands over what that side signed or states (Commit, Have,
  Refused, Cancelled); it never decides a live pair from reports ⟨H6-10⟩. ⟨rev 4.3, N1-4⟩ The 8 s limit applies
  to the target's own `Refused` and `Defer` frames only; what the cell manager relays is believed at any time,
  otherwise a source whose Offer was lost on a link that stays bad past 8 s would be OFFERING for ever (safe: a
  target keeps an arrival until its Commit, `Cancelled` or a sweep result, and a late arrival is cancelled).
  ⟨H6-1 timing⟩ `offer_retry_after`
  (8 ticks) and the Query timeout (15 ticks) stay independent tunables: no ordering between them is required, and
  none may be relied on.
- **Forwarding chain and cm fetch (A3) ⟨H6-4, H6-5⟩:** beyond the RTJ each Cell keeps `entity → (k+1, target Cell,
  committed link)` for 60 s [INVENTED] (≈130 B each). Only the cell manager sends `AuthorityQuery{e}` (B11), so
  Byzantine Cells cannot scan. A receiver sends `AuthorityFetch{e, anchor, claim}`; `claim` is the (holder, epoch,
  link) of the announcement that caused the gap, if there was one. The cm walks from the receiver's last verified
  holder, or from the winner of its own latest Resolve for e when that is newer or the receiver has no anchor
  ⟨rev 4.3⟩ — the Resolve comes from its index or, on a miss, from the logged decision stream or from the claim
  (checked against its own key): the index is a cache, and losing an entry must not change what is certified —
  ≤8 hops, over the answers
  `Moved{committed link}`, `Offering{k, signed Offer, proof}`, `Holder{k, proof}` and `Unknown`:
  - *No bare answer.* A `Holder` or `Offering` answer counts only with the proof of the epoch it states: the proof
    names the answering lease (or an earlier one of the same continuity), verifies against the lease history and the
    cm key, and is not dead. A Commit the holder has not received yet may come from its predecessor's `Moved`.
  - *Refutation.* A `Holder{k}` answer of Cell x is refuted by a Commit that x's lease signed for e at an epoch ≥ k
    and by a Resolve for e above k naming another winner — whether that evidence comes from the claim (its link and
    lineage), from another answer or from the cm's own records. The walk then continues along the refuting link. A
    bare Offer refutes nothing.
  - The cm answers with a signed `AuthorityRecord{e, epoch, holder, holder lease_epoch, decision id}` only for a
    proven, unrefuted holder whose dilated bounds pass; a broken chain is corroborated from the claimant's proof or
    from the live Cells' `Holder` answers under the same rules. Otherwise the receiver keeps e unknown and retries;
    conflicting proofs go to A4 (Equivocation below).
  Over the fetch budget receivers keep e unknown and retry with backoff; gateways buffer an unknown entity's owner
  updates ≤2 s.
- **Recovery (C1-C4, A4) ⟨H6-7, H6-9, H6-10, H6-11, H6-12⟩:** C = 5 s; each Cell keeps a recent-transfer journal
  (RTJ) for **12 s**, outgoing entries with Offer copies (and their Commit once signed). On fencing Cell X the cell
  manager reads X's last committed batch of the fenced lease and broadcasts `CellFenced{X, lease_epoch, named}`.
  - *Fencing kills the lease's signatures.* From `CellFenced` on, a link signed under the fenced lease is **dead**
    (§D3 `continuity_epoch`): it proves nothing at a target's admission, on the +1 path or in a walk. Only this
    sweep carries those entities forward, with a Resolve.
  - *Reports (C4).* Within 500 ms every worker returns its RTJ entries naming X and every entity it holds
    (ARRIVING, ACTIVE or OFFERING) that X's batch names or whose proof or lineage names the fenced lease. The cm
    decides only when every live worker has reported; a worker that stays silent is fenced into the same sweep.
  - *Evidence.* Every link of a report is verified like a batch record (C6): signatures against the lease history,
    Resolves against the cm key, an Offer copy's own proof; never a bare report. A holder at k + 1 supersedes its
    source's record, copy or state at k only with the **Commit**, from either side. An uncommitted arrival counts
    only if one end of the pair is fenced **and** the source's own evidence shows exactly that attempt outstanding:
    the fenced source's batch carries that Offer copy, or — the arrival being in the fenced Cell's batch — the live
    source reports OFFERING it. Otherwise the source's own record or ACTIVE state at k wins (RES-19). ⟨rev 4.3⟩
    The absence of evidence never counts for an arrival (a fenced source that left nothing proves nothing: it may
    have committed the entity elsewhere), and a "passed on" report counts only with the Commit of the link it shows.
  - *Live pairs are not swept.* A transfer in flight between two live Cells is settled by its source (Commit,
    Refused, Cancelled), never from reports that go stale while frames still travel: an uncommitted arrival from a
    live source is neither evidence nor told to drop.
  - *One winner per entity:* (a) e left X for live Y that holds it → Y; (b) e came to X from live Y → X' restores e
    from X's batch if it holds e at ≥ that epoch, else from Y's Offer copy; (c) Y escalated an Offer to X with no
    Accept → Y; (d) several parties fenced → pair evidence over their committed batches and Offer copies (contracts
    C6); (e) whole-world crash or restore → the same rules over batches, which carry Offer copies and tombstones and
    were bounds- and link-checked at write time (contracts C3, C6; ADR-0008 §D4). Pair evidence runs along proofs
    and lineages (≤16 committed links, each dropped 24 s [INVENTED] after it was made); several unsuperseded
    candidates are a contest (by kind, then lowest CellId; operator alert). ⟨rev 4.3⟩ Within one kind class a
    holder with a complete proof comes before an ARRIVING one, and evidence at or above the cm's latest Resolve
    for the entity before older evidence; a contest lost only by batches kept from an earlier sweep is no alert.
  - *Result.* The winner gets `Resolve{e, epoch = max verified + 2, winner, winner lease_epoch, decision id}`
    unless it is an uncontested live holder whose proof is still alive: every holder whose proof names the fenced
    lease and every arrival that never got its Commit is re-certified by a Resolve. Sweep actions are
    compare-and-set: a Cell applies Activate or Drop only if e is still as it reported, otherwise it answers with a
    fresh report and the cm decides that entity again; a winner activates only after every live loser dropped e or
    was fenced. An action that cancels an outstanding Offer makes the source send `Cancelled`. Replacements keep
    entities RECOVERING (no writes, no publishing, no answer to Offer or Query) until their result, and the store
    accepts no batch of a lease before the cm delivered that result (ADR-0008 §D4). A FAULTED Cell surrenders its
    lease at once. Same in-process. ⟨rev 4.3, N1-5⟩ A result is re-sent every `report_wait` until its Cell
    acknowledges it (a repeated result is acknowledged again and applied once); a Cell that has not acknowledged
    after 4 × `report_wait` is fenced into the sweep like a silent reporter (`repl.sweep_stalled`, warning). A
    Cell whose answers make the cm decide one entity again more than 3 times [INVENTED] in one sweep raises the
    same warning and, from M3 on (workers no longer trusted), is fenced into the sweep as well.
  - *Settled before closed* ⟨rev 4.3, N1-2, N1-3⟩. A decision is **settled** for an entity only when the store
    shows the entity in a committed batch of a current lease at or above the decided epoch — the Resolve's epoch,
    else the kept holder's epoch, else (no holder: the entity is in transit) the highest verified epoch — as a
    record with a complete proof (committed link or Resolve; never an ARRIVING record), as that Cell's own Offer
    copy, or as a tombstone. Until then the decision stays open: the store keeps every fenced-lease batch it read
    that names the entity (`SweepClosed{cell, lease_epoch}` only when no open decision needs that batch), and the
    next sweep that fences a Cell the decision watches (the Cell it left holding the entity; with no holder, the
    live Cells whose evidence superseded the batches and both ends of every pending pair) — any sweep when it
    watches none, a cold start included — decides the entity again with those batches as evidence of fenced Cells
    ⟨rev 4.4, provisional until the model run: was "whatever it fences"⟩. A sweep that fences only unwatched Cells
    decides from its own evidence and merges the kept batches into the entry it writes. An Activate not yet sent
    is withdrawn; an entity whose Activate was already sent to a Cell the new sweep does not fence stays with its
    earlier run (not decided again; the new sweep's batches join its kept set) ⟨rev 4.4: "not yet acknowledged is
    void" is not realizable⟩. The cm logs which fenced leases are not closed and sweeps them
    again after a restart. So a winner, or a chain of holders, that dies before any batch of it holds the entity
    costs a rollback to the newest committed batch that does (RES-19), never the entity.
- **Equivocation ⟨H6-8⟩.** An honest source signs at most one Commit per (e, k, lease), always for its highest
  attempt there, and never reuses an attempt number. A **proof of equivocation** is any of: **P1** two Commits for
  one (e, k, source lease) with different Offer digests; **P2** a Commit for attempt n plus a signed Offer of the
  same (e, k, source lease) with a higher attempt; **P3** two signed Offers or Commits with one (source lease,
  attempt) and different digests. Two bare Offers for one (e, k) are **not** a proof: an honest retry after Refused
  produces exactly that. The cm checks P1-P3 wherever links meet: a fetch's claim against the walk's answers, C4
  reports and batches against each other (cold start included), escalations. On a verified proof it logs
  `repl.equivocation` (critical, both artefacts), deny-lists the signer's certificate (B11), fences every Cell that
  node holds and sweeps them, taking that node's evidence only from its committed batches; the entity goes to the
  honest claimant that holds a Commit (else by contest) under a Resolve. Receivers never fence anyone: to them a
  conflicting claim is a gap, and the fetch carries the claim. What stays unprovable — a source that lets two
  targets accept and commits to one or to none — leaves at most one announced holder: the others are ARRIVING,
  invisible to third parties, and are discarded by Cancelled or by the relay within the 1 s escalation
  (`repl.transfer_conflict`, warning; RES-20).
- **Safety (C5), restated ⟨H6-8⟩:** **at most one honest Cell is ACTIVE for an entity unless its holder equivocated,
  in which case a proof P1-P3 exists, the signer is fenced and the entity is swept; and no entity is lost:** every
  entity in a committed checkpoint batch (record or Offer copy) or retained Offer copy exists in exactly one Cell
  after recovery, whole-world crashes included. An entity created < C before a crash and never transferred may be
  lost (RES-16, ≤5 s); a handoff whose source dies within the Commit round trip, with a last batch older than the
  Offer, rolls back to that batch, and ⟨rev 4.3⟩ an entity whose holders die one after another before any of
  them checkpointed it rolls back to the newest committed batch that holds it (RES-19). Recovery takes gameplay fields only from checkpoints or Offer copies;
  gateway mirrors give validated kinematic hints (≤ v_max × elapsed × 1.1 + 1 m). Before scripts run on
  `entity.arrived{recovered}`, entity leases are re-checked (P4) and stale copies despawn. Owner data outside the
  framework is never touched.
- **Proof obligation (before M3):** TLA+ of transfer, sweep, Resolve, the +1 checks, the gap rule and the cm fetch with
  both safety properties, a **Byzantine lease holder** (incl. "+1 with correct previous" and epoch inflation),
  **partial observers**, **message loss** (at-most-once links, RESYNC) and a **whole-world crash with a Byzantine
  checkpoint writer**, plus liveness (an honest observer converges once the cm answers its fetch) and the bound (a
  Byzantine holder affects honest receivers only for entities it held or, colluding, inside its dilated bounds, RES-18);
  `loom` on the code. Chaos: kill X at 0.5C and 0.9C after an arrival, B between AuthorityChanged and Accept, A after
  Offer, both, X during a sweep; ≥3 transfers outside a gateway's subscription and a whole-world power cut with a
  poisoned batch (M1). ⟨rev 4.2⟩ **Status:** `spec/tla/Authority.tla` exists and fails on the design as it stood
  (H6-1…H6-9); rev 4.2 adopts its amendments with changes; a scratch copy of the model with them passes the
  delivered configurations and, within the bounds stated in "Revision 4.2", the new probes. Still owed before M3: the rev 4.2 switches merged into `spec/tla` with all adopted
  rules on by default; the Byzantine node also as a **replacement** and as a **reporter among ≥3 Cells**; expiring
  RTJ entries; released Commits with the P1-P3 detection; Cancelled, the relay and compare-and-set results;
  cm restart with resume; a crash during a sweep; liveness under fairness. Chaos adds: an answer link congested
  past the retry interval, a lost Commit, a source killed between Accept and Commit, a false and an omitted C4
  report, a Byzantine replacement, a worker silent to `CellFenced`. Regression tests replay every counterexample
  trace (`handoff/wave4/authority-amendments.md`). ⟨rev 4.3⟩ **Status:** the switches are merged and on by default
  in `spec/tla` (wave 5: 64 configurations, two unfinished for disk, the probes bounded by behaviour length); that
  round found N1-1…N1-3, ruled in "Revision 4.3" and checked in a scratch module. Still owed before M3: that module
  merged; liveness under fairness (the relay, sweep results); a cm restart during a sweep; despawn and tombstones;
  complete runs of s1, c6, k5 and k6; colluding holders (RES-18). Chaos adds: a kill of a sweep's winner before
  its next checkpoint, the k4 chain, a source killed right after two targets accepted.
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
| A sweep's winner, or a chain of holders, dies before any batch of it holds the entity ⟨rev 4.3⟩ | the decision is not settled (§D7): the fenced-lease batches it read are still kept | the next sweep decides the entity again with the kept batches; rollback to the newest committed batch that holds it (RES-19) | 0 lost; ≤2C + sweep time of state, and only if the second crash comes before the next checkpoint [computed] |
| Gateway (edge) crash | client silence 3 s | `/resume` via `auth` to another gateway of the group; peds linger; spawn set resent (~8 KB) | ≤5 s p95 |
| Relay crash, flood, link loss | silence 1 s; link keep-alive | validated REBIND; attributed replacement; links redialled | ≤2 s; ≤5 s under Attack C |
| Split-brain lease | lease epochs | self-fence at 4 s; reassignment ≥6 s; A3 everywhere | never two writers |
| Equivocating holder ⟨rev 4.2⟩ | a proof P1-P3 reaches the `cm` (fetch claim, walk, C4 report, batch, escalation) | `repl.equivocation`; the node's certificate is deny-listed, its Cells fenced and swept from committed batches; the entity goes to one honest claimant by Resolve (§D7) | ≤ one sweep after the proof; no proof: only ARRIVING copies, discarded ≤1 s + relay |
| `cm` loss | acks stop | one voter: nodes self-fence at 4 s; the supervisor restarts `cm`; log replay; holders with intact fenced Cell state are re-granted at lease_epoch + 1 without rehydration (A4); in-flight transfers go through the sweep. ≥3 voters: election; the timeline continues via hand-back (one host) or follower estimate (≥3 voters), else skips ≤60 s (ADR-0012) | ≈10-20 s one voter [ASSUMED]; <2 s with 3 |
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
  checkpointed entity; core-child kills within RTO; ⟨rev 4.2⟩ the trace-replay regression tests for H6-1…H6-12
  green (decision binding H6-3 with M2). **M2:** scripting; I5 layout; P1-P9 conformance (P4 split holder,
  stale copy). **M3:** distributed; 2,000 bots per box (worker count reported); 10k on a small cluster; 0 duplicate and
  0 lost in 10^6 transfers under chaos; TLA+ (Byzantine holder, partial observers, loss); ADR-0002 Attacks C, E', F;
  copy-seam prototype at vehicle speed (RES-2). **M4:** layers, drain, attachments, deferred admission, predictive
  placement, split/merge, 3 voters; 2k and 5k crowds with no queue; L10 and L13 within budget; 50k bots gated at N6.
- **Benchmarks** (replace §D12; bare metal gates; VM, container, Windows labelled): N0 cluster of one, 200 bots, store
  latency; N1 2,000 bots per M node (walk, drive 20/40/70 m/s, fly 250 m/s, fights; 0 unspawned within 30 m; per-PE
  cost; checkpoint load); N2 multi-process, one host (transfer p99 < 3 ticks from Offer to the source's Commit and
  < 5 ticks [INVENTED] from Offer to the published AuthorityChanged ⟨rev 4.2: the Commit adds one bus round trip⟩,
  0 duplicate, 0 lost, honest hit rejects below 1% at RTT 150 ms, 20 ms jitter); N3 10k bots, 60% in the core, 2,000 fenced checks/s; N4 failover, rolling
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

## Revision 4.2 — 2026-12-01 (ruling on the TLA+ findings)
Chief-architect ruling (T4) on H6-1…H6-9 of `spec/tla/README.md` / `handoff/wave4/H6-tla.md`. **Accepted**, with
the conditions at the end. Implementation brief: `handoff/wave4/authority-amendments.md`. Edited here: §D3 (lease
`continuity_epoch`, decision records), §D7 (whole section), §D13 (equivocation row), §D15 (M1 exit, N2). With it:
contracts revision 4.2 (§2.6, §3.3, §3.4, §3.5, §8, §9), ADR-0002 §D9, ADR-0008 §D4.

**What was checked independently.** The model was read against contracts §3.4/§3.5 and the reference code; the
eleven design counterexamples and t2 were re-run in a scratch copy and reproduce. Each switch models what the
README says. The invariants say what C5, A3 and C6 mean, with three limits that matter: `NoDuplicateAuthority`
counts ACTIVE Cells only; `NoLostEntity` holds only in quiescent states; `NoByzantineWin` tolerates a take-back the
decider cannot see. Six gaps separate the model from the claim "every finding has a passing amendment": the
Byzantine node is never a replacement (`ByzLease` is 1 in all 31 configurations); the only passing configuration
with a Byzantine live reporter (s1) has two Cells, where H6-9 cannot occur; incoming RTJ entries never expire;
`Refuted` accepts a bare Offer; every Byzantine Offer counts as committed, so equivocation proofs cannot be told
apart; the sweep always waits for every live report, the code does not. Three of them hid real counterexamples:

| New | Run (every delivered amendment on) | Counterexample |
|---|---|---|
| H6-10 | s4 with `FixSweepEvidence = TRUE`: `NoByzantineWin`, 9 states | A reports OFFERING to live Z; Z's Refused returns A to ACTIVE; Z then reports "ACTIVE at k+1" on that Offer, A's stale report validates it, and A is told to drop |
| H6-11 | the same with that race closed: `NoDuplicateUnlessEquivocation`, 13 states | A hands e to Z and dies with a batch older than the handoff; Z omits e from its report; the sweep restores A's replacement by Resolve; Z hands its copy to honest B |
| H6-12 | 3 Cells + gateway, `ByzLease = 2`: `NoCaptureOfUnheldEntity`, 7 states; then `NoLostEntity`, 13 states | a Byzantine replacement (a) announces with its honest predecessor's inbound link, (b) overwrites the predecessor's last batch before the sweep reads it |

**Ruling.**

| Id | Ruling | Why, and what differs from the proposal |
|---|---|---|
| H6-1 | accept with changes | The attempt id is the fix. It is a **monotonic u32 counter per source lease**, not a nonce: deterministic for tests, it lets a target refuse replays with one watermark, and it makes P2/P3 provable. Added: a refusal is final, and, as defence in depth, a Refused is honoured only within 8 s of the Offer (RTJ_in expires at 12 s; the model never expires it; with the Commit rule a target keeps its arrival anyway). **Timing:** retry (8 ticks) < Query (15 ticks) is no defect once answers name attempts, and reversing the order would only narrow the race, not close it (with retry > Query t1 still happens when the second answer is delayed by more than the difference). No order is required and none may be relied on |
| H6-2 | accept with changes | Commit adopted. Authority moves at the source's Commit; the target is ARRIVING (provisional, no side effects) until it holds it. The third-party link is header + Commit signature: no extra bytes and no extra verification against the bare-Offer link. Added for liveness, which the model does not check: repeated Accept, re-sent Commit, Cancelled, escalation by the target |
| H6-3 | accept with changes | Binding (entity, k, source lease, target cell); the link is the committed Offer carrying the id, so the bare decision link leaves A3 and C6. Added: the holder requests the decision, because only it knows k |
| H6-4 | accept with changes | Proofs in `Holder`/`Offering` answers. Added: the proof names the answering lease or the same continuity and is not dead; the cm starts from its own latest Resolve and never certifies below it |
| H6-5 | accept with changes | The fetch carries the whole claim (holder, epoch, link) — the "claimant" this ADR already promised. Changed: only a Commit or a Resolve refutes (a bare Offer would let a lying claimant block an honest holder's certificate), and the walk continues along the refuting link instead of failing |
| H6-6 | accept with changes | Receiver token in a fixed 57-byte header for every Cell-to-Cell frame. Added (H6-12a): the Offer digest names the target lease, so the link itself is lease-bound, not only the frame |
| H6-7 | accept | As modelled. Where no batch holds the Commit the source's side wins: safe, a bounded rollback (RES-19) |
| H6-8 | accept with changes | C5 restated. **Two Offers for one (e, k) are not a proof** — an honest retry produces them, and fencing on them would let a Byzantine target fence its neighbours; the proofs are P1-P3. Detection is the cm's (claims, walk, reports, batches, escalations); observers report, they never fence. The unprovable rest cannot produce two announced holders |
| H6-9 | accept with changes | Reports verified like batches. Changed for H6-10/H6-11: an uncommitted arrival counts only with one end fenced; live pairs are relayed, not swept; fencing kills the lease's signatures and the sweep re-certifies by Resolve; C4 scope widened; decisions wait for every live report; compare-and-set actions with losers first (`FixSweepCAS` adopted) |
| Lineage | code reading stays | whole lineage, ≤16 committed links, each dropped after 24 s; both readings are safe in the honest models, the lineage avoids contests |

**Rejected.** A random nonce (no order, no replay watermark). The source announcing instead of a Commit (a second
mechanism; the cm and the store need a transferable proof anyway). A signed Refused as take-back proof (unbounded
state per epoch). A durable Commit log in the store before every handoff (handoffs would stall with the store).
Fencing on two Offers (above). A second broadcast round for sweep results (the dead-lease rule needs none).

**Wire and cost.** Offer header +8 B (target lease, attempt) and one proof (≈110 B); new Commit and Cancelled
frames; answers +4 B; frame header 49 → 57 B; fetch +≈130 B claim; walk answers ≤512 B; batches +1-64 B per
recently arrived entity and less lineage than the code keeps today. At 50k: ≈1,040 transfers/s × ≈300 B and
≈220k frames/s × 8 B ≈ 2.1 MB/s on a ≈6 Gbit/s bus; one more signature and verification per transfer; third
parties unchanged; observers switch ≈2 ticks later, inside the 250 ms extrapolation allowance [computed from §D12].

**Protocol version.** No world is deployed, so this is a clean break with no migration: the changed bus types go
to schema version 2 without a version-1 reader (a stated exception to B1's N−1 rule until the first release), the
Offer digest domain to v2, the checkpoint batch schema to 2; dev stores are re-created. VNP `protocol_id` is
unchanged. `spec/net.md` does not exist yet; this entry is the change note until network-architect writes it.

**Model status** (scratch copy; patch in `handoff/wave4/authority-amendments-tla.patch`; `spec/tla` untouched). The
three new switches `BindTargetLease`, `FixDeadLease`, `FixSweepPending` leave the distinct-state counts and depths
of the delivered runs unchanged when off (c2, t2, w1, w2, b8). With every switch on: s1, c4, w2, b8, w1, honest_transfer, c2, t2 and o1 pass completely. The H6-10/11
probe (s4's three Cells and Byzantine reporter) **passes completely** at `MaxAttempt = 1` (253,081,878 states,
19,536,459 distinct, depth 30, 404 s) and shows no violation at `MaxAttempt = 2` in 42.6 M distinct states to
depth 18, where the run hit its time limit. The H6-12 probe (Byzantine replacement) **passes completely** without
the fetch path (220,312,528 states, 7,448,924 distinct, depth 31, 226 s) and shows no violation with it in 23.6 M
distinct states to depth 20, at its time limit; its two counterexamples were 7 and 13 states long. A time-limited
run is not a pass. Not model-checked at all: Cancelled, the relay, repeated Accept, nacks, the 8 s
window, the P1-P3 detection and `continuity_epoch` across a resume.

**Conditions.** (1) Code may start now on the wire, the transfer machine, the view and the walk; the recovery part
counts as done only when network-architect has merged the switches and both probes pass complete runs. (2) The
gaps listed in the brief §6 close before the M3 gate. (3) security-engineer updates T-31/T-44. (4) No [ASSUMED]
game fact is involved; every number above is [INVENTED] or [computed].

## Revision 4.3 — 2026-12-01 (ruling on the second model round and on the arrival promotion)
Chief-architect ruling (T4) on N1-1…N1-5 of `spec/tla/README.md` / `handoff/wave5/N1-tla2.md` (the merged model,
network-architect, wave 5) and on the promotion of an arrival when its source is fenced, found in the
implementation (`handoff/wave5/A2-authority.md`, `spec/net.md` N-A10). **Accepted.** Implementation brief:
`handoff/wave4/authority-amendments.md` §9. Edited here: §D7 (Transfer rules, Timeouts, fetch start, Recovery,
Safety, proof obligation), §D13 (one row). With it: contracts revision 4.3 (A3, A4, C3, C5, C6, W11, RES-19),
ADR-0008 §D4.

**What was checked independently.** The merged model was read against §D7 as ruled. `Checkpoint` refuses exactly
the batch that C6's "a new proof is not dead" refuses. `Fence` and `SweepClosed` encode the README's ReopenSweep
rule, but test the closing condition only at the next fence. `SourceSilent` (ArrivalFallback) looks at inbound
links only, not at lineages. Every live honest holder reports in every sweep: C4's scope and the 24 s lineage age
are not modelled, which hides the case that decides N1-3's alternative. h1, k1 and k4 were re-run and reproduce
(6, 15 and 24 states). A scratch module (`handoff/wave5/AuthorityChief.tla`; `spec/tla` untouched) adds the
promotion, closing at any moment the condition holds, the decided epoch as worded in §D7, the re-binding of N-A10
and a cold start that reads kept batches; with its switches off it reproduces the delivered k3 run state for state
(1,380,932 distinct, depth 38). One more loss was found while ruling (zW0): with an open decision, a whole-world
crash loses the entity if the cold start reads only each Cell's latest batch, as the delivered model and
ADR-0008 §D4 had it.

**Ruling.**

| Id | Ruling | Why, and what differs from the proposal |
|---|---|---|
| N1-1 | accept H1-a, with changes | C6 keeps "a new proof is not dead", but a dead proof is no longer a failure: the store leaves that record (or Offer copy) out, commits the rest and **names the skipped entities in its answer**, so the Cell neither acknowledges them to their source nor writes a tombstone the store would refuse. No security event, no fencing. H1-b (the Cell leaves them out itself) is allowed as an optimisation, never required. Rejected: H1-c (a round trip for the same result); storing dead-proof records anyway (less rollback in a double crash, but it keeps in batches the evidence the dead-lease rule exists to remove, and it is not model-checked) |
| N1-2, N1-3 | accept ReopenSweep, restated | One rule closes both: a decision is **settled** only when the store shows the entity in a committed batch again; until then the fenced batches stay and the next sweep decides the entity again. Restated per entity (a table in the cm, not one global sweep), with the decided epoch defined (the Resolve's, else the kept holder's, else the highest verified), closing as soon as the store shows it, a tombstone as a third settled form, a log entry for cm restarts, and the deferred tombstone that keeps a despawn from leaving a decision open for ever. Outcome of both traces: a rollback to the source's batch (RES-19 widened), never a loss |
| N1-3 alternative | **reject ArrivalFallback** | It would keep the newer state in k4, but it turns missing evidence into evidence. A Byzantine source signs two bare Offers, commits one, keeps the other target ARRIVING by answering "still offering" to the relay, writes nothing about the entity and stops. Once the committed branch no longer names the dead lease (16 links or 24 s) the sweep sees only the stale arrival and restores it: two honest ACTIVE Cells, no proof P1-P3. The model cannot show this (every holder reports there); the argument is by construction, not a run. The rollback it would avoid needs a lost Commit, the source's death inside one Accept repeat (≈270 ms) and an earlier crash inside the same checkpoint interval |
| Promotion on `CellFenced` | **reject** | Not in rev 4.2, and unsound as a rule. With a Byzantine source that signs two bare Offers and stops, both honest targets turn ACTIVE with no proof P1-P3 (scratch run, 8 states): the case ARRIVING exists to prevent (RES-20). With the report builder as coded (a Drop keeps the incoming RTJ entry, which is later reported as "passed on"), honest Cells alone lose the entity under the ruled sweep (15 states). Among honest Cells with that entry forgotten it is safe in the model (complete with 2 Cells, ≤26 states with 3) but gains nothing: the sweep decides from evidence, not from the Cell's label, and meanwhile scripts and timers ran on state the sweep may roll back. It is no fix for N1-3 either: the ruled sweep still drops the arrival. The liveness gap it covered (an arrival ARRIVING for ever after its source's crash) is closed by the sweep itself: C4 reports the arrival, the result is Activate under a Resolve or Discard. The stopgap leaves the code with brief step 5 and is not part of the M1 exit |
| N1-4 | confirm; text now | Liveness only. The 8 s window is for the target's own Refused and Defer frames; the relay's statement is believed at any time. Safe because a target keeps an arrival until Commit, Cancelled or a sweep result. Written now, not at M3: the relay ships with brief step 5 and the opposite reading leaves a source OFFERING for ever |
| N1-5 | confirm; text now, enforcement staged | Liveness only. Results are re-sent until acknowledged and a silent Cell is fenced into the sweep: with step 5, because a lost acknowledgement would stall honest runs too (a Cell that stops heart-beating is fenced by its TTL anyway). The cap on re-decisions (3 per entity and sweep [INVENTED]) is counted and warned from M1 and enforced by M3, when workers stop being trusted |
| Re-binding (N-A10) | accept | Also found in the implementation and outside rev 4.2's words ("under the lease the receiver knows"): a receiver follows a verified holder to a later lease of the same continuity without a gap. It is the receiver-side twin of "a link serves a later lease of the same continuity"; without it every entity of a migrated Cell is a gap, or a refused Offer, until a fetch (thousands of fetches per migration against a budget of 2,000/s). Model-checked: complete with a resume and observers, and with a Byzantine holder, a resume and the fetch |
| Walk start (A2's two-kill loss) | covered by rev 4.2 (H6-4) | The fix is the ruled start "from the cm's latest Resolve when newer". Added: also when the receiver has no anchor, and the bounded index is a cache: on a miss the logged decision stream or the claim supplies the Resolve. The code's 65,536-entry index evicts the lowest id and then walks from the creator; after a cold start of a larger world that is the same defect again (brief §9.6) |

**Rejected.** ArrivalFallback and the promotion (above). Closing a sweep when its Activates are acknowledged, or
when any batch, ARRIVING records included, holds the entity (both lose it: the README's k3 and k5 variants).
Closing by a timer (durability rests on evidence, as C3 does for Offer copies). A pin that the store releases by
itself (checkpoint batches of different Cells live in different store partitions; the cm knows both sides).

**Cost.** Nothing outside a crash. Per crash: the fenced leases' last batches are kept ≈C + sweep time longer (they
were already kept through the sweep); the cm holds one table entry per entity the sweep decided (low thousands
[ASSUMED], Q-040) and reads the latest batch of each Cell it left holding one, once or twice. Wire: the store's
write answer lists skipped ids (≤4,096 [INVENTED]); no other type changes. Code: one table and one poll in the cm,
kept batches per (cell, lease) in the store, a handful of small changes in the worker (brief §9).

**Model status** (scratch copy in vn-build, TLC 2026.11.28, 8-12 workers, one job at a time):

| Run | Base | On top of rev 4.2 | Result |
|---|---|---|---|
| zA | k3 (2 Cells, 2 crashes, crash during a sweep) | settled-before-closed as worded (close at any moment, holder's epoch), dead-proof skip | **pass, complete**: 5,072,877 states, 1,190,162 distinct, depth 37 |
| zB | k6 (3 Cells, the k4 chain) | the same | pass for every behaviour of ≤26 states: 2,668,347 distinct |
| zC | k5 (3 Cells, crash during a sweep) | the same | pass for every behaviour of ≤26 states: 5,457,570 distinct |
| z1, z3, z2 | the same three bases | the same, with the decided epoch of the delivered model (highest verified) | pass: 1,188,940 distinct (complete); 2,832,475 and 5,618,917 (≤26 states) |
| z7b | e1 (Byzantine creator, 3 Cells) + one crash | promotion | **`NoDuplicateAuthority` violated with no proof P1-P3 among all signed artefacts, 8 states** |
| z6b | the same | no promotion | pass for every behaviour of ≤11 states: 511,797 distinct |
| z4 | k3 | promotion, incoming entry kept after the Drop (as coded) | **`NoLostEntity` violated, 15 states** |
| z4b, z5 | k3; k6 | promotion, entry forgotten | pass: 1,500,063 distinct (complete); 2,957,603 (≤26 states) |
| zW0 | k3 + one whole-world crash | as zA; cold start as delivered (latest batches only) | **`NoLostEntity` violated, 16 states**: the replacement of the fenced source checkpoints (empty), the winner has no batch yet, the world dies |
| zW1 | the same | as zA; the cold start also reads the kept fenced-lease batches | **pass, complete**: 12,604,408 states, 3,031,158 distinct, depth 38 |
| zR2c, zR2 | b8 (Byzantine holder, 3 Cells, fetch) + one resume | strict reading; re-binding | pass, complete: 761,097 and 878,588 distinct |
| zR1 | q2 (resume, observer, fetch) | re-binding | pass, complete: 51,342,237 states, 6,794,604 distinct, depth 43 |
| zT | t2 (3 Cells, expiring RTJ entries, the 8 s window) | relay on, its answer outside the window (N1-4) | pass for every behaviour of ≤17 states: 2,009,557 distinct; the unbounded run was stopped for disk at 5.8 M distinct, depth 20, no violation (not a pass) |

A bounded run means "no counterexample among behaviours of that length", not a proof. Not model-checked: the
ArrivalFallback counterexample (argued above), tombstones and the deferred tombstone, the cm restart that sweeps
unclosed leases again, a world crash with open decisions among three Cells, several entities against the
per-entity table, liveness.

**Conditions.** (1) network-architect merges the scratch module into `spec/tla` (settled-before-closed with its
refinements and the dead-proof skip become default rules; ArrivalFallback and the promotion stay as rejected
options with their failing runs), records N-A8 and N-A10 as ruled, and re-runs k5/k6 without the length bound when
disk allows. (2) server-engineer removes the promotion with brief step 5 and replays h1, k1 (both variants), k4 and
z7b as regression tests. (3) The liveness check of the relay and of sweep results, and a model with despawn, are
owed before M3 (Q-039, Q-043). (4) No [ASSUMED] game fact is involved; every number is [INVENTED], [ASSUMED] as
tagged, or [computed].

## Revision 4.4 — 2026-12-03 (ruling on the wave-7 deviations)
Chief-architect ruling (T3) on what A5-authority, A4-authority and G2-lease built differently from the revision 4.2/4.3
brief (`handoff/wave7/A5-authority.md` "Deviations", `G2-lease.md` "Deviations", `A4-authority.md`). Edited here:
§D3 (live-holder fence), §D7 "Settled before closed". No wire change beyond what `spec/net.md` N-A4/N-A7 already
record (ratified below). No game fact is involved; every number is [INVENTED] (Q-047) or [computed].

| Item | Ruling | Why, and conditions |
|---|---|---|
| A5 (a): the store gate is closed by the cm's sweep read (`CheckpointLatest{cell, lease, fenced: true}` = one replicated `Fence`), not by an Open on every grant; a lease above no fence is open from its grant | **accept** | Same guarantee as H6-12b where it matters: a fenced Cell is re-granted only after its sweep decided (`sweeping` guard), and the decision needs the fenced read, so the gate is closed before the replacement's lease exists. Conditions: (1) `grant(.., Recover)` refuses unless the store acknowledged `Fence` for the previous lease (a structural check, not only the current ordering), with a test; (2) `Fence{cell, L}` also refuses later writes at lease ≤ L (fence floor L + 1): with a live holder fenced (below) the store's followed lease table can lag the cm, and a zombie write at L must not replace the batch the sweep read |
| A5 (b): §9.2 item 5 narrowed to sweeps that fence a watched Cell, or any sweep when the entry watches none | **accept provisionally** | The model (`spec/tla`, rule `ReopenSweep`) re-decides on every fence and has one global decision, so it neither shows nor refutes the narrowing. Argument: re-deciding only adds the kept batches as evidence; while no watched Cell is fenced, a live watched Cell holds the entity at ≥ the decided epoch (record, arrival or own Offer copy, C3) until its own batch settles the entry, so the kept batches (below that epoch) cannot change a correct decision, and they stay kept (merged) for a later one; closing is unchanged, so nothing is dropped early. The narrowing removed real duplicates in vn-it `m1_rtj_chaos_sim` (stale kept records restored beside a live holder that an unrelated sweep did not hear from). Condition: network-architect runs the brief `handoff/wave8/CA-tla-watch-brief.md` (WatchDue, invariant `WatchCovers`, k3w…w6w, k9, mutant mW1); a failing run reopens this row |
| A5: an Activate already sent to a Cell the new sweep does not fence keeps the entity with its earlier run | **accept provisionally**; the rev 4.3 text "an Activate not yet acknowledged is then void" is withdrawn | A sent frame cannot be recalled and still applies when its compare-and-set matches. The model withdraws in-flight Activates (`SelectSeq(.., NotActivate)` in `Fence`), an idealization; the brief adds `SentMode` and mutant mW2, which must show the duplicate the realizable "apply" reading produces |
| A5: ids 0x1307 `CheckpointOpen`, 0x1308 `SweepClosed`, 0x1309 `CheckpointControlAck`; `CheckpointLatest` v2 `{cell, lease_epoch, fenced}` | **ratify** (network-architect confirms the net.md rows) | Store range, cm-only senders (`from: CELL_MANAGER`), acknowledged RPCs. A read that mutates is acceptable only because the sender is the cm alone and `Fence` is idempotent; any second sender needs a new message |
| A5 caps: 8 kept batches and 16 pinned leases per Cell (`Recovering` past them, fail closed), 2^20 unsettled entries, 65,536 open sweep leases, 2^18 equivocation entries, `settle_every` 5 s | **ratify as [INVENTED]** (Q-047) | Condition (liveness only): `settle_every` ≤ the C3 copy-retention window minus one checkpoint interval, else an entity that moved on before the poll never settles through its watched Cell; the 60 s `repl.sweep_unsettled_age_max` warning covers misses meanwhile |
| A5: a reporter silent after 2 × `report_wait` is released and fenced into the sweep, not deny-listed; duplicate reports keep the latest per (Cell, entity, kind) | **ratify** | Liveness rule of N1-5; deny-listing stays reserved for proofs (P1-P3) |
| A4: `AuthorityRelay` 0x1016, `AuthorityAnswer` v2 (`Moved{.., commit: Option<Sig64>}`, max 512) | **ratify as interim** | The interim answer carries the Commit so the relay can pass it on; H6-4's `Moved{link: CommittedLink}` replaces it with the next authority task as a clean break (B1), no dual reader |
| G2: an unfinished planned drain fenced after 2 × `migration_timeout` as `Released`, re-granted without a reassignment wait | **accept with conditions** (now §D3 "A fence of a live holder") | It is a fence of a live, heart-beating holder, like A5's silent reporter and A4's stall fence. Safety rests on epochs, as the model's: the next grant raises continuity (state `Released`, never `Migrated`), the old lease's signatures die, receivers' lease checks and the store refuse it, the sweep decides. What timing protected for `Expired` (the holder stops before the successor starts) is restored by: the holder dropping the Cell on its map mirror (the cm link is FIFO: any heartbeat answer after the end follows the map delta; a holder without answers self-fences at 4 s; a mirror gap older than 4 s counts as no answer), and the re-grant not before 6 s after the end committed. Implementers: the mirror drop in vn-cell-worker (test: revoke and `CellFenced` dropped, the holder stops on the delta), the 6 s floor in the cm, and the store floor of A5 (a) |
| G2: ≤1,024 expiries journaled per authority pass; surrender retry 200 ms doubling to 5 s; escalation re-send at 1 ×, fence at 2 × `migration_timeout` | **ratify as [INVENTED]** (Q-047) | — |

**Still open (unchanged from revision 4.3):** H6-3, H6-4, H6-5, the gateway on `vn_repl::AuthorityView`, the cm-restart
and world-crash replays (`n1_2_cm_restart_with_open_decision`, `n1_2_world_crash_with_open_decision`), Q-039, Q-043.
