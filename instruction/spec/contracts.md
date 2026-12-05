# ViNetwork contracts sheet: canonical vocabulary and cross-ADR contracts

- Status: **Proposed** (rev 3, revision 4.5). Owner: chief-architect. Date: 2026-11-29. Written against the human
  decisions D1-D11 and the orchestrator's binding reading of D11 (`instruction/decisions.md`; D6 is superseded by D9).
- Revision 4.5 (2026-12-03) accepts ADR-0012 (cluster time; its contract deltas are applied: §0, §2.5, §3.1, B8, A3,
  C6, S6, §5.4, T13, §5.9, §6), ratifies the wave-7 choices (B12, P3 codes, P6 evidence classes and key liveness,
  T-key set, §4.1 crates) and records ADR-0013 (plugin worker sealing) in P8; changelog entry at the end.
- Revision 4.4 (2026-12-02) answers the wave-6 reviews (`../handoff/wave6/R1-code-review.md`,
  `R2-security-review.md`): TD5 interim and its gate, B1 note, new B12, P3, P6 (receipt v2, evidence, key-set
  freshness), P8, J3 and the register; the changelog entry is at the end. Implementation: `../handoff/wave6/fix-plan.md`
  "Step 0 rulings".
- Revision 4.2 (2026-12-01) rewrites the authority rules (§2.6, B1, B7, A3, A4, C3-C6) after the TLA+ findings
  H6-1…H6-12; the ruling is ADR-0003 "Revision 4.2", the changelog entry is at the end.
- Revision 4.3 (2026-12-01) amends A3, A4, C3, C5 and C6 after the second model round (N1-1…N1-5) and the arrival
  promotion found in the implementation; the ruling is ADR-0003 "Revision 4.3", the changelog entry is at the end.
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see
  `../adr/reviews/2026-11-29-review-r4.md`. Revision 4.1 applies them (changelog at the end); a T4 spot check remains.
- Answers review r3 (`../adr/reviews/2026-11-29-review-r3.md`, findings RED-n, SEC-n); the mapping is "Revision 4" at
  the end. Proposed until the round-4 T4 re-review (which needs `spec/threat-model.md` v0) and the human accepts it with
  ADR-0001 rev 4.
- Binding on ADR-0001/0002/0003/0004/0006 rev 4, ADR-0008, the threat model v0 and `design/layering-policy.md` rev 2. A
  document that contradicts this sheet is wrong until the sheet changes. Only chief-architect edits it.
- MUST, MUST NOT, SHOULD, MAY are normative. Facts: `[CONFIRMED](URL, date)`, `[ASSUMED]`, `[UNKNOWN]`. Numbers we chose
  are `[INVENTED]` budgets, kept as data/config defaults. Finding ids (RT/SE, R2T/R2S, RED/SEC) appear only in the
  changelog.
- Orchestrator defaults adopted, for the human to confirm (§9): Q-026 login refusal with an owner wait-list hook (J4);
  D4 covers open-world crowds only (L6); Regions are district-sized inside counties (R3); a cluster of one without an
  off-site relay is not DDoS-resilient (T6); ADR-0007 is accepted before any public M3 world (§5.18). Pending human
  decisions keep their defaults: Q-015 (§4.3), Q-025 (§5.19).

## 0. Vocabulary card

| Say | Means | Do not say |
|---|---|---|
| **Framework** / **owner** | What ViNetwork ships (F1) / the operator who builds a world's gameplay, data and policy (F2) | "server" for the product |
| **World** | One persistent universe: one map, one cluster, one framework store, ≤50,000 players (D2) | "shard" |
| **Region** | Authority shard: static polygon in one County, district-sized where dense | "zone" |
| **Layer group**, **layer *i***, **base Space** | Regions copied as one unit / copy *i* (0 = base) / all base layers: one world-wide Space | "layer zone", per-Region layering |
| **Space** / **authority space** | Logical copy an entity is in (SpaceId) / internal unit of cell leases and checkpoints (AuthSpaceId) | "Region-layer" in script, voice or chat contexts |
| **Group edge** / **internal border** | Copy seam between groups / authority-only seam inside a group | — |
| **Cell** | Load-driven leaf of one authority space; invisible to scripts and clients | "zone" |
| **Engagement link / component** | Typed link (P5) / entities joined by hard links: the unit of placement and Space changes | — |
| **Lock** | A component changes Space only as a whole, to a placer-chosen target (L11) | "wanted lock" as a framework term |
| **Fenced lease** | `Lease{key, epoch}` bound to one engagement component and its active Space (P4) | "singleton lease" |
| **Caller context** | Asserted by the runtime or attested by a gateway receipt (P6) | — |
| **Replicated state record** | Replicated key/value state on an entity, Space, Region or the world | "state bag" |
| **Ambient owner** / **resource monitor** | Client that simulates unowned ambient entities / `vn admin top` | "population owner" / "resmon" |
| **Trust domain** | `core`, `edge` or `script` (§3.1) | — |
| **Framework store** | Embedded store of framework-internal state (§3.6); never an owner database | "the DB", "persistence" |
| **Cluster time** / **world time** | The world's single timeline owned by the cell manager (the reference), from which ticks derive (ADR-0012, rev 4.5); its **time anchor** (`ClusterEpoch`) is not an epoch in the §2.6 sense | "wall − t0" |

## 1. Framework vs owner boundary (D11, normative)

- **F1 The framework provides** the game-facing client and Rust client core; the `vn-server` runtime (cluster of one →
  cluster); networking, sync and replication; Region shards, layers and Cells; the resource system (manifest,
  dependencies, hot reload, sandbox, capabilities); Luau and TypeScript runtimes; API definitions, generated SDKs, docs
  and templates; the C plugin ABI; the identity and connection flow with owner hooks (§5.20); the management API, CLI
  and metrics (§5.18); launcher and updater; dev tooling and the bot/mock harness.
- **F2 Owners decide and build** everything game-specific: database engine and schema, economy, ledgers, inventories,
  jobs, housing, vehicle ownership, heists, police and wanted systems, accounts, whitelists, bans, login priority, admin
  panels, gamemodes and hosting. The framework MUST NOT ship a built-in economy, ledger, item service, escrow, SQL
  broker or game database, and no framework API has a money or item type.
- **F3 Generic primitives instead** (§5.3, P1-P9), game-agnostic and testable with the mock adapter.
- **F4 Examples are non-normative.** SDK examples ("build an economy safely", a police gamemode, a DB plugin) bind
  nobody; specs name gameplay only as examples.
- **F5 Framework-internal state** is an implementation detail in the framework store (§3.6). Owners reach it only
  through KV (P9) and the management API, never through SQL.
- **F6 Owner guidance (non-normative).** Pick your database and reach it through a plugin service (P8) or HTTP (P7);
  give each resource its own credentials in it, kept in the plugin's secrets; build value flows on idempotency keys
  (P3), fenced leases (P4) and call-bound receipts (P6), deriving amounts from the attested event and your own data,
  never from resource arguments; reject fencing epochs below the highest seen per key; keep copy-sensitive
  state (cooldowns, event progress) world-scoped so layer hopping pays nothing. Components, replicated state records
  and KV are not ledgers: a Cell crash loses up to C = 5 s of transient state.

## 2. World hierarchy, state scopes and ID spaces

### 2.1 Terms

| Term | Definition |
|---|---|
| **County** | Gameplay/lore label on Regions. Leonida's five counties are [CONFIRMED] (S-POSTER); their borders are [UNKNOWN]. Not a runtime unit; groups MAY cross County lines. |
| **Region** | Static map polygon in one County: the human's shard (D2), a permanent authority boundary and the first unit of load spreading. Not the copy unit. |
| **Layer group, layer, base Space** | A data-declared connected set of Regions that opens and drains layers together (G1-G7). Layer *i* is one Region-layer (R, *i*) per Region; layer 0 is permanent, and all base layers form one **base Space**, so crossing between base layers never changes Space. |
| **Space** | What an entity is "in" for scripts, placer, locks and scopes: the base Space, a layer Space (*g*, *i* ≥ 1), a shared-interior Space or an Instance. Visibility is not "same Space" (§2.3). |
| **Authority space** | Internal unit of cell leases, partition keys and checkpoints: a Region-layer, shared-interior copy or Instance. |
| **Instance** | Script- or operator-created Space, not seamless (mission, apartment, arena, match lobby). Placement does not apply inside; locks do. |
| **Interior** | Static enclosed sub-space. `mode = shared` (default): one Space for all layers of its group, entered through portals, with a home Space per occupant, copied at the door when crowded. `mode = per_layer`: part of each Region-layer. GTA VI interior data is [UNKNOWN] (Q-027). |
| **Cell** | Load-driven k-d leaf of one authority space: unit of authority and CPU placement. |
| **Entity** | Networked object: one EntityId, one Space, one authority Cell, at most one simulation owner (a client). |
| **Group edge, internal border, approach strip** | Border between groups (the only copy seam) / inside a group (G3) / the part of a group within interest range of a group edge. |
| **Area set** | Named polygons for queries (`county`, `region`, `group`, resource-defined) with `area.enter`/`area.leave`. |
| **Node, cluster of one** | A node is one `vn-server` process with a NodeId and certificate; one `vn-server run` on one host (supervisor plus children) is a cluster of one. |

- **R1** Every playable point (sea and air included) is in exactly one Region; ids and polygons are stable;
  renumbering is a data migration. **R2** Region borders are Cell borders; CPU inside a Region is the Cells' job.
- **R3** A Region's expected peak SHOULD be ≤10% of the world target (≤5,000 at 50k) [INVENTED], so the unit growth
  migrates and a node loss disturbs stays small; dense counties split into district-sized Regions (adopted default).
  Layer count is per group, so R3 never puts copy seams into dense streets.
- **R4** Region borders SHOULD and group edges MUST sit at chokepoints or sparse land (G4). **R5** The repo ships the
  synthetic `data/mockworld`; no Leonida-derived polygons before legal review; county names as labels are fine.
- **G1** Every Region is in exactly one group (`[[layer_group]] id, name, regions, l_max, preset`); an undeclared Region
  is its own group. **G2** A group opens and drains layers together with one count L_g.
- **G3 Identity attachment at internal borders.** An entity in (R, *i*) sees layer *i* of every Region of its group in
  range. Crossing an internal border is a Cell handoff, never a Space change: no placer decision, no
  `entity.spaceChanged`, no component drop, no voice or chat change.
- **G4 Copy seams only at chokepoint group edges.** The CI validator requires every edge of a group with `l_max > 1` to
  be a chokepoint (bridge, causeway, tunnel, fence, water) or authored low-density land, with an approach strip over
  the chokepoint or 250 m, whichever is longer [INVENTED]; otherwise the groups merge. Spawns, venues and interior
  entrances keep ≥300 m from group edges.
- **G5 Fill is per location:** the placer fills toward the target pressure at the player's position; quiet Regions of a
  high layer consolidate at safe moments; unoccupied Region-layers cost ≈0. **G6** Group membership changes are data
  migrations while the groups are single. **G7** `data/mockworld` ships ≥2 groups including a multi-Region one.

### 2.2 Layer policy (D4; mechanism ADR-0003; default values in data, owned by gameplay-designer)

Shipped games copy a map or zone and place players by a weighted score at entry (S-GW2, S-WOW); copy seams through
dense streets make NPCs vanish (S-WOWS). Queues are forbidden (D4).

- **L0 Mechanism and policy.** The framework ships the mechanism and a default policy. Gamemodes influence placement
  only through inputs the placer reads: links and locks (P5), affinity tags with weights (friends, crew, faction,
  language: whatever the gamemode defines) and role-balance hints. They never choose a Space (L3).
- **L1** Only groups whose trigger fires get extra layers.
- **L2 Trigger** (per group and preset): (a) p75 of pressure P ≥ 1.0 for 60 s over the group's players or over the
  players of any hot spot (a 250 m square with ≥ k_ref players) [INVENTED]; or (b) a measured server crowd cost Cells
  cannot reduce (cross-cell contact latency, ghost fan-out, handoff churn, gateway candidate selection) over budget. P
  uses the adapter-class visible-set cap K from a server table keyed by signed client build and adapter id/version;
  reported K is only clamped to its class; probation accounts and outliers are excluded; K_eff ≥ 64 unless the class
  declares lower [INVENTED].
- **L3 One decider:** only the cell manager's layer placer decides Spaces and attachments. Score order: hard links >
  locks > role balance > soft affinity (S-GW2) > load.
- **L4 Hard links** (sizes and TTLs in data [INVENTED]). Framework-derived: `attach` (seated, towed, carried); `combat`
  (server-validated damage in the last 30 s; aiming never links). Gamemode-set: `scene` (pinned, ≤64, ≤2 h, members in
  the caller's Space or accepting, per-target rate limits); `party` (≤8, hard only inside one group); `interaction`
  (+10 s); `custom:<kind>` (pursuit, custody, escort, dispatch are examples). Pull links place the pulled entity in the
  caller's Space at its next Space-change moment, rate-limited per caller and target.
- **L5 Space-change moments** are the only times a Space may change: (a) group-edge entry (V4); (b) spawn, join,
  respawn (sticky, L8); (c) server-API teleport; (d) interior or Instance transitions; (e) system moves at the LP safe
  moments S0 hidden seam, S1 occluded seam, S2 isolation, S3 short fade (opt-in), R responder swap, A aircraft;
  (f) **predictive approach placement**: the placer MAY re-place a component whose server-derived path (V8) heads into
  an active hot spot at an S1/S2 moment ≥150 m out [INVENTED], and map data MAY declare approach seams (stairs, gates,
  occluders, tunnel mouths) of a named hot spot. Idle in a crowd is not a safe moment. Every Space change obeys L11.
- **L6 Overload valve.** A Region-layer's hard cap MUST NOT be below the R3 peak (default 1.2 × [INVENTED]); hot spots
  have caps. At a cap, arrivals go elsewhere even against affinity; a hard-linked component that cannot fit moves at its
  next Space-change moment; present players are moved by force only above the hard cap, with an alert (S-WOW). No area
  ever has a queue. A full world refuses the join at login (J4). D4 governs open-world crowds; match lobbies are a
  gamemode feature on Instances.
- **L7 Drain, admission, nudges.** A layer Space below its merge threshold for its dwell time is DRAINING: no arrivals,
  `space.closing` fires, players move at their next Space-change moment (S3 only after 30 min, if enabled); no mass
  retirement. Every in-place Space change and group-edge crossing admits a component only ≥10 m clear of colliding
  bodies that were not mutually visible with it, unless the adapter offers temporary no-collision ([UNKNOWN] for GTA VI,
  Q-027). After 20 s it MAY be nudged (S3) within its navigation or portal component; `no-nudge` entities wait.
- **L8 Anti-hopping.** Players cannot pick a layer. Voluntary moves are scene or party joins with an escalating cooldown
  (30 s → 2 → 5 → 15 min, decaying one step per 15 min); system moves ≤1 per player per 10 min (merges and emergencies
  exempt); hard-link moves ≤1 per 60 s [INVENTED]. Spawn and respawn are sticky; a player-triggered re-placement shares
  the voluntary cooldown; a "new life" respawn re-placement is an operator opt-in. The meeting rule needs a per-use
  request the stationary friend accepts and counts as voluntary.
- **L9** One transfer state machine (§3.4) for Space changes (`reason = "space"`) and handoffs (`"handoff"`).
- **L10** Clients never receive SpaceId, AuthSpaceId, group id, layer index or CellId; layer changes show as
  despawn/spawn. Server scripts see `SpaceRef {id, kind: "base" | "layer" | "interior" | "instance"}`; client scripts
  get no Space handle.
- **L11 Lock rule.** An entity in an engagement component or under a gamemode lock (P5) changes Space only as a
  whole-component move to a placer-chosen target, across every transition including offline, linger and reconnect.
  - `instances.move` needs `instances.move` (+ `.others` beyond the acting player's ped and attachment group); moving a
    locked entity fails with `LockedError` unless the caller holds the audited `instances.move.locked` and moves the
    whole component.
  - Lock TTLs MAY pause offline (per kind). The framework writes the lock record to the store at disconnect, from the
    session and the last checkpointed lock state; the Cell updates it when the linger ends; recovery restores from it.
  - A locked reconnect restores the last Space unless it is retired or DRAINING; then the placer picks one, preferring
    where the linked entities are now. Interiors and Instances inherit locks. Locks never split a component, except the
    LP emergency step, which never splits a vehicle or an `unsplittable` link.
- **L12 Persistent projections.** Entities a gamemode flags `persistent` are authoritative only in the base Space; layer
  Spaces show read-only projections; collision is a per-class flag (default: static décor collides [INVENTED]).

### 2.3 Visibility, interaction and server-derived kinematics

- **V1** Inside a group, layer *i* sees layer *i* of every Region in range; different layers never see each other. A
  shared interior is visible from outside only through portals, between pairs with the same home Space; Instances never.
- **V2** At a group edge each entity *e* has one attachment layer `attach(e, g')` per other group *g'* in range (0 for a
  single group). *a* (layer *i* of *g*) and *b* (layer *j* of *g'*) are mutually visible iff `attach(a, g') = j` and
  `attach(b, g) = i` and interest admits them: symmetric, base layers included.
- **V3** The placer sets attachments at approach-strip entry (L3 order, an alignment map so strangers together see the
  same copy, one target per engaged component, bystander follow near chases) and changes them only at the next strip
  entry or Space-change moment. A non-player entity takes attachments for other groups from its simulation owner,
  chosen from viewers in its own Space where possible.
- **V4** Crossing a group edge transfers authority into `attach(e, g')`; it is a Space-change moment unless both sides
  are base layers; not-previously-visible entities are admitted under L7.
- **V5 Interactions** (hit claims, contact damage, vehicle entry, pickups, interaction sessions) need mutual visibility
  at the claim tick and take the target EntityId; the host checks a per-kind reach radius (default 3 m for pickups and
  hand interactions [INVENTED]) and line of sight where the adapter offers it. An area effect reaches exactly what its
  source entity sees.
- **V6** Proximity voice and local chat are audible iff mutually visible. `world.near` and `net.emitNear` reach only
  mutually visible entities; `world.query` takes an explicit SpaceRef; geometric fan-out is forbidden (tested by the
  cheat-bot isolation suite).
- **V7 Accepted, measured residuals** (§9):
  - (a) **Blind strip:** at an L ≠ M edge a crosser meets entities attached to another layer: up to 100% for a crosser
    from an unmapped layer, 1 − min/max on average. ADR-0003's scenario L10 sets its budget on the worst crosser class
    at the chokepoint's real density.
  - (b) A single-group NPC in the strip moved by one layer's player is seen moving "by nobody" from another layer.
  - (c) **Hot-spot fill:** a layer opened for an open-air hot spot inside a group fills only at Space-change moments,
    so walkers already there stay put; L5(f) and authored venues with S0 gates reduce it. ADR-0003's scenario L13
    reports the share of hot-spot players above layer 0's target who reach an extra layer without S3 or a forced move
    (budget ≥80%) and the share of event time a cap is exceeded (≤5%) [INVENTED].
  - Copy seams at vehicle speed have no verified shipped precedent (S-WOWS, S-SL): [INVENTED], prototyped early.
- **V8 Server-derived kinematics.** Speed-dependent decisions (capsule, strips, ghost lead, spawn budget, fill,
  upstream rate, collision damage) use an EMA of accepted Δp/Δt over ≥3 updates. A reported velocity off by more than
  max(2 m/s, 25%) is a movement failure, except within 200 ms after a contact or teleport; widening starts after 1 s of
  consistent speed. Rewind: the centre uses rtt_c = min(srtt, 30 s min_rtt + 2·min(jitter p95, 50 ms)) and sits ≤50 ms
  behind the min-RTT estimate; window ≤±100 ms; `interp_delay` changes ≤1 per 5 s and is clamped to
  max(100, 66 + 2·min(jitter, 50)) ms; ack_delay above the client's frame budget is ignored [all INVENTED].
- **V9** The validator rejects maps where the interest radius can meet more than 4 groups [INVENTED]; the forward
  capsule is clipped to that radius and never creates attachments beyond it.

### 2.4 State scope

| State | Scope | Framework holder |
|---|---|---|
| Identity link → AccountId → PlayerId; sessions | world | `auth`, in the store |
| Entities, components, entity timers | Space | authority Cell, checkpointed (§3.5) |
| Replicated state records | `entity`, `space`, `region`, `world` | record authority (ADR-0004) |
| Links; lock records (offline too) | world, following the entity | placer; store |
| Fenced leases and cooldowns | world, per key | lease authority (§5.4) |
| KV | world, per resource | `store` (P9) |
| World clock, layer table, partition map | world | cell manager |
| Everything game-specific (money, inventory, property, jobs, wanted, chat channels, weather policy, bans) | owner's choice | owner: KV, records, or the owner's DB via P7/P8 |

Script scopes are `entity`, `space`, `region`, `world` and executor-local `local`; no `cell` scope (LP's `layer` =
`space`, `zone` = `world` keyed by an area set). Because the base Space is world-wide, `net.emitSpace` on it is refused
(use `emitArea` or `emitNear`), base-Space `space` writes are capped at ≤1/s per resource [INVENTED] and replicate only
to subscribing executors, and ADR-0004 caps `space` state size.

### 2.5 ID spaces

| Id | Type | Allocated by | Lifetime | Visible to |
|---|---|---|---|---|
| WorldId | u64 random | `vn world init` | forever | everyone |
| RegionId, LayerGroupId | u16 | region data | stable (G6) | server scripts (groups only as area sets) |
| Layer index | u8, 0 = base | placer | reused after drain | internal |
| SpaceId | u64 < 2^53; base = 1 | cell manager | never reused | server scripts (`SpaceRef`) |
| AuthSpaceId, CellId | u64, u32 | cell manager | never reused | internal |
| InteriorId | u32 | map data / adapter | static | server scripts |
| **EntityId** | u64, 1 ≤ id < 2^53 | cell manager grants **time-scoped blocks** of 2^16 ids, persisting the high-water mark first and recording the grant tick; a block issues ids for ≤10 s [INVENTED] (≈140 years of ids at 300 creating processes) | never reused, also across restore (S6); stable across handoff, Space changes, reconnect | server scripts |
| Wire entity id | u64 < 2^53 | gateways: keyed Feistel permutation | as EntityId | clients |
| PlayerId | u64 < 2^53 random | `auth`, first join per (account, world); keyed derivation (ADR-0008 §D3) | stable, unlinkable across worlds, survives an older restore | server scripts, own client |
| AccountId | opaque | `auth`, from an identity provider (J1) | global | `auth` only (scripts via `identity.account`) |
| SessionId | u64 < 2^53 monotonic | `auth` at `/join` | one session | scripts, own client |
| Client slot | 9 bits + 3-bit generation | gateway | per connection | wire (u16, top 7 bits 0) |
| NodeId | u32 | cell manager at enrollment | certificate lifetime | internal |
| Service partition | stable hash(key) mod P | fixed per keyed service | changing P is a migration | internal |
| Lease key | UTF-8 ≤128 B, per resource | caller | per key | scripts |
| Tick | u64 (u32 wire) | the cell manager: `floor(w × 30)`, w = world time on the cluster timeline (B8): advances with the reference's monotonic clock, resumes beyond the committed ClockMark after any restart (downtime not counted), never derived from the wall clock; t0 in the ConsensusLog is display only (rev 4.5, ADR-0012) | strictly increasing per process; beyond every pre-restart tick; restore advances it like ids (S6) | scripts |
| CallId | UUIDv7 [INVENTED] | runtime at first attempt | stable across retries | scripts |
| Resource ref | `name@semver` + bundle SHA-256 | `vn build` | immutable | operators, scripts |

### 2.6 Epochs and fencing tokens

| Epoch | Width | Issued by | Changes when |
|---|---|---|---|
| `lease_epoch` | u32 per lease (each Cell and partition has its own) | cell manager | every grant of that cell or partition lease |
| `continuity_epoch` | u32 per Cell lease (rev 4.2) | cell manager | the lease epoch since which the Cell's state is continuous: every grant after a fence; unchanged by planned migration and intact resume. Signatures under an older lease epoch are dead (A4) |
| `authority_epoch` | u32 per entity | accepting Cell of a transfer pair, or `Resolve` (A3) | every authority transfer: +1 per committed transfer, +2 per Resolve over verified epochs, never a bare claim (A3); ≥13 years at a sustained 10 transfers/s per entity [computed] |
| Offer `attempt` | u32 per (source cell, lease_epoch) (rev 4.2) | source Cell | every Offer it signs; never reused under one lease |
| `ownership_epoch` | u16 per entity | authority Cell | OwnershipGrant/Revoke only |
| fenced-lease `epoch` | u64 per key | lease authority | every grant of the key |

## 3. Roles, the single binary, modes and the bus

### 3.1 Roles and trust domains

| Role | Crate | Does | Holds | Domain | Exposure |
|---|---|---|---|---|---|
| `relay` | `vn-relay` | public game UDP, stateless forwarding, cheapest-first admission, attack mode; off-site and outbound-dialled from M3; the separate `web` pool MAY pass TCP 443 through to `front` (T11) | flow table, route-ticket key, `k_gw`, link keys | edge | public UDP (web: TCP 443) |
| `gateway` | `vn-gateway` | netcode sessions, channels, interest, encoding, wire ids, IDL validation, receipts (P6), routing | sessions, mirrors (no authority); its group's token and route keys, its own receipt key | edge | behind relays |
| `front` | `vn-front` | internet HTTPS for `auth` and `assets`: TLS, framing, size caps; forwards parsed requests | HTTPS keys | edge | public HTTPS |
| `egress` | `vn-egress` | outbound broker for `http` and plugin grants (§5.12); passes connected descriptors; MAY go via a relay | — | edge | outbound |
| `assets` | `vn-assets` | content-addressed bundles; replaceable by any static host | blobs | edge | via `front` |
| `cell-worker` | `vn-cell-worker` | authority for leased Cells, ghosts, handoffs, checkpoints; one sim executor | dynamic entities | script | private |
| `services` | `vn-services` | resource service executors | activations | script | private |
| `plugin-host` | `vn-plugin-host` | native plugins and their services, identity providers and hooks (P8) | its plugins' secrets | script | via `egress` |
| `cell-manager` | `vn-cell-manager` | lease authority (cell, partition, fenced), node sessions, layer placer, partition map, id blocks, cluster time reference (anchor, ClockMark, horizon; ADR-0012), reload coordinator, `Resolve` | ConsensusLog (openraft from M1) | core | private |
| `ca` | `vn-ca` | intermediate CA: enrollment, node certificates, append-only issuance log; MAY be TPM/HSM-backed | CA key | core | local |
| `auth` | `vn-auth` | identity providers, `/join`, connection hooks, tokens, resume, sessions, PlayerIds, issuance, receipt key set | token, resume, route keys | core | via `front` only |
| `store` | `vn-store`, `vn-kv` | framework store (§3.6), KV, `vn backup`/`restore` | store files | core | private |
| `mgmt` | `vn-mgmt` | management API, metrics (§5.18) | management accounts | core | local socket until ADR-0007 |
| `voice` | `vn-voice` | proximity/radio SFU; deferred ADR inheriting V6 | — | edge | via a relay |

Domains (mechanism ADR-0001 rev 4 §4 I5); certificates carry (world, node, roles, domain):
- `core` (`cell-manager`, `ca`, `auth`, `store`, `mgmt`) holds keys, the CA, the store and the control plane; it never
  parses internet input directly and never runs resource or plugin code.
- `edge` (`relay`, `gateway`, `front`, `egress`, `assets`, `voice`) faces the internet and holds only its own keys.
- `script` (`cell-worker`, `services`, `plugin-host`) runs resource code of any provenance and native plugins.
- **TD1** A process never mixes domains, except in the dev profile and the non-public opt-out (§3.2). Receivers check
  domain and role (B4, B11).
- **TD2** Classification is by role, never by signer. Provenance (the operator-signed record of every upstream
  publisher and source digest, written by `vn build`) gates only `script.eval` (§5.12) and the non-public opt-out;
  first-party means every source package is the operator's own.
- **TD3** Resource executors never create sockets: descriptors are inherited or brokered (bus links by the host's
  supervisor, only to addresses in the cell manager's signed membership; internet connections by `egress`). Plugin
  hosts create sockets only under an approved `net.direct` grant (P8).
- **TD4 Fail closed.** A world is **public** when the internet reaches it by any path: a non-loopback listener, a
  relay link (game or web pool) or a port forward; relay links are dialled under the same gate as binds. It becomes
  public only after every script and edge child passed its start self-test: canaries in other children's secrets and
  data, in the store and behind the management socket are unreadable, siblings' memory cannot be opened, and `socket()`
  and `connect()` fail in resource executors. Barriers that count: Linux Landlock (any ABI) or a real distinct uid (an
  unprivileged user namespace cannot give one, S-UNS); Windows AppContainer, or a restricted token whose restricting
  SIDs exclude the world account, at Low integrity. **Per-child separation:** every child instance whose secret ACLs
  differ (edge, `front`, `egress`, each secret-holding plugin host, each dedicated child) has its own identity: on
  Windows its own AppContainer package SID or restricting SID; in Linux uid mode its own uid (Landlock domains already
  separate children). Every child is non-dumpable. Without a barrier the world refuses public exposure. macOS is never
  public.
- **TD5 Principals are bound to assignment.** A receiver accepts a resource principal only if the cell manager's
  assignment says the sender hosts that resource, and an acting player or entity only if the sender holds its authority
  Cell or the context carries a receipt for that player (P6; service children and nested calls per P6).
  **Interim (rev 4.4).** While every script child of a cluster of one hosts every resource of its side, receivers MAY
  count every script node as hosting every resource and every cell worker as acting for any entity. While that view is
  in use the world MUST refuse to start with an `isolation = "dedicated"` resource or plugin, a script child that hosts
  a subset of its side's resources, or a script role on another host. **Gate:** the interim ends before any of those
  ships and at the latest at the M3 exit. Its replacement: the cell manager publishes a signed, versioned per-node
  assignment (role, resources, plugins) that receivers check; an entity actor names the (cell, lease_epoch) of its
  authority Cell, the receiver checks that the sender holds that lease, and the lease authority takes the actor's Space
  from that Cell at P4 admission.

`vn-list` is a separate binary and trust domain: no tokens, no world keys, not needed by any world; it delists worlds
below the security floor. Spares for reference sizings: N + max(1, ⌈0.2·N⌉) [INVENTED].

### 3.2 One binary, two profiles, two modes (D2)

- **One binary `vn-server`**; roles are libraries; it re-executes itself for its children.
- **`production`** (default): signed resources only; ADR-0001 rev 4 §4 I5: a minimal supervisor (no roles, secrets or
  listeners) plus core, edge and script children. With public listeners every executor and plugin runs in script
  children, with no opt-out. Without public listeners `isolation.scripts = "in-process"` is allowed only if all
  resource code is first-party by provenance; `vn doctor` reports it.
- **`dev`** (`vn dev`): hot reload, unsigned resources, `script.eval`, DAP; MAY run as one process; binds loopback
  only unless `--lan`; never requests UPnP or NAT-PMP mappings; DAP needs a per-run token; announces `dev` at `Hello`,
  and release clients warn and grant it no consent-tier capability.
- **Cluster of one:** every role on one host, children on the network bus over inherited UDS descriptors (mTLS, B6), no
  cluster listener; cell workers default to `max(2, cores − 2)` [INVENTED].
- **Distributed:** `vn-server run --roles <ids> --join <addr>`, the same code. A single-role core or edge node MAY run
  under systemd or the Windows SCM with `--no-supervisor` and applies its own sandbox; script roles always run under
  the supervisor, which brokers their bus descriptors (TD3).
- **Consensus from M1:** openraft in every mode, one voter in a cluster of one, growth by `add_learner` then
  `change_membership`, moves by `transfer_leader`, HA by configuration (S-RAFT). ADR-0008 names its storage.
- **Growth.** Config-only: enrolling or draining cell workers, gateways, relays, service and plugin hosts and store
  replicas, live. Commands: `vn cluster voters add|remove`; moving `auth` or `store` (planned failover, `/join` pauses
  ≤10 s [INVENTED]); changing a keyed service's P; region data (G6); `vn cluster enroll` (B11). No database migration
  exists: the store is the same at every size.
- A cluster of one has no zero-downtime core upgrade; that needs ≥2 hosts and ≥3 voters.

### 3.3 Bus rules

- **B1** Messages are `vn-proto` schemas (`type u16, ver u8`); readers accept N and N−1 (until the first release a
  recorded clean break may drop N−1: revision 4.2 does so for the authority messages, revision 4.4 for the bodies that
  carry a receipt or the owner idempotency key; the bus link ALPN is `vn-bus/2` with no `vn-bus/1` fallback, so an
  old peer fails the TLS handshake instead of mis-parsing a frame). **B2** Role crates depend only
  on `core/*`, `runtime/*` and `vn-bus`; only `vn-server` depends on all roles (CI lint). **B3** Both buses give
  per-link FIFO, at-most-once on link failure and bounded queues with RESYNC.
- **B4** Receiver-side authorization by role, domain, assignment (TD5), session and lease in both buses; the in-process
  bus attaches the identity mTLS would. Identity does not protect against code in the same address space; domains do.
- **B5** In-process delivery moves owned values; CI runs `bus.serialize = always` with ≥2 workers and the child layout.
- **B6** mTLS on every link, UDS included: offline per-world root CA, short-lived certificates from `ca`; VPNs are
  optional extras. Data plane TCP/UDS (or a same-world shared-memory accelerator after a verified handshake); control
  plane gRPC.
- **B7** Messages carry trace context; authority-bearing ones carry the sender's (cell, lease_epoch), and every
  Cell-to-Cell frame also names the receiver's (cell, lease_epoch): a node that does not hold exactly that lease
  drops the frame, without a security event (rev 4.2).
- **B8** (rev 4.5, ADR-0012) Timers and leases use local monotonic time. World time follows the cell manager's
  reference timeline: on its host through the published anchor on the shared monotonic clock; elsewhere through the
  heartbeat four-timestamp exchange (error ≤ δ/2). Corrections slew ≤ 5 % and step only forward (> 1 s). No process
  adopts a peer's tick, and the reference is never corrected by a child. Heartbeat answers carry the committed horizon
  (ClockMark), beyond which no process ticks; the reference renews leases only while the horizon leads by ≥ 10 s.
  Drift (≤ 1,000 ppm [INVENTED]) is measured on raw monotonic progress; a node gets new leases only while its offset
  bound is ≤ 5 ms [INVENTED] (warn at 5 ms). One world is one site.
- **B9** Different operators' worlds never share a process, cell manager, CA or bus.
- **B10 Tenants:** each world has its own OS user (or container/VM), private data, secrets (0700/0600, Windows ACL) and
  caches, its own cgroup or job object; no cross-world caches; shared memory within one world only. `vn doctor
  --hosting` checks uids, permissions, Yama `ptrace_scope` ≥ 1 (S-YAMA); hosting guide at M3.
- **B11 Enrollment.** `vn cluster enroll --roles --domain` issues a single-use token valid ≤15 min [INVENTED], bound to
  roles and domain, which never change across renewals. Child certificates are issued per spawn and live no longer
  than the child: on exit the supervisor reports it and the cell manager deny-lists the NodeId everywhere. Role table:
  cell leases only to `cell-worker`, partitions only to `services`, `Resolve`, `AuthorityRecord` and `AuthorityQuery`
  only from `cell-manager`, signing only via `ca` enrollment. Relays have no control-plane RPCs; they receive only
  signed snapshots (membership, allow-maps) over their link. The CA never runs in the cell manager's process. Placer
  inputs are fuzzed.
- **B12 Side follows role** (rev 4.4). The `side` of an asserted caller context is fixed by the sender certificate's
  roles: `cell-worker` → `sim`, `services` → `service` (a dedicated child carries the role of the executor it runs); a
  gateway relays only `client` calls, each with a receipt (P6). A side that none of the sender's roles gives is refused
  (`bus.assignment_denied`, rule `B12`); plugin hosts, core roles and other edge roles assert no script side, and a
  plugin host is no `ServiceCall` sender (rev 4.5). A `ClientBatch` `Event` item's receipt names the item's resource
  (`receipt.resource` = item resource, checked at the bus body check, rev 4.5).
  `callers=self-sim|self-service` and P6's service-child rule read this bound side.

### 3.4 Authority invariants

- **A1** Each entity has exactly one authority Cell. **A2** Relays and gateways hold no authority; recovery takes only
  validated kinematic fields from gateway mirrors, gameplay fields only from checkpoints.
- **A3 Epoch rules** (rewritten in revision 4.2; mechanism ADR-0003 §D7). A receiver accepts an authority-bearing
  message only if its (cell, lease_epoch) is current, a Cell-to-Cell frame only if it names the receiver's own
  current lease (B7), and:
  - **Pair continuity:** an Offer carries the entity's epoch *k* and the source's signature (its certificate key) over
    the Offer digest (entity, *k*, source cell and lease_epoch, **target cell and lease_epoch**, decision id,
    **attempt**). `attempt` is a counter per source lease, new for every Offer; Accept, Have, Refused, Defer, Query,
    Commit and Cancelled name (entity, *k*, attempt), and a receiver acts only on its own outstanding or recorded
    attempt. The target issues exactly *k* + 1; a refusal is final for that attempt.
  - **Commit:** authority moves when the source, on Accept or Have for its outstanding attempt, signs the **Commit**
    (a second signature over the Offer digest): at most one per (entity, *k*, lease), always for its highest attempt.
    The **committed link** is (Offer header, signer, Commit signature). Until the target holds it the entity is
    **ARRIVING** there: provisional, not a holder of record — no announcement, no publishing, no script, no onward
    Offer — and discarded on the source's `Cancelled` or a sweep result. An arrival becomes ACTIVE only by the
    Commit or by a sweep's Resolve; the fencing of its source alone never promotes it (rev 4.3).
  - **Proof:** every Cell holds, per entity, the proof of its epoch: a fresh id from its node's block (epoch 0), or
    a committed link or a Resolve naming its lease. Wherever a link or a Resolve must name a holder's lease, an
    earlier lease of the same continuity (§2.6: planned migration, intact resume) serves as well; a lease from
    before a fence never does. A receiver's verified record follows its holder to a later lease of the same
    continuity as its partition map shows it, without a gap (rev 4.3).
  - **Third parties** (gateways, neighbour Cells) accept `AuthorityChanged{entity, epoch, holder, previous, link}`
    (RESYNC keyframe entries carry the same fields) without a fetch only if epoch = last_known + 1, `previous` = the
    last known holder and **both** hold: (i) **bounds and reachability:** the sender's current cell-lease bounds,
    dilated as in ADR-0002 §D9 (hysteresis H; 300 m in approach strips), contain the claimed position, and it is
    reachable from the last known position (≤ v_max × elapsed × 1.1 + H); (ii) `link` is a **committed link** signed
    by the last known holder under the lease the receiver knows, for epoch last_known, naming the sender's
    (cell, lease_epoch), and not dead (A4). For discontinuous moves (Space changes, teleports, interior and Instance
    transitions; (i) then checks bounds only) the same link carries a cell-manager **decision id**, and the decision
    record in the signed decision stream must bind exactly that entity, *k*, source lease and target cell. A
    decision id alone is never a link.
  - Anything else is a **gap** (a larger epoch, an unseen entity, an unknown `previous`, a failed check, a dead link,
    or no update for > 2 s [INVENTED]): the receiver keeps its last verified record, treats the entity as unknown and
    **fetches the authority record from the cell manager**, sending the claim that caused the gap (holder, epoch,
    link) with it. The cell manager walks the chain of committed links (ADR-0003 §D7): it counts a `Holder` answer
    only with the proof of its epoch, treats it as refuted by a Commit that Cell signed at that epoch or later or by
    a newer Resolve, and never certifies below its own latest Resolve. It answers with a signed
    `AuthorityRecord{entity, epoch, holder, holder lease_epoch, decision id}`, accepted like a Resolve. A bare claim
    is never accepted on a gap, by a receiver or by the cell manager, so no sender can inflate a receiver's epoch.
  - Offer, Ghost and DamageIntent count only from the entity's current authority in the receiver's verified view; an
    Offer also carries the source's proof for *k*, which must verify and not be dead.
  - **Unseen Spawn/Ghost** need an id from a block granted to the sender's node within that block's issue window + 2 s
    (§2.5) and the position inside the sender's bounds.
  - **Receiver clocks** (rev 4.5, ADR-0012): tick-dependent checks (id-block window, gap timer, RTJ, RESYNC) use the
    receiver's clock or cm-logged ticks, never the sender's stamp; authority-bearing frames stamped > 1 s ahead of the
    receiver are refused.
  - **Resolve** (`{entity, epoch, winner, winner lease_epoch, decision id}`, signed by the cell manager, carried with the
    winner's next `AuthorityChanged`) is accepted only if the entity matches, winner = sender, winner lease_epoch = the
    sender's current lease epoch, epoch > last_known and the decision id is unseen. An `AuthorityRecord` is accepted
    only as the answer to the receiver's own fetch, with the holder's lease_epoch current.
  - Security events only for pair-rule violations, invalid links, claims an `AuthorityRecord` refutes, failed
    Resolves and equivocation proofs; gaps, fetches, stale answers and frames for another lease never raise one.
    "Highest epoch wins" is never a rule. **Bound:** a single Byzantine holder cannot capture, in an honest
    receiver's view, an entity it never held; colluding holders move entities only between themselves, inside their
    dilated bounds and reachability (RES-18).
- **A4** (rewritten in revision 4.2) The cell manager arbitrates disputed transfers via the sweep, picks one winner
  and sends `Resolve{epoch = max verified + 2}`; replacement Cells keep entities RECOVERING until their result.
  - **Verified evidence only:** committed checkpoint batches, the cell manager's own records, and live reports whose
    every link verifies as C6 demands of a batch; never a bare report. The sweep decides once every live worker has
    reported; a silent worker is fenced into it.
  - **Commit decides.** A holder at *k* + 1 supersedes its source's record, Offer copy or state at *k* only with the
    Commit. An uncommitted arrival counts only if one end of the pair is fenced and the source's own evidence shows
    exactly that attempt outstanding; otherwise the source's own record or ACTIVE state at *k* wins. Missing
    evidence never counts for an arrival, and a "passed on" report counts only with its link's Commit (rev 4.3).
  - **Live pairs are not swept.** A transfer in flight between two live Cells is settled by its source; the cell
    manager relays what the two sides sign or state and never takes an entity from a live Cell on the strength of an
    uncommitted arrival.
  - **Fencing kills the lease's signatures.** From `CellFenced` on, a link signed under the fenced lease is **dead**
    (§2.6 `continuity_epoch`) at a target's admission, on the +1 path, in a walk and for an entity new to a batch.
    Every holder whose proof or lineage names the fenced lease reports the entity, and the sweep re-certifies its
    winner with a Resolve.
  - **Compare-and-set.** A Cell applies a sweep action only if the entity is still as it reported, else the cell
    manager decides that entity again; a winner activates only after every live loser dropped it or was fenced.
    Results are re-sent until acknowledged; a Cell that does not acknowledge is fenced into the sweep, and so is,
    from M3 on, one that makes the cell manager decide an entity again more than 3 times [INVENTED] in one sweep
    (a warning before M3) (rev 4.3).
  - **Settled before closed** (rev 4.3). A decision is settled for an entity only when the store shows it in a
    committed batch of a current lease at or above the decided epoch: a record with a complete proof (never an
    ARRIVING record), that Cell's own Offer copy, or a tombstone. Until then the store keeps every fenced-lease
    batch the decision read that names the entity, and the next sweep — a cold start included — decides the
    entity again with those batches;
    the cell manager logs the fenced leases it has not closed and sweeps them again after a restart.
  - **Equivocation.** A proof is P1 two Commits for one (entity, *k*, source lease) with different Offer digests, P2
    a Commit plus a signed Offer of the same (entity, *k*, source lease) with a higher attempt, or P3 two signed
    Offers or Commits with one (source lease, attempt) and different digests; two bare Offers for one (entity, *k*)
    are not one. On a verified proof the cell manager logs `repl.equivocation`, deny-lists the signer's certificate
    (B11), fences and sweeps its Cells from their committed batches and gives the entity to one honest claimant by
    Resolve. Receivers never fence: they fetch with the claim.
  - After a cell-manager restart a holder whose fenced Cell state is intact is re-granted at lease_epoch + 1 with
    the same `continuity_epoch` and resumes without rehydration (ADR-0003).
- **A5** Only the cell manager issues cell, partition and fenced leases and id blocks; only the authority Cell issues
  OwnershipGrant/Revoke.
- **A6 Executor-scoped VMs.** Cells own their entity, component and timer state, so a faulted Cell is discarded and
  rehydrated alone. One VM per (resource, executor) serves all its Cells. When a Cell tick faults or a host function
  panics, every VM that ran in that tick or entry is tainted and restarted through the reload path (`resource.start`,
  then `entity.arrived{reason: "recovered"}`); VM heaps are never reused, components and timers survive. M2 gate: a
  panic in a host function called from Luau leaves no module state.

### 3.5 Checkpoints and the recent-transfer journal

- **C1** One checkpoint interval **C = 5 s** [INVENTED]; each Cell writes one batched checkpoint per interval to the
  store. **C2** Planning load ≤4 KB per player per interval: ≤10,000 records/s and ≤40 MB/s at 50k; ≤1.6 MB/s for a
  2,000-player cluster of one; whether the engine carries this is [ASSUMED] until N0/N1 measure it. Checkpoints have
  their own write path ahead of KV (P9).
- **C3** RTJ retention ≥ C + TTL + sweep + margin = **12 s** [INVENTED]; a source keeps an Offer copy, with its
  Commit once signed, until the target's checkpoint acknowledges the **committed** entity and at least the retention
  (an ARRIVING target sends no acknowledgement). Offer copies also ride in the source's checkpoint batches until its
  first checkpoint ≥ C after the target's acknowledging checkpoint committed, and despawn tombstones `{EntityId,
  authority_epoch}` for 3C, so every checkpointed entity survives a whole-world crash (ADR-0008 §D4). A source
  believes a Refused only within 8 s [INVENTED] of its Offer, below this retention (rev 4.2); the limit applies to
  the target's own Refused and Defer frames, not to what the cell manager relays (rev 4.3). A Cell that despawns an
  entity no committed batch of it holds writes the entity's record once more in its next batch and the tombstone
  in the one after, so every entity a Cell held ACTIVE is in one of its batches before it disappears (rev 4.3).
  **C4** When Cell X is fenced, every worker returns its RTJ entries naming X with their Offer copies, and every
  entity it holds — ARRIVING, ACTIVE or OFFERING — that X's last batch names or whose proof or lineage names the
  fenced lease (rev 4.2).
- **C5 Safety** (TLA+, loom, chaos), restated in revision 4.2: **at most one honest Cell is ACTIVE for an entity,
  unless its holder equivocated — then a proof P1-P3 (A4) exists, the signer is fenced and the entity is swept — and
  no entity is lost.** A source that lets two targets accept without committing to both leaves at most one announced
  holder; the others are ARRIVING and are discarded (RES-20). The model includes a Byzantine holder (also "+1 with
  correct previous" and epoch inflation; as replacement and as reporter among ≥3 Cells), partial observers, message
  loss and a whole-world crash with a Byzantine checkpoint writer; chaos kills X at 0.5C and 0.9C after an arrival.
  An entity created < C before a crash and never transferred may be lost (RES-16); a handoff whose source dies
  within the Commit round trip may roll back to the source's last batch, and an entity whose holders die before
  any of them checkpointed it rolls back to the newest committed batch that holds it (RES-19; rev 4.3: A4
  "settled before closed" keeps that batch).
- **C6 Checkpoint validation and cold start.** `store` accepts a batch only from the current lease holder (fence
  floor), **only after the cell manager delivered that lease's sweep result** (rev 4.2), and only if every record
  passes A3: positions inside the writer's dilated leased bounds; an entity new to that Cell carries its proof at
  exactly *k* + 1 — a signed Offer naming the writer's lease or an earlier one of the same continuity, with its
  Commit once received and with a binding decision record if it carries a decision id; or a Resolve — or a fresh id
  from the writer node's block; an Offer copy carries its source's own proof; tombstones only for entities the
  same Cell's previous batch held; the batch tick is ≤ the store's world time + 1 s and below the horizon, the
  store's world time following the cell manager's frames, never the wall clock (rev 4.5, ADR-0012). The cm's sweep
  read of a fenced lease L also closes writes under L and gates every later lease until that lease's sweep result
  (rev 4.5, ADR-0003 rev 4.4). A failing batch is refused with a `repl` security event. **A new proof is not
  dead** (rev 4.3): a record or Offer copy new to the batch whose proof verifies but is dead is not a failure — the
  store leaves it out, commits the rest and names the skipped entities in its answer (a counter, no security
  event, no fencing); the Cell keeps the entity, reports it (C4) and writes it again under the sweep's Resolve.
  The store keeps a fenced lease's last batch until the cell manager closes it, which it does only when every
  entity that batch names is settled (A4). A cold start (any whole-world
  restart, crash or restore) recovers authority from the Raft-committed lease table plus each committed lease's
  latest validated batch and every fenced-lease batch still kept for an unsettled entity (rev 4.3); an EntityId in several batches is decided by pair evidence under A4's rules — a record at
  *k* + 1 wins over its source's record or copy at *k* with the Commit, or without it if the source's batch carries
  that very Offer copy; an uncommitted Offer never beats the source's own record — else by a cell-manager Resolve.
  Highest epoch never wins.

### 3.6 Framework-internal state (D11)

- **S1** One framework store per world, embedded in the data directory and run by `store`, the same implementation at
  every size (D2); no mode needs an external service. It exposes no SQL or owner schema (F5).
- **S2** It holds checkpoints, session records (session metadata; keys live in the secrets directory), lock records,
  KV, management accounts, the audit log and issuance counters; the ConsensusLog uses the same engine in its own
  directory. **S3** Secrets are never in it (§5.7).
- **S4** Writes are durable when acknowledged. In distributed mode store partitions are replicated so an acknowledged
  write survives the loss of its writer's host and of any one store host; ADR-0008 SHOULD reuse openraft (one voter per
  partition in a cluster of one) to keep one code path.
- **S5** ADR-0008 picks the engine (D10-checked), fsync and group-commit policy, partitioning and the openraft storage
  adapter, measured at N0 against C2 and P9; openraft is pinned exactly and its adapter gets Jepsen-style chaos before M3.
- **S6** `vn backup` takes an online consistent snapshot, without secrets unless `--secrets` (encrypted to an
  operator public key). `vn restore` runs on a stopped world and advances every id high-water mark and fenced-lease
  epoch past anything issued since the snapshot, so ids and epochs never go backwards; the cluster timeline is advanced
  like the counters (ADR-0008 §D6, 31.5 ticks/s; rev 4.5, ADR-0012). A tested restore gates M3.

## 4. Crates, targets, repository layout, C ABIs, C++ dialect

### 4.1 Layout and names (the single table)

Cargo packages `vn-*` (libraries `vn_*`), one workspace; C/C++ via CMake; "Hold" = on hold by D1 until Q-002.

| Path | Packages / targets | Lang | Milestone |
|---|---|---|---|
| root | `LICENSE-MIT`, `LICENSE-APACHE`, `SECURITY.md`, `deny.toml`, `rust-toolchain.toml` | — | M0; `SECURITY.md` M1 |
| `abi/` | `vn_adapter.h` (ADR-0005), `vn_client_core.h` (cbindgen), `vn_plugin.h`/`.hpp` (from `vn-idl`), tests | C11, C++23 | M1; plugin M3 |
| `core/` | `vn-types`, `vn-proto`, `vn-net`, `vn-repl`, `vn-spatial`, `vn-bus`, `vn-storage` (store engine and log storage, ADR-0008), `vn-mockworld`, `vn-seclog` (security-event writer, `vn:security/event` v1, threat model §9; rev 4.5) | Rust | M0-M1; seclog M2 |
| `server/` edge | `vn-relay`, `vn-gateway`, `vn-front`, `vn-egress`, `vn-assets`, `vn-voice` (deferred) | Rust | M1 relay, gateway; M2 front, egress, assets; M3 off-site relays, web pool |
| `server/` script | `vn-cell-worker`, `vn-services`, `vn-plugin-host` | Rust | M1; plugin host M3 |
| `server/` core | `vn-cell-manager`, `vn-ca`, `vn-auth`, `vn-store`, `vn-kv`, `vn-mgmt` | Rust | M1 (mgmt local socket); M2 kv; M5 network mgmt API |
| `server/` bins | `vn-server` (roles, supervisor, child modes); `vn-list` | Rust | M1; M5 |
| `runtime/` | `vn-runtime-core` (manifest, capabilities, scheduler, events, budgets, reload, §5.3 API), `vn-runtime-luau`, `vn-api` (generated), `vn-idl-ir` (API IR `api.json`, `@vn` tags, IR-driven validators; ADR-0006), `vn-receipt` (P6 receipts: minting and the reference verifier), `vn-plugin`, `vn-plugin-sdk`; `vn-runtime-wasm` optional later; `vn-runtime-v8` reserved, not built (D8) | Rust | M2; plugin M3 |
| `client/` | `core/vn-client-core` (one staticlib), `host/` (`vn::host`, `vn-mock-client`), `adapters/` (`vn-adapter-mock` cdylib, `vn-adapter-stub` C++, conformance) | Rust, C++23 | M1 |
| `client/` held | `shell/`, `overlay/`, `ui-cef/` (if ADR-0009 picks CEF), `adapters/vn-adapter-gtavi` | C++23 | **Hold** |
| `sdk/` | `api/` (WIT, `api.lock.json`), `types/`, `templates/`, `examples/` (non-normative), `guides/` (owner guides, e.g. `time.md`), `receipt/` (`@vinetwork/receipt` Node verifier; `vectors/` = `vn-receipt-vectors`, test-only, shared with `vn-receipt`), `mgmt/` (`vn:mgmt` operations catalogue, own train and lock, ADR-0007 slice A; `@vinetwork/mgmt` TS client slice D) | WIT, TS, Luau, Rust (vectors) | M2; receipt M2; mgmt M3 catalogue, M5 client |
| `tools/` | `vn-cli` (bin `vn`), `vn-idl`, `vn-tsc` (TS → Luau; pinned TSTL 1.37.3 fork + audited lualib; Node only at build time), `vn-luau-dap` (dev only), `vn-bot`, `vn-capture`, `vn-launcher`, `vn-updater`, `release/`, `ci/` | Rust; `vn-tsc` TS | M1 `vn`, bot; M2 idl, tsc; M3 dap, capture; M5 launcher, updater |
| `data/mockworld`, `tests/`, `deploy/` | synthetic map (G7); integration, sim, chaos, load, fuzz, conformance (P3-P9, adapters, ABIs); container, compose, k8s, systemd, windows-service, examples, hosting | TOML, Rust, C++ | M1+; hosting M3 |

`vn` subcommands: `new`, `build`, `check`, `verify`, `dev`, `deploy`, `world init`, `cluster enroll|voters`, `backup`,
`restore`, `admin` (incl. `top`, `store`, `kv`, `privacy`, `stop`), `plugin fuzz`, `doctor` (`--hosting`, `--exposure`).

### 4.2 C ABI headers: exactly three

1. **`vn_adapter.h`**: the Game Adapter ABI (mock, stub, later GTA VI adapters; ADR-0005).
2. **`vn_client_core.h`**: exported by `vn-client-core`, centred on `vn_core_pump`; `vn_net_*` is internal.
3. **`vn_plugin.h`**: server plugins, generated from the IDL: services, identity providers and hooks. A plugin runs in
   a plugin-host child by default over the same generated table; never loaded by clients.

No other C ABI without a chief-architect ADR; WIT components are not a C ABI.

### 4.3 C++ dialect (Q-015 pending, default kept)

C++23 compile mode (`/std:c++23`, MSVC ≥14.52 [CONFIRMED](https://learn.microsoft.com/en-us/visualstudio/releases/2026/release-notes,
2026-11-28); `-std=c++23`) with C++20 idioms plus `std::expected`, `std::to_underlying`, `std::unreachable`,
`std::byteswap`, `if consteval`, `std::move_only_function`; `vn::Result` = `std::expected`. Banned: modules, exceptions
or RTTI across `abi/`, coroutines in hook paths. Minimum libstdc++/libc++ (≥12/≥16) are [ASSUMED], pinned by M0 CI. Any
D3DX9 usage writes `#include <directxsdk/d3dx9.h>` (user rule; ADR-0001 §10).

### 4.4 Retired names

| Retired | Use |
|---|---|
| zone, `vn-zone`, CW, `vn-cellmgr`, `vn-transport`, `vn_api.h`, `vn-master`, entity directory | cell worker, `vn-cell-manager`, `core/vn-net`, `vn_plugin.h`, `vn-list` + `auth`, partition map + `AuthorityChanged` |
| `vn-script-*`, `vn-runtime-dotnet`, `vn-runtime-lua54`, CfxLua, converters, DB wrappers, facades, K0-K6 | `vn-runtime-*`; nothing else (D7, D9) |
| `vn-svc-{ledger,items,chat,presence,world}`, ledger, items, escrow, EscrowId, payouts, economy conformance | none: owner territory (D11) |
| `vn-persist`, persistence, SQL broker, `db.tx`, `vn:db`, `vn:econ`, `vn db migrate`, `vn db backup`, Postgres backend | `vn-store`/`store`, `vn backup`/`restore`; owner DBs via P7/P8 |
| `vn-admin`, `admin` role | `vn-mgmt`/`mgmt` (CLI stays `vn admin`) |
| `singletons.acquire`, `SingletonLease`, `holder: crew`; `@vn value-intent`; `kv.cluster` | `leases.acquire`, `Lease`, scene/entity holder; `@vn attest`; `kv` |
| state bags, resmon, population owners, wanted lock | replicated state records, resource monitor, ambient owners, gamemode lock |
| routing bucket, dimension, area layer, layer zone, layer-neutral space, per-Region layering, SpaceId as lease key | Instance, area set, layer group, shared interior, per-group layering, AuthSpaceId |
| `vn-server dev`, `vn-client-headless`, single-node WAL, `onEntityEnter`/`onLayer*`, "50k research gate" | `vn-server run`/`vn dev`, `vn-mock-client`, openraft, §5.5 names, 50k design target gated at M4/N6 |

## 5. Cross-cutting contracts

### 5.1 Resource sides

**`client`** (client core), **`sim`** (a cell worker's sim executor: synchronous access to its authority entities,
read-only ghosts), **`service`** (async only) and **`shared`** (pure code). VMs are executor-scoped (A6); with public
listeners every server executor runs in a script child.

### 5.2 Delivery semantics per API class

| API class | Delivery | Ordering | On crash / disconnect | Handler duty |
|---|---|---|---|---|
| Entity message `e.send` | at-most-once | FIFO per (sender, target), through handoffs | lost | — |
| Components, entity timers | migrate with the entity | — | last checkpoint (≤ C) | re-arm on `entity.arrived` |
| Replicated state records | last committed value (ADR-0004) | per record | may lose ≤ C | — |
| Resource service call | at-least-once, one CallId; **20 s deadline** [INVENTED], then no turn commits | one turn per key | retried until the deadline | dedupe on CallId (P3) |
| Plugin service call | at-least-once, CallId, same deadline | as declared | retried | plugin dedupes |
| HTTP (P7) | at-most-once; retried only if marked idempotent, with `Idempotency-Key` | — | lost | receiver dedupes |
| KV (P9) | durable on ack; single-key linearizable; dedupe on CallId | per key | unacked write may be lost | — |
| `cluster.publish` | at-most-once, rate-limited | per publisher, best effort | lost | tolerate loss |
| Client → server event | at-most-once, reliable within a session | per resource | lost | validate, authorise |
| Server → client event | reliable within a session | per resource | lost | re-sync on `player.joined` |
| Exports | synchronous in one executor | — | — | — |

The IDL declares each member's class (ADR-0006).

### 5.3 Generic primitives (D11)

- **P1 Typed, validated events:** IDL constraints (§5.13: range, max-len, finite floats, enums, `entity-id`, rate).
  Gateways validate client input before it reaches a Cell; hosts validate plugin arguments and results. Validation is
  not authorization.
- **P2 Delivery semantics** per class (§5.2).
- **P3 Idempotency keys** (rewritten in rev 4.4). Every at-least-once call carries a CallId (UUIDv7) and an attempt
  number; `vn.durableKey(parts…)` derives deterministic **owner keys** (lease key ‖ epoch ‖ slot gives at-most-once
  per lease and slot), passed as the call's `idem`. A retry is deduplicated or refused, never applied twice. Wire
  (rev 4.5, `spec/net.md` N-A1): `duplicate` and the claim-rate or full-table refusal are `ServiceReply` codes 16
  `DUPLICATE` and 17 `IDEM_UNAVAILABLE`, both final; an `idem` that is empty or equals the CallId's text form is
  refused at decode (one spelling per key); a gateway-relayed client call never carries one.
  - *CallId keys* (the default `idem`) need no durable record. The receiving host keeps each outcome in memory ≥10 min
    [INVENTED] (≫ the 20 s deadline) and answers a duplicate with it; it refuses a retry (attempt ≥1) of a CallId it
    does not remember (`BehindDedupeWatermark`, final). An explicit "not run" answer keeps the attempt number, a
    missing answer raises it; a host that loses a partition answers "not run" for the calls it had not started. KV keeps
    its per-resource CallId table with an eviction watermark (ADR-0008 §D7).
  - *Owner keys* (`idem` ≠ CallId; the call carries the key) get a durable record in the store before the effect,
    scoped (calling resource, target, key). The claim is the **last** check before the effect: after bus admission
    (B4, TD5, B12), the method lookup, `callers` and grants, argument validation, receipt verification and fence
    admission, so a call refused by any of them claims nothing. A key seen within its horizon is refused (`duplicate`,
    final; replaying the stored result is M3). Each calling resource has a non-evicting quota Q and horizon H
    (defaults 100,000 keys and 24 h; H ≥ 1 h [INVENTED, world config]) and a claim rate of at most (Q − B)/H with burst B
    = 1,000 [INVENTED], so its table cannot fill and no resource's claims refuse another's calls; over the rate a call is
    answered `unavailable` at once and not retried by the caller's runtime. A claim whose call is answered "not run"
    before its effect started is released. Claims are group-committed (one fsync per batch, at KV priority below
    checkpoints) and are part of backups. KV writes and lease calls take owner keys under the same rule; a host that
    does not implement it yet refuses an owner key (`invalid-arguments`) instead of deduping it as a CallId.
  - Plugins get the key as a typed field and dedupe in the owner's system; HTTP sends it as `Idempotency-Key`.
- **P4 Fenced leases.** `leases.acquire(key, {holder, ttlS, cooldownS?})` → `Lease{key, epoch}` or `Denied{until}`.
  - The holder is an engagement component: a **scene** (acquire with members pins the members present in the caller's
    Space) or one **entity** with its attachment group (one live copy of a persistent object). Crews, friends and other
    non-components cannot hold a lease.
  - The lease records **one active Space** (the acquirer's at grant); only the placer changes it, in the same step as
    it moves the whole holder component.
  - A **fenced operation** (`fence: lease` on KV writes, service and plugin calls and HTTP; IDL `fenced`) is admitted
    only if, at one linearization point in the lease authority, (key, epoch) is current, the actor is a member of the
    holder component and the actor's Space is the active Space. The **receiving host** requests admission for the
    TD5-bound actor (`store` for KV, the plugin host or service runtime for calls, `egress` for HTTP), never the
    caller's runtime. The lease travels with it; KV rejects stale epochs atomically with the write.
  - On `entity.arrived{reason: "recovered"}` the runtime re-checks an entity lease before scripts run and despawns a
    stale copy. The holder renews within `ttlS`; release or expiry starts the optional world-scoped cooldown.
  - Conformance: a holder forced across two Spaces attempts the same fenced operation from both under chaos, and
    exactly one succeeds; a stale entity copy never acts.
- **P5 Links and locks.** `links.set(kind, members, {ttlS})`, `locks.set(entity, kind, {ttlS, pauseOffline,
  restoreOnReconnect})`; kinds declared in data (hardness, TTL, cap, `unsplittable`, `no-nudge`, setters). Framework
  kinds `attach`, `combat`; gamemode kinds `scene`, `party`, `interaction`, `custom:<name>`. Acting on other players
  needs `links.others`, rate-limited per target. The placer honours them (L3, L4, L11) and reads affinity and
  role-balance hints (L0).
- **P6 Caller context.**
  - **Asserted:** the runtime attaches (resource, side, node, acting player or entity, SpaceRef, CallId, trace);
    receivers bind it to assignment (TD5). A compromised script child can assert the resources and players it hosts.
    Nested calls forward the inbound receipt; gateways attach one (audience = the target service) to
    `client->service` events too, and a service child asserts a player only with that player's receipt ≤30 s old,
    else the call is service-originated. A receiver exposes an acting player only as verified evidence (below).
  - **Attested:** for client events tagged `@vn attest audience=<plugin:<p>/<svc> | service:<r>/<svc> |
    https://<host>>` the session's bound gateway (T12) issues a receipt (envelope v2, rev 4.4): an Ed25519 signature by
    its own receipt key over (world, gateway, session, PlayerId, **declaring resource**, event type, audience, payload
    digest, gateway `attest_seq`, tick, UTC `exp` ≤30 s [INVENTED]). The event type is the event's schema id
    `<ns>:<name>/<interface>.<record>`. **Package rule:** a resource's own WIT package is `<ns>:<name>` with ResourceId
    `<ns>-<name>`, and every schema id a resource declares (events, components, state records, services) lies in that
    package; the world loader refuses a resource that declares one elsewhere or twice, and the gateway never signs for
    such a declaration, so event ids are unique per world and name their resource. The gateway signs the resource under
    which it found the event, never one derived from the id. A call that spends the receipt also carries the attested
    event record (≤512 B [INVENTED]).
  - **Verification, before invoking** (the plugin host, the service runtime, or owner backends with the SDK's
    reference verifier): the key set `auth` signs under a per-world attestation root that owners pin (keys rotate
    daily); signer = the session's bound gateway; declaring resource = the resource of the event type's package;
    audience = self; event type = the callee's `receipt=` event (an owner backend names the one it accepts); `exp`;
    single use per (gateway, session, `attest_seq`), refusing receipts older than the verifier's start unless its
    replay cache persists; the payload digest recomputed from the carried record; and every argument bound by
    `receipt-bind(...)` (ADR-0006) equal to its attested field. The callee gets the verified player and event
    (`ctx.attested`) and acts only for that player.
  - **Key-set freshness** (rev 4.4). The set's `version` is its signing instant in UTC ms, strictly above every version
    signed before; `auth` re-signs it at least every 60 s and at once on any change. Verifiers re-fetch ≤60 s, refuse a
    set not newer than the installed one or older than 10 min [INVENTED, owner-configurable ≤1 h], and refuse receipts
    (`P6.keyset_stale`) while their installed set is older than that. Owner backends persist the highest version they
    installed; a verifier that does not may, after a restart, accept a set up to 10 min old.
  - **Evidence, without spending** (rev 4.4). A receipt carried to a function that does not spend it proves only its
    player: the receiving host runs every verification check except audience, event type and single use, records
    nothing, and raises no event for a foreign audience. The service runtime and the plugin host set the callee's
    `ctx.player` and `ctx.session` only from a receipt that passed the spend or the evidence check and names the
    asserted player; otherwise they strip both, and a failure no honest call chain produces also raises
    `val.attest_invalid` (rule `P6.evidence`). Nothing else a caller sends sets an acting player at a receiver.
    **Failure classes** (rev 4.5): forgery class (raised) = malformed envelope, wrong world, bad signature under a
    known key, wrong declaring resource, foreign player, lifetime above 30 s, digest mismatch; counted only (refused,
    no security event) = expired, moved session, no or stale key set, and **unknown gateway key** — a key announced
    moments ago can reach a receipt before a verifier installed the set that carries it, so an honest player must not
    be raised for it (a sustained rate is an operator metric).
  - **Gateway key liveness** (rev 4.5 [INVENTED]): `auth` drops a gateway's receipt keys when the gateway has not
    announced for 45 s (announce every 10 s), and at once on its deny-listing; 45 s ≥ the receipt lifetime (30 s) +
    one announce period + the 2 s skew, so a receipt never outlives its key while its gateway is honest and silent.
    Announces are rate-limited (4/s per gateway; ≤4 new keys per 5 min; ≤2 keys per gateway; ≤512 gateways).
  - **Bound:** a compromised child can spend only receipts it received, once per audience, within `exp`, on calls whose
    bound arguments equal what the player sent; `vn idl lint` makes every unbound argument an explicit owner choice.
    Owners choose what to require.
- **P7 HTTP:** a per-resource destination allow-list under §5.12; connections opened by `egress`, never by scripts.
- **P8 Plugin services.** Plugins (`vn_plugin.h`) provide IDL services, identity providers and hooks. A resource calls
  one only with the world-config grant `plugin:<plugin>/<service>[#<method>]`. The plugin's signed manifest declares
  what it provides and needs (egress destinations, `net.direct` for drivers that open their own sockets, its data
  directory, its secrets), and the plugin host enforces it; plugins receive caller context and the host-verified
  `ctx.attested` (P6); `ctx.player` and `ctx.session` come only from a receipt the host verified (P6 evidence), so a
  plugin that acts for a player on a mutating call uses `receipt=` and `ctx.attested`. A plugin worker maps no new
  executable memory after its last load (sealed, ADR-0013) unless its signed, approved manifest declares
  `exec_memory`; the plugin host reads no resource files (rev 4.5). Code that must not share a
  principal with co-hosted code runs with `isolation = "dedicated"` in its own child (TD5 interim: refused until its
  gate).
- **P9 KV.** One namespace per resource: get, set, delete, compare-and-set on a version, paged prefix list; keys
  ≤256 B, values ≤16 KB, 64 MB and ≤200 writes/s per resource with a 2 s burst [INVENTED, config]. Single-key only, so
  no lock spans a script yield. Durable on ack; a fair per-resource write queue below checkpoint priority (conformance:
  a hostile resource at its limits keeps checkpoint and other-resource p99 in budget). Async on sim and service, absent
  on clients; cross-resource access needs `kv:<resource>/<prefix>:r|rw`; owners MAY disable it.

### 5.4 Lease authority, node sessions and keyed services

- The cell manager is the single authority for cell, partition and fenced leases.
- **Node sessions:** a 1 s heartbeat renews all of a node's leases; TTL 5 s; a node unacknowledged for 4 s fences
  itself; reassignment ≥6 s after the last acknowledged heartbeat [INVENTED]. The self-fence runs on local monotonic
  time (until M3 on world time, safe while slew < 21 % [computed]); the cell manager reassigns only after 6 s of its
  own continuous liveness (rev 4.5, ADR-0012). A cm-initiated fence of a live holder (ADR-0003 §D3 rev 4.4) is
  re-granted no earlier than 6 s after the end committed, and the holder drops the Cell on its map mirror.
- **ConsensusLog:** grants, revocations, expiries, partition-map and layer-table changes, membership, high-water marks
  and fenced-lease grants; never renewals. At 50k: ≤1,000 appends/s; placer decisions ≤1,000/s from memory; fenced
  checks ≤2,000/s as linearizable reads [INVENTED].
- **Keyed services:** P partitions (1024 [INVENTED], fixed at first deploy), key → stable hash mod P, one non-reentrant
  activation per key on the partition holder, routed by the replicated partition map. Methods declare allowed callers.

### 5.5 Lifecycle hooks

Same strings in TypeScript (`on("entity.leaving", fn)`) and Luau (`vn.on(...)`).

| Hook | Where | Payload / rule |
|---|---|---|
| `entity.spawned` / `entity.despawned` | sim | first creation / `{reason}` |
| `entity.leaving` | old executor | `{to, reason: handoff \| space \| unload}`; synchronous ≤2 ms |
| `entity.arrived` | new executor | `{from, reason: handoff \| space \| recovered \| reload}` |
| `entity.spaceChanging` | old executor | `{to, cause}`; advisory ≤2 ms, no veto |
| `entity.spaceChanged` | destination | `{from, to, cause: edge-cross \| rebalance \| voluntary \| drain \| overload \| interior-enter/exit \| instance-enter/exit \| teleport}`; real Space changes only |
| `space.closing` | sim, service | `{space, deadline}` when DRAINING starts or an interior copy or Instance closes |
| `player.joined`, `player.left` | sim, services | once per session |
| `area.enter`, `area.leave` | sim | subscribed sets, ~2 Hz |
| `resource.start/stop/beforeReload` | all | `beforeReload` returns ≤64 KB |
| `connection.request`, `connection.waitlist` | one service or plugin handler per world | J3, J4 |

Cells never surface: a Cell crash or A6 restart is `entity.arrived{recovered}`. `space-change=drop` components are
removed only on real Space changes.

### 5.6 Hot reload

- **Dev:** change → compile → stop → fresh VM → start → batched `entity.arrived{reload}`; components and timers kept;
  net events queued ≤500 ms; target < 1 s.
- **Cluster deploy:** every node downloads and verifies signatures and, for prebuilt third-party TS bundles, the
  operator-signed `vn verify` attestation in `resources.lock` (no attestation → refused; nodes never need Node);
  compiles inside script children; then a schema diff: append-only → rolling switch (mixed versions ≤30 s, readers
  N and N−1); incompatible → epoch switch at a tick barrier with `migrate()`.
- Clients prefetch and switch on a signal; the previous version stays prepared 15 min; capability escalations need
  re-approval.

### 5.7 Connect tokens, issuers, keys and secrets

- **T1** `auth` alone issues connect tokens and resume tickets. **T2** `vn-list` and central identity services hold no
  world keys; a central identity MAY issue Ed25519 assertions (ADR-0007).
- **T3** Token keys are per world (per gateway group where possible), rotated daily with overlap, then destroyed; no
  forward secrecy, documented (S-NC). **T4** No privileges in token user data; `Hello` is checked against the `/join`
  record. **T5 Proof-of-possession resume.** `/join` registers a per-session Ed25519 resume public key, covered by the
  identity proof (J1); `/resume` signs (ticket_id ‖ WorldId ‖ a single-use `auth` nonce ‖ the next key) with the
  current key. No resume secret ever transits `front`, and `front` cannot substitute a key. Tickets are single-use,
  sealed with a separate key that the runbook rotates (outstanding tickets void) when `front` is suspect. Residual:
  TMR-6 (§9).
- **T6 Relay addresses.** Tokens list relays, never gateways: the top three of the account's pool by
  `HMAC(k_sel[epoch], PlayerId ‖ relay_id)`; new or low-reputation accounts use a probation pool rotated per wave; under
  attack `RelaySet` goes only to the attacked relays' sessions, in groups with disjoint replacements, with attribution
  logging. Honest cost: ≈6.6 aged accounts learn a pool of 8 relays (11.7 for 12), so reserves are sized for
  attribution and reputation rests on validated play (ADR-0007). A cluster of one without an off-site relay publishes
  its IP: `vn doctor` warns and the docs say it is not DDoS-resilient.
- **T7 Failover.** Token address *j* reaches the gateway ranked *j* by `HMAC-SHA-256(k_gw, nonce ‖ gateway_id)`; relays
  hold only `k_gw = HKDF(k_epoch, "gw")`; `k_sel = HKDF(k_epoch, "sel")` stays in `auth`. ≤3 pending entries per token.
  After gateway loss, reconnect goes through `auth` (resume → fresh token; bursts ≥5,000 issuances/s, ≥2,000
  handshakes/s). Relay loss MUST NOT require re-authentication.
- **T8 Issuance:** ≤2 unexpired tokens per (account, world); per-account and per-IP `/join` limits; a reserved share for
  accounts with history; token history ≥ 2 × issuance rate × lifetime, alert at 50%.
- **T9 REBIND.** A REBIND creates only a candidate path; until it echoes a fresh challenge, bytes to it are ≤3× bytes
  from it (S-QUIC), at relay and gateway. The relay opens the route ticket and keeps ≤1 provisional flow per (session,
  gen): newer replaces older, a full table evicts the oldest unvalidated flow, over-rate tickets are dropped before
  forwarding. The gateway rate-limits per session_id before AEAD work (token bucket 3 per 5 s [INVENTED], counting
  promotions); a newer REBIND (higher keep-alive sequence) from another address or relay supersedes a pending
  candidate. Tickets carry `gen`; liveness needs a per-path echo token. M3: Attack F (3× bound) and Attack E′ (one
  ticket sprayed during Attack C: ≥95% of the flooded relay's sessions validated within 5 s without `/resume`).
- **T10 Deny lists:** only post-validation failures, only for new requests, never against a live flow; keyed by
  (IP, port) or account/session, never a bare CGNAT IP; ticketed REBINDs of live sessions exempt; prefix limits scale
  with live sessions.
- **T11 TCP 443 and certificates.** Passthrough only on a `web` relay pool disjoint from main, probation and reserve;
  game relays never appear in DNS (`vn doctor` checks). `front` certificates only via ACME DNS-01 or operator PKI, with
  CAA `accounturi` and `validationmethods=dns-01` (S-CAA); relays never forward port 80 or ALPN `acme-tls/1` (S-ALPN).
  PROXY v2 is accepted only on internal listeners from relay-link or gateway streams. Passthrough allow-map entries and
  `/join` rates are tagged and capped per carrying relay.
- **T12** `auth` binds exactly one gateway per session; a later SessionBind is refused without a security event.
- **T13** (rev 4.5, ADR-0012) Wall time is used only at the credential boundary: token, ticket, receipt and certificate
  checks read the current wall clock with explicit skew (tokens and receipts 2 s, certificates back-dated 60 s);
  `auth`, gateways and verifiers need wall clocks within that skew, which the cell manager measures (`vn doctor`).

| Key / credential | Holder | Rotation |
|---|---|---|
| Connect-token key | `auth` + one gateway group; an edge accepts ≤4 at once (its own, `auth`'s current, prepared, previous; rev 4.5 [INVENTED]) | daily, overlap, destroy |
| Resume-ticket key; per-session resume keys (Ed25519) | `auth`; the client (`auth` keeps the public key) | daily and on `front` suspicion; each `/resume` |
| Route-ticket key | `auth`, gateways, relays | daily |
| `k_epoch` → `k_gw` (relays, gateways), `k_sel` (`auth`) | `auth` | per relay epoch |
| Relay-link keys | one mTLS session (TLS exporter) | per session |
| Receipt keys (Ed25519); key set signed under the per-world attestation root (owners pin it) | one gateway; `auth` | daily |
| Session-signed resource list (Ed25519) | `auth` | with token keys |
| Root CA (offline) → intermediate (`ca`) → node certificates ≤24 h, child certificates per spawn | operator, `ca` | per certificate |
| Enrollment tokens | `ca` | single-use, ≤15 min |
| HTTPS certificates (`front`; `mgmt` after ADR-0007) | `front` (T11) | operator |
| Publisher keys (Ed25519, DSSE over RFC 8785); operator build key (provenance, attestations) | publishers, operators | publisher |
| Release keys (TUF offline root/targets, online snapshot/timestamp, Authenticode HSM) | release team | per TUF |
| Plugin secrets (e.g. an owner's DB credentials) | that plugin's host child | operator |
| Wire-id permutation key | gateways | world lifetime |
| Client compile-cache MAC key | client install | per install |
| Management accounts (passkeys, recovery codes hashed in the store) | `mgmt` | operator |

**Secrets** live in a separate directory (0700/0600; Windows ACL) with one subdirectory per child
(`secrets/plugins/<id>/` per plugin), readable only by that child's identity (TD4 per-child separation); never inline
in config, environment or argv (`vn doctor` refuses them). Token and route keys are generated per boot where rotation
allows.

### 5.8 Telemetry and data protection

Product telemetry is opt-in, default off; the framework never phones home (D3). Security and anti-cheat logging is
mandatory, held by the operator, who controls framework and owner data (guidance: Art. 6(1)(f) with Recital 49,
S-GDPR). Minimised: pseudonymous per-world ids, no AccountIds or IPs as metric labels; privacy-protective defaults of
IPs truncated after 30 days and raw security events kept 90 days [INVENTED], which the operator (the controller) MAY
extend with a recorded justification (e.g. a legal hold) that `vn doctor` reports. Captures per incident only (≤14
days, never voice or keys); crash dumps opt-in and scrubbed; client error reports are a capped, rate-limited IDL event
with fuzzed ingestion and escaped logs. The project ships a privacy/DPA template, erasure tooling for framework-held
data and a 72 h breach runbook; the security event schema is in `spec/threat-model.md`.

### 5.9 Time dilation

Rejected: owner clients simulate in real time and time-scaling GTA VI is [UNKNOWN]. `vn.time.now()` is world time
(§2.5; rev 4.5, ADR-0012): monotonic, approximately real-rate, not counting downtime, skipping ≈30-60 s at a world
restart; persisted real-time deadlines use `vn.time.wall()`, the wall clock.

### 5.10 Script CPU and memory budgets (single source; all [INVENTED])

- Sim executor per 33.3 ms tick: engine ≤5 ms, scripts ≤8 ms aggregate, tick p99 < 15 ms.
- Budget classes: ceiling light 0.25 / standard 1 / heavy 4 ms (1 s average per tick); reservation 0.01 / 0.04 /
  0.25 ms; reservations per executor sum ≤8 ms; above 8 ms aggregate, work above reservation is deferred, then
  throttled. Per-entry deadline min(4 × ceiling, 8 ms); 3 kills in 60 s suspend the resource on that node.
- Host work and allocations are charged to the caller; an unenforceable deadline escalates to an executor restart; CPU
  is also accounted per triggering client.
- Service executor: 250 ms CPU per entry plus the 20 s deadline. Client: 2 ms per frame soft, 8 ms per entry hard.
- Memory per sim executor: 768 MB script heap; per resource 16 / 64 / 256 MB ceilings, 1 / 4 / 32 MB reservations; a
  cell worker ≤1.2 GB; past 90% the resource furthest above its reservation stops; every process has an OS memory limit.

### 5.11 Inbound per-client caps

≤60 pps and ≤16 KB/s per client (2 s burst); OWNER/INPUT ≤8 KB/s; `@vn attest` events ≤2/s; 10 s sustained excess →
kick and security event. Reliable client messages ≤16 KB; no client BULK; ≤2 reassemblies per channel, 2 s timeout,
reorder window ≤64, gateway-wide reassembly cap. Pre-handshake limits are ADR-0002's.

### 5.12 Capabilities, client ceiling and dynamic code

- Resources request capabilities; operators grant them in world config; escalations need re-approval.
- Clients have a project ceiling compiled into the signed build: never raw invoke or natives of the file/system,
  network, online/account/social, save-data and telemetry classes. Microphone, clipboard, open-URL and screen capture
  need a consent prompt (topmost, 500 ms input ignore, deliberate confirm, script UI dimmed) and an indicator. Clients
  run only signed listed bundles, never eval or server bytecode.
- **`script.eval`:** never on clients; in production only for first-party provenance (TD2) and never with `http`.
  Eval'd chunks get only pure modules unless the manifest lists operator-approved `script.eval.grants`, never including
  `http`, `plugin:*` or `script.eval`. `vn check` flags eval arguments derived from net events, exports or service
  results; the `http` exclusion extends to declared dependencies and callers (residual RES-14).
- **`http`:** destination allow-list, HTTPS by default; `egress` resolves, validates and connects to the validated
  address; redirects off or re-validated per hop; private, loopback, link-local, multicast, cluster and store addresses
  refused, including `::ffff:0:0/96`, `64:ff9b::/96`, `2002::/16`. Plugins MAY reach approved private destinations.
- No V8 in any client (D8); a server V8 host is a reserved name until ADR-0004's trigger, then needs a Q-025 owner. Dev
  client builds allow raw invoke only to local resources. No server-streamed native game assets without a fuzzed
  validator.

### 5.13 Input validation in the IDL

`@vn range=min..max`, `@vn max-len=n`; floats in `client->*` events are finite unless `@vn allow-nonfinite`; enforced
before dispatch. Every first-party `client->*` schema gets a hostile boundary fuzz test; plugin calls and results pass
the generated validators, and `vn plugin fuzz` runs a generated harness per entry point.

### 5.14 Fault isolation, quarantine and fuzzing

Mechanism: ADR-0001 rev 4 §4 I0-I5 (panic-free ingress, `catch_unwind` per gateway item, script entry, Cell tick and
service turn, A6).
- **Q1 Attribution stack:** the session of the input being applied, the entity being processed, and the last writer
  session of each touched component; post-input faults are attributed to those sessions.
- **Q2** Quarantine is per session: disconnect, security event, exponential rejoin delay (1 → 4 → 16 min …, cap 4 h,
  decaying after 24 h clean [INVENTED]); escalation needs the same **normalised digest** (content without sequence or
  time fields).
- **Q3 Unattributed faults** quarantine nobody at first. Repeats count only digests from ≤3 sessions and need the same
  session in both ticks; after 3 faults in one Cell in 10 min the sessions present in all 3 ticks are quarantined; ≤4
  sessions per fault pair without operator confirmation [INVENTED].
- **Q4 Poison:** faults on one entity or record attributed to ≥2 sessions quarantine the data (frozen or despawned,
  alert) and reverse those sessions' escalation.
- **Q5** Crash rings are untrusted input (fixed records with CRC, fuzzed decoder), read by the cell manager in every
  mode; only sessions the assignment says the dead child hosted are eligible.
- **Q6 Scoped safe mode:** ≥3 aborts in 10 min attributed to the same resources or child kind freeze only those;
  aborts of already-quarantined accounts never count; world-wide safe mode only when a core child crash-loops;
  probation accounts have a fault budget (ADR-0007).
- **Fuzzing:** continuous; release gate ≥24 h per target and no new crash for 7 days; 60 s PR smoke. Targets include
  Luau compile + run, bus and control-plane decoders, generated validators, plugin entry points, placer inputs, REBIND,
  crash rings, KV requests, receipts, connection-hook messages and cards, error reports.

### 5.15 Host-agnostic operation and DoS features (D3)

- No provider API or managed product in core; integrations are optional plugins outside the core tree; no provider
  recommendations. No mode needs an external service (store, openraft, `front`, management accounts are built in).
- Servers: Linux x86_64/aarch64 and Windows x86_64 (full suite); macOS developer tier. Accelerators (`recvmmsg`/GSO,
  XDP, io_uring) are optional. Benchmarks gate on bare metal; VM, container and Windows profiles are reported.
- **DoS features:** disposable relays hiding gateways; off-site outbound-dialled relays from M3 (no inbound site port);
  the `web` pool (T11); cheapest-first admission; attack-mode allow-maps of prefixes that completed `/join` in the last
  60 s (per carrying relay); per-IP limits, per-prefix only under attack; no unauthenticated UDP query endpoint; no
  player IPs to players. `vn doctor` warns when public DNS or tokens point at a core host. Floods beyond all relay links
  need upstream scrubbing of the operator's choice.
- **Egress residual:** the site's egress address is discoverable (relay links, `http`, ACME, the engine watch);
  `egress` MAY route through a relay; `vn doctor --exposure` lists direct paths (RES-9).
- Delivery: archives, an OCI image, generic manifests; config files plus non-secret environment overrides.

### 5.16 Clean-room, licence and legal (D9, D10)

- Dual **MIT OR Apache-2.0**. Dependencies follow ADR-0001 rev 4 §11, enforced by `deny.toml`, npm and vcpkg checks and
  a release check of every binary's dynamic dependencies.
- **GPL-\* and AGPL-\* are denied in any form**: vendored, linked statically or dynamically, loaded or required at run
  time (npm, vcpkg, system packages). **LGPL-\*** only as an unmodified, dynamically linked system library with an ADR
  and the human's approval each. Platform and compiler runtimes: ADR-0001 rev 4 §11 (glibc is its recorded LGPL entry;
  GCC Runtime Library Exception code is compiler output).
- No code from GPL gamemode frameworks (ESX, QBCore, Qbox, ox_inventory) in any form, quoted config lines included.
- **D9:** no converter, DB wrapper, facade or CfxLua runtime, ever. FiveM, RageMP and alt:V are clean-room API design
  references only: no copied code, docs, product or command names, or marks (§4.4). FiveM's code is Take-Two property
  under the Creator Platform licence (S-CFXL).
- No Leonida geodata before legal review; entitlement only through licensed APIs (Q-021, ADR-0010); `vn-loader` (on
  hold) refuses to run beside the official online mode or its anti-cheat and ships no anti-anti-cheat code. No world
  depends on a project-run service.

### 5.17 TypeScript compiled to Luau (D5, D8)

- One VM family: `vn-tsc` output runs on the Luau host on server and client.
- The dialect is a documented subset; ADR-0004's X1-X15 list (byte strings, no Date/RegExp/BigInt/Proxy, patched `%`,
  JS number formatting, 200-local lint, host promises, …) is **pending the human's acknowledgement**; "number semantics
  match JS" is withdrawn (S-TSMOD). A differential suite runs `shared` tests under Node and Luau and fails on divergence.
- Deterministic build: inputs plus the digests of `vn-tsc`, TypeScript 6.0.2, lualib and `@vinetwork/types` give
  byte-identical Luau; the manifest records the four digests; `vn verify` recompiles and compares; unknown lualib is
  refused; third-party TS is compiled from source by default, and prebuilt bundles need the attestation (§5.6).
  Toolchain via npm with provenance pins until M5, then the TUF SDK channel.
- Caps [INVENTED]: ≤1 MB per module, ≤16 MB per bundle, nesting ≤200, client compile ≤2 s per bundle; bytecode never
  accepted from outside (S-LUAUSB).
- Servers compile only inside script processes, in memory, with no shared persistent bytecode cache; clients keep a
  per-user cache MAC'd (HMAC-SHA-256, per-install key, over source hash, Luau version, flags and bytecode).
- Continuous fuzzing of Luau compile + run of hostile source is a condition.

### 5.18 Management API, CLI and metrics

- The framework ships the management API (`mgmt`), the `vn` CLI and metrics; admin panels are owner or community
  software on the API. Scope: status, resources (start, stop, reload), sessions (list, kick), placement powers
  (force-move, spectate, freeze), DoS deny lists, backups, config reload, logs, `vn admin top`. Bans, whitelists and
  priority are owner policy (§5.20).
- **Before ADR-0007:** only `vn admin` over a local socket (0600 Unix socket; on Windows a pipe admitting the world
  account and Administrators, no child identity), authorised by peer credentials; no network listener.
- **After ADR-0007:** network API with built-in passkey accounts and recovery codes (OIDC optional), RBAC, step-up for
  placement powers and mass actions, tamper-evident audit. ADR-0007 MUST be accepted before any public M3 world.
  Placement powers and mass actions are audited from M1.
- Metrics and traces: a 0600 UDS by default, or loopback with a bearer token; every local HTTP endpoint checks a
  Host-header allow-list and serves no CORS; non-loopback binds need TLS and authentication.

### 5.19 Security process and operations deliverables

| Deliverable | Owner | Gate |
|---|---|---|
| `SECURITY.md`, `security.txt`, 90-day disclosure, advisory/CVE process | security-engineer + tooling-engineer | M1 |
| `spec/threat-model.md` v0: assets, domains, attacker classes, event schema, bounds for every §9 residual | security-engineer | this round; precondition of the round-4 T4 sign-off |
| Daily engine watch (Luau, vn-tsc/TSTL, lualib, TypeScript 6.0.2, mlua, openraft, wasmtime/CEF if built); issue within 24 h; owners per Q-025 | tooling-engineer | M2 |
| Runbooks: DDoS, key compromise (token, resume, route, receipt, CA, publisher, TUF), node or child compromise, resource backdoor, store restore, GDPR 72 h | security-engineer | M3 |
| `vn backup`/`restore` with a tested restore and off-site copies | server-engineer (ADR-0008) | M3 |
| `vn-list` delisting via `server-floor.json` or the dev profile | tooling-engineer | M5 |

### 5.20 Identity and connection flow (D11)

- **J1** Identity providers are pluggable through an IDL interface, built in or from plugins: built in are
  `device-key` (a client-held Ed25519 key per install and world) and `oidc` [INVENTED choice]. Owners choose which are
  enabled; `auth` maps (provider, subject) to an AccountId and a per-world PlayerId. Every proof binds a single-use
  `auth` nonce, the world audience and the session's resume key (device-key signatures over nonce ‖ WorldId ‖ key;
  OIDC `aud` and a `nonce` derived from them), so a proof seen at `front` can be neither replayed nor re-bound (T5).
  Entitlement is [UNKNOWN] (Q-021).
- **J2** `/join` order: identity → issuance caps → capacity (J4) → owner hook (J3) → token. Everything answers at login
  over HTTPS; nothing waits in-world.
- **J3** One `connection.request` handler per world (service method or plugin) receives the PlayerId, the claims its
  `identity.claims` grant allows (IPs only with `identity.ip`), the client build and a deferral handle, and answers
  accept, deny{message} or defer{message}; deferrals MAY update the message and end within 5 min [INVENTED]. Messages
  are plain text ≤512 B or a schema-validated card rendered by the client core (no HTML, no script). A configured hook
  that fails or times out (20 s) denies with a retry message unless the owner set `fail = open`.
  **Configured** (rev 4.4): world config `[connection] hook = "<resource>" | "plugin:<id>" | "none"` names the one
  handler of `connection.request` and `connection.waitlist`, and `auth` decides from that config alone, never from a
  script child's answer. A named handler is **required**: the world refuses to start, and a reload is refused, while
  it is not loaded, has no service side (or is no loaded plugin providing the hooks) or lacks the `connection.hook`
  approval; at run time its absence (not started, failed, never registered, its child down or restarting) is a failure
  of a configured hook and meets the fail policy. Only the named handler can register. `hook = "none"`, or no key while
  no loaded resource requests `connection.hook`, admits every identity without step 4 and emits
  `auth.hook_unconfigured` at start and at every config reload; no key while a loaded resource requests
  `connection.hook` refuses to start. Grant keys under `[resources.grants]` must name a loaded resource and known
  capabilities, else the world refuses to start. `vn doctor` checks each rule.
- **J4** A full world answers `DENIED{world_full, retry_after}` and the client retries with backoff and jitter. With an
  owner `connection.waitlist` hook the join is deferred at login and the hook orders admission; an admitted player holds
  a reservation for ≤60 s [INVENTED]. Never an in-world queue.
- **J5** Accounts, whitelists, bans and priority are owner policy in J3/J4; the framework keeps only DoS deny lists and
  session kicks.

## 6. Build order

| Milestone | Scope | Exit criteria (ADRs refine) |
|---|---|---|
| **M0** Foundations (Phase 0) | skeleton, CI tier 0, licence files, SPDX, `deny.toml`, dynamic-dependency check; this sheet accepted | CI green; seeded D3DX9-include, architecture and licence violations fail |
| **M1** Cluster of one + mock client (Phase 1, N0) | minimal supervisor; core children (one-voter cell manager, `ca`, store, auth, local-socket mgmt); edge child; ≥2 cell workers, services; checkpoints and RTJ; static Cells with layer groups (base Space only); A3 rules; attributed quarantine; `vn-mock-client`, `vn-bot`, `SECURITY.md` | 200 bots at tick p99 < 15 ms; seeded Cell panic quarantines only the attributed session; child abort recovered with ring attribution; cell-manager, store and auth child kills recover within RTO, and a supervisor kill leaves no orphans; serialize-always green; RTJ chaos: 0 duplicate, 0 lost; an entity with ≥3 transfers outside a gateway's subscription routes correctly on return without a security event; a "+1 with correct previous" claim without a link and a poisoned checkpoint batch capture nothing, and a whole-world power cut loses no checkpointed entity (C6); the trace-replay tests of H6-1…H6-12 green (ADR-0003 rev 4.2; decision binding with M2); store latency measured |
| **M2** Scripting and primitives (Phase 2) | Luau and TS both sides; IDL codegen; hot reload; P1-P7, P9; `device-key`, `oidc`, J3/J4 hooks; `front`, `egress`, `assets`; production layout with the fail-closed self-test; deterministic `vn-tsc`, `vn verify`, attestations; Luau fuzzing; TS differential suite; backup/restore | example gamemode in both languages on both sides; reload < 1 s; hostile-client fuzz clean; A6 test; primitives conformance (P4 split holder, stale copy, P9 hostile resource, replayed/expired, substituted-argument, cross-audience and foreign-gateway receipts); resume-proof negative test; I5 escape tests incl. sibling probes on Linux and Windows, "no Landlock, single uid" refuses public exposure; I5 overhead ≤10% tick p99 [INVENTED] |
| **M3** Distributed (Phase 3, N1-N3) | multi-host bus, role-bound enrollment, child-certificate revocation; store replication; off-site relays, web pool, DNS-01/CAA checks; T9; plugin hosts and P8; tenant separation, `vn doctor --hosting/--exposure`; runbooks, tested restore; Raft-adapter chaos; TLA+ (partial observers, loss, Byzantine holder, also as replacement and as reporter among ≥3 Cells; rev 4.2, 4.3 and 4.4 rules on by default; liveness of the relay and of sweep results); cross-host cluster time (ADR-0012 D5 horizon, D6 anchor and correction; rev 4.5); sealed plugin workers (ADR-0013) | 2,000 bots per box; 10k on a small cluster; 0 duplicate and 0 lost entities in 10^6 transfers under chaos; Attacks C, E′, F pass in both modes; ADR-0007 accepted before any public world; ADR-0012 T1-T9 pass; no Windows child-layout world before ADR-0012 F3 |
| **M4** Layers and 50k (N4-N6) | placer, layers, drain, group-edge attachment, deferred admission, predictive approach placement, split/merge, 3-voter HA | 2k/5k crowds layered with no queue; L10 within budget for the worst crosser class; L13 within V7(c) budgets; 50k bots in one world: design target, benchmark-gated (no GTA platform has exceeded 2,048 slots) |
| **M5** Platform (Phase 4) | network management API (ADR-0007), `vn-list` delisting, launcher + TUF updater + SDK channel, voice ADR | launcher → browser → join with `vn-mock-client` |
| Hold (Phase 5) | GTA VI adapter, shell, overlay, UI | only after Q-002 (D1) |

## 7. Sources verified for this sheet

| Id | Fact | Source |
|---|---|---|
| S-GW2 | GW2 megaserver: map copies, weighted placement by party, guild, language at map entry | [CONFIRMED](https://www.guildwars2.com/en/news/introducing-the-megaserver-system/, fetched 2026-11-28) |
| S-WOW | WoW Classic layering: grouped/fighting players kept, forced moves only at a layer's maximum, off-peak retirement stopped, progress aggregated against hopping | [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/update-on-the-battle-for-ashenvale-and-layers-12142023/1742396, fetched 2026-11-28) |
| S-WOWS | Retail sharding: "players may notice NPCs momentarily disappear" | [CONFIRMED secondary](https://warcraft.wiki.gg/wiki/Sharding_(term), verified 2026-11-28) |
| S-SL | Second Life region crossing is "a rather brittle operation" | [CONFIRMED](https://wiki.secondlife.com/wiki/Region_crossing, verified 2026-11-28) |
| S-TSMOD | TSTL maps `%` to floored modulo; promise and 200-local caveats (Luau parity [ASSUMED]) | [CONFIRMED](https://typescripttolua.github.io/docs/caveats, verified 2026-11-28) |
| S-CFXL | citizenfx/fivem is Take-Two property under the Creator Platform licence; only listed directories LGPL-2.0 | [CONFIRMED](https://github.com/citizenfx/fivem/blob/master/LICENSE, fetched 2026-11-28) |
| S-RAFT | openraft 0.10.1 (2026-11-19, MIT OR Apache-2.0): `initialize`, `add_learner`, `change_membership`, `transfer_leader` | [CONFIRMED](https://docs.rs/openraft/0.10.1/openraft/raft/struct.Raft.html, fetched 2026-11-29) |
| S-NC | netcode 1.03 token history, shared key, per-address salt | [CONFIRMED](https://github.com/mas-bandwidth/netcode/blob/main/STANDARD.md, verified 2026-11-28) |
| S-QUIC | RFC 9000 §8: ≤3× data to an unvalidated address | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9000.txt, verified 2026-11-28) |
| S-LUAUSB | "the VM assumes that the bytecode was generated by the Luau compiler" | [CONFIRMED](https://luau.org/sandbox, verified 2026-11-28) |
| S-YAMA | `ptrace_scope` 0 allows attaching to dumpable same-uid processes | [CONFIRMED](https://docs.kernel.org/admin-guide/LSM/Yama.html, verified 2026-11-28) |
| S-UNS | an unprivileged uid_map maps only the writer's own euid | [CONFIRMED](https://man7.org/linux/man-pages/man7/user_namespaces.7.html, verified by the r3 review 2026-11-29) |
| S-CAA, S-ALPN | RFC 8657 CAA `accounturi`/`validationmethods`; RFC 8737 TLS-ALPN-01 validates at the resolved address | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc8657.txt, https://www.rfc-editor.org/rfc/rfc8737.txt, verified by the r3 review 2026-11-29) |
| S-GDPR | Art. 33 72 h; Art. 6(1)(f); Recital 49 | [CONFIRMED](https://gdpr-info.eu/art-33-gdpr/, 2026-11-28) |
| S-POSTER | the Leonida poster prints five counties, no borders | [CONFIRMED](https://www.rockstargames.com/VI/_next/static/media/Leonida_Map_Poster.08ir77j-.26ny.jpg, 2026-11-28) |

Toolchain and licence facts (mlua, TSTL, TypeScript, Luau, crate licences) are ADR-0001's sources V1-V39.

## 8. Rulings

In force from earlier rounds: World → Region → layer group → layer → Region-layer → Cell → Entity, interiors shared by
default (H8); one binary grown by enrollment (H9); elastic layering from shipped evidence (H10); symmetric visibility
only at group edges (H11); no `cell` scope (H12); one Lua family, TS compiled to Luau (H13); copy unit ≠ authority shard
(N1); logical Spaces for scripts (N2); executor-scoped VMs with taint-and-restart (N4); the production cluster of one is
distributed mode on one host (N6).

Round 4:
- **W1** The framework ships mechanisms, not gameplay services (D11). Rejected: ledger, items and SQL broker as
  "optional built-ins"; they remain a framework database, where the r3 critical and three majors lived.
- **W2** One embedded store at every size; Postgres is not a framework dependency. Rejected: the dual backend, whose
  security semantics diverged and split the D2 code path.
- **W3** Fenced leases bind to an engagement component and its active Space. Rejected: framework payout budgets
  (economy semantics); P3 + P4 already give at-most-once per lease and slot.
- **W4** Two-level caller context with signed receipts, verifiable by owner services without a shared secret.
- **W5** All resource code runs in script children when public listeners are open; provenance gates only eval and
  the non-public opt-out. Rejected: the signer-based trigger.
- **W6** Minimal supervisor, core children and an edge HTTPS front. Rejected: the supervisor as core parent, and
  systemd/SCM as the only supervisor (no portable descriptor brokering; allowed for single-role core and edge nodes).
- **W7** A3 pair rule; third-party +1 only with bounds, reachability and a decision link; gaps answered by the cell
  manager (r4.1). Rejected: exact +1 at every receiver, an entity directory, and gaps accepted on a bounds check alone.
- **W8** Resource executors never create sockets; `egress` brokers internet connections (found while revising: rev 2
  denied sockets to script children yet offered `http:fetch`).
- **W9** Predictive approach placement and authored venues, not more group splits (G4). LP's dynamic-bubble fallback
  is **rejected**: bubbles put copy seams wherever crowds form, i.e. through dense streets (S-WOWS).

Revision 4.2 (2026-12-01):
- **W10** Authority moves at the source's signed Commit; the target is provisional until it holds it; every answer
  names the Offer attempt; frames and links are bound to the receiving lease; fencing kills a lease's signatures and
  only the sweep's Resolve carries its entities on; the cell manager certifies and sweeps proofs, never claims, and
  relays live pairs instead of deciding them; C5 holds "unless the holder equivocated", proved by P1-P3 (ADR-0003
  rev 4.2). Rejected: the bare Offer as link, a random nonce, a decision id as link, fencing on two Offers, a
  durable Commit log before every handoff.

Revision 4.3 (2026-12-01):
- **W11** Durability is handed over, never assumed: a sweep decision stays open, with the fenced batches it read,
  until the store shows the entity in a committed batch again (A4 "settled before closed"); the store leaves a
  dead-proof record out instead of refusing an honest batch (C6); an arrival is provisional until its Commit or a
  Resolve whatever happens to its source (A3). Rejected: promoting an arrival when its source is fenced (two honest
  ACTIVE Cells without a proof P1-P3 once the source signed two bare Offers); counting an uncommitted arrival
  because its fenced source left no evidence (a source that committed the entity elsewhere leaves none either);
  closing a sweep when its Activates are acknowledged or by a timer (both lose the entity in the model).

## 9. Open items

**Human:** (1) Q-015, pending, default C++23 mode with C++20 idioms. (2) Q-025 SLA owners, pending. (3) Confirm the
adopted defaults (Q-026 with J4, D4 scope, district-sized Regions, the cluster-of-one DDoS residual, ADR-0007 before a
public M3 world). (4) Acknowledge ADR-0004's X1-X15 dialect list. (5) Approve glibc as the recorded LGPL entry and the
GCC runtime-exception reading (ADR-0001 rev 4 §11). (6) Accept this sheet with ADR-0001 rev 4.

**Hand-offs.** Round 4's hand-offs landed (the r4 review records each); revision 4.1 applied its majors. Open r4
minors, with owners (text before acceptance unless a gate is given):
- runtime-architect: ADR-0004 §e example on ADR-0006 §3b's signatures (amounts from the plugin, accepted party members,
  `ctx.attested`'s player only) and SR8 as non-normative guidance; ADR-0004 §d.2 receiving-host admission (P4) with
  per-resource fence and lease quotas and heartbeat priority (with network-architect, M2).
- chief-architect with network-architect and gameplay-designer: per-class V7(c)/L13 budgets, the L0 placement input
  list (LP B4-B6) and one Space-change/drain policy enum.
- network-architect: T11 vs PROXY v2 DGRAM; REBIND clear-sequence key `k_rb` and F-3 (M3); the DNS-01 credential's
  holder (never `front`, M3); ADR-0002/0003 length.
- server-engineer: signed backups (M2); per-resource HTTP credentials injected by `egress` (F-6, M2); forged-ring
  session caps (Q5, M1). ADR-0008 hand-off 1 landed in r4.1 (§2.5, §2.6, §4.1, P3).

**Later:** research-analyst (D8/D9 banners on two research files, the RFC date fix, primary Microsoft sources on
AppContainer and restricted tokens with inherited pipes); tooling-engineer (licence, SPDX and dynamic-dependency checks,
`vn doctor`, fuzz targets, engine watch); chief-architect after acceptance (AGENTS.md layout, 01-agents ownership for
`core/`, `abi/`, `data/`, `deploy/`, 02-architecture, roadmap, glossary, 04-open-questions).

**Residual register** (every security residual is bounded in `spec/threat-model.md`):

| Id | Residual | Bound / mitigation | Owner | Gate |
|---|---|---|---|---|
| RES-1 | Hot-spot fill inside a group (V7 c) | L5(f), approach seams, venues; L13 budgets | network-architect + gameplay-designer | M4 |
| RES-2 | Blind strip, "moved by nobody", no precedent at vehicle speed | chokepoint edges; L10 on the worst class; prototype | network-architect | prototype M3, budget M4 |
| RES-3 | A compromised script child asserts context for what it hosts (≈330 players per sim child at 50k) and spends receipts it received once per audience within 30 s, only with the arguments the player sent. Rev 4.4: under the TD5 interim it also asserts any resource and any entity and uses any lease until the interim's gate | TD3-TD5, P4 receiving-host admission, P6 binding and evidence, dedicated isolation (after the TD5 gate) | security-engineer | M2 (receipt conformance); TD5 gate before dedicated isolation, multi-host or M3 exit |
| RES-4 | A compromised gateway signs receipts for its own sessions (≈5,000) | per-gateway keys, bound-gateway check, daily rotation, edge sandbox; rev 4.4: a revoked key can return at a restarted verifier that does not persist the key-set version for ≤10 min (P6 freshness) | security-engineer | M2 drill; M3 runbook |
| RES-5 | A fenced operation admitted just before its actor leaves lands later | ≤20 s call deadline | runtime-architect | M2 |
| RES-6 | Hosts with no barrier (TD4) cannot open public listeners | refusal, `vn doctor` guidance | tooling-engineer | M2 |
| RES-7 | Windows AppContainer with inherited pipes is [ASSUMED] | M2 spike, primary sources | server-engineer + security-engineer | M2 |
| RES-8 | A `net.direct` plugin reaches any host on its declared ports | own child, own secrets, approval, doctor warning | server-engineer | M3 |
| RES-9 | Site egress address discoverable | documented, relay egress, `--exposure` | network-architect | M3 |
| RES-10 | Aged sybils enumerate relay pools | attribution, reserves, rotation, validated-play reputation | network-architect | M3 |
| RES-11 | Cluster of one without off-site relay is not DDoS-resilient | documented default (human item 3) | network-architect | M3 docs |
| RES-12 | openraft 0.10 is weeks old | exact pin, Jepsen-style chaos, TLA+ | server-engineer | M3 |
| RES-13 | Linux plugin dependency preload by soname [ASSUMED] | spike, static fallback | server-engineer | M3 |
| RES-14 | Fetched text can reach an eval resource via exports or KV | `vn check`, eval grants | runtime-architect | M2 |
| RES-15 | Network management RBAC/step-up/audit unwritten (ADR-0007) | local socket only until accepted | server-engineer + security-engineer | before any public M3 world |
| RES-16 | Entity created < C before a crash, never transferred, may be lost | ≤5 s | network-architect | M1 |
| RES-17 | `rp_city` value, dialect list, Q-015, Q-025 | defaults kept | gameplay-designer, human | M4, acceptance |
| RES-18 | Colluding Byzantine holders move entities between themselves inside their dilated bounds (H ≤125 m at a 250 m/s planning speed [INVENTED]; +300 m in approach strips) | A3 bounds, reachability and committed links; cm fetch; not modelled (one Byzantine node in `spec/tla`) | network-architect | FZ-7 M1; TLA+ before M3 |
| RES-19 | A handoff whose source dies after the target accepted and before the target holds the Commit, with a last batch older than the Offer, rolls back to that batch; the target's newer state is dropped. Rev 4.3: the same when a sweep's winner, or every Cell of a handoff chain, dies before any batch of it holds the entity (rollback to the newest committed batch that does), and when an arrival whose proof died with its source lease loses its Cell before the sweep's Resolve is checkpointed | never a duplicate or a loss; ≈2 ticks of exposure per handoff, so about one entity per worker crash [computed from ADR-0003 §D12]; the rev 4.3 cases need a second crash before the next checkpoint (≤C + sweep time after the first) and roll back ≤2C + sweep time [computed]; same class as the ≤C rollback of the crashed Cell | network-architect | M1 chaos |
| RES-20 | A Byzantine holder can let two honest targets accept one entity (equivocation) or hide it from a sweep | with a proof P1-P3: fenced and swept; without: at most one announced holder, the others ARRIVING and discarded ≤1 s + relay; a hidden copy carries a dead proof no honest Cell admits | network-architect + security-engineer | M1 tests; TLA+ before M3 |
| TMR-1, TMR-2 | Positional ESP inside the interest set; D4 owner-reported damage | interest caps; damage-deficit review | network-architect | M4; M2 |
| TMR-3 | On-path REBIND move | availability only (AEAD) | network-architect | M3 |
| TMR-4, TMR-5 | Hostile world vs player PC; operator sees player IPs and granted claims | §5.17 caps, ceiling, SLA, floor; launcher privacy note | security-engineer + scripting-engineer; tooling-engineer | M2 fuzz, M5 floor; M5 |
| TMR-6 | Compromised `front` (after T5) | it can hijack each join or resume passing through it during the compromise, for that one connection; it can resume no session after cleanup | network-architect | M2 (`front` ships; resume-proof test) |
| TMR-7, TMR-8 | Probation fault loop; release-key collusion | F-7 drop list and budget; 2-of-3 targets plus both builders | server-engineer; tooling-engineer | before any public M3 world; M5 |
| R8-1, R8-2 | redb 5.0 maturity; drives that ignore fsync | exact pin, 2PC, tags, crash suite, SQLite fallback (human licence approval); 3 voters on distinct hosts | server-engineer | M1; M3 |
| R8-3, R8-4, R8-5 | Distributed backup cut needs skew < C; restore advancement relies on caps and the clock; erasure cannot reach backups | skew retried; ×2 + 24 h margin; erasure log re-applied, `backup.keep` | server-engineer (+ security-engineer for R8-4) | M3; M2; M2 |
| R8-6 | A compromised script child reaches the KV and plugin grants of the resources it hosts | TD5, `isolation = "dedicated"` | security-engineer | M2 |
| RES-21..RES-26 | Reserved (rev 4.4) for ADR-0007's six residuals, which its revision 1 numbered RES-19..RES-24 (those ids are this register's); entered here when ADR-0007 is accepted (its delta 11) | — | chief-architect | ADR-0007 acceptance |

Threat-model findings: F-1 M2 (J3); F-2 adopted (T5, J1; TMR-6); F-3 M3; F-4 and F-5 adopted in P6 (M2 tests); F-6 M2
(egress ships); F-7 before any public M3 world (TMR-7); F-8 M3.

## Changelog

rev 1 and rev 2 (2026-11-28): superseded; every earlier finding's outcome is in the r2 and r3 reviews' "Earlier
findings: status" tables. The rev 2 mapping tables and the round-1/2 resolution index were removed for length.

## Revision 4 — 2026-11-29 (contracts rev 3, against D1-D11)

**D11 removed:** E1-E10; the canonical paid-goods pattern; built-in `ledger`, `items`, escrow, `world`, `chat`,
`presence`; the SQL broker, the two-backend DB contract, `vn db migrate` and Postgres; payout slots; wallet-debit
receipts; `db.tx`; crew-held singleton leases; value-service domain and partition rules; EscrowId; economy conformance;
the ledger runbook; the money, item, drop, chat, time, weather, wanted and dispatch state rows. **Generalized:**
singleton leases → P4; value intents → P6 receipts; `kv.cluster` → P9; presence link graph → L0 inputs; wanted lock →
gamemode locks; world objects → L12 projections; drop claims → V5 reach; persistence → §3.6; admin → §5.18. **Added:**
§1, §3.6, §5.3, §5.20, TD1-TD5, T11, T12. **Length:** 127,999 → ≈89,800 bytes (−30%), 19,728 → ≈13,700 words (−31%).

The per-finding mapping table (RED-n, SEC-n of r3) was removed in revision 4.1 for length; the r4 reviews' "Earlier
findings: status" tables record every outcome.

## Revision 4.1 — 2026-11-29 (paragraph fixes from `../adr/reviews/2026-11-29-review-r4.md`)

| Finding | Change |
|---|---|
| RED4-1 / SEC4-2 (major) A3 "+1" path unchecked; gap epoch inflation | A3: third-party +1 only with bounds + reachability **and** a decision link (signed Offer digest or cm decision id); everything else is a gap answered by a cm-signed `AuthorityRecord`; Offers signed; bound restated (RES-18); A4 Resolve from verified epochs; B11 cm-only `AuthorityQuery`; W7; C5 model; M1 exit |
| RED4-2 / SEC4-1 (major) receipts not bound to the call | P6: `receipt-bind`, attested record carried and digest recomputed, audience, bound-gateway signer, per-gateway keys, UTC `exp`, pinned attestation root, gateway `attest_seq`; RES-3/RES-4 bounds and M-gates; M2 exit |
| RED4-3 / SEC4-5 (major) F-2 not adopted | T5 proof-of-possession resume, key covered by the identity proof; J1 nonce-, audience- and key-bound proofs; key table; TMR-6 registered |
| SEC4-3 (major) per-kind sandbox identities | TD4 per-child separation, non-dumpable children, sibling probes; §5.7 per-child secrets; M2 exit |
| SEC4-4 / RED4-4 cold start "highest epoch wins" | C3 Offer copies and tombstones in batches; new C6 write-time validation and cold start from the lease table, pair evidence, else Resolve |
| Minors in the same paragraphs | TD4 "public" = reachable by any path (SEC4-11); `--no-supervisor` only for core/edge roles (SEC4-16, W6); nested-call and `client->service` receipts (RED4-6, F-5); P4 admission requested by the receiving host (RED4-7, SEC4-8 part 2); §3.1 per-gateway receipt key, P8 `ctx.attested`, F6 amounts never from resource arguments; §2.6 `authority_epoch` headroom (SEC4-2 part 4); ADR-0008 hand-off 1 (RED4-14: `vn-storage`, admin subcommands, PlayerId note, per-lease `lease_epoch`, P3 "deduplicated or refused"); §5.8 retention as operator-extendable defaults; S2 "session metadata (keys live in the secrets directory)"; register gains RES-18, TMR-1..8, R8-1..6 and F-gates (RED4-5); remaining minors listed under §9 Hand-offs |

## Revision 4.2 — 2026-12-01 (authority rules after the TLA+ model; ruling in ADR-0003 "Revision 4.2")

No new design round: the chief-architect ruling on the model findings H6-1…H6-9 (`spec/tla/README.md`) and on
H6-10…H6-12 found while ruling. Clean protocol break; no world is deployed.

| Finding | Change |
|---|---|
| H6-1 stale Refused re-activates the source (duplicate between honest Cells) | A3 pair continuity: `attempt` in the signed Offer digest, named by every answer; refusal final; §2.6 `attempt` row; C3 8 s Refused window |
| H6-2 bare Offer as "+1" link | A3 Commit, committed link, ARRIVING; C3 acknowledgement only for committed arrivals |
| H6-3 decision link bound to (entity, holder) only | A3 third parties: the decision record binds (entity, k, source lease, target cell) and rides on the committed link; C6 loses the bare decision link |
| H6-4 cm certifies a bare `Holder` | A3 gap rule: proofs in walk answers; never below the cm's own Resolve |
| H6-5 stale proven Holder certified | A3 gap rule: the fetch carries the claim; refutation by Commit or Resolve |
| H6-6 frames routed by CellId | B7 receiver token in Cell-to-Cell frames; A3 target lease in the Offer digest |
| H6-7 bare Offer beats the source's record | A4 "Commit decides"; C6 cold-start pair evidence |
| H6-8 equivocation | C5 restated; A4 proofs P1-P3, deny-list, fence, sweep; `repl.equivocation`; RES-20 |
| H6-9 live reports not validated; H6-10 a report goes stale | A4 verified evidence, one-end-fenced rule, live pairs not swept, compare-and-set |
| H6-11 omitted report, then laundering | §2.6 `continuity_epoch`; A4 dead links and re-certification; C4 scope |
| H6-12 Byzantine replacement | A3 links bound to the target lease; C6 no batch before the sweep result, fenced batch kept |
| Bookkeeping | B1 clean-break note; §6 M1 and M3 rows; W10; RES-18 wording, RES-19, RES-20 |

## Revision 4.3 — 2026-12-01 (second model round; ruling in ADR-0003 "Revision 4.3")

No new design round: the chief-architect ruling on N1-1…N1-5 (`spec/tla/README.md`, wave 5) and on the arrival
promotion found in the implementation (`spec/net.md` N-A10). No wire type changes except the store's write answer,
which names skipped entities.

| Finding | Change |
|---|---|
| N1-1 C6 refuses an honest batch whose new proof died | C6: a dead-proof record or Offer copy new to the batch is left out and named in the answer; no security event, no fencing |
| N1-2 a sweep's winner dies before a batch of it holds the entity; N1-3 chained handoff, lost Commit, two crashes | A4 "settled before closed"; C6 fenced batches kept until every entity they name is settled; C5 and RES-19 wording; C3 deferred tombstone (so a despawn cannot leave a decision open) |
| N1-3 alternative (count an arrival whose fenced source left no evidence) | rejected: A4 "missing evidence never counts" |
| Arrival promoted when its source is fenced (implementation) | rejected: A3 "the fencing of its source alone never promotes it"; A4 "passed on" only with the Commit |
| N1-4 the 8 s Refused window against the relay | C3: the window applies to the target's own frames only |
| N1-5 a loser that never acknowledges, a Cell that nacks for ever | A4: results re-sent until acknowledged; silent or endlessly nacking Cells fenced into the sweep |
| Re-binding found in the implementation (`spec/net.md` N-A10) | accepted: A3 "a receiver's verified record follows its holder to a later lease of the same continuity" |
| Found while ruling: a whole-world crash with an open decision | C6: a cold start also reads the kept fenced-lease batches |
| Bookkeeping | W11; RES-19 |

## Revision 4.4 — 2026-12-02 (wave-6 review rulings; chief-architect, T3)

Rulings on the wave-6 reviews (`../handoff/wave6/R1-code-review.md`, `R2-security-review.md`); per-item behaviour,
code sites and regression tests are in `../handoff/wave6/fix-plan.md` "Step 0 rulings". Clean break of the changed bus
bodies before the first release (B1); no world is deployed. ADR-0004 revision 4.3, ADR-0006 revision 4.3 and ADR-0007
revision 1.1 carry the detail.

| Finding | Change |
|---|---|
| W6secu-1 (major) / W6code-11 (major): one world-wide durable table claimed before any check, filled by ordinary load; owner keys not carried | P3 rewritten: CallId keys need no durable record (in-memory outcome ≥10 min, unknown retry refused); owner keys carried in the call and claimed last, after admission, authorization, validation, receipt and fence; per calling resource quota, horizon and derived claim rate; release on "not run"; group commit; in backups |
| W6secu-2 (major): an unsigned receipt made the acting player at plugins | P6 "Evidence, without spending": receivers set `ctx.player`/`ctx.session` only from a verified receipt; P8 sentence |
| W6secu-3 (major): a look-alike event minted receipts for another resource's audience | P6: package rule refused at world load and in the gateway; the declaring resource signed into the receipt (envelope v2) and checked by every verifier; the event type checked against `receipt=` (owner backends name theirs) |
| W6secu-7 (minor): two spellings of one argument | ADR-0006 revision 4.3 §8 (one spelling on the script wire, handler gets the validated value); no contract text |
| W6secu-8 (minor) and F1's open decision: "configured hook" inferred from grants, fails open on operator error; `auth` cannot tell "no hook" from "hook down" | J3 "Configured": named in `[connection] hook`, required, decided by `auth` from its config; `auth.hook_unconfigured`; grant keys checked at load; `vn doctor` |
| W6secu-9 (minor): `ctx.side` not bound to role | B12 |
| W6secu-10 (minor): TD5 interim | TD5 interim paragraph with fail-closed guards and the gate (before dedicated isolation, subset hosting or multi-host; at the latest the M3 exit); RES-3 wording |
| W6secu-11 (minor): key sets carry no freshness | P6 "Key-set freshness"; RES-4 wording |
| W6secu-16 (minor): ADR-0007's residual ids collide | register: RES-21..RES-26 reserved; ADR-0007 revision 1.1 renumbers them |
| W6code-26 (minor): bus ALPN still `vn-bus/1` | B1 note: `vn-bus/2`, no fallback (as `spec/net.md` N-A1 already states) |

## Revision 4.5 — 2026-12-03 (ADR-0012 accepted; wave-7 ratifications; chief-architect, T3)

Rulings: `../handoff/wave8/CA-rulings.md`. ADR-0003 revision 4.4, ADR-0004 revision 4.4, ADR-0011 rev 2.1, ADR-0012
(Accepted) and ADR-0013 (new, Accepted) carry the detail. No world is deployed; clean breaks per B1.

| Source | Change |
|---|---|
| ADR-0012 accepted (deltas 1-10, 12) | §0 "Cluster time / world time" row; §2.5 Tick row; §3.1 `cell-manager` "cluster time reference"; B8 rewritten; A3 "Receiver clocks"; C6 batch tick bound; S6 timeline advance at restore; §5.4 self-fence clock and cm liveness; T13 wall time only at the credential boundary; §5.9 `vn.time.now()` semantics; §6 M3 scope and exit (D5, D6, T1-T9, F3 gate). Delta 11 (ADR cross-references) is applied in ADR-0003 §D3 and listed for the other owners |
| G4 / N3 (wave 7) | P3 wire codes 16 `DUPLICATE`, 17 `IDEM_UNAVAILABLE` (final); `idem` = CallId text or empty refused at decode; B12: a plugin host sends no `ServiceCall`; `ClientBatch` receipt names the item's resource; P6 failure classes (unknown gateway key moved to "counted only"); gateway key liveness 45 s and announce limits |
| G3 (wave 7) | §5.7 key table: an edge accepts ≤4 connect-token keys |
| A5 / G2 (wave 7), ADR-0003 rev 4.4 | C6: the cm's fenced read closes writes under the fenced lease and gates later leases; §5.4: a cm-initiated fence of a live holder waits 6 s from its commit and the holder drops the Cell on its map |
| ADR-0013 | P8: sealed plugin workers, `exec_memory` opt-out, plugin host reads no resource files |
| §4.1 | `vn-seclog` (core), `vn-idl-ir`, `vn-receipt` (runtime), `sdk/guides`, `sdk/receipt` (+ test-only `vn-receipt-vectors`), `sdk/mgmt` |
