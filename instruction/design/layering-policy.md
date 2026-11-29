# Design: layering policy for copies of crowded areas (LP)

Author: gameplay-designer · Rev 2, 2026-11-29 · Routing tier T2 · Status: **advisory**; network-architect and
chief-architect decide. Binding: `spec/contracts.md` rev 3 (§1 F1-F6, G1-G7, L0-L12, V1-V9, §2.4, P4, P5, §5.5,
§5.18, W9) and D1-D11. Contract rules are cited, not restated; where this file and the contracts disagree, the
contracts win.

**Parts.** A is the framework mechanism and its **default policy** (values in `layering.toml`). B lists the **hooks**
gamemodes use to feed placement. C holds **non-normative example presets**; all police, wanted, heist and economy
content lives there (D11). D checks the L13 budgets. E lists the requirements for engineering.

**Tags.** `[CONFIRMED](URL, date)`, `[ASSUMED]`, `[UNKNOWN]`. Every untagged number is an **[INVENTED]** tunable
default, kept in data, never in code. **Sources:** I fetched warcraft.wiki.gg "Sharding (term)" through its MediaWiki
API on 2026-11-29 (the HTML page blocks scripts) and re-fetched the Blizzard Aggrend post on 2026-11-28. Other
prior art is from `research/density-layering.md` (DL, research-analyst, 2026-11-28). No leaked GTA VI material;
GTA VI coordinates, interiors, tunnels, speeds and K are **[UNKNOWN]** (D1). FiveM appears as behaviour only (D9);
no code or config identifiers are copied (D10).

---

## 0. TL;DR

1. **Copy unit = layer group** (G1-G5), filled per location, with seams only at chokepoint group edges. Venues and
   interiors copy at their doors. The dynamic bubble is **withdrawn** (W9).
2. **Trigger = perception:** P = N(150 m) / K_eff, with K from the **adapter class** (L2). Default: open at
   p75 P ≥ 1.0 for 60 s. **`rp_city` opens at p75 P ≥ 2.0 for 180 s**, after WoW's RP realms (§C1).
3. **Order** (L3): hard links > locks > role balance > soft affinity > load. **Aiming never links** (L4). Respawn is
   **sticky**; re-placement is a gamemode opt-in. The meeting rule is an **accepted request** that costs the
   voluntary cooldown (L8, §B6).
4. **Predictive approach placement** (L5(f)) re-places components heading into an active hot spot 150-600 m out, at
   approach seams or S2 moments (§A5). Planned crowds belong in **venues with S0 gates** (§A8).
5. **Locks** hold across offline time and reconnects; the offline pause is per kind, default paused (L11, §B2).
6. **L13** (§D): the ≥80% budget is reachable for venues, not for spontaneous open-air crowds in a 50k core
   (≈15-40%). I propose per-class budgets.

---

## Part A — Framework mechanism and default policy

### A1. Vocabulary (rev 1 terms retired; contracts §0)

| Rev 1 | Now | Rule |
|---|---|---|
| layer zone, `[[layer_zone]]` | layer group, `[[layer_group]]` | G1 |
| layer 0 | base layer; all base layers form the **base Space** | §2.1 |
| approach band | approach strip | V3 |
| layer-neutral space | shared interior (`mode = shared`) | §2.1 |
| singleton pinned to a crew's layer | fenced lease, scene or entity holder, one active Space | P4 |
| wanted lock | a gamemode lock kind (§C2) | P5, L11 |
| `player.layer`, `onLayer*` hooks | `SpaceRef`, `entity.spaceChanging/spaceChanged`, `space.closing` | L10, §5.5 |
| scopes `layer`, `zone` | `space`; a zone is an area set at `world` scope | §2.4 |
| `layerScope` | Space-change entity policy (§A7) | — |

### A2. Copy unit

**Layer groups with per-location fill (G5).** L_g follows the group's hottest location; each player is placed toward
`fill_target` at their own position, and thin parts of a high layer consolidate at safe moments. Venues and shared
interiors copy at their doors (§A8). Rejected: whole-county copies (empty off-peak), district copies (seams in dense
streets, S-WOWS) and **the dynamic bubble** (W9: it puts seams wherever crowds form). A spontaneous crowd outside a
layered group runs at P > 1 under interest degradation; if it recurs, it becomes an authored venue.

**What players should expect** ([ASSUMED] Q-0001 densities: 60% of players in a ~14 km² core, one networked NPC per
player, hot spot = 5× core, K = 128; scratchpad `calc/lp2.py`):

| World | Core N(150 m) | Core layers default / rp_city | Hot-spot N(150 m) | Hot-spot layers default / rp_city | Hot-spot players in 250 m |
|---|---|---|---|---|---|
| 2,000 | 12 | 1 / 1 | 61 | 1 / 1 | 84 |
| 10,000 | 61 | 1 / 1 | 303 | 3 / 2 | 421 |
| 25,000 | 151 | 2 / 1 | 757 | 8 / 5 | 1,052 |
| 50,000 | 303 | 3 / 2 | 1,515 | 15 / 10 | 2,104 |

"One world" (D2) holds literally everywhere except a few km² at peak.

### A3. Trigger, fill, drain and caps (`layering.toml`, preset `default`)

```toml
[trigger]                    # L2
k_ref = 128                  # K_eff = min(k_ref, adapter-class K); reported K is only clamped to its class
k_floor = 64                 # unless the class declares lower; probation accounts and outliers excluded
r_engage_m = 150
open_pressure = 1.0          # p75 P over the group's players or any hot spot's players...
open_sustain_s = 60          # ...for this long
hotspot_square_m = 250       # a hot spot: a square holding >= k_ref players
secondary_cost = true        # L2(b): crowd cost Cells cannot reduce
[fill]                       # L3, G5
fill_target = 0.8
affinity_headroom = 0.25
thin_layer_p = 0.3           # consolidate at S0-S2 when a denser admissible layer is under target
through_speed_mps = 25       # server-derived (V8); through-traffic goes to the sparsest admissible layer
[drain]                      # L7
close_pressure = 0.6         # projected post-merge P at every hot spot, for close_sustain_s
close_sustain_s = 600
min_lifetime_s = 1200
group_change_gap_s = 300
s3_after_drain_s = 1800
l_max = 16                   # beyond it accept P > 1; never queue
[admission]                  # L7
clearance_m = 10
nudge_after_s = 20
crosser_run_m = 300
[overload]                   # L6
region_layer_cap_factor = 1.2   # x R3 peak (5,000) = 6,000; MUST be >= 1.0
hotspot_cap_250m = 1500         # players
emergency_p50 = 2.0
```

N counts players, vehicles (occupants attached) and networked NPCs and props in a visible set; ambient population is
excluded. Taking K from the adapter class defeats sybils reporting K = 8 (scenario 10).

### A4. Space-change moments and move rules (L5, L8)

| Class | Moments | Cost | Allowed for |
|---|---|---|---|
| **S0** hidden seam | join, spawn, sticky respawn, fast travel, interior, venue or Instance portal (past the portal radius), elevator, cutscene, script mark (§B4) | none | every move |
| **S1** occluded seam | inside authored occluders: tunnels, parking structures, stairwells, approach seams (§A8); GTA VI data [UNKNOWN] | minimal | every move, vehicles at speed included |
| **S2** isolation | no non-component entity within 150 m in either Space for 3 s | none | consolidation, predictive placement, meeting moves |
| **S3** short fade (opt-in) | < 5 m/s, not engaged, 0.6 s effect (adapter [UNKNOWN]; mock logs it) | brief, visible | emergency ladder; DRAINING stragglers after 30 min |
| **R** responder swap | a role member pulled to a call in another Space, not engaged | traffic pops in [ASSUMED acceptable] | pull links (§B1) |
| **A** aircraft | > 300 m AGL and not engaged, or on the ground | ground is proxy-level | aircraft |

**Never** (except a whole-component move under L11, or emergency step 5): while engaged or locked, a passenger
without the vehicle, airborne below 300 m AGL, within 10 s of an S0 move, or in a pinned scene. Idle in a crowd is
not a safe moment. **Rates:** system moves ≤1 per player per 10 min (merges, emergencies exempt); hard-link moves
≤1 per 60 s; voluntary moves (party or scene joins, meeting requests, player-triggered re-placement) use an escalating
cooldown 30 s → 2 → 5 → 15 min, decaying one step per 15 min (WoW's anti-hop pattern
[CONFIRMED](https://us.forums.blizzard.com/en/wow/t/290703, Kaivax 2019-09-08, via DL)). **Respawn is sticky**;
`new_life` is a preset opt-in that charges the voluntary cooldown.

```toml
[moves]
system_gap_s = 600
hard_link_gap_s = 60
voluntary_cooldown_s = [30, 120, 300, 900]
cooldown_decay_s = 900
s0_repeat_guard_s = 10
s2_radius_m = 150
s2_hold_s = 3
s3_enabled = false
s3_max_speed_mps = 5
s3_fade_s = 0.6
aircraft_agl_m = 300
respawn_replacement = "sticky"   # "sticky" | "new_life"
```

### A5. Predictive approach placement (L5(f); RED-1, RES-1)

```toml
[predictive]
enabled = true
ring_min_m = 150         # never re-place closer than this to the hot-spot edge
ring_max_m = 600
horizon_s = 60           # V8 EMA heading; nav route where the adapter offers one
min_hit_share = 0.6      # confidence that the path enters the hot spot
max_speed_mps = 25       # faster = through-traffic, unless a destination hint names the hot spot
per_hotspot_rate = 30    # predictive moves per minute per hot spot
```

1. **Active** while the hot-spot trigger holds and an extra layer has local P < `fill_target` there.
2. **Predict:** a component in the ring whose server-derived path (V8) or **destination hint** (§B5) enters the hot
   spot gets a *pending target*: the admissible extra layer with the lowest local P that satisfies its links and
   affinity. A pending target is not a move; it drops if the path diverges.
3. **Execute** at the first S0/S1 approach seam or S2 moment while still ≥150 m out. It counts as a system move,
   never uses S3, and moves a locked or engaged component only whole.
4. **Missed** components stay put; they move later at S0 or by consolidation, and by force only above a cap (L6).
5. **Outbound seams** return leavers to a denser layer.

### A6. Drain, admission, overload (L6, L7)

- **Drain only:** a DRAINING layer takes no arrivals and fires `space.closing`; players move at their next S0-S2 moment
  (S3 after 30 min if enabled). Blizzard stopped auto-retirement because "every time we would retire a layer, it would
  suddenly cause players to change layers" [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396, Aggrend
  2023-12-15, re-fetched 2026-11-28).
- **Admission:** a crosser waits until 10 m clear of bodies it could not see; after 20 s it is nudged inside its
  navigation or portal component; `no-nudge` entities wait.
- **Ladder:** (1) interest degradation; (2) stop assigning to the hot layer and open one under `l_max`; (3) speed up
  non-engaged moves through S0-S2; (4) split components at sub-part safe moments (never `unsplittable` kinds or
  vehicles); (5) above a hard cap only, forced faded whole-component moves with an operator alert. **Never a queue or
  a kick**; a full world refuses at login (J4).

### A7. Entities on a Space change or drain

| Entity | Default | Gamemode control |
|---|---|---|
| Attachment group (vehicle, occupants, towed, carried) | one migration unit (`attach`) | — |
| Entity with a **follow binding** (e.g. a parked car within 75 m of its driver) | moves with the holder; arrival occupancy check, nearest free spot, else a `space.closing` callback | `follow` (§B5) |
| Scene NPCs and props | move with the scene | scene membership |
| Transient (promoted ambient, debris, wrecks) | despawn at retirement | — |
| Other entities at retirement (`stay`) | moved to the base Space at the same spot after an occupancy check, else nearest free spot, else despawned after a `space.closing` callback | class policy `follow \| base \| despawn \| stay` |
| `persistent` | base Space only; read-only projections in layers (L12) | flag; collision per class |

What an entity *means* (owned car, cash drop, loot) is owner business (F2). Moves are idempotent audited transfers
(L9), so they never duplicate; interactions need mutual visibility and reach (V5).

### A8. Authoring: group edges, venues, approach seams

**Group edges** (G4 and a CI validator): on a chokepoint (bridge, causeway, tunnel, fence, water) or authored
low-density land; strip over the whole chokepoint or 250 m, whichever is longer; not parallel to a highway within
200 m; spawns, venue gates and interior entrances ≥300 m away; never cutting a contiguous urban strip.

**Venues** (preferred for planned crowds): declare a fenced open-air venue (stadium, beach stage, paddock, meet lot)
as a **shared interior whose gates are portals**. A gate crossing is S0, the venue copies at its gates when its own
P ≥ `open_pressure`, and visibility through the fence is portal-only. Every recurring event location should be a
venue. GTA VI fence and interior data is [UNKNOWN]; `data/mockworld` ships at least one venue.

**Approach seams** (open-air hot spots): `[[approach_seam]] hotspot, polygon, class = "gate" | "occluder", direction =
"in" | "out" | "both"`. Guidance:
1. 150-600 m from the hot-spot edge on the routes that feed it, covering **≥80% of approach flow** (bot traffic in
   simulation), foot routes included.
2. Long enough for ≥1 s inside at route speed: ≥2 m on foot, ≥15 m at 15 m/s, ≥30 m on arterials.
3. An occluder must hide the mover from every outside point within 150 m: tunnel mouths, underpasses, parking ramps,
   stairwells, covered arcades, building passages. Open streets, corners and hedges qualify only with an adapter
   occlusion query (R21).
4. Not where people wait (stops, door queues); ≥300 m from group edges. Every hot spot gets outbound seams too.
5. The validator reports flow coverage per hot spot and fails below 60%.

---

## Part B — Hooks gamemodes use to feed placement (L0)

Gamemodes **never choose a Space** (L3); they set inputs and the placer decides. Every hook is capability-gated,
rate-limited and charged to the resource's quota; acting on other players needs `links.others` (P5). Names are
runtime-architect's to finalise.

### B1. Engagement links (P5, L4)

| Kind | Set by | Default cap / TTL | Flags |
|---|---|---|---|
| `attach` (seated, towed, carried) | framework | while attached | `unsplittable` |
| `combat`: server-validated damage only, **aiming never links** | framework | 30 s after the last damage | — |
| `scene` (pinned) | gamemode | ≤64 members, ≤2 h; members in the caller's Space or accepting | — |
| `party` | gamemode | ≤8, hard only inside one group | splittable at step 4 |
| `interaction` (trade, menu) | gamemode | while open + 10 s | — |
| `custom:<kind>` | gamemode, declared in data | ≤64, ≤2 h unless the operator raises them | `unsplittable`, `no-nudge` |
| **pull** (on a link) | gamemode | pulled entity joins the caller's Space at its next Space-change moment (R for role members) | ≤6 per caller per min, ≤1 per target per 5 min |

### B2. Locks (P5, L11)

`locks.set(entity, kind, {ttlS, pauseOffline, restoreOnReconnect})`: a locked component changes Space only whole, to
a placer-chosen target; interiors and Instances inherit locks. Defaults per kind:

```toml
[locks.default]
pause_offline = true          # TTL stops while offline; logging out does not burn a lock
restore_on_reconnect = true   # last Space whatever the window; if retired or DRAINING, the placer picks one,
                              # preferring where the linked entities are now
max_offline_s = 0             # 0 = unbounded; a gamemode MAY bound it
linger_s = 30                 # disconnected ped stays (ADR-0003 §D8)
linger_engaged_s = 60
```

An **unlocked** reconnect gets no guarantee, only continuity affinity (+20, §B3).

### B3. Affinity (L0, L3)

`affinity.tag(player, tag)`, `affinity.relate(a, b, kind)`; per-preset weights (GW2 places by party, guild and
language at map entry [CONFIRMED](https://www.guildwars2.com/en/news/introducing-the-megaserver-system/, 2014-04-02,
via DL)):

| Input | Weight | Source |
|---|---|---|
| shared group tag nearby (crew, org, guild) | +40 | gamemode |
| mutual relation within 1 km (friends) | +30 | gamemode |
| shared role or faction tag | +10 | gamemode |
| language | +10 | gamemode or client locale |
| continuity: in this Space within the last 15 min | +20 | framework |

Affinity is soft: it never overrides links, locks or role balance, exceeds `fill_target` only by the headroom, and
never a cap (L6).

### B4. Safe-moment marks

`placement.markSafeMoment(player, {class: "S0", reason})` for loading screens, full-screen cutscenes and scripted fast
travel; `placement.isSafeMoment(player)` reads. ≤1 mark per player per 30 s; never rules still apply; an S0 mark needs
a client-confirmed full-screen state.

### B5. Role balance, destination hints, follow bindings, reservations, persistence, hooks

- **Role balance** (between locks and affinity; WoW faction-balance analogue): `placement.roleBalance(role, {mode:
  "proportional", minPerLayer: 1, demand?})` spreads members by population and optional per-Space demand, ≥1 per
  layer when the group has ≥L members, moving them at their own safe moments (interior exits are best).
- **Destination hint** `placement.hintDestination(player, areaOrPoint, ttlS ≤ 600)` (GPS waypoint, event RSVP) feeds
  predictive placement and never chooses a Space. *New: needs network-architect's acceptance.*
- **Follow binding** `entity.follow(entity, holder, {radiusM ≤ 100})` (A7).
- **Reservation** `placement.reserve(venueOrArea, window ≤ 6 h, expected)` pre-opens
  ⌈expected × share / (fill_target × K)⌉ layers or venue copies so a show never splits (FFXIV pre-plans instances
  [CONFIRMED](https://na.finalfantasyxiv.com/lodestone/news/detail/75f352278b2041ff88a8a08cad32ac665ce1a5eb, via DL));
  capability `placement.reserve`, one per area at a time.
- **Persistence:** the `persistent` flag (L12). **Hooks:** `entity.spaceChanging` (advisory),
  `entity.spaceChanged{cause}`, `space.closing` (§5.5); scripts re-resolve non-world handles after a Space change.

### B6. Meeting rule (L8)

Friends placed apart is layering's top complaint (DL pitfall P1).
1. **Request** `placement.requestMeet(a, b)` from the gamemode's phone or friends UI. Default card: "*A wants to meet
   up. Accept?*"; no text mentions copies.
2. **Acceptance:** B accepts per use within 60 s, and can mute A.
3. **Uniform cost (no oracle):** every *accepted* request charges A's voluntary cooldown whether or not a move results,
   so A cannot probe B's copy. ≤3 accepted per requester per hour; ≤6 requests per target per hour.
4. **Move:** A's whole component moves into B's Space at A's next S0-S2 moment within 120 s, else the request lapses
   ("couldn't meet right now") and the charge stays. Caps and links apply; a locked A gets "not available now".
5. **Scope:** one layer group; across groups, affinity applies at the next strip entry.

```toml
[meeting]
accept_timeout_s = 60
move_window_s = 120
per_requester_per_h = 3
per_target_per_h = 6
charge = "accepted"   # "accepted" (uniform, default) | "moved"
```

---

## Part C — Example presets per archetype (NON-NORMATIVE, F4)

Owners build these on Parts A and B. Police, wanted, heist and economy logic is owner software (F2).

### C1. `rp_city` (primary audience; red team #16)

**Evidence.** Sharding "is disabled by default on retail RP realms to facilitate player-run events"; the developers:
"By default, sharding is always disabled on RP realms, except where needed for server stability. When events drive
large numbers of players to specific areas, we shard them as needed" [CONFIRMED
secondary](https://warcraft.wiki.gg/wiki/Sharding_(term), quoting WarcraftDevs status 1022566187266232320,
2018-07-26 by its id; fetched 2026-11-29). D4 still demands copies under real pressure, so `rp_city` raises the
threshold rather than switching layering off.

```toml
[preset.rp_city]
open_pressure = 2.0        # open only when over half the people within 150 m would be proxies
open_sustain_s = 180
fill_target = 1.2          # fewer, fuller copies; R15 keeps linked and scene members at full detail
close_pressure = 1.0
close_sustain_s = 900
min_lifetime_s = 1800      # RP scenes run long
secondary_cost = true      # stability always opens (the WoW exception)
s3_enabled = false
respawn_replacement = "sticky"   # "new_life" is an owner opt-in
predictive.enabled = true
announced_events = "reserve"     # venues or reservations plus scenes, not the trigger
```

At K = 128, P = 2.0 is ≥256 entities within 150 m (≈3,600/km², ≈356 players within 250 m). Per §A2 this halves core
layers at 25k and cuts hot-spot layers from 15 to 10 at 50k; below ~10k, `rp_city` layers only hot spots.
`rp_city_strict` (perception trigger off; L2(b) and caps only) is the literal WoW analogue and identical at ≤2k. The
value is [INVENTED], validated by scenario 11 at M4 (RES-17).

### C2. Police, wanted and dispatch on the hooks

- **Links:** `custom:pursuit` (suspect ↔ units with visual contact or assigned; TTL 60 s after contact;
  `unsplittable`); `custom:custody`, `custom:escort`, `custom:ems_care` (`unsplittable`, `no-nudge`);
  `custom:conversation` (the gamemode detects voice within 10 m, both speaking within 20 s; TTL 20 s). Late units get
  a pull link (at the strip, or by R swap inside the group).
- **Wanted lock** `locks.set(suspect, "wanted", {ttlS: 120 after contact, pauseOffline: true})`: no escape by layer,
  interior or logout.
- **Chase into a layered group:** one attachment target at strip entry (V3), chosen by role balance and load, allowed
  above P = 1; the balancer moves non-engaged locals out; bystanders near the path are retargeted to watch it.
- **Role balance** for `role:police` and `role:ems`, demand = open calls per Space.
- **MDT:** calls world-wide; unit positions only for the viewer's Space or incident; incidents carry an opaque sector
  token from `SpaceRef`; no numeric ids (L10).
- **Crime gating:** count on-duty units in the site's Space plus pullable ones. Community robbery scripts gate on a
  minimum police count and a reset timer (behaviour reference only,
  https://github.com/qbcore-framework/qb-storerobbery; nothing copied).
- **Counties** are area sets for jurisdiction and call routing; jurisdiction never blocks a pursuit, and layering
  never depends on it.

### C3. Heist site

The crew forms a **scene**; `leases.acquire("acme.heist.site-1", {holder: scene, ttlS: 1800, cooldownS: 3600})`
records the active Space (P4); a `world` record shows "lockdown" in other layers; payouts go to the owner's DB plugin
as fenced calls keyed `vn.durableKey(lease.key, lease.epoch, slot)` (P3), optionally with a receipt (P6); loot
follows its carriers (A7). World-scoped per-site and per-account cooldowns stop "rob the same store in six layers"
(DL P5); WoW kept world bosses off layered realms (cogconnected 2019-10, secondary, via DL).

### C4. RP state-scope guidance (F6)

| State | Scope | Why |
|---|---|---|
| Money, inventory, property, vehicle ownership, records, jail | world, owner DB (P7/P8) | layers copy places, not people |
| Cooldowns, event progress, market counters | world, time-bucketed, never per-layer sums | anti-hop; WoW Ashenvale (S-WOW) |
| Phone, radio, 911, chat channels | world | must reach every layer (FFXIV tells, via DL) |
| Proximity voice, local chat | mutual visibility (V6) | hearing the invisible leaks layering |
| Clock, weather | world | identical in every layer |
| Scheduled shows | per layer, real-time driven | GW2 world-boss timers (via DL) |
| Live performer | one real entity, projected into other venue copies (R17) | a concert never splits |
| Placed décor, bases | `persistent` (L12) | one truth |

### C5. Other archetypes

| Preset | Layering | Notes |
|---|---|---|
| `default` (free-roam) | Part A | — |
| `racing` | race = scene, may cross groups; tracks are reserved venues; overflow spectators placed at gates | projected leaders (R17) |
| `heist` (co-op) | C3; responders pulled | — |
| `match` (BR, team modes) | each match is an **Instance** with a fixed roster | D4 = open-world crowds only (adopted default, L6) |
| `survival` | bases `persistent` (Star Citizen land claims [CONFIRMED](https://api.star-citizen.wiki/comm-links/18397), via DL); nodes per layer, world-scoped gather cooldowns | often `l_max = 1` |
| `meet` (drift, car meets) | meet lots as venues or seamed hot spots; announced meets reserve | no bubble (W9) |
| `minigames` | Instances from a shared-interior lobby | — |

**Illustrative Leonida groups** ([ASSUMED] from the poster; the repo ships only `data/mockworld`, R5): Vice Beach
behind the Catalan Bay causeways; Vice City metro including the Belville strip; the airport behind its fence; Port
Gellhorn behind the Draper Bay bridges; everything else single.

### C6. Exploits and counters (F = framework, G = gamemode example)

| Exploit | Counter |
|---|---|
| Hop to loot or rob again | F: hidden ids (L10), voluntary cooldown, sticky respawn. G: world cooldowns, fenced site lease |
| Escape police by layer, interior or logout | F: L11 across offline and reconnect, inherited locks, linger. G: wanted lock, pursuit link |
| Respawn to re-roll the copy | F: sticky respawn; `new_life` opt-in charges the cooldown |
| Probe a friend's copy via meeting requests | F: uniform charge, acceptance, limits (B6) |
| Sybils report tiny K | F: adapter-class K, clamp, floor, probation excluded (A3) |
| Flood a layer to keep police out | F: soft affinity, party ≤8, scene ≤64, caps. G: pulls ignore fill, rate-limited |
| Aim at someone to pin them | F: aiming never links (L4) |
| Abuse scenes, pulls or marks | F: capabilities, acceptance, per-target limits, quotas |
| Duplicate via migration | F: idempotent audited transfers (L9). G: value in the owner DB with idempotency keys |
| Exploit deferred-admission invisibility | F: unadmitted entities cannot act on the destination; forced admission at 300 m |

---

## Part D — Are the L13 budgets realistic? (chief-architect's NEEDS)

Budget: ≥80% of hot-spot players above layer 0's target reach an extra layer without S3 or a forced move; caps
exceeded ≤5% of event time. Model [ASSUMED]: arrivals 15% at S0 (spawn, interior exit, fast travel), 60% by vehicle
from beyond 150 m, 25% on foot from nearby. In a 50k core S2 almost never holds (N(150 m) ≈100 per layer after
layering), so a car is placed only if its route crosses a seam, and a walker only via a stairwell or gate seam.

| Hot-spot class | Seam coverage cars / walkers | Placed share | vs 80% |
|---|---|---|---|
| Venue with S0 gates | every arrival passes a gate | ≈100% | met |
| Authored open-air with seams | 80% / 30% | ≈70% | narrowly missed |
| Spontaneous, partial seams | 40% / 5% | ≈40% | missed |
| Spontaneous, no seams | 0 / 0 | ≈15% | missed |

The spontaneous 5× hot spot at 50k holds ≈2,100 players within 250 m against a 1,500 cap (RED-1); at ≤40% placement
the cap is exceeded for most of the event. **Recommendation** for ADR-0003 L13 (RES-1, gate M4):
1. Per-class budgets: venues ≥95% placed and ≤2% cap time; authored open-air ≥70% and ≤5%; spontaneous reported
   with an alert at >15% cap time, not gated (a gamemode can only convert it into a venue or reservation).
2. Count destination hints (B5) and scripted S0 fast travel (B4) as levers; with 30% of arrivals at S0 the authored
   class reaches ≈74%.
3. The 5× density is [ASSUMED]; real RP crowd data would settle it (research-analyst, still open).
4. If the authored class misses at M4, the next lever is an adapter occlusion query that makes corners S1 seams
   (R21), not looser seam rules.

---

## Part E — Requirements for engineering (prioritised, advisory)

Trace: (LP section / archetypes). All are framework mechanisms; none is gameplay.

### E1. Requirements

**P0, before the M4 layering simulation**
- **R1** Group data with presets, approach strips, `[[approach_seam]]`, venues (shared interiors with gate portals),
  occluders, hot-spot areas; A8 validator incl. seam flow coverage. (A2, A8 / all)
- **R2** Pressure per client and per 250 m square at 1 Hz with adapter-class K, clamp, floor, probation exclusion;
  exported to the placer and metrics. (A3 / RP, events, meets)
- **R3** Placer reads per-group presets from `layering.toml`, hot-reloadable; identical in a cluster of one; tests
  can set K = 8; no queue path. (A3, A6 / all)
- **R4** Link and lock kinds in data (hardness, cap, TTL, `unsplittable`, `no-nudge`), pull links, per-kind offline
  defaults. (B1, B2 / RP, heists, racing)
- **R5** Safe-moment classifier S0-A, move scheduler with L8 rates and never rules, script marks with client
  full-screen confirmation. (A4, B4 / all)
- **R6** Predictive approach placement: pending targets, seam execution, destination hints, per-hot-spot rate.
  (A5 / RP, meets, events; RES-1)
- **R7** Deferred admission and nudges on every Space change and edge crossing. (A6 / all)
- **R8** Entity Space-change policies (`follow | base | despawn | stay`, `persistent`) with occupancy checks and
  audited idempotent moves. (A7 / RP, heists, survival)
- **R9** L13 metrics per hot-spot class (placed share, cap time, forced moves); L10 per crosser class. (D / all)

**P1, before the first public layered world**
- **R10** Shared interiors and venues copied at their gates; home Space per occupant; exit placement through L3;
  `per_layer` opt-out. (A8 / RP, events, minigames)
- **R11** Role-balance hints with demand. (B5 / RP, team modes)
- **R12** Meeting-request API with acceptance, uniform charge and limits. (B6 / RP, free-roam)
- **R13** Reservations pre-opening layers or venue copies. (B5 / events, racing, meets)
- **R14** One IDL surface for Luau and TS: `SpaceRef`, §5.5 hooks, links, locks, affinity, roles, marks, hints,
  follow bindings, reservations, meeting requests; no `cell` scope, no client Space handle. (B / all)
- **R15** Interest priority keeping linked and scene members at full detail when P > 1. (C1 / RP)
- **R16** Management views and powers: P heat map, move log with reasons, component graph, force-move, freeze a
  group's layer count, layer-blind spectate; audited (§5.18). (A / operators)

**P2, later**
- **R17** Projected live entities: read-only, non-colliding replicas in a venue's other copies, all claims rejected.
  (C4, C5 / concerts, racing)
- **R18** Mock toggles for fade, pairwise no-collision, occlusion, AGL, nav routes ([UNKNOWN] for GTA VI). (A4, A5 /
  all)
- **R19** Aircraft class A and air placement. (A4 / RP air units, racing)
- **R20** Instance templates for matches and minigames (the mechanism exists). (C5 / match, minigames)
- **R21** Adapter occlusion query that makes corners S1 seams, if R9 shows the authored class missing. (D / RP, meets)

### E2. Simulation scenarios (qa-engineer, ADR-0003 N6)

1. A 70 m/s chase over a causeway strip into a 4-layer group: the suspect never vanishes for a pursuer.
2. A 200-car convoy entering a group, with and without a scene.
3. A police helicopter over a 3-layer core plus 50 unengaged aircraft.
4. Rush-hour drain 3 → 1: moves per player per hour; zero moves while engaged.
5. 300 bots flooding one layer with party invites.
6. A reserved 2,000-player venue concert with a projected performer.
7. A 300-player stampede into one shared interior: copies at the door.
8. Ten role members over four layers under robbery attempts.
9. Mass convergence on causeway lanes: admission p99 and nudge rate.
10. 25% sybils reporting K = 8 at a hot spot: no layer opens.
11. `rp_city` at 10k, 25k, 50k: layer counts per §A2; L13 per class (Part D).
12. Meeting-request probing: the requester's observable outcome is identical whether or not B is in another copy.
13. A locked player reconnecting into a DRAINING Space lands in the component's current Space.

### E3. Unknowns

[UNKNOWN] GTA VI K, interiors and doors, tunnels and occlusion, fade, no-collision, AGL, nav routes, speeds (Q-016,
Q-017, Q-027); real RP crowd distribution (60% city share, 5× hot spot are [ASSUMED]); GW2/ESO/Destiny/Star Citizen
merge policies. Novel: vehicle-speed copy seams have no verified precedent (RES-2); predictive placement is untested
(RES-1).

---

## Changelog

Rev 1 (2026-11-28): first policy, 21 requirements.

## Revision 2 — 2026-11-29

**Size:** 50,134 → ≈35,000 bytes (−30%). Removed: the options table, the jurisdiction and Leonida zone tables, the
H8-H13 positions (now ruled in contracts §8) and the embedded report.

**D11.** *Removed:* R8 "global services" (economy, inventory and ownership with the DB as truth; phone, radio and
dispatch as framework services), now owner guidance (C4); `dispatch.availableUnits` (gamemodes count via `SpaceRef`,
C2); the agency table (counties are area sets); drops "owner-bound to the dropper" (no item semantics, A7).
*Generalized:* wanted lock → gamemode locks (B2); pursuit, custody, EMS, conversation links → `custom:` kinds (B1,
C2); police and EMS balance → role-balance hints (B5); crew-pinned singleton sites → P4 fenced leases with a scene
holder (C3); `layerScope` → entity policies and follow bindings (A7); `player.layer` and `onLayer*` → `SpaceRef` and
§5.5 hooks; scopes `layer`/`zone` → `space`/area sets. *Moved to non-normative Part C:* RP state, police, MDT and
dispatch, heists, Leonida groups, archetype presets.

| Id | Resolution |
|---|---|
| RED-1 (major) | Predictive placement (A5); venue and seam authoring with a coverage validator (A8); destination hints (B5); per-class L13 budgets (D). **Residual RES-1**, gate M4: spontaneous open-air hot spots stay below 80%; network-architect + gameplay-designer |
| RED-10 (minor) | Coherent strip targets kept as an accepted trade-off; the worst-class budget is ADR-0003 L10; NPC attachment per V3 |
| RED-20 (1) (minor) | QBCore config line replaced by a behaviour paraphrase and a repository link (C2) |
| RED-21 (minor) | All stale rules aligned: aim never links (B1); meeting rule an accepted voluntary request (B6); sticky respawn, `new_life` opt-in (A4); locked reconnect whatever the window, configurable offline pause (B2); drops are generic entities (A7); scopes and hooks (A1, B5); vocabulary (A1); bubble withdrawn (A2, W9) |
| SEC-12 (minor) | Adapter-class K, clamp, floor 64, probation excluded (A3); scenario 10 |
| RED-18, SEC-21 (minor) | Locked reconnect into DRAINING and the lock record at disconnect followed (B2); scenario 13 |
| SEC-11 (minor) | Entity interactions follow V5 reach (A7) |
| RED-3 / SEC-2 (major) | Generalized: the heist example uses a P4 scene holder with one active Space (C3); no crew holder |
| RED-8 / SEC-10 (major) | Generalized: receipts (P6) are optional in C3; LP defines no value intents |
| SEC-1, RED-4, RED-5, SEC-3, SEC-4 | Moot under D11: LP's R8 reliance on a framework DB is gone; owner guidance in C4 and F6 |
| r2 red team #16 (minor) | `rp_city` open 2.0 / 180 s, fill 1.2, WoW RP-realm evidence re-fetched 2026-11-29 (C1). **Residual RES-17**, gate M4 (scenario 11) |
| r2 security #19, #20 | Closed by A4, B1, B6 |
| r1 findings 4, 12 | Kept: speed-aware fill (A3); perception trigger with the L2(b) secondary cost |
| r1 finding 8 | Moot under D11 (DB as truth is owner territory) |
| Other RED/SEC ids | Not aimed at LP; see contracts rev 3 "Revision 4" |
