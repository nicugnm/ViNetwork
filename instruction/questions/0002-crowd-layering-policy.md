# Q-0002: crowd-layering-policy

- Asked by: network-architect   Routed to: gameplay-designer   Date: 2026-11-28
- Full design: `instruction/design/layering-policy.md` (cited as LP below). Prior art: `research/density-layering.md` (DL).
- Web access: I re-fetched the Blizzard layer-manager post and `qb-storerobbery` config on 2026-11-28. The other
  prior-art facts come from DL as accessed by research-analyst on 2026-11-28.

## Question
"Design the player-facing policy for COPIES (layers) of crowded map areas in a seamless GTA-style world of up to 50k
players, sharded by counties/regions." This blocks ADR-0003 §D6 (hot-spot policy) and the layer API in
ADR-0004/0006. It must satisfy D2 (one world), D4 (copies, never queues) and D5 (Lua(u) + TS).

## Answer
Layer only where it is crowded. Trigger on what players can perceive, not on server CPU. Keep groups and engagements
together. Move people only at safe moments. Merge only by draining. Keep almost all state global. All numbers below
are [INVENTED] tunable defaults that ship in a data file.

1. **Unit:** static, authored **layer zones** with density-targeted fill: LZ-VB Vice Beach, LZ-VC Vice City metro
   including the Belville strip, LZ-AP VCIA, LZ-PG Port Gellhorn. Zone edges sit at chokepoints. Venues and interiors
   are their own copy units, and a dynamic bubble is the fallback for spontaneous crowds. Everything else, most of
   Leonida, stays in base layer 0 (LP §2).
2. **Trigger:** P = N(entities within 150 m) / K, with K = 128. Open a layer at p75(P) ≥ 1.0 for 60 s; fill toward
   0.8; affinity headroom +25%; emergency at p50 ≥ 2.0; close when the projected post-merge P ≤ 0.6 for 10 min; minimum
   lifetime 20 min; l_max 16, beyond which the server degrades and never queues. Expected copies [ASSUMED arithmetic]:
   the core needs 1 layer at 10k, 2 at 25k and 3 at 50k; 5× hot spots need 3, 8 and 15 (LP §2.4, §3). A CPU
   "simulation floor" is a secondary trigger only, per review finding 12.
3. **Assignment** (lexicographic):
   - hard links: same vehicle, party ≤ 8, pursuit including assigned units, combat 30 s, custody/EMS, trade,
     conversation, pinned scene;
   - wanted lock;
   - police/EMS role balance;
   - soft affinity, GW2-style (crew, friends, job, language, recent layer);
   - local density, with through-traffic sent to the sparsest layer;
   - a meeting rule that merges mutual friends within 1 km.

   Players see no layer data. Police see same-layer and same-incident units plus a global call board. Admins see
   everything (LP §4).
4. **Transitions:** safe-moment classes:
   - S0 hidden seams (spawn, respawn, doors, garages, fast travel);
   - S1 authored tunnels;
   - S2 isolation (nobody within 150 m in either layer);
   - S3 optional 0.6 s fade at walking speed;
   - R responder swap;
   - A aircraft above 300 m AGL.

   Moves are never allowed while engaged, wanted, a lone passenger, or flying low. Voluntary hops go only through party
   joins, with a cooldown of 30 s → 2 → 5 → 15 min. At a zone edge, band players are pre-assigned one target layer
   (H11), and every layer change uses **deferred admission** (10 m clearance), so no two cars ever overlap. A chase
   enters a zone as one component, and later units inherit its layer. Convoys need a pinned scene (LP §5).
5. **Merge:** the closing layer drains: no new assignments, and people leave at their next safe moment. It is never
   retired under players (WoW SoD lesson). Owner-bound entities migrate atomically with arrival occupancy checks.
   Transient junk despawns. Persistent objects live only in layer 0. An emergency ladder (5 steps) replaces ADR-0003's
   "nobody is kicked" absolute (LP §6).
6. **State:**
   - Global: money, inventory, ownership, phone, chat, radio, dispatch, wanted, clock, weather, per-site and
     per-account cooldowns.
   - Per layer: physics entities and proximity voice (audible iff visible).
   - **Layer-neutral interiors**: hospital, PD, housing, shops and prisons are shared by all layers. They act as
     meeting points and rebalancing doors, and get interior copies when crowded.
   - **Singletons**: heist sites and vaults are pinned to one layer and show "lockdown" elsewhere.
   - **Projected singletons**: performers.
   - Events are driven by real time, never by cross-layer counters (LP §7).
7. **Exploits:** global cooldowns and singletons stop duplicate robberies; the wanted lock and pursuit links stop
   layer escapes; reconnects return to the same layer; party and scene caps plus dispatch pulls stop layer flooding;
   layer ids stay hidden; migration is atomic and audited (LP §8).
8. **Counties:** they are jurisdictions and HUD names (Vice-Dale: VCPD and Vice Dale PD; Leonard: Sheriff; Kelly:
   Port Gellhorn PD; Highway Patrol on interstates; Coast Guard at sea). Agency names come from a secondary fan
   analysis, so [ASSUMED]. Regions are network shards. Layer zones are a third overlay, authored at the Catalan Bay
   causeways, Draper Bay bridges, airport fence and the sparse land of West Vice-Dale, Grassrivers and Hamlet (LP §9).
9. **Requirements for engineering:** R1-R21 in LP §11. The P0 items are layer id in the partition key, the perception
   metric, a queue-free layer manager that works in a cluster of one, the engagement graph, the safe-moment scheduler,
   approach bands with deferred admission, atomic migration units, global services and anti-hop rules.

## Options
Per item. Full tables are in LP. The recommendation is marked ★.
1. Unit: (a) whole county; (b) static region; (c) district; (d) dynamic bubble; ★ (e) static layer zones at
   chokepoints with density-targeted fill, plus venues, plus a bubble fallback.
2. Trigger: (a) server CPU per cell (contradicted by review finding 12); (b) raw player count per spot (ADR-0003's
   2-3k); ★ (c) perception pressure N(150 m)/K with hysteresis and reservations.
3. Assignment: (a) load only (WoW 2019); (b) affinity only (GW2); ★ (c) hard links, then wanted lock, then role
   balance, then affinity, then density/speed, plus the meeting rule.
4. Transitions: (a) instant swap anywhere (WoW: "removed mid-battle" complaints); (b) only at loading seams
   (GW2/ESO/FFXIV; too rare in a seamless GTA map); ★ (c) a ranked set of safe-moment classes with never-rules,
   approach bands and deferred admission.
5. Merge: (a) never merge until restart (WoW 2019: empty off-peak); (b) retire and evict (WoW SoD, reverted);
   ★ (c) drain with hysteresis and a minimum lifetime.
6. Interiors: (a) per-layer interior buckets; ★ (b) layer-neutral by default, with interior copies when crowded and a
   per-interior opt-out.
7. Aircraft: (a) always layer 0; (b) unlayered airspace above 400 m; ★ (c) ordinary layer members, re-layered only
   above 300 m AGL or on the ground.
8. Borders: (a) layer edge = county line; (b) layer edge = region seam; ★ (c) a separate layer-zone overlay at
   chokepoints, validated in CI.

**Recommendation:** adopt ★ for all eight. Ask network-architect to change ADR-0003 §D6: remove "or a queue", replace
the player-count hot-spot table with the P metric, and adopt the 5-step emergency ladder. Gate the novel part
(re-layering at zone edges at vehicle speed, which DL says has no shipped precedent) on N6 scenarios 1, 4 and 9 in
LP §11.1.

## Tags
Claims tagged [CONFIRMED](source) / [ASSUMED] / [INVENTED] inline in LP.
- [CONFIRMED], re-fetched 2026-11-28: WoW layer manager forced moves at the absolute maximum, retirement causing
  moves, and the revert (https://us.forums.blizzard.com/en/wow/t/1742396, Aggrend, 2023-12-15 UTC); qb-storerobbery
  police minimum 2 and 30-min reset (https://raw.githubusercontent.com/qbcore-framework/qb-storerobbery/main/config.lua).
- [CONFIRMED] via DL, not re-fetched: GW2 affinity scoring, WoW hop cooldown, FFXIV pre-planned instances, Sea of
  Thieves migration bugs, Star Citizen land-claim split, Albion zone capping, FiveM routing buckets.
- [CONFIRMED] county and place names on the official map poster (lore/canon.md S2).
- [ASSUMED] agency names (secondary fan analysis S6); densities and copy counts (arithmetic on Q-0001 assumptions);
  whether BR matchmaking falls under D4.
- [UNKNOWN] all GTA VI engine facts (K, interiors, tunnels, fade, collision disable, AGL, speeds).
- [INVENTED] every threshold, zone, rule and API name.

Confidence:
- high on the shape (area-scoped, engagement-aware, safe-moment, drain-only, mostly global state);
- medium on layer-neutral interiors and the P metric;
- low on the default numbers and on deferred admission at causeway lane density, which needs simulation.
