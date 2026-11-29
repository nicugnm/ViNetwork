# Research: sharding ONE seamless world by map regions (precedents and recommendation)

Author: research-analyst · Date: 2026-11-28 · Tier T2 · Status: advisory (architects decide)
Routed from: network-architect. Binding inputs: decisions D2 (50k in one world, sharded by counties/regions,
cluster-built, starts as one), D3 (host-agnostic), D4 (copies/layers, never queues).

Web access: **worked** (WebSearch, WebFetch, `gh` GitHub API, `curl` for wiki raw pages).
Tags: `[CONFIRMED](URL, accessed 2026-11-28)` / `[ASSUMED]` (inference or training knowledge, marked when unverified) /
`[UNKNOWN]` / `[INVENTED]` (design budgets we choose). "secondary" = press or fan wiki, not the vendor.
No GTA VI leaked material used. GTA VI vehicle speeds are **[UNKNOWN]**; the 70 m/s (car) and 250 m/s (aircraft)
figures in this file are the routed question's design inputs, treated as [ASSUMED].

---

## TL;DR

1. **Nobody has shipped 50k players in one seamless, real-time action world.** The largest real single-world numbers
   are EVE Online (one shard, but systems joined by load-screen gate jumps; 10,253 peak in one system in April 2026,
   when the node collapsed) and Star Citizen (700-800 per shard in 2026, static meshing). Dual Universe's "30,000"
   was AI bots. Hadean/Aether Wars' 14,274 clients was a one-hour demo that included AI clients. All are cited below.
2. **Fixed regions work only when crossings are rare and slow.** Second Life is the clearest negative example:
   256 m regions, about 100 avatars each, and a crossing that freezes the object for **about 1 s typically, 0.5-10 s**
   overall. It also loses passengers (the "half-unsit") and breaks at four-region corners. At 70 m/s a car would
   cross a 256 m SL region every ~3.7 s. [CONFIRMED + ASSUMED arithmetic]
3. **Every system that worked hides the seam behind a stable client endpoint**: BigWorld BaseApp proxies, the Star
   Citizen Replication Layer, New World's 4 "remote entry points", and the MultiPaper proxy. The client never
   reconnects. A cell or region change is a server-side ownership transfer.
4. **Every system that handled hot spots made the partition load-aware**: BigWorld moves cell boundaries; Hadean and
   Dual Universe split and merge cells by density; Folia merges and splits regions by player proximity; EVE pre-maps by
   a load fingerprint and moves big fights onto dedicated nodes; New World gives each hub two **non-adjacent** grid
   cells; Star Citizen's static territories could not split, so it spins up instances first (QDSM, 4.10).
5. **D2 as literally stated (one shard per county) cannot reach 50k.** Vice-Dale holds ~45-50% of the built-up area.
   If 60% of players are there, one county shard holds ~30,000 players. The best measured per-process figures are
   1,410 (FiveM), ~300 per Ashes of Creation worker, and 700-800 per *multi-server* Star Citizen shard. **Closest
   alternative that keeps D2's intent:** counties and regions are the **top-level static shards**, and each one splits
   internally into **dynamic cells** (and copies or layers under D4). See §4.
6. **Recommended hierarchy:** World → Layer (D4 copies) → Space (exterior or interior id) → **Region shard** (static,
   data-authored polygon, county/marketed-region aligned, seams on water and sparse land) → **Cell** (dynamic k-d
   split and merge inside a region) → entities. Clients connect to a **gateway** that never changes during play.
7. **Speed:** keep the owning client simulating through a handoff, so nothing freezes (SL's root failure was
   freezing the object). Move the vehicle together with its occupants as one **migration unit**, pre-subscribe the
   neighbour by velocity, and add hysteresis. Aircraft and other fast movers belong to a coarse **airspace region**
   rather than crossing ground cells every few seconds.
8. **Cluster of one is a proven pattern.** Folia states that single-threaded Paper "can be viewed as one giant
   region", BigWorld runs all of its processes on one machine for development, and the Star Citizen Replication Layer
   started as one "Hybrid" node. The trap is that a single process never exercises seams. CI must therefore run
   single-process builds with **many tiny cells**.

---

## 1. Precedent matrix

| System | Partition unit, how chosen | Crossing mechanism and latency | What breaks at borders and at speed | Hot-spot handling | Numbers | Production outcome |
|---|---|---|---|---|---|---|
| **Second Life** | Fixed 256 m square region, one simulator process each. **Static** | The losing sim sends agent data to the gaining sim. A crossing starts 1 m past the border. The viewer gets `CrossedRegion` and re-creates the object. Object freeze is ~1 s typical, 0.5-10 s range | Double crossings at 4-region corners or at high speed; passengers lost ("half-unsit"); viewer extrapolation errors; objects falling through floors | None automatic. Per-region avatar cap; "four-corner" stages | ~100 avatars per full region (110 default since 2017); homestead 20 (25) | Shipped since 2003. Crossings never fully fixed |
| **OpenSimulator** | Region, optionally a **var-region** of 256-4096 m (multiples of 256, square). **Static** | Same SL protocol | Mixed sizes: "expect glitches … especially with physics and crossings" | None | — | Shipped (open source) |
| **EVE Online** | Solar system → node, mapped at **startup** by recursive bisection on a load fingerprint. Static during the run | Stargate jump = a session change (a loading transition, not seamless) [ASSUMED] (training knowledge) | Not seamless by design, so nothing to break at a border | Fleet-fight notification moves a system onto a "dedicated high-performance node" at downtime; Time Dilation (TiDi) slows the clock | 10,253 max in one system (Apr 2026); 6,557 (Oct 2020) | Works for 20+ years. A single-system node still collapsed in 2026 |
| **Star Citizen** | **Static** territories (for example "microTech … is a territory and has a server looking over it"). Dynamic is planned; 4.10 adds QDSM instancing | Replication Layer between clients and game servers. Authority passes to the next server that has the entity streamed in | Static servers "can't spin up additional servers"; entity persistence across server boundaries is still a challenge (secondary) | QDSM: spin instance servers up and down by load ratio. Territories are not subdivided yet | 500/shard at 4.0 (Dec 2024); 700-800 (2026); 35,890 concurrent total peak (2026) | Shipping as alpha. Dynamic meshing in the PU not delivered |
| **BigWorld** | **Cells** (non-overlapping, covering the space) on CellApps. CellAppMgr **resizes cells by load** | Real entity moves to the new cell; ghosts in neighbours within AoI or ghost distance; the BaseApp proxy hides cell changes from the client | Ghost cost grows when cells are smaller than the AoI [ASSUMED] | Dynamic boundary movement | 10 Hz client updates by default | Shipped (World of Tanks lineage) [ASSUMED] (training knowledge) |
| **SpatialOS** (Worlds Adrift, Mavericks, Scavengers) | Workers hold authority over entity components. A load balancer hands authority over and shrinks an overloaded worker's area. Overlapping "authority bands" prevent thrashing (patents) | Authority handover; the incumbent worker is told ahead of time (patent) | No public production data | Load balancer re-delegates entities | Mavericks: 1,000 planned → 400 on 12×12 km → 100 in private build (secondary) | **All three ended**: Worlds Adrift closed 2019-07 (not viable, could not run outside SpatialOS); Mavericks cancelled 2019 (funding); Scavengers closed 2022-12 |
| **Hadean Aether Engine** | **Octree** leaves, one worker each; "dynamically spawned, split, merged and despawned based on instantaneous load" | Leaves exchange entities and interactions with neighbours | Not public | Dynamic split and merge | Aether Wars (GDC 2019-03-21): 3,852 humans, 14,274 clients incl. AI, 10,412 concurrent peak | Demo only. Not a shipped game |
| **Dual Universe** | "No predetermined segmentation of space"; regions "continue to get smaller … based on population density" (secondary) | Not public | Not public | Dynamic splitting; queue if hardware is exhausted (CEO) | 30,000 **AI** players on Alioth (2019) | Released 2022-09-27; servers shut down 2025-08-27 |
| **Ashes of Creation** | Realm geography divided across servers; "dynamic gridding" shrinks the authority area (studio claims, secondary) | Data passes from the old server to the new one; a reduced "proxy" copy is used for cross-server interaction (secondary) | Cull distance cut while dynamic meshing was pending (fan wiki) | Dynamic gridding (claimed) | ~300 players + ~2,500 NPCs per worker at ~30 Hz (fan wiki); >8,000 on one realm (May 2025) | Early Access 2025-12. Studio largely collapsed 2026-02 |
| **New World** | Grid over the world; each of **7 hubs** owns **two non-consecutive** grid subdivisions | "State information is handed from hub instance to hub instance"; clients connect to 4 REPs (the only public IPs) | Not public | Static grid. Non-adjacent assignment dilutes local hot spots [ASSUMED inference] | 2,500 players + 7,000 AI per world at 30 Hz | Shipped 2021. Worlds were capped, with queues at launch |
| **MultiPaper** (Minecraft) | **Chunk ownership**, first come first served via a Master. Players are spread over servers **by load, not by location** | Chunk owner ticks it and other servers subscribe; the player stays on its server | Plugins must not keep server-local state; events fire on any server | Add servers; the proxy sends joins to the least-busy server | "upwards of 1000" (aspirational) | Public beta, last push 2025-05 |
| **PaperMC Folia** | Regions = groups of N×N-chunk sections that **merge when near and split when apart**; each ticks on a thread pool | Async teleport: the entity "cannot tick until the teleport has completed, and the timing is undefined" | Clustered players form one big region (no parallelism) [ASSUMED inference]; "expectations for compatibility at 0" for plugins | Automatic merge and split by proximity | ~330 peak on test server; 20 TPS per region | Shipping, actively maintained (push 2026-11-24) |

---

## 2. Notes per system (facts with sources)

### 2.1 Second Life / OpenSimulator: the negative reference for fixed regions
- [CONFIRMED](https://wiki.secondlife.com/wiki/Region_crossing) Regions are 256 m. "The center of the root prim of the
  linkset must be one meter past the boundary for crossing to trigger." For vehicles, "the center point of the root
  prim of the vehicle triggers the crossing." Double crossings "often happen at corners where four regions meet, or
  with very fast movement", and the sims are not interlocked against them. A crossing that stays out of sync "for more
  than a few seconds … has failed". Vehicles with several avatars are "poorly understood and unreliable".
  (Community-written wiki page.)
- [CONFIRMED](https://github.com/John-Nagle/lslutils/blob/master/regioncrossing.md) (J. Nagle, 2018, measured):
  "Failed region crossings are failed teleports". "Vehicles with avatars on board are teleported without their
  avatars." Object freeze is about 0.5 s best case, ~1 s typical, up to 10 s. Passenger re-arrival takes 40-150 ms.
  Injecting 1,000 ms of delay makes "almost every double region crossing" produce a half-unsit. Fixes: freeze the
  vehicle until passengers arrive, slow down near corners, clip viewer extrapolation at borders (Firestorm
  FIRE-21915), and extend road prims past the edge. His conclusion: crossings can be fixed "but cannot be made
  instantaneous".
- [CONFIRMED](https://community.secondlife.com/forums/topic/451190-merrily-we-bump-along/) (secondary) The viewer
  extrapolates for about 1 s, then stops the vehicle until the handoff completes.
- Avatar caps: [CONFIRMED](https://modemworld.me/2017/04/04/improved-region-capacity-and-access-in-second-life/)
  (secondary, reporting a Linden announcement) full regions went from 100 to 110 and homesteads from 20 to 25 in 2017.
  [CONFIRMED](https://wiki.secondlife.com/wiki/Events) many events cap at 30-50 for performance.
- **Neighbour visibility ("child agents"):** [CONFIRMED](https://patentimages.storage.googleapis.com/b2/89/f7/5d1f12e010d4e9/US20030195735A1.pdf)
  (Linden patent application) the main agent creates **child agents** on neighbouring sims, which feed the viewer
  objects in those regions. A forum post says child agents do not count toward the region cap and get about half the
  update rate. That last claim is [ASSUMED] (old forum, anecdotal).
- **"Four-corner" trick:** [CONFIRMED](https://ryanschultz.com/tag/sinespace/page/27/) (secondary, 2018) planners
  build "'in the round' stages at the intersection of four adjoining sims in order to increase potential crowd
  capacity". An old forum post reports this works for about 100 avatars but is "not smooth"; that report is [ASSUMED].
  Lesson: users will **game the partition**. Corners give 4× capacity *and* the worst crossing behaviour.
- **Var-regions:** [CONFIRMED](http://opensimulator.org/wiki/Varregion) "enables region sizes larger than 256x256 …
  with borders farther apart". Sizes must be "a multiple of 256 and less than or equal to 4096" and square. "One
  region can only have one adjacent region per side … or viewers may crash." With mixed sizes, "expect glitches from
  time to time, especially with physics and crossings". The fix for crossings was *fewer borders*, not better borders.

### 2.2 EVE Online: static mapping plus operator reinforcement plus graceful slowdown
- [CONFIRMED](https://www.eveonline.com/article/building-a-balanced-universe) (2013-12-03) "we track an estimated
  load fingerprint of all solar systems". The premapper bisects the heaviest cluster recursively (X/Y split), moving
  "the split line a given distance towards the more heavy of the two halves", and commits the mapping "during startup".
- [CONFIRMED](https://eveonline.com/article/changes-to-the-fleet-fight-notification-system) (2018-01-22) Fleet-fight
  requests must be filed "at least one hour before the downtime prior to your anticipated battle". The system is put
  "on a dedicated high-performance node". [CONFIRMED](https://www.eveonline.com/news/view/fleet-fight-notifications-you)
  (2016) "only reinforces the actual solar system that is requested".
- [CONFIRMED](https://www.eveonline.com/news/view/clash-at-atioth) (2026-04-16) "over 6,500 people were in system"
  and "up to a maximum population of 10,253". The reinforced, isolated node "collapsed under that pressure". "Almost
  immediately the system was automatically remapped to another dedicated node", but clients disconnected and had to
  reload. Sovereignty even reverted "to a state from earlier in the day".
- Live, non-destructive remapping: no source confirms it exists. [UNKNOWN]. A 2013 forum reply said it was "not
  currently possible", which is [ASSUMED] to still describe the general case.
- [CONFIRMED](https://www.eveonline.com/news/view/introducing-time-dilation-tidi) (2011-04-22) TiDi slows the game
  clock "to maintain a very small queue of waiting tasklets". Only "one tasklet can be running at any given time".
  The post set no floor (10% was an example).
- Lesson for us: EVE avoids seamless crossings entirely (gate = transition). Its tools are **load-aware static
  mapping, pre-planned reinforcement, and graceful degradation**. TiDi does not transfer to a model where clients own
  physics: clients run in real time and cannot be slowed [ASSUMED]. Degrade send rates instead.

### 2.3 Star Citizen: static meshing, Replication Layer, QDSM
- [CONFIRMED](https://api.star-citizen.wiki/comm-links/18397) (official Q&A, mirror) "one server node that controls
  the entity, and multiple other server nodes that have a client view of this entity". Authority "needs the ability
  to transfer between server nodes". In static meshing "everything is fixed in advance, including the number of server
  nodes per shard". The Replication Layer was planned as "a single Hybrid server node" first, later microservices.
  "We can decouple the client and server-streaming radius."
- [CONFIRMED](https://starcitizen.tools/Comm-Link:Letter_from_the_Chairman_-_2026-08-27) (2026-08-27) "each universe
  shard has a set number of servers, each allocated to different areas". "So microTech … is a territory and has a
  server looking over it." "The static system doesn't have the ability to spin up additional servers to split the
  simulation load." "Instancing in 4.10 is the first use case of dynamic server meshing … Quasi Dynamic Server Meshing
  (QDSM) because we are not yet subdividing territories." Peak concurrency was 35,890 across all shards.
- [CONFIRMED](https://starcitizen.tools/Replication_layer) (fan wiki) the Replication Layer arrived in 3.18. On a
  server crash "the client stays up, still connected to the replication layer", and a replacement server restores
  state.
- Numbers: [CONFIRMED](https://starcitizen.tools/Server_meshing) (fan wiki) 500 per shard at Alpha 4.0 (Dec 2024);
  Test E (2024-10-10) pushed the Hybrid to a 2,000 cap. [CONFIRMED](https://starcitizen.tools/Shard) (fan wiki, citing
  Roberts 2026-02-27) "700 to 800", goal >1,000 in 2026, 10,000+ long term.
- [CONFIRMED](https://starcitizen.tools/Server_meshing) (fan wiki) Other games' meshing usually relied on "a
  transitional space such as a corridor or an elevator, or … continents separated by water". This supports our
  water-seam advice.

### 2.4 BigWorld: cells, ghosts, proxies
- [CONFIRMED](https://howarduong.github.io/github.io/doc/html/server_overview/ch04.html) (doc mirror) "cells do not
  overlap, and collectively they cover all game spaces". CellAppMgr balances "by varying the size of the cells". Ghosts
  are created for an entity "within the AoI distance (or ghost distance) of a cell boundary". The BaseApp's purpose is
  to "isolate [the client] from transitions of its entity between CellApps". Updates run "at 10 Hertz (configurable)".
- [CONFIRMED](https://howarduong.github.io/github.io/doc/html/server_installation_guide/server_installation_guide.html)
  Single-machine install is "perfectly acceptable" for small-scale development. CellApps, BaseApps and LoginApps can
  run as multiple instances.
- **Legal note:** GitHub hosts copies of BigWorld source ("BigWorld OSE 2014" and others). Their licence status for
  our use is [UNKNOWN]. **Do not read or copy them**; use the published docs only (clean-room rule, AGENTS.md §7).

### 2.5 SpatialOS games: why they struggled
- [CONFIRMED](https://pcgamer.com/the-1000-player-battle-royale-game-mavericks-proving-grounds-is-canceled)
  Mavericks was cancelled 2019-07 "due to insufficient funding". [CONFIRMED](https://wccftech.com/marvericks-proving-grounds-cancelled/)
  (secondary) scope shrank from 1,000 to 400 players on a 12×12 km map, and an early private build supported 100.
- [CONFIRMED](https://en.wikipedia.org/wiki/Worlds_Adrift) Worlds Adrift was discontinued on 2019-07-26 as "no longer
  commercially viable". [CONFIRMED](https://steamcommunity.com/app/322780/discussions/0/1644290458825499424/)
  (developer forum post) "these costs are not compatible with the amount of players". The game could not be hosted
  outside SpatialOS's infrastructure, so it could not be released for self-hosting.
- [CONFIRMED](https://blog.unity.com/en/news/our-response-to-improbables-blog-post-and-why-you-can-keep-working-on-your-spatialos-game)
  (Jan 2019) a public Unity-Improbable ToS dispute put SpatialOS-on-Unity games at platform risk.
- [CONFIRMED](https://pcgamer.com/pvpve-shooter-scavengers-will-shut-down-without-ever-leaving-early-access)
  Scavengers shut down 2022-12-16, still in Early Access, after Improbable's pivot (secondary).
- Mechanism (patents only, [CONFIRMED](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10303821)):
  load balancer removes delegated entities from an overloaded worker, which "may shrink the worker's interest region".
  "Overlapping intended authority bands" prevent "authority thrashing". These describe a design, not proven behaviour.
- Lesson: the failures were mainly **economics and lock-in** (vendor-hosted runtime, per-use cost, engine ToS), not
  proven failures of the spatial algorithm. D3 (host-agnostic, self-hostable) directly avoids that failure mode
  [ASSUMED synthesis].

### 2.6 Hadean Aether Engine / EVE: Aether Wars
- [CONFIRMED](https://fenris.com/news/2019/eve-aether-wars-successfully-achieves-groundbreaking-14-000-ship-battle)
  (CCP press release, 2019-03-21) "3,852 players … battled each other for an hour". There were 14,274 ships including
  AI-connected clients, and "Concurrent combatants peaked at 10,412". Hosted on Azure. Partitioning was not described.
- [CONFIRMED](https://hadean.com/blog/mmorpgs-its-time-to-rethink-game-architectures) (vendor blog, 2017-12-01)
  "Our approach uses an octree to hierarchically subdivide space". "Leaf workers are dynamically spawned, split,
  merged and despawned based on instantaneous load." The prototype reached 256 workers. A master "can coordinate
  hundreds or thousands of workers". Unverified vendor claims.

### 2.7 Dual Universe (CSSC)
- [CONFIRMED](https://kotaku.com/30-000-players-on-the-same-game-server-is-an-impressive-1833296032) (2019-03-14)
  "The 30,000 players were AI, of course, aimlessly wandering the planet's surface."
- [CONFIRMED](https://massivelyop.com/tag/server-technology/) (secondary, 2016) regions "continue to get smaller and
  smaller based on population density". Per the CEO (via search snippet of the Medium post, which returned 403), if the
  hardware limit is reached, "new players trying to enter the system will be asked to queue". That is [CONFIRMED]
  only as a search snippet.
- [CONFIRMED](https://en.wikipedia.org/wiki/Dual_Universe) Released 2022-09-27. Servers shut down 2025-08-27.

### 2.8 Ashes of Creation
- [CONFIRMED](https://mein-mmo.de/en/a-new-mmorpg-claims-it-has-achieved-the-breakthrough-that-star-citizen-dreams-of-will-change-mmos-forever,1147602/)
  (secondary, 2024-07-08, on the 2024-07-03 stream) each server handles a bounded part of the realm. On movement,
  data passes to the responsible server unnoticed. Cross-server interaction uses a reduced "proxy" copy.
- [CONFIRMED](https://ashesofcreation.wiki/Performance) (fan wiki, via search snippet; the page returned 403) ~300
  players and ~2,500 NPCs per server worker at ~30 ticks/s. Cull distance was reduced while dynamic meshing was
  pending. [CONFIRMED](https://massivelyop.com/2025/05/06/ashes-of-creation-heralds-over-8000-concurrent-players-in-one-realm-during-weekend-testing/)
  (headline/snippet) more than 8,000 concurrent on one realm in May 2025, with "intermittent issues".
- [CONFIRMED](https://gameinformer.com/2026/02/02/report-ashes-of-creation-developer-intrepid-studios-shuts-down-weeks-after-the-mmos)
  Early Access 2025-12. The studio largely shut down in 2026-02. **Treat its meshing claims as unproven in production.**

### 2.9 New World (primary source found)
- [CONFIRMED](https://aws.amazon.com/blogs/gametech/the-unique-architecture-behind-amazon-games-seamless-mmo-new-world/)
  (AWS, 2022-04-06) "clients connect to one of four remote entry points (REPs). These REPs are the only public IP
  addresses." Behind them are "seven computational processing units … a 'hub'". "Each hub corresponds to two
  nonconsecutive subdivisions of a grid that overlays the imaginary world." "State information is handed from hub
  instance to hub instance." A world simulates "more than 7,000 artificial intelligence entities … for 2,500 players"
  at 30 updates per second.
- Lesson: a **static grid can still spread hot spots** if a process owns several *non-adjacent* cells, because one
  crowded spot then loads only part of a process [ASSUMED inference]. A stable gateway (REP) hides the hub changes.

### 2.10 MultiPaper and Folia (open source, GPL-3.0)
- [CONFIRMED](https://github.com/MultiPaper/MultiPaper) (README) multiple servers "run the same world" coordinated by a
  Master that "decides who gets to tick the chunk (first in first served basis)". Other servers subscribe to chunk
  changes. The proxy "selects the multipaper server with the lowest load". Plugin rules: "no data must be stored on
  the server itself". `getOnlinePlayers` returns local players and `getAllOnlinePlayers` global ones; `isLocalPlayer`,
  `isChunkLocal` and similar exist. Public beta, last push 2025-05-21. GPL-3.0, Master MIT.
- [CONFIRMED](https://github.com/PaperMC/Folia) (README) "Folia groups nearby loaded chunks to form an 'independent
  region'", each with its own 20 TPS tick loop on a thread pool. It benefits servers "that naturally spread players
  out". The test server peaked at ~330 players. "Have your expectations for compatibility at 0." "The current Paper
  (single threaded) can be viewed as one giant 'region'." The `RegionScheduler` and `EntityScheduler` run a task on the
  thread that owns a location or entity.
- [CONFIRMED](https://docs.papermc.io/folia/reference/region-logic) Invariants: each chunk holder has "one, and only
  one, corresponding region". Chunks within the merge radius belong to the same region. "A ticking region cannot expand
  the chunk positions it owns as it ticks." Merges are deferred ("merge later") while a region is ticking, and splits
  happen at tick end. [CONFIRMED](https://docs.papermc.io/folia/reference/overview) "Regions may not begin to tick if
  they have a neighboring adjacent region." During a teleport the entity "cannot tick until the teleport has
  completed".
- Licence note: both are GPL-3.0. Read them for ideas only and copy no code until Q-014 (project licence) is decided.

---

## 3. Cross-cutting lessons

| # | Lesson | Evidence |
|---|---|---|
| L1 | **The client endpoint must never change on a crossing.** Seam = server-side authority transfer only. | BigWorld BaseApp, SC Replication Layer, New World REPs, MultiPaper proxy (§2) |
| L2 | **Never freeze the moving object during handoff.** SL froze physics and extrapolation; every visible bug followed from it. In a FiveM-like model the owning client keeps simulating, so the server transfer can be invisible. | Nagle; SL wiki. Client-owned physics advantage: [ASSUMED] design inference |
| L3 | **Vehicle + occupants (+ attached/towed) migrate atomically as one unit.** | SL half-unsit (Nagle) |
| L4 | **No 4-way junctions; hysteresis at every border.** SL's 1 m margin plus non-interlocked sims gave double crossings. | SL wiki; SpatialOS patent "overlapping authority bands" |
| L5 | **Fewer, larger static borders beat many small ones** when borders are static. | OpenSim var-regions; SC "continents separated by water" |
| L6 | **Static partitions need a load-aware escape hatch**: moving boundaries (BigWorld), split/merge (Hadean, Folia, DU), dedicated nodes (EVE), non-adjacent ownership (New World), or instances/layers (SC QDSM, WoW). | §2 |
| L7 | **Users exploit seams** (four-corner stages). Treat seams as gameplay-visible and design venues away from them. | ryanschultz.com 2018 |
| L8 | **Crash isolation per partition**, with state outside the simulator. Note that EVE's remap still disconnected clients. | SC crash recovery; EVE Atioth |
| L9 | **The scripting API must be partition-aware from day one.** Retrofitting broke "every single plugin" in Folia, and MultiPaper needed local/global API splits. | Folia, MultiPaper READMEs |
| L10 | **Do not depend on a hosted meshing vendor.** | SpatialOS shutdowns (economics, lock-in, ToS) |
| L11 | **Headline numbers are often bots or demos.** Always ask: humans or bots, how many in one place, how long, did it ship? | DU 30k AI; Aether Wars incl. AI; Ashes |

---

## 4. Feasibility of D2 as stated, and the closest alternative

- Per-process evidence: FiveM record 1,410 [CONFIRMED in research/netcode-scale.md §A]; Ashes ~300 per worker (fan
  wiki); Folia ~330 on a 16+ core box; New World 2,500 per world over 7 hubs (~360 per hub [ASSUMED arithmetic]); SC
  700-800 per multi-server shard.
- Leonida load: about half the built-up area is in Vice-Dale (lore/setting-for-devs.md §1). With the assumed 60% city
  share, Vice-Dale holds ~30,000 of 50,000 players [ASSUMED arithmetic]. **No precedent puts 30k in one process.** Even
  the most optimistic (EVE, 10k in one system) collapsed under that load.
- **Verdict:** one shard per county (5 shards) is **not feasible** at 50k. Static region shards alone (~10 per
  story-oracle option 2) are still not feasible: R1 Vice Beach and R2 Vice City core would each need about 10k+.
- **Closest alternative that keeps D2's wording and intent:** counties/regions are the **static top level of the shard
  hierarchy**. They are the unit of configuration, naming, operations, persistence ownership and script-visible
  "region". Each region shard is internally a **set of dynamic cells** (the vision's pillar 2 already says "compute-heavy
  areas split further into cells"), and crowded cells get **copies (layers)** per D4. To an operator, "the world is
  sharded by counties"; to the scheduler, the unit is the cell.

---

## 5. Recommendations for Leonida

### 5.1 Options for the partition model

| Option | Description | Pros | Cons | Fit for 50k |
|---|---|---|---|---|
| A. Static region shards only | 5 counties or ~10 regions, one process each | Simple; matches D2 wording | Vice-Dale hot spot; infeasible (§4); EVE/SC show static needs an escape hatch | No |
| **B. Static regions + nested dynamic cells (recommended)** | Region polygons fixed in data; inside each, a k-d tree of cells split/merged by load; cells never cross a region border | Honors D2; region = operations and scripting unit; hot spots handled; region seams placed once, on water | Region seams are permanent handoff lines; needs the full handoff machinery anyway | Yes, if per-cell budget holds |
| C. Pure dynamic cells, regions as labels only | BigWorld/Hadean style, borders anywhere | Best load balance | Departs from D2's "sharded by counties/regions"; ops harder to reason about | Yes |

B and C share about 95% of the code: the handoff protocol, ghosts, gateway and directory. B is C with a constraint
("cells may not cross region polygons"). Make that constraint a **config flag** so the architects can relax it later
without a fork [ASSUMED design advice].

### 5.2 Proposed hierarchy (Option B)
`World → Layer (D4 copy id) → Space (exterior | interior id) → Region (static polygon) → Cell (dynamic) → Entity`
- **Region set** [INVENTED, seeded from story-oracle option 2]: R1 Vice Beach, R2 Vice City core, R3 Vice-Dale
  outskirts/VCIA, R4 Leonard, R5 Ambrosia/central, R6 Kelly west/Port Gellhorn, R7 Lummox/Kalaga, R8 Mariana mainland,
  R9 Keys, R10 sea, plus **A0 Airspace** (§5.4). Each region records its county (or counties) as metadata for
  gameplay/RP. All of this lives in `regions.toml`-style data keyed to the poster grid until real coordinates exist.
- **Cells:** a k-d split along the longer axis at the load median (EVE premapper idea, but live). Split when cell load
  is above 70% of its budget and merge when two siblings together are below 35% (hysteresis) [INVENTED]. Minimum cell
  edge 256 m [INVENTED], so ghost overhead stays bounded. Cell budget target of ~500 active players [INVENTED, to be
  measured by mock-adapter sim]. That gives ~100 cells at 50k before layering.
- **Placement:** a host process runs many cells. Assign **non-adjacent** cells to the same process (New World pattern),
  so one event loads several processes partially rather than one fully.
- **Interiors** are separate spaces (their own cells), so a 300-player club does not load the street cell
  (setting-for-devs.md §7).
- **Layers (D4):** a layer is a copy of a *cell set*, not of the world. Cross-border layer continuity (a player in
  Vice Beach layer 2 drives into a single-layer Vice City) must be a rule in the layering policy; route this to
  gameplay-designer/network-architect (density-layering work).

### 5.3 Border placement rules (data validator, enforced in CI)
1. Region seams follow **water and sparse land**: Catalan Bay causeways (R1/R2), the SR 1A Keys corridor (R8/R9),
   Draper Bay, Lake Leonida, Grassrivers, and Kalaga relief (setting-for-devs.md §5).
2. **No land point where 4 or more regions meet.** Allow T-junctions only (SL double-crossing lesson).
3. Seams **cross highways at large angles**. Never run a seam parallel to and within ~200 m [INVENTED] of I-404,
   I-97/I-397 or US 35, which would cause oscillating crossings.
4. Keep **event venues, spawn points and interiors' entrances ≥ 300 m [INVENTED] from region seams** (four-corner
   lesson). Dynamic cell seams may still pass through them; cells handle that.
5. The unavoidable urban seam (Belville → Decor District → Vice City strip, R4/R2) is acceptable under B because the
   handoff is invisible. Its cost is only handoff rate; watch it in metrics.

### 5.4 Crossings at speed
- **Protocol (recommended):** authority transfer is a server-side, two-phase handoff (prepare → commit) of a
  **migration unit** (vehicle + occupants + attached/towed entities + their script state). The owning client keeps
  simulating and keeps talking to the same gateway. The gateway re-routes inputs and replication on commit. Inputs that
  arrive during the transfer are buffered and forwarded, never dropped [ASSUMED design, BigWorld/SC pattern].
- **Budgets [INVENTED, validate in sim]:** commit within ≤ 2 server ticks (≤ 66 ms at 30 Hz) on one host and ≤ 100 ms
  across hosts. There is **zero client-visible freeze**. At 70 m/s a car moves ≤ 7 m during the transfer and at
  250 m/s an aircraft ≤ 25 m; both stay inside the hysteresis band below.
- **Hysteresis band:** cross when ≥ max(32 m, 0.5 s × speed) past the seam (car 35 m, aircraft 125 m) [INVENTED]. A
  second handoff is not allowed until the first commits (interlock; the SL fix).
- **Pre-warm:** the gateway subscribes the client to the neighbour cell when the predicted crossing is < 3 s away
  (car ~210 m, aircraft ~750 m) [INVENTED]. The neighbour already holds ghosts of the unit, so the commit only flips
  "real" vs "ghost". BigWorld's ghost distance = AoI distance is the precedent.
- **Handoff rate arithmetic [ASSUMED]:** a car at 70 m/s crosses a 1.6 km cell in ~23 s and the 20 km map in ~5 min.
  An aircraft at 250 m/s crosses a 1.6 km cell in ~6.4 s and the map in ~80 s. Ground cells cannot be allowed to own
  aircraft.
- **Fast movers → Airspace region A0:** entities above a speed threshold (e.g. > 100 m/s [INVENTED]) or an altitude
  band above ground are owned by A0, a coarse map-wide region with its own (few) cells. Aircraft are a small share of
  entities [ASSUMED], so A0 stays cheap. Ground/air interactions (crash, shooting) work through ghosts like any
  cross-cell interaction. This mirrors SC's plan of giving a large ship its own server ([CONFIRMED] §2.3 Q&A).
  Fast boats go to R10 sea, which has a few large cells.
- **Cross-cell interactions** (hits, collisions, trades) are sent to the *real* owner of the target; ghosts are
  read-only. This is the BigWorld rule, and it keeps validation authoritative.

### 5.5 Hot spots and events (D4, no queues)
In order of escalation: cell split → move the cell to a less-loaded process → layer copy (D4) → adaptive send-rate and
interest caps per client. EVE-style **reservation**: an operator or script API reserves capacity for an area and time
window, so cells are pre-split and pinned to dedicated processes before the event. This is the fleet-fight
notification, made portable and automatic [ASSUMED design]. TiDi is **not** recommended (L2 / §2.2).

### 5.6 Single process → cluster on the same code paths
- Precedents: Folia ("Paper … can be viewed as one giant region"; the same scheduler API works on both), BigWorld (all
  processes on one machine for development), SC Replication Layer (one Hybrid node first, split later), MultiPaper
  (Master as a standalone process or as a proxy plugin). All are [CONFIRMED] §2.
- Recommended stages (same binary, config only) [ASSUMED design]:
  1. **One process**: gateway, directory (cell map), all cells, persistence. Cells are actors on a thread pool and
     communicate only by messages over an in-process transport.
  2. **One host, many processes**: same messages over local sockets/shared memory.
  3. **Many hosts**: same messages over the cluster transport. The directory moves to its own role.
- Hard rules: (a) cells **never share memory or call each other directly**, even in one process (Folia invariant
  "one, and only one, corresponding region"). (b) Every entity has exactly one real owner. (c) **CI runs the
  single-process build with tiny cells** (e.g. 64 m [INVENTED]) and random forced splits/merges, so every test also
  tests seams. Otherwise the one-process path hides handoff bugs until the first real cluster.
- Scripting impact (for runtime-architect, D5/D6): expose **local vs global** queries (MultiPaper
  `getOnlinePlayers`/`getAllOnlinePlayers`), owner-scheduled callbacks (Folia `RegionScheduler`/`EntityScheduler`),
  and no implicit global main thread. FiveM scripts assume one global world, so this bears directly on D6
  compatibility cost.

### 5.7 Host-agnostic check (D3)
Nothing above needs a provider service. New World's REPs and Ashes' setup are cloud-hosted examples, but the
*pattern* (stable gateway, stateless simulators, external state) is portable. SpatialOS shows what happens when it is
not.

---

## 6. Risks and legal flags
- BigWorld source mirrors on GitHub: licence [UNKNOWN]. **Do not use**; docs only.
- Folia/MultiPaper are GPL-3.0: ideas only until Q-014 is decided.
- SpatialOS/Hadean ideas come partly from **patents** (Improbable US10303821 etc.). A clean-room reimplementation of
  generic load balancing is common practice, but patent risk is [UNKNOWN]. Flag to the human if the design converges
  on "overlapping authority bands" or "query-based interest" specifics.
- No GTA VI facts are needed for this design. Speeds, units and client budgets remain [UNKNOWN] (Q-016, Q-017).

## 7. Open questions
- Measured per-cell budget (players, vehicles, NPC per cell at 30 Hz) on the mock adapter: qa-engineer/server-engineer.
- Layer continuity across region and cell seams (D4 policy).
- Whether cells may cross region polygons (Option B vs C flag): chief-architect.
- Real player distribution on large FiveM servers (city share, peak per 250 m), still open from Q-0001 NEEDS.

---

## Report

## Result
Researched 12 precedents for sharding one seamless world (SL/OpenSim, EVE, Star Citizen, BigWorld, SpatialOS games,
Hadean, Dual Universe, Ashes of Creation, New World, MultiPaper, Folia) with partition unit, crossing mechanism, border
and speed failures, hot-spot handling, numbers and production outcome. Found an AWS primary source for New World's
hub/grid design and a 2026 EVE node collapse at 10,253 in one system. Showed that one-shard-per-county cannot hold 50k
(Vice-Dale ≈ 30k), and recommended the closest D2-compliant design: static region shards with nested dynamic cells,
a stable gateway, atomic migration units, hysteresis, an airspace region for fast movers, and a single-process build
that CI runs with tiny cells.
## Changed
/mnt/f/vinetwork/instruction/research/region-sharding.md (new)
## Verified
Sources fetched 2026-11-28 (WebFetch, curl, gh API). Some pages returned 403 (massivelyop, ashesofcreation.wiki,
Medium); those claims are tagged as snippet-level. No code run; all budgets are [INVENTED] and need mock-adapter sim.
## Assumptions / Unknowns
Car 70 m/s and aircraft 250 m/s are the question's inputs [ASSUMED]; GTA VI speeds and client budgets are [UNKNOWN].
EVE live remap [UNKNOWN]. Patent risk [UNKNOWN]. Not added to 04-open-questions.md (task allowed one file only).
## NEEDS:
NEEDS: chief-architect — Accept "regions = static top-level shards with nested dynamic cells" as the D2 interpretation (§4), and decide whether cells may cross region polygons (Option B vs C flag).
NEEDS: gameplay-designer — Layer (D4 copy) continuity rule when a player crosses from a multi-layer cell into a single-layer cell or region.
NEEDS: runtime-architect — Partition-aware scripting API (local vs global queries, owner-scheduled callbacks), and its effect on D6 FiveM compatibility.
NEEDS: qa-engineer — Mock-adapter sim to measure per-cell budget and handoff latency, with the "tiny cells" seam-torture mode.

---

## Sources (all accessed 2026-11-28)
- https://wiki.secondlife.com/wiki/Region_crossing · https://github.com/John-Nagle/lslutils/blob/master/regioncrossing.md
- https://community.secondlife.com/forums/topic/451190-merrily-we-bump-along/ · https://wiki.secondlife.com/wiki/Events
- https://modemworld.me/2017/04/04/improved-region-capacity-and-access-in-second-life/
- https://ryanschultz.com/tag/sinespace/page/27/ · http://opensimulator.org/wiki/Varregion
- https://patentimages.storage.googleapis.com/b2/89/f7/5d1f12e010d4e9/US20030195735A1.pdf
- https://www.eveonline.com/article/building-a-balanced-universe · https://eveonline.com/article/changes-to-the-fleet-fight-notification-system
- https://www.eveonline.com/news/view/fleet-fight-notifications-you · https://www.eveonline.com/news/view/clash-at-atioth
- https://www.eveonline.com/news/view/introducing-time-dilation-tidi
- https://api.star-citizen.wiki/comm-links/18397 · https://starcitizen.tools/Comm-Link:Letter_from_the_Chairman_-_2026-08-27
- https://starcitizen.tools/Server_meshing · https://starcitizen.tools/Shard · https://starcitizen.tools/Replication_layer
- https://howarduong.github.io/github.io/doc/html/server_overview/ch04.html
- https://howarduong.github.io/github.io/doc/html/server_installation_guide/server_installation_guide.html
- https://pcgamer.com/the-1000-player-battle-royale-game-mavericks-proving-grounds-is-canceled · https://wccftech.com/marvericks-proving-grounds-cancelled/
- https://en.wikipedia.org/wiki/Worlds_Adrift · https://steamcommunity.com/app/322780/discussions/0/1644290458825499424/
- https://blog.unity.com/en/news/our-response-to-improbables-blog-post-and-why-you-can-keep-working-on-your-spatialos-game
- https://pcgamer.com/pvpve-shooter-scavengers-will-shut-down-without-ever-leaving-early-access
- https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10303821
- https://fenris.com/news/2019/eve-aether-wars-successfully-achieves-groundbreaking-14-000-ship-battle
- https://hadean.com/blog/mmorpgs-its-time-to-rethink-game-architectures
- https://kotaku.com/30-000-players-on-the-same-game-server-is-an-impressive-1833296032 · https://massivelyop.com/tag/server-technology/
- https://en.wikipedia.org/wiki/Dual_Universe
- https://mein-mmo.de/en/a-new-mmorpg-claims-it-has-achieved-the-breakthrough-that-star-citizen-dreams-of-will-change-mmos-forever,1147602/
- https://ashesofcreation.wiki/Performance (snippet) · https://massivelyop.com/2025/05/06/ashes-of-creation-heralds-over-8000-concurrent-players-in-one-realm-during-weekend-testing/ (snippet)
- https://gameinformer.com/2026/02/02/report-ashes-of-creation-developer-intrepid-studios-shuts-down-weeks-after-the-mmos
- https://aws.amazon.com/blogs/gametech/the-unique-architecture-behind-amazon-games-seamless-mmo-new-world/
- https://github.com/MultiPaper/MultiPaper · https://github.com/PaperMC/Folia
- https://docs.papermc.io/folia/reference/region-logic · https://docs.papermc.io/folia/reference/overview
