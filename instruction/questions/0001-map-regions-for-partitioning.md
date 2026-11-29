# Q-0001: map-regions-for-partitioning

- Asked by: network-architect   Routed to: story-oracle   Date: 2026-11-28
- Web access: worked. Primary sources were the official Rockstar site, the official Leonida map poster (viewed
  directly) and Newswire. Leaked material was excluded.

## Question
"What are the GTA VI map's regions/'counties', their sizes and characteristics, so we can judge a county-based
spatial partitioning for a 10k-50k player world?" This blocks the decision on the spatial-partition and
interest-management design for the new 10k-50k target (supersedes the 64→500 baseline in `02-architecture.md`).

## Answer
1. **Release:** GTA VI released on 2026-11-19 for PS5 and Xbox Series X|S
   [CONFIRMED](https://www.rockstargames.com/newswire/article/39akk424a9oo53/grand-theft-auto-vi-now-available, 2026-11-19).
   PC date: [UNKNOWN]. None appears in the official materials we reviewed. Until a PC build exists we cannot measure
   real coordinates, units or speeds.
2. **Counties do exist, officially.** The official "Leonida Map" poster (rockstargames.com/VI/media, launch day)
   prints five counties: **Lummox (north), Kelly (west), Leonard (east/north-east), Vice-Dale (south-east, Vice City),
   Mariana (south/south-west incl. Grassrivers and the Keys)**. Sub-labels include North/South Kelly, North/South
   Leonard, West/South Vice-Dale, and South West/East Lummox. [CONFIRMED](S2 in `lore/canon.md`)
   **The poster draws no county borders**, so exact county lines are [UNKNOWN]. Trailer 1 police liveries also name
   county agencies (Leonard County Sheriff's Office, Vice Dale PD, Kelly County) [CONFIRMED](Dexerto 2023-12-13, secondary).
3. **Six marketed regions** (official site): Vice City, Leonida Keys, Grassrivers, Port Gellhorn, Ambrosia, Mount
   Kalaga. All are verified with verbatim descriptions in `lore/canon.md`. These are *regions*, not counties:
   - Vice City is in Vice-Dale.
   - The Keys and Grassrivers are in Mariana.
   - Port Gellhorn is in Kelly.
   - Mount Kalaga is in Lummox.
   - Ambrosia sits where Kelly, Leonard and Lummox meet; its county is not legible.

   These assignments come from label placement and are [ASSUMED].
4. **Size:** Rockstar says only "roughly twice GTA V" [CONFIRMED](insider-gaming.com, 2026-09-29). Measured on the
   official poster scale (1 in = 0.5 mi), the land is **~80-90 km² (~31-35 sq mi)** inside a ~14.5 x 20 km frame that
   is about two thirds water [ASSUMED]. County land shares are roughly Vice-Dale 25-30%, Kelly 25-30%, Leonard
   15-20%, Mariana 10-15%, Lummox 10-15% (±10 pp, low confidence). **About half of all built-up area is in Vice-Dale.**
   [ASSUMED]
5. **Density at target:** 50k players ≈ 590/km² averaged over land. If 60% crowd Vice-Dale's ~14 km² urban core,
   that core holds ~2,100/km²: ~22 m spacing and **~400 players within 250 m** of anyone, more at hot spots.
   At 10k players it is ~430/km² and ~85 within 250 m. [ASSUMED arithmetic] The binding constraint is per-client
   interest sets and the client streaming/render budget ([UNKNOWN]), not world area.
6. **Verdict on "partition by county":** it is good for naming and for gameplay (police jurisdiction, RP, UI), and
   poor as the network partition:
   - (a) Borders are undrawn and [UNKNOWN].
   - (b) Load is extremely imbalanced; Vice-Dale alone would be the bottleneck node.
   - (c) County seams likely run through the busiest urban strip (Belville → Decor District/Stockyard → La Perle →
     Vice City) and through Ambrosia and Hamlet, which maximises handoffs where density is highest.
   - (d) Interiors stack density inside one county.

   Leonida's **water** gives much better seams than its counties: Vice Beach causeways, the SR 1A Keys road,
   Draper Island bridges, Lake Leonida, and the Grassrivers and Kalaga sparse zones.
   High-speed seams to plan for:
   - I-404 (west-east)
   - I-97/I-397 (east coast)
   - US 35 (central spine)
   - SR 1A (Keys)
   - air: VCIA, Mile Zero Air Station, Henry J Edwards Airport, Wild Hog Airfield
   - boats

   Details: `lore/setting-for-devs.md`.

## Options
1. **County shards (5 static partitions, plus ocean/air).**
   - Pros: lore-aligned names; maps 1:1 to RP jurisdictions; easy to explain to server owners.
   - Cons: undrawn borders; Vice-Dale holds ~half the urban area and most players; seams cut the urban core;
     Lummox/Mariana nodes sit mostly idle.
   - Fit for 10k-50k: poor.
2. **Static geographic macro-regions based on natural water and wetland borders** ([INVENTED] proposal, ~8-10 regions):
   - R1 Vice Beach barrier island
   - R2 Vice City core (Downtown, Little Cuba, port, bay islands)
   - R3 Vice-Dale outskirts (VCIA, Hamlet, Southside)
   - R4 Leonard (Belville, Waning Sands, Lake Leonida, east beaches)
   - R5 Ambrosia and central plains
   - R6 Kelly west (Port Gellhorn, Draper Island, Capri)
   - R7 Lummox / Mount Kalaga north
   - R8 Mariana mainland (Grassrivers, Watson Bay)
   - R9 Keys (SR 1A)
   - R10 open sea/air

   Pros: most seams are water or sparse land; easy to author as polygons on the official 1-mile grid.
   Cons: still static. R1/R2 alone may exceed one node at 50k; events move hot spots.
3. **Dynamic, load-adaptive spatial partitioning** (for example a quadtree/k-d split on player density, cells
   re-balanced at runtime), with geography only as *hints* and counties as a metadata overlay.
   - Seams prefer water and sparse zones (option 2 polygons as initial seeds and "preferred cut lines").
   - Dense cells such as Ocean Beach and Downtown split further.
   - Interiors are separate partition keys.
   - Counties carry jurisdiction, location names and RP rules only.

**Recommendation (setting perspective):** **Option 3, seeded by option 2, with counties as a gameplay layer only.**
Keep all region polygons, county membership and corridor definitions in a data file keyed to the official poster grid
for now, and re-author them in true world coordinates once the PC adapter can read positions. The network design
itself (transport, ENet vs alternatives, cell sizes, node counts, handoff protocol) is network-architect's call; this
answer only supplies the geography.

## Tags
Claims are tagged inline. [CONFIRMED] facts are sourced in `instruction/lore/canon.md` (official site S1, official map
poster S2, Newswire S3, Game Informer S4, Insider Gaming S5, Dexerto S6). Sizes, shares and densities are [ASSUMED]
measurements and arithmetic on the official poster. Region proposals are [INVENTED].
Confidence:
- **High** that the counties and regions exist with these names.
- **Medium** on total land area (~80-90 km²).
- **Low** on per-county shares and player-distribution assumptions.

## NEEDS
- NEEDS: research-analyst — What is the real-world player distribution on large FiveM/RageMP servers (share in the
  main city vs countryside, peak players per 250 m radius, interior occupancy)? This replaces our assumed 60%
  city share.
- NEEDS: research-analyst — Once a PC build exists, what are GTA VI world units/coordinate bounds and practical
  client streaming limits (max replicated peds/vehicles per client)? Does the poster scale match in-game metres?
- NEEDS: chief-architect — Add to 04-open-questions: county borders [UNKNOWN] (poster draws none); world scale/units
  [UNKNOWN] until PC; PC release date [UNKNOWN].
