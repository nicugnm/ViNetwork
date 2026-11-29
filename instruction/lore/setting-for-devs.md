# Leonida for developers: engineering implications of the setting

Owner: `story-oracle`. Last updated: 2026-11-28. Canon with sources is in `canon.md` ([S1]-[S6] refer to it).
Tags: [CONFIRMED](source), [ASSUMED] (our inference or arithmetic), [UNKNOWN], [INVENTED] (our design layer).
This file advises; network-architect and chief-architect decide. Nothing here may be hard-coded outside data files
or the Game Adapter. Every region, coordinate and border below must live in a **data file** (for example
`regions.toml`), not in code.

## 0. Status
- [CONFIRMED](S3) Released 2026-11-19 on PS5 and Xbox Series X|S.
- [UNKNOWN] PC release date. The official materials we reviewed (2026-11-28) contain no PC date; press reports of
  2027-2028 windows are speculation. As a result, **in-game coordinates, world units and real vehicle speeds cannot
  be measured by us yet.** All metric figures below come from the official poster scale, not the game.

## 1. Size (avoid false precision)
| Quantity | Estimate | Tag / method |
|---|---|---|
| Poster frame incl. sea | ~9.0 x 12.5 mi ≈ 14.5 x 20 km ≈ 275-290 km² | [ASSUMED] measured on the official map [S2] with its printed scale |
| Land extent (bounding box) | ~8 x 11.3 mi ≈ 13 x 18 km | [ASSUMED] same method |
| **Land area** | **~80-90 km² (≈31-35 sq mi)**, about one third of the frame | [ASSUMED] our pixel count gave ~91 km², which overcounts because labels and bridges count as land. An independent count of the same poster gave 78-84 km² (gameoverinteractive.com/news/gta-6-map-size, 2026-11-20). |
| Relative to GTA V | "roughly twice" | [CONFIRMED](S5) official statement, relative only |
| Poster scale equals in-game metres? | probably close, not verified | [UNKNOWN] verify when the PC adapter can read coordinates |
| Grid | official 1-9 x A-M grid, each cell ≈ 1 mi² (≈2.6 km²) | [CONFIRMED](S2) scale; [ASSUMED] that it is useful as a provisional design coordinate frame |

### Relative county sizes (land) — low confidence
The poster draws no borders, so we assigned each land pixel to the nearest county or sub-county label
(Voronoi on official labels). [ASSUMED] Treat these as ±10 percentage points.

| County | Land share | Built-up share (grey pixels) | Character |
|---|---|---|---|
| Vice-Dale | ~25-30% | **~45-50%** | Metro Vice City, Vice Beach, VCIA, port, Hamlet suburbs |
| Kelly | ~25-30% | ~15-20% | Port Gellhorn and Draper Island in the west; farms, swamp, prison, raceway inland |
| Leonard | ~15-20% | ~15% | Belville and Waning Sands suburbs, Lake Leonida, state park, east-coast beaches |
| Mariana | ~10-15% | ~10% | Grassrivers wetlands, Watson Bay, the Keys chain to Mile Zero |
| Lummox | ~10-15% | ~5% | Mount Kalaga highlands, north islands, Bonanza/Grayson/Millport small towns |

**Key point:** the counties are roughly equal in area but very unequal in urban density. About half of all built-up
land sits in Vice-Dale. [ASSUMED]

## 2. Player density (back-of-envelope, [ASSUMED] arithmetic)
- Average over ~85 km² of land: **10k players ≈ 120/km²; 50k players ≈ 590/km².**
- Suppose 60% of players gather in Vice-Dale's ~14 km² built-up area. This matches the [ASSUMED] FiveM pattern where
  most players stay in the main city. Then:
  - 10k players: ~430/km², mean spacing ~50 m; ~85 players within a 250 m radius; ~340 within 500 m.
  - 50k players: ~2,100/km², mean spacing ~22 m; **~400 within 250 m; ~1,650 within 500 m.**
- Hot spots such as beaches, clubs and events will run 5-10x the city average. [ASSUMED]
- For comparison, GTA Online sessions hold about 30 players and FiveM OneSync about 2,048 slots. [ASSUMED] (training
  knowledge, unverified). A 50k-player Leonida is **20-1,000x denser than anything this map was designed for**. The
  limit will be per-client interest sets (how many peds and vehicles a client can stream and render), not world size.
  [ASSUMED] The client-side ped/vehicle budget in GTA VI is [UNKNOWN].

## 3. Expected hot spots (high density) [ASSUMED unless marked]
| Hot spot | Where (grid) | Why |
|---|---|---|
| Downtown / Little Cuba / Stockyard / Decor District | F-G 6-7 | Dense urban core; Stockyard shops [CONFIRMED](S1) |
| **Vice Beach: Ocean Beach / Washington Beach** | F-H 8-9 | Iconic beach and nightlife strip [CONFIRMED](S1 Ocean Beach copy); social RP magnet |
| VCIA airport | H5/6 | Default spawn and travel hub; aircraft spawns |
| Port Vice City (cruise port) | H7/8 | "Cruise ship capital of the world" [CONFIRMED](S1); events and heists |
| Sahara Arena, Fleeca Field, Boone Speedway, Gellhorn Raceway, Ambrosia Raceway Park | various | Event venues; scripted mass gatherings |
| Prisons: Leonida State Prison (Kelly), Hamlet Correctional Institution | F4, I5 | RP jail systems create persistent clusters |
| Interiors: malls (Evergreen Mall), clubs, strip club / studio (Boobie, [CONFIRMED](S1)) | various | Officially "a critical mass" of interiors [CONFIRMED](S5); stacked density in a small XY footprint |

## 4. Sparse areas
- Ocean: Gulf of Leonida (W), Atlantic (E), Leonida Straits (S); about two thirds of the frame is water.
- Mount Kalaga highlands and backwoods (Lummox, C-D 4-6); north islands (Hyde, Frampton, Saint Attaway, Featherstone).
- Grassrivers / Pelican Valley mangroves and Buckskin Swamp (I-J 4-5, F-G5).
- West offshore islands (Zephyr, Sandbars, Crude Islands, Belpoint) and the outer Keys (Riquezas, Permit).

## 5. Natural borders that make clean partition boundaries
Water is the best border because crossings funnel through a few bridges or causeways.
1. **Vice Beach barrier island ↔ Vice City mainland** across Catalan Bay. Crossings are a handful of causeways via
   Waxman Island, Penmarch Isle and Leaf Links. Note this is a hot spot on both sides.
2. **Keys chain ↔ mainland**. State Route 1A (with toll) runs Key Lento → Maroon/Abismo Keys → Southwind / Mile Zero.
   A single road corridor; low density.
3. **Draper Island ↔ Port Gellhorn**. Bridge(s) plus a line across Draper Bay.
4. **Lake Leonida** separates Ambrosia from Waning Sands/Belville.
5. **Mount Kalaga highlands**: sparse relief between Lummox and the central plains.
6. **Grassrivers wetlands**: a soft barrier between West Vice-Dale/Kelly and Mariana. Roads are US 82 and US 183.
- **Bad borders: county lines inside the urban continuum.** The Belville → Decor District/Stockyard → La Perle →
  Vice City strip runs straight across the Leonard/Vice-Dale label boundary. Ambrosia sits where Kelly, Leonard and
  Lummox meet; Hamlet sits on the Vice-Dale/Mariana edge. Putting a hard partition seam there means the busiest
  streets carry the most handoffs. [ASSUMED] The exact county lines are [UNKNOWN] because the poster draws none.

## 6. High-speed corridors (handoffs at speed)
| Corridor | Route | Notes |
|---|---|---|
| I-404 | Port Gellhorn ↔ Kelly ↔ West Vice-Dale ↔ Vice City (E-W) | Main west-east interstate [CONFIRMED](S2) |
| I-297 | North: Lummox ↔ North Leonard (E-W) | [CONFIRMED](S2) |
| I-97 / I-397 | East coast: Waning Sands ↔ Belville ↔ Vice City ↔ Tequesta; I-397 spur to the port | [CONFIRMED](S2) |
| US 35 | Central spine N-S: Lummox ↔ Ambrosia ↔ Vice City ↔ Hamlet ↔ toward Key Lento | [CONFIRMED](S2) |
| US 183 / US 82 / US 628 / CR 62 | West, south-west, north and central links | [CONFIRMED](S2) |
| SR 1A (toll) | Keys "overseas" road, with a Corsair Key / Catalan Key spur toward Vice City | [CONFIRMED](S2) route; [ASSUMED] long bridge spans |
| Air | VCIA (international), Mile Zero Air Station, Henry J Edwards Airport, Wild Hog Airfield | [CONFIRMED](S2) names. Real speeds are [UNKNOWN]. At [ASSUMED] 300-900 km/h, an aircraft crosses the whole ~20 km map in ~1.5-4 min and a 1 mi cell in a few seconds. |
| Sea | Atlantic coast, Catalan Bay, Keys waters, Gulf, Coast Guard | Boats and Coast Guard [CONFIRMED](S1, S6). Boats bypass road chokepoints. |
- At [ASSUMED] GTA V-like car speeds of 150-250 km/h, a car crosses one ~1.6 km grid cell in ~25-40 s. Partitions
  must hand off a vehicle plus passengers atomically, and pre-warm the neighbour's interest set well before the seam.

## 7. Interiors and vertical density
- [CONFIRMED](S5) There are far more interiors than in previous Rockstar games.
- [ASSUMED] Use an interior id (or a routing-bucket/dimension style instance) as a partition and interest key in
  addition to XY. A nightclub with 300 players sits in a few hundred m² but must not be replicated to the street.
  Interior streaming behaviour is [UNKNOWN] until the adapter exists.

## 8. Other setting flavour relevant to systems (brief)
- Police and RP jurisdictions: official agency names from Trailer 1 analysis [CONFIRMED](S6, secondary) include a
  county sheriff (Leonard County Sheriff's Office), county/city police (Vice Dale PD, VCPD, Port Gellhorn PD, Kelly
  County), state Highway Patrol, Department of Corrections and US Coast Guard. **Counties are therefore ideal as a
  gameplay/RP layer** (jurisdiction, dispatch, wanted-level handover, UI location names) even when they are not
  network partitions. [ASSUMED]
- Climate: subtropical, Florida-like (beaches, mangroves, gators, hurricanes as server events). [ASSUMED] The weather
  system is [UNKNOWN].
- Spawn spread [INVENTED] (suggested defaults to dilute hot spots): VCIA, Ocean Beach, Port Vice City, Ambrosia,
  Port Gellhorn, Key Lento, Millport.
