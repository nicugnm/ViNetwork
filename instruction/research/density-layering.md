# Research: crowd density with copies (layers, shards, instances, channels, phasing)

Author: research-analyst · Date: 2026-11-28 · Tier T2 · Status: advisory (brainstormer output; network-architect and
gameplay-designer decide). Routed question: how shipped games handle crowds in a seamless or semi-seamless world with
**copies, never queues** (decision D4).

Web access: **worked** (WebSearch, WebFetch, MediaWiki APIs, Discourse JSON for Blizzard forums, curl).
Tags: `[CONFIRMED](source, accessed 2026-11-28)`. "(secondary)" means a press or wiki source, not the developer.
`[ASSUMED] (training knowledge, unverified)` is from memory and was not re-checked today. `[UNKNOWN]` means not found.
`[INVENTED]` marks design proposals and numbers chosen here: they are budgets or placeholders, not facts.
No leaked GTA VI material was used. Reports about "GTA VI Online lobby sizes" from court filings and leaks were
deliberately **excluded**. No legal or ToS risk: everything below is public design information.

---

## TL;DR

1. **The closest shipped precedent is WoW's layer manager** (Classic 2019 → Season of Discovery → WoW: Forever, launched
   2026-11-04). It creates "fully featured copies" of whole continents on demand, assigns players at login, and keeps
   groups and players in combat together. Even so, when a layer hits its absolute maximum it force-moves people,
   grouped or not. Blizzard's own post-mortem (Aggrend, 2023-12-14) is the best primary source for what goes wrong.
   [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396)
2. **Every shipped game moves players between copies only at a "seam":** a loading screen, a teleport, login, entering
   a map, or a corridor between bubbles. No shipped game re-layers players **continuously in an open, seamless,
   vehicle-speed world.** For GTA-style seamless layering, ViNetwork would be first. Prototype it in the mock-adapter
   simulation before committing to it. [ASSUMED] (synthesis of the sources below)
3. **The games that refuse copies end up with queues:** Albion zone caps plus the cluster queue, New World's
   2,000-per-world cap, PlanetSide 2's 300 (later 250) per faction per continent, ESO Cyrodiil campaigns. This is
   exactly what the human rejected. EVE avoids both copies and queues by slowing time (TiDi), which ADR-0003 rules out
   for client-simulated physics.
4. **The transferable rules:** copy only the crowded *area*, not the world. Choose copies by affinity scoring (GW2).
   Keep "engagement graphs" (pursuit, combat, same vehicle, party) together. Move people only at safe moments. Merge by
   draining, never by eviction. Escalate a cooldown on voluntary layer changes. Keep economy, ownership, identity and
   dispatch global. Make unique things single-copy.
5. **GTA-specific risks no shipped game has solved:** a chase that crosses the edge of a layered area at 70 m/s.
   Aircraft that can see across layered and unlayered ground. Police coverage being balanced per layer. Physical
   overlap when two layers converge. These need simulation (ADR-0003 N6) and a gameplay-designer policy.

---

## Part 1: game-by-game

The same eight dimensions are used for every game:
(1) what is copied · (2) trigger · (3) assignment · (4) transitions · (5) merge · (6) global vs per-copy state ·
(7) exploits and counter-measures · (8) sentiment.

### 1.1 World of Warcraft: Classic layering (2019), Season of Discovery (2023-24), WoW: Forever (2026)
1. **Copied unit:** a whole continent. "Layering essentially creates fully featured copies of the entirety of Eastern
   Kingdoms and Kalimdor." [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396) (Aggrend, Blizzard, 2023-12-14).
   Blizzard chose continent scope so that players can "kite world bosses across zones and chase enemy players across
   borders within a region". Zone shards "will cause your quarry, such as an enemy player or NPC, to disappear when
   phasing into a new zone." [CONFIRMED](https://worldofwarcraft.blizzard.com/en-us/news/23504702/engineers-workshop-recreating-the-ahnqiraj-war-effort)
   **This is the most important design lesson for police chases.**
2. **Trigger:** "The number of layers on a realm depends on the peak number of players logged in recently." Realms
   start with a few layers after maintenance, and more "spin up dynamically" as players log in and existing layers
   fill. Large realms ran "5, 6, 7 or even 10 (or more) layers". A single layer "could handle several thousand".
   [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396). In the AQ-event testing, "around 1,500 players …
   stacked on top of each other" was the practical upper limit for one spot.
   [CONFIRMED](https://worldofwarcraft.blizzard.com/en-us/news/23504702/engineers-workshop-recreating-the-ahnqiraj-war-effort)
3. **Assignment:** the "layer manager … decides which layer players logging in will be assigned to". When a group
   forms, a "re-evaluation" tries to put everyone on one layer "and keep them there until they all log out".
   [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396). You change layer by joining a party whose leader is
   on another layer. [CONFIRMED](https://warcraft.wiki.gg/wiki/Layering) (secondary). On Anniversary PvP realms
   (1.15.5, late 2024), assignment also balances faction "at both the layer and the specific zone level".
   [CONFIRMED](https://warcrafttavern.com/wow-classic/news/new-faction-balanced-pvp-layers-coming-in-wow-classic-anniversary-edition)
   (secondary). WoW: Forever offers "a language preference" so you "encounter others who share that preference".
   [CONFIRMED](https://worldofwarcraft.blizzard.com/news/24303313) (Blizzard, 2026-09-13)
4. **Transitions:** layers change at login, on a group join, or on a load-balance move. The manager "will try not to
   move you … unless certain thresholds are crossed" and prefers "NOT to move people that are in a group with each
   other, or that are in combat". At the "absolute maximum" it "will forcibly move people off of the layer … even
   players that were grouped". [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396). A move is an instant swap:
   nearby players and NPCs pop in and out. [ASSUMED] (training knowledge, unverified)
5. **Merge:** in 2019 Classic, layers never retired until a realm restart, and Blizzard brought every realm down to a
   single layer before world bosses (Kaivax: "we will have all realms on a single layer before introducing world
   bosses"). [CONFIRMED](https://cogconnected.com/2019/10/wow-classic-receives-layering-changes/) (secondary, 2019-10-04).
   Season of Discovery tried auto-retiring layers off-peak. That caused forced moves "every time we would retire a
   layer", so Blizzard reverted to "stop retiring layers", accepting that off-peak "the world may feel sparsely
   populated". [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396). Entities on a retired layer simply
   disappear with it. [ASSUMED]
6. **Global vs per-copy:** realm-wide event state (the AQ gong and war effort, world buffs) is mirrored across all
   layers and persisted in the DB. Population is per layer.
   [CONFIRMED](https://worldofwarcraft.blizzard.com/en-us/news/23504702/engineers-workshop-recreating-the-ahnqiraj-war-effort).
   The Battle for Ashenvale used one progress counter aggregated across layers. It broke: progress dropped when layers
   joined, and battles stalled or restarted out of sync. [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396).
   Auction house, mail and guilds are realm-wide. Resource nodes and rare spawns are per layer.
   [ASSUMED] (training knowledge, unverified)
7. **Exploits:** layer-hopping to farm nodes and tag mobs. Blizzard's counter was an escalating cooldown: "each time a
   player moves to a new layer, there will be an increasing amount of time … can increase to … several minutes (or
   longer) … then decrease over time". [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/290703) (Kaivax, 2019-09-08).
   A layering and instance-reset bug was used to farm a dungeon boss for 100k+ gold, which led to bans; "the key factor
   here is intent". [CONFIRMED](https://gamesradar.com/after-banning-several-wow-classic-players-for-layering-exploits-blizzard-clarifies-where-it-draws-the-line)
   (secondary). Layer-hopping repeated the Ashenvale event, and synchronising battle starts was meant to stop that.
   [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396). Anniversary PvP realms got a "much longer cooldown"
   that ramps with each hop, to stop one faction flooding an area.
   [CONFIRMED](https://warcrafttavern.com/wow-classic/news/new-faction-balanced-pvp-layers-coming-in-wow-classic-anniversary-edition) (secondary)
8. **Sentiment:** "removed from your current layer mid-battle" was the top Ashenvale complaint.
   [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/1742396). WoW: Forever beta players reported groups being pulled
   apart mid-fight, PvP players escaping by running across a zone border, and raids "evaporating" at borders.
   Blizzard's Clay Stone: "there will always be some amount of layering … within our high-capacity infrastructure" and
   problems "particularly when players may be unexpectedly separated". The promised fixes: no splitting on boats or
   zeppelins after the loading screen, and no splitting of large groups entering or leaving capitals.
   [CONFIRMED](https://kami-labs.fr/en/wow-forever/wow-forever-layering-correctifs/) (secondary, citing GameSpot
   2026-10-23). Forever runs "one 'mega-realm' per ruleset per region".
   [CONFIRMED](https://warcraft.wiki.gg/wiki/WoW_Forever) (secondary). Its launch was widely called smooth.
   [CONFIRMED](https://www.windowscentral.com/gaming/blizzard/world-of-warcraft-forever-smoothest-launch-in-wow-history) (secondary)

### 1.2 World of Warcraft (retail): sharding, Cross-Realm Zones, phasing
1. **Copied unit:** sharding copies a **zone** ("Sharding (term)", patch 6.0.2, 2014-10-14). CRZ is the opposite: it
   *pools* several realms into one zone copy to fix under-population (patch 5.0.4, 2012-08-28). Phasing is per-player
   story state ("changes the world's appearance based on story progress").
   [CONFIRMED](https://warcraft.wiki.gg/wiki/Sharding_(term)), [CRZ](https://warcraft.wiki.gg/wiki/Cross-realm_zone) (secondary)
2. **Trigger:** "When too many players are in an area" a new shard is created automatically. It is on for normal
   realms and off by default on RP realms. [CONFIRMED](https://warcraft.wiki.gg/wiki/Sharding_(term)) (secondary)
3. **Assignment:** joining a party moves members to the leader's shard **only if they are in the same zone**. CRZ pairs
   only realms of the same type (Normal/RP) within ±3 hours of time zone. Stormwind and Orgrimmar are never CRZ'd on RP
   realms. [CONFIRMED](https://warcraft.wiki.gg/wiki/Cross-realm_zone) (secondary)
4. **Transitions:** usually unnoticed, but "players may notice NPCs momentarily disappear". Toggling War Mode, joining
   or leaving a party, or Chromie Time all reshard you.
   [CONFIRMED](https://warcraft.wiki.gg/wiki/Sharding_(term)) (secondary). Reshards mostly happen at zone borders and
   flight paths. [ASSUMED] (training knowledge, unverified)
5. **Merge:** [UNKNOWN] (no public detail).
6. **Global vs per-copy:** herbs, ore and rare spawns are per shard.
   [CONFIRMED](https://warcraft.wiki.gg/wiki/Sharding_(term)) (secondary). The commodity auction house is region-wide.
   [ASSUMED] (training knowledge, unverified)
7. **Exploits:** shard-hopping for rares and nodes through party invites ("rare-hunting groups").
   [ASSUMED] (training knowledge, unverified)
8. **Sentiment:** community threads such as "Sharding is killing the game" and "CRZ is getting really old".
   [CONFIRMED](https://us.forums.blizzard.com/en/wow/t/sharding-is-killing-the-game/11792/11)

### 1.3 Elder Scrolls Online: megaserver
1. **Copied unit:** **zone** instances (channels) inside one megaserver per platform and region, plus quest phasing
   per location. "There is no way to manually change between server shards". You can only teleport to a player.
   [CONFIRMED](https://en.uesp.net/wiki/Online:Megaservers) (secondary, UESP wiki API)
2. **Trigger:** "The game kinda figures out how many instances of each zone to spin up, and which one to put you in"
   (Matt Firor). [CONFIRMED](https://gamedeveloper.com/production/-i-elder-scrolls-online-i-dev-speaks-to-the-power-of-megaservers-in-mmo-game-design) (2017-06-12)
3. **Assignment:** friends and guildmates are preferred. Placement by "playstyle" was claimed in 2013 marketing.
   [ASSUMED] (training knowledge, unverified; forum reports agree on friends and guilds)
4. **Transitions:** only at loading screens (zone entry, wayshrine travel, teleport to a player). Quest phases can split
   a group mid-quest. [CONFIRMED](https://en.uesp.net/wiki/Online:Megaservers) (secondary)
5. **Merge:** [UNKNOWN]. Players report the server "rebalances" instances. (forum, unverified)
6. **Global vs per-copy:** chat (whisper, group, guild) spans all instances. Crown purchases are bound to the
   megaserver. [CONFIRMED](https://en.uesp.net/wiki/Online:Megaservers) (secondary). Guild stores and traders are
   megaserver-wide. [ASSUMED]
7. **Exploits:** [UNKNOWN]. Cyrodiil PvP has **no copies, only caps and queues**. ZOS lowered caps after finding
   "a decrease in performance if a campaign's population passes a certain threshold".
   [CONFIRMED](https://forums.elderscrollsonline.com/en/discussion/staff/142667?from=first) (staff post, via search snippet)
8. **Sentiment:** players complain of party members vanishing in some areas and of loading screens.
   [CONFIRMED](https://forums.elderscrollsonline.com/en/discussion/451599) (forum)

### 1.4 Guild Wars 2: megaserver (2014), which replaced overflow
1. **Copied unit:** a **map** (zone). "There are as many copies of a map as are needed to comfortably hold the
   population of players in that map at a given time." Introduced by Colin Johanson and Samuel Loretan, 2014-04-02.
   [CONFIRMED](https://www.guildwars2.com/en/news/introducing-the-megaserver-system/)
2. **Trigger:** the system "dynamically opens up new map copies as necessary". Numbers were not published.
   [CONFIRMED](https://www.guildwars2.com/en/news/introducing-the-megaserver-system/)
3. **Assignment:** **affinity scoring**. The system "ranks all possible versions of a given map by attributing a score
   to each" using "party, guild, language, home world, and other factors". You go to "the one with which you have the
   most affinity". [CONFIRMED](https://www.guildwars2.com/en/news/introducing-the-megaserver-system/)
4. **Transitions:** at map entry, which is a loading screen. "Join In <map>" on a party member's portrait. Since
   2023-04-18 a "Map Queue Beta" lets you queue for a party member's full instance.
   [CONFIRMED](https://wiki.guildwars2.com/wiki/Megaserver) (secondary, wiki API)
5. **Merge:** low-population consolidation is not described in the announcement.
   [CONFIRMED absent](https://www.guildwars2.com/en/news/introducing-the-megaserver-system/). In-game "map closing"
   prompts exist. [ASSUMED] (training knowledge, unverified)
6. **Global vs per-copy:** world bosses moved to a **fixed real-time schedule on every map copy**, because "maps could
   be starting (or closing) based on total game population at any time" and per-world timers "would be thrown into
   disarray". [CONFIRMED](https://wiki.guildwars2.com/wiki/The_Megaserver_System:_World_Bosses_and_Events) (ArenaNet, 2014-04-03)
7. **Exploits and workarounds:** "taxi" culture, where players use LFG to ferry each other into the copy where a boss
   or farm is happening. [CONFIRMED](https://wiki.guildwars2.com/wiki/Taxi) (secondary)
8. **Sentiment:** the old overflow was "GW2's version of a queuing system" and gave no queue size or wait time.
   [CONFIRMED](https://wiki.guildwars2.com/wiki/Overflow). The megaserver is generally seen as the fix, and taxiing is
   the friction. [ASSUMED]

### 1.5 Final Fantasy XIV: launch-window open-world instances
1. **Copied unit:** **field zones** at expansion launches ("Lakeland 1/2/3"). The count "will vary depending on the
   area". [CONFIRMED](https://na.finalfantasyxiv.com/lodestone/news/detail/75f352278b2041ff88a8a08cad32ac665ce1a5eb) (Shadowbringers notice)
   Also used in ARR, Stormblood, Endwalker and Dawntrail. [CONFIRMED](https://www.tentonhammer.com/articles/ffxiv-endwalker-launch-congestion-statement-by-square-enix) (secondary)
2. **Trigger:** **planned in advance** for the expected launch crowds. They are not reactive.
   [CONFIRMED](https://na.finalfantasyxiv.com/lodestone/news/detail/75f352278b2041ff88a8a08cad32ac665ce1a5eb)
3. **Assignment:** you choose an instance from a window when entering on foot, by mount or through an aetheryte.
   Teleport and Return assign one at random. "Party members get priority" for the same instance, but if it is full
   they can split. [CONFIRMED](https://na.finalfantasyxiv.com/lodestone/news/detail/75f352278b2041ff88a8a08cad32ac665ce1a5eb)
4. **Transitions:** only at zone loads (FFXIV zones are loading-screen separated).
5. **Merge:** instances are removed in a later patch once launch traffic subsides.
   [ASSUMED] (training knowledge, unverified)
6. **Global vs per-copy:** players in different instances "can send Tells to each other, but cannot see each other".
   [CONFIRMED](https://na.finalfantasyxiv.com/lodestone/news/detail/75f352278b2041ff88a8a08cad32ac665ce1a5eb).
   FATEs and hunts run per instance. [ASSUMED]
7. **Exploits:** instance-hopping for S-rank hunts and FATEs. [ASSUMED]
8. **Note:** FFXIV *still* uses login queues, 30-minute AFK logout and mass logout alongside instances. Copies alone
   did not remove its queues.
   [CONFIRMED](https://na.finalfantasyxiv.com/lodestone/news/detail/75f352278b2041ff88a8a08cad32ac665ce1a5eb)

### 1.6 Destiny / Destiny 2: bubbles, patrol zones, activity hosts
1. **Copied unit:** a **bubble**, Bungie's term for a streaming, simulation and matchmaking unit (roughly a zone). Each
   public bubble is a running instance that players are matchmade into. [ASSUMED] (GDC 2015 talk content via secondary
   summaries; the GDC Vault page lists "the spatial structure of the game world", "host handoff rules at regional
   boundaries" and "untethered drop-in cooperative play" as topics)
   [CONFIRMED topics](https://www.gdcvault.com/play/1022246/Shared-World-Shooter-Destiny-s) (Justin Truman, GDC 2015)
2. **Trigger:** instance capacity is small. Patrol spaces hold a handful of fireteams.
   [ASSUMED] (training knowledge, unverified; per-bubble caps are not published)
3. **Assignment:** fireteams are atomic. When you approach a new bubble, matchmaking finds a running instance of it.
   [ASSUMED] (forum paraphrase of the GDC talk)
4. **Transitions:** at bubble boundaries, usually corridors, caves or tunnels that hide streaming. Strangers can be
   different on the other side. [ASSUMED] (training knowledge, unverified). D1 public-bubble host migrations happened
   "about every two minutes and forty seconds" and usually went unnoticed.
   [CONFIRMED](https://gist.github.com/nessus42/df399f31e4ab41192cbd51b32e9d7b73) (secondary, attributed to Bungie)
5. **Merge:** [UNKNOWN].
6. **Global vs per-copy:** "In Destiny 2, both the Mission Host and Physics Host will run in our data centers". Each
   player is authoritative over their own movement. The server is authoritative over activity progress.
   [CONFIRMED](https://www.bungie.net/7/en/News/article/45919) (This Week At Bungie, 2017-05-25). Inventory and
   progression are global. Bubble enemy and event state is per bubble instance.
   [CONFIRMED](https://gist.github.com/nessus42/df399f31e4ab41192cbd51b32e9d7b73) (secondary)
7. **Exploits:** [UNKNOWN] (none layer-specific found).
8. **Takeaway:** the closest model to a seamless "dynamic bubble": hidden seams plus fireteam-atomic matchmaking.

### 1.7 Sea of Thieves: server migration ("merging") while sailing
1. **Copied unit:** the whole world (one server per sea). Crews are **migrated** between servers mid-session.
   [CONFIRMED](https://www.seaofthieves.com/release-notes/2.0.21.1) (Rare uses the term "server migration")
2. **Trigger:** consolidating low-population servers. [ASSUMED] (training knowledge, unverified). Community lore says
   migration is suppressed during encounters and when the crew is off-ship.
   [CONFIRMED forum lore](https://www.seaofthieves.com/community/forums/post/922862) (unofficial)
3. **Assignment:** [UNKNOWN] (no official statement).
4. **Transitions:** seamless while sailing. The world swaps around the ship ("The world is changing" message).
   [CONFIRMED](https://gamepur.com/?p=7382) (secondary)
5. **Merge:** the ship plus nearby loot migrate. Rare's release notes list real bugs: a Vault Key "may not migrate to
   the new server", an effigy "is not present on the destination server", crews landing where "another ship is already
   present". [CONFIRMED](https://www.seaofthieves.com/release-notes/2.6.2.1),
   [2.5.1.2](https://www.seaofthieves.com/release-notes/2.5.1.2), [2.0.21.1](https://www.seaofthieves.com/release-notes/2.0.21.1)
6. **Global vs per-copy:** reputation, gold and cosmetics are account-global. World objects are per server.
   [ASSUMED]
7. **Exploits:** server-hopping by scuttling or relogging. Merges used, or suffered, around fights and loot.
   [CONFIRMED forum](https://www.seaofthieves.com/community/forums/post/922862) (unofficial)
8. **Sentiment:** "Server Merges - We're Done" threads: merges arrive at bad moments, or move you onto empty seas.
   [CONFIRMED](https://www.seaofthieves.com/community/forums/post/922862) (forum)
   **Direct lesson:** a seamless merge is possible, but every scripted item and quest state must migrate atomically
   with its owner, and the arrival spot must be checked for occupancy.

### 1.8 Elite Dangerous: P2P instancing
1. **Copied unit:** a dynamic local **instance** inside a single galaxy simulation. Peers connect P2P, with
   server-side matchmaking. [CONFIRMED](https://forums.frontier.co.uk/goto/post?id=2503121) (forum, unofficial)
2. **Trigger:** instance size is limited by P2P quality. The often-quoted cap is 32, with a lower "realistic" limit.
   [CONFIRMED forum](https://forums.frontier.co.uk/goto/post?id=2334013) (unofficial; Frontier has not published it)
3. **Assignment:** wing (party) and friends preferred, plus connection quality. Players choose Open, Private Group or
   Solo. [ASSUMED] (training knowledge, unverified)
4. **Transitions:** at hyperspace and supercruise drops, which are natural loading seams. [ASSUMED]
5. **Merge:** [UNKNOWN].
6. **Global vs per-copy:** the background simulation (factions, economy) is global across all modes and instances.
   [ASSUMED] (training knowledge, unverified)
7. **Exploits:** "combat logging" (quitting or disconnecting to escape a fight) and mode-switching to Solo to avoid
   PvP. [ASSUMED] (training knowledge, unverified)
8. **Sentiment:** "Are Fdev seriously out of touch calling P2P 'SEAMLESS'" — players are frustrated about not meeting
   others. [CONFIRMED](https://forums.frontier.co.uk/goto/post?id=8877439) (forum)

### 1.9 Black Desert Online and Lost Ark: channels
1. **Copied unit:** **whole-world channels**. BDO: "Jumping from one server, also called a channel, to another has a
   5-minute waiting period". Guilds can set 3 "Guild Base Servers" that skip the wait. Some channels have special rules
   (Arsha PvP, Season, New Olvia level cap). [CONFIRMED](https://www.naeu.playblackdesert.com/en-US/Wiki?wikiNo=304)
   (official wiki, edited 2025-07-29). Lost Ark has per-area channels: you can join only non-full (yellow or green)
   channels, after 30 s in your current one. [CONFIRMED](https://www.gamepressure.com/lost-ark/channels-what-are-they/z3f5d4) (secondary)
2. **Trigger:** a fixed channel list in BDO. Lost Ark adds more channels with more players. [ASSUMED] / (secondary)
3. **Assignment:** manual choice. [CONFIRMED] (above)
4. **Transitions:** a loading screen. [ASSUMED]
5. **Merge:** none. Channels are fixed. [ASSUMED]
6. **Global vs per-copy:** BDO is a "One World System" per region; the marketplace and characters are region-wide.
   [CONFIRMED](https://www.naeu.playblackdesert.com/en-US/Wiki?wikiNo=304) (market: [ASSUMED])
7. **Exploits:** channel-hopping for world bosses and nodes, and channel-swapping to escape PvP. The counters are the
   swap cooldown and a block on swapping in combat. [ASSUMED] (training knowledge, unverified; the 5-minute cooldown
   itself is [CONFIRMED])
8. **Takeaway:** manual channels are the crudest copy system. They work, but they make copies visible and game-able.

### 1.10 Albion Online: zone caps (the anti-pattern)
1. **Copied unit:** none for the contested open world. Each zone is a single copy with a hard cap.
2. **Trigger:** "There are hard tech limits to how many players can fight in a single zone". The worked example uses a
   500-player zone. [CONFIRMED](https://devtrackers.gg/albion/p/af3dbae9-cluster-queue) (Korn, SBI, 2021)
3. **Assignment:** the **cluster queue**: slots are split by each alliance's share of the queue, re-evaluated every 90 s
   and weighted by item power. Its stated purpose is "to prevent zone capping". Before it, an attacker could lock
   defenders out by filling a zone. [CONFIRMED](https://devtrackers.gg/albion/p/af3dbae9-cluster-queue)
4–6. A loading screen between zones. [ASSUMED]. The market is per city, not copied. [ASSUMED]
7. **Exploits:** "zone capping" (filling a zone so enemies can't enter) is the exploit that caps create. Counters
   include a 10-minute re-queue lockout and "Queue Removal Protection".
   [CONFIRMED](https://devtrackers.gg/albion/p/af3dbae9-cluster-queue) (secondary summary)
8. **Lesson for ViNetwork:** a hard cap without copies turns capacity into a weapon. This is what D4 rejects.

### 1.11 PlanetSide 2: continents, no copies
1. **Copied unit:** none. Continents open and lock in rotation per server. Koltyr became an **instanced overflow**
   playspace in 2020 and joins the rotation when the server has fewer than 200 players.
   [CONFIRMED](https://planetside.fandom.com/wiki/Koltyr/History) (secondary, via search snippet)
2. **Trigger and caps:** "we're going to reduce the continent population caps to 250 per faction (it's currently at
   300 per faction)". Spawn-priority logic was blamed for high-population performance problems.
   [CONFIRMED](https://devtrackers.gg/planetside/p/bdc3ac24-server-latency-issues) (Wrel, 2022). The record battle
   had 1,158 players. [CONFIRMED](https://www.guinnessworldrecords.com/news/2015/01/planetside-2-gamers-aiming-for-fps-battle-world-record-this-weekend-370414)
3. **Assignment:** the player picks a continent. Pop-lock and faction-balance **queues**.
   [CONFIRMED](https://steamcommunity.com/app/218230/discussions/0/3274688023496416213) (forum)
4–6. Warpgate and continent travel is a loading transition. Server-wide state is per server. [ASSUMED]
7–8. Queues and lopsided population are the constant complaint. The 2025 server consolidation aimed "to reduce
   population fragmentation". [CONFIRMED](https://www.planetside2.com/news/may-dev-letter-2025) (via search snippet)

### 1.12 New World: world caps (another anti-pattern)
1. **Copied unit:** whole worlds (servers), each capped. No intra-world copies. [CONFIRMED] (below)
2. **Trigger and caps:** "individual server capacity is currently capped at 2,000 players" at launch (2021). Queues of
   thousands followed. [CONFIRMED](https://kotaku.com/new-world-players-face-massive-queues-wait-times-on-ov-1847763621)
   (secondary). Amazon: "more than doubled the number of servers" and worked to "increase the capacity of all available
   servers". [CONFIRMED](https://newworld.com/en-us/news/articles/launch-day-update) (2021-09-28/30)
5. **Merge:** world merges later chose servers by a "combination of average concurrency, active characters, faction
   population, and more". [CONFIRMED](https://www.pcgamer.com/new-world-is-jamming-a-bunch-of-legacy-servers-together-after-players-flock-to-fresh-start-options) (secondary)
8. **Lesson:** sizing whole-world copies for launch-day peaks gives queues at launch and dead worlds later.

### 1.13 Star Citizen: shards plus server meshing
1. **Copied unit:** a **shard** is "a completely isolated instance of the simulated universe" with its own database.
   Inside it, the universe is meshed across several game servers.
   [CONFIRMED](https://api.star-citizen.wiki/comm-links/18397) (CIG Server Meshing Q&A, CitizenCon 2951 era).
   4.10 brings "area and encounter instancing", described as "the first use case of dynamic server meshing", with
   servers spun up "as the simulation load demands". Territories are not yet subdivided.
   [CONFIRMED](https://starcitizen.tools/Comm-Link:Letter_from_the_Chairman_-_2026-08-27) (2026-08-27)
2. **Trigger and caps:** about 500 per shard at 4.0 (Dec 2024), and "700 to 800" in 2026.
   [CONFIRMED](https://starcitizen.tools/Shard) (secondary; also research/netcode-scale.md)
3. **Assignment:** "Players will not be permanently assigned to shards". Matchmaking can place you "into shards with
   their friends" or where most of your items are. [CONFIRMED](https://api.star-citizen.wiki/comm-links/18397).
   4.1.1: party launch notifications go out "as soon as the Party Leader joins a Shard Queue" so the party queues
   together. [CONFIRMED](https://starcitizen.tools/Update%3AStar_Citizen_Alpha_4.1.1) (wiki copy of patch notes)
4. **Transitions:** only at login. Shard choice is per session. [CONFIRMED](https://api.star-citizen.wiki/comm-links/18397)
5. **Merge:** [UNKNOWN] (none published).
6. **Global vs per-copy (the clearest published split):** "Economy will be global and reflected in each shard". Stowed
   items are "always accessible regardless of shard". Land claims apply to all shards, but only one shard holds the
   'active' base and the others get a "limited access/read only" version. Mineable totals are replicated between
   shards. Ordinary world state (doors and so on) is per shard.
   [CONFIRMED](https://api.star-citizen.wiki/comm-links/18397)
7. **Exploits:** shard metrics were hidden to curb server-hopping (4.8.1).
   [CONFIRMED](https://www.gamer.org/star-citizen-4-8-1-is-live-money-transfer-cap-ironclad-bug-fixes-and-what-is-still-broken/)
   (secondary, weak)
8. **Note:** Star Citizen still uses **shard queues** at login. Its total population peaked at 35,890 concurrent in
   2026 across many shards. [CONFIRMED](https://starcitizen.tools/Comm-Link:Letter_from_the_Chairman_-_2026-08-27)

### 1.14 EVE Online: one shard, no copies (contrast)
1. **Copied unit:** none. One universe, with solar systems mapped to nodes. Overload is handled by **Time Dilation**,
   which slows the game clock (to about 10% in CCP's example).
   [CONFIRMED](https://eveonline.com/article/introducing-time-dilation-tidi) (2011)
2. **Limits:** "up till 5,000 people, we're handling with time dilation. Beyond that? Things will simply queue up"
   (Erlendur Þorsteinsson, CCP). [CONFIRMED](https://www.techradar.com/news/computing/what-it-takes-to-run-the-biggest-space-mmo-1289646/2) (secondary interview)
6. **State:** everything is global.
8. **Lesson:** "no copies, no queues" is possible only by slowing time. ADR-0003 rules TiDi out because clients
   simulate physics in real time. So for ViNetwork, refusing queues *forces* copies or degradation.

### 1.15 GTA Online and Red Dead Online: sessions
1. **Copied unit:** a **whole-world session**: 30 active players (+2 spectators) in GTA Online, and 32 in Red Dead
   Online. [CONFIRMED](https://www.gamerevolution.com/news/9653-grand-theft-auto-v-expands-multiplayer-to-accomodate-up-to-30-players-on-ps4-xbox-one-and-pc)
   (secondary), [RDO](https://comicbook.com/gaming/amp/news/red-dead-online-will-support-up-to-32-players/) (secondary)
2–3. Matchmaking fills public sessions. There are Invite-only, Crew, Closed Friend and Solo session types. Many jobs
   spin up separate lobbies. [CONFIRMED](https://leo3418.github.io/collections/gta-online-guides/session-types) (secondary).
   Joining a friend is limited by presence and crew settings.
   [CONFIRMED](https://support.rockstargames.com/articles/7aYtTzuN0hhGi0JxxLUGuv/cannot-play-with-a-friend-in-grand-theft-auto-online-on-pc)
4. **Transitions:** the sky-cam "swoop" loading transition. Never seamless. [ASSUMED] (training knowledge)
6. **State:** money, properties and vehicles are account-global and spawn into whatever session you are in. World
   state is per session. [ASSUMED]
7. **Exploits:** session-hopping to escape griefers or to farm. Solo sessions for business sales.
   [ASSUMED] (training knowledge, unverified)
8. **Lesson:** players of the target genre already accept "many copies of the map". What is new in D2 is one shared
   map with *local* copies only where it is crowded.

### 1.16 FiveM: routing buckets (an instancing primitive)
1. **Copied unit:** a manual **whole-world dimension**. Entities and players "will only see entities (and players)
   that belong to the same routing bucket". The natives are `SetPlayerRoutingBucket`, `SetEntityRoutingBucket`,
   `SetRoutingBucketPopulationEnabled` and `SetRoutingBucketEntityLockdownMode` (`full`/`strict`/`relaxed`/`inactive`).
   Each bucket has its own population-owner grid. The docs say interiors are explicitly *not* a use case (use conceal
   natives). [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/onesync/)
2–5. No automatic trigger, assignment or merge. Scripts do everything. What happens to entities when a player changes
   bucket is not documented. [CONFIRMED absent](https://docs.fivem.net/docs/scripting-reference/onesync/)
8. **Lesson:** ViNetwork should keep a script-visible bucket primitive (for D6 compatibility), with automatic layers
   built on top of it.

### 1.17 Roblox: server instances
1. **Copied unit:** a whole place (server). Public max is 200 per server (2023), and 700 was in beta.
   [CONFIRMED](https://devforum.roblox.com/t/experience-join-improvements-server-size-join-queues-and-social-slots-reservations/2294621)
   (SteadyKanga, Roblox staff, 2023-04-13 with updates to 05-11)
3. **Assignment:** a default "Optimize" fill that weighs occupancy and friends. **Social slots**: places with more
   than 100 max players can reserve up to 20% for friends; places with ≤100 can reserve up to 20 slots. About 10% of
   follow-a-friend attempts used to fail on full servers, which led to a **join queue** (first-come first-served).
   [CONFIRMED](https://devforum.roblox.com/t/experience-join-improvements-server-size-join-queues-and-social-slots-reservations/2294621)
8. **Lesson:** keep **headroom reserved for social joins** so friends never hit "full". Roblox warns that high
   reservations create "empty servers".

---

## Part 2: taxonomy of copy strategies

| Class | Copied unit | Seam where players move | Examples | Fit for a seamless GTA-style map |
|---|---|---|---|---|
| **S0 No copies + degrade** | nothing | none | EVE (TiDi) | No: TiDi is ruled out for client physics; "no copies" also forces queues past the limit |
| **S1 No copies + cap/queue** | nothing | queue | Albion, PlanetSide 2, ESO Cyrodiil, New World | **Rejected by D4** |
| **S2 Whole-world copies** | entire world | loading screen, login | GTA Online, RDO, Roblox, New World worlds, Star Citizen shards, BDO channels | Contradicts D2 ("one world") |
| **S3 Region/continent layers** | a large region, player-sticky | login, group join, rebalance (instant swap) | WoW Classic / SoD / Forever | Good for chases (Blizzard's stated reason); too coarse for D2 if applied to the whole map |
| **S4 Zone/map instances** | one zone | zone entry (loading) | WoW retail sharding, GW2, ESO, FFXIV | Needs loading seams GTA doesn't have; boundaries break pursuits ("quarry disappears") |
| **S5 Dynamic bubble / migration** | local area or a group's surroundings | hidden seams (corridors) or while moving | Destiny bubbles, Sea of Thieves migration, Elite instances | Closest to seamless, but no shipped example at city density or vehicle speed |
| **S6 Phasing** | per-player story state of a location | quest step | WoW / ESO phasing | Useful for missions and interiors, not for crowds |
| **S7 Script primitive** | manual dimension | script call | FiveM routing buckets | Keep it as the substrate under automatic layers |

Pooling in the other direction (WoW CRZ, GW2 megaserver, WoW: Forever "mega-realm") is the same machinery used to keep
quiet areas populated. ViNetwork gets this for free from D2, because everyone is in one world by default.

---

## Part 3: best practices that transfer to ViNetwork (seamless map, vehicles, aircraft, RP police chases)

The tags on each item describe the evidence. The concrete mechanisms are design proposals, `[INVENTED]` unless stated.

1. **Copy the crowded area, not the world, and keep layer 0 shared everywhere else.** [INVENTED design, from S3/S4/S5]
   A layer is a copy of a dynamically drawn *hot area* (a set of cells). Outside every hot area, everyone shares
   layer 0, which keeps D2's "one world" literally true wherever density allows. Area scope must be generous: WoW chose
   continent scope so chases don't cross copy borders [CONFIRMED, §1.1]. Draw hot areas around the crowd plus a
   pursuit margin of several km for a city core [INVENTED], not around a single block.
2. **Assign by affinity score, with hard "engagement" constraints.** [CONFIRMED pattern: GW2 scoring §1.4; WoW
   group/combat safeguards §1.1; WoW Anniversary faction balance §1.1]
   Hard constraints, never split: occupants of one vehicle, party/crew-in-session, and the **engagement graph**: pursuer
   ↔ suspect (wanted state), recent damage dealt or taken, active trade, script-pinned "scene". Then soft affinity:
   crew/org, job, friends, language, recent co-presence, then load. Also **role balance per layer**, the GTA analogue of
   WoW's faction balance: every layer needs police and EMS coverage, or crime in that layer has no response.
   [INVENTED application]
3. **Move players only at safe moments, and prefer moments that already have a seam.**
   [CONFIRMED pattern: FFXIV/GW2/ESO/Star Citizen move only at loads; WoW: Forever's fix is "don't split after the boat
   loading screen" §1.1; Destiny hides seams in corridors §1.6]
   Safe moments for GTA: login/spawn, respawn, teleport/fast travel, interior or garage entry and exit, tunnels and
   parking structures, and low speed while no one is engaged. Never during combat or pursuit, as a passenger at speed,
   or while an aircraft is airborne. Keep WoW's emergency path (forced moves at the absolute maximum) as a last resort
   after degradation (ADR-0003's ladder). When it fires, move whole connected components of the engagement graph,
   never individuals.
4. **Merge by draining, with hysteresis, and never retire a layer under people.** [CONFIRMED lesson: SoD retirement
   caused forced moves and was reverted §1.1; Sea of Thieves merge bugs §1.7]
   Mark the layer *closing* and stop assigning to it. Move remaining players at their next safe moment and give it a
   minimum lifetime. Use separate high and low watermarks so layers don't flap. Accept that areas feel a bit emptier
   off-peak rather than evicting people (Blizzard's explicit trade-off).
5. **Make entity migration atomic and owner-bound.** [CONFIRMED lesson: Sea of Thieves Vault Key and effigy loss,
   "another ship is already present" §1.7]
   Player-owned and mission-critical entities (vehicle, cargo, bag, quest item, hostage NPC) carry a home layer and
   move with their owner in one transaction. Transient unowned entities (debris, ambient traffic) despawn rather than
   migrate. Every arrival is occupancy-checked, and cross-layer entities stay ghosted (no collision) in a transition
   band until they are apart.
6. **Keep a clear split between global and per-layer state.** [CONFIRMED pattern: Star Citizen economy/stow/base
   §1.13; WoW AQ mirrored events §1.1; GW2 real-time boss schedule §1.4; FFXIV tells across instances §1.5]
   - **Global:** identity, money, inventory, ownership (property, vehicles, businesses), phone/chat/radio/voice
     channels, dispatch and 911 records, wanted and criminal records, the world clock and weather, the market, and
     scheduled events (time-driven, not counter-driven).
   - **Per layer:** physics entities, ambient population, dropped items, local NPC and encounter state, robbery
     targets, and resource nodes.
   - **Single-copy:** unique things exist in exactly one layer: a named heist location in progress, a player's
     property interior, a one-off world event, the "active" base. Other layers get a read-only or "closed" view
     (the Star Citizen base pattern). WoW put no world bosses on layered realms [CONFIRMED §1.1].
   - Avoid cross-layer **aggregated** counters (the Ashenvale failure). If an event spans layers, drive it by real
     time and per-layer local state.
7. **Hostile-by-default anti-hop rules.** [CONFIRMED pattern: Kaivax escalating cooldown §1.1; BDO 5-minute swap
   §1.9; Star Citizen hidden metrics §1.13; Albion re-queue lockout §1.10]
   - Use an escalating, decaying cooldown on any *voluntary* layer change (party join, "join friend").
   - Use a combat/wanted tag that blocks all layer changes, which removes "escape the cops by layer-hopping". This is
     the analogue of WoW: Forever border escapes and Elite combat logging.
   - Disconnect-while-engaged should leave the ped in place and resume it in the same layer.
   - Put loot and robbery cooldowns at **account** level, not per layer, which removes "rob the same store in 6
     layers".
   - Never expose layer IDs or populations to clients. Expose them to admins and scripts only, and audit-log every
     move.
8. **Reserve social headroom instead of queueing friends.** [CONFIRMED pattern: Roblox social slots §1.17; WoW
   keeps admitting group joins up to the absolute max §1.1; GW2 "Join In" §1.4]
   A layer accepts affinity joins above its soft target, up to a hard ceiling (e.g. +20% [INVENTED], the Roblox
   figure). Beyond that, the *group* is offered a fresh layer together, or the layer splits along affinity lines. There
   is no "wait in line" step, as D4 requires.

### Scripting and API implications (for runtime-architect / ADR-0004)
- A layer is a first-class concept in the Lua(u) and TS APIs: `player.layer`, `onLayerChanged(old, new, reason)`,
  `pinScene(players[], ttl)`, `isSafeMoment(player)` hooks, `layerPolicy` per area or resource. It sits on top of a
  FiveM-style bucket primitive, so routing-bucket scripts can map onto it for D6.
  [INVENTED API sketch; FiveM primitive CONFIRMED §1.16]
- Scripts must assume any non-global handle can disappear on a layer change, and must re-resolve it by global ID.

---

## Part 4: pitfalls (what shipped games got wrong)

| # | Pitfall | Evidence | GTA-specific twist |
|---|---|---|---|
| P1 | Friends and groups silently separated | WoW: Forever statement; ESO party vanish (§1.1, §1.3) | RP scenes (a traffic stop, a hospital scene) break if one participant is re-layered |
| P2 | Moved mid-action | SoD Ashenvale "removed mid-battle" (§1.1) | Police chase at 70 m/s: the suspect vanishes. Treat as a P0 bug class |
| P3 | Retire/merge churn | SoD auto-retire reverted (§1.1) | Merges at rush-hour end shove drivers around |
| P4 | Too many copies → empty world | "10 layers … each layer only has several hundred people" (§1.1) | Splitting the city core thins traffic and crowds |
| P5 | Hop to farm or reset | WoW 2019 hop cooldown, dungeon reset exploit (§1.1); BDO/Lost Ark channels | Rob a store or ATM per layer; respawn a contested drop |
| P6 | Hop or border to escape combat | WoW: Forever border escape; Elite combat logging (§1.1, §1.8) | Escaping a wanted level by crossing into a layered area |
| P7 | Cross-copy event state bugs | Ashenvale aggregated counter (§1.1) | City-wide events (blackout, storm, jailbreak) must not depend on per-layer sums |
| P8 | Item and quest loss on migration | Sea of Thieves release notes (§1.7) | Heist loot or a hostage left behind in the old layer |
| P9 | Unique content vs copies | World bosses only on single-layer realms (§1.1); GW2 boss schedule (§1.4) | A unique bank vault or a property interior |
| P10 | Caps become weapons | Albion zone capping (§1.10) | Gangs "filling" a layer to keep police out. Layer assignment must not be steerable by mass invites |
| P11 | Visible copy IDs invite gaming | BDO/FFXIV numbered channels; Star Citizen hid shard metrics (§1.9, §1.13) | Streamers announcing their layer turns layers into public lobbies |
| P12 | Faction/role imbalance per copy | WoW Anniversary PvP layer balance (§1.1) | A layer with no cops, or one with 40 cops and 3 civilians |

GTA-only risks with **no shipped precedent** [UNKNOWN; requires simulation]:
- **Aircraft:** a helicopter over a layered core sees ground from several layers' footprints. Options: aircraft keep
  their layer (simple, may see a "thin" city) or join the layer of their engagement (police air unit follows the
  suspect). This has to be decided by gameplay-designer.
- **Layer-boundary physics:** when a layered area collapses back into layer 0, two vehicles can occupy the same space.
  This needs the ghosting transition band (practice 5) and an adapter capability for non-colliding remote entities
  [UNKNOWN for GTA VI].
- **Population and traffic:** whether ambient traffic is per layer or shared. It ties into the ADR-0003 review
  finding on networked versus local ambient population.

---

## Part 5: inputs for ADR-0003 §D6 and design/layering-policy.md

- ADR-0003's "arrivals offered a layer or a queue" contradicts D4. Remove the queue. Replace it with practice 8
  (social headroom, then group-atomic new layer). [CONFIRMED decision D4]
- "Nobody already present is kicked" matches WoW's intent but cannot be absolute. WoW still force-moves at the
  absolute maximum. State the order: degrade (rate reduction, script throttling), then force-split by engagement
  components at safe moments, then force-split anyway. [CONFIRMED §1.1]
- The trigger metric should be load-based (WoW: per-layer thresholds and the "absolute maximum"), and the numbers
  should come from N1/N2 benchmarks, in line with the review's critical finding. Public reference points: about 1,500
  stacked players was WoW Classic's practical spot limit [CONFIRMED]; a layer "could handle several thousand" spread
  out [CONFIRMED]; Albion's example zone is 500 [CONFIRMED]; PlanetSide 2 is 250-300 per faction per continent
  [CONFIRMED]. Any ViNetwork number is [INVENTED] until measured.
- Placeholders for simulation only, all [INVENTED]: soft target 1,500 and hard ceiling 2,000 player-equivalents per
  layer within a hot area; spawn a layer at 90% of the soft target sustained for 60 s; drain at < 40% for 10 min;
  minimum layer lifetime 20 min; voluntary-change cooldown 30 s → 2 → 5 → 15 min, decaying by one step per 15 min;
  transition ghost band 200 m.

---

## Corrections / notes on earlier material
1. research/netcode-scale.md §D calls WoW layering "each realm runs several full copies". More precisely, a layer is
   a full copy of the *continents* (Eastern Kingdoms, Kalimdor) [CONFIRMED, Aggrend 2023-12-14]. Instances and dungeons
   were already separate. Minor.
2. ADR-0003 §D6's "offered a layer **or a queue**" conflicts with D4 (see Part 5).
3. "Copies never queues" has no exact shipped precedent at the *entry* point. GW2 (2023 map queue), Roblox (join
   queue), Star Citizen (shard queue) and FFXIV (login queue) all kept a queue somewhere. ViNetwork can avoid queues
   because one world plus elastic layers always has *somewhere* to put a player. The cost is that the layer count must
   be able to grow, which is a cluster-capacity question (ADR-0003), not a policy question.

## Sources (all accessed 2026-11-28)
Primary: Blizzard forums 1742396 (Aggrend 2023-12-14), 290703 (Kaivax 2019-09-08); worldofwarcraft.blizzard.com news
23504702 (AQ Engineer's Workshop), 24303313 (Forever Deep Dive 2026-09-13), 24315820; guildwars2.com megaserver
announcement (2014-04-02) and World Bosses post (2014-04-03, via wiki); FFXIV Lodestone Shadowbringers congestion
notice; bungie.net TWAB 2017-05-25; GDC Vault 1022246; seaofthieves.com release notes 2.0.21.1 / 2.5.1.2 / 2.6.2.1;
naeu.playblackdesert.com wiki 304; devtrackers.gg Albion (Korn) and PlanetSide (Wrel); newworld.com launch-day update;
CIG Server Meshing Q&A (api.star-citizen.wiki 18397) and Chairman letter 2026-08-27; eveonline.com TiDi;
docs.fivem.net OneSync; devforum.roblox.com 2294621 (staff).
Secondary: warcraft.wiki.gg (Layering, Sharding (term), Cross-realm zone, WoW Forever); UESP Megaservers;
wiki.guildwars2.com (Megaserver, Overflow, Taxi); kami-labs.fr (WoW Forever, citing GameSpot); warcrafttavern.com;
cogconnected.com; gamesradar.com; kotaku.com; pcgamer.com; techradar.com; starcitizen.tools; gamepressure.com;
gamerevolution.com; comicbook.com; leo3418.github.io; gist.github.com/nessus42; planetside.fandom.com; forum threads
as cited.

---

## Report

## Result
I surveyed 17 games and systems on the eight dimensions (Part 1) and built a seven-class taxonomy (Part 2). From
that come eight transferable practices (Part 3) and twelve pitfalls, plus three GTA-only open risks (Part 4).
Part 5 gives concrete inputs for ADR-0003 §D6 and design/layering-policy.md. The most important finding is WoW's
layer manager, documented first-hand by Blizzard (Aggrend, 2023-12-14). It shows that seamless, never-queue layering
needs engagement-aware assignment, safe-moment transitions, drain-only merges and an emergency split. No shipped game
re-layers continuously in a seamless world at vehicle speed, so ViNetwork has to prove this in simulation.

## Changed
instruction/research/density-layering.md (new).

## Verified
Web sources fetched on 2026-11-28 (see Sources). The Blizzard forum posts were read in full through the Discourse
JSON API. No code was run.

## Assumptions / Unknowns
Destiny bubble mechanics, Elite mode and combat-logging details, BDO combat swap blocks, GTA Online transitions and
GW2 map closing are [ASSUMED] (training knowledge). Merge policies for ESO, GW2, Destiny and Star Citizen are
[UNKNOWN]. All thresholds in Part 5 are [INVENTED]. Nothing was added to 04-open-questions.md: this task permitted
writing only this file. Q-011 already points here.

## NEEDS:
NEEDS: gameplay-designer — aircraft-over-layered-area rule (keep own layer vs follow engagement), per-layer police/EMS role balance, and which places are single-copy (property interiors, heist sites, hospitals/PD?)
NEEDS: network-architect — remove "or a queue" from ADR-0003 §D6 hot-spot table (conflicts with D4); define the force-split ladder and the engagement-graph data model; decide area-scoped layers (layer 0 shared elsewhere) vs player-sticky region layers
NEEDS: client-engineer — adapter capability [UNKNOWN] for non-colliding/ghosted remote entities in a layer transition band (GTA V precedent: passive/ghost modes, unverified)
NEEDS: qa-engineer — add N6 scenarios: chase crossing a hot-area edge at 70 m/s, layer drain during rush-hour end, mass group-invite "layer flooding", aircraft over a layered core
