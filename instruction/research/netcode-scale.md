# Research: netcode and world partitioning at 10k-50k players

Author: research-analyst · Date: 2026-11-28 · Tier T2 · Status: advisory (brainstormer output; architects decide)

Web access: **worked** (WebSearch, WebFetch, GitHub API via `gh`, crates.io/npm/AWS/Azure price APIs).
Tags: `[CONFIRMED](source, accessed 2026-11-28)` / `[ASSUMED]` / `[UNKNOWN]`. Claims tagged `[ASSUMED] (training knowledge, unverified)` come from memory and were not re-checked today.
No leaked GTA VI material was used.

> **Erratum (orchestrator, 2026-11-28):** TL;DR item 3, §G row "Official regions" and Corrections #3 say counties would be [INVENTED]. That is wrong: the official Leonida map poster prints five counties (Lummox, Kelly, Leonard, Vice-Dale, Mariana); their borders are [UNKNOWN]. Verified independently by story-oracle (lore/canon.md S2) and the red team. Counties remain unsuitable as *authority* partitions (load skew), but are valid lore/gameplay areas.

---

## TL;DR

1. **The scale target is beyond anything GTA multiplayer has done.** FiveM caps at **2048** slots, and its published single-server record is **1,410** (2022). Star Citizen's server meshing runs about **500-800** per shard. PlanetSide 2's record battle had **1,158** players. EVE's **65,303** PCU was spread across thousands of solar-system nodes, and its biggest single-system fight peaked at about **6.5k** players with Time Dilation. One contiguous GTA-style world with 50k players means a distributed cluster, not "one server".
2. **ENet is fine on the wire but is not a 50k-player transport.** It caps at **4095 peers per `ENetHost`** (`ENET_PROTOCOL_MAXIMUM_PEER_ID = 0xFFF`). It has **no encryption or authentication**, it is not thread-safe per host, it makes one `recvmsg`/`sendmsg` syscall per datagram, and its send loop walks every peer slot. FiveM does use ENet, a fork in `vendor/citizen_enet`, but it caps that at 2048+32.
3. **Splitting servers by county is the wrong cut.** Players gather in hot spots (Vice City). Fixed regions leave one process holding most of the load. The proven approach is BigWorld's dynamic cell resizing, with ghosting at the borders, plus density controls: interest caps, adaptive send rates, TiDi-style degradation, and layers or instances.
4. **TypeScript 7 is written in Go, not Rust.** TS 7.0 shipped on 2026-07-08 as Microsoft's native port. It is also only a compiler: TS still needs a JS engine (V8 or QuickJS) at runtime. Rust shows up in the TS toolchain (swc, oxc, Deno), not in TypeScript itself.
5. **The legal blocker matters more than the netcode.** Take-Two forced alt:V (Feb 2026) and RAGE:MP (shutdown complete 2026-08-31) to close. Both cited the Platform License Agreement, which names FiveM as the only authorized platform. Rockstar's Mod Guidelines (2026-09-10) limit multiplayer modding to its licensed Creator Platform. GTA VI launched on 2026-11-19 for **PS5 and Xbox Series X|S only**, and no PC version has been announced. → human decision (Q-002).

---

## A. Existing GTA multiplayer frameworks

### FiveM / Cfx.re (OneSync)
| Fact | Tag |
|---|---|
| `sv_maxclients` ranges from 1 to 2048. Values ≥32 need `onesync on/legacy`, and values >64 need `onesync on`. | [CONFIRMED](https://docs.fivem.net/docs/server-manual/server-commands/) |
| OneSync "big mode is now the only mode". OneSync Infinity allows "(up to) 2048 players". | [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/onesync/) |
| Slot tiers: free 48. Argentum $15/mo: 64. Aurum $25/mo: 64 OneSync / 128 Infinity. Platinum $50/mo: 128 / **2048**. | [CONFIRMED](https://fivem.net/server-hosting) |
| Server constant `MAX_CLIENTS = (2048 + 1)`. | [CONFIRMED](https://github.com/citizenfx/fivem/blob/master/code/components/citizen-server-impl/include/Client.h) |
| Single-server record: "1410 players on a single server using a virtualized 5800X". The cap was raised from 1024 to 2048. | [CONFIRMED](https://forum.cfx.re/t/cfx-re-monthly-update-february-2022-edition/4795964) (Feb 2022; no newer official record found) |
| Platform-wide concurrency is about 200k on Steam alone (Mar 2026). That total is spread over thousands of servers. | [CONFIRMED](https://www.gamesradar.com/games/grand-theft-auto/ahead-of-gta-6-rockstar-owned-gta-5-rp-mega-mod-fivem-breaks-its-own-steam-record-with-200-000-concurrent-players/) (secondary) |
| Culling: the focus zone is "hardcoded to 424 units around a player". The culling natives are deprecated. | [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/onesync/) |
| Ownership: "Server-based authoritative ownership models … do not exist in the same way". Ownership works through client forwarding and ownership events. Out-of-scope entities are migrated or culled. The server owns an entity only when no player has it in scope. | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/migrating-from-other-platforms/), [cookbook](https://docs.fivem.net/docs/cookbook/2020/07/10/a-quick-note-about-onesync-server-side-persistence/) |
| The owning client simulates the physics of its entities, and the FiveM server runs no GTA physics. RPC natives run "on the client" that owns the entity and are "fallible". | Physics on owner client: [ASSUMED] (strongly implied by docs; no official "no server physics" sentence found). RPC: [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/onesync/) |
| Routing buckets (pipeline ≥3245) are dimensions with their own population grid. Lockdown modes: `strict`, `relaxed`, `inactive`. "Each routing bucket carries a memory cost". | [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/onesync/) |
| State bags hold key/value data on entities, players and global state. Server-set values replicate by default and client-set values do not. `sv_stateBagStrictMode` exists. Nested writes do not replicate. | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/networking/state-bags/) |
| Runtimes: Lua, JavaScript, C#. | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/runtimes/) |
| **Transport is ENet.** The client uses `code/components/net/src/NetLibraryImplV2.cpp` (`enet_host_create`). The server uses `code/components/citizen-server-impl/src/GameServerNet.ENet.cpp`: `enet_host_create(&addr, std::min(MAX_CLIENTS + 32, int(ENET_PROTOCOL_MAXIMUM_PEER_ID)), 2, 0, 0)`, polled with `enet_host_service(host,&event,0)`. The fork lives in `vendor/citizen_enet` and keeps `MAXIMUM_PEER_ID = 0xFFF`. Recent fork commits: "fix(enet): faster lookup" (2026-10-12), "stop scanning the reliable queue on a full window" (2026-10-01). | [CONFIRMED](https://github.com/citizenfx/fivem) (GitHub code search and contents API, 2026-11-28) |
| Cfx.re joined Rockstar on **2023-08-11**. | [CONFIRMED](https://gamedeveloper.com/business/rockstar-acquires-community-roleplay-team-cfx-re) |

### RAGE:MP and alt:V: both shut down by Take-Two in 2026
| Fact | Tag |
|---|---|
| alt:V began a "structured shutdown" at Take-Two's request in Feb 2026, citing the PLA. FiveM is "the only authorized platform". Reported timeline: new servers stop on 03-02, the list closes on 05-04, and full shutdown on 07-06-2026. | [CONFIRMED](https://ixbt.games/en/news/2026/02/09/izdatel-gta-v-zakryl-alternativnyi-multipleer-altv-razrabotciki-opublikovali-obrashhenie-na-russkom-iazyke.html), [GamesRadar](https://www.gamesradar.com/games/grand-theft-auto/after-9-years-of-work-team-behind-gta-5-multiplayer-mod-that-rivalled-rockstar-owned-fivem-says-take-two-is-shutting-the-project-down-thank-you-for-being-part-of-this-journey) (secondary) |
| RAGE:MP announced its shutdown on 2026-05-25 at Take-Two's request. The server list came down on 06-01, with full shutdown on **2026-08-31**. | [CONFIRMED](https://kotaku.com/take-two-forcing-another-popular-gta-roleplay-multiplayer-platform-to-shut-down-2000699497) (Kotaku 2026-05-26) |
| RAGE:MP config: `maxplayers` default 100, `stream-distance` default 500.0. No documented hard cap. | [CONFIRMED](https://wiki.rage.mp/wiki/Server_settings) (via search snippet) |
| alt:V `server.toml`: `players` (example 256), `streamingDistance = 400`, `migrationDistance = 150`. | [CONFIRMED](https://docs.altv.mp/articles/configs/server.html) |
| Transport libraries of RAGE:MP and alt:V (both closed source). | [UNKNOWN] |

### SA-MP / open.mp
| Fact | Tag |
|---|---|
| The player limit is 1000. open.mp uses "a modified version of RakNet 2.52". | [CONFIRMED](https://open.mp/docs/scripting/resources/limits), [RakNet fork](https://www.github.com/openmultiplayer/RakNet) |

### Engine references
| Fact | Tag |
|---|---|
| Unreal Replication Graph: Fortnite "starts each game with 100 connected players and about 50,000 replicated Actors". Per-actor relevancy "will bottleneck the server's CPU". The fix is a spatial grid of cells with precomputed actor lists. | [CONFIRMED](https://dev.epicgames.com/documentation/en-us/unreal-engine/replication-graph-in-unreal-engine) |
| Source engine: 64-128 players per server (CS2 and TF2 class). | [ASSUMED] (training knowledge, unverified) |

---

## B. ENet specifics (lsalzman/enet, verified in source 2026-11-28)

| Item | Fact | Tag |
|---|---|---|
| Max peers | `ENET_PROTOCOL_MAXIMUM_PEER_ID = 0xFFF` (4095). `enet_host_create` returns NULL if `peerCount > ENET_PROTOCOL_MAXIMUM_PEER_ID`. The 16-bit header field holds a 12-bit peer id, a 2-bit session id (`SESSION_MASK = 3<<12`) and 2 flags (`COMPRESSED`, `SENT_TIME`). | [CONFIRMED](https://github.com/lsalzman/enet/blob/master/include/enet/protocol.h), [host.c](https://github.com/lsalzman/enet/blob/master/host.c) |
| Channels | 1-255 (`ENET_PROTOCOL_MAXIMUM_CHANNEL_COUNT = 255`). 0 means max. | [CONFIRMED] same |
| MTU / fragmentation | MTU range 576-4096, default `ENET_HOST_DEFAULT_MTU = 1392`. Max fragments 1024×1024. Max 32 commands per packet. Window 4 KB-64 KB. | [CONFIRMED](https://github.com/lsalzman/enet/blob/master/include/enet/protocol.h), [enet.h](https://github.com/lsalzman/enet/blob/master/include/enet/enet.h) |
| Header overhead | Protocol header 4 bytes (2 without sentTime) + 4-byte command header + command body (send-unreliable adds 4). Optional 4-byte CRC32. About 10-12 bytes per unreliable message with no crypto. | [CONFIRMED] struct sizes from protocol.h. Per-message total: [ASSUMED] (derived) |
| Threading | FAQ: state lives in `ENetHost`, "as long as the application guards access to this structure, then ENet should operate fine in a multi-threaded environment". In practice that means one thread per host. | [CONFIRMED](http://enet.bespin.org/FAQ.html) (HTTP; TLS cert mismatch on https) |
| Syscalls | `unix.c` uses a single `sendmsg`/`recvmsg` per datagram. There is no `sendmmsg`/`recvmmsg`/GSO/GRO. | [CONFIRMED](https://github.com/lsalzman/enet/blob/master/unix.c) |
| O(peers) loops | `enet_protocol_send_outgoing_commands` walks `host->peers[0..peerCount]` on every service call. Incoming connect handling also scans all peers. | [CONFIRMED](https://github.com/lsalzman/enet/blob/master/protocol.c) (lines ~310, ~1613) |
| Encryption / auth | None. ENet "omits certain higher level networking features such as authentication, lobbying, server discovery, encryption". | [CONFIRMED](https://github.com/jabuwu/rusty_enet) (quoting ENet's site) |
| Congestion control | Per-peer packet throttle (`ENET_PEER_PACKET_THROTTLE_SCALE = 32`) driven by RTT. The host-level `enet_host_bandwidth_throttle` runs every `ENET_HOST_BANDWIDTH_THROTTLE_INTERVAL = 1000` ms and splits a configured bandwidth budget among peers. This is not TCP-friendly congestion control. | [CONFIRMED](https://github.com/lsalzman/enet/blob/master/host.c) |
| Maintenance | MIT, about 3.3k stars. Last release v1.3.18 (2024-04-14). Last commit 2026-06-23 ("fix erroneous NET_TO_HOST"). 71 open issues, 32 open PRs. Low activity, but alive. | [CONFIRMED](https://github.com/lsalzman/enet) (GitHub API) |
| Rust: `rusty_enet` | Pure-Rust transpile of ENet 1.3.18 that works with any socket. v0.4.1 (2026-11-01). The author says it "couldn't be much further from 'ready for serious use'" (tongue-in-cheek: the API is fully wrapped and tested in the author's projects, but the version is low). | [CONFIRMED](https://github.com/jabuwu/rusty_enet), [crates.io](https://crates.io/crates/rusty_enet) |
| Rust: `enet-sys` / `enet` | `enet-sys` 1.0.5 (2026-03-16) gives FFI bindings. The `enet` safe wrapper 0.3.0 was last updated in 2022 and is stale. | [CONFIRMED](https://crates.io/crates/enet-sys) |

**What this means for 50k players:** at least 13 `ENetHost`s/sockets/ports, each on its own thread. Each pays O(slots) per service call and one syscall per datagram. You would also need to add AEAD encryption and an anti-spoofing handshake yourself. FiveM, the largest ENet deployment in this space, stops at 2048.

---

## C. Alternatives

| Option | Security | Reliability / features | Scale & multi-core | Overhead | Licence / maturity | Tag |
|---|---|---|---|---|---|---|
| **Valve GameNetworkingSockets** (C++) | AES-GCM-256 per packet, Curve25519 key exchange and cert signatures (QUIC-derived design) | reliable and unreliable messages, fragmentation, ack-vector reliability, "lanes" with priority/weights, IPv6, P2P/ICE | one library-managed service thread (internal locking). Per-process connection limits not published | 16-byte GCM tag + small varint frame headers; exact bytes [UNKNOWN] | BSD-3. v1.6.1 (2026-10-03), last commit 2026-11-25; ships in Valve titles | [CONFIRMED](https://github.com/ValveSoftware/GameNetworkingSockets) features/licence/activity; threading: [ASSUMED] (training knowledge) |
| **netcode protocol** (+ reliable / yojimbo, C) | connect tokens: XChaCha20-Poly1305-sealed private part (client id, timeout, 1-32 server addresses, keys, 256 B user data), expiring, issued by a web backend. Challenge token ChaCha20-Poly1305 "stop[s] clients with spoofed IP packet source addresses". Packets ChaCha20-Poly1305. Responses smaller than requests (anti-amplification) | yojimbo adds reliable-ordered messages and fragmentation | reference impl "supports up to 256 clients per-server" (typical 2-64) | **18-25 bytes** per packet (1 prefix + 1-8 seq + 16 MAC). Payload ≤1200 bytes. Connect request 1086 bytes | BSD-3, active (netcode push 2026-11-19, yojimbo 2026-11-27) | [CONFIRMED](https://github.com/mas-bandwidth/netcode/blob/main/STANDARD.md) |
| **renet / renetcode** (Rust) | renetcode implements netcode (connect tokens + AEAD); optional Steam transport | channels ReliableOrdered / ReliableUnordered / Unreliable, fragmentation, per-channel memory caps | single-threaded `update()` model per server | as netcode + renet framing | MIT/Apache-2.0. renet 2.0.1 (2026-10-30), about 56k recent downloads | [CONFIRMED](https://github.com/lucaspoffo/renet), [crates.io](https://crates.io/crates/renet) |
| **QUIC + RFC 9221 DATAGRAM** (quinn, s2n-quic, msquic) | TLS 1.3 built in, address validation (Retry), connection migration | streams (reliable, no cross-stream head-of-line blocking) + DATAGRAM frames (0x30/0x31), which are **not retransmitted but are ack-eliciting** | quinn: one endpoint per socket, scale out with multiple endpoints. msquic: per-core worker design [ASSUMED] (training knowledge) | about 1 B flags + 0-20 B connection ID + 1-4 B packet number + 16 B AEAD + 1-3 B DATAGRAM frame header. Roughly 25-40 B with an 8 B CID | quinn Apache-2.0 0.11.12 (2026-09); s2n-quic 1.92.0 (2026-11-10); msquic MIT (push 2026-11-27) | RFC: [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9221.html); versions: [crates.io](https://crates.io/crates/quinn), [msquic](https://github.com/microsoft/msquic); overhead: [ASSUMED] (derived from RFC 9000 field sizes, training knowledge) |
| | **Pitfall:** "DATAGRAM frames employ the QUIC connection's congestion controller. The sender MUST either delay sending the frame … or drop" it. A fixed-rate 20-30 Hz snapshot stream gets shaped by Cubic/BBR. **CPU:** measured QUIC stacks cost far more than TCP. One study reports up to 3.5× CPU cycles per byte vs TCP, packet I/O + crypto make up "up to 75 %" of server CPU, and none of the tested QUIC implementations saturated 10 Gbit/s | | | | | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9221.html); CPU: [CONFIRMED](https://webcf.waybackmachine.org/web/20200809183245/http://vger.kernel.org/lpc_net2018_talks/willemdebruijn-lpc2018-udpgso-paper-DRAFT-1.pdf), [TUM thesis](https://www.net.in.tum.de/publications/theses/2022-BA-Ploch.pdf), [IFIP 2025](https://networking.ifip.org/2025/images/Net25_papers/1571125566.pdf) |
| **KCP** (C, ARQ only) | none | reliable ARQ: "30-40% reduction in average latency … costing 10-20% additional bandwidth" vs TCP | single-threaded, user-driven | 24-byte segment header [ASSUMED] (training knowledge) | MIT, about 17k stars. Rust `kcp` 0.6.0 | [CONFIRMED](https://github.com/skywind3000/kcp) |
| **Aeron** (Java/C/C++) | not designed for untrusted internet clients | high-throughput, low-latency UDP unicast/multicast/IPC messaging, Aeron Cluster (Raft) | multi-core by design | n/a | Apache-2.0, `aeron-io/aeron` (moved from real-logic), push 2026-11-27 | licence/activity [CONFIRMED](https://github.com/aeron-io/aeron); suitability: [ASSUMED] (training knowledge). Possible fit for **server-to-server** cluster links, not for clients |
| **ENet** | none | see B | ≤4095 peers per host, one thread per host | about 10-12 B, no crypto | MIT, low activity | [CONFIRMED] (B) |

Verdict: for the client-facing edge, a **netcode-style token + AEAD handshake over plain UDP with our own reliability channels** gives the most control. The two concrete options are renetcode/renet in Rust, or our own implementation of the netcode standard with batched I/O. GNS is the strongest off-the-shelf C++ choice. QUIC fits control and asset channels well. It is a poor fit for per-tick state unless you accept its congestion control and CPU cost. ENet is acceptable only as wire framing inside our own sharded gateway, and it would need crypto added. It offers nothing the alternatives lack.

---

## D. MMO-scale architectures (10k+ in one world)

| System | How it scales | Numbers | Tag |
|---|---|---|---|
| **BigWorld** (World of Tanks/Warplanes lineage) | Cells tile a space with no overlap, and each CellApp runs on its own CPU. **CellAppMgr balances load "by varying the size of cells"**: an overloaded cell shrinks and an underloaded one grows. Entities within AoI/ghost distance of a border get a **ghost** on the neighbouring cell, and the real entity updates its ghosts. **BaseApps** hold each client's proxy ("at most one client" each). They act as the firewall and hide cell transitions from the client. Default client update rate is 10 Hz. Separate NICs for internet and cluster | no public per-CellApp entity counts | [CONFIRMED](https://howarduong.github.io/github.io/doc/html/server_overview/ch04.html) (mirror of BigWorld docs) |
| **KBEngine** | open-source BigWorld-like design: C++ core, Python logic, multi-process, "distributed, dynamic load balancing" | last push 2022-12 (stale). Licence not asserted by GitHub (LGPL per project) | [CONFIRMED](https://github.com/kbengine/kbengine); licence: [ASSUMED] |
| **EVE Online** | one shard. Solar systems are assigned to SOL nodes. Stackless Python, "only one tasklet can be running at any given time". **Time Dilation** slows the game clock under load ("to let's say 10%" was an example, not a documented floor) | record PCU **65,303** (2013-05-05). FWST-8 (Oct 2020): 8,825 total participants, **6,557 concurrent peak** in one system. M2-XFE (Dec 2020): 6,739 in-system | TiDi: [CONFIRMED](https://www.eveonline.com/news/view/introducing-time-dilation-tidi) (2011-04-22); PCU: [CONFIRMED](https://mein-mmo.de/en/eve-online-is-still-going-strong-after-21-years-celebrates-player-record-for-2024-after-update,1139809) (secondary); battles: [CONFIRMED](https://guinnessworldrecords.com/news/2020/10/eve-onlines-record-breaking-fury-at-fwst-8); node-per-system mapping: [ASSUMED] (training knowledge) |
| **Star Citizen** | static Server Meshing since Alpha 4.0 (Dec 2024): several DGS per shard, coordinated by the Replication Layer. **Dynamic** meshing (splitting and merging at runtime) is still in internal testing as of 2026 | 4.0 launched at **500/shard**, later about 700. In 2026 Chris Roberts cited "700 to 800", with a goal of >1,000 in 2026 and 10,000+ long-term | [CONFIRMED](https://www.pcgamesn.com/star-citizen/new-alpha-4-0) (500); 700-800: [CONFIRMED](https://starcitizen.tools/Shard) (wiki, secondary); dynamic: [CONFIRMED](https://massivelyop.com/2026/02/06/star-citizen-cto-outlines-progress-on-server-meshing/) (secondary) |
| **SpatialOS** | Improbable sold its games business (MPG) for $97M in Dec 2023. Several SpatialOS games were cancelled or shut down in 2019. The company has pivoted (MSquared, defence) | treat as **not a viable dependency** | [CONFIRMED](https://www.cnbc.com/2023/12/18/metaverse-firm-improbable-sells-gaming-unit-for-97-million.html); current product status: [UNKNOWN] |
| **ESO megaserver** | one megaserver per platform and region, with players spread over instances/phases. Cyrodiil PvP campaigns are capped for performance (about 600 per faction cited in 2014, unofficial) | | cap figure: [ASSUMED] (forum recollection); rationale: [CONFIRMED](https://forums.elderscrollsonline.com/en/discussion/612954/pvp-population-questions) (staff statement on performance) |
| **WoW layering** | each realm runs several full copies ("layers") so zones don't overcrowd. Blizzard staff called it "just sharding with a lot of sticky tape" | | [CONFIRMED](https://pcgamer.com/the-server-tech-that-saved-wow-10-years-ago-is-causing-problems-for-classics-season-of-discovery-dev-reveals-a-layer-is-actually-just-sharding-with-a-lot-of-sticky-tape) |
| **PlanetSide 2** | continent instances with population caps per faction | Guinness record **1,158** players in one battle (2015-01-24) | [CONFIRMED](https://www.guinnessworldrecords.com/news/2015/01/planetside-2-gamers-aiming-for-fps-battle-world-record-this-weekend-370414) |
| **New World** | **2,000** players per world at launch (2021), queues of about 21k | | [CONFIRMED](https://www.xfire.com/new-worlds-2000-player-server-cap-has-taken-the-fans-by-surprise) (secondary) |

**Standard hot-spot and crowd mitigations:**
1. Dynamic spatial load balancing: BigWorld cell resizing; Star Citizen's planned dynamic meshing.
2. Interest caps and priority accumulators: nearest K entities plus importance, bounded per-client bandwidth (Unreal Replication Graph grid).
3. Distance and LOD send-rate tiers.
4. Time Dilation: degrade the simulation rate instead of crashing.
5. Layers, instances and buckets: WoW layering, FiveM routing buckets.
6. Hard caps per zone with queues: ESO Cyrodiil, New World.

The common lesson: **no shipping system sends 10k entities in one place to every client.** Density is always capped somewhere.

---

## E. Linux UDP at scale (published numbers)

| Measurement | Number | Tag |
|---|---|---|
| Single thread `recvmmsg`, pinned (2× 6-core 2 GHz Xeon, Solarflare 10G) | **≈360-374k pps** | [CONFIRMED](https://blog.cloudflare.com/how-to-receive-a-million-packets/) (2015) |
| Multi-queue RX, 2 RX cores + 1 app core | ≈650k pps | same |
| `SO_REUSEPORT`, 4 receiver threads / sockets | **≈1.11-1.15 Mpps** | same |
| Userspace `recvmmsg` drop loop, conntrack on → off | 175k → 333k pps (**disable conntrack** on game ports) | [CONFIRMED](https://blog.cloudflare.com/how-to-drop-10-million-packets/) (2018) |
| tc ingress drop / XDP_DROP | 1.8 Mpps / **10.1 Mpps** per box | same (use XDP for DDoS filtering, not for game logic) |
| UDP GSO vs plain UDP | GSO **1.6×** more cycle-efficient. "Not sufficient to batch system calls with sendmmsg", segmentation offload is needed | [CONFIRMED](https://webcf.waybackmachine.org/web/20200809183245/http://vger.kernel.org/lpc_net2018_talks/willemdebruijn-lpc2018-udpgso-paper-DRAFT-1.pdf) (LPC 2018) |
| `UDP_SEGMENT` sends "the payload of multiple datagrams with the same destination" | GSO **only helps when several datagrams go to one peer per tick**. Game snapshots are usually 1 datagram per peer per tick, so expect the gain from `sendmmsg` batching and spreading work across cores, not from GSO | [CONFIRMED](https://kernel.org/doc/html/latest/networking/segmentation-offloads.html); implication: [ASSUMED] |
| Cloudflare QUIC: `sendmsg` alone tops out at about 80-90 MB/s on a laptop. `sendmmsg` + GSO "fairly significant" improvement | | [CONFIRMED](https://blog.cloudflare.com/accelerating-udp-packet-transmission-for-quic/) (2020) |
| io_uring UDP | published wins are for large payloads (2.44× vs MSG_ZEROCOPY at 64 KB). Zero-copy is "effectively disabled for most of virtual devices". **No credible small-packet per-core pps numbers found** | [CONFIRMED](https://lwn.net/Articles/877167), [netdev 2025](https://lists.openwall.net/netdev/2025/02/19/158); small-packet numbers: [UNKNOWN] |
| `SO_ATTACH_REUSEPORT_EBPF` for steering flows to worker sockets; UDP GRO since about Linux 5.0 | | [ASSUMED] (training knowledge, unverified) |

**Packet budget at 50k players**, assuming 20-30 Hz both ways: about 1.0-1.5 Mpps out plus the same in, so **≈2-3 Mpps total**. At about 0.3-0.4 Mpps per core with the kernel stack, packet I/O alone takes **about 6-10 cores**, before AEAD (ChaCha20-Poly1305 runs at about 1-2 GB/s per core [ASSUMED] (training knowledge)), serialization, interest management and scripts. That is feasible across a few gateway boxes. It is not feasible in one ENet thread.

---

## F. Bandwidth economics (prices fetched 2026-11-28)

Assumption: **1.5 GB/s sustained**, which is 50k players × 30 KB/s (≈240 kbit/s each) = **12 Gbit/s** = **5,400 GB per hour** (≈5,029 GiB/h) ≈ **3.94 PB/month** (730 h).

| Provider | Published rate (internet egress) | Cost per hour at 1.5 GB/s | ≈ per month | Tag |
|---|---|---|---|---|
| AWS EC2 us-east-1 | $0.09 first 10 TB, $0.085 next 40, $0.07 next 100, **$0.05 > 150 TB**. ">500 TB/month: contact us" | **≈$270/h** marginal ($276/h blended incl. lower tiers) | ≈$201k | [CONFIRMED](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AWSDataTransfer/current/us-east-1/index.json) (price list published 2026-11-19) |
| GCP Premium Tier (N. America → N. America) | $0.12 / $0.11 / **$0.08 per GiB ≥10 TiB** | **≈$402/h** | ≈$294k | [CONFIRMED](https://cloud.google.com/vpc/network-pricing) |
| GCP Standard Tier | $0.085 / $0.065 / **$0.045 per GiB ≥150 TiB**. "Contact sales beyond 500 TiB" | **≈$226/h** | ≈$165k | [CONFIRMED](https://cloud.google.com/vpc/network-pricing) |
| Azure (Microsoft network routing), eastus | $0.087 / $0.083 / $0.07 / **$0.05 ≥ ~150 TB** | **≈$270/h** | ≈$197k | [CONFIRMED](https://prices.azure.com/api/retail/prices) (retail API) |
| Azure (Internet routing preference) | $0.08 / $0.065 / $0.06 / **$0.04** | **≈$216/h** | ≈$158k | [CONFIRMED] same |
| Hetzner dedicated, 1 Gbit uplink | "dedicated 1 GBit uplink by default and with it unlimited traffic" | **€0/h traffic**, but 12 Gbit/s needs **≥12 servers** at line rate (≥15-20 for headroom) | server rent only | [CONFIRMED](https://docs.hetzner.com/robot/general/traffic/) |
| Hetzner dedicated, 10 Gbit uplink | 20 TB/month included, then **€1 ($1.20)/TB** | **≈€5.40/h** (≈$6.50) on ≥2 boxes | ≈€3.9k | [CONFIRMED](https://docs.hetzner.com/robot/general/traffic/) |
| OVHcloud bare metal | "unlimited and unmetered" (except APAC). Public bandwidth per range, e.g. Advance 1-5 Gbps (up to 25 Gbps in some regions). Guaranteed-bandwidth options exist. OVH may limit by up to 50% under fair use unless guaranteed | **€0/h metered**. Cost is the server plus bandwidth option rent | option prices [UNKNOWN] | [CONFIRMED](https://www.ovhcloud.com/en/bare-metal/bandwidth/) |

**Conclusion:** hyperscaler egress for one 50k-player world costs about **$160-300k per month**, which is 30-75× the dedicated-host cost. Community servers must run on unmetered or high-allowance bare metal, so the architecture has to work on a few fat boxes and not assume cloud elasticity. Also budget DDoS protection: OVH and Hetzner include basic mitigation [ASSUMED] (training knowledge).

---

## G. GTA VI status as of 2026-11-28

| Fact | Tag |
|---|---|
| **Released 2026-11-19 on PS5 and Xbox Series X\|S.** Earlier dates: 2025 → 2026-05-26 → 2026-11-19. | [CONFIRMED](https://www.rockstargames.com/newswire/article/ak3ak31a49a221/grand-theft-auto-vi-is-now-set-to-launch-november-19-2026), [Worthplaying 2026-11-19](https://worthplaying.com/article/2026/11/19/news/151485-grand-theft-auto-vi-is-now-available-on-ps5-and-xbox-series-xs/) |
| **No PC version announced** by Rockstar. GamesBeat reported "first three months of 2027" from anonymous sources. | not announced: [CONFIRMED](https://support.rockstargames.com/articles/4QfG4FmZCf5W1gS8jy4UVT/) (platforms page); 2027 date: [ASSUMED] (report) |
| Take-Two reported about $3.79B day-one sales and 32.5M pre-release units (secondary). | [CONFIRMED](https://endgametools.com/en/gta-6/news/gta-6-sales) (secondary; not needed for decisions) |
| Official regions of Leonida: Vice City, Leonida Keys, Grassrivers, Port Gellhorn, Ambrosia, Mount Kalaga National Park. Rockstar calls them "areas" or "regions", **not counties**. | [CONFIRMED](https://www.gameinformer.com/2025/05/06/rockstar-shows-off-six-major-areas-of-vice-city-in-grand-theft-auto-vi) (2025-05-06) |
| Cfx.re acquired by Rockstar on 2023-08-11. A new PLA followed (Sept 2023). The **Creator Platform License Agreement** took effect on 2026-01-12. | acquisition: [CONFIRMED](https://gamedeveloper.com/business/rockstar-acquires-community-roleplay-team-cfx-re); CPLA date: [CONFIRMED](https://forum.cfx.re/t/updates-to-the-creator-platform-license-agreement/5371920) |
| **Rockstar Mod Guidelines (2026-09-10):** "Multiplayer modding is limited to Rockstar Games' official licensed Creator Platform or else as otherwise licensed directly by Rockstar Games". Also: no software that interferes with official multiplayer or the Creator Platform, and monetization only via approved storefronts. The guidelines are "not a license". Coverage disagrees on whether GTA VI is in scope yet (Kotaku: "for now … GTA V and earlier titles"). | page exists: [CONFIRMED](https://www.rockstargames.com/community-resources/mod-guidelines) (JS-rendered, text not extractable); wording: [CONFIRMED](https://kotaku.com/rockstar-asks-fans-to-respect-their-games-as-it-updates-strict-modding-guidelines-2000736306), [Game Developer](https://www.gamedeveloper.com/production/-do-not-rockstar-outlines-modding-rules-before-gta-vi-touches-down) (secondary, 2026-09-22) |
| Take-Two enforced FiveM exclusivity on GTA V with **alt:V (Feb 2026) and RAGE:MP (gone 2026-08-31)**. | [CONFIRMED] (section A) |
| PC anti-cheat precedent: GTA Online PC added **BattlEye** in Sept 2024. It is active only for online play, and Story Mode can run without it. | [CONFIRMED](https://support.rockstargames.com/articles/1nenwhZlVrJY6CTFeSS2Fx/grand-theft-auto-online-battleye-faq) |
| GTA VI PC anti-cheat; whether single-player launches without it; engine (RAGE successor?); hash-native script VM. | [UNKNOWN] (no PC build exists). RAGE lineage: [ASSUMED] |

---

## Implications for ViNetwork

1. **Legal first (blocks everything else).** Current Rockstar policy points to "licensed Creator Platform only" for multiplayer modding, and Take-Two has shut down every GTA V alternative to FiveM in 2026. A GTA VI-targeting ViNetwork release is at **high ToS/legal risk**. The game-agnostic core (AGENTS.md rule 2) becomes the main deliverable: a standalone, mock-adapter engine-agnostic MMO server. A GTA VI adapter should exist only if Rockstar licenses it. → human decision.
2. **Scale target: stage it.** v1 should aim for FiveM parity: 2k on one shard. v2 should aim for 10k in one world, which is about 5× the best GTA-MP record and needs a cell cluster. Treat 50k as a research goal in the EVE class: possible only with heavy density caps, layering and TiDi-like degradation. Write success criteria as "N players per cell, M cells", not just "50k per server".
3. **Topology (recommended):** use a BigWorld-style cluster:
   - Gateways (BaseApp-like) terminate client UDP, crypto and auth, using `SO_REUSEPORT` and many sockets, about 5-10k clients per gateway.
   - Cell processes own dynamic spatial regions. Their boundaries are rebalanced by load (k-d or quadtree), with ghosting at borders.
   - A CellMgr handles balancing.
   - Gateway↔cell traffic runs on an internal bus (QUIC, TCP or Aeron).
   - Clients never see cell boundaries.
4. **Counties are a gameplay and data concept, not shard boundaries.** Use them for jurisdiction, economy and spawn tables, and at most as seeds for the first cell layout. Static county shards would pile Vice City onto one process [ASSUMED: RP population concentrates in the main city, as in Los Santos on FiveM].
5. **Transport:** use our own UDP protocol in Rust. Its parts:
   - netcode-standard connect tokens (web auth service issues tokens; replay protection; anti-spoofing challenge)
   - ChaCha20-Poly1305 or AES-GCM per packet
   - renet-style channels
   - batched `recvmmsg`/`sendmmsg` and a socket per core
   - our own per-client bandwidth budget and priority accumulator, instead of TCP-style congestion control.

   Benchmark against `renet`+`renetcode`, and against GNS via FFI as a fallback. Use QUIC (quinn) only for reliable bulk work: resource and asset downloads, admin, and server-to-server links. **Do not use ENet**: it has a 4095-peer cap, no crypto, no batching and O(n) loops, and wire compatibility with FiveM is worth nothing to us.
6. **Language split (C++ and/or Rust):** keep the current AGENTS.md split. The Rust server, net and tooling side has quinn, renet, mlua, wasmtime, deno_core and rusty_v8 available and active. The client injection, hooks and adapter side stays in C++20, because the game is C++ and hooking/ABI tooling is C++-first.
7. **Scripting:** keep **Lua** as the default. The choice is between Lua 5.4/5.5 and **Luau**: Luau is MIT, sandboxed by design and gradually typed, and `mlua` supports both. Offer **TypeScript** as authoring only: type-check with TS 7 (the Go `tsc`), transpile with swc or oxc (Rust), and run on V8 (`rusty_v8`/`deno_core`) or QuickJS-ng (`rquickjs`). Use **WASM (wasmtime)** for untrusted or high-performance resources and as the target for C#/Rust/AssemblyScript. Server scripts must be **per-cell**, with cross-cell actions going through messages: a 50k-player world cannot have one global Lua VM.
8. **Hosting:** design for unmetered bare metal (Hetzner, OVH). At these volumes cloud egress costs 30-75× more.
9. **Density budget:** cap replicated entities per client (for example K ≈ 128-256 nearest/important [ASSUMED], to be tuned in the mock sim). Use distance tiers for send rates. Server-side physics is not needed for parity, since FiveM leaves physics to the owning client. Validation stays mandatory, and the owner-client model is a security trade-off for security-engineer.

## Corrections to the user's and orchestrator's assumptions

1. **"10,000-50,000 per server"** is off by 5-25× from every GTA precedent: FiveM caps at 2048 and its record is 1,410. Even EVE's 65k shard tops out at about 6.5k in one place. It is reachable only as a distributed cluster with density caps, and it should be re-stated as a staged target.
2. **"Maybe ENet"** is wrong for this scale. ENet's hard limit is 4095 peers per host. It has no encryption or auth and is single-threaded per host. FiveM uses ENet, but its whole platform tops out at 2048. Choose an authenticated UDP protocol (netcode tokens + AEAD) with batched I/O.
3. **"Areas based on each county"** is a static partition. Players cluster, so static regions create hot spots. Use dynamic, load-driven cells with ghosting (BigWorld). Also, Rockstar has published six *regions or areas*, not counties. Counties would be [INVENTED] lore.
4. **"New TypeScript is built on Rust"** is incorrect. TypeScript 7.0 (2026-07-08) is a native port **in Go**: `microsoft/typescript-go`, now merged into `microsoft/TypeScript`, latest 7.0.2 and 7.1 beta. Rust tools in the TS ecosystem are swc, oxc, Deno and Biome. TypeScript is only a compiler, so a JS runtime is still needed.
5. **Implicit assumption that a GTA VI PC framework is possible soon:** there is no PC version (console-only launch on 2026-11-19), and Rockstar's 2026 policy plus the alt:V and RAGE:MP shutdowns put any non-Creator-Platform multiplayer framework at legal risk.
6. **02-architecture.md "QUIC-ish" transport:** QUIC DATAGRAMs are congestion-controlled and cost far more CPU than raw UDP. That is acceptable for control and assets, and questionable for 2-3 Mpps of state.

## Report

## Result
Wrote a sourced feasibility report (sections A-G, implications, corrections) on 10k-50k-player netcode and partitioning. Main conclusions:
- ENet is not suitable at this scale (4095 peers per host, no crypto, single-threaded).
- Static county partitioning should give way to dynamic BigWorld-style cells.
- TypeScript 7 is Go, not Rust.
- Cloud egress for 1.5 GB/s is about $216-402/h, compared with about €0-5/h on Hetzner or OVH.
- GTA VI is console-only, and Rockstar/Take-Two policy in 2026 is actively hostile to non-Creator-Platform multiplayer frameworks.

## Changed
- `instruction/research/netcode-scale.md` (new)
- `instruction/04-open-questions.md` (dated notes appended in the Q-001, Q-003 and Q-005 cells)

## Verified
Every [CONFIRMED] item was fetched or searched on 2026-11-28 from the URL given. ENet limits come from the source files (protocol.h, host.c, protocol.c, unix.c). FiveM's ENet use comes from the citizenfx/fivem GitHub contents and code search. Prices come from the AWS price-list JSON, the Azure retail API and the GCP pricing HTML. No code was run or benchmarked.

## Assumptions / Unknowns
- [UNKNOWN]: transport libraries of RAGE:MP and alt:V; GNS exact overhead; io_uring small-packet pps; GTA VI PC anti-cheat, engine and natives.
- [ASSUMED]: FiveM leaves physics to the owning client; QUIC header byte counts; msquic and GNS threading; RP crowd concentration in Vice City.
- Q-001, Q-003 and Q-005 updated in `04-open-questions.md`.

## NEEDS:
- NEEDS: chief-architect — Legal posture (Q-002, human): Rockstar Mod Guidelines 2026-09-10 plus the alt:V and RAGE:MP shutdowns. Escalate to the human before more GTA VI-specific work, and decide whether ViNetwork pivots to an engine-agnostic MMO server with an optional licensed adapter.
- NEEDS: chief-architect — Re-state Q-007 scale target as staged (2k → 10k → 50k research) and adopt the cell-cluster topology via ADR-0003, with ADR-0002 for transport.
- NEEDS: network-architect — Benchmark plan: renet/renetcode vs a custom netcode implementation vs GNS, measuring pps per core with `recvmmsg`/`sendmmsg` on real NICs. Packet I/O for 50k is estimated at 6-10 cores.
- NEEDS: gameplay-designer — Density design: per-area population caps, layering or instancing rules and acceptable degradation (TiDi-like) for an RP world. Counties as a gameplay layer (jurisdictions) would be [INVENTED].
