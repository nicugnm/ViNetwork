# ADR-0002: Transport — client ↔ edge (relay, gateway, front) and intra-cluster

- Status: **Proposed** (revision 4.2). Stays Proposed until the §D11 gate passes and security-engineer gives the round-4
  T4 sign-off, which needs `spec/threat-model.md` v0 (contracts §5.19).
- Revision 4.2 (2026-12-01): §D9 follows the authority ruling in ADR-0003 "Revision 4.2" (frame header, receiver
  table, link definition, fetch claim); accepted by chief-architect with that ruling.
- Revision 4.3 (2026-12-03, network-architect): ADR-0012 delta 11 — §D5 TIMESYNC `resync` flag, §D9 heartbeat v2 and
  `TimeProbe` (changelog at the end).
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see
  `reviews/2026-11-29-review-r4.md`. Revision 4.1 applies them (changelog at the end).
- Reviews: r1 `reviews/2026-11-28-review-0001-0006.md`, r2 `reviews/2026-11-28-review-r2.md`, r3
  `reviews/2026-11-29-review-r3.md` (accept with minor edits; SEC-5 and SEC-6 mandatory).
- Date: 2026-11-28 (rev 1-3), 2026-11-29 (rev 4). Author: network-architect. Reviewers: security-engineer (T4),
  server-engineer, qa-engineer (benchmarks), chief-architect (acceptance).
- Binding inputs: `spec/contracts.md` rev 3 (§0; §1; §2.5; §3.1 TD1-TD5; §3.2; §3.3 B1-B11; §3.4 A3; §5.3 P1, P6, P7;
  §5.7 T1-T12; §5.11; §5.14; §5.15) and D1-D11; rules are cited, not restated. Related: ADR-0003 rev 4 (load numbers,
  §D12), ADR-0001 rev 4 (I0-I5; children `edge`, `front`, `egress`; §5 TUF), ADR-0007, ADR-0008. Bit layouts and test
  vectors go to `spec/net.md`.
- Tags: `[CONFIRMED](URL, date)`, `[ASSUMED]`, `[UNKNOWN]`; chosen numbers are `[INVENTED]` defaults in `net.toml`.

## Plain answers
1. **ENet** stays a benchmark challenger: it allocates a peer on an unauthenticated CONNECT, has no crypto, caps at
   4,095 peers and makes one syscall per datagram (F3-F4).
2. **DDoS is a framework feature (D3).** Only stateless relays are public. From M3 they may run **off-site on any host**
   and the site dials **out** to them, so it opens no inbound port. Each account learns a **stable subset** of three
   game relays; attack-time replacements go to account groups so leaks are attributable. A relay change is a REBIND
   that **validates the new path first** (≤3× bytes to an unvalidated address). HTTPS has its own `web` relay pool.
3. **Start as one (D2).** A cluster of one runs the same relay → gateway code in its edge child. Without an off-site
   relay it publishes its address and is **not DDoS-resilient** (RES-11, documented, `vn doctor` warns).

## Context

| Requirement (ADR-0003 §D12; [INVENTED] until §D11) | Value |
|---|---|
| Clients per gateway (16 cores, 64 GB, 10 GbE) | 5,000 planning; benchmark target ≥10,000 at ≤50% CPU |
| Clients per game relay | 16 cores / 10 GbE ≤12,000 (≈25k link-bound, half kept for floods); 8 cores / 1 GbE ≤1,200 |
| Datagrams and rates per client | 20-30/s each way; down 22-35 KB/s, cap 32 KB/s (24-64); up ≈2.7 KB/s, cap 16 KB/s, OWNER/INPUT ≤8 KB/s (§5.11) |
| World packets (10k / 25k / 50k) | 0.55 / 1.38 / 2.75 Mpps; each relay hop doubles packet operations |
| Security | encrypted and authenticated after a 1.5-RTT handshake; no per-client state before address validation except the bounded token history; ≤3× to unvalidated addresses (T9); gateways never public |
| Placement | `core/vn-net` (Rust) in `vn-relay`, `vn-gateway`, `vn-front`, `vn-client-core`, `vn-bot`; not a C ABI. Production: `edge`, `front`, `egress` children (ADR-0001 I5), each reading only its `secrets/<child>/` |

| # | Fact | Tag |
|---|---|---|
| F1 | netcode 1.03: 2,048 B token, 1,024 B private part sealed (XChaCha20-Poly1305) under a backend/server key; per-connection keys by HChaCha20 over a client salt and server nonce, fresh per address; 1,086 B request with version, protocol id, expiry, nonce and salt in clear; a pending history entry admits only the same address, port and salt; a full history "never evicts an unexpired entry"; no address migration. The reference rejects already-received sequences **before** decrypting and advances only after a successful decrypt; wire version still `NETCODE 1.03` | [CONFIRMED](https://github.com/mas-bandwidth/netcode STANDARD.md, 2026-11-28; netcode.c `netcode_read_packet`, netcode.h, 2026-11-29) |
| F2 | `renetcode` is netcode 1.02, 1,024 clients, no HChaCha20; no Rust 1.03 implementation exists | [CONFIRMED](https://github.com/lucaspoffo/renet renetcode/src/lib.rs, 2026-11-28) |
| F3 | ENet: 12-bit peer id; peer allocated on an unauthenticated CONNECT; one syscall per datagram; no crypto | [CONFIRMED](https://github.com/lsalzman/enet, 2026-11-28) |
| F4 | FiveM's server sizes its ENet host at `MAX_CLIENTS + 32` with no crypto in that file (fact only, D9) | [CONFIRMED](https://github.com/citizenfx/fivem GameServerNet.ENet.cpp, 2026-11-28) |
| F5 | Valve GNS: AES-GCM-256, Curve25519, ack vectors, lanes, fixed send rate; Steam Datagram Relay hides server addresses (pattern copied, not the product) | [CONFIRMED](https://github.com/ValveSoftware/GameNetworkingSockets, https://partner.steamgames.com/doc/features/multiplayer/steamdatagramrelay, 2026-11-28) |
| F7 | QUIC DATAGRAM frames are congestion-controlled; measured QUIC stacks use up to 3.5× CPU per byte vs TCP | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9221.html, TUM thesis 2022-BA-Ploch, 2026-11-28) |
| F9 | Linux UDP: ≈370 kpps per core with `recvmmsg`, ≈1.1 Mpps with 4 `SO_REUSEPORT` sockets, XDP_DROP 10.1 Mpps (2015 hardware); GSO to one destination only; `quinn-udp` usable standalone | [CONFIRMED](https://blog.cloudflare.com/how-to-receive-a-million-packets/, kernel offload docs, quinn-udp, 2026-11-28) |
| F11 | ChaCha20-Poly1305: 458 ns per 1,200 B on a dev box; 2.75 Mpps ≈ 1 core | [CONFIRMED] local measurement 2026-11-28 |
| F12 | PROXY protocol v2 has `DGRAM` for UDP | [CONFIRMED](https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt, 2026-11-28); upstream support [ASSUMED] |
| F14 | RFC 9000: ≤3× data to an unvalidated address (§8); acks cannot validate a path (§8.2); 8-byte unpredictable PATH_CHALLENGE (§8.2.1); revert to the last validated address on failure (§9.3.2); an off-path forwarder can become on-path (§9.3.3) | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9000.txt, 2026-11-29) |
| F16 | RFC 4787 REQ-5: NAT UDP mappings ≥2 min except destination ports 0-1023 | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc4787.txt, 2026-11-29); shorter deployed timers [ASSUMED] |
| F17 | TLS `server_name` selects a virtual server and is readable by a passthrough proxy (unless ECH [ASSUMED]) | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc6066.txt §3, 2026-11-29) |
| F18 | RFC 8737: TLS-ALPN-01 connects to a resolved address on TCP 443 with ALPN `acme-tls/1`. RFC 8657: CAA `accounturi` limits issuance to named CA accounts, `validationmethods` to listed methods | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc8737.txt §3, https://www.rfc-editor.org/rfc/rfc8657.txt §3-4, 2026-11-29) |

## Options

| Criterion | ENet + wrapper | GNS (C++) | **vn-net: netcode 1.03 + VNP** | QUIC + DATAGRAM | renetcode 1.02 |
|---|---|---|---|---|---|
| State before address validation | yes (F3) | none [ASSUMED] | none, plus bounded history | none (Retry) | none |
| Address migration | none | relay network [ASSUMED] | REBIND + path validation | built in (F14) | none |
| Key reuse across failover addresses | n/a | n/a | impossible | n/a | possible (F2) |
| Overhead beyond IP/UDP | ~37 B | ≥16 B + framing [UNKNOWN] | 18-25 B + 8 B VNP | ~25-40 B [ASSUMED] | netcode + renet |
| Rate control | RTT throttle | fixed (F5) | per-client budget | mandatory CC (F7) | none |
| Verdict | challenger B2 | challenger B3 | **chosen (B1)** | B4; control plane | M1 scaffold |

## Decision

### D1 Stack and first cut
- `core/vn-net` implements **netcode 1.03 exactly** (ViNetwork protocol id; `netcode.c` is the byte-exact oracle) plus
  two named extensions: **VN-E1** ≤3 history entries per token (§D2.3) and **VN-E2** REBIND with path validation
  (§D2.5). VNP rides in payload packets (§D5). ChaCha20-Poly1305 only. Behind `trait Transport`, so a challenger that
  wins §D11 replaces it without touching replication or scripting.
- `#![forbid(unsafe_code)]` except `vn-net::sys`; panic-free ingress with nesting limits (ADR-0001 I0); gateways contain
  panics per batch item and quarantine only the attributed session (contracts Q1-Q2).
- **M1:** handshake, AEAD, VNP over plain tokio sockets, in-process relay, one gateway (`renetcode` MAY scaffold on
  loopback/LAN with single-address tokens, deleted before M3). **M3:** batched I/O, REBIND, attack mode, links,
  off-site and web relays. Effort 4-6 engineer-months [ASSUMED], plus T4 review and fuzzing.

### D2 Edge topology (contracts §3.1, §5.15, T6-T11)
```
 ┌─────── site: gateways, cells, cell manager, store, auth, ca, mgmt — no inbound public port with off-site relays ───────┐
 client ─UDP────► game relay R1..Rm ◄══ link dialled OUT by each gateway (edge child) ══ gateway ─► cell workers        │
 client ─TCP 443► web relay W1..Wk  ◄══ link dialled OUT by front (front child) ═══════ front ─► auth, assets (bus)     │
 └──────────────── relays: public, any host; link = mTLS control session + authenticated UDP data / TCP streams ─────────┘
```

#### D2.1 Relays and pools
- A game relay holds a soft flow table `client addr → (gateway, conn tag)` (≈48 B, 30 s idle TTL), admission counters,
  the route-ticket key, `k_gw` and a relay certificate. No session keys, no authority (A2): losing it loses no session.
  It opens three listener slots per gateway group [INVENTED].
- Pools: `main`, `probation`, `reserve` (attack-time only, never in a token) and **`web`** (TCP 443 only). `web` is
  disjoint from the game pools: web relays carry no game UDP and game relays never appear in DNS (`vn doctor`, T11).

#### D2.2 Relay link, dialled outbound (M3; B11)
- **The site always dials** (gateways → game relays, `front` → web relays); on- and off-site relays run the same code
  (D3). Every gateway of a group dials every `main` and `probation` relay of it (50k: ≈100 sessions); reserves are
  dialled on activation.
- **Control session** (TCP, TLS 1.3, mutual auth): link keys (TLS exporter), admission budget, keep-alives, the group's
  gateway membership signed by the cell-manager key, the allow-map signed by `auth`, web passthrough streams. **Relays
  have no control-plane RPCs** and never contact the site; they never learn other relays' addresses.
- **Data:** authenticated UDP to the relay's link port; the return address moves only on an authenticated frame with a
  higher counter; keep-alive every 5 s [INVENTED] (F16); fallback to the TLS session if the site blocks UDP egress.
```
 link frame: | ver u8 | kind u8 | relay_id u16 | listener u8 | flags u8 | fam u8 | port u16 | addr 16 B | ctr u64 | inner | tag 16 B |
 33 B + 16 B tag, authenticate-only ChaCha20-Poly1305 under the pair key, replay window 1,024; kinds data up/down, keep-alive,
 rebind (inner = opened ticket fields + client REBIND); flag `validated` on promotion
```
- **MTU:** largest link datagram 1,274 B; a padded probe at setup sends smaller paths to the TLS fallback. Link-port
  admission: per-source handshake bucket; in attack mode only peers seen in the last 24 h [INVENTED].
- **Enrollment (B11):** `vn cluster enroll --roles relay --domain edge` gives a single-use token; the relay prints a
  bootstrap fingerprint; `vn cluster relays add <addr> <fingerprint> --pool <pool>` makes the site dial, pin it and pass
  the CSR to `ca`. Roles and pools never change.

#### D2.3 Gateway selection per token address (T7)
- Address j of a token is listener slot j of relay r_j of the account's subset. A request on slot j goes to the gateway
  of **rank j mod n** among the group's n live gateways by `HMAC-SHA-256(k_gw, nonce ‖ gateway_id)`: with n ≥ 3 the three
  addresses reach three gateways and retries of one address reach one; the key stops nonce grinding.
- **VN-E1:** ≤3 history entries per token, one per (relay, slot), each exactly a netcode pending entry; the first
  CONNECTED consumes all. A relay forwards to each gateway ≤1.5 × its admission rate ÷ relays [INVENTED].

#### D2.4 Relay subsets, probation, attributed replacement (T6)
- **Subset:** top three of the account's pool by `HMAC-SHA-256(k_sel[epoch], PlayerId ‖ relay_id)`; stable within an
  epoch (≤1 change per 30 days [INVENTED]); adding a relay moves only accounts that now rank it top three.
- **Probation:** accounts below the reputation threshold (ADR-0007, validated play, not session time) use only
  `probation` (≥2 relays), rotated per attack wave.
- **Honest cost (RES-10):** subsets bound one account, not a coalition: ≈6.6 aged accounts learn a pool of 8, ≈11.7 a
  pool of 12 (r3 review arithmetic). Hiding is a delay; reserves are sized for attribution. Issuance and RelaySet log
  `(PlayerId, relay ids, epoch, source)`; alert when `relays_learned_per_account` > 6 per day [INVENTED].
- **Under attack:** sessions on relay r REBIND to the two relays they hold. `auth` splits r's accounts into g = 4 groups
  by `HMAC(k_sel, PlayerId ‖ wave)`, gives each group one distinct reserve and sends RelaySet only to them; an attacked
  replacement splits its group again; a leaking group of ≤8 is demoted to probation and flagged. ⌈log_g(S/8)⌉ waves
  (6 for S = 10,000) and ≤ g × min(A, suspect groups) reserves per wave (≤40 for A = 10) [ASSUMED arithmetic; MOTAG
  primary source requested]; with fewer reserves, larger groups and a "partial attribution" log.

#### D2.5 REBIND with path validation (T9, VN-E2)
```
 REBIND        C→relay | 0x0F | 0x01 | route_ticket 74 B | rebind_id u64 | netcode keep-alive (next seq) | pad to 160 B |
 route_ticket  XChaCha20-Poly1305(route key){ world_id u64, gateway_id u32, session_id u64, conn_tag u64, gen u16, expiry u32 }
 CHALLENGE     G→C payload (server→client key): PATH {kind 0, rebind_id u64, value u64}  ≈46 B
 RESPONSE      C→G payload from the candidate address (client→server key): PATH {kind 1, rebind_id, value}
```
1. **Relay**, cheapest first: exactly 160 B; per-source bucket; **open the ticket**, check expiry, read the keep-alive's
   clear sequence. Per **(session_id, gen)**: forward each sequence once (replays from any source dropped); an attempt
   sketch (count-min, 5 s windows, ≈512 KB [INVENTED]) drops tickets above 4 per 5 s before forwarding; **≤1
   provisional flow** (TTL 3 s), a newer sequence replacing the older; a full table (≤64k) evicts the oldest
   unvalidated flow. On a provisional flow the relay forwards ≤3× the bytes received until the flow is `validated`.
2. **Gateway, before any AEAD work:** the session_id in the relay's authenticated rebind frame names a BOUND session with
   matching `conn_tag` and `gen`; the sequence is above the session's last REBIND sequence and in the replay window
   (F1); ≤6 attempts per session per 5 s [INVENTED]. Then ticket and keep-alive are decrypted (key possession).
3. **One candidate per session:** a higher sequence **supersedes** a pending candidate from any relay or address (its
   budget closes). The validated path stays active; challenges (64-bit CSPRNG, F14) go at 0, 250, 750 ms; bytes to a
   candidate ≤ 3 × bytes from it (≈138 B per 160 B REBIND); nothing else goes to a candidate.
4. The client answers only challenges for a `rebind_id` it issued in the last 3 s, from that address. **Promotion** on
   an AEAD-valid echo from that address: downstream moves, `gen` + 1, new route ticket on CONTROL, srtt and budget reset,
   link flag `validated`. Promotions draw from a per-session bucket of 3, refilled 3 per 5 s (T9); no echo in 2 s → the
   candidate is dropped and the validated path stays (F14).
5. **Liveness:** every server TIMESYNC carries a random `path_token u32`; without its echo for 2 s the path is
   `STALLED` (keep-alives only).
- **Properties.** A spoofer gets ≤138 B per 160 B sent and never a stream. One ticket sprayed from any number of
  sources makes ≤1 provisional flow and ≤1 forward per sequence; filling a table needs ≈64k concurrent sybil sessions.
  A sniffed REBIND replayed first costs the client one retry, not 5 s. **Residual:** an on-path attacker relaying the
  challenge can move the session onto its path (F14 §9.3.3); it could already drop the traffic.

#### D2.6 HTTPS through `front` and the web pool (T11; M3)
- A web relay accepts TCP 443, peeks the ClientHello `server_name` (F17; ≤16 KB, 2 s) to pick the backend, prefixes a
  PROXY v2 header and forwards the stream over its link. **TLS terminates only at `front`** (holds only HTTPS keys),
  which parses HTTP with size caps and forwards parsed requests to `auth` or `assets` over the bus.
- **PROXY v2 only on web-relay link streams**, never on a public listener (without web relays `front` serves 443 itself).
- **Certificates** by ACME DNS-01 or operator PKI only, with CAA `accounturi` and `validationmethods=dns-01` (F18);
  relays never listen on port 80 and refuse ALPN `acme-tls/1`, so a relay holding the name's traffic cannot pass
  HTTP-01 or TLS-ALPN-01; `vn doctor` checks CAA. Optional: the launcher pins `front`'s SPKI set (current + next) from
  an operator-signed world descriptor (ADR-0007).
- **Limits:** ≤8 connections per source IP, 30 s idle, per-relay stream cap [INVENTED]; `auth` applies per-IP `/join`
  caps to the PROXY v2 address **and** per-carrying-relay caps; allow-map entries learned via a web relay are tagged
  with it and capped (≤1,024 prefixes per relay per 60 s [INVENTED]).

#### D2.7 Cluster of one, scrubbing, egress
- **Default:** relay and gateway share the edge child (no link); tokens list the host address; `front` serves 443;
  same admission and REBIND code. Not DDoS-resilient (RES-11); `vn doctor` warns, also when DNS or tokens name a core
  host. **With off-site relays** (≥2 game, ≥1 web recommended) edge and `front` dial out; no inbound port.
- **Scrubbing (optional):** a game relay's UDP listener MAY parse PROXY v2 DGRAM (F12) from configured upstream
  prefixes only.
- **Egress residual (RES-9):** relays learn their link peer's address, and `http` (P7), ACME DNS-01 API calls and the
  engine watch leave from the site. Mitigations: a separate, changeable egress address for links; optional **relay
  egress** (`egress` dials a designated relay and opens CONNECT streams over the link, only to destinations it validated,
  contracts §5.12); `vn doctor --exposure` lists direct paths.

### D3 Join, tokens, keys, sessions, receipts (contracts §5.7, §5.20, P6)
```
 client                      front → auth (HTTPS)                                  relay → gateway (UDP)
 POST /join {proof(nonce, world, rk), build, rk} ──────► J2: identity → caps (T8) → capacity (J4) → owner hook (J3)
 ◄── {connect token 30 s, resume ticket, session_id} | DENIED{world_full, retry_after} | deferred — all at login
 ConnectionRequest (1,086 B) on address j ────────────────────────────► rank-j gateway: cheap checks → private part → VN-E1
 ◄──────────────────────────── ConnectionChallenge ;  ChallengeResponse ─────────────────────────► CONNECTED
 Hello{minor, features, build, adapter id+ver, schema hash} ──► SessionBind{session_id, token_hmac} → auth: record, floor,
                                                                first bind wins (T12) → BOUND
 ◄── Welcome{features, tick, budget, route_ticket(gen 0), profile} ── spawn placement by the layer placer (L8, L11)
```
- **Token:** client id = SessionId; expiry 30 s, timeout 10 s; addresses = the three subset relays; next address after
  2 s without a challenge [INVENTED]. User data: world_id, session_id, proto_minor, group; **no privileges,
  entitlement or account ids** (T4). Owner policy (bans, whitelists, priority, wait lists) acts only at `/join`.
- **Hello is checked against the `/join` record** (T4), so a token minted by a compromised gateway fails. **T12:** a
  later SessionBind for a bound session (late first attempt, stolen token) is refused **without** a security event and
  that gateway frees the slot. Placement is never chosen on the wire; gateway resume changes no Space.
- **History:** ≥ 2 × 3 × issuance cap × lifetime for a one-gateway group (900k entries ≈ 72 MB at 5,000/s); with n ≥ 3
  gateways each MAY hold 3/n; alert at 50%; ≥2,000 handshakes/s per gateway. **Issuance** ([INVENTED], ADR-0007):
  ≤2 unexpired tokens per (account, world); ≤6 `/join` per account and ≤30 per IP per minute; burst ≥5,000/s; 50%
  reserved for accounts with history; per-ASN fairness only in attack mode.
- **Resume** (T5; threat-model F-2 adopted): `/join` registers a per-session Ed25519 public key `rk`, covered by the
  identity proof, which binds a single-use `auth` nonce and the world audience (J1); the private half never leaves
  the client. Ticket `{ticket_id 128-bit, session_id, rk, expiry ≤24 h}` under the resume key. `/resume` fetches a fresh
  `auth` nonce, then sends `{ticket, rk', Sig_rk(ticket_id ‖ WorldId ‖ nonce ‖ rk')}`; `auth` checks the signature,
  single use and an ACTIVE or LINGER session, and binds `rk'`. No resume secret crosses `front` or a gateway, and
  `front` cannot swap a key, so a `front` compromise hijacks at most the joins and resumes passing through it, one
  connection each (TMR-6); the runbook rotates the resume-ticket key when `front` is suspect. Optional later: HPKE of
  `/join`/`/resume` bodies to `auth`. Gate: M2 (`front` ships), with a resume-proof negative test. **Gateway
  loss** always goes through `auth` (T7): 5,000 orphans re-admit in ≈1.3 s with two survivors, ≈0.25 s with eleven;
  detection (3 s) dominates the ≤5 s target.
- **Receipts (P6).** For an event type tagged `@vn attest audience=…` (≤2/s per client, §5.11), and for every
  `client->service` event (TD5 binding, audience = the target service, within its IDL rate), the session's bound
  gateway, after IDL validation (P1), signs with **its own** Ed25519 key `{world, gateway_id, session_id, PlayerId,
  event_type, audience, payload SHA-256, attest_seq u64, tick, exp (UTC)}` (≈170 B, exp ≤30 s) and attaches it to the
  ClientBatch item. `attest_seq` is a gateway counter per session, so clients cannot choose it. Verifiers use the key
  set `auth` signs under the pinned attestation root, check signer = bound gateway (T12), audience = self and the bound
  arguments against the carried event record (P6), and accept each (session, attest_seq) once. ≤10,000 signatures/s per
  5,000 clients ≈ 0.2-0.5 core [ASSUMED; Attack K measures]. A compromised gateway can sign only for its own sessions
  (RES-4).

| Key (per world, in the holder's `secrets/<child>/`) | Holders | Rotation |
|---|---|---|
| Connect-token key (no key id in netcode; no forward secrecy, F1) | `auth` + one gateway group | 24 h with overlap, destroyed |
| Per-connection packet keys | client + gateway | per attempt (F1) |
| Resume-ticket key; per-session resume keys `rk` | `auth`; client (`auth` keeps the public half) | 24 h and on `front` suspicion; each `/resume` |
| Route-ticket key (steers REBIND, opens no session) | `auth`, gateways, game relays | per `auth` boot, then 24 h |
| `k_epoch` → `k_gw` (relays, gateways) and `k_sel` (`auth` only) | `auth` | per relay epoch |
| Relay-link keys | one (relay, gateway or `front`) pair | per mTLS session |
| Receipt keys (Ed25519); public set signed by `auth` under the per-world attestation root | one gateway | daily |
| Wire entity-id permutation key | gateways | world lifetime |
| HTTPS keys (certificate and key only; the DNS-01 API credential never lives in `front`) | `front` | operator (DNS-01 or PKI) |
| Node certificates (≤24 h), child certificates per spawn, deny-listed on exit (B11) | every node | per certificate |

### D4 State machines
```
 Gateway address: NONE ─req ok→ HALF_OPEN ─response ok→ CONNECTED ─SessionBind ok→ BOUND
   CONNECTED ─bind refused (T12)→ CLOSED, no event ; ─bind invalid→ CLOSED + security event ; any ─10 s | kick | evict→ CLOSED
 Gateway paths: ACTIVE(p) ─REBIND passes §D2.5 step 2→ +CANDIDATE(p') ─higher seq→ CANDIDATE(p'') (supersede)
   CANDIDATE ─valid echo + token→ ACTIVE(p'), gen+1 ; ─2 s→ dropped ; ACTIVE ─no path_token echo 2 s→ STALLED ─echo→ ACTIVE
 Relay, per (session_id, gen): NONE ─ticket ok, new seq, sketch ok→ PROVISIONAL(src) ─newer seq→ PROVISIONAL(src')
   ─validated→ FLOW ; ─3 s | evicted→ NONE
 Client: DISCONNECTED → JOINING → SENDING_REQUEST(j, 2 s → j+1) → SENDING_RESPONSE → CONNECTED → NEGOTIATING → IN_SESSION
   ─1 s silence→ REBINDING(next relay, ≤600 ms each, new seq each) ─challenge→ VALIDATING ─promoted→ IN_SESSION
   REBINDING ─all relays failed (≈3 s)→ RESUMING → SENDING_REQUEST ; token or timeout errors → RESUMING if the ticket is
   valid, else DISCONNECTED ; DENIED{update_required | banned | world_full} → DISCONNECTED (world_full: login retry, J4)
```

### D5 Wire layout (inside netcode payload ciphertext; little-endian; bit-packed where noted)
```
 datagram: | prefix u8 | sequence 1-8 B | ChaCha20-Poly1305 ciphertext ≤1,200 B | tag 16 B |  ≤1,225 B → IPv6 1,273 B ≤ 1,280
 VNP header: | ack u16 | ack_bits u32 | ack_delay u8 (0.25 ms) | flags u8 (b0 time-sync, b1 budget, b2-7 = 0) | chunks…
 chunk: | type u8 | len varint (1-2 B) | body |   public VNR control: first byte 0x0F, only REBIND (netcode types ≥7 invalid)
```

| Chunk | Dir | Body | Notes |
|---|---|---|---|
| 0x01 RELIABLE | both | `ch u8 (b7 frag), msg_seq u16, [frag_id u16, idx u8, count u8], data` | per-channel order |
| 0x02 UNREL_SEQ | both | `ch u8, seq u16, data` | latest wins |
| 0x03 SNAPSHOT | S→C | `tick u32, n u8`, then `slot 9b, gen 3b, baseline_age 5b, mask 8b`, fields (ADR-0003 §D12) | never fragmented |
| 0x04 PROXY | S→C | `n u8`, then `slot 9b, gen 3b, x 16b, y 16b, z 12b, kind 4b, heading 7b` | far tier |
| 0x05 OWNER | C→S | `n u8`, then `slot 9b, gen 3b, ownership_epoch u16, owner_seq u16, record` | velocity checked vs server-derived (V8) |
| 0x06 INPUT | C→S | `aim 2×12b, camera fwd 2×10b, buttons u16` | camera ≤5 Hz |
| 0x07 TIMESYNC | both | `client_time u32 µs, server_tick u32, tick_phase u16`; S→C `path_token u32, flags u8` ⟨rev 4.3⟩; C→S `interp_delay u8 (2 ms), echo u32` | S→C ≥2/s; interp_delay 66-200 ms, ≤1 change per 5 s; ⟨rev 4.3, ADR-0012 §D6, M3⟩ `flags` b0 `resync`: the gateway rebased its timeline, the client flushes interpolation and its clock filter and drops pre-rebase delta baselines; set until echoed (`spec/net.md` VNP) |
| 0x08 BUDGET | both | S→C `down_Bps u16 (×16), up_hz u8`; C→S capacity hint (reported K) | K only clamped to the adapter class (L2) |
| 0x09 PATH | both | `kind u8, rebind_id u64, value u64` | candidates only |
| 0x80-0xFF | both | optional extensions | unknown optional skipped; unknown <0x80 → disconnect |

- **CONTROL** messages: `Hello`, `Welcome{…, profile}` (release clients warn on `dev` and grant it no consent-tier
  capability), `Spawn{slot, gen, wire_id u64 <2^53 (keyed permutation of EntityId), archetype, flags, state}`,
  `Despawn`, `OwnershipGrant/Revoke{…, ownership_epoch}`, `Correction`, `Teleport{teleport_epoch}`, `RouteTicket`,
  `RelaySet`, `Drain{retry_after}`, `Kick{reason}`. Gateways translate every IDL EntityId field to wire ids.
- **No SpaceId, AuthSpaceId, LayerGroupId, layer index, CellId or AccountId on the wire** (L10); a Space change is a
  despawn/spawn set.
- **CLAIMS:** `ShotFired{shot_id, weapon_slot, view_tick, interp_frac, origin_hint, dir}`, `HitClaim{shot_id, slot, gen,
  hit_local}`, `Interact{kind, slot, gen}` (target entity, reach per V5), `Promote{local_ref, archetype, state}`;
  validation in ADR-0003 §D8.

### D6 Channels and limits (fixed in v1; scripts map onto EVENTS and BULK)

| Id | Name | Semantics | Prio | Budget |
|---|---|---|---|---|
| 0 | CONTROL | reliable ordered | 1 | always served |
| 1 | STATE | reliable unordered, per-key version: replicated state records, rich entity state | 2 | ≤20% of frame |
| 2 | EVENTS | reliable ordered: script net events (P1-validated; receipts for `@vn attest`) | 3 | ≤15% |
| 3 | SNAPSHOT | 0x03/0x04, unreliable, delta vs acked baselines | 2 | ≥55% reserved |
| 4 | OWNER/INPUT | unreliable sequenced, C→S | 1 | ≤8 KB/s |
| 5 | BULK | reliable ordered, fragmented, ≤256 KB, S→C only | 5 | leftover |
| 6 | CHAT/UI | reliable ordered; transport only (chat systems are owner code) | 4 | ≤5% |
| 7 | CLAIMS | reliable unordered, C→S | 1 | inside the 16 KB/s cap |

Fill order: CONTROL → CLAIMS acks/TIMESYNC → STATE → SNAPSHOT → EVENTS → CHAT → BULK. **Inbound limits (§5.11):**
reliable ≤16 KB per message, ≤64 KB in flight; ≤2 reassemblies per channel charged on bytes received, 2 s timeout,
reorder window ≤64; a 64 MB gateway-wide reassembly cap that sheds the newest, then kicks the largest consumers.

### D7 Reliability, rate, pacing, timing
- Packet acks map to reliable ids; RTO = srtt + 4·rttvar (50 ms - 1 s), ×1.5 backoff to 2 s. `ack_delay` above the
  client's frame interval (from `up_hz`) is ignored and min_rtt is tracked over 30 s, so withheld or inflated acks
  cannot move the rewind centre (V8, ADR-0003 §D8).
- Per-client budget, not TCP CC: start at the cap; each 1 s, loss > 5% or srtt > 1.5·min_rtt + 20 ms → ×0.75 (floor
  8 KB/s); 5 s clean → ×1.10. Overload shows as fewer or lower-tier records, never queueing. Not TCP-friendly; bounded.
- Pacing offsets client i by hash(i) mod 50 ms. `up_hz` = 30 only while the **server-derived** speed exceeds 25 m/s for
  ≥1 s or in combat, else 20; the gateway drops owner updates above `up_hz` × 1.1 (V8).
- Tick 30 Hz; frames 20 Hz (15-30). Interpolation 100 ms until jitter is known, then min(200, 66 + 2 × jitter p95) ms,
  clamped by the server (V8). Extrapolation ≤250 ms, then hold. Keep-alive after 100 ms idle; "stalled" UI at 1 s;
  REBIND at 1 s silence; `/resume` after ≈3 s; timeout 10 s.

### D8 Versioning and client floor
`protocol_id = 0x564E4554_0001_0000` ("VNET", major 1), bound by the token AD (F1); v1 is a draft until the first
public release, every change logged in `spec/net.md`. Minor version and a u64 feature set are negotiated in
Hello/Welcome; a component schema-hash mismatch gets the schema over BULK or a deny. `auth` and the gateway refuse
builds below the TUF-signed floor (ADR-0001 §5) with `DENIED{update_required}`. Bus readers accept N and N−1 (B1).

### D9 Intra-cluster transport (contracts §3.3, §3.4)
- **Bus data plane:** one connection per ordered (publisher, subscriber) pair, one message per (cell, subscriber, tick),
  per-link FIFO: `| len u32 | type u16 | ver u8 | flags u8 | tick u64 | cell u32 | lease_epoch u32 | to_cell u32 |
  to_lease_epoch u32 | traceparent 25 B | body |` inside TLS (57-byte header). ⟨rev 4.2, H6-6⟩ `to_*` is the
  **receiver's** (cell, lease_epoch) on every Cell-to-Cell frame and zero elsewhere; a node that does not hold exactly
  that lease drops the frame (counted, no security event), so a replacement never receives its predecessor's frames.
  A sender takes the lease epoch from its map for an Offer, from the Offer for its follow-ups, and from the frame it
  answers for a reply. Cross-host TCP + TLS 1.3 mTLS (rustls), `TCP_NODELAY`, 4 MB buffers; same host UDS with the
  same mTLS over supervisor-passed descriptors (ADR-0001 I5); a shared-memory ring only within one world after a
  verified handshake (B6, B10). Certificates come from the `ca` child (≤24 h; children per spawn) with (world, node,
  roles, domain); receivers check role and domain and drop deny-listed certificates (B11).
- A subscriber >3 ticks behind gets RESYNC: a keyframe carrying (entity, epoch, holder). TCP because the 50k cell →
  gateway stream is ≈6 Gbit/s of large batches; in-site loss is rare [ASSUMED]; head-of-line blocking costs ≤1 tick.
- **Receiver-side authorization** (B4, A3, TD5; both buses; violations dropped):

| Message | Sender | Receiver checks |
|---|---|---|
| ClientBatch (owner updates, claims, events, receipts) | gateway | session bound to it (T12); owner updates only for entities the session owns |
| Offer, Accept, Have, Refused, Defer, Query, Commit, Cancelled ⟨rev 4.2⟩ | cell-worker | sender lease current; frame addressed to the receiver's lease; **pair continuity**: the Offer carries k, the target (cell, lease_epoch), an `attempt` and the source's signature over its digest, plus the source's proof for k (valid, not dead); the target issues exactly k + 1; every answer names (e, k, attempt) and counts only for the receiver's own outstanding or recorded attempt; a Commit verifies as the source's signature over the Offer digest; Cancelled counts only against an arrival without Commit |
| DamageIntent, AreaDamageIntent, ClaimQuery, Ghost (seen entity) | cell-worker | lease current; sender = the (source) entity's current authority in the receiver's verified view; area receivers apply the source's visibility (V5) |
| AuthorityChanged{entity, epoch, holder, previous, link}, RESYNC keyframes | cell-worker | accept only if epoch = last_known + 1, `previous` = last known holder, dilated bounds + reachability pass **and** `link` verifies: ⟨rev 4.2⟩ a **committed link** (Offer header + the previous holder's Commit signature) for epoch last_known, signed under the lease the receiver knows, naming the sender's (cell, lease_epoch), not dead, and, if it carries a decision id, bound by the cm's decision record; else the gap rule |
| AuthorityRecord (fetch answer), AuthorityQuery | cell-manager only, signed | record answers this receiver's fetch; holder lease_epoch current; Cells answer AuthorityQuery only from `cm`, ⟨rev 4.2⟩ with the proof of the epoch they state |
| Spawn or Ghost of an unseen entity | cell-worker | id from a block granted to the sender's node within its issue window + 2 s (§2.5); position inside the sender's bounds |
| Resolve | cell-manager, signed | entity matches; winner = sender; winner lease_epoch = sender's current; epoch > last_known; decision id unseen |
| Leases, heartbeat acks, ⟨rev 4.3⟩ time-probe answers, partition map, layer table, PlaceDecision, fence, fenced-lease records, certificate deny-list | cell-manager | role certificate; monotonic version; ⟨rev 4.3⟩ a heartbeat or probe answer moves the receiver's clock only through the ADR-0012 §D3/§D6 filter, never by adopting its `tick` |
| SessionBind results, Evict, session records, receipt key set | auth | role certificate |
| Resource service and plugin calls | per method ACL | asserted context bound to assignment (TD5); receipts verified where required (P6) |
| Link frames, passthrough streams | relay | pair key; listener of the gateway's group, or a web relay of `front` |

- **+1 checks and gap rule (A3).** *Dilated bounds:* the sender's lease bounds, dilated by the entity's hysteresis H
  and, in approach strips, by the 300 m deferral allowance (ADR-0003 §D5-§D6). *Reachability:* ≤ v_max × elapsed ×
  1.1 + H from the last verified position; discontinuous moves (Space change, teleport, interior or Instance) need the
  cm decision instead. *Link* ⟨rev 4.2, H6-2, H6-3, H6-11, H6-12⟩: the previous holder's **Commit** — its Ed25519
  signature (child certificate key, from the signed membership) under the commit domain over the Offer digest
  (entity, k, source cell and lease_epoch, target cell and lease_epoch, decision id, attempt) — which the source
  signs only when it gives the entity up. The link must name the sender's own lease, come from a lease that is not
  below the source Cell's `continuity_epoch` (else it is dead) and, for a discontinuous move, carry a decision id
  whose record binds (entity, k, source lease, target cell). A bare Offer signature or a bare decision id is not a
  link. A gap is anything the +1 path does not accept: a larger epoch, an unseen entity, an unknown `previous`, a
  failed check, a dead link or >2 s without an update [INVENTED]. The receiver keeps its last verified record,
  treats the entity as unknown and sends `AuthorityFetch{e, anchor, claim}` — the claim being the (holder, epoch,
  link) that caused the gap — to the cell manager, which answers with a signed `AuthorityRecord` (ADR-0003 §D7);
  fetches are coalesced per entity and rate-limited per receiver, and a (cell, lease_epoch) newer than the receiver's
  map waits ≤1 s for the map delta. **Gaps and fetches never raise security events**, nor do stale answers or frames
  for another lease; only pair-rule violations, invalid links, claims a record refutes, failed Resolves, equivocation
  proofs and deny-listed certificates do. A single Byzantine holder cannot capture an entity it never held;
  colluding holders stay inside their dilated bounds (RES-18). Cost ⟨rev 4.2⟩: ≈1,040 transfers/s world-wide at 50k
  (handoffs and Space changes), each with two source signatures (Offer, Commit) and two target verifications; still
  one verification per subscriber per AuthorityChanged, because the Commit covers the header; +8 bytes per bus frame
  [computed; N2 measures].
- **Control plane** (gRPC over the same mTLS; B11): cell and fenced leases only to `cell-worker`, partitions only to
  `services`, `Resolve`, `AuthorityRecord` and `AuthorityQuery` only from `cell-manager`, signing only via `ca`;
  relays have none. One heartbeat per node per second renews all its leases (≈200 nodes at 50k, ADR-0003 §D3);
  renewals never hit the log. ConsensusLog: openraft from M1, one voter in a cluster of one, `add_learner` →
  `change_membership`, `transfer_leader`; storage ADR-0008.
- ⟨rev 4.3, ADR-0012 delta 11⟩ **Cluster time on the heartbeat.** `HeartbeatAck` v2 carries the reference's world
  times at receipt and answer and the committed **horizon** (built); `NodeHeartbeat` v2 adds the node's raw monotonic
  time, the receipt time of the previous ack and its `sync` state (M3); new `TimeProbe`/`TimeProbeAck` (M3) serve
  qualification bursts and renew nothing (≤16/s per node, ≤2,000/s at the reference [INVENTED]). Four timestamps give
  the offset with error ≤ δ/2; no process adopts a peer's tick, and nothing ticks at or beyond the horizon (ADR-0012
  §D5-§D6). Senders: every role but relays, which have no cluster clock. Layouts and rollout order (cm first):
  `spec/net.md` "Bus control plane".
- Bus and control-plane decoders are fuzzed like VNP. **Assets:** content-addressed, signed manifests over HTTPS via
  `front` or any static host. **Voice** (own ADR): voice-scoped tokens through relays, SFUs never public, V6.

### D10 Portable DoS posture (D3, contracts §5.15)
1. **Exposure:** with off-site relays only relays are public; otherwise the edge child's UDP ports and `front`'s 443.
   Gateways, cells, cell manager, `ca`, `auth`, `store`, `mgmt` (local socket) and SFUs never bind public addresses.
   No unauthenticated UDP query endpoint; no P2P.
2. **Admission, cheapest first:** first byte and size; requests exactly 1,086 B with right version, protocol id and an
   expiry in (now, now + max]; REBIND per §D2.5; flow lookup. Per-IP buckets in normal mode (4/s, burst 16
   [INVENTED]); ≤1 denied response per request.
3. **Attack mode** (thresholds or operator): forward only established flows, ticketed REBINDs of live sessions, sources
   in the signed allow-map (prefixes /24, /48 that completed `/join` or `/resume` in 60 s or hold live sessions; tagged
   and capped per carrying web relay) and requests within a global budget; per-prefix buckets scaled by live sessions.
4. **Deny lists (T10):** pre-validation failures only drain buckets, never create entries. Entries (60 s) come from
   post-validation failures, are **keyed by (IP, port) or account/session, never a bare IP**, block only new requests,
   never live flows or ticketed REBINDs of live sessions, so a CGNAT neighbour's kick blocks nobody's failover.
5. **Accelerators** (XDP/eBPF, `NOTRACK`, batched I/O, F9) are optional; correctness never depends on them.
6. **Capacity:** disposable relays on independent uplinks; enumeration bounded but not prevented (RES-10); per-gateway
   budgets stop concentrated AEAD work; a flood above one relay's link kills it and its clients rebind (Attack C);
   above all links together the operator buys upstream capacity from anyone; the egress address remains (RES-9).
7. **Reconnect storms:** client backoff 0-30 s with jitter; ≥5,000 issuances/s; ≥2,000 handshakes/s per gateway; 50k
   re-admitted ≤60 s (ADR-0003 §D13).

### D11 Benchmark plan and gate (with qa-engineer)
- **Harness** `tests/sim/netbench` driven by `vn-bot`; server-engineer prototypes; security-engineer reviews handshake,
  parsers, REBIND, links, `front` and receipts before attacks. **Hardware:** bare metal, ≥2 hosts with ≥16 cores and
  ≥10 GbE multi-queue NICs, plus a relay host on a separate uplink with netem 10-30 ms; VMs, containers, Windows and
  aarch64 reported, labelled, non-gating. **Candidates:** B1 vn-net; B2 `rusty_enet` + AEAD wrapper; B3 GNS; B4 quinn
  DATAGRAM (default and fixed-rate controller); B5 renetcode baseline.
- **Load:** 1k-15k clients per gateway; 23 pps up × 90 B; 22-30 pps down × ≤1,225 B; 2% reliable; 0/1/5% loss, 20 ms
  jitter; 50 handshakes/s churn; 2.75 Mpps relay forwarding.
- **Attacks** (distributed and cluster of one): **A** 1 Mpps spoofed requests; **B** 200 kpps garbage to established
  tuples; **C** 2× NIC flood on one relay, **C'** with fresh joins, **C''** with the first alternate relay at 30% loss;
  **D** history fill at the caps; **E** forged, expired, old-`gen` and replayed tickets; **E'** one ticket sprayed from
  spoofed sources during C; **F** spoofed self-REBIND reflection (1,000 sybils, forged acks and keep-alives); **G**
  1,000 sybil accounts enumerate for 1 h, then flood what they learned; **H** TLS flood on a link port; **I**
  SYN/ClientHello flood on a web relay; **J** hostile web relay (forged PROXY v2, HTTP-01/TLS-ALPN-01 attempts,
  allow-map laundering); **K** receipts at 2/s × 5,000 clients plus replays and expired ones.
- **Gate for B1** ([INVENTED]): ≥10,000 clients per 16-core gateway at ≤50% CPU; relay ≥1 Mpps per 8 cores; ≥2,000
  handshakes/s; ≤30 B per packet beyond IP/UDP; REBIND to validated p95 ≤1 s + RTT. A: established p99 <10% worse.
  C: other relays <10% worse; the attacked relay's players validated within 5 s; C': ≥95% of joins within 6 s without
  a new `/join`; C'': ≥95% within 5 s without `/resume`. D: legitimate joins unaffected. E: no hijack, <10% extra CPU.
  **E': ≥95% of the flooded relay's sessions validated within 5 s without `/resume`; ≤1 provisional entry per ticket.**
  **F: victim bytes ≤3× its received bytes, 0 snapshot or reliable bytes, no promotion, both modes.** G: a main account
  learns ≤3 relays per epoch + 1 per wave, probation accounts 0 main relays; 10 leakers among 10,000 sessions end in
  flagged groups of ≤8 within 6 waves. H, I: established sessions unaffected. J: no certificate, no PROXY v2 off a
  link stream, allow-map growth ≤ the cap. K: ≤0.5 core per 5,000 clients, 0 replays accepted. Off-site: a site port
  scan finds nothing listening.
- **Correctness:** byte-exact `netcode.c` vectors (VN-E1/E2 separate); differential handshake fuzzing incl. T12 double
  binds; continuous fuzzing (§5.14) of VNP, the handshake, REBIND at relay and gateway (stateful), link frames, signed
  snapshots, SNI peek, PROXY v2, `front`'s HTTP parser and bus frames; a **TLA+ path model** (data only to validated
  paths; candidate tx ≤3 × rx; one candidate under supersede; ≤1 provisional flow per (session, gen)); no finding above
  Medium. **Decision rule:** B1 passes → accept; within 20% CPU of the best → keep B1; fails while B2/B3 pass → amend.

## Consequences
- **Positive:** no gateway is ever public and, with off-site relays, no site port; absorption grows by adding relays on
  independent uplinks without provider APIs; relay loss costs a validated REBIND, which can neither reflect traffic nor
  be blocked by a replayed ticket; HTTPS is isolated and certificates cannot be obtained through a relay; owner services
  verify gateway receipts without a shared secret; one code path from a PC to a cluster.
- **Negative:** we own security-critical code and two netcode extensions; one extra hop (≈0.1-0.5 ms on site plus WAN
  delay off-site [ASSUMED]) and 49 B per link datagram (≈4% of downstream); attribution needs reserves and ≈7 aged
  accounts learn a pool (RES-10); the egress address stays discoverable (RES-9); rate control is not TCP-friendly;
  bus head-of-line blocking on rare loss; receipts cost gateway CPU.
- **Follow-ups:** `spec/net.md` (VNR, PATH, link, passthrough, receipt layouts and vectors); ADR-0007 (issuance,
  reputation, world descriptor and SPKI pin, management); threat model (token theft, history fill, REBIND, on-path
  residual, relay and gateway compromise, receipts); §D11 fuzz targets; voice ADR; optional XDP spec.
- **Revisit if:** the gate fails; netcode changes its wire version; QUIC gains a standard non-congestion-controlled
  unreliable mode; measured gateway or relay numbers are >2× off ADR-0003 §D12; a game platform restricts UDP (Q-003).

## Revision history
Rev 1 and the rev 2/rev 3 changelogs (round-1 and round-2 findings) are superseded; their outcomes are in the
"Earlier findings: status" tables of the r2 and r3 reviews and were removed here for length.

## Revision 4 — 2026-11-29
Against contracts rev 3 and D1-D11; ids from `reviews/2026-11-29-review-r3.md`. **D11 removed:** `persistence` (now the
framework `store`, never public), the `admin` role (now `mgmt`, local socket), "value services only to core" and value
partitions, economy wording. **Generalized:** service-call caller context → TD5 binding plus P6 gateway receipts; owner
policy only at `/join` (J3-J5); CHAT/UI is transport only. **Renamed:** state bags → replicated state records.
**Length:** 54,930 → 43,858 bytes (-20.2%), 521 → 442 lines.

The per-finding table (r3 ids) was removed in revision 4.1 for length; the r4 reviews' "Earlier findings: status"
tables record each outcome against this ADR.

## Revision 4.1 — 2026-11-29
Paragraph fixes from `reviews/2026-11-29-review-r4.md` (no new design round).

| Finding | Resolution |
|---|---|
| RED4-1 / SEC4-2 (major) unchecked +1, gap epoch inflation | §D9: +1 needs dilated bounds, reachability and a signed link; every gap is answered by a cm `AuthorityRecord`; Offers signed; `AuthorityQuery` only from `cm`; RES-18 |
| RED4-3 / SEC4-5 (major) F-2 | §D3 proof-of-possession resume (`rk` under the identity proof, signed nonce, rotating key), nonce- and audience-bound proofs, runbook rotation; TMR-6; M2 gate |
| SEC4-1 / RED4-15 receipts | §D3 per-gateway keys, signed audience, UTC `exp`, pinned attestation root, bound-gateway and bound-argument checks; `client->service` receipts (F-5) |
| SEC4-14 DNS-01 credential | §D3 key table: never in `front` (where it lives is still open, M3) |

## Revision 4.2 — 2026-12-01
Edits by chief-architect with the ruling on the TLA+ findings (ADR-0003 "Revision 4.2"); only §D9 changed.

| Finding | Resolution in §D9 |
|---|---|
| H6-6, H6-12 frames routed by CellId; a replacement replays its predecessor's link | bus header 49 → 57 bytes with the receiver's (cell, lease_epoch) on Cell-to-Cell frames; the Offer digest names the target lease |
| H6-1 answers do not name the attempt | receiver-table row 2: `attempt` in the digest and in every answer; new Defer, Commit, Cancelled in the row |
| H6-2, H6-3 bare Offer or bare decision id as link | link = committed link; decision id only on it, bound by the cm record |
| H6-4, H6-5 bare or stale `Holder` certified | `AuthorityQuery` answers carry proofs; `AuthorityFetch` carries the claim |
| H6-11 signatures of a fenced lease | dead-link rule in the link definition and the gap list |
| Version | changed bus types at schema version 2 without a version-1 reader (clean break before the first release); VNP `protocol_id` unchanged |

## Revision 4.3 — 2026-12-03
ADR-0012 (cluster time, Accepted) delta 11, applied by network-architect. No other section changed.

| Item | Change |
|---|---|
| §D5 TIMESYNC | S→C body gains `flags u8` (b0 `resync`, M3): a gateway that rebased its timeline (ADR-0012 §D6) tells its clients to flush interpolation and drop pre-rebase delta baselines; 14 → 15 B; VNP v1 draft change logged in `spec/net.md` |
| §D9 control plane | heartbeat v2 fields (`HeartbeatAck` built, `NodeHeartbeat` M3) and `TimeProbe`/`TimeProbeAck` (0x2017/0x2018, M3); receiver-table row: time-probe answers from the cell manager only, applied through the ADR-0012 filter |
