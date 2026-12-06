# ViNetwork threat model v0 (framework scope, D11)

- Status: **Proposed** (v0, revision 4.1). Owner: security-engineer. Date: 2026-11-29. Written against D1-D11 (with the
  orchestrator's reading of D11), `spec/contracts.md` rev 3 (binding; it wins on conflict, and §5 lists the changes
  requested) and ADR-0001 rev 4. Precondition of the round-4 T4 sign-off (contracts §5.19, RED-9).
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see
  `../adr/reviews/2026-11-29-review-r4.md`. Revision 4.1 applies them (changelog at the end).
- Revision 4.2 (2026-12-02, R2-security-review-w6): row and catalogue additions only — T-31a..h, T-43a, T-44a..b,
  T-46..T-53 and the MT pointer (§4), RES-19..20, TMR-9..11 and the residual-id note (§8), the §9 catalogue
  extension with its audit rule, FZ-28..FZ-35 (§10). No existing row was changed; changelog at the end.
- Revision 4.3 (2026-12-03, S2-security, wave 8): F-4 skew 5 s → 2 s and F-4/RES-3/RES-4 reworded to the code and
  contracts rev 4.5; T-46..T-53 and TMR-10 sharpened by the ADR-0011 rev 2 delta review; §9 catalogue extension
  rev 4.3 (`plugin.seal_failed`, `plugin.unsealed`, `voice.limit_changed`) and the script-reachable audit rule;
  FZ-33 differential oracle. Changelog at the end.
- Normative here: §6 action ladders, §9 event schema, §10 fuzz list, §11 process, §12 checklist. Everything else cites
  contracts (§n.m, P4, TD5, T9 …; a bare §n is this file) or ADR sections. Tags: `[CONFIRMED](URL, date)`,
  `[ASSUMED]`, `[UNKNOWN]`; our numbers are `[INVENTED]` data-file budgets. Game facts stay behind the adapter (D1).
- **Defensive scope.** Nothing here attacks Rockstar/Take-Two services or evades the official game's anti-cheat; cheat
  bots and attack tools run only against our own mock worlds; `vn-loader` (on hold) refuses to run beside the official
  online mode (§5.16). **D11:** owner value, databases, admin panels and gamemodes are not framework assets; the
  framework protects the primitives (P1-P9), plugin secrets and principal bindings (TD5). Owner duties: §7.

## 1. Assets

| Id | Asset | What it covers | Worst loss |
|---|---|---|---|
| A1 | Player PCs | client core in the game process, launcher, local caches, consent state | code execution on every PC that joins a hostile world |
| A2 | Framework keys | token, resume, route and `k_epoch` keys; receipt keys; root CA (offline), `ca` intermediate, node and child certificates; wire-id key; per-install MAC key; operator build and publisher keys (contracts §5.7) | session forgery, rogue nodes, signed backdoors |
| A3 | Sessions | connect tokens, resume tickets and secrets, per-connection keys, SessionBind | account or session takeover |
| A4 | Cluster availability | relays, gateways, `auth` issuance, Cells and the tick, `cm`, `store` | world offline, mass kick, rollback loops |
| A5 | World integrity | authority and epochs, entity and component state, links, locks, fenced leases, placement | duplicated or stolen entities, escaped locks, double fenced operations |
| A6 | Framework-held player data | AccountId → PlayerId map, session records, IPs, granted identity claims, security events, captures, KV contents | privacy breach (operator is controller, §5.8) |
| A7 | Resource, SDK and plugin supply chain | bundles, provenance records, `vn verify` attestations, `vn-tsc`/TSTL/lualib/TypeScript, plugin binaries and dependencies | backdoor in every world that installs it |
| A8 | Release and updater | TUF repository and keys, `client-floor.json`, `server-floor.json`, launcher | malicious client shipped to all players |
| A9 | Operator host | operator shell and terminal, other services, tenant neighbours | host compromise beyond the world |

## 2. Trust domains and parties

| Party | Members | Holds | Trusted to | Never trusted to |
|---|---|---|---|---|
| `core` | `cm`, `ca`, `auth`, `store`, `mgmt` | CA intermediate, token/resume/route keys, store, control plane | decide authority, leases, identity, durable state | parse internet input or run resource/plugin code (TD1) |
| `edge` | `relay`, `gateway`, `front`, `egress`, `assets`, `voice` | only its own keys | decode and validate client input, sign receipts | hold authority, read the store or other secrets |
| `script` | `sim-N`, `svc-N`, `dedicated-N`, `plugin-N` | plugin secrets (plugin hosts only) | run code within its assignment (TD5) | create sockets (TD3), assert outside its assignment, read secrets |
| Client | player PC | per-install keys, `device-key` | simulate owned entities within §6 rules | anything unvalidated |
| Relay host | off-site, possibly third-party [UNKNOWN] | relay memory, its link keys, `k_gw`, route-ticket key | forward ciphertext | see plaintext, obtain certificates (T11) |
| Tenant neighbour | other worlds on one host | its own world | nothing | share uid, caches, processes or loopback (B9, B10) |
| Operator / owner | world operator; owner code | offline root, `secrets/`, build key, `mgmt` | everything in its world | anything on player PCs beyond the client ceiling |
| Owner plugin | native code the owner installs | `secrets/plugins/<id>/` | provide declared services (P8) | reach undeclared hosts, other secrets or keys |
| Project release, `vn-list` | maintainers, release CI; the listing binary | TUF root/targets (2-of-3); no world keys | sign releases and floors; list and delist | act alone (threshold); touch anything inside a world |

## 3. Attacker classes

| Id | Class | Capability (assumed) | Goals |
|---|---|---|---|
| AC1 | Cheater | modified client, packet tools, bots; many accounts (free with `device-key`); CGNAT; on-path tricks on its own link | advantage, griefing, crash or rollback loops, DoS from inside |
| AC2 | Malicious operator vs its players | full control of its servers, resources, bundles, hooks and cards | code execution on player PCs, data harvesting, phishing |
| AC3 | Malicious or compromised resource author | any Luau/TS inside the sandbox; **a VM escape is assumed possible** (ADR-0001 I5) | backdoors, exfiltration, escalation, persistence |
| AC4 | Malicious native plugin | native code, or a memory bug fed hostile data, in a plugin-host child | other secrets, the store, keys |
| AC5 | Compromised relay, gateway, `front` or cell worker | code execution in one edge or script child, with its certificate | authority takeover, session theft, forged receipts |
| AC6 | Co-hosted tenant | another OS user or container on the host | secrets, metrics, ptrace, local sockets |
| AC7 | Volumetric DDoS booter | Gbps floods, spoofed sources [ASSUMED], botnets | world offline |
| AC8 | Supply-chain attacker | npm/crates/vcpkg packages, a maintainer or CI account, release keys | backdoor the framework, SDK, compiler or updater |

Exploitability (Ex in §4): **E1** any player or internet host; **E2** needs to publish a resource or plugin, run a
world or sit on a path; **E3** needs a node compromise, a supply-chain position or host co-location.

## 4. Entry points, data flows and the threat table

```
 [P] PLAYER PC (protected FROM servers: client ceiling §5.12, signed bundle list, TUF)
     launcher/updater ----------------------------------------> release repo (TUF; static HTTPS; offline root)
     vn-client-core + adapter + client Luau VM  <== server-supplied Luau source, snapshots, events, cards
 ====||====================||============================== B1 internet: all client input untrusted =====================
     || UDP netcode (AEAD) || HTTPS /join /resume, bundles
 [R] relays: main | probation | reserve | web (TCP 443 passthrough)      see client IPs and ciphertext only
 ====||====================||============================== B2 relay link: mTLS, dialled OUT from the site (M3) ========
 [E] EDGE  gateway (netcode, IDL validators, interest, receipts P6) | front (TLS ends here) | assets | egress
 ====||====================||=====================^======== B3 bus: mTLS + role/domain/assignment checks (B4, TD5) ======
 [S] SCRIPT sim-N (Cells, resource VMs) | svc-N | dedicated-N | plugin-N --(egress / net.direct)--> [X] owner systems
 ====||====================||============================== B4 script -> core: fenced checks, KV, checkpoints, rings ===
 [C] CORE  cm (leases, placer, Resolve, id blocks) | auth | store (KV, checkpoints, locks) | ca | mgmt (local socket)
 ===================================================== B5 OS: supervisor (no secrets), Landlock/uid, AppContainer ====
 [O] operator: vn CLI -> mgmt socket; secrets/; vn build/verify    [N] tenant neighbours (B9, B10)
 [X] owner DB, web panels and backends: reached via P7/P8; verify P6 receipts with the SDK reference verifier
```

| Role | Entry points (* = before authentication) | First line of defence | Fuzz |
|---|---|---|---|
| relay | *1,086 B requests, *160 B REBIND, flows; link frames; signed snapshots; web: *TCP 443 SNI peek | cheapest-first classification, per-IP buckets, attack mode | FZ-3, FZ-4, FZ-5 |
| gateway | *netcode handshake; VNP channels, CLAIMS, client events | token + history, §5.11 caps, IDL validators | FZ-1, FZ-2, FZ-8 |
| front, auth | *TLS, *HTTP framing, */join, */resume, *identity assertions; SessionBind; hook replies | size caps, T8, J2 order, T12 | FZ-16, FZ-17, FZ-18 |
| egress | destinations and redirects from script children, DNS answers | allow-list, address classes (§5.12) | FZ-20 |
| cell-worker, services | owner updates, claims, events; authority messages; checkpoints; bundles to compile | §6 rules, A3, ingestion caps | FZ-6..FZ-10, FZ-14 |
| plugin-host | IPC calls and results; owner backend replies (plugin's own parsers) | generated validators | FZ-11 |
| cm, ca, store | heartbeats, lease and fenced-check requests, authority fetches, placer inputs, crash rings, CSRs, checkpoint batches, KV, restore archives | B11 role table, P9 limits, C6 | FZ-6, FZ-12, FZ-13, FZ-14, FZ-24, FZ-27 |
| mgmt, supervisor, vn CLI | local socket (peer credentials); control pipes (fixed format); packages, lockfiles, manifests, provenance | no network listener before ADR-0007; signatures, digests | FZ-21, FZ-25, FZ-26 |
| client core, launcher | snapshots, schema over BULK, events, Luau source, signed list, cards; TUF metadata | §5.17 caps, ceiling, TUF | FZ-9, FZ-18, FZ-22, FZ-23 |

Threats, most exploitable first. "Mitigation" cites the binding clause; "Test" is the gate that proves it.

| Id | Ex | Attacker: scenario | Assets | Mitigation | Test / fuzz |
|---|---|---|---|---|---|
| T-01 | E1 | AC1: owner updates at 35/s, each +0.5 m past v_max (speedhack); teleport, fly, noclip into interiors | A5 | V8; ADR-0003 §D8 movement rules; §6 ladder (reject, never apply) | S15 cheat bots; FZ-1; `val.move_reject` |
| T-02 | E1 | AC1: hit claims with a chosen origin, zone or view tick; withheld acks inflate srtt (backtracking); wall shots | A5 | §D8 ShotFired per trigger pull, server ammo/weapon/origin ±1 m, server zone and damage; V8 rewind centre | ack-withholding bot; rewind property test |
| T-03 | E1 | AC1: picks up, enters or interacts from 400 m or through walls by naming any entity | A5 | V5 target EntityId, per-kind reach 3 m, line of sight | isolation suite; `val.reach_reject` |
| T-04 | E1 | AC1: learns other layers' players through voice, chat, `world.near`, ids or Space handles | A5, A6 | V1, V6, L10, wire-id permutation (§2.5) | cheat-bot isolation suite |
| T-05 | E1 | AC1: ESP reads every entity in its interest set | A5 | interest caps; no cross-Space data | TMR-1 |
| T-06 | E1 | AC1: layer hop to dodge pursuit or farm; disconnect, linger or Instance to escape a lock | A5 | L8, sticky spawn; L11 (record at disconnect, DRAINING rule) | scenario L11; kill a Cell during linger |
| T-07 | E1 | AC1 sybils report K = 8 to open layers and split a target's audience | A4 | L2 adapter-class K, clamp, exclusions, K_eff ≥ 64 | 25% sybils at K = 8 open no layer |
| T-08 | E1 | AC1: malformed input panics a gateway or Cell; fresh identities repeat it for rollback loops | A4, A5 | I0, I1, P1/§5.13 at gateway and executor; Q1-Q6; F-7 | FZ-1, FZ-8, FZ-10; M1 seeded panic; poison test |
| T-09 | E1 | AC1: packet, event and `@vn attest` floods | A4 | §5.11 caps, IDL rate/burst, kick + event | abuse bots in load runs |
| T-10 | E1 | AC1: banned player rejoins with a fresh `device-key`, or times out the owner's hook backend under `fail = open` | owner policy | J1-J5, T8; F-1 | hook-timeout test; §7 |
| T-11 | E1 | AC7: spoofed request floods, garbage to live tuples, relay-link saturation, TLS floods | A4 | §5.15, T6, off-site outbound relays, attack mode | ADR-0002 Attacks A, B, C, C′, H, I |
| T-12 | E1 | AC1/AC7: REBIND reflection at a victim; one ticket sprayed to fill provisional tables | A4 | T9 (3× bound, ≤1 provisional flow per (session, gen), bucket before AEAD, supersede) | Attacks E, E′, F; FZ-3; TLA+ path model |
| T-13 | E1 | AC1 behind CGNAT triggers a cap kick to deny neighbours' failover | A4 | T10 (IP, port)/account/session keys; ticketed REBIND exempt | deny-key tests |
| T-14 | E1 | AC1 aged sybils learn relay pools, then flood them | A4 | T6 subsets, probation rotation, attributed RelaySet | Attack G; RES-10 |
| T-15 | E1 | AC1 fills token history or starves issuance | A4 | T8, history sizing (ADR-0002) | Attack D |
| T-16 | E1 | AC1 uses one fenced lease from two layer copies for a double action | A5 | P4 component holder, one active Space, check at one linearization point | P4 split-holder and stale-copy conformance |
| T-17 | E1 | AC1 floods the security log to fill the disk or bury events | A4 | §9 aggregation and quotas, `log.dropped` | log-flood test |
| T-18 | E2 | AC2: hostile Luau source or stream data exploits the client compiler, VM or decoders | A1 | §5.17 caps, no bytecode or native assets, MAC'd cache, fuzzing, SLA, floor | FZ-9, FZ-18, FZ-22; TMR-4 |
| T-19 | E2 | AC2: scripts use file, network or save natives, raw invoke, record mic or screen, phish through UI | A1, A6 | client ceiling (§5.12) in the signed build; consent prompt rules; cards without HTML | ceiling conformance; consent UI tests |
| T-20 | E2 | AC2 tracks players across worlds, harvests claims and IPs | A6 | PlayerId unlinkable, `device-key` per (install, world), `identity.claims`/`identity.ip` grants, §5.8 | privacy tests; TMR-5 |
| T-21 | E2 | AC2 pushes its own adapter or client binary | A1 | adapters and client only from the project TUF repo (ADR-0001 §5) | TUF client tests |
| T-22 | E2 | AC3: fetch-and-eval backdoor, eval console, fetched text flowing into an eval resource | A5, A7 | §5.12 eval: first-party only, never with `http`, pure modules unless approved grants; `vn check` | eval-grant tests; RES-14 |
| T-23 | E2 | AC3: SSRF to store, cluster, link-local or mapped-v4 addresses; redirects; DNS rebinding; domain fronting | A2, A4 | P7, §5.12, `egress` (W8); F-6 | FZ-20; egress conformance |
| T-24 | E2 | AC3 escapes the VM, then reads secrets or the store, opens sockets, ptraces or opens a sibling child's memory or secrets (plugin DB credentials, a dedicated child), injects TIOCSTI, signals the supervisor | A2, A9 | TD3, TD4 fail-closed self-test and per-child separation, ADR-0001 I5 (Landlock or per-child uids, non-dumpable children, seccomp, spawn hygiene, per-instance Windows SIDs, DACLs, jobs) | I5 escape matrix with sibling probes, Linux and Windows (M2) |
| T-25 | E2 | AC3 escaped child asserts co-hosted principals and hosted players, uses their `plugin:` and KV grants, spends receipts on other arguments or at a second verifier | A5, owner data | TD5, P6 (`receipt-bind`, audience, bound gateway), P8, `isolation = "dedicated"`; F-4, F-5 adopted | RES-3 tests; FZ-15 |
| T-26 | E2 | AC3 starves CPU, memory, KV or the checkpoint path; base-Space broadcast | A4 | §5.10, P9 fair queue below checkpoints, §2.4 | P9 hostile-resource conformance; budget kills |
| T-27 | E2 | AC3 abuses links, pull links, locks, Instances or teleports to drag or trap players | A5 | P5 grants, per-target rate limits, `LockedError`, audited `.locked` | L4/L11 scenarios |
| T-28 | E2 | AC4: plugin memory bug or malicious plugin reaches other secrets, the store or keys | A2, owner data | plugin-host child (I5), enforced manifest, validators, memfd/handle load, `plugin:` grants | FZ-11; swapped-file and undeclared-call tests; RES-8, RES-13 |
| T-29 | E2 | AC1 on path relays the REBIND challenge to move a session onto its path | A4 | AEAD; availability only | TLA+ path model; TMR-3 |
| T-30 | E2 | operator error: `vn dev`, metrics or DAP exposed; secrets inline in config or env | A2, A4 | §3.2 loopback-only dev, no UPnP; §5.7, §5.18 | `vn doctor` tests |
| T-31 | E3 | AC5 Byzantine cell worker forges AuthorityChanged ("+1 with correct previous" anywhere in the world, or an inflated epoch on a gap), replays an old Resolve, spawns with foreign ids | A5 | A3: +1 only with bounds, reachability and a signed decision link; gaps only via a cm `AuthorityRecord`; Resolve tuple, time-scoped id blocks, A4; RES-18 | FZ-7; TLA+ (Byzantine holder, partial observers, loss); M1 chaos |
| T-31a | E3 | AC5 (H6-2) replays a **bare** signed Offer (one its target refused, or a refuser's copy of it) as the "+1 with correct previous" link, so third parties move authority to a Cell that never accepted | A5 | A3 rev 4.2: the link is the **committed link** (the source's Commit over the Offer header, signed once on Accept or Have); the target is ARRIVING, no holder of record, until it holds the Commit; `attempt` is in the signed digest and Refused is final (H6-1) | trace replays b1, b2; FZ-7 case "Offer signature in the Commit slot"; TLA+ *(added 2026-12-02, R2-security-review-w6, as are T-31b..h)* |
| T-31b | E3 | AC5 (H6-3) reuses a cm decision link issued for (entity, holder) to justify another transfer: a different k, source lease or target Cell | A5 | the decision record binds (entity, k, source lease, target Cell); the link is the committed Offer carrying its id. Rule in force, code lands with M2 decisions | H6-3 tests (open); FZ-7 |
| T-31c | E3 | AC5 (H6-4, H6-5) answers the cm's fetch walk with a bare `Holder{epoch}` (inflated, or stale but once proven) and gets it certified in an AuthorityRecord | A5 | walk answers carry the proof of their epoch; the fetch carries the claim, refuted only by a Commit or a Resolve; the walk starts at the newest Resolve's winner and follows the refuting link | `authority_a3.rs` and `cluster_seam.rs` walk-start tests; H6-4 proof tests (open); TLA+ |
| T-31d | E3 | AC5 (H6-9, H6-10) lies in a C4 sweep report: a self-signed Offer copy with a genuine Offer as lineage (s4), or a claim that is stale by the time the cm acts (x1), so the cm drops the honest holder | A5 | reports are verified like batches (every Offer signature, Commit and Resolve; only Cells the reporter holds); an uncommitted arrival is evidence only with one end fenced and the source's own evidence showing that Offer, else it is pending and the relay settles it; actions are compare-and-set on `was`; Activate only after every live loser acknowledged its Drop | `h6_9_selfsigned_copy_refused`, `h6_10_report_goes_stale`, `h6_9_cas_nack` (open, brief step 5); TLA+ x1 |
| T-31e | E3 | AC5 (H6-11) omits an entity from its report, lets the sweep restore the fenced source's copy, then hands its hidden copy on under signatures of the fenced lease (laundering): duplicate | A5 | fencing kills the lease's signatures: a link whose source lease is below the Cell's `continuity_epoch` is dead in `check_offer`, `on_authority_changed`, the walk and `validate_batch`; `CellFenced` raises it at every receiver at once; winners with a dead proof get a Resolve | `h6_11_omitted_report_cannot_launder` and its variant (open); TLA+ x1 |
| T-31f | E3 | AC5 (H6-6, H6-12) is the **replacement** holder of a crashed Cell: uses links addressed to the previous lease, or writes an empty batch before its sweep result to erase the Cell's entities | A5 | every Cell-to-Cell frame names the receiver's (cell, lease_epoch) and the Offer digest the target lease; a link serves only the lease it names (a later lease only in the same continuity, never across a fence); the store accepts no batch of a lease before its sweep result (`StoreRefusal::Recovering`) | `h6_12_replacement_cannot_overwrite_batch` (open); m18; TLA+ x2. Until the 57-byte header lands the body `to` is checked with the same drop rule (net.md N-A9) |
| T-31g | E3 | AC5 (H6-8, equivocation) offers one entity at epoch k to two targets, under two attempts or one attempt number used twice, so two honest Cells accept it | A5 | C5 restated: ARRIVING is no holder of record. The cm's equivocation index proves P1 (two Commits, different digests), P2 (a Commit and a higher attempt) or P3 (one (source lease, attempt), two digests): `repl.equivocation` (critical, audit), the signer's node deny-listed (B11), its Cells fenced and swept. Two bare Offers with different attempts are **not** a proof (an honest retry). Unprovable cases (at most one Commit) go to the relay: `repl.transfer_conflict` | trace b6 (i)-(iv), `h6_8_honest_retry_is_not_equivocation` (open: no emitter at 69956f9); RES-20 |
| T-31h | E3 | AC5, **two rejected designs** (rev 4.3). (1) An arrival promoted to ACTIVE without a Commit when its source is fenced. (2) Missing evidence counted for an arrival (ArrivalFallback). Attack on both: two bare Offers, then stop. The run for (2) (`sc1`, 19 states): Byzantine creator Z offers e@0 to B (attempt 2) and commits; B hands e on to C, Commit in flight; B's incoming entry for Z's Offer expires (12 s) and the Z link in C's lineage ages out (24 s); Z offers e@0 to A (attempt 1, A's view is stale), writes a batch without e and dies. In the sweep A reports its arrival; B and C are outside C4's report scope and say nothing about e. With the fallback A is activated under a Resolve, then C receives B's Commit: **A and C both ACTIVE, and nothing Z signed is a proof P1-P3** | A5 | ARRIVING until a Commit, a Cancelled or a sweep result; the absence of evidence never counts for an arrival (a fenced source that left nothing may have committed e elsewhere), so A gets Discard; a "passed on" report counts only with its Commit; settled before closed | TLA+ `sc1_arrival_fallback_scope` fails with the option on, `sc2_scope_ruled` passes; `p1_promote_equivocation` (8 states), `p2_promote_keeprin` (15); gate: no `EntityState::Active` without a Commit or a Resolve (`grep`); regression test of the sc1 shape (open, A3) |
| T-32 | E3 | AC5 compromised gateway forges inputs and receipts for its sessions, mints tokens, double-binds | A3, A5 | T4 (Hello vs `/join` record), T12, edge sandbox; F-4(e) | token-without-record test; key-revocation drill; RES-4 |
| T-33 | E3 | AC5 compromised relay logs IPs, drops, forges route tickets for every relay, gets `auth`'s certificate, spoofs PROXY v2 | A3, A4, A6 | T7 key split, T11, B11 (no control-plane RPCs); F-3 | Attack E′ with a key-holding relay; CAA check |
| T-34 | E3 | AC5 compromised `front` reads resume requests, assertions and tokens, swaps resume keys, spoofs client IPs to `auth` | A3 | §3.1 `front` holds only HTTPS keys; T5 proof-of-possession resume, J1 nonce-, audience- and key-bound proofs (F-2 adopted) | FZ-16; resume-proof test; TMR-6 |
| T-35 | E3 | AC5 reuses or exfiltrates a child certificate; rogue enrollment; CA key theft | A2 | B11 per-spawn certificates deny-listed at exit, single-use role-bound tokens, separate `ca`, offline root | certificate-reuse and enrollment negative tests |
| T-36 | E3 | AC6 reads another world's files, caches or loopback metrics; ptrace; DNS rebinding to local HTTP | A2, A6 | B9, B10, §5.18 (0600 UDS, bearer token, Host allow-list, no CORS), Yama ≥ 1 | `vn doctor --hosting`; rebinding test |
| T-37 | E3 | AC8: poisoned npm package, `vn-tsc` fork, lualib or TypeScript emits backdoored Luau | A7 | §5.17 deterministic build, four digests, unknown lualib refused, `vn verify` attestation (fail closed) | reproducibility; missing attestation refused |
| T-38 | E3 | AC8: compromised crate or C/C++ dependency; licence-tainted dependency | A7 | cargo-deny, cargo-vet, SBOM, D10 checks (ADR-0001 §11) | M0 CI gates |
| T-39 | E3 | AC8: release pipeline or key compromise ships a malicious launcher, client or server; rollback or freeze | A1, A8 | TUF (offline root, 2-of-3 targets, timestamp ≤24 h), second independent builder, SLSA, no signing in PR CI | rollback and freeze refusal; rebuild match; TMR-8 |
| T-40 | E3 | AC3/AC8: backdoored third-party package re-signed by the operator's build | A7 | publisher DSSE keys, provenance record (TD2), signed resources in production | provenance tests |
| T-41 | E3 | insider or operator error: an old snapshot restore re-issues ids or epochs | A5 | S6 advances high-water marks and epochs | tested restore (M3) |
| T-42 | E3 | network management takeover | A4, A5 | §5.18 local socket only until ADR-0007 | socket-permission tests; RES-15 |
| T-43 | E3 | fault or AC7: two writers after a `cm` restart, partition or clock drift | A5 | §5.4 node sessions, B8, A4 re-grant at lease_epoch + 1 | Jepsen-style chaos (M3); RES-12 |
| T-44 | E3 | AC5 Byzantine cell worker writes batches with foreign EntityIds, out-of-bounds positions, inflated epochs or foreign tombstones, to capture or delete entities at the next cold start or C4 recovery | A5 | C6: write-time bounds and link checks in `store`; cold start from the lease table, pair evidence, else Resolve; never highest epoch | M1 power cut with a poisoned batch; FZ-27; TLA+ |
| T-43a | E3 | AC5 or root on a worker host lies about time (ADR-0012 §D10, pending acceptance): heartbeat positions, `mono_us`, or ticks stamped up to 1 s ahead on its frames, batches and Offers; NTP spoofing of a gateway or `auth` host | A4, A5 | nobody adopts a sender's tick: the reference is never corrected by a child, the store follows only the cm's frames; store acceptance compares `(lease_epoch, tick)` epoch first, so an inflated tick cannot block the next holder; frames more than `MAX_FUTURE_SKEW` (1 s) ahead are refused (`repl.future_tick`); wall time never drives ticks or leases (a forward step expires tokens early, a backward step revives nothing: purge floor, receipt watermark). Clock faults widen liveness windows (dual activity ≤4 s, T-43), never acceptance of state | ADR-0012 tests S1-S6 and T1-T9; RES-18 bounds what it does to entities it holds *(added 2026-12-02, R2-security-review-w6)* |
| T-44a | E3 | AC5 Byzantine checkpoint writer after the rev 4.2/4.3 rules: a batch with a new record whose proof is dead (signed under a fenced lease), or a replacement's batch before its sweep result | A5 | C6 in two steps: the dead-proof record is left out, the rest committed and the skipped ids named in the write answer (no security event: an honest batch can carry one, trace h1); the store gate (T-31f); the cm keeps a decision open and the store the fenced batches until the entity is in a committed batch again (settled before closed, k1, k4); the cold start also reads the kept batches (zW0) | FZ-27 with the new Offer header (open: not built or replayed since the header change; R2 could not run it); TLA+ h1, k3, w6; m15, m16 *(added 2026-12-02, R2-security-review-w6, as is T-44b)* |
| T-44b | E3 | AC5 Byzantine sweep **winner** never checkpoints an entity it won, so the decision never settles | A4 | bounded cost, no capture: it pins one kept batch per fenced lease (≤8 MiB each; gauge and warning, brief §9.2 item 8) and loses only what it holds; re-decisions are capped (3) and silent Cells are fenced into the sweep (`repl.sweep_stalled`, a warning) | chaos brief §9.8; liveness is not model-checked (Q-039); RES-19 |
| T-45 | E3 | attacker with write access to off-site backups plants an archive (age needs only the public recipient), injecting secrets or shrinking S6 advancement | A2, A5 | decoders treat backups as untrusted; `--secrets` restores refused unless encrypted; **proposed:** signed manifests (ADR-0008 §D6, NEEDS) | FZ-24 forged-archive case (M2) |
| T-46..T-53 | E1-E3 | **Voice (ADR-0011 §D7, pending acceptance; added 2026-12-02, R2-security-review-w6).** T-46 cross-layer or forged-target eavesdropping; T-47 crafted frames against the listener's decoder (libopus in the game process); T-48 hot mic, loudness and floor hogging; T-49 hostile world vs microphone and recording; T-50 amplification; T-51 compromised voice role; T-52 traffic analysis at third-party relays; T-53 resources surveilling talk patterns or abusing moderation. *Rev 4.3 (ADR-0011 rev 2 delta review):* **T-47 is E1** — any player audible to the victim (proximity or a shared channel) chooses up to 159 payload bytes per frame that pass ingress; a hostile world or a compromised gateway or voice role (E2/E3) skips ingress entirely unless the client re-validates; a latched talk key or voice activation with automatic spurt roll-over is unattended transmission (T-48) | A1, A4, A6 | ADR-0011 §D4, §D7: push-only delivery with the SessionRoute binding and a listener-side re-check; ingress admits only 20 ms mono code-0 frames ≤160 B; core-drawn consent, a visible indicator, scripts never start transmission; no server decoder and no script API that carries audio; caps and spurt limits; listener-side normaliser, blocks and mutes. Rev 4.3 conditions: the **client core applies the same frame filter** (TOC config, s = 0, c = 0, len 1-160, n and n_src caps) to every S→C VOICE frame before any decoder; roll-over only while a hold key is physically held | VA1-VA14, VL1-VL2, VN1-VN4; FZ-31..FZ-33 (FZ-33 feeds S→C frames that bypass server ingress); TMR-9..TMR-11 |
| MT-1..MT-19 | E1-E3 | **Network management (ADR-0007 §D14, pending acceptance; pointer added 2026-12-02, R2-security-review-w6).** The MT table of the ADR is the threat table of the management API and keeps its ids; it refines T-42 | A2, A4, A5, A6 | ADR-0007 §D1-§D8: separate `front-mgmt` child, proof-of-possession sessions (rule N1), signed requests and responses, digest-bound step-up, store-apply audit chain with witnessed checkpoints | ADR-0007 §D16; FZ-26, FZ-28..FZ-30. Review notes: handoff/wave6 R2 (unambiguous `op_digest` encoding, response-key pinning, residual ids) |

## 5. New findings from this review (v0), most exploitable first

- **F-1 [MINOR] `fail = open` hooks bypass owner bans (E1).** A banned player who slows the owner's ban backend is
  admitted on every J3 timeout. **Fix:** `fail = open` admits only accounts the hook accepted in the last 7 days
  [INVENTED], never new or denied ones; `vn doctor` warns. Owner: runtime-architect (J3). Gate: M2.
- **F-2 [MAJOR] TLS ends in `front`, so `/resume` secrets outlive a `front` compromise (E3).** Since SEC-19, `/resume
  {ticket, s}`, identity assertions and connect tokens cross `front` in plaintext. An RCE in its TLS/HTTP stack captures
  `s` and the newest ticket of every session resuming meanwhile, and after cleanup can still `/resume` (take over) each
  of them until it ends or resumes again, ≤24 h.
  **Adopted (r4.1; contracts T5, J1; ADR-0002 §D3):** proof-of-possession resume (a per-session Ed25519 key registered
  at `/join` under the identity proof; `/resume` signs ticket_id ‖ world ‖ a single-use `auth` nonce ‖ the next key);
  nonce-, audience- and key-bound identity proofs; runbook rotation of the resume-ticket key. Optional later: HPKE
  (S-HPKE) of `/join`/`/resume` bodies to `auth`. Residual TMR-6. Owner: network-architect. Gate: M2.
- **F-3 [MINOR] One relay's route-ticket key forges tickets for every relay (E3).** A compromised (perhaps third-party)
  relay mints tickets for arbitrary (session, gen) that pass every other relay's per-ticket rate and evict honest
  candidates: Attack E′ without spoofing limits. **Fix:** `k_rt,r = HKDF(k_route, relay_id)`, each relay holding only
  its own; tickets carry one 16 B MAC per relay of the account's set (≤3); gateways verify with `k_route`; Attack E′
  re-run with a key-holding relay. Owner: network-architect (ADR-0002 §D2.5). Gate: M3.
- **F-4 [MINOR] Receipt verification is under-specified (E3).** (a) Single use is per verifier, so one receipt spends at
  two verifiers; (b) a restarted verifier loses its replay cache inside 30 s; (c) external verifiers lack the tick;
  (d) the key set's trust anchor is unnamed; (e) a group key lets one gateway sign for its whole group. **Adopted
  (r4.1, contracts P6):** signed `audience` from `@vn attest audience=…`, checked = self; receipts older than the
  verifier's start refused unless its cache persists; UTC `exp`, ≤2 s skew [INVENTED] (rev 4.3: was 5 s; contracts
  T13 and ADR-0012 fix 2 s, `vn_receipt::DEFAULT_SKEW_MS`); key set under a per-world attestation root that owners
  pin, re-fetched ≤60 s; per-gateway keys and a bound-gateway check. Owners: runtime-architect (ADR-0006),
  network-architect. Gate: M2 (receipt conformance).
  **As implemented (rev 4.3 wording, contracts P6 rev 4.4/4.5):** the start rule refuses a receipt whose earliest
  possible issue time (`exp` − 30 s) is before the verifier's start + 2 s (`P6.start`), so the skew widens the
  refusal, never the acceptance; (d) key sets carry `version` = signing instant, verifiers refuse older or >10 min
  old sets (`P6.keyset_stale`) and owner backends persist the highest version (W6secu-11); (e) the bound-gateway
  check runs only where the verifier receives `SessionRecord`s (plugin host, service runtime): an `https:` verifier
  checks only that the signing key belongs to the gateway the receipt names (RES-4).
- **F-5 [MINOR] TD5 has no binding for `client->service` events (E2).** ADR-0006 allows them, but a service child holds
  no authority Cell, so TD5 lets it assert a player only with a receipt, which only `@vn attest` events get. Builds will
  either break player-scoped service calls or trust the child (bound: every player). **Adopted (r4.1, contracts P6,
  TD5):** gateways attach a receipt to every `client->service` event (bounded by its IDL rate); nested calls forward it;
  a service child asserts a player only with one ≤30 s old, else the call is service-originated. Owners: chief-architect
  (TD5), runtime-architect. Gate: M2.
- **F-6 [MINOR] Descriptor passing makes the `http` allow-list an IP allow-list (E2).** With a connected descriptor the
  child picks SNI and `Host` and reaches any site sharing a CDN front end. **Fix:** `egress` terminates TLS, verifies the
  allow-listed name, enforces SNI = `Host` = that name and serves an HTTP stream over the bus; raw descriptors only for
  declared `host:port` plugin grants (this also makes egress-via-relay coherent). Owner: server-engineer. Gate: M2.
- **F-7 [MINOR] Probation fault budget undefined until ADR-0007 (E1 once a panic bug exists).** `device-key` identities
  are free, so one reproducible Cell panic rolls a crowded Cell back ≤5 s per fresh identity per RTO, limited only by
  T8. **Fix:** gateways drop, from every session for 30 min, inputs whose Q2 normalised digest caused an attributed
  fault; ADR-0007 adds a world-wide probation budget (3 attributed faults in 10 min → those event types refused for
  probation sessions for 30 min) [INVENTED]. Gate: before any public M3 world. Owner: server-engineer.
- **F-8 [MINOR] `net.direct` ports are unbounded below Landlock ABI 4** (ADR-0001 I5). **Fix:** with public listeners,
  refuse `net.direct` without ABI ≥ 4 (Windows: a per-AppContainer firewall rule [ASSUMED], RES-7). Owner:
  server-engineer. Gate: M3.

## 6. Server-side validation rules and cheater telemetry

Values in `validation.toml` [INVENTED]; mechanisms: V5, V8, §5.11, ADR-0003 §D8. Owners MAY tighten them; loosening
needs `validation.unsafe_overrides = true`, which `vn doctor` reports and `Welcome` announces.

| Family | Rule (source) | Action ladder | Event |
|---|---|---|---|
| Movement | Δt from the server receive tick; ≤35 updates/s per entity; 1 s path ≤ v_max × 1.10 + 1.0 m; single update ≤ v_max × Δt × 2 + 0.5 m; vertical, portal, vehicle-class and unoccupied-Δv rules (§D8) | reject + Correction; revoke ownership at 5/60 s; kick at 10/60 s | `val.move_reject`, `val.ownership_revoked` |
| Velocity, teleport | V8 EMA: mismatch > max(2 m/s, 25%) is a movement failure (200 ms grace after contact or teleport); teleports only by server API (teleport epoch), Space changes only at L5 moments under L11 | as movement | `val.move_reject{rule: V8.vel \| L11}` |
| Shots, hits | ShotFired for every pull; server weapon, ammo, origin ±1.0 m, zone and damage; rate ≤ 1.1 × weapon rate; HitClaim ≤100 ms after its ShotFired; V8 rewind window | reject claim; 10 rejects/60 s → kick | `val.shot_reject`, `val.hit_reject` |
| Damage | classes D1-D4; D4 reports only above the derived estimate; regeneration server-only | clamp | `val.damage_deficit` (review) |
| Interaction | V5 reach (3 m default) and line of sight | reject | `val.reach_reject` |
| Input rate | §5.11: 60 pps, 16 KB/s, `@vn attest` ≤2/s, IDL rate/burst; 10 s sustained excess | drop, then kick | `net.cap_exceeded` |
| Ambient promote | ADR-0003 §D8 promote rules (50 m, archetype speed, ≤2/s) | refuse | `val.promote_reject` |

**Cheater telemetry is review-only, never an auto-ban** (ADR-0003 §D8): per (PlayerId, 10 min) the Cell emits
`val.review` (headshot ratio, hit ratio by range, aim-snap speed p95, reaction time p50, accuracy vs RTT and jitter,
srtt − min_rtt divergence, damage deficit, movement-failure, correction and attest-reject rates). Bans are owner policy
(J5), read through the management API (§5.18).

## 7. Owner responsibilities (non-normative, F6): owners own these risks; the primitives that help

- **Database.** Reach it only through a plugin service (P8) or HTTP (P7). One database role per resource with only its
  tables, credentials in `secrets/plugins/<id>/`; the plugin picks the role from the TD5-bound caller principal, never
  from a name the resource passes. Parameterised statements only; no session or transaction control or administrative
  functions behind resource-callable methods. Prefer plugin services to `net.direct`; if a driver needs it, run that
  plugin `dedicated`, declare exact ports and firewall the database to the world's egress address (RES-8, F-8).
- **Which resources may call which plugin services** (replaces the D11-moot SEC-1 controls): grant
  `plugin:<plugin>/<service>#<method>` per resource and method, never wildcards; resources calling value-bearing
  methods run `isolation = "dedicated"` so co-hosted code cannot assert their principal (TD5, RES-3); plugin manifests
  SHOULD be able to mark methods "dedicated callers only", enforced by the plugin host (proposed, NEEDS).
- **Economy and value flows.** Require **attested** context (P6) for player-initiated value operations: bind every
  argument the player chose with `receipt-bind`, derive amounts from the verified event plus your own state (never from
  resource-supplied arguments) and act only for ctx's verified player; asserted context is forgeable world-wide after
  one VM escape (RES-3).
  Dedupe on CallId and `vn.durableKey` (P3); reject fenced epochs below the highest seen per key (P4, RES-5); cap
  per-player outflow rate and amount and reconcile in your backend. Components, records and KV are not a ledger: a
  Cell crash loses up to C = 5 s (RES-16).
- **Accounts, bans, priority** live in J3/J4 hooks: keep `fail = closed` for bans and whitelists (F-1), request only the
  claims you need (`identity.ip` only if required), and enable OIDC or a plugin provider if bans must stick, since
  `device-key` identities are free.
- **Admin panels** are owner software: until ADR-0007 they use only `vn admin` on the local socket (never proxy it to a
  network), then passkeys, RBAC and step-up; the panel's XSS, CSRF and sessions are the owner's.
- **Hosting:** pass `vn doctor --hosting --exposure`; one OS user or container per world (B10); Landlock or per-child
  uids (TD4); off-site relays and upstream scrubbing for public worlds (RES-11); `--secrets` backups only encrypted
  (S6).
- **Gameplay validation:** P1 checks shape and range, not authority; authorise against caller context; use V5 reach,
  V8 kinematics and world-scoped cooldowns. **Data protection:** owners are controllers of owner data (§5.8); keep
  secrets and personal data out of KV, which backups copy.

## 8. Residuals with bounds and gates

Bounds are [INVENTED] planning values unless sourced; RES, TMR and R8 ids are all in the contracts §9 register (r4.1).

| Id | Residual | Bound | Owner | Gate |
|---|---|---|---|---|
| RES-1, RES-2 | Hot-spot fill; blind strip and "moved by nobody" | Fairness and UX, not security: no data crosses Spaces (V1); budgets L10/L13 | network-architect, gameplay-designer | M3 prototype, M4 |
| RES-3 | Escaped script child asserts context; spends receipts | **Asserted:** a sim child asserts the players whose authority Cell it holds (≈ world players ÷ cell-worker children, ≈330 at 50k on 153 children, ADR-0003 §D12). A sim resource loads on every sim executor, so **plan for world-wide forgery of asserted context after one escape.** A service child asserts only players whose receipt it holds (F-5). **Attested:** a receipt it received is spent once per audience, ≤30 s, only with bound arguments equal to what the player sent (P6 `receipt-bind`); unbound arguments are the owner's declared choice; no secret, store or socket access. **Fenced:** admission is requested by the receiving host (P4), so a caller cannot skip it, but it can still assert a hosted member; per-resource fence quotas and owner-floor poisoning stay open (contracts §9 hand-offs, M2). *Rev 4.3 wording (contracts P6 rev 4.4/4.5, RA ruling wave 5):* **`service:` audiences** are spent inside the callee's script child, so they bound compromised *callers* only: an escaped child that hosts the callee (or, under the TD5 interim, any child) is the verifier itself; value flows that must survive one use `plugin:` or `https:` audiences or `isolation = "dedicated"`. **Evidence:** asserted context never sets an acting player at a plugin or service, only a receipt the host verified (W6secu-2). **TD5 interim:** until its gate an escaped child also asserts any resource and entity and uses any lease (W6secu-10) | security-engineer | M2 (forged principal refused at KV, plugin host and `cm`; substituted-argument, cross-audience, foreign-gateway and replayed receipts refused); TD5 gate before dedicated isolation, multi-host or M3 exit |
| RES-4 | Compromised gateway signs receipts | **At framework verifiers** (plugin host, service runtime: they receive `SessionRecord`s): its own sessions only (T12; per-gateway keys; bound-gateway check): ≈5,000 at ADR-0002's planning sizing, 10,000 at its benchmark target. **At `https:` verifiers** (owner backends): any PlayerId of the world — they cannot check the session binding, only that the key belongs to the gateway the receipt names (rev 4.3; `sdk/receipt` README step 6). **Until revocation** (contracts P6 rev 4.5): `auth` drops its keys at once on its deny-listing and re-signs, else after 45 s without an announce; verifiers re-fetch ≤60 s, so receipts it signed are accepted ≤60 s + 30 s after revocation; a verifier that cannot re-fetch refuses everything after 10 min; a restarted verifier that does not persist the key-set version may re-install a pre-revocation set ≤10 min old. It could already forge those sessions' inputs; it cannot create sessions (T4). **Proposed** (rev 4.3, NEEDS network-architect): `auth` signs a session binding (world, session, PlayerId, gateway, not-after) that the gateway carries in the envelope, so `https:` verifiers check it under the pinned root | security-engineer | M2 drill; M3 runbook; the `https:` binding before value flows rely on `https:` audiences at public M3 worlds |
| RES-5 | Fenced op admitted just before its actor leaves | ≤1 op per (lease key, epoch, slot) via P3, landing ≤20 s late | runtime-architect | M2 conformance |
| RES-6 | Hosts with no TD4 barrier | No public exposure (fail closed); adoption cost only | tooling-engineer | M2 |
| RES-7 | Windows token shape [ASSUMED] | The self-test (canaries, pipe connect, OpenProcess) refuses public listeners if wrong. The gap is anything it does not probe, such as inherited-handle leaks | server-engineer + security-engineer | M2 spike |
| RES-8 | `net.direct` plugin reaches any host on its ports | That plugin's own secrets and the data it handles; ports only with Landlock ABI ≥ 4 (F-8); dedicated child | server-engineer | M3 |
| RES-9 | Site egress address discoverable | One address; relay egress and `--exposure` | network-architect | M3 |
| RES-10 | Aged sybils enumerate relays | ≈6.6 accounts per 8-relay pool; 10 leakers flagged within 6 waves (Attack G) | network-architect | M3 |
| RES-11 | Cluster of one without off-site relay | Any flood above the host uplink takes the world offline; host IP public. Availability only; documented (human to confirm) | network-architect | M3 docs |
| RES-12 | openraft 0.10 maturity | No multi-voter production before the TLA+ model and Jepsen-style chaos pass with the exact pin | server-engineer | M3 |
| RES-13 | Plugin dependency preload by soname [ASSUMED] | On failure, static linking; worst case equals a malicious plugin (T-28) | server-engineer | M3 spike |
| RES-14 | Fetched text reaches an eval resource | Code runs with pure modules or approved grants (never `http`, `plugin:*` or eval) inside its child | runtime-architect | M2 |
| RES-15 | Network management unwritten | Zero network exposure: local socket with peer credentials only | server-engineer + security-engineer | before any public M3 world |
| RES-16 | Entity created < C before a crash is lost | ≤5 s transient state; owners keep value out of components | network-architect | M1 chaos |
| RES-17 | `rp_city`, dialect list, Q-015, Q-025 | Not security, except Q-025: no named SLA owner (§11) | gameplay-designer, human | M4; acceptance |
| RES-18 | Colluding Byzantine cell workers move entities between themselves | Only between colluders, inside their dilated bounds (H ≤125 m at 250 m/s, +300 m in approach strips) and reachability; a single compromised holder captures nothing it never held (A3) | network-architect | FZ-7 M1; TLA+ before M3 |
| R8-1, R8-2 | redb 5.0 maturity; drives that ignore fsync | Lost acknowledged framework writes (≤ C of simulation, KV) are detected by tags, never silent; 3 voters on distinct hosts survive a lying drive | server-engineer | M1 crash suite; M3 |
| R8-3..R8-5 | Backup cut skew; restore advancement; erasure vs backups | No entity lost while skew < C; ids and epochs advance ×2 + 24 h over enforced caps; erased data lives in backups until `backup.keep` expires, restore re-applies the log | server-engineer (+ security-engineer, R8-4) | M3; M2; M2 |
| R8-6 | Escaped script child uses hosted resources' KV and plugin grants | RES-3 class: the namespaces and grants of resources it hosts; `isolation = "dedicated"` | security-engineer | M2 |
| TMR-1 | Positional ESP inside the interest set | ≤K entities within the interest radius, walls included ([UNKNOWN] occlusion data); never other Spaces or Instances | network-architect | M4 isolation suite; occlusion culling if the adapter offers it |
| TMR-2 | D4 owner-reported damage | A client can under-report only non-derivable damage to itself; damage-deficit review | network-architect | M2 mock; adapter on hold |
| TMR-3 | On-path REBIND move | Availability only (AEAD); the attacker could already drop traffic | network-architect | M3 |
| TMR-4 | Hostile world vs player PC (Luau compiler, VM, client decoders) | Any world a player joins can attempt it. Exposure window = patch time (72 h critical) + floor rollout; no FS, network or native ceiling breach without a VM exploit | security-engineer + scripting-engineer | M2 fuzz; M5 floor |
| TMR-5 | Operator sees player IPs and granted claims | Everything the client sends that world; cross-world linking only via shared OIDC subjects | tooling-engineer (launcher privacy note) | M5 |
| TMR-6 | Compromised `front` | F-2 adopted (T5, J1): it can hijack each join or resume passing through it during the compromise, for that one connection; resume keys never transit it and cannot be swapped, so it resumes no session after cleanup | network-architect | M2 (`front` ships; resume-proof negative test) |
| TMR-7 | Probation fault loop | One Cell rollback ≤5 s per fresh identity per RTO until F-7 | server-engineer | before any public M3 world |
| TMR-8 | Release-key collusion | 2 of 3 target holders plus both builders must collude | tooling-engineer | M5 |
| RES-19 | Handoff rollback (contracts register, rev 4.3; row added 2026-12-02, R2-security-review-w6, as are the rows below) | A source that dies after the target accepted and before the target holds the Commit, a sweep winner or a whole handoff chain that dies before any batch holds the entity, or an arrival whose proof died with its source lease: rollback to the newest committed batch that holds the entity, ≤2C + sweep time; never a duplicate or a loss. A Byzantine winner that never checkpoints pins one kept batch per fenced lease, ≤8 MiB each (T-44b) | network-architect | M1 chaos |
| RES-20 | Equivocation by a Byzantine holder (contracts register) | With a proof P1-P3: fenced and swept. Without one: at most one announced holder, the others ARRIVING and discarded ≤1 s + relay; a hidden copy carries a dead proof no honest Cell admits (T-31e, T-31g) | network-architect + security-engineer | M1 tests; TLA+ before M3 |
| TMR-9..TMR-11 | Voice (ADR-0011, pending acceptance) | TMR-9: the world's servers relay voice in plaintext, so an operator can technically record it (stated in the consent prompt); TMR-10: libopus parses remote frames in the game process (exposure window = engine patch SLA); TMR-11: talk-start timing leaks to third-party relays. *TMR-10, rev 4.3 (ADR-0011 rev 2 delta review):* **who:** any player the victim can hear (E1), or the world's operator or a compromised gateway or voice role (E2/E3); **reach:** listeners in range (≤`max_range_m`) or on a shared channel (≤512, ≤10,000 with `voice.broadcast`); **what passes:** one code-0 mono 20 ms frame of ≤160 B per decode call, also from the server side because the client re-validates; **containment:** none in process for libopus (`catch_unwind` contains only the `pure-rust` backend's panics); **window:** engine patch SLA (72 h critical) + client floor rollout, until the `pure-rust` receive path passes its gate (not before 2027-06) or a sandboxed libopus ships | network-architect + security-engineer | M5; a sandboxed libopus spike (Q-0005 alt. 3) in slice V3 if the M5 public release precedes the `pure-rust` switch |
| Id note | ADR-0007 rev 1 names its residuals RES-19..RES-24 | Those ids collide with RES-19 and RES-20 above. Until chief-architect renumbers them in the ADR and the contracts register (proposed: RES-21..RES-26, in the ADR's order), cite them as "ADR-0007 RES-n" | chief-architect | before ADR-0007 is accepted |

## 9. Security event schema (normative)

**Mandatory logging vs opt-in telemetry.** Security events are always on in production; the operator picks sinks, and
retention follows the §5.8 defaults (raw 90 days, IPs truncated to /24 or /48 after 30 days), which the operator MAY
extend with a recorded justification that `vn doctor` reports. Product telemetry is a separate opt-in
stream (default off) of aggregate counters without PlayerIds, IPs or security events, sent only where the operator
chooses; the project receives nothing (D3). Record `vn:security/event` v1, JSON Lines and an IDL record:

| Field | Type | Rule |
|---|---|---|
| `v`, `id`, `ts`, `tick` | u8; UUIDv7; RFC 3339 UTC ms; u64 | readers accept v and v−1; wall clock and world tick |
| `world`, `node`, `child`, `role` | WorldId, NodeId, child kind, role | set by the host, never by scripts |
| `type`, `sev` | `<family>.<name>` from the catalogue; info, low, medium, high, critical | unknown types refused by the writer; per-type default severity, config cannot lower `high`+ |
| `action` | none, reject, correct, revoke, kick, quarantine, deny, freeze, alert, refuse_start | what the framework did |
| `rule` | clause or `validation.toml` key (`V8.vel`, `T9.rate`, `TD4.canary`) | required for val, net, sbx |
| `subject` | {player?, session?, resource?, plugin?, entity?, node?} | pseudonymous ids only; no AccountId |
| `src` | {addr?: (IP, port), relay?} | raw log only; never a metric label |
| `detail` | typed per type, ≤1 KB | client-supplied text escaped and ≤256 B |
| `count`, `window_ms`, `trace`, `chain` | u32, u32, W3C trace id, SHA-256 of the previous record | aggregation (below); `chain` on audit families (mgmt, supply, sbx.selftest, node) |

- **Writers:** each child appends to its own log file through an inherited descriptor (never the store, ADR-0008 §D3);
  only the hash-chained audit families (mgmt, supply, sbx.selftest, node) also go to the store's audit log. Script and
  edge events are evidence, not truth; core events (`cm`, `auth`, `store`) are authoritative. **Flood control:**
  aggregate per (type, subject) per 10 s, pre-auth events sampled per type; ≤200 events/s and ≤1 GB/day per child and
  a world-wide byte cap with size-based rotation that never eats the store's reserved free space [INVENTED]; overflow
  emits `log.dropped`; logging never blocks a tick or a handshake.
- **Access:** `vn admin events`, the management API (§5.18), optional OTLP or syslog to the operator's sink; owner
  resources only via an audited `security.read` grant (proposed, NEEDS). **Client:** a local player-owned log (consent,
  ceiling refusals, signature and floor failures), never uploaded; the player may attach it to a report.

| Family | Types (all mandatory) |
|---|---|
| `net` | handshake_reject, rebind_reject, rebind_supersede, path_promote_fail, cap_exceeded, decode_error, deny_added, attack_mode |
| `auth` | join_denied, token_replay, resume_fail, sessionbind_refused, floor_denied, issuance_cap, hook_error, hook_fail_open |
| `val` | move_reject, ownership_revoked, shot_reject, hit_reject, reach_reject, promote_reject, idl_reject, attest_invalid, attest_replay, damage_deficit, review |
| `repl`; `flt` | pair_violation, bounds_fail, resolve_fail, unseen_id_reject, stale_lease (gaps never emit, A3); quarantine, poison, safe_mode, ring_reject, vm_taint |
| `sbx` | selftest_pass, selftest_fail, syscall_denied, capability_denied, egress_refused, eval_run, plugin_undeclared_call |
| `supply` | signature_fail, attestation_missing, lualib_unknown, plugin_hash_mismatch, floor_update |
| `mgmt` (audit) | login, step_up, placement_power, mass_action, kick, grant_change, config_reload, backup, restore |
| `node`, `log` | enroll, cert_revoked, child_exit, membership_change; dropped |

**Catalogue extension, revision 4.2 (2026-12-02, R2-security-review-w6).** Types the code emits, or that a ruling
names, and the table above lacks. They are catalogue types from now on (all mandatory). Default severities are the
[INVENTED] ones of `core/vn-seclog/src/catalogue.rs`; those marked * are set here because the code has none.

| Family | Added types (default severity) | Emitter or rule |
|---|---|---|
| `auth` | quarantine (high) | Q2 quarantine of a session |
| `bus` (new) | assignment_denied, body_mismatch, cert_invalid, domain_denied, role_denied, session_denied (high); bad_response, kind_violation, version_regression (medium); misrouted (low) | receiver-side authorization of bus frames (B4, B11, TD5, T12) |
| `flt` | child_abort, quarantine_kick (high) | crash-ring attribution; kick of a quarantined session. `ring_refused` in code is a misspelling of `ring_reject`: the writer accepts both until the emitter is renamed |
| `lane` (new) | malformed (medium) | unreadable message on a supervisor-passed lane (interim transports) |
| `mgmt` (audit) | reload (medium) | a resource hot reload; `config_reload` stays the world-config reload |
| `node` (audit) | clock_drift (medium), denied_heartbeat (high), unknown_heartbeat (medium) | B8 drift; heartbeats from deny-listed or unknown nodes |
| `sup` (new) | child_not_reading, control_flood, control_malformed, control_violation (high) | the supervisor's control channel |
| `val` | kick (high); fence_refused (medium*, rule `P4.fence`) | ADR-0003 §D8 ladder; a fenced call refused at admission. Emitted by the plugin gate today; the services node and the KV and egress hosts MUST emit it too |
| `svc` (new) | idem_replay (medium*, rule `P3`); idem_full (high*) | a service call already claimed before a restart, refused (never run twice); the durable idempotency table refuses new calls |
| `log` | chain_broken (high*, audit) | a child's audit chain does not verify at (re)spawn; emitted by the supervisor, which moves the files aside |
| `repl` | equivocation (critical, audit); transfer_conflict (medium*); future_tick (low*; ADR-0012 §D10, pending) | a proof P1-P3 with both artefacts (T-31g); two accepting targets without a proof; a frame stamped more than 1 s ahead (T-43a) |
| `sbx` | plugin_malformed (medium*; proposed by this review) | a malformed result or frame from a plugin worker |
| `auth` | hook_unconfigured (info*, audit; proposed by this review) | at start and at every reload while no resource is approved for `connection.hook`: every identity is admitted without an owner hook |
| reserved until their ADRs are accepted | `voice`: frame_reject, rate_exceeded, spurt_limit, slot_reject, forward_reject, route_mismatch (high), mute_applied, report. `mgmt`: account_change, credential_change, credential_clone_suspected, recovery_used, session_revoke, approval, key_rotate, audit_checkpoint, audit_export, listing, reputation_override, privacy, kv_write, stop, step_up_fail | ADR-0011 §D7; ADR-0007 §D8 |

Rules that come with the extension (normative, same date and label):

- `rule` stays required for val, net and sbx only.
- **A security event is a catalogue `type` on the `vn::security` tracing target.** A free-text warning on any other
  target is not one and never reaches the log.
- **Audit families are never aggregated, sampled or rate-dropped** (the question H2 routed). They are written one
  record per event from a reserved budget, separate from the 200 events/s and 1 GB/day quotas [INVENTED: 50 records/s
  and 256 MB/day per child]; only an exhausted reserve drops one, and that `log.dropped` names the types. `high` and
  `critical` types of other families use the same reserve and aggregate only on (type, subject, rule, action). For
  every other type the aggregation key includes `rule`. Reason: the per-child file is the only copy until the store's
  audit log exists, and a first low-interest event must not hide a later one under the same (type, subject).
- The writer's "every emitted type is catalogued" test is a scan of the sources, not a hand-kept list.

**Catalogue extension, revision 4.3 (2026-12-03, S2-security).** Same rules as revision 4.2; severities [INVENTED],
in `core/vn-seclog/src/catalogue.rs`. All three are audit types (chained, one record per event, from the reserve).

| Family | Added types (default severity) | Emitter or rule |
|---|---|---|
| `plugin` (new) | seal_failed (high, audit); unsealed (info, audit) | ADR-0013 §D2: a worker's seal filter or one of its four probes failed, its plugins are marked failed (audit like `sbx.selftest_fail`, which it complements: subject = the plugin ids, `detail.failed` = the probe); §D3: an approved `exec_memory` worker started unsealed, one record per spawn (bounded by the `PluginSpawn` rate limit). No emitter yet |
| `voice` | limit_changed (info, audit) | ADR-0011 rev 2.1 (ratified ahead of the ADR): one record per `talk-limits.set-spurt-limit` call, with resource, subject, slot and value. The other `voice` types stay reserved until ADR-0011 is accepted. No emitter yet (slice V4/V5) |

Rules that come with revision 4.3 (normative):

- **An audit type a script can trigger must sit behind an API rate limit.** Audit records bypass aggregation and
  sampling and draw on the reserve, then on the ordinary budget, so a resource calling an audited function in a loop
  would crowd out its child's other security events. `set-spurt-limit` is therefore limited like the channel
  operations of ADR-0011 §D5 (≤100/s per resource, ≤10/s per target player [INVENTED]) and refuses over the rate
  with `limit`, so every accepted call is audited. Today `voice.limit_changed` is the only such type.
- Emitters of `plugin.seal_failed` set `rule = "ADR-0013.seal"` although the `plugin` family does not require one.

**Catalogue extension, revision 4.4 (2026-12-06, M3/audit).** ADR-0014 multi-host cluster operator commands and host-agent admission gates already emitted in code; all nine are mandatory hash-chained audit types (`ext_audit` in `core/vn-seclog/src/catalogue.rs`).

| Family | Added types (default severity) | Emitter or rule |
|---|---|---|
| `mgmt` | cluster_drain (high), cluster_enroll (high), cluster_relay_add (medium), cluster_revoke (high), cluster_voter_add (high), cluster_voter_remove (high) | `vn-mgmt` `server.rs` (ADR-0014 `cluster.*` operator UDS commands) |
| `node` | config_mismatch (medium), host_duplicate (high), issue_rate (medium) | `vn-cell-manager` `cluster.rs` (ADR-0014 §D3/§D8 host config digest & duplicate live HostId); `vn-ca` `service.rs` (ADR-0014 §D3 host child cert issuance rate/live-node cap) |

## 10. Fuzz targets (cargo-fuzz / libFuzzer)

cargo-fuzz drives libFuzzer via `libfuzzer-sys` (S-CF): PR smoke `-max_total_time=60` per target, continuous `-fork=N`
(S-LF), release gate ≥24 h per target and 7 days without a new crash (§5.14). Rust with debug assertions and overflow
checks (I0); C/C++ (Luau, plugins) with ASan/UBSan; stateful targets replay `arbitrary` op sequences against a model;
every crash joins the regression corpus.

| Id | Target | Crate | Oracle beyond "no panic, no UB" | Gate |
|---|---|---|---|---|
| FZ-1 | VNP payload decode, all channels | `vn-proto` | depth ≤64; decode∘encode round-trips | M1 |
| FZ-2 | netcode handshake (stateful) | `vn-net` | no session without a valid token; differential vs `netcode.c` | M1 |
| FZ-3 | REBIND and path validation (stateful, spoofed sources) | `vn-gateway`, `vn-relay` | tx ≤ 3 × rx on candidates; ≤1 provisional flow per (session, gen); no promotion without echo | M1; relay M3 |
| FZ-4 | relay admission and attack-mode allow-map | `vn-relay` | only classified sizes forwarded | M1 |
| FZ-5 | relay link frames, signed snapshots | `vn-relay` | unsigned or stale snapshots refused | M3 |
| FZ-6 | bus frames and control-plane messages, N and N−1 | `vn-bus` | role/domain checks precede handling | M1 |
| FZ-7 | authority sequences (Offer, AuthorityChanged, AuthorityRecord, Resolve, Spawn, Ghost) | `vn-repl` | model: no duplicate authority; a foreign holder never captures without a valid link or record; "+1 with correct previous" and epoch-jump cases | M1 |
| FZ-8 | generated validators per `client->*` event, boundary corpus | `vn-api` | every out-of-range input rejected | M2 |
| FZ-9 | Luau compile + run of hostile source, server and client | `vn-runtime-luau` | caps and interrupts hold; no escape from `sandbox(true)` | M2 |
| FZ-10 | Luau ↔ Rust marshalling | `vn-runtime-core` | depth, cycle and size limits are errors | M2 |
| FZ-11 | plugin entry points (`vn plugin fuzz`) | `vn-plugin-host` | validators reject; undeclared host calls refused | M3 |
| FZ-12 | placer inputs (links, locks, affinity, K reports) | `vn-cell-manager` | no queue; caps; L11 whole-component moves | M1, M4 |
| FZ-13 | crash-ring decoder | `vn-cell-manager` | only assigned sessions eligible (Q5) | M1 |
| FZ-14 | KV requests incl. CAS and fenced epochs | `vn-kv` | stale epochs refused atomically; limits | M2 |
| FZ-15 | receipt verifier (SDK reference) | `vn-gateway`, SDK | expiry, single use, audience, bound gateway, key-set signature, bound arguments | M2 |
| FZ-16 | TLS SNI peek, HTTP framing, `/join`, `/resume`, identity assertions | `vn-front`, `vn-auth` | size caps; nonce, audience and resume-key binding (F-2) | M2 |
| FZ-17 | PROXY v2 (internal listeners only) | `vn-front`, `vn-auth` | refused on public listeners | M3 |
| FZ-18 | connection-hook messages and cards; client card renderer | `vn-auth`, `vn-client-core` | schema-valid only; no markup execution | M2 |
| FZ-19 | client error reports (`vn:diag`) | `vn-services` | escaped logs; rate | M2 |
| FZ-20 | egress: URLs, DNS answers, address classes, redirects | `vn-egress` | private, mapped and NAT64 forms refused; SNI = Host (F-6) | M2 |
| FZ-21 | manifests, `resources.lock`, DSSE/RFC 8785, provenance, plugin manifests | `vn-runtime-core`, `vn-cli` | non-canonical or unsigned input refused | M2 |
| FZ-22 | client stream: snapshots, deltas, schema over BULK, signed resource list | `vn-client-core` | malicious-server corpus; no panic escapes `ffi_guard` | M1 |
| FZ-23 | TUF metadata and floors | `vn-updater` | rollback, freeze and mix-and-match refused | M5 |
| FZ-24 | backup and restore archives | `vn-store` | ids and epochs never go backwards (S6) | M3 |
| FZ-25 | supervisor control pipes | `vn-server` | fixed format only | M1 |
| FZ-26 | management socket commands; network API later | `vn-mgmt` | peer-credential checks precede parsing | M1; M5 |
| FZ-27 | checkpoint batch decode, write validation and cold-start merge | `vn-store`, `vn-storage` | model: no out-of-bounds, foreign or epoch-jumped record accepted; merge never by highest epoch (C6) | M1 |
| FZ-28 | WebAuthn clientDataJSON, authenticator data, SPKI, assertion and step-up verification, cursors (ADR-0007, pending; rows FZ-28..FZ-35 added 2026-12-02, R2-security-review-w6) | `vn-mgmt`, `core/vn-webauthn` | no assertion verifies for another origin, challenge or operation digest | M5 |
| FZ-29 | world descriptors, heartbeats, identity assertions, issuer key sets (ADR-0007, pending) | `vn-list`, `vn-auth` | unsigned or re-bound descriptors refused; address classes | M5 |
| FZ-30 | `mgmt-front` HTTP binding and SSE (ADR-0007, pending) | `vn-front` | size caps; nothing unsigned reaches `mgmt` as signed | M5 |
| FZ-31 | VOICE decode and ingress (ADR-0011 proposed it as FZ-28; renumbered, the id was taken) | `vn-proto`, `vn-voice` | only valid 20 ms mono code-0 frames pass; decode∘encode round-trips | M5 |
| FZ-32 | stateful voice role with a hostile peer (ADR-0011's FZ-29) | `vn-voice` | a frame reaches a listener only if the model's `hears` holds at both ends | M5 |
| FZ-33 | client voice receive path: VOICE, CONTROL, jitter buffer, libopus under ASan (ADR-0011's FZ-30). *Rev 4.3:* input = a sequence of S→C chunks and loss markers (so FEC and PLC run), raw bytes as a hostile server sends them (the client's own frame filter is under test), seeded from libopus's OSS-Fuzz corpus and RFC 8251 vectors split into frames; libopus in the shipped version and float/fixed build, under ASan + UBSan and a separate MSan run (CVE-2017-0381 was a disclosure) | `vn-client-core` | bounded buffers; no memory error; no panic escapes the containment; finite output within ±1.0 (float API). **Differential (rev 4.3, ADR-0011 rev 2):** the client filter and every `VoiceDecoder` backend see the same chunk sequence; *fail* on: a frame one backend accepts and the other rejects, a different sample count, non-finite or out-of-range samples from either, a rejected frame that changes the later output of the backend that rejected it (a reject leaves decoder state untouched: replay without it, compare bit for bit); *record, not fail:* sample distance beyond the `opus_compare` threshold on random payloads (decoders are not bit-exact), which gate point (2) of ADR-0011 §D3 judges on speech-derived frames only; no frame payload leaves the fuzz host (§5.8) | M5; the differential half with the `pure-rust` feature |
| FZ-34 | plugin host IPC from a hostile worker: `FromWorker` frames, descriptors where none are allowed, replies for unknown or foreign sequence numbers, host calls. Complements FZ-11, which fuzzes plugin entry points | `vn-plugin-host`, `vn-plugin` | the host never panics or blocks; undeclared host calls refused; no caller gets two completions | M3 |
| FZ-35 | service-call gate: `schema.json` and `api.json` parsers, wire arguments against the IDL, `receipt-bind` paths including `$key`, `$player` and both spellings of a name; differential Rust and Node receipt verifiers on generated envelopes and key sets (extends FZ-15) | `vn-services`, `vn-idl-ir`, `vn-runtime-core`, `sdk/receipt` | the value that was checked is the value the handler receives; both verifiers agree on every input | M2 |

## 11. Security process

- **Reporting:** GitHub private vulnerability reporting on the repository (S-GHPVR), plus a mailbox (address [UNKNOWN]
  until the human picks a domain); the project site serves `security.txt` with `Contact` and one `Expires` <1 year
  ahead (S-9116). **Timelines** [INVENTED]: acknowledge ≤3 working days, triage ≤7 days, fix critical ≤14 / high ≤30 /
  medium ≤90 days; disclose at the fix or at 90 days, extendable once by ≤30 days; registered operators get critical
  and high advisories ≤7 days early.
- **CVE:** a GitHub repository advisory requests the CVE (S-GHCVE); RustSec for published crates; OSV picks both up.
  Severity = CVSS base score plus blast radius (A1 > A2/A3 > A5 > A4).
- **Engine patch SLA** (ADR-0004 §i): critical ≤72 h, high ≤7 days, server and client, for Luau/mlua, the `vn-tsc`
  fork, lualib and TypeScript 6.0.2 (openraft watched too); owners **pending Q-025** (default: scripting-engineer ships
  bumps, security-engineer runs the daily watch, §5.19).
- **Client floor:** TUF-signed `client-floor.json` per channel, checked by `auth` at `/join` and the gateway at `Hello`
  (`DENIED{update_required}`); a client-reachable critical fix raises it within the SLA. **Server floor:** TUF-signed
  `server-floor.json`; `vn-list` delists worlds below it or in `dev` (M5); worlds keep running (no project service);
  the launcher SHOULD warn when a direct-connect world announces an older build (proposed: build in `Welcome`; NEEDS).
- **`SECURITY.md` (M1):** supported versions (latest minor per major; `dev` unsupported) · reporting and encryption key
  · scope: in = this repository, SDK, templates, launcher, updater, release infrastructure; out = owner gamemodes,
  databases, admin panels, third-party resources and plugins (we coordinate), Rockstar/Take-Two services and the
  official anti-cheat (never test them) · safe harbour (your own worlds; others' only with consent; no third-party DoS)
  · timelines, disclosure, CVE, credit · operator advisory list · hardening guide (`vn doctor`).
- **Runbooks (M3, §5.19):** DDoS; per-key compromise (incl. the F-2 resume rotation); node, child or resource compromise; restore; GDPR 72 h.

## 12. Sign-off checklist (round-4 T4 reviewer)

- [ ] D11: no binding document keeps a framework economy, ledger, items, escrow, SQL broker, `db.tx` or game DB except
      in prohibitions, renames or changelogs (grep contracts, ADR-0001/2/3/4/6/8).
- [ ] AC1-AC8 each have threat rows with a binding mitigation and a test (§4); every RES id has a bound, owner and gate
      (§8); TMR-1..8 are in the contracts register; F-1..F-8 are fixed or gated.
- [ ] TD4 self-test matrix = ADR-0001 I5 (foreign-secret, `data/` and management-socket canaries; sibling ptrace,
      `/proc/<pid>/mem` and OpenProcess probes; socket, connect, exec, unshare, setns, TIOCSTI; clone3 ENOSYS; Windows
      pipe; per-instance identities; "no barrier" refuses public).
- [ ] TD5/P6 with F-4, F-5: receipt fields, audience, expiry, single use, key-set anchor, bound gateway, `receipt-bind`
      and substituted-argument cases, SDK verifier vectors, RES-3 tests.
- [ ] Conformance: P4 split holder and stale copy; P9 hostile resource; S6 restore. A3/A4/C6: TLA+ (Byzantine holder
      incl. "+1 with correct previous", partial observers, loss, Byzantine checkpoint writer), the M1 ≥3-transfers test
      and the poisoned-batch power cut. Transport: T9 (E′, F), T10, T11, T12 in ADR-0002 rev 4.
- [ ] Q1-Q6 in ADR-0001 I2/I3, F-7 assigned to ADR-0007. Client: ceiling, no eval or bytecode, consent, §5.17 caps,
      FZ-9/FZ-22 by M2, floor at `/join` and `Hello`.
- [ ] §9 covers every emitter in contracts (§5.11, §5.13, §5.14, A3, T10, T12, TD4, §5.18); §10 covers every §4 entry point.
- [ ] §11: `SECURITY.md` and disclosure at M1, Q-025 pending, delisting at M5. D3: no provider-specific control;
      D9/D10: no FiveM names or GPL material; defensive scope holds; facts tagged, numbers sourced or `[INVENTED]`.

## Sources verified for this file (fetched 2026-11-29; S-UNS, S-YAMA, S-QUIC, S-CAA, S-ALPN, S-LUAUSB, S-GDPR are contracts §7's)

| Id | Fact | Source |
|---|---|---|
| S-9116 | `security.txt`: one or more `Contact`; exactly one `Expires`, RECOMMENDED less than a year ahead | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9116.txt, 2026-11-29) |
| S-GHPVR | Repository private vulnerability reporting; researchers can also report through the REST API | [CONFIRMED](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository, 2026-11-29) |
| S-GHCVE | A repository security advisory can request a CVE id from GitHub | [CONFIRMED](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/publishing-a-repository-security-advisory, 2026-11-29) |
| S-LF | libFuzzer `-max_total_time`, `-fork=N`, `-dict` | [CONFIRMED](https://llvm.org/docs/LibFuzzer.html, 2026-11-29) |
| S-CF | cargo-fuzz invokes libFuzzer (its only backend) via `libfuzzer-sys` | [CONFIRMED](https://rust-fuzz.github.io/book/cargo-fuzz.html, 2026-11-29) |
| S-HPKE | RFC 9180 HPKE with single-shot APIs | [CONFIRMED](https://www.rfc-editor.org/rfc/rfc9180.txt, 2026-11-29) |

## Revision 4 — 2026-11-29 (threat model v0, new)

**D11 removed from the threat scope:** the economy blast-radius analysis review r3 asked for (wallet drain through the
ledger, SEC-10 fix 5), threats to ledger, items, escrow and SQL broker, the hostile-SQL corpus and the economy fuzz
oracles. **Generalized:** value-path threats → T-16 (P4), T-25 (TD5/P6/P8) and §7; "acting player = payer" →
"attested context for value operations".

The per-finding table of r3 ids was removed in revision 4.1 for length; the r4 reviews' "Earlier findings: status"
tables record each outcome.

## Revision 4.1 — 2026-11-29 (paragraph fixes from `../adr/reviews/2026-11-29-review-r4.md`)

| Finding | Change here |
|---|---|
| RED4-1 / SEC4-2 A3 "+1" capture and epoch inflation | T-31, FZ-7 oracle (links, records, "+1 with correct previous", epoch jumps), RES-18 |
| RED4-2 / SEC4-1 receipts not bound to the call | T-25, §7 economy guidance, RES-3 attested bound, FZ-15; F-4 and F-5 adopted |
| RED4-3 / SEC4-5 F-2 not adopted | F-2 adopted (T5, J1, key bound by the identity proof); T-34, TMR-6, FZ-16 |
| SEC4-3 per-kind sandbox identities | T-24, §7 hosting, §12 self-test item (sibling probes, per-instance identities) |
| SEC4-4 cold-start "highest epoch wins" | T-44, FZ-27, store entry row (C6) |
| Minors in the same paragraphs | RES-3 fenced line (receiving-host admission, RED4-7); RES-3/RES-4 sizing (≈330 per sim child, ≈5,000 per gateway; RED4-16, SEC4-17 b/c); gates on F-1, F-3..F-6, F-8 (SEC4-17 d); R8-1..R8-6 bounded (RED4-5); §9 retention as operator-extendable defaults; security events in per-child files, audit families only in the store, world-wide cap (SEC4-6 parts 1-3); T-45 backup tampering (fix proposed, NEEDS) |

## Revision 4.2 — 2026-12-02 (R2-security-review-w6: additions only)

Review of `8d4af0a..69956f9` (waves 4b and 5). Nothing above was reworded; the findings W6secu-N and the proposed
rewording of F-4 (2 s skew as implemented), RES-3 (`service:` audiences) and RES-4 (`https:` audiences have no
bound-gateway check) are in the review report `../handoff/wave6/R2-security-review.md`, for a later revision.

| Request | Added here |
|---|---|
| authority-amendments §8 (H6-2, H6-3, H6-4, H6-9..H6-12, equivocation) | T-31a..T-31g; `repl.equivocation`, `repl.transfer_conflict`; RES-19, RES-20 rows |
| authority-amendments §9.9 and N2-tla3 (rejected designs, the sc1 run, the Byzantine winner) | T-31h, T-44a, T-44b |
| ADR-0012 §D10 (Byzantine time stamps; pending acceptance) | T-43a; `repl.future_tick` |
| ADR-0011 (voice; pending acceptance) | T-46..T-53, TMR-9..TMR-11, reserved `voice` types, FZ-31..FZ-33 (renumbered from the ADR's 28..30) |
| ADR-0007 (network management; pending acceptance) | MT pointer row, reserved `mgmt` types, FZ-28..FZ-30, the residual-id note |
| H2: the 24 emitted types missing from §9 | catalogue extension: `auth.quarantine`, `bus.*` (10), `flt.child_abort`, `flt.quarantine_kick`, `flt.ring_refused` (alias), `lane.malformed`, `mgmt.reload`, `node.clock_drift`, `node.denied_heartbeat`, `node.unknown_heartbeat`, `sup.*` (4), `val.kick` |
| I1, I2, brief §8 | `log.chain_broken`, `svc.idem_full`, `svc.idem_replay`, `val.fence_refused`, `repl.equivocation` |
| H2: may audit families be aggregated or rate-dropped | no: the audit rule under the catalogue extension |
| This review | `sbx.plugin_malformed`, `auth.hook_unconfigured` (proposed types); FZ-34, FZ-35 |

## Revision 4.3 — 2026-12-03 (S2-security, wave 8)

Rows changed for the first time since r4.1; each edit is marked "rev 4.3" in place.

| Request | Changed here |
|---|---|
| CA-rulings wave 8: F-4 skew 5 s → 2 s (ADR-0012 δ9) | F-4: 2 s, plus "as implemented" (start rule with skew, key-set freshness, bound-gateway check only at framework verifiers) |
| R2-security-review-w6: RES-3/RES-4/F-4 rewording | RES-3: `service:` audiences bound callers only, evidence rule, TD5 interim and its gate; RES-4: framework vs `https:` verifiers, revocation timings of contracts P6 rev 4.5, proposed `auth`-signed session binding (NEEDS) |
| ADR-0011 rev 2 delta review (CA-rulings NEEDS) | T-46..T-53: T-47 is E1, client-side frame filter, roll-over only while a hold key is held; TMR-10: who, reach, what passes, containment, window, sandboxed-libopus spike; FZ-33: input shape, MSan run, differential oracle |
| ADR-0013 §D2/§D3; ADR-0011 rev 2.1 | §9 catalogue extension rev 4.3: `plugin.seal_failed`, `plugin.unsealed`, `voice.limit_changed` (all audit); rule: script-reachable audit types sit behind an API rate limit |
