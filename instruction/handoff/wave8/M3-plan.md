# M3 implementation plan: the rest of milestone M3 (distributed)

- Author: network-architect (T3, documents only). Date: 2026-12-03. Status: **proposal to the orchestrator**. It binds
  nobody until it is dispatched. The design questions in §4 must be ruled (in an ADR or `spec/net.md`) before the code
  they block is written.
- Read for this plan: AGENTS.md; `decisions.md` (D2, D3, D11, D12); `spec/contracts.md` rev 4.4 (§3, §4.1, §5.4, §5.7,
  §5.15, §5.19, §6, §9); ADR-0001 rev 4.1 (§4 I5, §8, follow-ups); ADR-0002 rev 4.2 (§D2-§D11); ADR-0003 rev 4.3 (§D3,
  §D12-§D15); ADR-0008 rev 4.3 (§D1-§D6, §D10); ADR-0012 rev 1; `spec/threat-model.md` rev 4.2 (T-11..T-14, T-35,
  F-3, F-7, F-8, the RES register); `spec/net.md`; README status; `implementation-plan.md`; `dispatch-log.md`; the
  wave-7 and wave-8 hand-offs; and the code under `core/`, `server/`, `tools/`, `tests/`, `deploy/`, `docs/runbooks/`
  and `spec/tla/`.
- **Late input, read at the end** (uncommitted work of the chief-architect's wave-8 batch, 2026-12-03):
  - contracts **revision 4.5** accepts ADR-0012 (now rev 1.1, Accepted) and records ADR-0013, plugin-worker sealing
    (Accepted);
  - the §6 M3 row now also lists cross-host cluster time (ADR-0012 D5/D6) and sealed plugin workers;
  - the TLA+ default rules now include rev 4.4;
  - the exit adds "ADR-0012 T1-T9 pass" and "no Windows child-layout world before ADR-0012 F3".

  This plan follows rev 4.5.
- **Nothing was built or run** for this plan: no `wsl` and no cargo. "Read from code" means grep or reading of the
  working tree at `59569c0`, with wave-8 edits still in flight (A6-authority, C2-budgets, and the chief-architect's
  rulings batch).
- Tags: `[CONFIRMED](source)`, `[ASSUMED]`, `[UNKNOWN]`, `[INVENTED]` (a number or choice proposed here; it becomes a
  config default once ratified), `[computed]`. No game fact is used.

## 0. Plain answers

1. **What is left.** The distributed half of M3. Nothing that makes a *second host* exist is built yet:
   - the cross-host bus transport;
   - enrollment over the network;
   - signed membership and cross-host revocation;
   - the TD5 assignment that replaces the interim;
   - cross-host cluster time;
   - store and Raft replication.

   The off-site relays exist as tested crate-level, sans-I/O code, but they are on no deployed path: today the edge
   child terminates client UDP at the gateway itself. P8 plugins, `vn doctor`, the runbooks and the TLA+ authority
   model are mostly done, with the gaps listed in §2.
2. **How to parallelise.**
   - **Phase 0:** design work, about 15 rulings (docs only, by network-architect and chief-architect).
   - **Phase 0b:** one short scaffold task, so later packages never edit the same file.
   - **Phase 1:** six parallel work packages (WPs) with disjoint owned paths:
     - fabric;
     - replicated state;
     - edge;
     - principals and join path;
     - plugins and egress;
     - QA harness and scale.
   - **Phase 2:** a sequence after A6 lands: cross-host time, the wiring into the cell manager and cell workers, the
     edge child, ops tooling, security work, then the exit runs.
3. **What one dev machine can prove.**
   - It can prove the correctness of every protocol between emulated hosts: separate supervisors, loopback addresses,
     rootless namespaces, a fault proxy and injected clocks. That includes "0 duplicate / 0 lost in 10^6 transfers"
     and the protocol bounds of Attacks C, E′ and F.
   - It cannot gate capacity. 2,000 bots per box on WSL2 is a VM number, and contracts §5.15 says VM numbers are
     reported, not gated. It cannot produce 10k on a small cluster, NIC-level flood absorption, independent
     oscillators, or real host or disk loss. Those need bare metal, and that needs a human decision (§10).

## 1. The M3 contract (contracts §6 M3 row, plus the gates other documents put on M3)

| M3 item | Normative source | Exit evidence (§7) |
|---|---|---|
| Multi-host bus | contracts §3.2 "Distributed", B2-B6, B9, TD3; ADR-0002 §D9; ADR-0001 I5 | `m3_fabric_*` on ≥3 emulated hosts |
| Role-bound enrollment | B11; §5.7 key table (enrollment tokens, node certificates ≤24 h); ADR-0002 §D2.2; ADR-0001 §8 | enrollment negative tests; `vn cluster enroll` → `--join` |
| Child-certificate revocation | B11; ADR-0001 I5 *Supervisor* | denial ≤1 s on every host, live links closed |
| Store replication | S4-S6; ADR-0008 §D5, §D6, §D10 (M3 row) | host-loss test, re-seed, distributed backup and restore |
| Off-site relays, web pool, DNS-01/CAA checks | §5.15; T6, T7, T11; ADR-0002 §D2 | port scan of the site finds nothing; web-pool tests; doctor |
| T9 | T9; ADR-0002 §D2.5 | Attacks E′ and F in both modes |
| Plugin hosts and P8 | §4.2; P8; ADR-0001 §2 and follow-up 5; ADR-0008 §D8, §D10 | `m3_plugins*`; Postgres example in CI |
| Tenant separation, `vn doctor --hosting/--exposure` | B9, B10, TD4, §5.15 | two-world test; doctor suites |
| Runbooks, tested restore | §5.19; S6 | runbook set; restore drills (one host and distributed) |
| Raft-adapter chaos | S5; RES-12; ADR-0008 §D10 | linearizable KV histories, no acknowledged write lost, both Raft uses |
| TLA+, including liveness of the relay and of sweep results; rev 4.2, 4.3 and 4.4 rules on by default | C5; ADR-0003 §D7 and rev 4.4; Q-043 | model runs |
| Cross-host cluster time (ADR-0012 D5 horizon, D6 anchor and correction; rev 4.5) | ADR-0012 (Accepted rev 1.1); B8 rev 4.5 | ADR-0012 T1-T9 pass; no Windows child-layout world before F3 |
| Sealed plugin workers | ADR-0013 (Accepted); P8 rev 4.5 | ADR-0013 tests and the escape matrix |
| 2,000 bots per box; 10k on a small cluster | ADR-0003 §D15 N1, N3 | §7.2, §7.3 |
| 0 duplicate and 0 lost entities in 10^6 transfers under chaos | C5; ADR-0003 §D15 | §7.4 |
| Attacks C, E′, F in both modes | ADR-0002 §D11 | §7.5 |
| ADR-0007 accepted before any public world | §5.18; RES-15 | decision record (chief-architect plus the human) |

Gates that other documents put on M3:
- The TD5 interim ends at the M3 exit at the latest (TD5, rev 4.4).
- From M3, a Cell that makes the cell manager decide one entity more than 3 times in one sweep is fenced (A4, rev
  4.3).
- ADR-0012 D5-D7 and F6, F7, F9 are "required for M3".
- F-3, F-8, RES-8, RES-9, RES-10, RES-11 (docs), RES-12, RES-13, R8-2 and R8-3 are due at M3.
- A copy-seam prototype at vehicle speed is due at M3 (RES-2, ADR-0003 §D15; scope question DQ-8c).

## 2. What exists today (read from code; nothing re-run)

| Area | Built | Not built for M3 (evidence) |
|---|---|---|
| Plugins (P8) | Out-of-process workers that verify and load sealed images; IDL validators and `plugin:` grants checked on every call; crash containment; Rust SDK, Rust and C++23 templates, libFuzzer harnesses; a Luau script calls a plugin end to end. Linux only. | Plugins as J3 hooks or identity providers: `vn-server/src/hooks.rs:109` makes every call a hook failure. `isolation = "in-process"` and `net_direct` are refused (`plugins.rs:22`). Dedicated isolation (needs TD5). `snapshot(dir)` in backups (`backup.rs:19`). `vn plugin fuzz` is a stub (`vn-cli/src/main.rs:378`). RES-13 spike. W6secu-12 rest: the seal (F2 item 5, designed only). Windows. ADR-0008's Postgres example in CI. |
| Egress | `vn-egress` crate: SSRF policy, broker, credentials | No `egress` child in vn-server (`plan.rs:23`), so P7 `http` and plugin `connect()` are not live. This is M2 carry-over and blocks P8 and RES-9. |
| Doctor and deploy | `--hosting` (uid, groups, tenants, cgroup, ptrace, secrets) and `--exposure` (listeners, CAA read from zone exports, relays in DNS, game and web pools disjoint, egress); `vn deploy render/lint`; the `deploy/` tree validated offline; hosting guide with a many-worlds section | No checks for distributed nodes or the cluster listener. The `[[relay]]` entries in `deploy.toml` are a placeholder. No wall-skew check (ADR-0012 F10), no "not host-loss durable" warning, no distributed hosting section ("not packaged yet"). |
| Runbooks | incident response, key rotation, CA compromise, restore, rolling upgrade (`docs/runbooks/`) | DDoS, resource backdoor in depth, GDPR 72 h template (the runbook README lists them as not written); compromise and host loss in distributed mode |
| Backup and restore | Signed `vnbak/1`, all-or-nothing restore that advances ids and epochs, on one host | Distributed backup cut; plugin data; a restore drill with an off-site copy |
| TLA+ | `Authority.tla` at rev 4.3: 78 configurations, mutants, a Byzantine holder and reporter, partial observers, loss, whole-world crash | Liveness of the relay and of sweep results (N1-4/N1-5, Q-043); tombstones (Q-039, Q-045); cm restart that re-sweeps; `ClusterTime.tla` (ADR-0012); the REBIND path model (ADR-0002 §D11) |
| Bus | In-process and UDS with mTLS (ALPN `vn-bus/2`); the receive pipeline; deny list; `TransportKind::Stream` declared | TCP between hosts (`vn-bus/src/uds.rs:10` TODO); signed membership (`identity.rs:426` TODO). The control plane is bus RPC, not gRPC (a recorded deviation, never ratified). |
| CA | Token book (single-use, role-bound, ≤15 min); deny-list snapshot type; renewal messages 0x2201/0x2202 | Network enrollment and relay bootstrap fingerprints (`vn-ca/src/lib.rs:25`). Deny-list signed and distributed by the cell manager (`revocation.rs:11`). **Renewal is not called anywhere in `vn-server/src`**, so a node or child alive >24 h can open no new link (inferred from code, not run). |
| CLI and supervisor | Full I5 process tree on one host; CSRs relayed to `ca`; exits reported to the cell manager | `vn cluster enroll` and `voters` are stubs (`main.rs:346-355`); `vn-server run` has no `--roles` or `--join` (`cli.rs`); workers and the cell manager learn peer NodeIds only at start (`plan.rs`: the restart cascade) |
| Lanes | front↔auth, auth↔services (hooks) and services↔store (idempotency) over supervisor descriptor pairs | Bus types for them (net.md N-A9: "before any multi-host script role") |
| TD5 | The interim: every script node hosts everything (`child.rs:1133`, `plugins.rs:1373`, `roles/services.rs:245`) | A signed per-node assignment and lease-bound entity actors |
| Store | openraft with one voter per partition, redb, group commit, crash suite, fault-injecting backend | Raft network over the bus (`vn-storage/src/network.rs:5` TODO); voters on distinct hosts; NotLeader routing; re-seed; chaos |
| Cell manager | One-voter openraft; `add_learner` and `change_membership` plumbed through (`manager.rs:11`) | Raft network; `transfer_leader`; the voters CLI |
| Time | `ClusterEpoch` anchor; horizon in `HeartbeatAck` v2 (F1); one-way B8 offsets | ADR-0012 F3, F5, F6, F7, F9, F10; anchor v2 with the boot id |
| Relay | Sans-I/O core: classification, buckets, attempt sketch, route tickets, flow table with ≤1 provisional flow per (session, gen) and the 3× budget, gateway rank, signed membership and allow-map snapshots, T10 deny; link frames with exporter keys and a replay window; mTLS control session; link-port runtime | Not on the path: the edge child terminates UDP itself (`vn-server/src/edge/mod.rs:6`). Peer authorizer backed by `vn-ca` (`control.rs:18`). Web pool, TCP 443, PROXY v2. F-3 per-relay ticket keys. Link admission buckets, TLS fallback, batched I/O. |
| Gateway and vn-net | REBIND path validation: candidates, challenges, promotion buckets, `path_token` liveness | Client switching to the next relay (`vn-net/src/client.rs:12`); `RelaySet` (`vn-proto/src/control.rs:339`); Attack B garbage budget; multiple gateways in vn-server (there is one edge child) |
| auth and front | `k_sel` subsets, 1-3 token addresses, PoP `/resume`, issuance caps; HTTPS `/join` | Probation pools, attack-time replacement, allow-map signing (`vn-auth/src/join.rs:90`, `keys.rs:360`, `lib.rs:58`); session table and ticket key in the store (`resume.rs:26`); PROXY v2 and assets in front (`vn-front/src/lib.rs:50`); front on the bus |

## 3. Remaining capabilities

Each capability lists: what to build; the normative source; which design questions block it (§4); how to accept it;
how to run it on one machine (levels L0-L4, §5); and what it depends on. Message names are working names. Type ids and
layouts come from net.md "M3" (Phase 0).

### C1 Multi-host bus: transport, host agent, link establishment, runtime peers
- **Build.**
  - `core/vn-bus`:
    - `tcp.rs`: `TransportKind::Stream` over `tokio::net::TcpStream` through the existing `tls::establish`
      (TLS 1.3, mTLS, `vn-bus/2`), with `TCP_NODELAY`, 4 MiB socket buffers (ADR-0002 §D9) and TCP keepalive.
    - `preamble.rs`: the routing preamble of DQ-2. The decoder is total and fuzzed.
    - Reconnect with jittered backoff from 100 ms to 5 s. The existing ping (0x1F01) runs every 1 s and declares a
      link dead at 3 s [INVENTED].
  - `server/vn-server`, the host agent (`hostagent.rs`, `ChildKind::Host`, DQ-1):
    - holds `secrets/host/` and the cluster listener (`[node] bind`, `advertise`);
    - accepts only membership addresses and passes each accepted socket to the target child through the supervisor
      (`SCM_RIGHTS`, the existing pattern);
    - serves the supervisor the **same fixed-format control messages** the local `cm` and `ca` children serve today:
      NodeId allocation, CSR relay, exit report, deny-list fan-out and membership. "Distributed mode on one host"
      therefore stays one code path.
  - `links.rs`: the link matrix per role pair (which children link to which). The supervisor dials links for script
    children (TD3), only to addresses in the signed membership (C3).
  - Runtime peers: workers, the cell manager and the edge learn their peers from membership, not from start-time
    NodeIds. This removes the restart cascade. Phase 2, because it touches A6's files.
  - CLI and config:
    - `vn-server run --roles <ids> --join <addr> --join-file <bundle>`; the bundle is never put in argv or the
      environment;
    - a node config (`[node] bind`, `advertise`, `roles`; `host_id` as a test-only override, DQ-3).
- **Normative.** contracts §3.2, B2-B6, B9, B11, TD1, TD3, TD4; ADR-0001 I5 (supervisor, start gate, spawn hygiene);
  ADR-0002 §D9; ADR-0003 §D14 stage 1.
- **Blocked by.** DQ-1, DQ-2, DQ-3, DQ-15.
- **Accept.**
  - The vn-bus suites (`parity`, `tls`, `malformed`, `authz`) pass unchanged over `Stream` on loopback TCP.
  - Bad preambles are closed and counted, and no child sees them: a foreign world, an unknown target, an oversize
    preamble, or none within 2 s [INVENTED].
  - `m3_fabric_two_hosts` (L1). Host A runs core and edge; host B runs 2 sim children.
    - Entities cross between Cells on A and B with Offer→Commit p99 < 3 ticks (N2).
    - kill -9 of B's supervisor kills B's children (parent-death signal). A fences and sweeps B's Cells within
      6-8 s with 0 lost and 0 duplicates. B rejoins without operator action.
  - `m3_fabric_three_hosts`: sims on B and C link directly through C's agent listener, not through A.
  - Script children still pass the I5 self-test (`socket()` fails). The agent's own sandbox probes pass.
- **One machine.** L1, then L2 for partitions.
- **Depends on.** Phase 0, Phase 0b.

### C2 Role-bound enrollment over the network; certificate renewal
- **Build.**
  - `vn-ca` network enrollment on the cluster listener. ALPN `vn-enroll/1` [INVENTED]; the TLS is
    server-authenticated, and the joiner pins the root fingerprint from its bundle (DQ-4).
    - `EnrollRequest{token, csr, roles, domain, host_id}` → a node certificate ≤24 h.
    - The B11 role table is unchanged. Joins are rate-limited per source.
  - Wire `CertRenewRequest`/`Result` (0x2201/0x2202, already in the catalogue) for:
    - host agents;
    - `--no-supervisor` single-role nodes;
    - long-lived children.

    Renewal happens at 2/3 of the lifetime ±10% jitter [INVENTED]. Roles and domain never change, and a denied
    NodeId never renews.
  - `vn cluster enroll --roles --domain [--host-id] [--ttl ≤15m]` prints a join bundle (management socket → `ca`).
  - `vn cluster relays add <addr> <fingerprint> --pool main|probation|reserve|web` (ADR-0002 §D2.2: the relay prints
    a fingerprint, the site dials it, pins it and passes the CSR to `ca`).
  - `vn cluster nodes list|drain|revoke` (the `RevocationReason` values exist).
- **Normative.** B11; §5.7 key table; ADR-0002 §D2.2; ADR-0001 §8; threat model T-35.
- **Blocked by.** DQ-4.
- **Accept.**
  - A replayed token is refused and burnt; a role or domain mismatch burns the token; an expired token is refused.
  - A script-role token never yields `cell-manager`.
  - With a wrong root fingerprint the join is refused **before** the token is sent. A relay with a wrong
    fingerprint is refused.
  - **Renewal regression:** with the lifetime set to 120 s in a test config, a node and a child keep opening new
    links past that lifetime.
  - A revoked NodeId cannot renew.
- **Depends on.** C1.

### C3 Signed membership, deny-list distribution, revocation
- **Build.**
  - `vn-cell-manager/src/membership.rs` builds `Membership{version, nodes[…]}` (DQ-5), versioned in the
    ConsensusLog, signed by the cell manager, and published on every change and every 30 s [INVENTED].
    - Host agents relay it to their supervisors, which use it as the dial allow-list.
    - Relays get only their group's gateway membership over their links (the relay already verifies such
      snapshots).
  - `DenyList` snapshots signed by the cell manager, from child exit (B11), operator revoke, equivocation (A4) and
    decommission. A receiver **closes the live links** of a denied NodeId; today a denied peer is refused only at
    its next handshake.
- **Normative.** B6, B11, TD3; ADR-0002 §D2.2; contracts A4 (equivocation).
- **Blocked by.** DQ-5.
- **Accept.**
  - After a remote child is killed, every host denies its NodeId within ≤1 s [INVENTED] and closes its links; later
    frames are dropped and counted.
  - An old membership version or a bad signature is ignored and raises a security event.
  - A supervisor never dials a node that is not in the membership.
  - Versions stay monotonic across a cell manager restart.
- **Depends on.** C1, C2. The module is built in Phase 1; the cell manager wires it in Phase 2 (after A6).

### C4 TD5 replacement: signed per-node assignment and lease-bound actors
- **Build.**
  - The cell manager signs a versioned `Assignment{node, roles, resources per side, plugins, dedicated, config
    digest}` (DQ-5, DQ-6).
  - Receivers check every asserted principal against the sender's assignment: `vn-bus` authz and views, the store
    (KV), the plugin host, services, and the P4 lease authority.
  - An entity actor names its authority Cell's (cell, lease_epoch); the receiver checks that the sender holds that
    lease. The lease authority takes the actor's Space from that Cell.
  - Then remove the interim and its start refusals: no dedicated isolation, no subset hosting, no remote script
    role.
- **Normative.** contracts TD5 (rev 4.4 gate), B4, B12, P4, P6, P9; RES-3, R8-6.
- **Blocked by.** DQ-5, DQ-6.
- **Accept.**
  - A child asserting a resource it does not host is refused at KV, the plugin host, services and the cell manager,
    with `bus.assignment_denied`.
  - An actor naming a lease the sender does not hold is refused.
  - A `dedicated` principal cannot be asserted by a co-hosted child.
  - During an assignment switch on reload, versions N and N−1 are accepted for ≤30 s (§5.6).
  - A remote script node that hosts a subset of resources works.
  - A grep test shows the interim code is gone.
- **Depends on.** Phase 0b. The Cell side (actor binding) is in Phase 2, after A6.

### C5 Supervisor lanes become bus catalogue types
- **Build.** Replace three lanes with bus types (DQ-13):
  - `lane.rs` (front↔auth);
  - `hook_lane.rs` (auth↔the handler of J3/J4, a service or a plugin);
  - `idem_lane.rs` (services↔store, P3 owner-key claims).

  `front` becomes an edge node on the bus, linked to `auth` only. Authorization rules:
  - `front` sends only auth calls;
  - `auth` sends hook calls only to the configured handler's node;
  - services send idempotency calls only for resources they host (TD5).
- **Normative.** contracts §3.1 `front` row ("forwards parsed requests"), B1-B4, J3, P3; net.md N-A9.
- **Blocked by.** DQ-13.
- **Accept.**
  - `front_join`, the J3/J4 tests and `m2_primitives` pass over the bus in both layouts.
  - `front` works from another emulated host.
  - A `front` sending any other type is refused.
  - An idempotency claim from a non-hosting node is refused.
- **Depends on.** Phase 0b.

### C6 Cross-host cluster time (ADR-0012)
- **Build.**
  - F3: `host_sample` on Windows and macOS.
  - F5: drift computed on the raw `mono_us`.
  - F6: `NodeHeartbeat` v2 and `TimeProbe`, the D6 state machine, and the qualification gate on grants.
  - Anchor v2 carrying `host_boot_id`, with the test override of DQ-3.
  - F7: self-fence on `Instant`, and the cell manager's liveness rule.
  - F9: the receiver tick window in gateways, cell workers and the store.
  - F10: `node_wall_skew_ms` and its doctor check; the D12 metrics.
  - The TIMESYNC `resync` flag, with interpolation flushed in the client.
- **Normative.** ADR-0012, Accepted rev 1.1 (contracts rev 4.5: B8, A3 receiver clocks, C6, S6, §5.4, T13). Its
  ADR-0002 §D9 and net.md edits (`NodeHeartbeat` v2, `TimeProbe`, TIMESYNC `resync`) are routed to
  network-architect: P0-NA.
- **Blocked by.** DQ-3; the net.md layouts.
- **Accept.**
  - ADR-0012 tests S1-S6 (one host) and T1-T9 (across hosts).
  - On one machine: L0 with a clock model per host (±500 / ±1,500 ppm, offsets of ±1 h, 3:1 delay asymmetry);
    L2 time namespaces for offsets; SIGSTOP of the cell manager for T4.
- **Depends on.** Phase 0b (time types); A6 (heartbeat handlers in the cell manager's `bus.rs` and the worker's
  `bus_binding.rs`).

### C7 Store replication and Raft-adapter chaos
- **Build.**
  - `core/vn-storage`: a bus-backed `RaftNetworkV2` (AppendEntries, Vote, snapshot chunks of 4 MiB with SHA-256).
    The single-voter network stays for one voter.
  - `vn-store` replication:
    - `add_learner` → `change_membership` per partition;
    - 3 voters on 3 distinct hosts, placement decided by the cell manager and logged (ADR-0008 §D5);
    - a generic `StoreRedirect{partition, leader_hint}` answer, with client routing (DQ-7);
    - re-seed: move the old directory aside, add a learner, install a snapshot;
    - `transfer_leader`;
    - a leader-stamped `Expire`.
  - The C6 checks run at the leader. Apply re-checks fence floors and stamp order deterministically; this is already
    the design.
  - Distributed backup cut: a `BackupMark` per partition, skew from the ADR-0012 offsets, retried when >1 s.
    Restore from partitions of several hosts.
  - Doctor warns "not host-loss durable" when there are fewer than 3 store hosts.
- **Normative.** ADR-0008 §D1, §D2, §D5, §D6, §D10 (M3 row); contracts S4-S6; RES-12, R8-2, R8-3.
- **Blocked by.** DQ-3, DQ-7, DQ-8a.
- **Accept (ADR-0008 M3 gate).**
  - Jepsen-style chaos on **both** Raft uses (store partitions and the ConsensusLog): partitions, pauses, clock
    jumps, disk full, fsync errors, kill -9. KV histories must be linearizable (checker from WP-6) and no
    acknowledged write may be lost.
  - Kill one store host and wipe its data directory: nothing is lost, and re-seed works under writes.
  - A distributed backup restores onto a fresh emulated site: same census, ids and epochs advanced.
  - Checkpoint ack p99 ≤100 ms and KV ack p99 ≤60 ms with 3 voters (ADR-0008 §D2; reported for the host profile).
  - openraft stays pinned exactly at `=0.10.1`.
- **One machine.** 3 store children on 3 emulated hosts (DQ-3 override). The L1 proxy provides partitions; the
  existing fault-injecting backend provides fsync errors and torn pages; a small tmpfs per host provides disk full.
- **Depends on.** Phase 0b. C1 is needed for the cross-host part (one-host UDS is enough to develop). The ConsensusLog
  network (C8) comes after A6.

### C8 ConsensusLog across hosts (scope DQ-8a)
- **Build.** The same bus Raft network for the cell manager's group; `vn cluster voters add|remove` (`add_learner` →
  `change_membership`); `transfer_leader`.
- **Recommendation.** Chaos-test 3 cell-manager voters in M3, but ship M3 worlds with one voter. Leader-as-time-
  reference, re-grants after a leader change and placer handover stay in M4 (contracts §6 M4 "3-voter HA";
  ADR-0012 D1).
- **Accept.** C7's chaos on the ConsensusLog group; S10 with 1 voter (RTO ≈10-20 s, ADR-0003 §D13).

### C9 Off-site game relays in the path; gateway links; several gateways; T9 end to end; attack mode
- **Build.**
  - A deployable relay node: `vn-server run --roles relay --no-supervisor`, sandboxed by itself (ADR-0001 I5).
  - The gateway's link end. Each gateway dials every `main` and `probation` relay of its group and runs:
    - an mTLS control session, with the `vn-ca`-backed authorizer (role `gateway`/`front`, domain `edge`, NodeId
      equal to the claimed gateway);
    - a UDP data link with exporter keys;
    - keep-alive every 5 s, an MTU probe and the TLS fallback (ADR-0002 §D2.2).
  - The edge child feeds link datagrams into `vn_net::Server` with the client address from the link header.
  - Several gateways per group: address j goes to the gateway ranked j mod n by `HMAC(k_gw, nonce ‖ gateway_id)`;
    each gateway keeps a 3/n share of the token history (§D2.3).
  - Relay admission:
    - attack mode (allow-maps; per-prefix buckets scaled by live sessions);
    - link-port admission buckets.
  - In the `vn-net` client: after 2 s without a challenge, try the next token address; on 1 s of silence go to
    REBINDING towards the next relay (≤600 ms each; ADR-0002 §D4); handle `RelaySet`.
  - F-3 per-relay ticket keys and `k_rb` (DQ-9).
  - Optional: relay egress (RES-9) and batched I/O.
- **Normative.** ADR-0002 §D2.1-§D2.5, §D2.7, §D4, §D10, §D11; contracts T6, T7, T9, T10, §5.15; threat model
  T-11..T-14, F-3, FZ-3/4/5.
- **Blocked by.** DQ-2, DQ-4, DQ-5, DQ-9, DQ-11.
- **Accept.**
  - Relay kill: a validated REBIND within ≤2 s and **no** re-authentication (T7).
  - Gateway kill: `/resume` within ≤5 s at p95 (S9).
  - A port scan of the site netns from an "internet" netns finds nothing open (L2).
  - Attacks C, C′, C″, E, E′, F, H and D (§7.5; ADR-0002 §D11).
  - Every bound is also checked deterministically at the sans-I/O level in CI: `vn_relay::Relay` and
    `vn_net::Server` fed arbitrary `from` addresses.
- **Depends on.** C2 and C3 for production enrollment (Phase 1 can use test-issued certificates); C10.

### C10 Auth: relay pools, probation, attributed replacement, allow-maps, key distribution
- **Build.**
  - Pools from config and membership. Subsets by `HMAC(k_sel[epoch], …)` (exists).
  - Probation by reputation. Until ADR-0007 §D13, a stub counts validated play from session records; values per
    Q-030.
  - `RelaySet` waves: g = 4 groups by `HMAC(k_sel, PlayerId ‖ wave)`, reserves activated per wave, issuance logged as
    (PlayerId, relay ids, epoch, source), and an alert on `relays_learned_per_account`.
  - Allow-map snapshots signed by `auth`, tagged and capped per carrying relay.
  - `k_epoch` → `k_gw` delivered to gateways and relays; per-relay route-ticket keys (F-3).
  - Session table and ticket key moved into the store (needs C7).
- **Normative.** contracts T6, T8, T10, T11; ADR-0002 §D2.3, §D2.4, §D3; RES-10.
- **Blocked by.** DQ-9, DQ-11.
- **Accept.**
  - Attack G at simulation level (1,000 sybil accounts for 1 h): a main account learns ≤3 relays per epoch plus 1
    per wave; probation accounts learn 0 main relays; 10 leakers end in flagged groups of ≤8 within 6 waves.
  - Allow-map growth stays within its caps.
  - `RelaySet` goes only to the attacked relay's sessions.

### C11 Web pool, TCP 443 passthrough, PROXY v2, `front` behind relays, certificates
- **Build.**
  - The relay's web listener on TCP 443:
    - SNI peek ≤16 KB within 2 s; `acme-tls/1` refused; never port 80;
    - ≤8 connections per source IP and 30 s idle;
    - prefixes a PROXY v2 header and carries the stream over the link that `front` dialled.
  - `front`:
    - accepts PROXY v2 only on link streams (FZ-17), with caps and allow-map tags per carrying relay;
    - hot-reloads its certificate from `secrets/front/`;
    - serves `assets`.
  - Certificates per DQ-10.
- **Normative.** contracts T11; ADR-0002 §D2.6; threat model S-CAA, S-ALPN.
- **Blocked by.** DQ-9, DQ-10.
- **Accept.**
  - Attack I: a SYN/ClientHello flood on a web relay leaves established sessions unaffected.
  - Attack J: forged PROXY v2 off a link is refused; HTTP-01 and TLS-ALPN-01 attempts get no certificate;
    allow-map laundering stays ≤ the cap.
  - `/join` through 2 web relays reports the correct client IPs.
  - Without web relays, `front` serves 443 itself.
  - `vn doctor --exposure` checks the topology with the web pool.

### C12 Plugin hosts and P8 completion, plus the `egress` child
- **Build.**
  - The `egress` child goes live; P7 `http` runs in the server; plugin `host.connect()` gets brokered descriptors
    (ADR-0008 §D8a).
  - Plugin J3/J4 hooks and plugin identity providers, as auth↔plugin-host bus calls.
  - `net.direct` with Landlock TCP port rules, refused below Landlock ABI 4 when the world is public (F-8), in its
    own child, with a doctor warning (RES-8).
  - In-process isolation only for plugins with no secrets, egress or `net.direct`.
  - Dedicated isolation (needs C4).
  - Plugin `snapshot(dir)` included by `vn backup --plugin-data`.
  - `vn plugin fuzz`.
  - The RES-13 spike: dependency preload by soname, or static linking.
  - The W6secu-12 seal per **ADR-0013** (Accepted 2026-12-03): no new executable memory after the last load unless
    the manifest declares `exec_memory`, and a plugin host that reads no `resources/`.
  - The Postgres example in CI: a test service only, never shipped; per-resource credentials, a brokered stream,
    deadline cancel, in-flight caps.
  - A plugin host on a remote script host.
- **Normative.** contracts §4.2, P8 (rev 4.5), §5.12, TD3; ADR-0001 §2, I5, follow-up 5; ADR-0013; ADR-0008 §D8,
  §D10 M3; RES-8, RES-13; threat model F-8.
- **Blocked by.** DQ-8b (Windows). The seal is ruled by ADR-0013.
- **Accept.**
  - ADR-0001 follow-up 5: the same binary works in-process and in a child; a swapped file is never loaded; an
    undeclared host call or egress destination is refused.
  - `m3_plugins` passes in both layouts and from a remote host.
  - `net.direct` reaches only the declared ports.
  - The Postgres CI job passes.

### C13 Tenant separation; doctor and deploy for distributed worlds
- **Build.**
  - A two-worlds-on-one-host test: world A's certificates are refused on world B's bus (B9); with distinct uids, A's
    children cannot read B's secrets or data, cannot connect to B's management socket, and cannot ptrace B.
  - Doctor checks:
    - distributed node configs and join-bundle hygiene;
    - a cluster listener on a non-private address;
    - relay hosts;
    - wall skew (F10), "not host-loss durable", fsync p99.
  - Real relay config replaces `deploy.toml` `[[relay]]`.
  - A "Distributed world" hosting section; a `deploy/examples/small-cluster` compose example with the OCI image.
- **Normative.** contracts B9, B10, TD4, §5.15, §5.18; ADR-0001 §8.
- **Accept.** The two-world test (L1; the distinct-uid part needs root or `newuidmap` on the test host, [UNKNOWN] in
  vn-build); a doctor fixture for each new check.

### C14 Runbooks and the tested restore
- **Write.**
  - DDoS: attack mode, reserves, `RelaySet` waves, allow-maps, PROXY v2 DGRAM scrubbing.
  - Resource backdoor in depth.
  - GDPR 72 h template.
  - Compromise of a node, host or relay in distributed mode (revoke, re-enroll, rotate; F-3).
  - Receipt-key drill (RES-4 "M3 runbook").
  - Store host loss and re-seed.
  - Distributed restore.
- **Normative.** contracts §5.19; S6; threat model §11.
- **Accept.** A scripted restore drill in CI, on one host and distributed, with the off-site copy taken by
  `vn backup --out -`. Each runbook step is marked "works today" or "gap", as the existing ones are.

### C15 TLA+ still owed (network-architect)
- The rev 4.4 rules on by default (the M3 row, rev 4.5): the cell manager's sweep read of a fenced lease closes
  writes under it and gates every later lease until its sweep result. This needs a model switch, mutants and the
  default configurations re-run.
- Liveness of the relay and of sweep results under fairness (N1-4, N1-5; Q-043): an M3 row item.
- Tombstones and the deferred tombstone (Q-039, Q-045).
- A cell manager restart that re-sweeps unclosed leases.
- `ClusterTime.tla`: `NoTickReissued`, `PerProcessMonotone`, and a mutant without the horizon that must fail
  (ADR-0012 test plan).
- The REBIND path model (ADR-0002 §D11):
  - data goes only to validated paths;
  - a candidate gets ≤3× the bytes received from it;
  - one candidate under supersede;
  - ≤1 provisional flow per (session, gen).
- A small membership and deny-list monotonicity check [INVENTED, optional].

### C16 Authority switches for M3 (after A6)
- A4: fence a Cell that makes the cell manager decide one entity again more than 3 times in one sweep (a warning
  until M3; net.md line 475).
- `FENCE_AHEAD` rebase (ADR-0012 D6).
- Optional: ship a snapshot and queued input on a cross-host planned migration (`vn-cell-worker/src/worker.rs:499`).
  The final-checkpoint path through the replicated store already works across hosts, only slower.

### C17 Resources and world config on remote hosts (DQ-15)
A remote script node needs the same signed bundles and world config. Recommended minimum for M3: identical copies
(the operator's tooling), verified by signature and digest. The assignment carries the expected `resources.lock` and
config digest, and a node that does not match gets no leases or partitions. A rolling `vn deploy` (§5.6) waits for
a ruling.

### C18 Gates before any public world (not exit code)
- ADR-0007 is accepted (chief-architect plus the human).
- F-7: the gateway digest drop (code, in WP-3) and the probation budget (ADR-0007 §D13 values).
- RES-15: until then, the local socket only.

### C19 Copy-seam prototype at vehicle speed (RES-2)
A prototype in the L0 simulator: two static groups with a seam, the worst crosser class, and the blind strip measured.
Whether it gates the M3 exit is DQ-8c.

### Dependency graph

```
 Phase 0 (DQ-1..DQ-15)       A6 authority (running)       chief-architect batch (ADR-0012/0013 accepted, rev 4.5)
        │                            │                                 │
        ▼                            │                                 │
 Phase 0b scaffold (bus types, empty modules, config helper, ChildKind slots)
        │
        ├──► WP-1 fabric: C1 ─► C2 ─► C3 (module) ─────────────┐
        ├──► WP-2 state: C7 (one host) ─► C7 (cross-host, needs C1) ─► C8 (after A6)
        ├──► WP-3 edge: C9 stage 1 ─► C9 stage 2 / C11 relay side ◄── I-6 ── WP-4 C10
        ├──► WP-4 principals: C5 ─► C4 (receivers) ─► C10, C11 front ─┤
        ├──► WP-5 plugins: C12 (egress kind from WP-1; dedicated needs C4; seal needs DQ-12)
        └──► WP-6 QA: harness L0-L2, 2k/box now, 10^6 on one host now, then multi-host
                                                               ▼
 Phase 2 (after A6 FINAL): S-1 C6 time · S-2 wiring (C1 runtime peers, C3/C4 in cm and cell worker, C16) ·
   S-3 edge child · S-4 ops (C13) · S-5 security (fuzz, T4 review, C14) · S-6 exit runs (§7) · S-7 decisions (C18)
 In parallel all along: C15 TLA+ (network-architect); C14 runbooks that need no relays (security-engineer)
```

## 4. Blocking design questions (rule before the code they block)

| Id | Question | Decides | Recommendation | Blocks |
|---|---|---|---|---|
| DQ-1 | How does a non-core host bootstrap? Who holds its credential? How does a remote supervisor get NodeIds and per-spawn child certificates, report exits (B11) and receive membership, while ADR-0001 I5 says the supervisor holds no secrets? | chief-architect (an ADR-0001 amendment, or a new ADR "multi-host fabric" at the next free number, 0014, since 0013 is now plugin sealing), with network-architect | A **host agent** child per host, sandboxed like a core child plus a listening socket and descriptor passing. It holds `secrets/host/` (host key, node certificate with the host's enrolled role set and host id), dials the site, and serves the supervisor the same fixed-format control messages as local `cm`/`ca`. Rejected: a host certificate in the supervisor (breaks I5); per-child operator tokens (restarts). | C1, C2, C3, WP-1 |
| DQ-2 | How are links set up between hosts for sandboxed children? Who listens, which side dials, what is the preamble, how are descriptors passed, how do `advertise` and `bind` differ? Also: ratify the bus-RPC control plane instead of gRPC. | network-architect (ADR-0002 §D9 rev 4.3, net.md) | The host agent listens. It reads a fixed 32 B preamble `{magic, ver, world u64, dialler NodeId, target NodeId, nonce}` [INVENTED] within 2 s, filters by membership address, and passes the socket to the target child, which runs end-to-end mTLS (the preamble is for routing only, never authorization). The subscriber dials the publisher; symmetric pairs: the lower NodeId dials. Script children's dials go through their supervisor (TD3). `advertise` ≠ `bind` (needed for NAT, containers and the L1 proxy). Linux first. | C1, C9, WP-1, WP-3 |
| DQ-3 | What is a "host"? It matters for "3 voters on distinct hosts", B10 and the anchor's boot id. How do we emulate N hosts on one machine? | network-architect and chief-architect | Host id = SHA-256 of the host key from enrollment, plus `boot_id` for ADR-0012. A test-only override `[node] host_id`/`boot_id`, behind the cargo feature `emulated-hosts` and refused in release builds (`vn doctor` fails it), so voter placement and ADR-0012 D6 really run between emulated hosts. | C1, C6, C7, WP-1/2/6 |
| DQ-4 | What does a joiner trust when it bootstraps, and in which direction do relays enroll? | network-architect (net.md) | A join bundle `vnjoin1_<world>_<root-spki-sha256>_<token>` [INVENTED] from `vn cluster enroll`, delivered out of band, read from a file or stdin, deleted after use. The TLS is server-authenticated, then token and CSR are sent; the reverse direction is used for relays (ADR-0002 §D2.2). | C2, C9 |
| DQ-5 | The formats of signed membership, assignment and deny-list: one artefact or several, contents, deltas or full, signing key, size caps, versions across cell manager restarts. | network-architect (net.md); chief-architect for TD5 | Three snapshot types, each versioned in the ConsensusLog and signed with the cell manager's key (already used for Resolve). Membership is full, ≤64 KiB at 200 nodes [INVENTED; ≈24 KB computed]; assignment is per node; deny-list as `vn-ca` already models it. Relays receive only their group's gateways. | C3, C4, C9 |
| DQ-6 | Where does an assignment come from? Which resources and plugins does each script node host? How does it switch on reload? How exactly are actors bound to (cell, lease_epoch)? | chief-architect with runtime-architect | By default every sim node hosts every sim resource (A6) and every services node every service resource; `dedicated` gets its own child; subset hosting is opt-in config. Switch with N/N−1 for ≤30 s. The actor field is added to `ServiceCall`, KV, plugin and fence requests. | C4, C12 |
| DQ-7 | Raft over the bus: message types, plane (control or data lane), authorization, how writers find leaders, where the store client lives (a new `core/vn-storeclient` crate, or `vn-bus`). | network-architect and server-engineer (net.md; ADR-0008 §D5 detail) | Raft RPCs in their own family; snapshot chunks on the data lane. Authorization: the store role ↔ store role for partitions (group id in the body), the cell manager ↔ cell manager for the ConsensusLog. A generic `StoreRedirect{partition, leader_hint}` answer. A new `core/vn-storeclient` crate (B2 allows role crates to depend only on `core/*`; chief-architect adds it to the §4.1 table). | C7, C8, WP-2 |
| DQ-8 | Scope rulings: (a) cell manager voters in M3 (§C8); (b) is Windows required for distributed mode and the plugin host at the M3 exit?; (c) does the RES-2 prototype gate M3?; (d) planned failover of `auth`/`store` in M3; (e) do "both modes" for attacks mean a cluster of one **with** off-site relays plus distributed?; (f) the exit measurement protocol (§7.1) | chief-architect (the human for hardware, §10) | (a) as in C8; (b) Linux gates, Windows reported, and F3 (`host_sample` on Windows) before any Windows world leaves dev; (c) M4, with the prototype in the M3 sim if time allows; (d) store yes, `auth` only once sessions are in the store; (e) yes: without off-site relays a cluster of one is not DDoS-resilient by design (RES-11); (f) as in §7.1 | scope of WP-2, WP-5, §7 |
| DQ-9 | Relay details for ADR-0002 rev 4.3: F-3 ticket format (one 16 B MAC per relay of the set, ≤3, so the REBIND grows past 160 B and VNR needs a version); the `k_rb` clear-sequence key; how `k_gw` and per-relay ticket keys reach relays (over the link control session, signed by `auth`); T11 vs PROXY v2 DGRAM; link-port admission; TLS fallback; the `RelaySet` wire format | network-architect | Write it as one ADR-0002 rev 4.3 with test vectors in net.md. Keep the REBIND a single fixed size (pad to the 3-MAC form) so classification stays exact-size. | C9, C10, C11 |
| DQ-10 | Who holds the DNS-01 credential, and is there a built-in ACME client? (contracts §9 hand-off) | network-architect | No built-in ACME client in M3. The operator runs any ACME client outside the world's children, with the credential outside `secrets/`, and it writes `secrets/front/{chain,key}.pem` atomically; `front` hot-reloads. `vn doctor --exposure` checks CAA from zone exports, with an optional live lookup. An RFC 2136 helper may come later. | C11 |
| DQ-11 | Attack mode: entry and exit thresholds, allow-map format, signer, distribution and caps | network-architect | Thresholds are config per relay (pps, unvalidated share) [INVENTED defaults], plus an operator command. Allow-maps are signed by `auth`, sent to gateways over the bus and forwarded to relays over links. | C9, C10 |
| DQ-12 | Plugin-worker seal (W6secu-12 rest) | **ruled**: ADR-0013, Accepted 2026-12-03 | Implement it in WP-5 Stage 2 | — |
| DQ-13 | Layouts of the lane bus types: front↔auth calls; hook calls; `IdemClaim`/`IdemRelease`; identity-provider calls to plugins | network-architect (net.md) | One family `0x25xx` [INVENTED range]. Sizes per the existing lane caps. | C5, C12 |
| DQ-14 | Who uses the scaffold and the shared files? | orchestrator | §6.2 and §6.4 | all WPs |
| DQ-15 | How do resources and the world config reach remote hosts? | chief-architect with runtime-architect | §C17: identical copies plus a digest check in the assignment for M3; `vn deploy` later | C1, C4, C17 |

The new message families and type-id ranges are proposals [INVENTED]; net.md "M3" assigns the final ids:
- `0x23xx` cluster: enroll, membership, deny-list v2, assignment, node register;
- `0x24xx` replication: Raft RPCs, `StoreRedirect`;
- `0x25xx` inter-role lanes;
- `TimeProbe`/`TimeProbeAck` added to `0x20xx`, with `NodeHeartbeat` (0x2001) moving to schema 2.

Existing ranges: `vn-bus/src/msg/mod.rs`.

## 5. Multi-host on one dev machine

| Level | How | Proves | Does not prove | Needs |
|---|---|---|---|---|
| **L0** deterministic sim | Extend the existing cluster simulator (`vn-cell-worker` `sim_basic`/`sim_chaos`, `m1_rtj_chaos_sim`) with hosts: a clock per host (rate, offset, steps, pauses), delay, asymmetry and partitions per host pair, and host crash = all its nodes | Protocol safety at breadth (≥10^7 virtual transfers over ≥1,000 seeds); ADR-0012 T1-T7 numerically | Sockets, TLS, kernel, sandbox, binaries | nothing |
| **L1** processes on loopback | One supervisor per emulated host (`vn-server run --roles … --join …`), each with its own node directory under `$HOME/.cache/vinetwork/m3/<run>/<host>/` (never in the checkout) and its own loopback address `127.0.0.<10+h>` (Linux routes all of 127/8 to `lo` [ASSUMED]). `advertise` points at a `vn-chaos` proxy per host. The DQ-3 host id and boot id override. A cpuset per host (`taskset`, inherited by children). | The real binaries, mTLS, sandboxes, descriptor passing, enrollment, membership, replication and recovery; delay, jitter, stalls, one-way blackholes and closes through the proxy | Real NIC or LAN delay distributions; independent kernels, clocks and disks | nothing privileged: runs in vn-build and on GitHub CI |
| **L2** rootless network and time namespaces | `tests/ci/netns.sh`: `unshare --user --map-root-user --net --mount --time`; a bridge; one netns per host with a veth; `tc netem` (0.1-2 ms, jitter, loss) and `tbf` caps as each host's "NIC"; nftables drops for partitions, one-way included; a time namespace per host for monotonic offsets; a bind-mounted `boot_id` per host; an "internet" netns and an attacker netns with CAP_NET_RAW inside the user namespace | Kernel paths, asymmetric partitions, spoofed sources (Attacks C, E′, F), "nothing listens at the site", floods against rate-capped links | Absolute capacity; independent oscillators (time namespaces offset but do not drift) | Unprivileged user namespaces ([CONFIRMED] usable in vn-build: `unshare -rm` ran wave 5's valgrind runs). `sch_netem`, `sch_tbf` and nftables in the WSL2 kernel, and iproute2/nftables in vn-build, are [UNKNOWN]: the script probes and prints "L2 unavailable: <reason>". A skip is reported, never counted as a pass. |
| **L3** containers | The compose multi-node example from the OCI image on a user network | Packaging, separate hostnames and filesystems, the container sandbox self-test | Timing | Docker on GitHub `ubuntu-24.04` runners [ASSUMED]; Docker in vn-build [UNKNOWN] |
| **L4** bare metal | ≥3 hosts for the M3 functional set; the reference 10k topology for N3 | The capacity gates (contracts §5.15: "Benchmarks gate on bare metal") | — | Hardware: a human decision (§10) |

Which levels verify which capability:
- **C1-C5, C12, C13:** L1. C1 partitions: L2.
- **C6:** L0 for drift and pause, plus L2 for offsets.
- **C7/C8:** L1 for chaos (the fault backend covers fsync errors).
- **C9-C11:** sans-I/O in CI, plus L2 for attacks.
- **§7.4:** L0 + L1, then L2.
- **§7.2/§7.3:** L1 reported; L4 gating.

## 6. Work packages

### 6.1 Phase 0: design (docs only; runs beside A6 and the chief-architect batch)
- **P0-NA, network-architect (T3):**
  - net.md "M3": ids and layouts for the cluster, time, Raft and lane families, the relay link control frames, the
    web passthrough framing, `RelaySet` and ticket v2;
  - the ADR-0012 items routed to me by rev 4.5: `NodeHeartbeat` v2, `TimeProbe`, TIMESYNC `resync`;
  - ADR-0002 rev 4.3: DQ-2, DQ-4, DQ-9, DQ-10, DQ-11, the §D9 heartbeat fields, and the bus-RPC control plane
    ratified;
  - an ADR-0012 revision for the DQ-3 override.
- **P0-CA, chief-architect (T3, or T4 for the fabric ADR):**
  - the ADR for DQ-1 and DQ-3 (number 0014);
  - the TD5 detail (DQ-5, DQ-6, with runtime-architect);
  - the DQ-8 and DQ-15 rulings;
  - the §4.1 crate-table rows: `core/vn-storeclient`, `tests/vn-chaos`, `tests/vn-attack`.
  - ADR-0012 and ADR-0013 are already Accepted (rev 4.5).
- **P0-H, the human:** the L4 hardware question; the timing of ADR-0007 acceptance (§10).

### 6.2 Phase 0b: the M3 scaffold (server-engineer, T2, one short run; no behaviour change)

**Starts only after A6 is FINAL.** A6 currently edits `core/vn-bus/src/msg/{authority,macros}.rs`, `src/testing.rs`
and `tests/{authz,parity}.rs` (git status, 2026-12-03), which the scaffold also touches.
- All net.md "M3" bus types in `core/vn-bus/src/msg/{cluster,time,raft,lanes,assignment}.rs`. Each gets a codec,
  a size cap, sender and receiver roles in the rule table, proptest round-trips and a decode entry point for fuzzing.
  All are registered in the `msg/mod.rs` catalogue, with body-check dispatch moved into the family files so that
  later WPs never edit `mod.rs`.
- Empty modules (SPDX header and a doc comment) plus their `mod` lines in every crate whose `lib.rs` several WPs
  would share:

  | Crate | New modules |
  |---|---|
  | `vn-bus` | `tcp`, `preamble`, `membership`, `assignment_view` |
  | `vn-server` | `hostagent`, `links`, `node`, `relay_node`, `roles/egress`, `sandbox/plugin`, `auth_bus`, `idem_bus`, `hook_bus` |
  | `vn-cell-manager` | `membership`, `assignment`, `raft_net`, `store_placement`, `nodes` (coordinate the `lib.rs` line with A6) |
  | `vn-gateway` | `link`, `group` |
  | `vn-auth` | `relaypool`, `allowmap` |
  | `vn-relay` | `web`, `proxy_v2`, `attack`, `node` |
  | `vn-front` | `proxy_v2`, `weblink`, `reload` |
  | `vn-storage` | `bus_network` |
  | `vn-store` | `replication`, `placement`, `cut` |
  | `vn-cli` | `cluster`, `plugin_fuzz`, with `main.rs` arms that delegate and return "not yet" |

- In vn-server: a `config::section::<T>(name)` helper, so every WP parses its own config section in its own module;
  and `ChildKind::{Host, Egress}` declared but not spawned.
- New crates with root `Cargo.toml` members: `core/vn-storeclient` (if DQ-7 picks it), `tests/vn-chaos`,
  `tests/vn-attack`.
- **Done when:** `cargo test`, clippy with `-D warnings` and `fmt --check` pass for the touched crates, the existing
  tests are unchanged, and the architecture lint passes.

### 6.3 Phase 1: six parallel work packages (T3 each, opus/xhigh per D12 and 07-routing)

Every WP follows the wave rules:
- write only to owned paths;
- SPDX headers; no panics on untrusted input;
- fail-first regression tests for fixes;
- report real `cargo test`/clippy/fmt output;
- keep a running report in `instruction/handoff/<wave>/<label>.md`;
- no git operations and no README edits.

The stages below are clean stopping points. "Runs" is the honest estimate of agent runs per WP.

**WP-1 Fabric (server-engineer; ≈2 runs).** C1, C2, C3 (module), the `egress` child kind for WP-5.
- **Owns:**
  - `core/vn-bus/src/{lib,transport,tls,uds,tcp,preamble,identity,membership,link,inproc,frame,security,testing}.rs`,
    `msg/{mod,macros,control,system,cluster,time}.rs`, and `core/vn-bus/tests/**` except `authz.rs`;
  - `server/vn-ca/**`, `server/vn-mgmt/**`;
  - `server/vn-server/src/{main,lib,cli,config,supervisor,control,plan,child,sandbox,ring,stats,summary,world,hostagent,
    links,node}.rs`, `src/sandbox/tests.rs`, `src/roles/{mod,mgmt}.rs`;
  - `server/vn-server/tests/{children,dev_cluster,sandbox_selftest}.rs`, `tests/common/**`, `tests/m3_fabric*.rs`;
  - `server/vn-cell-manager/src/{membership,nodes}.rs` (not wired until S-2);
  - `tools/vn-cli/src/{main,cluster}.rs`;
  - `tests/vn-it/tests/m3_fabric*.rs`.
- **Stage 1:**
  - TCP transport and preamble;
  - host agent and the supervisor's distributed mode;
  - `--roles/--join` and network enrollment;
  - wired renewal;
  - `m3_fabric_two_hosts` (L1).
- **Stage 2:**
  - the signed membership and deny-list modules;
  - closing links on denial;
  - `vn cluster enroll|relays add|nodes`;
  - spawning `ChildKind::Egress` (calls WP-5's `roles::egress::main`);
  - a call site for `sandbox::plugin::extra_rules`;
  - three hosts.
- **Acceptance:** §C1-§C3.

**WP-2 Replicated state (server-engineer; ≈2 runs).** C7, C8.
- **Owns:**
  - `core/vn-storage/**`, `server/vn-store/**`, `server/vn-kv/**`, `core/vn-storeclient/**`, `core/vn-bus/src/msg/raft.rs`;
  - `server/vn-server/src/{roles/store,backup}.rs`, `server/vn-server/tests/m3_store*.rs`;
  - `server/vn-cell-manager/src/{raft_net,store_placement}.rs` (Stage 2 also takes `manager.rs`, after A6 FINAL);
  - `tests/vn-it/tests/{m3_store_replication,m3_raft_chaos}.rs`.
- **Stage 1:**
  - the bus Raft network for partitions;
  - 3 voters on one host with the DQ-3 override (UDS);
  - learner, membership change and leader transfer;
  - `StoreRedirect` and the router;
  - the dispatch line for WP-4's idempotency handler (I-4);
  - KV linearizability chaos (L1).
- **Stage 2:**
  - cross-host voters (needs WP-1 Stage 1);
  - re-seed and host loss;
  - distributed backup cut and restore drill;
  - the ConsensusLog over the same network;
  - chaos on both Raft uses;
  - latency numbers.

**WP-3 Edge (server-engineer, reviewed by network-architect; ≈2-3 runs).** C9, C11 (relay and front sides), the
front side of C5, F-7 digest drop.
- **Owns:**
  - `server/vn-relay/**`, `core/vn-net/**`, `core/vn-proto/**`;
  - `server/vn-gateway/src/{lib,edge,session,bucket,caps,security,link,group}.rs`, `server/vn-gateway/tests/{edge_*,m3_*}.rs`;
  - `server/vn-front/**`;
  - `server/vn-server/src/{relay_node,front,front_child,assets}.rs`;
  - `tests/vn-it/tests/{m3_edge*,m3_attacks}.rs`.
- **Stage 1:**
  - the relay node mode;
  - the gateway link end: control session and authorizer, UDP link, keep-alive, MTU probe and TLS fallback;
  - client switching to the next relay;
  - REBIND through a relay (T9 at both ends);
  - L1 with 3 relays and 1 gateway;
  - relay kill → validated REBIND ≤2 s.
- **Stage 2:**
  - several gateways and their ranking;
  - attack mode, allow-map consumption and link admission;
  - F-3 and `k_rb` (after DQ-9);
  - the sans-I/O bounds of Attacks E′ and F;
  - the L2 attack scenarios with WP-6's tools.
- **Stage 3:**
  - web passthrough with SNI peek and PROXY v2 at the relay;
  - in `front`: PROXY v2, the web-link client, certificate reload, caps per carrying relay;
  - the front-side switch from the lane to the bus (I-9).

**WP-4 Principals and the join path (server-engineer, security-sensitive; ≈2 runs).** C4 (receivers and the cell
manager module), C5 (auth, services and store-handler sides), C10, plugin hooks on the auth side.
- **Owns:**
  - `core/vn-bus/src/{authz,views,assignment_view}.rs`, `msg/{service,session,lanes,assignment}.rs`,
    `core/vn-bus/tests/authz.rs`;
  - `server/vn-auth/**`, `server/vn-services/**`, `runtime/vn-receipt/**`;
  - `server/vn-server/src/{roles/auth,roles/services,lane,hook_lane,idem_lane,auth_bus,idem_bus,hook_bus,hooks,receipts,resources}.rs`
    and `src/scripts/**`;
  - `server/vn-server/tests/front_join.rs`, `tests/vn-it/tests/{m2_primitives,m2_carried_receipt,m3_principals*}.rs`;
  - `server/vn-cell-manager/src/assignment.rs` (not wired until S-2).
- **Stage 1:**
  - lanes → bus on the auth, services and store-handler sides;
  - J3/J4 to plugin handlers through the bus types WP-5 serves.
- **Stage 2:**
  - assignment signing (module) and receiver checks: KV through WP-2's call into `assignment_view`, the plugin host,
    services, the lease authority;
  - the tests run under a fixture assignment until S-2 wires the cell manager.
- **Stage 3:**
  - relay pools, probation, `RelaySet` and allow-maps;
  - `k_gw` and ticket-key distribution;
  - sessions in the store (after WP-2 Stage 1).

**WP-5 Plugins and egress (server-engineer or scripting-engineer; ≈1-2 runs).** C12.
- **Owns:**
  - `server/vn-plugin-host/**`, `runtime/vn-plugin/**`, `runtime/vn-plugin-sdk/**`, `sdk/templates/plugin-*/**`,
    `server/vn-egress/**`;
  - `server/vn-server/src/{plugins,roles/egress,sandbox/plugin}.rs`;
  - `tools/vn-cli/src/plugin_fuzz.rs`;
  - `tests/vn-it/tests/m3_plugins*.rs`;
  - a non-normative test-only Postgres example under `sdk/examples/`.
  - `abi/vn_plugin.h` changes only through the chief-architect.
- **Stage 1:**
  - the `egress` child (P7 live) and brokered `connect()`;
  - the in-process isolation rule; `net.direct` with F-8;
  - `vn plugin fuzz`; RES-13; `snapshot(dir)` for backups (I-7).
- **Stage 2:**
  - plugin J3 hooks and identity providers (serving WP-4's types);
  - dedicated isolation (after C4);
  - the ADR-0013 seal (needs `sandbox/plugin.rs`, a seccomp change and the hook WP-1 provides);
  - the Postgres example; a remote plugin host.

**WP-6 QA harness and scale (qa-engineer; ≈2 runs; can start immediately).**
- **Owns:**
  - `tests/vn-it/src/**` (the new cluster launcher), `tests/vn-it/Cargo.toml`;
  - `tests/vn-it/tests/{m3_scale*,m3_transfers_chaos,m3_exit}.rs`;
  - `tests/vn-chaos/**` (the TCP/UDP fault proxy with a control API), `tests/vn-attack/**` (generators for Attacks
    A-K), `tests/ci/**` (an `m3` step in `exit-suites.sh`, `netns.sh`, `measure.sh`);
  - `tools/vn-bot/**`, assigned to QA for this wave: scale-up, a `/join` client, relay-aware addresses, fleets
    across several processes.
- **Stage 1:**
  - the L1 launcher, `vn-chaos`, the L2 probe and script;
  - bot calibration;
  - the §7.1 protocol;
  - **2,000 bots on today's cluster of one** (reported);
  - **10^6 transfers on today's cluster of one** (multi-process, UDS) as an early signal for A6's fixes.
- **Stage 2:**
  - the loss oracle across nodes, the chaos scheduler, the linearizability checker (for WP-2), the attack
    generators;
  - functional 10k at L1.

### 6.4 Frozen paths, shared files and environment
- **Frozen until A6's report is FINAL.** This is my reading of A6's plan plus the working tree's `git status` on
  2026-12-03; the orchestrator should confirm it against that report:
  - `core/vn-repl/**`, `server/vn-cell-worker/**`;
  - `server/vn-cell-manager/src/{bus,state,resolve,surrender,cold_start,fence,partition_map,session,manager}.rs` and
    `tests/cluster_seam.rs`;
  - `server/vn-gateway/src/{gateway,authority,mirror,interest,encode,frame,partition}.rs`;
  - `server/vn-server/src/edge/**`, `src/roles/{cm,worker}.rs` and `tests/children.rs`;
  - `core/vn-bus/src/msg/{authority,entity,store,common,macros}.rs`, `src/testing.rs`, `tests/{authz,parity}.rs`;
  - `tests/vn-it/tests/m1_*.rs`, `tests/ci/exit-suites.sh`.
  - `spec/tla/**` belongs to network-architect.
  - C2-budgets holds `runtime/vn-runtime-luau/src/vm.rs` and
    `client/core/vn-client-core/tests/script_budgets.rs`; no M3 WP needs them.
- **Shared files:**
  - root `Cargo.toml`: add members and dependencies only, and re-read before editing;
  - `tests/vn-it/Cargo.toml`: WP-6 owns it; others ask through their running reports;
  - `fuzz/**`: S-5 owns it, and WPs put their harness functions in their own crates;
  - contracts and ADRs: architects; README and implementation plan: orchestrator.
- **Environment.**
  - About 41 GB is free on D:, and there are two shared target directories (the wave-7 rule; a debug directory is
    ≈19 GB per QA7).
  - Six concurrent cargo users will serialize on the target locks. Start WP-1, WP-2, WP-3 and WP-6 first, and add
    WP-4 and WP-5 when one of those is in a test or report phase.
  - L2 needs the probes of §5 before any WP relies on it.

### 6.5 Interfaces between WPs (to fix on day 1 of Phase 1, in the running reports)

| Id | From → to | Contract |
|---|---|---|
| I-1 | WP-1 → WP-3 | `relay_node::run(RelayNodeConfig) -> ExitCode`, dispatched from `--roles relay`; relay certificates through C2 (until then a test helper issues them) |
| I-2 | WP-1 → WP-5 | `ChildKind::Egress` spawns `roles::egress::main(spec)`; `sandbox::plugin::extra_rules(grant)` is called from `sandbox.rs` |
| I-3 | WP-1 → WP-2/3/4 | `vn_bus::membership::{MembershipView, verify}`, with the cell manager's public key from the world |
| I-4 | WP-4 → WP-2 | `vn_bus::assignment_view::AssignmentView::hosts(node, side, resource)` for KV; `idem_bus::handle` called from `roles/store.rs` |
| I-5 | WP-2 → WP-4 | `vn_storeclient::Router` for the session table and idempotency claims |
| I-6 | WP-4 ↔ WP-3 | Token addresses are (relay, slot). `auth` signs allow-maps and delivers `k_gw` and per-relay ticket keys to gateways over the bus; gateways forward them to relays over the link control session (DQ-9). |
| I-7 | WP-5 → WP-2 | `plugins::snapshot_into(&mut ArchiveWriter)` called from `backup.rs` |
| I-8 | WP-6 → all | `vn_it::cluster::{ClusterSpec, Cluster}`, the `vn_chaos` control API, the loss oracle, the linearizability checker, `vn_attack` |
| I-9 | WP-3 ↔ WP-4 | The front↔auth bus type from DQ-13: front side WP-3, auth side WP-4 |

### 6.6 Phase 2 sequence

| Step | Starts after | Owner (tier) | Content |
|---|---|---|---|
| S-1 | A6 FINAL; Phase 0b (ADR-0012 already Accepted) | server-engineer (T3) | C6: `vn-types` `time.rs`; the cell manager's `clocks.rs` and heartbeat handlers; the worker's `driver.rs` and `bus_binding.rs` heartbeat; `vn-server` `clock.rs`; F9 in the store (with WP-2) and in the gateway stream |
| S-2 | A6 FINAL; WP-1 Stage 2; WP-4 Stage 2 | server-engineer (T3, authority-aware) | Runtime peers; membership and assignment published from the cell manager's `bus.rs`; actor (cell, lease_epoch) sent from the cell worker; the TD5 interim removed (`child.rs:1133`, `plugins.rs:1373`, `roles/services.rs:245`); C16 |
| S-3 | WP-3 Stage 2; A6 FINAL | server-engineer (T3) | Edge child wiring (`edge/mod.rs` hook into `link.rs`), `--roles gateway` nodes, F9 at the gateway, F-7 digest drop |
| S-4 | WP-1 Stage 2; WP-3 Stage 2 | tooling-engineer (T2→T3) | C13: doctor, deploy, hosting guide; a CI nightly `m3` job; the Postgres service in CI |
| S-5 | Each WP's stage ends | security-engineer (T3); T4 review (fable/xhigh) | `fuzz/` wiring for the new decoders (preamble, enrollment, membership, assignment, deny-list, Raft bodies, lanes, link control, PROXY v2 FZ-17, SNI peek, allow-map); threat-model deltas for M3; C14 runbooks; T4 review of fabric, TD5, edge and replication |
| S-6 | S-1 to S-5 | qa-engineer (T3) | §7 exit runs and report |
| S-7 | S-6 | chief-architect; the human | M3 exit ruling; C18 decisions before any public world |
| alongside | now | network-architect (T3, docs) | C15 TLA+ |

## 7. Exit-criteria test plan

### 7.1 Measurement rules (DQ-8f)
- **Builds and quiet host.** Release builds. Perf steps run alone: no other cargo or test runs, and the load average
  is recorded before and after (the existing `perf` convention).
- **Host record.** Every result records `nproc`, CPU model, RAM, kernel and virtualisation (vn-build is WSL2, i.e. a
  VM), plus the level (L1/L2/L4) and the cpusets.
- **Runs killed by a signal** are re-run and listed separately: this host has a CPU fault (Q1-simcrash).
- **Gating.** Only bare metal gates (contracts §5.15). Dev-host numbers are "reported (VM profile)".
- **Validity.**
  - A run is **invalid**, not passed, when any server cpuset is above 80% busy for a capacity claim.
  - A run is also invalid when the bots are the bottleneck: bot loop lag p99 > 5 ms [INVENTED] or bot CPU above
    80% of its cpuset.

### 7.2 2,000 bots per box (ADR-0003 §D15 N1)
- **Setup.**
  - The production child layout in a cluster of one (release).
  - Cell workers at the default or explicit count, reported; ≈7 are needed at 600 PE each [ADR-0003 §D12; 3,660 PE].
  - The mockworld `gta-class` schema.
  - Scenario mix: walk; drive at 20/40/70 m/s; fly at 250 m/s; fights.
  - vn-bot over real vn-net with AEAD.
  - Server cpuset: 16 logical CPUs (an M-class stand-in; note that hyperthreads are not cores). Bots on separate
    CPUs: ≥4 [computed from the ≥5,000 sessions per process on 8 cores target, ADR-0001 follow-up 8; unmeasured].
- **Procedure.**
  - Calibrate the bots against `vn-bot serve-dev`.
  - Ramp from 200 to 2,000 in 60 s, then 3 runs of 10 min steady and one 1 h soak.
  - In one run, kill a worker at minute 5 to measure the RTO under load.
- **Pass.**
  - Tick p99 < 15 ms in every Cell; p50 reported.
  - Gateway µs per client-second reported (budget ≈400).
  - Downstream mean in 22-35 KB/s with the 32 KB/s cap held; 20-30 pps each way.
  - 0 unspawned within 30 m; observer error p95 < 0.5 m for peds.
  - Checkpoints ≤400 records/s and ≤1.6 MB/s, with ack p99 ≤50 ms (one voter).
  - 0 honest security events; the worker-kill RTO ≤2 s on one host (ADR-0003 §D13).
- **Honesty.** Can start now (WP-6 Stage 1). On vn-build the result is reported; the gate needs one bare-metal
  M-class host for the server plus a second host for the bots.

### 7.3 10k on a small cluster (ADR-0003 §D15 N3)
The 10k reference topology needs about 9-12 hosts and ≈130-190 cores [computed from ADR-0003 §D12: 2+1 relays,
2 web relays, 2+1 gateways, 3+1 M cell-worker nodes, 2-3 M core nodes]. **One dev host cannot reproduce it.**
Three parts:

- **(a) Functional 10k (L1/L2, reported).** All roles at reduced node counts:
  - H1: `cm`, `ca`, `auth`, store voter 1, `mgmt`, `front`;
  - H2 and H3: store voters 2 and 3, and cell workers;
  - H4: 2 gateways;
  - R1-R3: game relays; W1: web relay;
  - 10k bots in ≥2 vn-bot processes; scenario S2 (60% in the core).

  Pass, as correctness only: all 10k in session; 0 duplicates and 0 lost; 0 honest security events; every chaos step
  recovered. Timing is labelled "not a capacity result" whenever §7.1 marks the run invalid.
- **(b) Component capacity at their 10k shares (L1, release, isolated cpusets).**
  - One gateway with 5,000 clients (ADR-0002 gate: ≥10,000 per 16 cores at ≤50%).
  - One cell-worker host at ≈6.1k PE [computed: 18.3k PE / 3 hosts].
  - The cell manager under synthetic N3 control load: ≈50 heartbeats/s, ≈135 handoffs/s, 2,000 fenced checks/s,
    2,000 authority fetches/s.
  - The store with 3 voters at 2,000 records/s and 8 MB/s, plus KV.
  - Relay forwarding at a scaled share of 0.55 Mpps.

  Compare the sum against ADR-0003 §D12; that predicts the cluster.
- **(c) The gating run on L4** with the reference topology (NEEDS: the human). Pass:
  - N3 with 10k bots and 60% in the core;
  - tick p99 < 15 ms on every worker;
  - 2,000 fenced checks/s served;
  - Offer→Commit p99 < 3 ticks and Offer→AuthorityChanged p99 < 5 ticks;
  - gateway and relay CPU within §D12;
  - 0 duplicates and 0 lost.

### 7.4 0 duplicate and 0 lost in 10^6 transfers under chaos (one machine can close this)
- **Transfer.** A committed authority move: a Commit signed for a handoff, or a decision-bound move. Count it from
  the source side (`repl.transfers_committed` [INVENTED name]) and cross-check it with the oracle.
- **Setup.**
  - L1, then L2: ≥3 emulated worker hosts with 2-4 sim children each, a core host, and 3 store voters once WP-2
    lands. Before that, today's cluster of one with multiple processes.
  - Cells of 64 m (the CI value, ADR-0003 §D14).
  - 2,000-4,000 agents (bots and server-owned movers) at 10-70 m/s. That gives ≥500 transfers/s [computed: one
    64 m Cell per ≈3.2 s at 20 m/s, ≈625/s for 2,000 agents], so 10^6 takes ≈27 min. Run 2 h.
- **Chaos schedule** (seeded, logged, replayable): one event every 60-120 s, chosen from:
  - kill -9 of a sim child at 0.5C or 0.9C after an arrival (S16);
  - SIGSTOP of a worker for 3 or 10 s;
  - a partition between a worker host and the cell manager for 3, 10 or 120 s, two-way or one-way;
  - a bus link stalled for 1-5 s;
  - killing the cell manager, the store leader or a gateway;
  - disk full on a store host's tmpfs; fsync errors (the fault backend, test build);
  - time-namespace offset steps and injected skew;
  - once per hour, a whole-world power cut followed by a cold start.
- **Oracle.**
  - Quiescent windows: no chaos for ≥20 s [computed: ≥2C + sweep], every 5 min and at the end.
  - **Duplicates:** exactly one honest ACTIVE holder per entity (the cell manager's walk plus the Cell census through
    `mgmt`).
  - **Lost:** every entity ever created and not despawned on purpose is present. Entities created < C before a crash
    and never transferred (RES-16) are counted separately.
  - RES-19 rollbacks are counted (≤2C + sweep).
  - Honest `repl.*` security events = 0, apart from a listed set of expected events.
- **Pass.**
  - ≥10^6 committed transfers with 0 duplicates and 0 lost;
  - every chaos step recovered within its §8 RTO;
  - at L0, ≥10^7 virtual transfers over ≥1,000 seeds with 0 duplicates and 0 lost.
- **Honesty.** Correctness is no capacity claim, so this gate is valid on one machine. The caveats are the shared
  kernel and clock: L2 time namespaces offset clocks but do not drift them, and drift is covered at L0.

### 7.5 Attacks C, E′, F in both modes (ADR-0002 §D11)
- **Modes (DQ-8e).**
  - (a) A cluster of one with ≥3 off-site game relays and 1 web relay. Without off-site relays it is not
    DDoS-resilient by design (RES-11); Attack C there only shows the documented failure.
  - (b) Distributed: ≥2 gateways on other hosts and ≥3 relays.
- **Setup (L2).**
  - Each relay in its own netns, with a `tbf` cap as its "NIC" (200 Mbit/s [INVENTED]).
  - 1,000-2,000 bots in a clients netns.
  - An attacker netns with CAP_NET_RAW for spoofing.
  - The site netns has no inbound port; a port scan from the internet netns must find nothing.
- **Attack C.**
  - Flood relay R1 at 2× its cap with garbage and well-formed requests.
  - C′: during the flood, bots make fresh `/join`s through the web relay.
  - C″: the first alternate relay runs at 30% loss (netem).
  - Pass:
    - other relays' sessions are <10% worse (RTT p95, loss, server-seen input gaps);
    - R1's players are validated on alternates within ≤5 s;
    - C′: ≥95% of joins within 6 s without a new `/join`;
    - C″: ≥95% within 5 s without `/resume`;
    - 0 re-authentications caused by relay loss (T7).
- **Attack E′.** During C, one captured route ticket is sprayed from ≥10k spoofed sources to every relay. Pass:
  - ≥95% of R1's sessions validated within 5 s without `/resume`;
  - ≤1 provisional entry per (session, gen) at every relay (relay stats).
  - After F-3: repeat with a compromised relay that holds its own ticket key; tickets it forges for other relays are
    refused.
- **Attack F.** 1,000 sybil sessions send REBINDs and forged acks and keep-alives spoofed as a victim's address; the
  victim is a counting sink. Pass:
  - bytes sent to the victim's address ≤3× the bytes received from it;
  - 0 snapshot or reliable bytes reach the victim;
  - no promotion;
  - in both modes.
- **Every PR (CI, L1).** The same bounds through the sans-I/O cores of `vn_relay::Relay` and `vn_net::Server`
  (arbitrary `from` addresses), plus FZ-3 and FZ-4.
- **Honesty.** The absolute figures (a flood at 2× a 10 GbE NIC, relays at 1 Mpps per 8 cores) are not reproduced.
  One machine proves the protocol bounds and the failover timing under scaled caps.

### 7.6 Other exit evidence
- ADR-0012 T1-T9 pass. T1-T7 at L0 with the per-host clock model; T3, T4, T8 and T9 also at L1/L2 with the DQ-3
  override. Real oscillators are not measured (§9).
- No Windows child-layout world before ADR-0012 F3 (rev 4.5): a start refusal and its test.
- ADR-0013 seal tests and the escape matrix (WP-5).
- C15 model runs green (rev 4.4 rules on by default, liveness included).
- Restore drills (C14).
- C7 chaos.
- C13 tests.
- A grep test showing the TD5 interim is gone.
- RES-12 exact pin.
- ADR-0007 accepted before any public world (C18).

## 8. Numeric budgets (sources in brackets; numbers marked [INVENTED] here are proposals for net.md)

| Item | Budget |
|---|---|
| Per client (down / up) | ≈22-35 KB/s, cap 32 KB/s / ≈2.7 KB/s, cap 16 KB/s; 20-30 pps each way [ADR-0003 §D12, ADR-0002] |
| 2,000 clients on one box | ≈53 MB/s down, 50 kpps each way [computed]; gateway ≈0.8 core [computed from ≈400 µs CPU per client-second]; ≈7 workers; checkpoints ≤400 records/s, ≤1.6 MB/s; store writes ≈5 MB/s [ADR-0008 §D5] |
| 10k world | 2.56 Gbit/s out, 0.55 Mpps in; ≈31 workers; bus cell→gateway 0.24 Gbit/s; ≈135 handoffs/s; ≈50 heartbeats/s; checkpoints 2,000 records/s, 8 MB/s [ADR-0003 §D12]; 3-voter store ≈26 MB/s written per store host, ≈18 MB/s leader→followers [computed: ADR-0008's 50k figures ÷ 5] |
| Bus links at 10k | ≈1,300 TCP+TLS connections world-wide [computed: ordered pairs, ≈31 sims fully meshed plus gateways, cm, store, services]; at 50k ≈23k sim-sim pairs: an **M4 risk** (neighbour-only links or multiplexing) |
| Transfers | Offer→Commit p99 < 3 ticks; Offer→AuthorityChanged p99 < 5 ticks [ADR-0003 N2] |
| Relay link | +49 B per datagram (≈4% of downstream); keep-alive 5 s; flow ≈48 B; ≤64k provisional flows [ADR-0002 §D2] |
| REBIND | validated p95 ≤1 s + RTT; ≤3 promotions per 5 s; ≤6 attempts per session per 5 s at the gateway; ≤4 tickets per 5 s per (session, gen) at the relay [ADR-0002 §D2.5] |
| Time | \|θ\| p99 ≤1 ms; qualification ≤5 ms; drift ≤1,000 ppm; heartbeat v2 body 53 B, ack 44 B; ≈6 KB/s at the cm at 10k [computed: ≈60 nodes] [ADR-0012] |
| Enrollment and membership | token ≤15 min; node certificate ≤24 h, renewed at 2/3 ±10% [INVENTED]; membership ≤64 KiB at 200 nodes [INVENTED]; denial on every host ≤1 s [INVENTED]; join ≤5 s [INVENTED]; links back ≤1 s after a peer restart [INVENTED] |
| Raft | log commit p99 ≤5 ms; checkpoint ack p99 ≤50/100 ms and KV ack p99 ≤20/60 ms (1/3 voters); snapshot chunks of 4 MiB at ≤100 MB/s or 50% of the link [ADR-0008 §D2, §D5] |
| RTOs | Cell or worker ≤6-8 s distributed; gateway ≤5 s p95; relay ≤2 s (≤5 s under Attack C); `store` restart ≤5 s; `auth`/`front`/`ca`/`egress`/`mgmt` ≤2 s; `cm` with one voter ≈10-20 s; gateway↔Cells partition ≤7 s; cross-host requalify ≤2 s after heal [ADR-0001 I5, ADR-0003 §D13, ADR-0012 T3] |

## 9. What one machine cannot verify (state it in every report)
- **Capacity.** Every throughput gate (2k per box, 10k cluster, gateway ≥10k per 16 cores, relay ≥1 Mpps per
  8 cores). vn-build is a VM, and bots share the host's CPU. On top of that, the host CPU occasionally mis-executes
  (Q1-simcrash).
- **Network.** NIC saturation and independent uplinks (Attack C at 2× line rate); WAN paths to off-site relays, real
  NAT timeouts (ADR-0002 F16) and UDP egress blocked by a real site (the TLS fallback can only be emulated).
- **Clocks.** Independent oscillators, hypervisor pauses (ADR-0012 P4), and the δ distribution on a loaded LAN
  (Q-036, Q-037). L0 models them, L2 offsets them, and none of it measures them.
- **Disks and power.** Real host or power loss and drives that ignore fsync (R8-2). We have kill -9, the fault
  backend and tmpfs disk-full only.
- **Platforms and scale limits.** Windows and macOS distributed nodes; containers on a real orchestrator; the link
  mesh at 50k.

## 10. Hand-offs and open needs
- **network-architect (me), Phase 0:** net.md "M3"; ADR-0002 rev 4.3 (DQ-2, 4, 9, 10, 11, bus-RPC ratification);
  ADR-0012 rev 2 (the DQ-3 override); C15 TLA+.
- **chief-architect, Phase 0:** DQ-1, DQ-3 (ADR-0014), DQ-5/6 (TD5 detail), DQ-8, DQ-15; the §4.1 crate table; the
  M3 exit ruling (S-7).
- **runtime-architect:** DQ-6 and DQ-15.
- **The human:** bare-metal hardware for the L4 gates (≥3 hosts for the M3 functional set; the 10k reference
  topology for N3). This is spending money, so it escalates (03-protocol). Also the timing of ADR-0007 acceptance
  (before any public world).
- **Environment unknowns for the orchestrator** (proposed for `04-open-questions.md`; not added by this plan):
  - `sch_netem`, `sch_tbf` and nftables in the vn-build WSL2 kernel;
  - iproute2 and nftables installed in vn-build, and whether user `vn` has sudo;
  - `nproc` and RAM of the dev host;
  - Docker in vn-build.

  WP-6 Stage 1 probes them first.
- **Finding to route** (from reading code, not run): certificate renewal is wired nowhere in `vn-server`, so a child
  or node older than 24 h cannot open new bus links. It belongs in WP-1 Stage 1 (C2). Until then, every world needs
  a restart within 24 h of each child's spawn.
