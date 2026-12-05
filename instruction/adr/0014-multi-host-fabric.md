# ADR-0014: Multi-host fabric — hosts, the host agent, link setup, signed assignment and resource distribution (M3)

- Status: **Accepted** (2026-12-03, chief-architect, T4; cross-cutting: ADR-0001 §4 I5 and §8, contracts §3.1-§3.3,
  TD3-TD5, B6, B11). Conditions: (c1) security-engineer reviews §D2-§D5 and §D9 with the WP-1 Stage 1 code (the T4
  review of plan step S-5); (c2) runtime-architect reviews §D6 and §D8 against `spec/runtime.md` before WP-4 Stage 2
  and WP-5 Stage 2 start. A finding in either is a revision of this ADR, not a new decision; until then every
  section binds as written.
- Date: 2026-12-03. Author: chief-architect. Input: `../handoff/wave8/M3-plan.md` (network-architect), design
  questions DQ-1…DQ-15 with the planner's recommendations. Reviewers: security-engineer (T4, with the code),
  runtime-architect (§D6, §D8), network-architect (layouts in `spec/net.md` "M3" and ADR-0002's M3 revision),
  server-engineer (fit), tooling-engineer (`vn doctor`, `vn deploy`), qa-engineer (test levels).
- Binding inputs: D2, D3, D11; contracts revision 4.5 (§3.1-§3.3, §5.4, §5.6, §5.7, §5.15, §6, §9); ADR-0001 rev 4.1
  (§4 I5, §8); ADR-0002 rev 4.3 (§D2.2, §D9); ADR-0003 rev 4.4 (§D3, §D12-§D15); ADR-0008 rev 4.3 (§D5, §D6, §D10);
  ADR-0012 (Accepted); ADR-0013; threat model rev 4.2 (T-33, T-35, RES-3). **No game fact is involved.**
- Code read, nothing built or run: `server/vn-server/src/{plan,control,supervisor,child,plugins,sandbox}.rs`,
  `roles/services.rs`, `server/vn-ca/src/{lib,enroll,identity,revocation}.rs`, `core/vn-bus/src/{identity,uds}.rs`,
  `msg/mod.rs` (`check_caller`), `core/vn-types/src/role.rs`, `tools/ci/arch-lint.toml`.

## Plain answers

1. **Who holds a remote host's credential?** A new sandboxed child per host, the **host agent** (role `host`, edge
   domain). It holds the host key, owns the cluster listener and makes every cross-host bus connection. The
   supervisor stays without secrets and now also without any network socket.
2. **What can a compromised agent do?** Obtain child certificates for the roles its host was enrolled for, and
   nothing beyond them. The agent on the host that runs `ca` can mint nothing.
3. **What is a host?** One supervisor tree of one world, identified by a key it generates itself. The id is never
   configured and never overridden, also not in tests.
4. **What replaces the TD5 interim?** Three artefacts signed by the cell manager (membership, assignment,
   deny-list). Receivers check every resource principal against the assignment and every entity actor against the
   Cell lease its sender names. Sim-side resources run on every cell worker; `dedicated` means a service-side
   resource or a plugin in M3.
5. **How do resources reach remote hosts?** The operator's own transport. Every host reports the digests of what it
   has; a host that differs from the cell manager's generation hosts nothing.
6. **Is there a test-only identity override?** No. One temporary cargo feature lets Phase 1 run before two Phase 2
   pieces exist; it is confined to loopback and is deleted before the M3 exit.

## Context

Nothing that makes a second host exist is built (plan §2). Today the supervisor gets NodeIds from its local `cm`
child and per-spawn certificates from its local `ca` child over fixed-format control messages (`control.rs`:
`AllocNode`, `Issue`, `ChildExited`, `Deny`). A host without `cm` and `ca` needs the same four things from another
host, which takes an authenticated network connection and therefore a secret. ADR-0001 I5 gives the supervisor no
roles, secrets or listeners, and makes it parse no hostile input. The TD5 interim (contracts rev 4.4) must end before
a script role runs on another host.

Host facts used (none re-fetched in this session; each is exercised by a test named in "Remaining"):

| Id | Fact | Tag |
|---|---|---|
| H1 | A connected TCP socket can be passed to another process over a Unix socket (`SCM_RIGHTS`), as the supervisor already does for UDS link ends | [CONFIRMED by code] for UDS pairs; [ASSUMED] for TCP sockets |
| H2 | Landlock ABI ≥ 4 restricts TCP `bind` and `connect` by port (ADR-0001 I5 uses it for script children) | [ASSUMED] |
| H3 | Linux routes all of 127.0.0.0/8 to `lo`, so hosts emulated on one machine can use 127.0.0.<10+h> | [ASSUMED] (plan §5) |
| H4 | Linux exposes a random per-boot id at `/proc/sys/kernel/random/boot_id`; containers on one kernel read the same value | [ASSUMED]; used only by `vn doctor`, as advice |
| H5 | Windows can hand an accepted socket to a child process (`WSADuplicateSocket` or handle inheritance) | [ASSUMED]; not built in M3 |
| H6 | An off-path attacker cannot complete a TCP handshake from a spoofed source address; an on-link attacker can | [ASSUMED]; so the source filter of §D4 reduces exposure and authorizes nothing |

## Options

**Who holds the host credential (DQ-1).**
1. The supervisor holds a host certificate and dials the site. Rejected: a TLS stack, a key and certificate parsing
   in the one process that holds every child's handle and can spawn anything (breaks I5).
2. One operator token per remote child. Rejected: a child restart would need an operator within 15 minutes.
3. Children enroll themselves with a host-wide spawn secret. Rejected: the supervisor would carry a secret and script
   children would need sockets (TD3).
4. The site dials each host's supervisor. Rejected: a listener in the supervisor.
5. The first core child of a host doubles as the agent. Rejected: script-only hosts have no core child, and it would
   put the cluster listener inside `store` or `cm`.
6. **A host agent child (chosen).** Variant 6b, listener and credential in two children, is not adopted: the agent
   parses 32 fixed bytes before authentication, the agent beside `ca` has an empty grant, and a second process
   doubles the control surface of every host. Revisit if the agent ever parses more before authentication.

**What identifies a host, and how tests get several hosts on one machine (DQ-3).**
- The planner's proposal: HostId from the host key, the OS boot id in the time anchor, and a test-only
  `[node] host_id`/`boot_id` override behind a cargo feature. Not adopted: an identity that configuration can
  replace means tests exercise the override instead of the real binding; the boot id is equal in containers and in
  VMs resumed from one snapshot and says nothing under time namespaces, so it would mis-anchor clocks exactly where
  nobody looks; its source on Windows and macOS is [UNKNOWN].
- **Chosen:** hosts emulated on one machine are real hosts (own supervisor, node directory, key, loopback address),
  so their ids differ by construction. The same-host time anchor never leaves the supervisor tree that published it
  (§D7), so no boot id is needed. Failure domains are declared by the operator (§D1).

## Decision

### §D1 Host, HostId and failure domain

- A **host** is one supervisor tree of one world on one OS instance: one node directory, one `secrets/host/`, at
  most one cluster listener. A `--no-supervisor` node is a host of one process. Two worlds on one machine share
  nothing (B9, B10): each has its own agent, key and port.
- **Host key:** Ed25519, generated on the host, 0600 in `secrets/host/`, readable only by the agent's identity. It
  never leaves the host. `HostId` = the first 16 bytes of SHA-256("vn-host/1" ‖ WorldId ‖ host public key)
  [INVENTED]. It is never read from configuration and has no override in any build.
- The cell manager keeps a **host record** in the ConsensusLog: HostId, public key, grant (§D2), agent NodeId,
  verified addresses (§D4), failure-domain label, state (`active`, `draining`, `revoked`, `decommissioned`).
  **Every NodeId is bound to the HostId that asked for it**, at allocation, in the log and in membership. No child
  states its own host.
- **Failure domain.** "Distinct hosts" in S4 and ADR-0008 §D5 means distinct failure-domain labels. The label comes
  from node config (`[node] failure_domain`, working name) and defaults to the HostId, so by default every host
  counts as its own domain. Operators who run several hosts on one machine, hypervisor or rack give them one label.
  The cell manager places the voters of one Raft group on distinct labels; with fewer than 3 labels among the store
  hosts a partition keeps one voter and `vn doctor` reports "not host-loss durable". The framework cannot verify
  physical independence (D3) and does not pretend to: `vn doctor --hosting` warns when two hosts with different
  labels report the same OS boot id (H4), as advice only. The boot id is no input to placement, time or
  authorization.
- **One live session per HostId.** A second registration under a HostId whose current link still answers a ping
  within 1 s [INVENTED] is refused and raises `node.host_duplicate` (high): a cloned disk image or a stolen key. If
  the current link is dead the newcomer supersedes it (an agent or supervisor restart).

### §D2 The host agent

- New role **`host`**, domain `edge`, run as the child `host` (`ChildKind::Host`; a child mode of `vn-server`, no new
  crate). One per host and world. The supervisor starts it first when the node config has a cluster listener
  (`[node] bind`) or the node was started with `--join`. A cluster of one without a cluster listener has none
  (contracts §3.2 is unchanged); adding the listener later starts the agent without a world restart.
- ADR-0001 I5 process-tree row:

  | Process | Domain | Roles | May read | Network |
  |---|---|---|---|---|
  | `host` | edge | host | `secrets/host/`; the join bundle through one inherited descriptor | the cluster listener (TCP); dials only verified membership addresses and the join address |

  Its own OS identity, because its secret ACL differs (TD4 per-child separation). Edge-class seccomp with TCP
  `listen`, `accept` and `connect`; Landlock limits `bind` to the cluster port where the ABI allows (H2). It runs the
  I5 self-test (foreign secrets, data, the management socket and sibling memory are unreachable) and joins the
  escape matrix.
- **Duties.**
  1. Hold the host key and the host certificate; enroll and renew (§D3).
  2. Own the cluster listener and make every cross-host bus connection of the host's children, inbound and outbound
     (§D4).
  3. Serve the supervisor the spawn-path control messages that the local `cm` and `ca` children serve on the CA
     host: NodeId allocation, child CSR → certificate, child exit report. The supervisor code path is one; only the
     provider differs.
  4. Register the host; report each child's readiness and self-test result; forward a dead script child's crash ring
     to the cell manager as opaque bytes (4,096 B, never decoded outside `cm`, ADR-0001 I3).
  5. Hand cm-signed artefacts (§D5) to the supervisor for its children.
  6. On the CA host only: terminate enrollment connections (§D3).
- **What it never does.** It sees no bus plaintext (links are end-to-end mTLS between children), holds no other
  child's key, and signs nothing except its own TLS handshakes. A child has no channel to it: children talk to the
  supervisor only.
- **Grant.** A host is enrolled for a role set R_h, which may span domains: a host, unlike a process (TD1), may run
  children of several domains, as every cluster of one does. `ca` issues a child certificate only when the requester
  authenticated with role `host` and an active HostId, the NodeId was allocated by the cell manager to that HostId
  for that child kind and has no certificate yet, and the role is in R_h. The cell manager allocates NodeIds under
  the same check and accepts an exit report only for a NodeId bound to the reporting host. Per host: ≤8 child
  certificates per second with a burst of 64, and ≤512 live NodeIds [INVENTED]; above that the request is refused
  and `node.issue_rate` is raised.
- **Where roles may run in M3.** `ca`, the one `cell-manager` voter and `mgmt` run only on the CA host and are
  never part of a grant. R_h ⊆ {`store`, `auth`, `gateway`, `front`, `egress`, `assets`, `cell-worker`, `services`,
  `plugin-host`}. Relays enroll in the reverse direction (ADR-0002 §D2.2) and have no agent.
- **CA host** = the host that runs `ca` (in M3 also the cell-manager voter). Its supervisor keeps today's spawn
  path over control pipes to its local `cm` and `ca`. Its agent has an **empty grant**: it can obtain no child
  certificate. Reason: the agent reads bytes from the cluster network before authentication, and a defect there
  must not yield a `cell-manager` or `ca` identity.
- **Supervisor (amends ADR-0001 I5 *Supervisor*).** Still no roles, secrets or listeners, and now **no network
  socket at all**: it does not dial (rev 4 text: "dials bus links for its children"), the agent does. On Linux its
  seccomp filter denies `socket` for `AF_INET` and `AF_INET6`. It passes descriptors between the agent and the
  children over the existing control channels, and checks only that the named target is one of its live children.
  It relays cm-signed artefacts as opaque bounded blobs and verifies none of them: verification belongs to the
  consumers (§D5). It relays a child's CSR only for that child's own NodeId. It never reads the join bundle: it
  opens the file, passes the descriptor to the agent and unlinks the file when the agent reports success.
  Rejected: the planner's variant in which the supervisor dials from a membership relayed by the agent. To mean
  anything it would have to verify the cell manager's signature and decode a variable-length list from a
  less-trusted child, which is hostile-input parsing in the most privileged process; and the agent stays in the
  host's trust base either way, because it holds the credential that mints the host's children.
- **`--no-supervisor` nodes** are their own host: the process holds its node credential and runs the same listener
  and filters in-process (the code lives in `vn-bus`). Unchanged: never for script roles. New: never for `ca`.
- **Death table row:** `host` dead → new cross-host links, enrollment, renewal, the remote spawn path and exit
  reports pause; established links continue, because the children hold their descriptors | restarted, ≤2 s; it
  reuses the host key and certificate; no child restarts. The host certificate is a node certificate and is not
  deny-listed when the agent exits. The supervisor queues ≤1,024 exit reports [INVENTED]; the cell manager fences by
  heartbeat in the meantime.
- **Brokered descriptors never cross hosts.** `egress` therefore runs on every host whose script children use `http`
  or plugin egress; `vn doctor` fails a script host without it when the world grants either.
- **Rules name roles.** No bus rule may grant by `domain == edge` alone (`check_caller` does today and must test the
  `gateway` role). `host` is a sender only of the cluster family (register, allocate, issue, exit, renew) and a
  receiver only of membership, deny-list and the answers to its own requests.

### §D3 Enrollment and the host credential (trust model; layouts in ADR-0002's M3 revision and `spec/net.md`)

- `vn cluster enroll --roles … [--host-key <fingerprint>]` (management socket → `ca`) prints a **join bundle**:
  WorldId, the root CA's SPKI SHA-256, a secret and its expiry (≤15 min, single use, bound to R_h; B11). It travels
  out of band and is read from a file or stdin, never from argv or the environment.
- **The secret never crosses the wire.** The request carries a token id and a MAC, both derived from the secret,
  over (CSR, roles, failure-domain label, advertised address). `ca` keeps id → MAC key, grant and expiry. A bad MAC,
  a role mismatch or a bad CSR burns the token, as today. So no party that terminates or observes the connection can
  use or redirect an enrollment. (Changes the planner's DQ-4 text "then token and CSR are sent".)
- **Host-key binding.** `--host-key` binds the token to a host key generated beforehand on the new host; a stolen
  bundle is then useless without that key. SHOULD always; MUST when R_h contains a core role [INVENTED rule].
- **Termination.** The joiner dials the CA host's cluster listener. The CA host's agent terminates TLS
  (server-authenticated with its host certificate) and forwards one fixed-format request to `ca` over its bus link.
  `ca` never accepts a socket from an address outside the membership. Before it sends anything the joiner checks
  that the chain ends in the pinned root, that the peer has role `host` and that the WorldId matches; afterwards it
  checks that the returned certificate matches its CSR key.
- **Enrollment window.** The agent accepts enrollment connections only while `ca` reports at least one unexpired
  token, at ≤4 attempts per second per source [INVENTED]. Outside a window the listener answers nothing to a peer
  that is not in the membership.
- **First host.** `vn world init` creates `secrets/host/`. The CA host's agent gets its certificate over the local
  spawn path, without a token: creating the world is the authorization.
- **Host certificate:** a node certificate, ≤24 h, identity `vn://<world>/node/<n>/edge/host`, renewed at 2/3 of
  its lifetime ±10 % [INVENTED] over the agent's link to `ca`. Roles, grant and HostId never change. An expired
  certificate is not renewed: the host re-enrolls with a new token issued for its existing HostId. Renewal SHOULD be
  a chain (each renewal names the one before; two different requests for one step raise `node.renew_fork`), so a
  copied key is noticed (network-architect to detail).
- **Children under a supervisor hold no link to `ca`.** Their certificates are issued and renewed through the spawn
  path (child → supervisor → agent or local `ca`). Across hosts only agents reach `ca`, plus `--no-supervisor` nodes
  for their own renewal. This also places the plan's renewal finding (a child older than 24 h cannot open new
  links): WP-1 Stage 1.
- **Revocation.** `vn cluster nodes revoke <host>` marks the host record revoked: the agent's NodeId and every
  NodeId bound to the host are deny-listed, `ca` refuses that HostId for ever, and membership drops its addresses.
  `drain` moves Cells, partitions and voters away first and ends in `decommissioned`.
- **Silent host.** A host whose agent has been silent for 10 min [INVENTED] gets all its child NodeIds deny-listed;
  their certificates would otherwise be accepted for up to 24 h. The host certificate stays valid; when the host
  returns, its supervisor restarts every child under new NodeIds. Shorter partitions only fence leases (§5.4) and
  resume without restarts.

### §D4 Link setup between hosts (direction; byte layouts and the dial-direction table are network-architect's)

1. **One cluster listener per host and world**, owned by the agent (`[node] bind`); `advertise` may differ (NAT,
   containers, the test fault proxy). Membership carries IP literals.
2. **Addresses are verified, never merely claimed.** The cell manager lists a host's `advertise` address only after
   a dial-back to it completed mTLS as that host. The inbound allow-list of a host is that address plus the
   addresses the cell manager observed on the host's authenticated links. A host cannot put somebody else's address
   into the membership, so agents cannot be made to dial, or to admit, a third party.
3. **Accept path.** The agent closes the connection, without answering, unless all of these hold: (a) the source
   address belongs to a membership host (or an enrollment window is open, §D3); (b) a fixed-size preamble arrives
   within 2 s and names this world; (c) the claimed dialler is a node of the host at that source address; (d) the
   target is a live local child; (e) the pair (dialler role, target role) is in the link matrix. It then passes the
   socket through the supervisor to the target, which runs mTLS expecting the claimed dialler and authorizes by
   certificate alone. The preamble routes and narrows exposure; it never authorizes (H6). ≤64 sockets may wait for
   a preamble per source and ≤1,024 in all [INVENTED]; the rest are closed and counted, and a sustained rate raises a
   security event. Effect: a core child's TLS stack is reachable only from hosts whose own nodes may link to it, and
   `ca`'s only from agents.
4. **Dial path.** A child asks through the supervisor; the agent dials only the verified address of the target's
   host, writes the preamble and returns the connected socket through the supervisor; the child runs mTLS expecting
   the target NodeId. Which end dials: the planner's rule is accepted as direction (the subscriber dials the
   publisher; for symmetric pairs the lower NodeId dials).
5. Same-host links stay supervisor-made UDS pairs. Nodes learn peers from membership, not from start-time NodeIds;
   that removes the restart cascade (`plan.rs` `restarts_with`), in plan step S-2.
6. **The control plane is bus RPC, not gRPC** (ratifies the recorded deviation; amends B6 and ADR-0002 §D9). One
   codec with N/N−1 (B1), one receiver-side authorization path (B4), one fuzzed decoder surface and one behaviour
   on the in-process bus (B5); gRPC would add HTTP/2 and a second schema language to `cm` and `ca`. External
   automation uses the management API (ADR-0007), not the control plane. **Condition:** a node's control requests
   (heartbeats, time probes, leases, membership) travel on a connection of their own to the cell manager, never on
   one that carries bulk data (Raft snapshot chunks, checkpoint batches). Otherwise head-of-line blocking decides
   the round trip δ of ADR-0012 D6 and the 4 s self-fence.
7. Linux only in M3; the Windows hand-off (H5) is not built.

### §D5 Signed membership, assignment and deny-list (DQ-5)

- **Three artefact types**, as the planner recommends. Each carries WorldId, a type tag (domain separation), a
  version and its body, is signed with the cell manager's certificate key (Ed25519, as Resolve is) and travels with
  the signer's certificate chain. The version is a counter committed to the ConsensusLog **before** publication, so
  it is monotonic across cell-manager restarts and one version never has two contents.
- **Consumers verify:** chain to the world root, role `cell-manager`, signer not deny-listed, version above the
  installed one. An old version or a bad signature is ignored and raises a security event. A relaying agent or
  supervisor never counts as verification.
- **Membership** (full snapshot; ≤64 KiB at 200 nodes [INVENTED; ≈20-24 KB computed]): hosts (HostId, label, verified
  addresses, state, agent NodeId) and nodes (NodeId, host, roles, domain, certificate public key, ready), plus the
  current assignment version with its digest and the deployment generation (§D8). It is the dial and accept
  allow-list (§D4), the directory of peer keys (replaces the direct-link learning marked `TODO(M3)` at
  `PeerKeys`) and the freshness anchor of the assignment. Published on every change and every 30 s [INVENTED].
  Relays receive only their group's gateways, as today.
- **Assignment** (§D6): one versioned table; receivers hold the current version and the one before.
- **Deny-list:** the `vn-ca` snapshot, cm-signed. Sources: child exit (B11), operator revoke, equivocation (A4),
  decommission, a silent host (§D3). Every bus node applies it within 1 s [INVENTED] and **closes the live links** of
  a denied NodeId; today a denied peer is refused only at its next handshake. A child whose own NodeId is denied
  exits. `ca` keeps enforcing its own list.
- Versions are consecutive, so a receiver sees a gap and asks for the snapshot again; the periodic publication
  repairs silent loss. A registration that would exceed a size cap is refused (fail closed, named in the error).

### §D6 What each script node hosts, and the receiver rules that replace the TD5 interim (DQ-6)

**Hosting in M3.**

| Node | May assert |
|---|---|
| `cell-worker` | every sim-side resource of the current generation; never a subset |
| `services`, shared child | every service-side resource that is not `dedicated` |
| `services`, dedicated child | exactly its one resource |
| `plugin-host` | the plugins assigned to it; no resource principal and no script side (B12) |

Placement is by node config in M3 (`[node] dedicated = […]`, `[node] plugins = […]`, working names; the final
spelling is `spec/runtime.md`'s). A cluster of one runs all of them. A dedicated service resource listed on several
hosts gets a child on each, and its partitions spread over them. A plugin id is assigned to **one** node at a time;
other hosts that list it stand by and take over when the holder's node is deny-listed. Nothing is placed
automatically: a dedicated resource or plugin that no live host lists answers `unavailable` and `vn doctor` names
it.

**Runtime concerns considered** (runtime-architect's ground: ADR-0004 §c, §g, §h; condition c2):

| Id | Concern | Ruling |
|---|---|---|
| RA-1 | An entity carries components and timers of any sim resource and may hand off to any Cell (ADR-0004 §c.3). On a node that lacks a resource its hooks and timers would silently not run, which would make Cell placement visible to scripts (SR1) | Sim-side hosting is uniform: every cell worker is assigned every sim-side resource. `[sides.sim] areas` stays a lazy-loading hint inside the executor and never narrows the assignment |
| RA-2 | Narrowing by `areas` would save memory on nodes whose Cells lie outside | Rejected for M3: Cell leases move at run time, so the assignment would race every rebalance and handoff. Revisit with the M4 placer |
| RA-3 | `isolation = "dedicated"` exists so that co-hosted code cannot assert a principal. A dedicated resource with a sim side would either need an out-of-process sim executor (IPC every tick, not designed) or would leave its principal assertable by every cell worker | M3: `dedicated` applies to plugins and to the service side. A resource that is `dedicated` and declares `[sides.sim]` is refused at world load, with the reason. Owners split it: a dedicated service resource plus a shared sim resource that calls it. runtime-architect proposes the long-term answer before M4 (candidates: a dedicated sim executor; or a sim side with no grants of its own) |
| RA-4 | A reload changes what nodes host; a call must not be refused because a receiver heard of the change later than the sender (§5.6: mixed versions ≤30 s) | Publish before use: the cell manager, as reload coordinator, publishes assignment N and waits for the receivers' acknowledgement (bounded) before it tells nodes to switch; receivers accept N and N−1 until it retires N−1, at the latest 30 s after the switch |
| RA-5 | Honest races must not look like attacks | A refusal explained by the previous assignment inside its window, or by a lease that ended ≤8 s ago [INVENTED], is counted and raises no security event. Everything else raises `bus.assignment_denied` with rule `TD5.resource`, `TD5.actor` or `TD5.plugin` |
| RA-6 | Callers must find the node that hosts a plugin, a hook handler or a dedicated resource | The assignment is also the routing table. `auth` sends hook calls only to the node assigned the configured handler and accepts the reply only from it |
| RA-7 | Operators may want to pin shared service resources to some hosts | Deferred to M4 with the placer. The format can express a subset and receivers enforce whatever it says; M3 ships no configuration for it. The plan's acceptance "a remote script node that hosts a subset works" is met by a dedicated child and by a plugin host on a remote host |
| RA-8 | Memory, compile and reload cost per node | Unchanged: every sim node loads every sim resource, as today; each script child compiles in memory from the verified bundle (§5.17) |

**Receiver rules** (normative; they replace the interim view at `vn_bus` authorization, the store, the plugin host,
the services runtime, `egress` and the lease authority):

- **R1** A resource principal (resource, side) is accepted from node N only if the assignment lists the resource for
  N and N's role gives the side (B12).
- **R2** The cell manager never lists a dedicated resource for a shared child, nor another resource for a dedicated
  child. R1 then protects both directions without a special case.
- **R3 Entity actors.** A call that names an acting entity carries the (cell, lease_epoch) of its authority Cell.
  It is accepted only from a **direct** sender that holds role `cell-worker` and exactly that lease in the
  receiver's mirror of the cm-published lease table. A lease newer than the mirror waits ≤1 s for the delta. A nested
  call from a services node carries no entity actor (it is service-originated, P6), as the bus check already
  enforces. For a fenced operation the receiving host passes the sender and the named Cell to the lease authority,
  which checks the lease itself and takes the actor's Space from that Cell (P4).
- **R4 Players** are unchanged: a receiver exposes an acting player only from a verified receipt (P6).
- **R5** A plugin principal (egress brokering, hook and identity-provider answers) is accepted only from the node
  assigned that plugin.
- **R6** The cell manager grants partitions of a service only to nodes assigned its resource (extends the B11 role
  table).
- **R7** A script node with no assignment, or whose deployment generation differs (§D8), may assert nothing and
  gets no lease or partition.
- **R8 Order of removal.** The interim view and its start refusals stay until the signed assignment is wired (plan
  step S-2), then leave together, with the grep test. No release build ever runs a script role on another host under
  the interim view (§D7 covers the Phase 1 tests).

**Honest bound** (to restate in RES-3, security-engineer). The lease check proves that the sender is a live
authority holder; it does not prove that the named entity is in that Cell, because there is no entity directory
(W7). An escaped sim child can therefore name any entity, but only with a Cell it holds, so a fenced operation needs
the lease's active Space to be one of its Cells' Spaces and still runs at most once per (lease, epoch, slot). It
can assert every sim-side resource, no service-side resource, no dedicated resource and no player without a
receipt. Entity actors are context, never evidence; owners gate value on receipts and fenced leases. Considered and
deferred: carrying the holder's authority proof (the A3 committed link) or a holder signature on actor-bearing
calls. It would bind the actor to entities the sender holds or held, at one signature check per call, and it reaches
into authority code that is still settling; security-engineer and network-architect evaluate it for M4.

### §D7 Clock domain, and the Phase 1 scaffold feature (DQ-3, second half)

- **The same-host anchor never leaves the supervisor tree that published it** (amends ADR-0012 D2's M3 bullet). A
  supervisor forwards `ClusterEpoch` only when it came from its own `cm` child. Every process under another
  supervisor, and every `--no-supervisor` node, starts UNSYNCED and uses the cross-host exchange (ADR-0012 D6), also
  on the same machine, where δ is tens of microseconds. The anchor format stays v1: **no `host_boot_id` field and no
  boot-id comparison are built.** This removes an [ASSUMED] path, the unknown Windows and macOS source, and the two
  cases where equal boot ids lie (time namespaces; VMs resumed from one snapshot). ADR-0012 T1-T9 are unaffected:
  T8's "same-host and cross-host children mixed" is exactly this rule.
- **Cargo feature `emulated-hosts`** (off by default; a temporary scaffold, not an identity override). It has
  exactly two effects, both of which exist so that Phase 1 packages can test against real second hosts before two
  Phase 2 steps land:
  1. until cross-host time lands (plan step S-1): a supervisor adopts the reference's anchor received at host
     registration, which is correct on one machine because the monotonic clock really is shared;
  2. until the signed assignment is wired (S-2): the interim's refusal of a script role on another host is lifted.
- **Rails.** A node built with the feature refuses to start unless every bind, advertise, join and relay address is
  loopback; it registers as `emulated`, and the cell manager refuses a world that mixes emulated and other hosts; the
  version string and `vn admin status` show it; `vn doctor` fails any config that names it; release artefacts and
  the OCI image are built without it and CI checks that. **Each effect is deleted with the step that replaces it,
  and the feature is gone before the M3 exit runs (S-6), with a grep test.**
- Consequences for the test levels (plan §5): L1 hosts are real hosts on loopback and need no override for identity,
  placement or cross-host time. L2 (network namespaces, non-loopback addresses) cannot use the feature and so runs
  only unmodified binaries; it needs S-1 and S-2. Tests that need several voters before the fabric exists (WP-2
  Stage 1) use library-level fixtures of the host directory, as WP-4 does for the assignment.

### §D8 Resources and world config on remote hosts (DQ-15)

- **M3: the operator distributes; the framework verifies and refuses.** No framework process fetches code from
  another host in M3. The planner's recommendation is accepted, with these rules.
- **Two digests** over canonical forms (RFC 8785 JSON of the parsed file, so whitespace and comments do not count
  [INVENTED choice]): `config_digest` of the effective world config (environment overrides applied; node config and
  secrets are not part of it) and `lock_digest` of `resources.lock`. The lock pins every resource bundle and the
  world config pins every plugin binary; children verify each file against those pins when they load it, as they do
  today. Agreement on the two digests plus local verification gives identical code.
- **Generation.** The CA host's applied files are the reference. The cell manager logs a deployment generation
  `(g, config_digest, lock_digest)` at world start and at every accepted reload, and publishes it in membership.
  Every supervisor computes its digests (it may read config and `resources/`, never `secrets/`) and reports them at
  registration and at each reload.
- **Mismatch.** A host whose digests differ hosts nothing (R7). `vn admin status` and `vn doctor` show
  "deploy mismatch (have …, want …)". It is an operator error, not a security event.
- **Reload across hosts:** the operator syncs the files to every host with any tool, then runs `vn admin reload`.
  A new generation becomes current only when **every live script host** reports it; otherwise the reload is refused
  with the list of lagging hosts and nothing switches. Then RA-4 applies. A host that joins with another generation
  waits under R7 and blocks nobody.
- **Deployment bundle (tooling, S-4; SHOULD).** `vn deploy pack` writes `vndeploy/1` [INVENTED]: the world config,
  `resources.lock`, the resource bundles, plugin binaries and manifests, and a manifest with WorldId, generation and
  a SHA-256 per member; never secrets or node config; DSSE-signed with the operator build key (§5.7).
  `vn deploy apply` verifies the signature against the key pinned at enrollment, unpacks into a new directory,
  switches atomically and refuses a lower generation without `--allow-rollback`. Transport stays the operator's
  (D3). The digest rule above does not depend on this tool: integrity never rests on the transport.
- **Not distributed by the framework:** secrets (`secrets/plugins/<id>/` must exist on each host that lists the
  plugin) and node config. Client bundles are unchanged (`assets` behind `front`).
- **Later (M4 or M5):** a content-addressed pull over the bus with the same digests, and a rolling `vn deploy`.

### §D9 Attack and failure cases

| Case | Outcome |
|---|---|
| Join bundle stolen before use | Without `--host-key`: a rogue host with R_h until noticed; the real join then fails loudly (token consumed) and the operator revokes the HostId. With `--host-key`: useless. MUST for core roles (§D3) |
| Bundle or request observed in transit, or at the terminating agent | Nothing usable: the secret is never sent and the MAC covers the CSR |
| Agent of a remote host compromised | It mints child certificates within R_h, reports false exits for its own host, withholds artefacts from its own supervisor and hands sockets to its own children: that host's role set is lost (new residual RES-27). It cannot exceed R_h, name another host's NodeIds, forge a cm-signed artefact or read a sibling's secrets. Seen in the issuance log and by the rate caps. Recovery: revoke the host |
| Agent of the CA host compromised | It can drop or delay enrollment and inbound links (availability) and sees preambles and source addresses. It mints nothing (empty grant) and cannot hijack an enrollment |
| Escaped script child on a remote host | No socket, no channel to the agent; the supervisor relays a CSR only for the child's own NodeId; bounded by R1-R5 |
| Machine on the cluster network that is not a member | Closed at the agent before any child reads a byte. During an enrollment window it reaches the agent's TLS and one small decoder, rate-limited |
| On-link address spoofing (H6) | It passes the source filter, reaches the target's TLS and fails mTLS. Bound: handshake attempts against roles that the spoofed host may link to |
| A host advertises someone else's address | Never listed: the dial-back must complete mTLS as that host |
| Replay of an old membership, assignment or deny-list | Refused by version at any consumer that saw a newer one; a restarted consumer takes its first snapshot from its authenticated link to the cell manager |
| A node asserts a resource it hosted before a reload | Refused once N−1 retires (≤30 s); receivers use their own copy of the table, never the sender's claim |
| Host key copied, or a disk image cloned | One live session per HostId: the second registration is refused and raised; the renewal chain exposes a quieter copy |
| Agent crash | New links, renewals and remote spawns pause ≤2 s; established links continue |
| A remote host dies | Its leases are fenced and swept (6-8 s, ADR-0003 §D13); its voters are replaced by re-seed; its child NodeIds are deny-listed after 10 min; it rejoins under new NodeIds without operator action |
| The CA host dies | No enrollment, issuance or renewal; running children continue until a restart or 24 h. In M3 the control plane is down too (one voter): RES-28 |
| `ca` unreachable for longer than a third of the certificate lifetime | Host certificates expire; hosts re-enroll. The lifetime is configuration, capped at 24 h |
| Wall clock of a joining host is wrong | The enrollment error names the skew; certificates are back-dated 60 s (T13) |
| Files differ on one host | That host hosts nothing (R7); a reload waits for every live script host |
| The scaffold feature reaches production | Start refused off loopback; the cell manager refuses mixed worlds; `vn doctor` fails; not in release artefacts |

### §D10 Scope rulings recorded with this ADR (DQ-8; normative text in contracts revision 4.6)

- **(a) Cell-manager voters:** an M3 world runs one voter. The ConsensusLog Raft network, `vn cluster voters` and
  `transfer_leader` are built and chaos-tested with 3 voters at the Raft-adapter level; adding a voter to a world is
  refused outside an experimental switch. Leader-change handling of leases, the time reference and the placer is
  M4. Honest limit: RES-28.
- **(b) Windows:** the M3 exit gates on Linux x86_64. The host agent, distributed nodes and plugin hosts on Windows
  are not M3 exit items; a Windows node refuses `--join` and a cluster listener until they are built.
- **(c) Copy-seam prototype (RES-2):** not an M3 exit gate; it gates the start of M4 layer work.
- **(d) Planned moves:** `store` is an M3 exit item; `auth` ships in M3 once its session table is in the store, and
  is reported, not gated.
- **(e) "Both modes"** for Attacks C, E′ and F, and the third configuration for F.
- **(f) Measurement protocol** and the split of the M3 exit into a functional and a capacity part.

## Consequences

- **Positive.** The supervisor loses its last network duty. A remote host's blast radius is its enrolled role set,
  and the host beside the CA can mint nothing. `ca` is reachable across hosts only by authenticated agents.
  Enrollment has no bearer secret on the wire. Tests on one machine use real hosts and the real identity, placement
  and time paths. TD5 gets one table that both authorizes and routes.
- **Negative.** One more process and one more own identity per host. Every cross-host connection setup takes two
  descriptor hand-offs. Reloads across hosts are all-or-nothing and depend on the operator's file sync. Dedicated
  isolation is narrower than the manifest field suggests (RA-3). An M3 distributed world is not highly available
  for its control plane (RES-28). Entity actors stay asserted context (§D6 "Honest bound").
- **Revisit if:** the agent must parse more before authentication (then split it, option 6b); owners need a
  dedicated sim side (RA-3); measurements show that one control connection per node to the cell manager is too many
  at 50k (plan §8: the link mesh is an M4 risk); operators need replication across hosts they declare co-located;
  Windows server nodes are built (H5).

### Contract deltas (applied in `spec/contracts.md` revision 4.6)

§0 (host, host agent, CA host); §3.1 role `host`, the edge list, TD3 (the agent brokers links), TD4 (own identity for
`host`), TD5 (replacement rules, pointer); §3.2 (distributed mode with an agent; one cell-manager voter in M3); B6
(bus RPC); B11 (host grant; issuance through the spawn path; silent hosts); §4.1 (`vn-storeclient`, test crates,
`vn cluster nodes|relays`, `vn deploy pack|apply`); §5.6 (deployment generation); §5.7 (host key and certificate;
the enrollment secret is never sent); §5.15 (measurement protocol); §6 M3 row (functional and capacity exit, both
modes, Linux gate, RES-2 gate); §9 (human items; RES-2, RES-3 wording; new RES-27, RES-28).

### Remaining for implementers (each with a fail-first regression test)

1. **network-architect (Phase 0):** `spec/net.md` "M3" and ADR-0002's M3 revision carry the layouts of §D3-§D5
   (preamble with a connection kind, enrollment request with token id and MAC, host register with dial-back,
   allocate, issue, exit with ring bytes, renew chain, the three artefacts, the lease-table mirror for R3), the
   link matrix as one table in `vn-bus`, the own control connection of §D4.6, and "bus RPC" in §D9. ADR-0012: apply
   §D7 (anchor v1 stays; F6 loses "anchor v2 with boot id").
2. **server-engineer, WP-1:** role `host` and `ChildKind::Host`; the agent's sandbox row, identity and self-test;
   the supervisor's socket-less filter; both providers behind one supervisor path; grant checks in `ca` and `cm`
   (a script-only host never gets a core certificate; an exit report for a foreign NodeId is refused); empty grant
   on the CA host; enrollment per §D3 (wrong root refused before anything is sent; MAC mismatch burns the token;
   outside a window nothing is answered); accept-path filters (a)-(e) each with a refusing test; dial-back; one
   live session per HostId; silent-host deny; renewal for agents and children (lifetime 120 s in a test config);
   `ca` refuses `--no-supervisor`.
3. **server-engineer, WP-4 and S-2:** the assignment table and R1-R8; `check_caller` by role; the lease-table
   mirror at services nodes and plugin hosts; publish-before-use in the reload coordinator; `dedicated` with a sim
   side refused at load; plugin stand-by; removal of the interim with the grep test.
4. **server-engineer, WP-5:** `egress` per script host; the dedicated plugin child; a plugin host on a remote host.
5. **tooling-engineer, S-4:** `vn doctor` checks (scaffold feature, cluster listener on a public address, shared
   boot id, one ConsensusLog voter in a distributed world, core and script roles on one remote host as
   information, deploy mismatch, host certificate expiry, a script host without `egress`); `vn deploy pack|apply`;
   the release check that the scaffold feature is absent.
6. **security-engineer, S-5:** threat-model rows for the agent, enrollment and the artefacts; RES-27, RES-28 and
   the RES-3 restatement; fuzz targets for the preamble, the enrollment request and the three artefact decoders;
   events `node.host_duplicate`, `node.issue_rate`, `node.renew_fork`; review per condition c1.
7. **runtime-architect:** condition c2; the node-config and manifest spellings of §D6 in `spec/runtime.md`; the
   RA-3 proposal before M4.
8. **qa-engineer, WP-6:** the L1 launcher uses real hosts (no identity override); the fault proxy keeps the
   dialler's source address (bind before connect), or filter (a) rejects proxied links; the grep tests of §D6 R8
   and §D7 in the exit suite.

## Revision history

- 2026-12-03 (chief-architect, wave 8): first issue, Accepted with conditions c1 and c2. Rules DQ-1, DQ-3, DQ-5,
  DQ-6, DQ-15 and the cross-cutting parts of DQ-2, DQ-4 and DQ-8 of `../handoff/wave8/M3-plan.md`; that file's
  "Rulings" section maps every DQ to its decision and the package it unblocks.
