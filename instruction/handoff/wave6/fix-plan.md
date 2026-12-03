# Wave 7 fix plan (orchestrator, 2026-12-02)

Sources: `R1-code-review.md` (W6code-1…26), `R2-security-review.md` (W6secu-1…16), the authority brief
(`../wave4/authority-amendments.md` §9 + A2 leftovers), QA5's P2, and the routed items in
`../wave4/integration-needs.md`. Builds wait until C: has ≥ 5 GB free (human is freeing space); design rulings run now.

## Step 0 — rulings (docs only, no builds; dispatched 2026-12-02)

chief-architect (T3, with runtime-architect input written into ADR-0004/0006): W6secu-3 (bind a receipt's event to its
declaring ResourceId: wire/verifier change to P6), W6secu-1 + W6code-11 (where the idempotency claim sits, per-resource
quotas, sizing, horizon for "not run"), W6secu-10 (TD5 interim gate), W6secu-2 (acting-player rule for plugin calls),
W6secu-7 (one canonical argument spelling), W6secu-8 (`required` hook switch + `auth.hook_unconfigured`), W6secu-16
(ADR-0007 residual renumbering, `op_digest` delimiters, response-key pinning), F1's open decision (auth while the
services child is down), W6code-26 (bus ALPN `vn-bus/2`), the receipt key-set freshness rule (W6secu-11).

## Step 1 — fix groups (disjoint paths; dispatch when C: ≥ 5 GB)

| Group | Owner | Paths | Items |
|---|---|---|---|
| G1 authority | server-engineer (A3) | vn-repl, vn-cell-worker, vn-cell-manager (authority/walk), vn-bus frame/authority, vn-proto, vn-gateway/authority.rs | QA5 P2 first; rev 4.3 §9; A2 leftovers (gateway AuthorityView, H6-3/4/5, step 5, per-entity Commit); W6code-1 (drain accepts spawns), W6code-3 (walk Broken forever), W6code-16 (C6 refusal of an honest Cell), W6code-19 (ARRIVING checkpointed), W6code-20 (edge Commit target lease), W6code-26 (ALPN) |
| G2 lease/clock | server-engineer | vn-services/src/fence.rs, vn-cell-manager lease-surrender handler + fence host, vn-types time | W6code-2 (lost lease surrender), W6code-12 (P4 expiry never journaled), W6code-23 (`observe_horizon(MAX)`) |
| G3 sessions/restore | server-engineer | vn-server (roles/auth, backup, supervisor, child, front), vn-auth, vn-front, vn-ca, vn-mgmt, tools/vn-cli/src/backup.rs | W6code-4/5 (restore order, marker, real test), W6code-6/7/8 (sessions.snap on new boot, JoinService rebuild, stable PlayerIds), W6code-9 (connect-token key rotation at the edge), W6code-10 (two children dying together), W6code-18, W6code-22, W6code-24 (admin kick), W6code-25 (plugins ready), W6secu-15 (restore keys/age/memory) |
| G4 receipts/services/plugins | server-engineer (T3, security-sensitive) | vn-receipt, vn-services (except fence.rs), vn-server roles/services + scripts/calls + plugins + receipts, vn-gateway (receipt minting), vn-plugin-host, sdk/templates/plugin-*, store idem | per step-0 rulings: W6secu-1/W6code-11, -2, -3, -4, -7, -8, -9, -11, -12, W6code-13 |
| G5 seclog/tooling/QA | scripting- or tooling-engineer + qa-engineer | core/vn-seclog, tools/vn-cli doctor, runtime-luau vm.rs (backstop), tests/**, tools/ci, .github | W6secu-5/6 (catalogue, audit rule, source-scan test), W6code-21, W6secu-13, W6secu-14, W6code-14 (exit suites in an automated/nightly gate), W6code-15 (loss oracle vs stuck handoff), S1's pending verification, simstress acceptance run (quiet host) |

Then: full gate + exit suites (QA), fuzz smoke incl. fz07/fz27/FZ-34/35 (security-engineer, needs disk), re-review of
the MAJOR findings by a different T4 reviewer, checkpoint commit. Then the rest of M3.

## Step 0 rulings (chief-architect, T3, 2026-12-02)

Binding text: `spec/contracts.md` revision 4.4 (TD5 interim, B1 note, B12, P3, P6, P8, J3, register), ADR-0004
revision 4.3, ADR-0006 revision 4.3, ADR-0007 revision 1.1; Q-046 (closed) and Q-047 (numbers to measure). Every
regression test below must fail on the current tree before its fix and pass after it, and the report names that
failing run. No GTA VI fact is involved; every number is [INVENTED] (Q-047).

**One bus break.** ALPN `vn-bus/2` (R0-10), `Receipt` v2 inside `ClientBatch` items and `ServiceCall` (R0-1),
`ServiceCall` + `idem` (R0-2): bump each changed body's `ver`, no N−1 reader (B1 exception before the first release).
network-architect records the rows in `spec/net.md` N-A1. **File split inside `core/vn-bus`:** G1 owns `tls.rs`, the
frame and the authority messages; G4 owns `msg/common.rs` (`Receipt`), `msg/service.rs` and `check_caller` in
`msg/mod.rs`. **Routing correction:** W6secu-8 touches `roles/auth.rs`, `hooks.rs`, `hook_lane.rs`, `child.rs` and
`config.rs`, which are G3's paths: give R0-5 to G3 (the doctor check to G5), not G4.

### R0-1 W6secu-3: a receipt names its declaring resource (G4)

- **Behaviour.** (a) Package rule at world load: every schema id a resource R declares (`events.json`, `schema.json`)
  is `<ns>:<name>/<interface>.<item>` with `<ns>-<name>` = R, no `@version`, and no id occurs twice in the world;
  otherwise R is refused (production: start or reload refused; dev: load error). (b) The gateway registry drops any
  event that breaks (a) and never mints for it (logged error, counter). (c) Receipt v2 and envelope v2 exactly as
  ADR-0006 revision 4.3: `resource` field filled from the registry key (`ev.resource`), `event_type` ≤160 B, domain
  `vn-bus/receipt/v2\0`, version byte 2, `MAX_RECORD` = 512. (d) Verifier: `P6.resource` check after the signature;
  the expected event type is mandatory for spends (a separate spend-expectation type whose event is `&str`);
  `Verified` carries `resource`. (e) Node `@vinetwork/receipt` mirrors (c)-(d), `verify` throws without `eventType`,
  exposes `resource`; README "What it checks" and "What your backend must do" updated; vectors regenerated. (f)
  `vn idl lint`: `attest` `max-bytes` ≤512; package rule for resource packages (vn-cli `typings.rs` already has it).
- **Code sites.** `core/vn-bus/src/msg/common.rs:192-239`; `runtime/vn-receipt/src/{lib.rs,envelope.rs,mint.rs,verify.rs}`;
  `server/vn-gateway/src/gateway.rs:1203-1257`, `scripts.rs:40-54`; `server/vn-server/src/resources.rs` (load);
  `runtime/vn-runtime-core/src/schema.rs` (one helper `package_resource(schema_id) -> Option<ResourceId>` used by all);
  `server/vn-services/src/script.rs` (`verify_receipt`); `server/vn-plugin-host/src/host.rs:1958-1969` and its gate;
  `sdk/receipt/{src/index.ts,README.md,vectors,test}`; `tools/vn-idl` lint; doc comment `sdk/api/types.wit:78-79`.
- **Regression tests.** R2's attack end to end: resource B declares its own `client->sim` event with `attest
  audience=service:test-prim/vault`, a bot emits it, B's sim calls the `receipt=` method → refused `P6.event` (vn-it
  prim fixture plus a second resource). B declaring an event id in A's package → world load refused (resources.rs
  unit, helper unit). A correctly signed v2 receipt whose `resource` differs from its package → `P6.resource` (Rust
  unit and Node vector). A v1 envelope → `P6.malformed`. Worst-case envelope encodes ≤1,024 B. Gateway registry
  drops a foreign-package event (vn-gateway unit).

### R0-2 W6secu-1 + W6code-11: P3 (G4)

- **Behaviour** (contracts P3; ADR-0004 revision 4.3 item 1). Remove the durable claim of attempt-0 CallIds. Carry
  `opts.idem` as `ServiceCall.idem: Option<IdemKey ≤64 B>` (absent when it equals the CallId). In the services runtime
  the owner-key claim is an async admission step **after** service and method lookup, `callers` and grants, argument
  validation (R0-4), the partition-holder check, receipt spend and `receipt-bind`, and P4 admission, immediately before
  the turn; scope (calling resource, target service, key). Per calling resource: token bucket (Q − 1,000)/H per s,
  burst 1,000, excess answered at once with a non-retryable `unavailable`; `Seen` → new non-retryable code
  `DUPLICATE` (`svc.idem_replay`), surfaced to scripts as the appended `call-error` case `duplicate` (`@vn open`, add it
  to the unreleased 0.2.0 train and relock); `Full` → that resource only (`svc.idem_full`, ≤1/min per resource). A
  claimed call answered "not run" before its turn started (queue deadline, partition lost) sends a release to the store
  before the answer. A partition lost before a queued CallId call started answers it `NotHolder`. The store's table
  is per calling resource (quota `idem_keys`, horizon `idem_horizon_h` from world config `[resources.<r>]`, world cap
  on the sum), group-commits claims and releases (≤2 ms or 256 records, one `sync_data`, KV priority), keeps releases,
  and is included in `vn backup`/restore.
- **Code sites.** `server/vn-server/src/roles/services.rs:632-765` (`call`, `claiming`, `poll_claims`);
  `server/vn-server/src/scripts/calls.rs:180-236`; `core/vn-bus/src/msg/service.rs:22-53`; `server/vn-services/src/
  script.rs` (submit pipeline, `ctx.idem` at `:1169` from the carried key); `server/vn-server/src/idem_lane.rs`;
  `server/vn-store/src/idem.rs` (scope, per-resource quota, release record, batch); `server/vn-server/src/backup.rs`;
  `sdk/api/services.wit` (`duplicate`); KV and lease hosts refuse an owner `idem` (`invalid-arguments`) until they
  implement the rule.
- **Regression tests.** 300,000 CallId calls leave the store table empty (fails today: the table fills). Unauthorized,
  unknown-method, invalid-argument, receipt-refused and fence-refused calls with an owner key claim nothing. A hostile
  resource driving owner-keyed calls at 10× its rate: its excess answered `unavailable`, another resource's owner-keyed
  calls all accepted, the table never full. Same owner key under two CallIds → second `duplicate`, also after a
  services-child kill and after a partition handoff; CallId retry (attempt 1) after a kill → `BehindDedupeWatermark`.
  A queued owner-keyed call that hits its deadline before starting is released (a retry runs). Claims survive a store
  kill and a backup/restore round trip.

### R0-3 W6secu-2: the acting player at plugins and services (G4)

- **Behaviour** (contracts P6 "Evidence"; ADR-0004 revision 4.3 item 2). New `Verifier::evidence(&self, envelope,
  bound_gateway, asserted_player, now)`: decode v2, world, fresh key set, signer key, strict signature, resource
  rule, bound gateway, `exp`, lifetime, digest; no audience, event, issued-before-start or single use; no state. The
  plugins node (`request_of`) and the service runtime set `ctx.player`/`ctx.session` only from a passed spend
  (`receipt=` functions) or evidence check whose player equals the asserted actor; otherwise both are `None`. Failed
  signature, world, resource or digest → `val.attest_invalid` rule `P6.evidence`; expiry → counter only; a foreign
  audience is no event (fixes W6secu-6's false `val.attest_invalid` on honest carried receipts). The template's
  `acting_player` is split: mutating functions use `ctx.attested` and declare `receipt=`; `ctx.player` is documented
  as evidence for reads. The m3 fixture's garage `park`/`take` declare `receipt=` so the test's claim becomes true.
- **Code sites.** `runtime/vn-receipt/src/verify.rs`; `server/vn-server/src/plugins.rs:793-820, 932-990`;
  `server/vn-services/src/script.rs:1079-1154`; `server/vn-server/src/scripts/calls.rs:185-216` (unchanged
  semantics, comment: the actor is a claim the receiver verifies); `sdk/templates/plugin-rust/src/lib.rs:97-100` and
  `sdk/templates/plugin-cpp`; `tests/vn-it/fixtures/plug` WIT, `tests/vn-it/tests/m3_plugins.rs:9,300`.
- **Regression tests.** R2's attack: a sim script with a `plugin:` grant passes a hand-built envelope naming another
  player with a zero signature → the plugin sees no player, `P6.evidence` logged (plugins.rs unit; vn-it m3
  negative). An honest receipt of another audience carried to a non-`receipt=` service method → player set, no
  security event. An expired carried receipt → stripped, no event. The first `receipt=` plugin call after a plugins
  restart is W6code-13's test (G4, same files).

### R0-4 W6secu-7: one argument spelling (G4; scripting-engineer reviews the validator change)

- **Behaviour** (ADR-0006 revision 4.3 §8; ADR-0004 revision 4.3 item 3). Script-wire validators accept only the
  camelCase of the WIT name, at every depth; the services runtime hands the handler the validated value; `receipt-bind`
  paths are canonicalised when declarations load and `get` has no fallback spelling. The wire decoder's existing
  refusal of repeated and unsorted keys stays.
- **Code sites.** `server/vn-services/src/script.rs:422-489` (`known`, `values`, what reaches the handler);
  `runtime/vn-idl-ir/src/validate.rs:462-492` (a spelling mode; script-wire callers use camelCase only);
  `runtime/vn-runtime-core/src/receipt.rs:110-140`; the gateway and sim-executor event validators that read
  `vn-events/1` records.
- **Regression tests.** `{toAccount, "to-account"}` → `invalid-arguments` (fails today: accepted, handler sees both);
  `{"to-account"}` alone → `invalid-arguments`; a nested record field in WIT spelling → refused; a `client->sim` event
  with a WIT-spelled multi-word field → `val.idl_reject`; `receipt-bind(p.to-account = …)` still binds `toAccount`.
  FZ-35 corpus gains these cases (security-engineer).

### R0-5 W6secu-8 + F1: the configured connection hook (G3; doctor in G5; seclog type in G5)

- **Behaviour** (contracts J3 "Configured"; ADR-0004 revision 4.3 item 4). `world.toml` `[connection] hook =
  "<resource>" | "plugin:<id>" | "none"`, `fail = "closed" | "open"`. Start and reload refuse: a named resource not
  in `load`, without a service side or without the `connection.hook` approval; no key while a loaded resource
  requests `connection.hook`; a `[resources.grants]` key that names no loaded resource or an unknown capability.
  `auth` receives `[connection]` in its spec and decides "configured" from it; the hook lane's `NotConfigured` counts
  as a failure when a handler is named; with `none` `auth` never calls the lane and emits `auth.hook_unconfigured`
  (info, audit, rule `J3`) at start and per config reload. Only the named resource's service side may register
  `connection.onRequest`/`onWaitlist`. `vn doctor` check `connection.hook` (fail / warn on `fail = "open"` / info on
  `none`).
- **Code sites.** `server/vn-server/src/config.rs:68+` (`WorldFile`), `resources.rs:51-63` (grant validation),
  `hooks.rs:75-105, 193-205`, `hook_lane.rs`, `roles/auth.rs`, `child.rs` (auth spec), `server/vn-auth/src/join.rs`
  (fail policy from config); the runtime's hook-registration guard (`vn-runtime-core`, `connection.hook`);
  `tools/vn-cli/src/doctor*.rs`; `core/vn-seclog/src/catalogue.rs` (`auth.hook_unconfigured`).
- **Regression tests.** Misspelled grant key → start refused (fails today: admitted with a WARN). Named handler not
  loaded → start refused. Child layout, hook named, services child killed → joins answer `retry` until it is back;
  `hook = "none"`, services child killed → joins still admitted (fails today: `retry`), one `auth.hook_unconfigured`
  at start. A second resource registering `connection.onRequest` → refused. Doctor fixtures per case.

### R0-6 W6secu-9: side follows role (G4)

- **Behaviour** (contracts B12). `check_caller` refuses a side that none of the sender certificate's roles gives
  (`cell-worker` → sim, `services` → service; a gateway → client only), `bus.assignment_denied` rule `B12`; the
  services runtime's `callers=self-sim|self-service` reads the bound side.
- **Code sites.** `core/vn-bus/src/msg/mod.rs:414-488`; `server/vn-services/src/script.rs` (caller kind).
- **Regression tests.** A `services` sender asserting `sim`, a `cell-worker` asserting `service`, a plugin host
  asserting either → refused; a node holding both roles may assert either; `callers=self-service` from a sim child →
  `not-permitted`.

### R0-7 W6secu-10: TD5 interim guards (G4 now; replacement before the gate)

- **Behaviour** (contracts TD5 "Interim"). While `ScriptAssignment` grants every resource to every script node, the
  world refuses to start with `isolation = "dedicated"` on any resource or plugin (today parsed and silently ignored),
  with a script child hosting a subset of its side's resources, or with script roles joining from another host; each
  refusal names TD5. The replacement (cm-signed per-node assignment; entity actors carrying their authority Cell's
  `(cell, lease_epoch)`, checked against the lease view and used by P4 admission for the actor's Space) is a separate
  work item for server-engineer with network-architect (bus type), due before any guard is lifted and at the latest
  at the M3 exit.
- **Code sites.** `server/vn-server/src/roles/services.rs:233-301`; `runtime/vn-runtime-core/src/manifest.rs:136-143,
  728`; `server/vn-server/src/resources.rs`, `plugins.rs:190-200`; the `run --roles/--join` path.
- **Regression tests.** A world with a `dedicated` resource → refused at start with a TD5 message (fails today:
  starts); a joining script node from another host → refused.

### R0-8 W6secu-11: key-set freshness (G4, with W6secu-4 in the same files)

- **Behaviour** (contracts P6 "Key-set freshness"; ADR-0006 revision 4.3 "Key sets"). `version` = signing instant in
  UTC ms, strictly increasing (`max(prev + 1, wall_ms)`, already persisted); `auth` re-signs at least every 60 s and at
  once on announce, expiry or revocation. Verifiers refuse at install a set not newer than the installed one or older
  than 10 min; `ReceiptError::KeySetStale` (`P6.keyset_stale`) while the installed set is older than that. Node:
  `maxAgeMs` (default 600,000, ≤3,600,000), `minVersion` input, installed version returned for persistence.
- **Code sites.** `server/vn-server/src/receipts.rs` (`KeySetAuthority`: periodic re-sign); `runtime/vn-receipt/src/
  keyset.rs` (doc), `verify.rs` (`install`, `verify`, `evidence`); `sdk/receipt/src/index.ts`, README, vectors.
- **Regression tests.** A validly signed set 11 min old → refused at install (fails today: accepted); an installed set
  aged past 10 min → receipts refused `P6.keyset_stale`; a restarted Node verifier given `minVersion` refuses an older
  set; with no key change `auth` still sends a newer version within 60 s.

### R0-9 W6secu-16: ADR-0007 (documents done)

- Done in ADR-0007 revision 1.1: residuals renumbered RES-21..RES-26 (register reserves them); every "‖" input is
  length-framed (`F`), `op_digest` included; no trust on first use of the response key (K_r in every login,
  enrollment, recovery and OIDC challenge; invites carry the fingerprint; old-key-signed rotations). Implementation and
  the §D16 vectors land with slice D (M5). security-engineer updates the threat-model "Id note" row and the MT pointer
  row's review note.

### R0-10 W6code-26: bus ALPN (G1)

- **Behaviour.** `ALPN = b"vn-bus/2"` on both ends, no `vn-bus/1` fallback (`spec/net.md` N-A1 already rules it); a
  `vn-bus/1` peer fails the handshake (`AlpnMismatch`) and never parses a frame. Confirmed as a clean break (B1).
- **Code sites.** `core/vn-bus/src/tls.rs:4, 33-34, 171, 180, 289-290, 348`.
- **Regression tests.** A client offering only `vn-bus/1` is refused at the handshake; two `vn-bus/2` ends connect.
