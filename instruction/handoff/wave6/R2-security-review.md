# R2 security review, wave 6 (`8d4af0a..69956f9`) — final report

Reviewer: security-engineer, T4 (fable/xhigh), label R2-security-review-w6, 2026-12-02. Saved by the orchestrator from
the agent's final message (its harness forbade writing report files). Everything below is from reading the committed
source at `69956f9`; every runtime check is marked "not run — pending" (C: was full; no builds were possible).

**Verdict: not accepted for the M2 exit on P3, P6 and P8 — four MAJOR findings, two of them reachable by any installed
resource without a VM escape.**

## Incident note

A fuzz command of this reviewer expanded script-local variables to empty strings in WSL's outer shell and ran as
`cp -r /. ~/r2/`, copying the vn-build rootfs (≈32 GB incl. all target dirs). It filled C: to 0 bytes at ~01:16 on
2026-12-02 and crashed processes in vn-build. The orchestrator deleted `~/r2`.

## Summary

- MAJOR: W6secu-1 (durable idempotency table fills under ordinary load, then refuses every service call for 25 h),
  W6secu-2 (a script forges the acting player towards plugins with a hand-built, unsigned receipt), W6secu-3 (a
  resource can mint valid receipts for another resource's service or plugin by declaring a look-alike event),
  W6secu-4 (a dead gateway's receipt key is never revoked).
- Twelve MINOR findings (W6secu-5..16).
- Every Rust Ed25519 verifier uses `verify_strict`; the Node verifier's weak-key handling is equivalent. No
  memory-safety finding in the plugin host or SDK unsafe code read.
- W3secu-2 closed. W3secu-5 still open and now also covers the `plugins` child.
- Threat model: 80 lines added, none changed.
- Not done: fz07/fz27 build and replay; line-by-line review of the lease authority state machine and the authority crates.

## Findings (most exploitable first; paths under `F:\vinetwork\`)

**W6secu-1 [MAJOR] `server/vn-server/src/roles/services.rs:703` — idempotency claim before any check, in one small global table.**
- Problem: every first attempt naming a registered service takes a durable claim before `submit` checks method, caller
  ACL, arguments or receipt. The table holds 262,144 keys for 25 h and a full table refuses all new calls
  (`server/vn-store/src/idem.rs:31-33,176-181`).
- Attack: none needed. 2.9 service calls/s fills it permanently; one player at a 4/s client event whose sim handler calls
  a service fills it alone in ~18 h; a hostile resource in minutes. The outage survives restarts.
- Fix: claim after authorization and validation; per-resource quotas; size from the call rate; short horizon for calls
  answered "not run"; batch the fsync.

**W6secu-2 [MAJOR] `server/vn-server/src/scripts/calls.rs:186-216` — forged receipt makes the acting player at plugins.**
- Problem: `opts.receipt` is plain bytes (`sdk/api/types.wit:82`). The runtime decodes it without verifying and sets
  `actor = Player(r.player)`. The bus admits the player on field equality only (`core/vn-bus/src/msg/mod.rs:469`).
  `request_of` copies it to `ctx.player` (`server/vn-server/src/plugins.rs:932`). The plugin host verifies receipts only
  for `receipt=` functions (`server/vn-plugin-host/src/host.rs:1939-1969`).
- Attack: a resource with any `plugin:` grant builds an envelope naming a victim's PlayerId with a zero signature and
  calls a granted function. The shipped template trusts it (`sdk/templates/plugin-rust/src/lib.rs:99`,
  `ctx.attested…or(ctx.player)`), so it can list or take any player's vehicles.
- Fix: the plugins node sets `ctx.player`/`ctx.session` only from a receipt it verified (signature, bound gateway, `exp`;
  any audience, no spend), else strips them. Fix the template and the m3 fixture comment.

**W6secu-3 [MAJOR] `server/vn-gateway/src/gateway.rs:1240` — receipt event type is not bound to the declaring resource.**
- Problem: the registry is keyed by (resource, event name) (`server/vn-gateway/src/scripts.rs:30`); names are unique
  only within a resource (`runtime/vn-runtime-core/src/schema.rs:305`); the signed receipt carries the bare event name
  and a resource-chosen audience (`core/vn-bus/src/msg/common.rs:196-238`).
- Attack: resource B declares a `client->sim` event with A's event id and `attest audience=service:A/orders` (or a
  plugin audience); B's client script emits it from every player's PC with chosen fields; the gateway signs; B's sim side
  calls A's `receipt=` method, which passes audience, event, player and `receipt-bind`. B must be an admitted caller —
  exactly the case receipts are meant to make safe.
- Fix: refuse duplicate event ids and foreign packages at world load; sign the declaring ResourceId into the receipt and
  check it at the verifier.

**W6secu-4 [MAJOR] `server/vn-server/src/receipts.rs:228-275` — no receipt-key revocation.**
- Problem: `KeySetAuthority` has `announce` and time-based `expire` only; the deny-list handler lingers sessions but
  leaves the keys (`server/vn-server/src/roles/auth.rs:1391`); a window of up to 49 h is accepted.
- Attack: a compromised gateway announces a key it holds; after it is killed the key still signs receipts owner backends
  accept for any player (`https:` verifiers have no bound-gateway check). RES-4's "≤ 60 s revocation" does not hold.
- Fix: drop a node's keys on deny-list and re-sign at once; cap the window at rotation plus overlap; refuse weak keys in
  `announce`; rate-limit announces.

**W6secu-5 [MINOR] `core/vn-seclog/src/catalogue.rs`, `server/vn-plugin-host/src/host.rs:44` — emitted events lost.**
`svc.idem_full`, `svc.idem_replay`, `val.fence_refused` are not in the writer's catalogue (refused). The plugin host's
eight events go to target `vn_security` without a `type`; the bridge routes only `vn::security` and `security`
(`core/vn-seclog/src/bridge.rs:30`). Fix: add the types, move the plugin host to catalogue types, make the
"every type is catalogued" test a source scan.

**W6secu-6 [MINOR] `core/vn-seclog/src/writer.rs:630,820` — aggregation and quotas can hide the important record.**
Key is (type, subject) without `rule`, so a first `P6.audience` hides a later `P6.signature`/`P6.bind` for 10 s; audit
and high-severity types share the 200/s and 1 GiB/day budget with floodable types; no store copy of audit families yet;
honest carried receipts at non-`receipt=` methods raise `val.attest_invalid` (`server/vn-services/src/script.rs:1141`).
Fix: the audit rule now in threat-model §9.

**W6secu-7 [MINOR] `server/vn-services/src/script.rs:453-469` — both spellings of a parameter accepted.**
A call carrying `to-account` and `toAccount` validates/bind-checks the first while the handler receives both. Fix:
refuse the duplicate at top level; hand the handler canonical arguments.

**W6secu-8 [MINOR] `server/vn-server/src/hooks.rs:80` — "configured hook" fails open on operator error.**
A misspelled grant key or a resource missing from `load` gives `NotConfigured`; every identity is admitted with only a
WARN, even with `fail = closed`. Fix: a `required` switch, a `vn doctor` check, an `auth.hook_unconfigured` event.

**W6secu-9 [MINOR] `core/vn-bus/src/msg/mod.rs:460` — `ctx.side` not bound to the sender's role.** A sim child can
assert the service side and pass `callers=self-service`. Fix: bind side to role.

**W6secu-10 [MINOR] `server/vn-server/src/roles/services.rs:233-301` — TD5 interim.** Any script node may assert any
resource and any entity; lease calls check only `hosts_resource` (`core/vn-bus/src/msg/mod.rs:353`); one escaped child
can acquire, release or use any lease. Acceptable only while every script child hosts everything. Gate: before
dedicated isolation or M3.

**W6secu-11 [MINOR] `runtime/vn-receipt/src/keyset.rs:104` — key sets carry no freshness.** A restarted verifier
accepts any older signed set. Fix: `version` = signing time in ms contractually; refuse stale sets; persist the highest
version in backends.

**W6secu-12 [MINOR] `server/vn-server/src/sandbox.rs:1088` — plugin worker hardening.** The worker keeps unconditional
`mmap`/`mprotect` for life (offer a seal after load); the supervisor does not rate-limit `PluginSpawn`
(`server/vn-server/src/supervisor.rs:1253`); the `plugins` child reads all of `resources/` (line 252), widening W3secu-5.

**W6secu-13 [MINOR] `tools/vn-cli/src/doctor/secrets.rs:196-246` — doctor heuristics.** Public words override strong
names (`cert_password`, `verify_token` pass); values starting `/`, `$`, `~` pass as references; no detection of
`password=` inside DSNs, `Authorization` values or webhook URLs; `env.secrets` inspects the doctor's own shell, not the
world's processes (`tools/vn-cli/src/doctor.rs:706`); client bundles (shipped to players) are not scanned.

**W6secu-14 [MINOR] `runtime/vn-runtime-luau/src/vm.rs:240` — no wall-clock backstop.** The CPU-time deadline is
sound, but re-arming also restarts the watchdog's overrun timer. Add a hard wall cap of a multiple of the deadline.

**W6secu-15 [MINOR] `server/vn-server/src/backup.rs:339` — restore.** The only trusted key is
`secrets/store/backup.key` (a host that lost `secrets/` cannot restore); an older genuine archive restores without
showing its age; members are held in memory, up to 64 GiB in total.

**W6secu-16 [MINOR] `instruction/adr/0007-network-management-api.md` — design notes.** Its RES-19..24 collide with the
contracts register; ADR-0011's FZ-28..30 collided with ADR-0007's (renumbered in the threat model); `op_digest`
concatenates variable-length fields without delimiters; the response key is pinned on first use, so a front compromised
at first contact can forge responses.

## Previous W3secu findings

| Id | Status at `69956f9` | Basis |
|---|---|---|
| W3secu-1 | fixed | H1b's test; wiring confirmed by reading `roles/auth.rs:1072,1141,1250`; test not run — pending |
| W3secu-2 | fixed | reviewed: HTTPS needs a dev world and the host flag |
| W3secu-3 | fixed | H1b's tests; kill on malformed control seen in `supervisor.rs`; tests not run — pending |
| W3secu-4 | reported fixed | H1b only; not checked |
| W3secu-5 | **open**, wider | `plugins` child added to the readers |
| W3secu-6 | not checked | human action |
| W3secu-7 | fixed | `fuzz/run-smoke.sh:85` replays reproducers |
| W3secu-8 | interim | private binds only; ruling pending |

## Routed review requests

| Request | Answer |
|---|---|
| H2: 24 missing event types | Added to §9. |
| H2: H2-1..H2-6 and the verifier | Check order sound. Open: W6secu-4, -11; a bind failure still spends the receipt. `vn-services/src/fence.rs` internals not reviewed. |
| H2: may audit records be aggregated | No. Rule in §9; code does not comply (W6secu-6). |
| ADR-0007 | Acceptable with W6secu-16. Pointer row, reserved types, FZ-28..30 added. |
| ADR-0011 | No objection to §D7. T-46..53, TMR-9..11, voice types added; fuzz ids renumbered FZ-31..33. |
| ADR-0012 §D10, T-43 | Sound. T-43a and `repl.future_tick` added. |
| `archive.rs` | Signature before parsing, strict verify, member hashes, name allow-list: good. See W6secu-15. |
| Plugin unsafe code and host rules | `image.rs`, `chan.rs`, `table.rs`, `worker.rs`, SDK `rt.rs`: no memory-safety finding. Both host rules confirmed (`host.rs:1895`, `:371`). SDK `fuzz.rs` not read. |
| Plugin sandbox exceptions and gate | Exceptions narrow and justified. Gate: W6secu-2. `receipt-bind` refused fail-closed is correct. |
| `svc.idem_*`, `val.fence_refused`, `log.chain_broken`, `repl.equivocation` | Added to §9; the first three emitted but dropped today; the last two have no emitter yet. |
| RES-3 wording for `service:` | Correct as ruled (bounds compromised callers only); not yet in the threat-model text. |
| J3 deferral releasing the reservation | Sound. |
| "Configured hook" rule | W6secu-8. |
| W3secu-2 closure (C1) | Confirmed. |
| T-31/T-44 rows, §8, §9.9, sc1 | T-31a..h, T-44a..b added; sc1 is the attack in T-31h. |
| `sdk/receipt` and other verifiers | Equivalent to `verify_strict`; `decompress` should not be exported; all Rust verifiers strict; `vn-ca` uses ring, which accepts small-order keys — refuse them in CSRs; add key-set version persistence and a record decoder to the guidance. |
| doctor heuristics, 0600 backup | W6secu-13; Fail severity right for config and argv; backup output `create_new` + 0600 correct. |
| fz07/fz27 with the new Offer header | Not run — pending (`fz07_authority.rs` already uses the new header and Commit, by reading). |
| Lease-call actor binding, `ScriptAssignment` | W6secu-10. |
| Receipt-key announce path | W6secu-4. |
| `$key` / `$player` | Sound. |
| `vm.rs` `Budget` | Sound on Linux; W6secu-14. |

## Changed

`instruction/spec/threat-model.md` — revision 4.2, 80 insertions, 0 deletions, each marked 2026-12-02 and
R2-security-review-w6: §4 T-31a..h, T-43a, T-44a..b, T-46..T-53, pointer row for ADR-0007's MT table; §8 RES-19,
RES-20, TMR-9..11 and a note on the residual-id collision; §9 catalogue extension + audit rule; §10 FZ-28..FZ-35;
changelog.

## Pending runtime checks (not run)

fz07/fz27 build + replay + seeds; W6secu-1 (unauthorized calls consume claims; full table refuses the world); W6secu-2
(forged envelope reaches a plugin as another player); W6secu-3 (two resources, one event id, receipt accepted by the
other's service); W6secu-4 (deny-listed gateway key still in the next signed set); W6secu-5 (writer refuses the three
types); W6secu-7 (both spellings pass); re-runs of the W3secu-1/-3/-4 regression tests and the `sdk/receipt` vectors.

## NEEDS

- chief-architect: rule how a receipt's event is bound to its declaring resource (W6secu-3), where the idempotency claim
  sits and its quotas (W6secu-1), the gate for the TD5 interim (W6secu-10); renumber ADR-0007's residual ids.
- runtime-architect: acting-player rule for plugin calls (W6secu-2), one canonical argument spelling (W6secu-7), a
  `required` hook switch (W6secu-8).
- server-engineer: fix W6secu-1, -2, -4, -5, -9, -12, each with a regression test that fails first.
- vn-seclog owner: catalogue types, audit rule, source-scan test (W6secu-5, -6).
- tooling-engineer: W6secu-13.
- security-engineer (write-enabled, with disk): pending runtime checks, FZ-34/FZ-35, RES-3/RES-4/F-4 rewording.
