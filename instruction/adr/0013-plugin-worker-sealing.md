# ADR-0013: Plugin worker sealing (no new executable memory after load) and a plugin host without `resources/`

- Status: **Accepted** (2026-12-03, chief-architect; cross-cutting hardening of ADR-0001 §2 and §4 I5). Condition:
  security-engineer reviews the seal filter, the self-test and the grant message in the code review that closes
  W6secu-12; a finding there is a revision of this ADR, not a new decision.
- Date: 2026-12-03. Author: chief-architect (T3), from server-engineer's design note (F2-followups item 5,
  `../handoff/wave7/F2-followups.md`). Reviewers: security-engineer (T4, with the code), server-engineer (fit),
  runtime-architect (manifest field), tooling-engineer (`vn doctor`), qa-engineer (escape matrix).
- Finding: W6secu-12 [MINOR] (`../handoff/wave6/R2-security-review.md`): the plugin worker keeps unconditional
  `mmap`/`mprotect` for life; the supervisor does not rate-limit `PluginSpawn` (fixed by G4, wave 7); the `plugins`
  child reads all of `resources/`, widening W3secu-5.
- Binding inputs: ADR-0001 rev 4.1 §2 (native plugins, verify and load the same bytes) and §4 I5 (seccomp, Landlock,
  self-test, start gate); contracts rev 4.5 §3.1 TD3-TD5, P8, §5.12, §5.14; ADR-0007 contract delta 5 (plugin
  manifests take effect only with an approval record). No game fact is involved.

## Context

Plugin workers (`ChildKind::PluginWorker`) `dlopen` sealed memfd images (ADR-0001 §2), so their seccomp allow-list
lets `mmap` and `mprotect` take `PROT_EXEC`, unlike every other edge and script child (`sandbox.rs`: "W^X after
start"). An exploited memory-safety bug in a plugin can therefore map fresh executable memory at any time. Plugins are
operator-approved native code, so the goal is not to distrust them but to stop a bug in them (fed attacker-chosen
arguments from scripts and owner systems) from becoming arbitrary code injection after start.

Platform facts (not re-fetched in this session; each is checked at run time by the self-test in §D2, which fails
closed):

| Id | Fact | Tag |
|---|---|---|
| S1 | A process may attach further seccomp filters; every attached filter runs on each call and the most restrictive result wins, so a later filter can only narrow (kernel `seccomp_filter` documentation, also cited by ADR-0001 V24) | [ASSUMED] |
| S2 | `SECCOMP_FILTER_FLAG_TSYNC` installs the filter on every thread of the process and fails if a thread's filter tree diverged (seccomp(2)) | [ASSUMED] |
| S3 | `pkey_mprotect` and `shmat(SHM_EXEC)` can also create executable mappings; `mremap` and `madvise` cannot add `PROT_EXEC` | [ASSUMED] |
| S4 | glibc loads `libgcc_s.so.1` lazily (`dlopen`) for unwinding in `pthread_cancel`, `pthread_exit` and `backtrace`; NSS modules other than `files`/`dns` and iconv `gconv` modules are also loaded lazily | [ASSUMED] |
| S5 | Windows: `SetProcessMitigationPolicy(ProcessDynamicCodePolicy)` (Arbitrary Code Guard) forbids new executable private memory after it is set | [ASSUMED]; Windows plugin hosts are not built yet |

## Options

1. **Seal after the last load (chosen).** The base filter (today's, which allows executable mappings) is installed
   before any plugin code runs; after the worker loaded every plugin it hosts, a second filter forbids executable
   mappings for the rest of the process's life (S1). Cost: one IPC round trip per worker start; plugins that JIT or
   `dlopen` late need an explicit, approved opt-out.
2. **Load first, then install one strict filter.** Rejected: plugin constructors and `init` run before any filter, so
   a plugin could fork, open sockets or keep descriptors before the sandbox closes.
3. **Keep the status quo.** Rejected: W6secu-12.

For the `plugins` child: (A) per-file Landlock rules on `bundle.json`, `vn-resource.toml` and `bundle.dsse.json` of
each resource, restarting the child (and so every plugin worker) whenever the resource set changes — F2's proposal;
(B) **no access to `resources/` at all: the supervisor, which already loads and validates the resources before it
relays a start or a reload, sends the grant table** (chosen); (C) status quo (all of `resources/` readable).
(A) is rejected because a plugin restart on every resource added or removed breaks hot reload (contracts §5.6,
reload < 1 s at the M2 exit) and fails every in-flight plugin call; the child needs only the grants and the names of
the loaded resources (`plugins.rs` derives nothing else from its hub: `grants_of` and, for the TD5 interim
assignment, `follow_script_nodes`). (B) adds no trust: the supervisor spawns and sandboxes every child.

## Decision

### §D1 The seal

- New IPC frames (`runtime/vn-plugin/src/ipc.rs`, ABI minor bump): `ToWorker::Seal` (no fields) and
  `FromWorker::Sealed{ok: bool, failed: Option<SealCheck>}`. The host sends `Seal` after the worker answered
  `Loaded` or `LoadFailed` for every plugin assigned to it, and routes **no** `Call` to a worker before `Sealed{ok:
  true}` (or, for an `exec_memory` worker, before its loads are answered).
- The worker first runs the **pre-seal warm-up**: `dlopen("libgcc_s.so.1", RTLD_NOW | RTLD_NODELETE)` if present
  (S4); plugins are loaded with `RTLD_NOW` so a missing symbol fails at load, not after the seal.
- It then installs the **seal filter** with `SECCOMP_FILTER_FLAG_TSYNC` (S2); a TSYNC failure is a seal failure. The
  filter returns `EPERM` for: `mmap`, `mprotect` and `pkey_mprotect` whose `prot` has `PROT_EXEC`; `shmat` with
  `SHM_EXEC`; `memfd_create`; and any other call the base filter allows for this kind that can create an executable
  mapping (the implementer lists them against the base allow-list; S3). It allows everything else the base filter
  allows (S1: it cannot widen anything).
- After the seal the worker refuses every `Load` (`LoadFailed{reason: "sealed"}`); the host never sends one. A
  plugin reload, upgrade or added plugin always starts a **new** worker and drains the old one.

### §D2 Seal self-test (per worker, before `Sealed`)

Each must fail (`EPERM`, or any non-success): `mmap(PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS)`; `mprotect` of
a fresh RW page to `PROT_READ | PROT_EXEC`; `pkey_mprotect` of that page with `PROT_EXEC`; `mmap(PROT_EXEC)` of a
fresh memfd (or `memfd_create` itself). A check that succeeds or cannot run → `Sealed{ok: false, failed}`, the worker
exits, the host marks its plugins failed and logs the security event `plugin.seal_failed` (high; subject = plugin ids;
catalogue: security-engineer). The plugin does not run; public exposure (TD4) is unaffected because the plugin never
serves a call. The CI escape matrix (ADR-0001 I5) gains the same four probes after the seal.

### §D3 Opt-out: `exec_memory`

- A plugin that JITs (embedded LuaJIT, V8, libffi closures, …) or `dlopen`s after start declares `exec_memory = true`
  in its **signed manifest** (named so, not `exec`: `execve` stays denied for every plugin). It takes effect only with
  the operator's approval of that manifest (ADR-0007 delta 5; dev auto-approves) and is shown in the approval prompt.
- Its worker is never sealed (the base filter and every other I5 barrier still apply) and logs `plugin.unsealed`
  (info, audit; subject = plugin id) at each spawn. The plugin host never places an `exec_memory` plugin in a worker
  with a plugin that does not declare it (grouping rule, in addition to the existing secrets/isolation grouping).
- `vn doctor` warns per `exec_memory` plugin; `vn admin top` labels it "exec". A public world may run one (owner
  decision, D11).

### §D4 The `plugins` child reads no resource files

- The `plugins` child gets no Landlock rule on `resources/` (remove it from `resources_readers`). Its table row in
  ADR-0001 I5 reads: "its plugins' approved libraries and pinned IR (`plugins/`), `secrets/plugins/<id>/` and
  `data/plugins/<id>/` only through its workers".
- New control message supervisor → `plugins` child: `PluginGrants{generation u64, resources, grants}` — the names of
  the loaded resources (what `follow_script_nodes` feeds to `ScriptAssignment`) and, per resource, the set of
  `plugin:<plugin>/<service>[#<method>]` grants after world config (what `plugins::grants_of` computes today), sent
  with `Start` and after every reload the supervisor accepted, before it relays the reload to other children. Bound:
  encoded ≤1 MiB [INVENTED]; a larger table refuses the start or the reload (fail closed, named in the error). The
  child applies a newer generation atomically (`set_grants`) and ignores an older one.
- The one-process dev layout keeps its in-process hub (no change). If the implementation finds another per-resource
  input the `plugins` child needs, it rides this message; file access is not reintroduced without a revision.

### §D5 Not changed

The base filter, Landlock rules of workers (their plugins' data, secrets and the system library directories), the
memfd verify-and-load path and the `PluginSpawn` rate limit (G4, wave 7) stay as they are.

## Consequences

- **Positive:** after start, a plugin bug can no longer inject code (only reuse existing code); the `plugins` child
  stops reading resource sources (closes the W6secu-12 widening of W3secu-5); reloads do not touch plugin workers
  when only grants change.
- **Negative:** one more IPC frame pair and filter; JIT plugins need an approved opt-out and their own worker;
  lazy-loading libraries other than `libgcc_s` fail after the seal (S4) — a plugin that resolves names through a
  non-builtin NSS module or uses iconv must declare `exec_memory` or avoid them; a plugin upgrade always restarts
  its worker (already true in practice).
- **Revisit if:** the seal self-test fails on a supported distribution (then S1-S3 are wrong there); a common plugin
  class needs late `dlopen` without JIT (a "pre-declared late libraries" list could replace the opt-out); Windows
  plugin hosts are built (S5 applies, plus an image-load policy).

### Remaining for implementers (server-engineer unless noted; each with a fail-first regression test)

1. `ipc.rs` frames + ABI minor; worker: warm-up, seal filter, self-test, refuse `Load` after the seal (`vn-plugin`,
   `vn-plugin-host` worker); `sandbox.rs`: the seal filter builder next to the base one.
2. Host: send `Seal` after the last load answer; no `Call` before `Sealed{ok: true}`; reload → new worker; grouping
   by `exec_memory`; events `plugin.seal_failed`, `plugin.unsealed` (security-engineer catalogues them).
3. Manifest field `exec_memory` (runtime-architect: manifest schema; tooling: approval prompt and `vn doctor` warn).
4. `PluginGrants` control message (supervisor sends, `plugins` child applies); remove `Plugins` from
   `resources_readers`; self-test canary: the `plugins` child cannot open any file under `resources/`.
5. Tests: (a) after `Sealed`, a fixture plugin call that tries `mprotect(PROT_EXEC)` gets `EPERM` and the worker
   lives; (b) the four §D2 probes fail in the escape matrix; (c) an `exec_memory` fixture that maps executable memory
   after start works and shares no worker with a sealed plugin; (d) a resource reload that adds a `plugin:` grant
   reaches the `plugins` child with no worker restart; (e) a `net.direct` fixture that resolves a host name after
   the seal works on the CI image (S4), else the guide documents the limit.

## Revision history

- 2026-12-03 (chief-architect, wave 8): first issue, Accepted with the review condition above. Closes the design part
  of W6secu-12; ADR-0001 I5 carries a pointer.
