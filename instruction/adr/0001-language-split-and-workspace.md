# ADR-0001: Language split, FFI boundary, fault isolation, process model, toolchains, licensing, workspace and packaging

- Status: **Proposed** (revision 4.1, 2026-11-29). Author: chief-architect. Reviewers: network-architect,
  runtime-architect, client-engineer, server-engineer, tooling-engineer, security-engineer (T4 on §2, §4, §5, §11).
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see
  `reviews/2026-11-29-review-r4.md`. Revision 4.1 applies them (changelog at the end).
- Reviews: round 1 `reviews/2026-11-28-review-0001-0006.md`, round 2 `reviews/2026-11-28-review-r2.md`, round 3
  `reviews/2026-11-29-review-r3.md` (changes required).
- Revision 4 applies D11 and `spec/contracts.md` rev 3 and answers every r3 finding aimed at this ADR (changelog at the
  end). It stays Proposed until the human accepts it with contracts rev 3 and security-engineer signs off §2, §4, §5
  and §11 against `spec/threat-model.md` v0.
- Needs the human: acceptance; §11 records glibc as the LGPL system-library entry and the GCC runtime-exception reading;
  §7 replaces the AGENTS.md layout sketch once accepted.
- Related: contracts rev 3 (binding vocabulary), ADR-0002 (transport), ADR-0003 (cluster), ADR-0004 (scripting),
  ADR-0005 (adapter ABI), ADR-0006 (IDL), ADR-0007 (identity, management), ADR-0008 (framework state), ADR-0009 (UI),
  ADR-0010 (legal). Sections are §1-§11; human decisions are D1-D11.

## Context

### Sources (verified 2026-11-28 unless noted)

| Id | Fact | Source |
|---|---|---|
| V1, V2 | Rust stable 1.100.1 (2026-11-25); edition 2024 stable since 1.85 | [CONFIRMED](https://static.rust-lang.org/dist/channel-rust-stable.toml, https://blog.rust-lang.org/2025/02/20/Rust-1.85.0/) |
| V3, V4 | Since Rust 1.81 a panic escaping `extern "C"` aborts; edition 2024 needs `#[unsafe(no_mangle)]` | [CONFIRMED](https://blog.rust-lang.org/2024/09/05/Rust-1.81.0/, https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-attributes.html) |
| V5 | MSVC 14.52 (VS 2026 18.12) ships stable `/std:c++23` | [CONFIRMED](https://learn.microsoft.com/en-us/visualstudio/releases/2026/release-notes) |
| V6 | LLVM 23.1.6, CMake 4.5.1, Corrosion v0.6.1, vcpkg 2026.10.16 | [CONFIRMED](https://api.github.com/repos/{llvm/llvm-project,Kitware/CMake,corrosion-rs/corrosion,microsoft/vcpkg}/releases/latest) |
| V7 | cbindgen 0.29.4, `tough` 0.24.0, `tuftool` 0.17.0, mlua 0.12.3, openraft 0.10.1, tokio 1.54.1, windows 0.62.2 | [CONFIRMED](https://crates.io/api/v1/crates/{name}) |
| V8 | GTA V Enhanced is D3D12 only; RDR2 PC ships D3D12 and Vulkan | [CONFIRMED](https://www.pcgamingwiki.com/wiki/Grand_Theft_Auto_V_Enhanced, https://www.pcgamingwiki.com/wiki/Red_Dead_Redemption_2) |
| V9 | ~70% of Chromium's serious security bugs are memory-safety bugs | [CONFIRMED](https://www.chromium.org/Home/chromium-security/memory-safety/) |
| V10 | TUF roles, offline root keys, thresholds; protects against rollback, freeze, mix-and-match | [CONFIRMED](https://theupdateframework.github.io/specification/latest/) |
| V11, V12 | mlua builds exactly one Lua dialect; Luau and PUC Lua export the same C symbols | [CONFIRMED](https://github.com/mlua-rs/mlua/blob/main/mlua-sys/build/main.rs, https://github.com/luau-lang/luau/blob/master/VM/include/lua.h) |
| V13 | citizenfx/fivem is Take-Two property under the Creator Platform licence; only some directories are LGPL-2.0 | [CONFIRMED](https://github.com/citizenfx/fivem/blob/master/LICENSE) |
| V16 | `static_detour!` needs nightly; hudhook has no Vulkan backend; autocxx is unmaintained; cxx cannot model foreign inheritance | [CONFIRMED](https://github.com/Hpmason/retour-rs, https://github.com/veeenu/hudhook, https://google.github.io/autocxx/, https://cxx.rs/) |
| V18 | GTA VI released 2026-11-19 on PS5 and Xbox Series X\|S only | [CONFIRMED](https://www.rockstargames.com/newswire/article/39akk424a9oo53/grand-theft-auto-vi-now-available) |
| V21 | TypeScript 7 is a Go compiler (7.0.2); TypeScriptToLua 1.37.3 targets Luau and peers TypeScript 6.0.2 | [CONFIRMED](https://registry.npmjs.org/typescript, https://registry.npmjs.org/typescript-to-lua) |
| V22 | openraft 0.10.1: `initialize()` on one node, `add_learner`, `change_membership` from learners, `transfer_leader` | [CONFIRMED](https://docs.rs/openraft/0.10.1/openraft/raft/struct.Raft.html, fetched 2026-11-29) |
| V23 | Landlock since Linux 5.13, needs `CONFIG_SECURITY_LANDLOCK` and boot enablement; versioned ABI; TCP rules from ABI 4, UDP from ABI 10 | [CONFIRMED](https://docs.kernel.org/userspace-api/landlock.html, fetched 2026-11-29) |
| V24 | Installing a seccomp filter needs `PR_SET_NO_NEW_PRIVS` or CAP_SYS_ADMIN | [CONFIRMED](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html, fetched 2026-11-29) |
| V25 | `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` caps active processes in a job | [CONFIRMED](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information, fetched 2026-11-29) |
| V26 | AppContainer isolates an app "from network resources beyond those specifically allocated" | [CONFIRMED](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation, fetched 2026-11-29) |
| V27 | `memfd_create(MFD_ALLOW_SEALING)` supports `F_SEAL_WRITE`; the fd appears under `/proc/self/fd/` | [CONFIRMED](https://man7.org/linux/man-pages/man2/memfd_create.2.html, fetched 2026-11-29) |
| V28 | `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR` searches the DLL's directory only for its dependencies | [CONFIRMED](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw, verified 2026-11-28) |
| V29 | Yama `ptrace_scope` 0: attach needs a dumpable same-uid target | [CONFIRMED](https://docs.kernel.org/admin-guide/LSM/Yama.html, verified 2026-11-28) |
| V30 | Luau ships upstream fuzz harnesses; "the VM assumes that the bytecode was generated by the Luau compiler" | [CONFIRMED](https://luau.org/sandbox, verified 2026-11-28) |
| V31 | Licences: Luau, TSTL MIT; TypeScript Apache-2.0; openraft, tough, quinn-udp MIT OR Apache-2.0; tauri Apache-2.0 OR MIT; mlua, tokio MIT; rustls Apache-2.0 OR ISC OR MIT; ring Apache-2.0 AND ISC; webpki-roots CDLA-Permissive-2.0 | [CONFIRMED](GitHub licence API, registry.npmjs.org, crates.io API, fetched 2026-11-29) |
| V32 | cargo-deny 0.22.2 (2026-11-27) | [CONFIRMED](https://api.github.com/repos/EmbarkStudios/cargo-deny/releases/latest, fetched 2026-11-29) |
| V33 | Without CAP_SETUID in the parent namespace, uid_map must be one line mapping the writer's own effective uid | [CONFIRMED](https://man7.org/linux/man-pages/man7/user_namespaces.7.html, verified by the r3 review 2026-11-29) |
| V34 | Docker's default seccomp profile allows unshare, setns and clone3 only with CAP_SYS_ADMIN, otherwise clone3 returns ENOSYS; it allows the landlock syscalls | [CONFIRMED](https://raw.githubusercontent.com/moby/profiles/main/seccomp/default.json, verified by the r3 review 2026-11-29) |
| V35 | "BPF programs may not dereference pointers": seccomp cannot inspect clone3's flags or paths | [CONFIRMED](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html, verified by the r3 review 2026-11-29) |
| V36 | TIOCSTI inserts a byte into the terminal input queue; it needs CAP_SYS_ADMIN only when `dev.tty.legacy_tiocsti` is off (Linux ≥ 6.2) | [CONFIRMED](https://man7.org/linux/man-pages/man2/TIOCSTI.2const.html, verified by the r3 review 2026-11-29) |
| V37 | Landlock `LANDLOCK_SCOPE_SIGNAL` and `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` exist from ABI 6 | [CONFIRMED](https://docs.kernel.org/userspace-api/landlock.html, verified by the r3 review 2026-11-29) |
| V38 | `PR_SET_PDEATHSIG`: the signal is sent when the parent **thread** terminates; cleared for fork children and on changes of effective or filesystem uid/gid; preserved across execve except for set-uid/set-gid/capability binaries | [CONFIRMED](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html, fetched 2026-11-29) |
| V39 | `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (0x2000): all processes of the job terminate when the last job handle closes | [CONFIRMED](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information, fetched 2026-11-29) |
| V40 | The GNU C Library is licensed under the LGPL, version 2 or (at your option) any later version | [CONFIRMED](https://www.gnu.org/software/libc/, fetched 2026-11-29) |
| V41 | GCC Runtime Library Exception 3.1: target code combined with the runtime library may be conveyed "under terms of your choice", given an eligible compilation process | [CONFIRMED](https://www.gnu.org/licenses/gcc-exception-3.1.html, fetched 2026-11-29) |

### Forces

1. **Human decisions.** D1 framework first, GTA VI adapter on hold. D2 up to 50,000 players in one world, sharded by
   counties/regions, starting as one deployable on the same code paths. D3 host-agnostic. D4 layers, never queues. D5/D8
   Luau and TypeScript in parallel, TS compiled to Luau everywhere, no V8 at first. D7 C, C++, Rust, Luau, TS; no
   C#/.NET. D9 no porting tools; clean-room references only. D10 dual MIT OR Apache-2.0, no GPL code. **D11** a
   framework, not a game server: no built-in economy, ledger, inventory, SQL broker or game database.
2. **One 50k world is a cluster that starts as one invocation,** on the same code at every size.
3. **Untrusted bytes at both ends.** Relays, gateways and the HTTPS front parse internet input; clients parse and compile
   server-supplied Luau source (D8). Memory-safety bugs dominate serious vulnerabilities in large C++ code [CONFIRMED V9],
   and Luau's compiler and VM are C++.
4. **Hostile code inside the deployment.** Third-party resources and native plugins run next to token keys, the CA and
   the framework store. A VM escape or plugin bug must not reach them, and a framework must not depend on the host
   having root to protect them.
5. **The game-facing client is on hold** (D1): GTA VI is console-only [CONFIRMED V18]; its PC ABI, renderer and
   anti-cheat are [UNKNOWN] (Q-001, Q-003, Q-005). The framework must be complete with the mock adapter and mock client.
6. **Host-agnostic hardening:** a single PC is a real host; isolation must work on Linux and Windows.
7. **One Lua family per binary** [CONFIRMED V11, V12]; D8 makes it Luau; TS 7 is a compiler, not a runtime [CONFIRMED V21].

## Options

- **Language split.** (1) All C++ (the FiveM/open.mp model): proven for game interop, but memory corruption at the
  internet edge and in the client's parser of server data [CONFIRMED V9]. (2) All Rust: foreign MSVC classes, SEH and
  hooks become hand-written `unsafe` with immature tools [CONFIRMED V16]. (3) Rust server, whole client in C++: protocol,
  replication and script hosting implemented twice. (4) **Rust everywhere except game-facing C++ code, which links one
  Rust client-core staticlib through a narrow C ABI. Chosen.**
- **Packaging.** P1 one binary per role and P2 separate small/cluster products are rejected (process orchestra; D2 code
  fork). **P3 one binary, roles as libraries, a cluster of one that grows by enrolling nodes. Chosen.**
- **Isolation.** X1 one process: dev profile, and non-public worlds whose code is all first-party. **X2 hardened child
  processes per trust domain, reusing the distributed-on-one-host path. Chosen.** X3 one process per resource: rejected
  as the default (VM cost × ~150 resources, IPC on every export), kept as `isolation = "dedicated"` for chosen code. X4
  WASM for all scripts: rejected (contradicts D8).
- **Supervisor.** S1 the supervisor is the core parent (revision 3): rejected, because a control-plane abort kills the
  only restarter and the parent mixes HTTPS parsing with keys. **S2 a minimal supervisor with no roles, secrets or
  listeners, and core work in core children. Chosen.** S3 systemd/SCM only: allowed for single-role distributed nodes,
  not for the cluster of one (no portable descriptor brokering or fail-closed spawn).
- **Linux barrier.** **B1 Landlock (default)** and **B2 a real distinct uid** (subordinate ids or a spawner holding
  CAP_SETUID) count. B3 an unprivileged user namespace "mapped to a distinct uid" is rejected: it can map only the
  caller's own uid [CONFIRMED V33]. B4 seccomp alone is rejected: it cannot filter paths [CONFIRMED V35].
- **Extension paths.** E1 .NET: removed (D7). **E2 native plugins via a generated C ABI, isolated by default. Chosen.**
  **E3 compiled-in Rust crates. Chosen.** E4 WASM components: optional, later.

## Decision

**Option 4, P3, X2, S2, B1/B2, E2 + E3.** Rust is the default language; C++ (C++23 mode, Q-015 pending) only in
game-facing client code and the portable client host; C for the ABI headers and native plugins. Luau is the only script
VM and TypeScript reaches it through `vn-tsc` on every side (D8). No C#/.NET, V8 or porting tooling (D7-D9). The
framework ships no gameplay services or game database (D11). The project is dual MIT OR Apache-2.0 (§11). Production
worlds run every resource executor and plugin in hardened children and refuse public listeners when the host cannot
provide a barrier (§4 I5).

### §1. Language per component

Names, paths and milestones follow contracts §4.1. "Hold" = on hold by D1.

| Component | Lang | Artefact | When | Rationale |
|---|---|---|---|---|
| Shared core `vn-types`, `vn-proto`, `vn-net`, `vn-repl`, `vn-spatial`, `vn-bus`, `vn-mockworld` | Rust | libs | M0-M1 | one implementation for server, client core, bots and mock adapter; fuzzed; Miri on bit-level code |
| Edge roles `vn-relay`, `vn-gateway`, `vn-front`, `vn-egress`, `vn-assets` (`vn-voice` reserved) | Rust | role libs | M1-M3 | parse internet input |
| Script roles `vn-cell-worker`, `vn-services`, `vn-plugin-host` | Rust | role libs | M1; plugin host M3 | host resource code and plugins |
| Core roles `vn-cell-manager`, `vn-ca`, `vn-auth`, `vn-mgmt` | Rust | role libs | M1; network `vn-mgmt` M5 | D7: framework services are Rust |
| Framework store `vn-store` + `vn-kv` | Rust (engine per ADR-0008, D10-checked) | role libs | M1; KV M2 | embedded, the same at every size; never an owner database (contracts §3.6) |
| `vn-server` | Rust | **the** server binary (roles, supervisor, child modes) | M1 | §8 |
| `vn-list` | Rust | binary | M5 | server list only; separate trust domain |
| `vn-runtime-core`, `vn-runtime-luau`, `vn-api` | Rust | libs | M2 | one Luau host for sim, service and client executors; the primitives API (contracts §5.3) |
| `vn-runtime-wasm` / `vn-runtime-v8` | Rust / — | lib / reserved name | optional / only on ADR-0004's trigger | E4 / D8 |
| `vn-plugin`, `vn-plugin-sdk`; native plugins by owners and the community | Rust; C, C++, Rust | libs; cdylibs | M3 | §2 |
| `vn-tsc` | TypeScript | SDK tool (pinned TSTL 1.37.3 fork + audited lualib) | M2 | build machines only; nodes never need Node (contracts §5.6) |
| `vn-client-core` | Rust | **one** staticlib | M1 | transport, replication, prediction, client Luau host, HTTPS assets |
| `client/host` (`vn::host`, `vn-mock-client`) | C++23 | static lib + exe | M1 | portable pump loop and adapter loader; first consumer of both client ABIs |
| `vn-adapter-mock` / `vn-adapter-stub` | Rust / C++23 | cdylib / shared lib | M1 | the mock world `vn-bot` also uses / C++ conformance of `vn_adapter.h` |
| `vn-bot`, `vn`, `vn-idl`, `vn-capture`, `vn-luau-dap` | Rust | binaries | M1-M3 | tooling |
| `vn-launcher`, `vn-updater` | Rust (Tauri 2 candidate) + TS frontend; Rust (`tough`) | exes | M5 | login, browser; TUF client (§5) |
| **Hold:** `vn::shell`, `vn::overlay`, `vn::ui_cef`, `vn_adapter_gtavi` | C++23 | libs, DLL, exe | after Q-002 | foreign MSVC classes, SEH, hooks |

Also accepted: TS/HTML/CSS for the launcher and web UI (ADR-0009); CMake; `tsc` 7 and a system Node LTS for SDK and CI
only. No Go, Java or .NET in any runtime path; consensus is `openraft` [CONFIRMED V22]. **Removed by D9:** the CfxLua
runtime, converter, facade and DB wrapper. **Removed by D11:** the built-in ledger, items, chat, presence and world
services, the persistence broker and the SQLite/Postgres backends as framework components.

### §2. Extension paths

1. **Resources** (sandboxed): Luau and TypeScript compiled to Luau (ADR-0004); the normal way to extend a world.
2. **Native plugins** (server only): C, C++ or Rust cdylibs against `abi/vn_plugin.h`, generated from the IDL IR
   (ADR-0006), with `vn_plugin.hpp` and `vn-plugin-sdk`. They are the owner's extension point for databases and
   external systems: they provide IDL services, identity providers and connection hooks (contracts P8, §5.20).
   - **Isolated by default:** `plugin.isolation = "process"` loads each plugin (or declared group) in a plugin-host
     child, script domain, hardened per §4 I5, called through the same generated function table over IPC (`vn-idl`
     emits both), so a plugin binary is identical in both modes.
   - **In-process** is an explicit per-plugin opt-in, only into a script child, never into a core or edge process, and
     only for plugins that declare no secrets, egress or `net.direct`; otherwise only into a dedicated child whose
     co-hosted code is first-party by provenance (`vn doctor` fails a public world that breaks this). The resource
     monitor (`vn admin top`) labels such plugins "full trust"; isolated plugins are labelled by their declared
     capabilities.
   - **Capabilities:** the signed manifest declares the services provided and the capabilities required (egress
     destinations, `net.direct` destinations for drivers that open their own sockets, its data directory, its
     `secrets/plugins/<id>/`, host API modules). The plugin host enforces them and refuses undeclared host calls;
     resources reach a plugin service only with a `plugin:` grant.
   - **Validated calls:** generated validators run on every argument and result (contracts §5.13); `vn plugin fuzz`
     runs a generated harness per entry point.
   - **Verify and load the same bytes.** Linux: copy into a sealed `memfd` [CONFIRMED V27], hash it, `dlopen` it through
     `/proc/self/fd/N` ([ASSUMED] for glibc and musl; M3 spike). Each dependency is hashed in the manifest and preloaded
     from its own sealed memfd in dependency order ([ASSUMED] the loader then satisfies `DT_NEEDED` by soname; RES-13),
     or the plugin links statically except libc and libstdc++. Windows: open with a share mode that denies write and
     delete, hash through the handle, keep it open, and load with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
     LOAD_LIBRARY_SEARCH_SYSTEM32` [CONFIRMED V28].
   - **Provenance:** a DSSE-signed manifest (RFC 8785 canonical form), an SBOM and a pinned SHA-256 in world config;
     plugins load only from listed paths, are never downloaded from another server and never loaded by clients.
   - Versioned like the other ABIs (one query symbol, major/minor, `struct_size`).
3. **Compiled-in Rust crates** in an operator's own `vn-server` build: same trust as an in-process plugin, running in
   the process of the role they extend; `vn doctor` lists them.
4. **WASM components:** optional, later. 5. **.NET/C#:** not planned (D7); a community host would live outside the core.

### §3. FFI boundary: exactly three C ABI headers

All live in `abi/`, are plain `extern "C"` / `#[repr(C)]` and compile as C11 and C++23 (contracts §4.2):
`vn_adapter.h` (hand-written; ADR-0005), `vn_client_core.h` (cbindgen, checked in, CI diff gate; the host calls only
this, centred on `vn_core_pump`; networking is internal) and `vn_plugin.h` (generated by `vn-idl`, checked in,
diff-gated; one table in-process and over IPC). No other C ABI without a chief-architect ADR.

- **Mechanism:** C ABI, not cxx (it couples builds and its types are not stable across binaries) or autocxx
  [CONFIRMED V16]. `vn_client_core.h` v1 has ≤40 functions [INVENTED]; bulk data crosses as flat POD arrays.
- **Types:** fixed-width integers, `float`/`double`, POD structs whose first field is `uint32_t struct_size`, opaque
  handles, UTF-8 `vn_str {ptr, len}`, `uint8_t` for booleans, enums as `uint32_t` constants. Never STL or Rust std types,
  exceptions, panics or RTTI. Entity ids are `uint64_t` with 1 ≤ id < 2^53 (wire form on the client).
- **Ownership:** whoever allocates frees (`vn_core_buf_free`, a free function per table); borrowed pointers live for the
  call; callbacks take `(fn, void* user)`. Each final binary links exactly one Rust staticlib (each bundles std
  [ASSUMED]); the future `vn-client.dll` uses the static CRT on both sides and overrides no allocator in the game.
- **Threading:** the host owns the game thread and makes every adapter call on it; the core owns its own threads; the
  single per-frame entry is `vn_core_pump(core, &in, &out)` at the adapter's safe point ([ASSUMED] for GTA VI, Q-004);
  Rust calls back into C/C++ only inside `pump`; cross-thread data uses bounded SPSC rings; no lock is held across FFI.
- **Errors and versioning:** `int32_t vn_status` (0 OK, negative error) plus `vn_core_last_error`; adapters report
  capability flags tagged CONFIRMED/ASSUMED/UNKNOWN; one query symbol per adapter or plugin; `major<<16 | minor`, minors
  additive through `struct_size`, majors refused on mismatch; CI layout tests with `offsetof` and Rust `const` asserts.

### §4. Fault isolation, recovery and the process model

Goal: no malformed input, script or Cell bug takes the world down, rolls it, or becomes a mass kick; a cluster of one
survives every fault a distributed cluster survives except loss of its host; hostile code never shares an address space
or a readable file with keys, the CA or the framework store. Servers and `vn-client-core` build with `panic = "unwind"`.

- **I0 Panic-free ingress.** `vn-proto`, `vn-net` and every validation module deny `clippy::{unwrap_used, expect_used,
  indexing_slicing, panic, arithmetic_side_effects}`; decoders return `Result`. Client input is decoded and validated at
  the gateway, bus input at the receiving role, before it reaches a sim thread. Every decoder and the Luau value
  marshalling enforce depth ≤64 [INVENTED]. Fuzzing runs with debug assertions and overflow checks.
- **I1 Containment units** (`catch_unwind`):
  - *Gateway:* per batch item; a panic drops that connection with a security event.
  - *Script host:* per script entry; a host-function panic becomes a script error and taints the VM (contracts A6).
  - *Cell:* per Cell tick; a panicking Cell becomes FAULTED, its state is discarded (no `UnwindSafe` reasoning), its
    lease surrendered and it is rehydrated elsewhere from the last checkpoint plus validated kinematic hints; every VM
    that ran in the tick restarts through the reload path. Other Cells keep ticking.
  - *Service:* per activation turn; the caller retries under the same CallId; VMs that ran in the turn restart.
  - *Control plane* (lease, Raft, signing and store state machines): not caught. The core child that hit the broken
    invariant aborts and the supervisor restarts it (death table in I5); it never continues silently.
- **I2 Attributed quarantine** (contracts §5.14 Q1-Q4). Each executing thread keeps an attribution slot: the session of
  the input being applied, the entity being processed, and the last-writer session of each touched component (Cells
  record it as a 2-byte session-slot index per component when applying owner updates [INVENTED cost]). A panic
  quarantines those sessions with exponential backoff and normalised digests; unattributed faults follow Q3
  (≤3-sender digests, same session in both ticks, intersection over 3 faults per Cell in 10 min, ≤4 sessions per pair
  without operator confirmation); poison data is quarantined instead of its victims (Q4).
- **I3 Uncatchable faults** (double panic, panic in `Drop` during unwind, escaped stack overflow, allocation failure,
  native crashes in Luau or plugin code) kill the process that hit them.
  - *Crash ring:* each process maps its own `run/rings/<child>.ring` of fixed 64-byte records with CRC32C [INVENTED
    format], written before each message is processed. The cell manager, in every mode, decodes it with a fuzzed
    decoder and quarantines only sessions its assignment says that child hosted (Q5): a forged ring cannot name
    strangers.
  - *Scoped safe mode* (Q6): ≥3 aborts in 10 min attributed to the same resources or child kind freeze only those;
    aborts of quarantined accounts never count; world-wide safe mode only when a core child crash-loops; probation
    accounts have a fault budget (ADR-0007).
  - *Recovery:* distributed, the cell manager fences and reassigns; cluster of one, the supervisor restarts the child
    (I5 death table). Clients of a dead edge child REBIND or resume through `auth` with backoff.
- **I4 Resource exhaustion.** Aggregate script-heap caps and per-process OS limits (contracts §5.10); Rust aborts on
  allocation failure, so caps sit below the OS limit and the framework picks the victim.
- **I5 Process model and trust domains** (contracts §3.1 TD1-TD5).
  - *Process tree* (production profile; a distributed node runs the subset for its roles):

    | Process | Domain | Roles | May read (Landlock rules or ACL) | Network |
    |---|---|---|---|---|
    | supervisor | none | none | install dir, config; never `secrets/` or `data/` | no listener; dials bus links for its children, only to signed-membership addresses |
    | `cm` | core | cell-manager | `secrets/cm/`, `data/raft/` | bus |
    | `store` | core | store, KV | `secrets/store/`, `data/store/`, `data/privacy/`, `data/backups/` | bus |
    | `auth` | core | auth | `secrets/auth/` | bus |
    | `ca` | core | ca | `secrets/ca/` | bus (enrollment) |
    | `mgmt` | core | mgmt | `secrets/mgmt/` | local socket |
    | `edge` | edge | relay, gateway | `secrets/edge/` | public UDP, relay links |
    | `front` | edge | front, assets | `secrets/front/`, bundles (ro) | public TCP 443 |
    | `egress` | edge | egress | — | outbound only |
    | `sim-N`, `svc-N`, `dedicated-N` | script | cell-worker / services | install dir and verified bundles (ro), own scratch | none |
    | `plugin-N` | script | plugin-host | its plugins, `secrets/plugins/<id>/` and `data/plugins/<id>/` | via `egress`; `net.direct` ports only if granted |

    Each child is an ordinary node: a certificate issued per spawn through the enrollment path (token on an inherited
    descriptor), bus links over inherited UDS descriptors with mTLS (contracts B6, B11). This is distributed mode on one
    host: same messages, checks and state machines, no code fork.
  - *Coverage.* With public listeners, every resource executor and plugin runs in a script child; there is no opt-out.
    Without public listeners `isolation.scripts = "in-process"` is accepted only when all resource code is first-party
    by provenance (contracts TD2): the operator-signed provenance record that `vn build` writes lists every source
    package's publisher and digest. The dev profile may run as one process.
  - *Secrets.* Each child reads only its own `secrets/<child>/`, under its own identity wherever secret ACLs differ
    (contracts TD4 per-child separation; barriers below); certificates and enrollment tokens arrive over an inherited
    descriptor; nothing secret travels in environment or argv. Every child and the supervisor set `PR_SET_DUMPABLE 0`
    [CONFIRMED V29: attach needs a dumpable target]; the `prctl` allow-list never re-enables it.
  - *Start gate.* Order: supervisor → `ca` → `cm` → `store` → `auth` → `mgmt` → `egress` → `front`, `edge` → script
    children. Each edge and script child runs its **self-test** after applying its sandbox and before reporting ready;
    `cm` lets `edge` and `front` bind public listeners or dial relay links (contracts TD4 "public") only when every
    self-test passed. Otherwise the world stays non-public and `vn doctor --hosting` names the missing barrier and fix.
  - *Self-test* (also the CI escape matrix): opening a canary in every other child's `secrets/` subdirectory, in
    `data/store/`, `data/raft/`, `data/privacy/` and in other plugins' `data/plugins/<id>/` fails; connecting to the
    management socket or pipe fails; reaching a sibling fails (Linux: `ptrace` and opening `/proc/<pid>/mem` of one
    child of every other kind; Windows: `OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_DUP_HANDLE |
    PROCESS_CREATE_THREAD)` on the supervisor, core children and one child of every other kind). Resource executors
    additionally: `socket()` (any family) and `connect()` fail; `ptrace` and `process_vm_readv` on the parent fail;
    `execve`, `fork`, `unshare`, `setns` fail; `clone3` returns ENOSYS; `ioctl(0, TIOCSTI)` fails. The matrix includes
    "no Landlock, single uid", a user-namespace child with capabilities or inside uid 0 (Linux), "unrestricted token"
    and one shared AppContainer for secret-holding children (Windows); all MUST refuse public exposure.
  - *Linux barriers:*
    - **Landlock** (default, any ABI [CONFIRMED V23]): a per-child ruleset from the table, applied in the forked child
      before it executes `vn-server` in child mode (rulesets persist across execve); script children also deny TCP bind
      and connect where ABI ≥ 4; ABI ≥ 6 adds signal and abstract-UNIX-socket scoping [CONFIRMED V37].
    - **Distinct uid** (alternative or addition): installer-created per-world uids from the `/etc/subuid` range
      assigned to the world user, one per child instance whose secrets differ (`vn-<world>-edge`, `-front`, `-egress`,
      `-plg-<id>` per secret-holding plugin host, one per dedicated child) plus one shared `vn-<world>-sbx` for sim and
      service children, which hold no secrets. They are entered either through `newuidmap`/`newgidmap` (unprivileged at
      run time; distributions that restrict unprivileged user namespaces [ASSUMED, e.g. recent Ubuntu AppArmor policy]
      make the self-test fail visibly) with a non-zero inside uid, an empty capability bounding set and
      `no_new_privs`, or through a supervisor whose service unit grants only CAP_SETUID/CAP_SETGID, used solely on the
      spawn path and never passed to children. Each `secrets/<child>/` is owned by its child's uid; everything else
      stays owned by the world uid, 0700/0600.
  - *Spawn hygiene (Linux):* spawn from one long-lived spawner thread, because the parent-death signal follows the
    creating thread [CONFIRMED V38]. In the child: `setsid()`; stdin from `/dev/null`; stdout and stderr as pipes to the
    supervisor; close every descriptor except the allow-list (bus, ring, log, certificate); rebuild the environment from
    an allow-list (locale, time zone, log level; never secrets, proxies or `LD_*`); no secret in argv;
    `PR_SET_PDEATHSIG(SIGKILL)` after any uid change (credential changes clear it [CONFIRMED V38]) followed by a
    `getppid()` check; `PR_SET_NO_NEW_PRIVS` [CONFIRMED V24].
  - *seccomp-bpf* (default-deny allow-list per child kind, generated, CI-tested, installed by the child mode before any
    untrusted input):
    - resource executors and plugin hosts: `clone3` returns ENOSYS so glibc falls back to `clone` (the filter cannot
      read clone3's flag struct [CONFIRMED V35]; Docker's default profile does the same [CONFIRMED V34]); `clone` only
      with `CLONE_THREAD`; denied: `fork`, `vfork`, `execve`, `execveat`, `unshare`, `setns`, `personality`, `ptrace`,
      `process_vm_readv/writev`, the mount family, `bpf`, `perf_event_open`, the keyctl family, `userfaultfd`,
      `io_uring_*` (io_uring operations bypass syscall filtering [ASSUMED]), `socket`, `socketpair`, `bind`, `listen`,
      `connect`, `accept`/`accept4`; `kill`, `tkill`, `tgkill` and `pidfd_send_signal` only with the child's own pid;
      `ioctl` only for an allow-listed set of request numbers, never `TIOCSTI` or `TIOCLINUX` [CONFIRMED V36]; `prctl`
      only for listed options. A plugin host with `net.direct` may create TCP sockets and connect, with ports bounded
      by Landlock TCP rules where ABI ≥ 4 (destination hosts are not enforced in-process: RES-8). ⟨2026-12-03,
      ADR-0013⟩ A plugin worker may map executable memory only until its last load: then a second filter (TSYNC)
      forbids `PROT_EXEC` mappings for its life, checked by a seal self-test, unless an approved plugin declares
      `exec_memory`; the `plugins` child reads no file under `resources/` (the supervisor sends it the grants).
    - edge children: sockets of their listener families; no exec, ptrace, unshare, setns, mount, bpf or keyctl.
    - core children: no exec, ptrace, unshare, setns, mount or bpf.
  - *Limits:* each child gets its own cgroup v2 leaf (`memory.max`, `pids.max`) when the hierarchy is delegated, rlimits
    otherwise.
  - *Windows:* a distinct AppContainer profile (own package SID) per child instance wherever secret ACLs differ (`edge`,
    `front`, `egress`, each secret-holding plugin host, each dedicated child; secret-less sim and service children MAY
    share one), else a restricted token with a per-instance restricting SID that excludes the world account, at Low
    integrity; only inherited handles (bus pipes, ring, log). Both shapes, and per-instance profiles for ≈20 children,
    are [ASSUMED] until research-analyst supplies primary sources (M2 spike, RES-7). Each `secrets\<child>\` grants only
    its child's SID; `data\`, other secrets and the management pipe grant no child identity; every process DACL
    (supervisor, core and edge children, every script child) denies `PROCESS_VM_READ`, `PROCESS_VM_WRITE`,
    `PROCESS_DUP_HANDLE` and `PROCESS_CREATE_THREAD` to every other child identity. One job object per child:
    `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1` [CONFIRMED V25], a memory limit, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
    [CONFIRMED V39], with the supervisor holding the only handles, so its death kills every child. Environment and argv
    are rebuilt as on Linux; no console.
  - *macOS:* developer tier, no hardening; production refuses public listeners.
  - *Supervisor.* No roles, secrets or listeners. It holds child handles, descriptor pairs and exit statuses; spawns
    children in order; restarts a dead child and passes fresh bus descriptors to its live peers over their control
    pipes; reports every exit to `cm`, which deny-lists the child's certificate (contracts B11); and parses no hostile
    input (rings go to `cm`, I3; control-pipe messages are fixed-format and fuzzed; relayed child output is stripped of
    control characters and capped per line). It SHOULD itself run under systemd, the Windows SCM or a container
    runtime, which restarts the world if it dies. A single-role distributed core or edge node MAY run without it
    (`--no-supervisor`) and then sandboxes itself; script roles always run under it (it brokers their bus links, TD3).
  - *What a child's death does* (RTOs [INVENTED], measured by the chaos suite):

    | Dead | Effect | Recovery |
    |---|---|---|
    | `sim`, `svc`, `plugin`, `dedicated` | its Cells and partitions are fenced after the lease TTL; sweep (contracts §3.5) | restarted; leases reassigned; RTO ≤6-8 s (ADR-0003) |
    | `edge` | its sessions REBIND through other relays or resume | restarted; ≤5 s to a validated path (ADR-0002) |
    | `front`, `egress`, `auth`, `ca`, `mgmt` | HTTPS, outbound, `/join`, enrollment or management pause; live sessions continue | restarted, ≤2 s |
    | `store` | checkpoint, KV and lock writes stall and retry; Cells keep ticking inside the RTJ retention | restarted with replay, ≤5 s |
    | `cm` | every node self-fences at 4 s | restarted; log replay; holders with intact state re-granted at lease_epoch + 1 (contracts A4); RTO ≈10-20 s |
    | supervisor | every child dies (parent-death signal, job object) | the service manager restarts the world from the store |
  - *Residual, stated honestly* (bounded in `spec/threat-model.md`): a compromised script child acts within its
    certificate and assignment. It can assert caller context for the resources and players it hosts (contracts TD5),
    falsify state of entities it holds authority for, replay receipts it received once within their expiry (P6) and
    send any bus message its role allows. It cannot read secrets or store files, open a sibling child, create
    sockets, or forge receipts.
    Code whose principal must not be assertable by co-hosted code runs `isolation = "dedicated"`.
  - *Cost and gate.* M2 measures the layout against a single process: ≤10% tick p99 and ≤15% host CPU [INVENTED], and
    reports the process count on a single PC. If exceeded, the fix is the same-world shared-memory bus accelerator,
    never folding hostile code into a core process.
- **Client core.** Every Rust export is `extern "C"` with `#[unsafe(no_mangle)]` [CONFIRMED V4], wrapped in
  `ffi_guard` (`catch_unwind` → `VN_E_PANIC`); the core then enters FAULTED, disconnects and stops scripts while the
  host keeps running; an escaping panic aborts [CONFIRMED V3]; every C/C++ function Rust calls is `noexcept`. Crash
  dumps are opt-in and scrubbed. The client compiles server-supplied Luau under contracts §5.17 caps and its MAC'd cache.
- **Tests** (chaos suite from M1, extended at M2/M3): panic in a Cell tick (only the attributed session quarantined);
  a poison entity (data quarantined, sessions released); panic in a gateway batch item; panic in a host function called
  from Luau (tainted VMs restart, no module state survives); child abort (ring read by `cm`; a forged ring naming
  unhosted sessions quarantines nobody); killing each core child and the supervisor (no orphans after 1 s [INVENTED]);
  the self-test matrix on Linux and Windows; plugin TOCTOU (a file swapped after hashing is never loaded).

### §5. Release integrity and the updater

- **TUF** [CONFIRMED V10] via `tough` (client) and `tuftool` (repository) [CONFIRMED V7]: root offline, 2-of-3
  hardware keys held by different maintainers [INVENTED]; targets offline or HSM, 2-of-3, with channel delegations
  (stable, beta, dev) and an `sdk` delegation; snapshot and timestamp keys only in the release pipeline (timestamp
  ≤24 h, snapshot ≤7 days [INVENTED]); consistent snapshots; rollback, freeze and mix-and-match refused.
- **Covered:** launcher, updater, `vn-mock-client`, client core and adapters (adapters only from the project's TUF
  repository), server archives and OCI digests, `client-floor.json` (also re-checked at `Hello`), `server-floor.json`
  (used by `vn-list` to delist), and the SDK toolchain (`vn-tsc`, lualib, TypeScript 6.0.2): npm integrity and
  provenance pins before M5, TUF targets after.
- **Authenticode** signs every Windows PE (HSM key) for OS and anti-virus trust; TUF is the update security.
- **Reproducible builds** (pinned toolchain, vendored dependencies, path remapping, `SOURCE_DATE_EPOCH`, `/Brepro`;
  [ASSUMED] sufficient for PE): an independent second builder must match digests before signing.
- **Pipeline:** separate runners and credentials, signed tags, digest-pinned actions, SLSA provenance, no signing
  material in PR CI; cargo-deny, cargo-vet, an SBOM per artefact, the §11 dynamic-dependency check and a T4 review. TUF
  repositories are static files on any HTTPS host.

### §6. Build, toolchains, CI and platforms

- **Rust:** `rust-toolchain.toml` pins 1.100.1 [CONFIRMED V1], edition 2024 [CONFIRMED V2], resolver 3; MSRV = the pin;
  `vn-plugin-sdk` keeps MSRV at N-4; nightly only for Miri, fuzzing and sanitizers.
- **C++ (Q-015 pending, default kept):** C++23 mode with C++20 idioms and the contracts §4.3 allow-list. MSVC 14.52 is
  primary [CONFIRMED V5]; clang-cl from LLVM ≥22 is the second Windows compiler [CONFIRMED V6]; Linux and macOS build the
  portable parts with clang and gcc (minimum versions [ASSUMED], pinned in M0 CI). Fallback if C++23 causes friction:
  `/std:c++20` plus `tl::expected`.
- **Build graph:** the Cargo workspace for Rust; CMake 4.x with presets for C++; Corrosion v0.6.1 [CONFIRMED V6] imports
  `vn-client-core` (fallback: a custom cargo command); vcpkg in manifest mode only once a C++ dependency exists;
  `tools/vn-tsc` is an npm workspace with a lockfile, tested on two Node LTS majors. Rejected: `build.rs` driving C++;
  Bazel/Buck2 (revisit if a clean CI build exceeds 15 min).
- **Lint:** rustfmt 2024; clippy `-D warnings` + `undocumented_unsafe_blocks`; the I0 deny list in ingress crates;
  `unsafe_code = "forbid"` except allow-listed FFI and sandbox modules, each block with `// SAFETY:`; the architecture
  lint (contracts B2); licence lints (cargo-deny 0.22.2 [CONFIRMED V32], SPDX, npm, vcpkg, dynamic dependencies);
  clang-format, clang-tidy, `/W4 /WX /permissive-`; the D3DX9 include lint (§10).

| Tier | When | Scope |
|---|---|---|
| T0 | every PR from M0 | fmt, clippy, nextest, cargo-deny, SPDX, architecture lint, D3DX9 lint, header diff gates |
| T1 | every PR from M1 | cluster-of-one integration with `bus.serialize = always`, ≥2 cell workers and the production child layout; 200-session `vn-bot` smoke; host + stub + mock adapter + ABI layout tests under ASan/UBSan (Linux) and MSVC (Windows); fault injection (§4); the A3 gap test; 60 s fuzz smoke per target. From M2: primitives conformance (contracts P3-P9), the TS differential suite, the `vn verify` reproducibility test on two runners and two Node LTS majors, and the I5 self-test and escape matrix on Linux and Windows |
| T2 | nightly from M1 | Miri; loom (SPSC rings, leases, handoff, RTJ sweep, Raft adapter); TSan; chaos (loss, jitter, reorder, panic and abort injection, kill-at-0.5C/0.9C, core-child and supervisor kills); Linux aarch64, Windows and macOS builds |
| Daily | from M2 | engine watch: releases, security commits and OSV entries for Luau, TSTL/`vn-tsc`, lualib, TypeScript 6.0.2, mlua, openraft, wasmtime/CEF if built; an issue within 24 h; owners per Q-025 (pending) |
| Fuzz | continuous from M1 | persistent corpora ([ASSUMED] ClusterFuzzLite-style runner) for the contracts §5.14 target list plus TUF metadata, manifests and signatures, generated validators (differential against an IR interpreter), supervisor control-pipe messages and the `vn_client_core.h` surface; **Luau compile + run of hostile source** uses the upstream harnesses at our pinned commit [CONFIRMED V30] with our prelude under ASan/UBSan. Release gate: ≥24 h per target, no new crash for 7 days |
| Scale | per milestone | `vn-bot` against a cluster of one and a distributed cluster; bare metal gates; VM, container and Windows profiles reported (D3) |

- **Platforms (D3):** servers on Linux x86_64 and aarch64 and Windows x86_64 (full suite, I5 on both); macOS aarch64 is a
  developer tier. Fast paths (`recvmmsg`/GSO, XDP, io_uring) are optional accelerators. The mock client runs on Linux,
  Windows and macOS; the game shell is Windows x64 only, on hold. cargo-xwin is allowed locally; CI builds Windows
  artefacts on Windows runners (Windows SDK/CRT redistribution terms [ASSUMED] restrictive).

### §7. Repository layout

Replaces "Repo layout (target)" in AGENTS.md once accepted; every name is in contracts §4.1.
```
vinetwork/
├─ LICENSE-MIT  LICENSE-APACHE  SECURITY.md  README.md  AGENTS.md
├─ Cargo.toml  rust-toolchain.toml  deny.toml  rustfmt.toml  clippy.toml
├─ CMakeLists.txt  CMakePresets.json  .clang-format  .clang-tidy
├─ abi/      vn_adapter.h · vn_client_core.h · vn_plugin.h · vn_plugin.hpp · tests/
├─ core/     vn-types · vn-proto · vn-net · vn-repl · vn-spatial · vn-bus · vn-mockworld
├─ server/   edge: vn-relay · vn-gateway · vn-front · vn-egress · vn-assets · vn-voice (reserved)
│            script: vn-cell-worker · vn-services · vn-plugin-host
│            core: vn-cell-manager · vn-ca · vn-auth · vn-store · vn-kv · vn-mgmt
│            bins: vn-server · vn-list
├─ runtime/  vn-runtime-core · vn-runtime-luau · vn-api (generated) · vn-plugin · vn-plugin-sdk
│            vn-runtime-wasm (optional) · vn-runtime-v8 (reserved, not built)
├─ client/   core/vn-client-core · host/ · adapters/{vn-adapter-mock, vn-adapter-stub, conformance}
│            [hold] shell/ · overlay/ · ui-cef/ · adapters/vn-adapter-gtavi/
├─ sdk/      api/ · types/ · templates/ · examples/ (non-normative)
├─ tools/    vn-cli (bin vn) · vn-idl · vn-tsc · vn-luau-dap · vn-bot · vn-capture · vn-launcher · vn-updater · release/ · ci/
├─ data/     mockworld/ (synthetic; no Leonida geodata)
├─ tests/    integration/ · sim/ · chaos/ · load/ · fuzz/ · conformance/
├─ deploy/   container/ · compose/ · k8s/ · systemd/ · windows-service/ · examples/ · hosting/
└─ instruction/  .claude/
```
Binaries: `vn-server`, `vn-list`, `vn`, `vn-bot`, `vn-mock-client`, `vn-launcher`, `vn-updater`. C++ targets: `vn::host`
(on hold: `vn::shell`, `vn::overlay`, `vn::ui_cef`); shared libraries `vn_adapter_mock`, `vn_adapter_stub` (on hold:
`vn_adapter_gtavi`). Every Cargo package declares `license = "MIT OR Apache-2.0"`.

### §8. Packaging and delivery (D2, D3)

- **One server binary per platform.** `vn-server run` is the cluster of one (production: supervisor plus children, §4
  I5; dev: possibly one process); `vn-server run --roles <ids> --join <addr>` is a node of a distributed world with the
  same child layout. `vn world init` creates the WorldId, the offline per-world root CA, the secrets directory with one
  subdirectory per child kind, the data directory and a default config; `vn cluster enroll` issues single-use,
  role-bound tokens (contracts B11).
- **No external dependency in any mode:** the framework store, openraft with one voter, the built-in HTTPS `front`
  (operator certificate, ACME DNS-01, or a self-signed certificate pinned by fingerprint in the join URL for LAN and dev
  [INVENTED]) and built-in management accounts. Owners add their own databases through plugins or HTTP (D11).
- **Growth on the same code paths:** nodes enroll live; voters grow by `add_learner` + `change_membership` [CONFIRMED
  V22]; store replicas follow ADR-0008; there is no database migration step; the non-config steps are in contracts §3.2.
  A single-host cluster of one restarts its core roles on upgrade; zero-downtime upgrades need ≥2 hosts.
- **Artefacts:** archives per platform; a multi-arch OCI image (non-root, read-only root filesystem). A public world in
  a container needs Landlock (Docker's default seccomp profile allows its syscalls [CONFIRMED V34]) or a real uid
  mapping, or the self-test refuses public listeners. Generic manifests (compose, Kubernetes and Helm without provider
  annotations, systemd, a Windows service), example topologies and the multi-tenant hosting guide (contracts B10).
- **Configuration and secrets:** a world config, a node config and non-secret environment overrides; keys only in the
  secrets directory; `vn doctor` refuses inline secrets and secret-looking environment variables; no cloud metadata.
- **Versions, updates, backups:** one `vn-server` version; rolling updates (readers accept N and N−1); every artefact
  signed (§5); `vn backup` and `vn restore` per contracts §3.6 S6.

### §9. Component diagram (proposed for 02-architecture v1)
```
 PLAYER / DEVELOPER PC                         ANY HOST: one PC · bare metal · VM · container
 vn-mock-client (M1)                           vn-server run (production) = minimal supervisor + children
   C++ vn::host ─vn_client_core.h─► Rust core    supervisor: no roles, secrets or listeners; spawns, brokers
   Rust core ─vn_adapter.h─► vn_adapter_mock     descriptors, restarts; job objects / parent-death signal
 vn-launcher + vn-updater (M5, TUF)              core:   cm (openraft) · store (+KV) · auth · ca · mgmt (local socket)
 [HOLD] shell · overlay · vn_adapter_gtavi       edge:   edge (relay, gateway) · front (HTTPS) · egress (outbound)
        │                                        script: sim ×N · svc ×N · plugin-host ×N · dedicated ×N
        │ UDP via relays · HTTPS via front       every link: mTLS over inherited UDS = the distributed bus
        └──────────────────────────────────────► off-site relays (M3, dialled outbound) · web relays for TCP 443
 children: Landlock or own uid + seccomp (Linux) · AppContainer or restricted token + job object (Windows)
 vn-bot: thousands of sessions per process · vn-list: optional, separate trust domain, never issues tokens
 Owners add: gamemode resources (Luau/TS) · plugins for their database and services · admin panels on the management API
```

### §10. Renderer and the D3DX9 rule (on hold with the overlay)

- The GTA VI PC renderer is [UNKNOWN] (Q-019); lineage points to D3D12 with a possible Vulkan path [CONFIRMED V8]; D3D9
  is effectively excluded [ASSUMED].
- When the overlay resumes, it hooks at present time behind `vn_overlay_backend` (D3D12, Vulkan, D3D11 for dev windows,
  null), per ADR-0005/0009, never touching anti-cheat-protected paths (Q-003). If ADR-0009 picks CEF: sandbox on, site
  isolation, bundle origin only, no `file://`, no remote navigation, strict CSP, and the engine patch SLA.
- **D3DX9 (user rule, binding).** D3DX9's device-dependent helpers need an `IDirect3DDevice9` and cannot draw into a
  D3D12/Vulkan swapchain [ASSUMED], so D3DX9 appears nowhere in the overlay path; math uses `vn-types` or DirectXMath.
  **If D3DX9 is ever used** (a D3D9 test harness, a legacy tool), it **must** be included as
  `#include <directxsdk/d3dx9.h>`. A CMake interface target `vn::directxsdk` adds the include root; the legacy SDK is not
  vendored (redistribution terms [ASSUMED] restrictive); a CI lint rejects any other spelling (`<d3dx9.h>`, `"d3dx9.h"`,
  a direct `d3dx9math.h`).

### §11. Licensing and dependency policy (D10; Q-014 closed)

- **Project licence:** dual MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`); every Cargo package declares it;
  every source file carries `SPDX-License-Identifier: MIT OR Apache-2.0`; contributions are inbound = outbound, with a
  proposed DCO sign-off [INVENTED process; tooling-engineer drafts the guide].
- **Allowed** (`deny.toml`, and the same list for npm and vcpkg): MIT, MIT-0, Apache-2.0, Apache-2.0 WITH
  LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, 0BSD, BSL-1.0, Unicode-3.0, CC0-1.0, CDLA-Permissive-2.0 (data),
  OFL-1.1 (fonts only). Conjunctive expressions pass when every part is allowed, disjunctive ones when one part is. The
  checked dependencies pass [CONFIRMED V31].
- **MPL-2.0:** only as an unmodified registry dependency, listed by name with a justification in `deny.toml`, recorded
  in the SBOM, with its source linked in release notes (a file-level copyleft; [ASSUMED] legal reading, counsel not
  consulted). A modified MPL dependency needs a chief-architect ADR.
- **Denied in any form: GPL-\* and AGPL-\***: not vendored, not linked statically or dynamically, not loaded at run time,
  not required at run time (npm, vcpkg, or system packages our binaries need). Also SSPL, BUSL, Commons Clause,
  non-commercial and unknown terms. **LGPL-\*** only as an unmodified, dynamically linked system library, each with an
  ADR and the human's approval. No exception without a chief-architect ADR and the human's approval.
- **Platform and compiler runtimes** (the only carve-outs; recorded here for the human's approval):
  - glibc, LGPL-2.0-or-later [CONFIRMED V40], unmodified and dynamically linked on `*-linux-gnu` builds: this ADR is
    its LGPL entry. Static Linux builds use musl (MIT) [INVENTED choice] and need no entry.
  - libgcc_s and libstdc++ are GPL-3.0 with the GCC Runtime Library Exception 3.1, which lets target code combined with
    the runtime library be conveyed under our terms [CONFIRMED V41]; they count as compiler output, not as GPL
    dependencies. Rust `*-linux-gnu` binaries link libgcc_s for unwinding [ASSUMED]; C++ parts built with clang and
    libc++ (Apache-2.0 WITH LLVM-exception) avoid libstdc++.
  - The MSVC CRT and the Windows SDK runtime are platform runtime.
  - A release check lists every binary's dynamic dependencies (ELF `DT_NEEDED`, PE imports) and fails on anything not on
    this list or the allow-list.
- **Notices:** the release pipeline aggregates licence texts and Apache-2.0 `NOTICE` files per artefact.
- **Clean room (D9):** no code, docs, product or command names, or marks from FiveM/CitizenFX [CONFIRMED V13], RageMP
  or alt:V, and no code from GPL gamemode frameworks (ESX, QBCore, Qbox, ox_inventory) in any form, including quoted
  configuration lines. They are design references for API shape only.

## Consequences

**Positive**
- Memory-safe parsing of all network input at both ends; one implementation of protocol, replication and scripting for
  server, client and bots; one VM family (D8).
- One binary on one PC with no external service grows to many hosts on the same code, consensus and store (D2, D3);
  owners choose their own databases and gameplay (D11).
- Hostile code never shares an address space or a readable file with keys, the CA or the store, on Linux and Windows,
  via the distributed code path; a host without a barrier fails closed.
- A control-plane abort costs one core child; a cluster of one recovers by itself; a crafted input or forged ring
  cannot kick a crowd. Releases resist key compromise and the licence is enforced mechanically.

**Negative**
- More processes on a single PC and OS-specific sandbox code with its own test matrix; overhead measured at M2.
- Hosts without Landlock and without a second uid (or the Windows equivalents) cannot run public worlds until an
  administrator adds one (RES-6).
- Out-of-process plugins pay an IPC hop per call; database drivers that open their own sockets need `net.direct`, which
  bounds ports but not hosts (RES-8).
- Two toolchains once C++ work resumes; TS authors and operators' build machines need Node.
- Release ceremony: TUF, Authenticode, reproducible builds, hardware keys, two builders.

## Follow-up tasks (owner: acceptance criteria)

1. **tooling-engineer, workspace skeleton (M0):** §6, §7, §11 with empty crates. T0 green; the D3DX9, header-diff,
   architecture, licence, SPDX and dynamic-dependency checks each fail on a seeded violation.
2. **server-engineer with network-architect, cluster of one (M1):** `vn-server run` starts the supervisor, core children
   (`ca`, `cm` on one-voter openraft, `store`, `auth`, `mgmt`), an edge child and 2 cell workers; 200 `vn-bot` sessions; a
   seeded Cell panic leaves other Cells ticking, is restored in ≤2 s [INVENTED] and quarantines only the attributed
   session; a seeded child abort is recovered with ring attribution read by `cm`; killing `cm`, `store` or `auth`
   recovers within the death-table RTOs, and killing the supervisor leaves no orphans; RTJ chaos loses no entity.
3. **server-engineer with security-engineer, production process model (M2):** I5 is the default; the self-test matrix
   passes on Linux (Landlock; per-child subordinate uids) and Windows (per-instance AppContainer; restricted token),
   sibling probes included; "no Landlock, single uid" and "unrestricted token" refuse public exposure; no child reads
   foreign keys or opens a sibling; overhead ≤10% tick p99.
4. **client-engineer with tooling-engineer, client FFI spike (M1):** `vn::host` + `vn-client-core` + both adapters on
   Linux and Windows pump at 60 Hz for 10 minutes without CRT, allocator or symbol conflicts; an injected Rust panic
   returns `VN_E_PANIC` and the host survives; ASan clean; sizes reported.
5. **server-engineer, plugin host (M3):** the same plugin binary runs in-process (inside a script child) and in a
   plugin-host child; validators on every call; manifest capabilities enforced (an undeclared host call or egress
   destination is refused); a swapped file is never loaded on Linux or Windows; the dependency preload or static-link
   rule is proven; `vn plugin fuzz` runs a generated harness.
6. **security-engineer (T4):** write `spec/threat-model.md` v0, then review §2, §4, §5, §11, the unsafe allow-list and
   the fuzz list against it.
7. **tooling-engineer, release design (doc now, build M5):** a `tuftool` repository with offline root/targets and an
   expiring timestamp, a rollback-refusal test, an independent rebuild with matching digests, the SDK delegation and
   `server-floor.json`; `SECURITY.md` at M1; the engine watch at M2 opens a test issue from a seeded OSV entry.
8. **qa-engineer, `vn-bot` spec:** ≥5,000 sessions per process on 8 cores against a cluster of one [INVENTED target].
9. **chief-architect, after acceptance:** AGENTS.md layout from §7; 01-agents ownership for `core/` (network-architect
   specs, server-engineer implements), `abi/` (chief-architect), `deploy/` (tooling-engineer), `data/mockworld`
   (advised by gameplay-designer and story-oracle); 02-architecture from §9; roadmap, glossary, 04-open-questions.

**Revisit if:** the GTA VI PC build has a non-MSVC ABI or forbids a DLL; the FFI spike fails; serialize-always or I5
costs >10% tick p99 after the shm accelerator; many hosts lack both Landlock and a second uid, or AppContainer cannot
carry inherited pipes; one openraft voter cannot carry a cluster of one; Corrosion or build times fail; Rust hooking
matures enough for a Rust shell.

## Revision 4 — 2026-11-29

Applies D11 and contracts rev 3. Findings owned by other documents are mapped in contracts' Revision 4 table. Length:
81,026 → ≈58,900 bytes (−27%) and 11,245 → ≈8,300 words (−26%). The revision 2 and 3 changelogs are
removed for length; the r2 and r3 reviews record the outcome of every earlier finding.

Found while revising: `ca` is an M1 child (M1 children need certificates); script children in distributed mode get
bus links dialled by the supervisor; the `egress` child; `net.direct` for database drivers; the parent-death signal
follows the spawning thread and is cleared on uid change [CONFIRMED V38]. The per-finding table (r3 ids) was removed
in revision 4.1 for length; the r4 reviews' "Earlier findings: status" tables record each outcome.

## Pointer — 2026-12-03 (ADR-0013)

I5 seccomp for plugin workers and the `plugins` child's read set are amended by ADR-0013 (Accepted): seal after the
last load, `exec_memory` opt-out, grants pushed by the supervisor instead of reading `resources/`. No other I5 text
changes.

## Revision 4.1 — 2026-11-29

Paragraph fixes from `reviews/2026-11-29-review-r4.md` (no new design round).

| Finding | Resolution |
|---|---|
| SEC4-3 (major) sandbox identity per child kind | I5: per-instance identities wherever secret ACLs differ (Windows package or restricting SID; Linux per-child uids incl. `-plg-<id>` and dedicated children); every child non-dumpable; DACLs deny every other child; sibling probes in the self-test and follow-up 3; contracts TD4 |
| RED4-12 data directories vs canaries | I5 table: `store` gets `data/privacy/` and `data/backups/`, `plugin-N` its `data/plugins/<id>/`; canaries narrowed to `data/store/`, `data/raft/`, `data/privacy/` and other plugins' data |
| RED4-13 uid-only hosts with plugin secrets; user-namespace capabilities | per-plugin uids; non-zero inside uid, empty bounding set and `no_new_privs`, both in the matrix |
| SEC4-11, SEC4-16, SEC4-12, SEC4-6 (4) | start gate covers relay links ("public", TD4); `--no-supervisor` only for core and edge roles; in-process plugins only without secrets, egress or `net.direct`; supervisor strips control characters from child output |
