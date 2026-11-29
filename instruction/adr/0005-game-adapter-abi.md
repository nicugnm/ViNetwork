# ADR-0005: Game Adapter ABI (`abi/vn_adapter.h` v1.0)

- Status: Proposed
- Date: 2026-11-29
- Author(s): client-engineer
- Reviewers: chief-architect (owner of `abi/`), network-architect, runtime-architect (natives, ADR-0006 §7),
  security-engineer (T4 on §6, §10, §11), tooling-engineer (header and layout gates)

## Context

The client core (`vn-client-core`, Rust) must drive a game through a narrow, versioned C ABI so that adapters can be
swapped and updated independently of the core and the host (02-architecture "Game Adapter"; ADR-0001 rev 4 §3;
contracts rev 3 §4.2 item 1). M1 needs two adapters behind it: `vn-adapter-mock` (Rust cdylib over the deterministic
mock world) and `vn-adapter-stub` (C++23 shared library that proves the header from C++). The GTA VI adapter is on hold
(D1), so this ADR contains **no game facts**: everything game-specific is a capability, an opaque id or adapter data.

Binding inputs, cited and not restated: ADR-0001 rev 4 §3 (exactly three C ABI headers; fixed-width POD types whose
first field is `struct_size`; `vn_str`; `uint8_t` booleans; enums as `uint32_t`; whoever allocates frees; callbacks
`(fn, void* user)`; `int32_t vn_status`; one query symbol; `major<<16 | minor`; layout tests), ADR-0001 §4 "Client core"
(`ffi_guard`, `VN_E_PANIC`, FAULTED, `noexcept`), contracts §4.3 (C++23 dialect, no exceptions or RTTI across `abi/`),
§5.12 (client ceiling: raw invoke never in release builds), L7 and Q-027 (collision, fade, ground capabilities),
ADR-0003 §D10 (ambient capabilities), ADR-0006 §7 (natives files and safety classes).

Facts:
- A Rust panic that escapes an `extern "C"` function aborts the process since Rust 1.81 [CONFIRMED](https://blog.rust-lang.org/2024/09/05/Rust-1.81.0/, 2026-11-29).
- A C++ exception escaping a `noexcept` function calls `std::terminate` (ISO C++ [except.spec]) [CONFIRMED](https://eel.is/c++draft/except.spec, 2026-11-29).
- That a shipped game's main loop is hookable from one game thread with safe points is [ASSUMED] (Q-004).
- Every property of GTA VI (coordinate frame, entity model, natives, threading) is [UNKNOWN] (Q-001, Q-005, Q-027).

Forces: hosts are Rust (`vn-mock-client`) and C++ (`vn::host`, held shell); adapters are Rust or C++ from different
compilers and loaded at run time; tests need a deterministic headless world; per frame the core makes O(K) calls
(K ≤ 128 visible entities, ADR-0003 §D9), so a function-pointer call per entity is affordable.

## Options

1. **One exported query symbol returning a versioned, immutable function table** (C ABI). Chosen.
2. C++ abstract class (vtable): layout, exceptions and RTTI differ between MSVC, GCC and clang. Rejected (ADR-0001 §3).
3. Many exported free functions: symbol churn, no per-table minor versioning. Rejected.
4. Adapter out of process over IPC: the safe point needs synchronous same-thread calls. Rejected for game adapters
   (a test adapter may still proxy over IPC behind the same table).
5. Command buffer (the core writes a batch, the adapter executes it): cheaper at very high K, worse per-call errors.
   Deferred: a later minor MAY add batch entry points next to the per-entity ones (Consequences).

## Decision

### §1 Binary shape and discovery
- An adapter is a shared library exporting exactly one symbol, `vn_adapter_query` (`VN_ADAPTER_QUERY_SYMBOL`):
  `vn_status vn_adapter_query(uint32_t host_abi_version, const vn_adapter_api** out)`. It writes a pointer to a static,
  immutable `vn_adapter_api` table valid until the library is unloaded. Rust adapters may also be linked statically
  (rlib) and called through the same table; the core sees no difference.
- Adapters are loaded only from the project's signed update channel (ADR-0001 §5; threat model T-21); loading policy
  belongs to the host and is out of scope here.

### §2 Versioning
- `VN_ADAPTER_ABI_VERSION = major << 16 | minor`, v1.0 today. `vn_adapter_query` returns `VN_E_VERSION` and writes
  NULL when the host's major differs from the adapter's; the host refuses the adapter likewise.
- Minors are additive only: new functions are appended to the table and new fields to the end of structs. The table's
  `struct_size` tells the host which entry points exist; the host checks
  `struct_size >= offsetof(vn_adapter_api, fn) + sizeof fn` (`VN_ADAPTER_HAS`) before calling one added later.
- Input structs: the callee rejects `struct_size` below the v1.0 size with `VN_E_INVALID_ARGUMENT`, reads
  `min(struct_size, own size)` bytes and defaults the rest. Output structs: the caller sets `struct_size`; the callee
  writes at most that many bytes and sets `struct_size` to what it wrote.
- Frozen value types (`vn_str`, `vn_vec3`, `vn_quat`, `vn_transform`, `vn_value`) have no `struct_size` and change only
  with a major. Layout is pinned by `_Static_assert`/`static_assert` in `abi/tests` and Rust `const` asserts in
  `abi/rust/vn_adapter.rs`; both must agree (CI).

### §3 Types
Fixed-width integers, `float`, `double`, `size_t` only in `vn_str`; booleans are `uint8_t`; enums are `uint32_t`
constants; handles are opaque. `vn_str {const char* ptr; size_t len}` is UTF-8 and not NUL-terminated.
- **Frame of reference** (game-agnostic contract): right-handed, metres, +x east, +y north, +z up (vn-types `Vec3`);
  rotation is a unit quaternion `(x, y, z, w)`; velocity in m/s. Adapters convert from their game's frame ([UNKNOWN]
  for GTA VI) and refuse non-finite input with `VN_E_INVALID_ARGUMENT`.
- **Handles** `vn_adapter_handle` (`uint64_t`, 0 = none) are issued by the adapter per instance, unique for the
  instance's lifetime (never reused), and detect staleness (`VN_E_NOT_FOUND`). They never cross the network: the core
  maps wire entity ids (contracts §2.5) to handles.
- **Models** are opaque `uint64_t` ids from the adapter's data files (with provenance tags); the core never interprets
  them. Model 0 is never valid (`VN_E_INVALID_ARGUMENT`); an unknown model is `VN_E_NOT_FOUND`.

### §4 Status codes (shared `vn_status` space)
`vn_status` is `int32_t`: 0 `VN_OK`, negative errors, no positive values. `vn_adapter.h` owns the space and
`vn_client_core.h` includes it, so both client ABIs speak one set: `INVALID_ARGUMENT` −1, `UNSUPPORTED` −2 (capability
absent), `VERSION` −3, `STATE` −4 (wrong lifecycle state or forbidden re-entrancy), `NOT_SAFE_POINT` −5, `WRONG_THREAD`
−6, `NOT_FOUND` −7 (unknown or stale handle, unknown model or native), `LIMIT` −8 (capacity or buffer too small),
`PANIC` −9 (a panic or exception was caught at the boundary; the component is now FAULTED), `FAULTED` −10, `IO` −11,
`INTERNAL` −12. New codes are appended; callers treat unknown negative codes as `INTERNAL`.

### §5 Lifecycle and the frame / safe-point pump
```
 query ─► create(info) ─► CREATED ─set_frame_callback(fn)─► RUNNING ─set_frame_callback(NULL)─► CREATED ─► destroy
                                    any state ─caught panic/exception─► FAULTED (only destroy is legal)
 per frame, on the game thread:  adapter safe point ─► fn(user, frame) ─► host: vn_core_pump(core, &in, &out)
                                                                         └─► core ─► world calls on the table
```
- `create` attaches the adapter to its game (installs hooks if it has any) and returns an instance; `destroy` detaches
  and frees it. `destroy(NULL)` is a no-op. One instance per game process is the expected case; a headless adapter MAY
  allow several (the mock does, for bots).
- **Safe point.** The adapter invokes the frame callback once per game frame at a point where world state may be read
  and written. World functions (§7, §9) are legal **only inside the callback** and return `VN_E_NOT_SAFE_POINT`
  otherwise. The host calls `vn_core_pump` inside the callback; the core calls the adapter only inside `pump` (ADR-0001
  §3). `vn_adapter_frame` carries `frame_index` (monotonic from 0), `time_us` (adapter monotonic clock), `dt_us` and
  flags: `WORLD_READY` (world calls will succeed; clear during loading) and `SHUTDOWN` (the game is exiting: disconnect,
  remove the callback, destroy).
- **Host-driven frames.** Adapters with `VN_CAP_HOST_STEP` (headless, tests) expose `step(inst, dt_us)`, which
  advances the world by `dt_us` and then runs the callback synchronously, once. Game adapters drive frames from their
  own hook and return `VN_E_UNSUPPORTED` from `step`.

### §6 Threading and re-entrancy
- An instance is single-threaded. Its **game thread** is the thread that runs the frame callback (for host-driven
  adapters, the thread that called `create`). Every call except `get_info` must come from it; others get
  `VN_E_WRONG_THREAD`. No adapter function blocks on the network or on another thread.
- Inside the callback the host may call world functions (directly or through the core), but not `destroy`,
  `set_frame_callback` or `step` on that instance: the last two return `VN_E_STATE`, and `destroy` (which has no
  status) refuses and leaks rather than free a running instance. The adapter never calls the callback after
  `set_frame_callback(NULL)` or `destroy` has returned, and never holds an adapter lock while the callback runs.
- Optional log callback (`vn_adapter_log_fn`): any thread, must not call back into the adapter.

### §7 Entities and transforms (world functions)
- `entity_spawn(desc)` creates a ped, vehicle or object (`VN_ENTITY_KIND_*`) from `model` at `transform`.
  `VN_SPAWN_FLAG_REMOTE` marks a network-driven entity: the adapter stops local AI and integration for it where it can
  and the core sets its transform every frame. A kind without its capability is `VN_E_UNSUPPORTED`.
- `entity_despawn(h)`; despawning the local player is `VN_E_STATE`. An entity the game removes by itself (culling,
  death) is reported as `VN_E_NOT_FOUND` on the next call; the core forgets the handle and respawns from the next
  snapshot if the entity is still in its interest set.
- `entity_get_transform(h)` / `entity_set_transform(h)`: the transform is `{position, rotation, velocity}`; set is an
  immediate placement (no blending: the core smooths, ADR-0002 §D7). Without `VN_CAP_VELOCITY` velocity is ignored on
  set and zero on get, and the core derives velocity from Δp/Δt.
- `get_local_player(h)` returns the player's own ped (`VN_CAP_LOCAL_PLAYER`); the core binds it to the avatar the
  server grants it, it never spawns one.

### §8 Capabilities and provenance
- `get_capabilities` returns two 64-bit masks: `supported` (bit *i* = capability *i* offered) and `confirmed`
  (subset of `supported`: behaviour is [CONFIRMED] with a cited source). `supported & ~confirmed` is [ASSUMED]; a clear
  `supported` bit is unknown or absent. `get_capability_info(cap)` returns the provenance and a static source string
  (citation, data-file path or "synthetic"). Unknown or reserved bits are never set; hosts ignore unknown bits.
- v1.0 bits: 0 `ENTITY_PED`, 1 `ENTITY_VEHICLE`, 2 `ENTITY_OBJECT`, 3 `TRANSFORM_READ`, 4 `TRANSFORM_WRITE`,
  5 `VELOCITY`, 6 `LOCAL_PLAYER`, 7 `HOST_STEP`, 8 `DETERMINISTIC` (same seed and call sequence → same results),
  9 `NATIVES_INVOKE`, 10 `PAIRWISE_NO_COLLISION`, 11 `SCREEN_FADE`, 12 `GROUND_HEIGHT` (10-12: L7, Q-027),
  13 `AMBIENT_DENSITY_CONTROL`, 14 `LOCAL_ENTITY_SUPPRESSION`, 15 `DETERMINISTIC_SEEDED_POPULATION` (13-15: ADR-0003
  §D10). Bits 10-15 are reserved names with no entry points in v1.0; a later minor adds them.
- Higher layers degrade on absent capabilities and never depend silently on an [ASSUMED] one (AGENTS.md rule 3): the
  core reports every [ASSUMED] capability it uses in its log and stats, and the server's adapter-class table (contracts
  L2) keys on adapter id and version from `get_info`, never on client-reported masks alone.

### §9 Natives (placeholder)
`natives_invoke(inst, native_id, args, arg_count, result)` with `vn_value` (a tagged POD: none, bool, i64, f64, vec3,
str, handle) is reserved for M2 (ADR-0006 §7): `native_id` comes from the adapter's `natives/<adapter>-<build>.json`
with a safety class each; the client ceiling (contracts §5.12) filters at load, so raw invoke never reaches release
builds. In v1.0 it is a safe-point world function; argument strings are borrowed for the call, result strings stay
valid until the next call on the instance. The mock implements two synthetic natives for tests (1 `mock.echo`,
2 `mock.entity_count`) plus, only when created with `allow_debug_panic=1`, a fault-injection native that panics on
purpose (§11 test); the stub returns `VN_E_UNSUPPORTED`. TODO(M2): natives files, classes, ceiling.

### §10 Ownership and lifetime
- The adapter allocates and frees the instance (`create`/`destroy`) and everything it hands out; the host frees nothing
  it got from the adapter. Strings in `vn_adapter_info` and `vn_adapter_cap_info` are static until unload.
- Pointers passed into a call are borrowed for that call only; adapters copy what they keep (including the
  `create_info.config` string). The callback's `user` belongs to the host and must outlive the registration.
- The host destroys every instance before unloading the library; the core never outlives the instance it drives.

### §11 Faults: no panics or exceptions across the ABI
Every C++ adapter function is `noexcept` (the header's function-pointer types are `noexcept` in C++, so a throwing
function does not compile into the table) and compiled without RTTI across `abi/` (contracts §4.3). Every Rust adapter
function wraps its body in `catch_unwind`: a caught panic returns `VN_E_PANIC` and makes the instance FAULTED; an
uncaught one aborts (Rust ≥ 1.81). The same holds for callbacks the adapter calls: hosts make them `noexcept` and
non-unwinding. A FAULTED instance refuses everything except `destroy`, so the host can disconnect and keep the game up.

### §12 Conformance
`client/adapters/conformance` is a C++23 program run against every adapter binary (CI T1, under ASan/UBSan on Linux):
version negotiation, `struct_size` rules, info strings, capability masks and provenance, lifecycle and re-entrancy,
safe-point and thread enforcement, spawn/despawn/get/set per supported kind, stale handles, non-finite refusal, local
player, natives (unsupported or the mock's echo) and, with `DETERMINISTIC`, two identical runs. The mock and the stub
pass it; game adapters must pass every test their capabilities allow before they ship.

## Consequences

- Positive: one table works from Rust and C++ hosts and adapters; the mock and stub prove the header from both
  languages; no game fact enters the ABI; capabilities let higher layers degrade instead of guessing.
- Negative: one indirect call per entity per frame; the safe-point rule forces all world access onto one thread; a
  game whose main loop cannot be hooked safely (Q-004 false) needs a different §5 design.
- Follow-up (owner): chief-architect accepts and records `abi/` ownership; tooling-engineer adds the `vn_client_core.h`
  diff gate (`abi/gen-headers.sh --check`) and runs the conformance suite and layout tests in T1; runtime-architect
  defines the natives file and classes (M2); research-analyst answers Q-004/Q-027 before any game adapter.
- Revisit if: K or the per-entity call cost exceeds the 2 ms client frame budget (contracts §5.10) → add batch entry
  points in a minor; a game needs entities owned off the game thread; Q-004 resolves negatively.
