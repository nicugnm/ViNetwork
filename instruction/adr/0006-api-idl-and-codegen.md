# ADR-0006: Public API IDL, code generation, SDKs, versioning and docs

- Status: **Proposed** (revision 4, 2026-11-29). Author: runtime-architect. Reviewers: chief-architect,
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see `reviews/2026-11-29-review-r4.md`.
  scripting-engineer (generators, harness), network-architect (codecs, wire ids, receipts), security-engineer
  (validation, receipts, natives classes, plugin harnesses), tooling-engineer (docs site, CI).
- Reviews: rounds 1-3 in `reviews/` (r3: accept with minor edits). Revision 4 applies D11 and `spec/contracts.md` rev 3
  (changelog at the end); Proposed until the human accepts it with contracts rev 3 and the §9 spike passes.
- Binding: D1-D11; contracts rev 3 (**C§n** and its rule ids); ADR-0004 rev 4 (**4§x**); ADR-0001 rev 4 §2, §4 I0.
  Local ids: G goal, W evidence.

## Context
ADR-0004 puts every script side on Luau, TypeScript compiled to it (D8); WASM is optional, C# gone (D7), no porting
layer (D9), and no framework API has a money, item or database type (D11, C§1 F2). The IDL must deliver:
- **G1 One schema** → Rust host traits, **one** Luau binding for Luau and TS, typings, validators, fuzz harnesses,
  wire-codec inputs (ADR-0003), and for plugins `vn_plugin.h`, IPC stubs and script modules (C§4.2, P8).
- **G2** Checkers, binder and generators enforce sides and capabilities; client worlds never contain never-grantable
  natives or `server-only` interfaces (`http`, `kv`, `leases`, `script.eval`, plugins, Instances, hooks, management).
  **G3** Resources and plugins declare their schemas and use each other's across languages; client→server events are
  typed **and** value-constrained. **G4** A lock file and a diff gate enforce versioning.
- **G5** Script-visible integers stay ≤ 2^53−1 (4 F03); TS follows the 4§b.3 dialect; C++ uses `std::expected`
  (W07; Q-015 pending). **G6** Natives come per adapter build with a safety class each (Q-005 [UNKNOWN]).
- **G7** The IDL carries the delivery class (C§5.2), caller ACLs, ranges, replication defaults, logical-Space scopes,
  component byte budgets, `entity-id` wire marks (C§2.5) and the primitive markers `mutating` (P3), `fenced` (P4),
  `attest`/`receipt` (P6), `reach` (V5). **G8** Docs show every item in TS and Luau; CI compiles every example.

### Evidence (2026-11-29 unless noted)
| Id | Fact | Tag |
|---|---|---|
| W01 | WIT: packages with semver, interfaces, worlds, `use`, records, variants, enums, flags, options, results, lists, tuples, resources, `async func`, `stream` | [CONFIRMED](https://github.com/WebAssembly/component-model/blob/main/design/mvp/WIT.md) |
| W02 | The only attributes are the gates `@since`, `@unstable`, `@deprecated`; no custom attributes or constants | [CONFIRMED](WIT.md §Feature Gates) |
| W03 | Identifiers are kebab-case; `%` escapes keywords | [CONFIRMED](WIT.md §Identifiers) |
| W04 | `wit-parser` 0.263.0 keeps `///` docs as `Docs { contents }` | [CONFIRMED](https://docs.rs/wit-parser/latest/wit_parser/struct.Docs.html) |
| W06 | Adding a `variant` case is breaking "at least until subtyping is relaxed"; records assumed the same | [CONFIRMED](WIT.md) variants; [ASSUMED] records |
| W07 | MSVC 14.52 ships stable `/std:c++23` | [CONFIRMED](https://learn.microsoft.com/en-us/visualstudio/releases/2026/release-notes, 2026-11-28) |
| W08 | TSTL needs `this: void` on host free functions; declarations change emitted code | [CONFIRMED](https://typescripttolua.github.io/docs/advanced/writing-declarations) |
| W09 | Items using or inside gated items must be compatibly gated; `@since` xor `@unstable`; gated packages carry a version | [CONFIRMED](WIT.md §Rules for feature gate usage) |
| W10 | `wit-parser`, `wit-bindgen` "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"; `wasmtime` "Apache-2.0 WITH LLVM-exception"; `mlua`, `luau0-src` MIT | [CONFIRMED](crates.io API) |
| W11 | The five §3 packages, with `@since` on every item incl. `use`, parse and resolve under `wit-parser` 0.263.0 without feature flags (`resource` as a field name needs `%`) | [CONFIRMED](local run) |

## Options
1. **WIT + a ViNetwork profile → our IR → our generators:** a standard (W01) with a maintained parser (W04); worlds give
   sides, interfaces capabilities, gates versions; WASM stays open. Cons: doc-comment tags (W02), frozen shapes (W06).
2. **Custom IDL** (KDL/TOML): first-class tags, but our own grammar, parser and LSP.
3. **Rust macros, FlatBuffers/Cap'n Proto or `.d.ts` as IDL:** implementation-led, no side concept, or no integers.

## Decision
**Option 1**, gated by the §9 spike. WIT is the single source for the framework API, resource schemas and plugin
packages; `vn-idl` turns it into an IR (`api.json`) that every generator reads; all IDL dependencies are permissive
(W10, D10). If the spike fails, a KDL front end replaces the parser and nothing else changes.

### 1. Profile
| WIT | ViNetwork meaning |
|---|---|
| **world** | **Side**: `vn:api/client`, `vn:api/sim`, `vn:api/service`; `vn:api/shared` is their intersection; generation fails if the client world imports a `server-only` interface |
| **interface** | **Capability unit** (`@vn capability=<id>`, default its name); ungranted, it does not resolve (`CapabilityError`); per-resource typings hold only requested capabilities, so other use is a type error |
| **version + gates** | one train for `vn:*` (§4); every `vn:*` item carries `@since` or `@unstable` (W09); resource and plugin packages version as a whole |
| `async func` | TS `Promise<T>`; Luau yields; Rust `async fn`; C callback + completion token; the 4 SR5 deadline applies |
| `resource` | node-local handles only (HTTP body, KV cursor, pending join, UI view); entities and players are `safe-int` ids; keyword names take `%` (W03) |
| `result<T, E>` | TS throws `VnError<E>` with case subclasses (`LockedError`, `StaleLeaseError`, `NotAuthorityError`, `TimeoutError`); Luau `error(VnError)`; `@vn errors=value` returns `{ ok, value }` / `{ ok: false, error }`; Rust `Result`; C++ `vn::Result` |
| `///` docs | user docs; trailing `@vn` lines are stripped from published docs |

**Delivery classes (P2)**, derived from the construct (docs badge, typings comment): `client->*`
events at-most-once (reliable in a session), `*->client` reliable in a session; `service` and `plugin-service`
functions at-least-once under one CallId with the deadline; exports synchronous; components migrate (last checkpoint on
a crash); `state` records keep the last committed value (may lose ≤ C); `vn:kv` durable on ack; `vn:http` at-most-once
unless marked idempotent; `vn:cluster` at-most-once.

**Shared types** (`vn:types`, §3a): `entity-id`, `player-id`, `space-id`, `epoch`, `time-ms`, `idem-key`, `lease`,
`receipt`, and `server-only` `space-ref` and `caller-context`. No AuthSpaceId, layer index, LayerGroupId or CellId type
exists in a script world (L10), and no `vn:*` package has a money or item type (F2).

### 2. `@vn` tags
Syntax: `/// @vn key[=value] ...` as an item's last doc lines; `vn idl lint` rejects unknown or misplaced keys.

| Tag (position) | Meaning |
|---|---|
| `safe-int` (u64/s64 alias) | `number` ≤ 2^53−1, checked at the boundary; a 64-bit newtype in Rust/C/C++; bare u64/s64 rejected in script worlds |
| `entity-id` (alias, with `safe-int`) | codecs mark the field and gateways translate it to a wire id (C§2.5) |
| `receiver=<type>` (interface) | functions taking `<type>` first become methods (`veh:position()`) |
| `native-type(luau=vector, ts=Vec3, rust=glam::Vec3, c=vn_vec3, cpp=vn::Vec3)` (record) | fast native math types |
| `cost=cheap\|normal\|expensive`, `max-results=<n>` (function) | budget weight (4§h); results capped and chunked |
| `range=min..max`, `max-len=<n>`, `allow-nonfinite` (field, parameter, alias) | inclusive bounds; bytes (valid UTF-8) or elements; `client->*` floats finite unless opted out; enforced before `client->*` dispatch and every `mutating` call |
| `component replicate=owner\|nearby\|space\|none persist=<bool> max-bytes=<n> space-change=keep\|drop` (record) | ECS component; default `owner`; `max-bytes` required (ADR-0003 rich-state term); `drop` only on real Space changes |
| `state scope=space\|region\|world max-bytes=<n> view=<bool>` (record) | replicated state record (4§c.2) |
| `net-event dir=client->sim\|client->service\|sim->client\|service->client rate=<n>/s burst=<n> max-bytes=<n>` (record) | typed event; `client->*` needs `rate`, `burst`, `max-bytes`, `range` on numbers, `max-len` on strings and lists |
| `attest` (`client->*` event) | the gateway signs a receipt per accepted event (P6), within the ≤2/s attest cap (C§5.11) |
| `reach=<kind>` (`entity-id` field of a `client->sim` event) | V5: before dispatch the host checks mutual visibility at the claim tick, the kind's reach radius and line of sight |
| `ui-message dir=script->view\|view->script max-bytes=<n>` (record) | typed UI traffic (4§j) |
| `export` / `service placement=singleton\|keyed key=<type>` / `plugin-service` (interface) | sync exports; async resource services (C§5.4); plugin services (P8) behind `plugin:<id>/<service>[#<fn>]` |
| `callers=<list>` (export or service function) | ACL: `self` (export default), `self-sim`, `self-service`, `dependents`, `granted` (`svc:` grant), `any-resource` (warning); required on services |
| `mutating` (function) | at-least-once: the runtime supplies an idempotency key (the CallId by default; a typed field for plugins) and dedupes resource services ≥24 h (P3) |
| `fenced` (`mutating` function) | needs a `fence` option; admitted at the lease authority only if the epoch is current and the actor is in the holder and its active Space (P4); the callee gets (key, epoch) |
| `receipt=<event>\|any` (service or plugin function) | the call carries a fresh, unused receipt for that event and the acting player, checked before dispatch by the plugin host (or the service runtime: RES-3) |
| `server-only`, `exclusive-with=<cap>`, `provenance=first-party` (interface) | never in the client world; not requestable together (`script.eval` ⟂ `http`, also across dependencies and callers); first-party provenance only (TD2) |
| `spatial`, `errors=value`, `yields` (function) | visibility-bounded (V6; joins the cheat-bot isolation cases); results as values; yielding badge |
| `capability=<id>` (interface; function: extra grant), `consent` (interface) | e.g. `instances.move.locked`; `consent` needs the prompt |
| `class=<safety-class> thread=game\|any` (natives); `options`, `open`, `replaced-by=<path>`, `opaque-int` | §7; evolution helpers (§4); a client-facing `safe-int` that is deliberately not an id |

**Caller context.** Every export, service and plugin call gets a `caller-context` (§3a; the acting player is the root
of the causal chain). Scripts cannot forge it. Receivers accept the resource principal only if the cell manager's
assignment says the sender hosts it, and the acting player only if the sender holds its authority Cell or the call
carries that player's receipt (TD5). A compromised script child can still assert what it hosts and replay receipts it
received, once, within 30 s (RES-3).

**Lint gate** (`vn idl lint`, CI; error unless noted): unknown or misplaced tag; bare 64-bit integer in a script world;
a `client->*` event missing `rate`/`burst`/`max-bytes`, `range` or `max-len`; `attest`, `reach` or `receipt=` in the
wrong place or naming a non-`attest` event; `fenced` without `mutating`; a component without `max-bytes`; a service
function without `callers`; `any-resource` (warning); an `open` type without `other`; a `vn:*` item with no gate or both
(W09); a client world importing `server-only`; an ad-hoc `safe-int` in a client-facing record (warning). `vn check` adds
paired `exclusive-with` capabilities, `provenance=first-party` in third-party bundles and the 4§h eval-flow flags.

### 3. Examples (gates elided; every `vn:*` item carries `@since`, W11)
**a) Built-in packages** (`sdk/api/*.wit`):
```wit
package vn:types@1.0.0;
interface core {
  /// 1 <= v < 2^53. Server worlds: the EntityId; client worlds: the wire id (C§2.5).
  /// @vn safe-int entity-id
  type entity-id = u64;
  /// @vn safe-int
  type player-id = u64;
  /// @vn safe-int
  type epoch = u64;
  /// @vn safe-int
  type time-ms = s64;
  /// A CallId or a `vn.durableKey(...)` digest (P3).
  /// @vn max-len=64
  type idem-key = string;
  /// Fencing token (P4).
  record lease { key: string, epoch: epoch }
  /// Gateway receipt (P6, C§5.3), opaque to scripts.
  /// @vn max-len=256
  type receipt = list<u8>;
}
/// @vn server-only
interface server {
  use core.{entity-id, player-id, idem-key, lease, receipt};
  /// @vn safe-int
  type space-id = u64;
  enum space-kind { base, layer, interior, instance }
  /// The logical Space (C§2.1, C§2.5); never an AuthSpaceId (L10).
  record space-ref { id: space-id, kind: space-kind }
  enum side { client, sim, service }
  record caller-context { %resource: string, side: side, node: u32, player: option<player-id>,
    entity: option<entity-id>, space: space-ref, call-id: string, idem: idem-key, fence: option<lease>,
    receipt: option<receipt> }
}
```
```wit
package vn:leases@1.0.0;
/// Fenced leases (P4); `key` <= 128 B under the resource prefix; scene members present in the caller's Space.
/// @vn capability=leases server-only
interface leases {
  use vn:types/core@1.0.0.{entity-id, lease, time-ms};
  /// Exactly one field is set (host-checked), so TS and Luau write `{ scene = members }`.
  record holder { scene: option<list<entity-id>>, entity: option<entity-id> }
  record acquire-opts { holder: holder, ttl-s: u32, cooldown-s: option<u32> }
  /// @vn open
  variant lease-error { other, denied(time-ms), stale-lease }
  /// @vn mutating errors=value
  acquire: async func(key: string, opts: acquire-opts) -> result<lease, lease-error>;
  /// @vn mutating fenced
  renew: async func(l: lease) -> result<_, lease-error>;
  /// @vn mutating fenced
  release: async func(l: lease);
}
```
```wit
package vn:connect@1.0.0;
/// Identity providers are plugins (J1); `device-key` and `oidc` are built in.
/// @vn plugin-service server-only
interface identity-provider {
  record claim { key: string, value: string }
  /// @vn open
  enum identity-error { other, invalid, expired }
  /// @vn errors=value
  verify: async func(proof: list<u8>) -> result<tuple<string, list<claim>>, identity-error>;
}
/// One handler per world, a service method or a plugin (J3, J4).
/// @vn server-only capability=connection.hook
interface hooks {
  use vn:types/core@1.0.0.{player-id, time-ms};
  use identity-provider.{claim};
  /// Plain text <= 512 B, or card JSON validated against the client core's card schema.
  variant message { text(string), card(string) }
  resource pending-join { defer: func(m: message); update: func(m: message); }
  variant decision { accept, deny(message) }
  on-request: async func(player: player-id, claims: list<claim>, build: string, join: borrow<pending-join>)
    -> decision;
  /// Lower rank is admitted first.
  on-waitlist: async func(player: player-id, since: time-ms) -> s32;
}
```
`vn:diag/report.error-report` is the only client error path (`client->service`, 1/s, burst 5, ≤3 KB): a message ≤2,048
B and ≤64 frames of (bundle u16 0..4095, chunk u16, line u32 1..10^6) indexing the session-signed list, never paths.
`vn:instances/move` returns `move-error { other, locked, not-permitted, gone }`; its `move-component` carries the
function-level `@vn capability=instances.move.locked`.

**b) Non-normative owner packages** for 4§e (C§1 F4): the resource schema `acme:shop` (`acme:heist`'s `collect-share`
is declared the same way) and the WIT package `acme:bank` of the owner's DB plugin `acme-bank` (any database).
```wit
package acme:shop@1.0.0;
interface types {
  /// @vn net-event dir=client->sim rate=1/s burst=2 max-bytes=8 attest
  record buy-request {
    /// @vn range=1..500
    item: u16,
    /// @vn range=1..10
    count: u8,
  }
}
```
```wit
package acme:bank@1.0.0;
interface types {
  use vn:types/core@1.0.0.{player-id};
  record purchase { player: player-id, item: u16, count: u8 }
  record grant {
    player: player-id,
    /// @vn range=1..1000000
    units: u32,
    /// @vn max-len=64
    memo: string,
  }
  /// @vn open
  enum bank-error { other, insufficient, stale-fence }
}
/// @vn plugin-service
interface shop {
  use types.{purchase, bank-error};
  /// Prices from the owner's catalog; debit and item grant in one transaction of the owner's database.
  /// @vn mutating receipt=acme:shop/types.buy-request errors=value
  buy: async func(p: purchase) -> result<_, bank-error>;
}
/// @vn plugin-service
interface bank {
  use types.{grant, bank-error};
  /// @vn mutating fenced receipt=acme:heist/types.collect-share errors=value
  credit: async func(g: grant) -> result<_, bank-error>;
}
```
Resources get `@plugin/acme-bank` (needs `plugin:acme-bank/shop`): `buy(this: void, p: Purchase, opts?: CallOpts):
Promise<VnResult<void, BankError>>`, `CallOpts = { idem?, fence?, receipt? }`. The plugin implements it in its
`vn_plugin.h` table and gets a `vn_call_ctx` with the key, the fence and the verified receipt's player.

### 4. Versioning and deprecation
1. **One train** for `vn:*` (`MAJOR.MINOR.PATCH`); a world refuses clients whose API range does not cover its
   resources (client floor, ADR-0001 §5). Natives follow their adapter build; plugin packages version independently.
2. **`api = "1.4"`**: the loader refuses a resource on a host with a lower maximum minor; the binder hides items
   `@since` > 1.4 and typings are pinned per minor, so version drift fails locally and in the editor.
3. **Additive within a major:** `vn idl diff` against `sdk/api/api.lock.json` fails CI on anything but new interfaces,
   functions and types, appended cases on `@vn open` types (which carry `other` from their first release) and appended
   `option<T>` fields in `@vn options` records. Renames, removals, reordering, type changes, optional→required and
   changes to frozen shapes (W06) are forbidden: add a function and deprecate the old one.
4. **Deprecation:** `@deprecated(version = X)` + `@vn replaced-by`; logged once per (resource, item), counted in
   `vn admin top` and `vn doctor`; removed only at the next major, ≥12 months later. **Majors:** the previous one lives
   ≥12 months after the next `.0` (`vn-api-compat-v<N>` shims); ≤2 live majors.
5. **Unstable:** `@unstable(feature = vn-<name>)` needs the manifest feature and a world opt-in, may change in any
   minor, and is kept out of stable docs and first-party examples (`vn-layers` until M4).
6. **Resource and plugin schemas** follow the same rules through `vn build`; append-only **ordinals** in the lock file
   feed ADR-0003's codec, so N and N+1 interoperate in a rolling switch (C§5.6); anything else is an epoch switch.
7. **`vn_plugin.h`** has its own ABI version (`size` + `abi_version`, the table only grows), carried by the IPC stubs.
8. **Typings are a build input:** `@vinetwork/types` and the `.d.luau` files ship per minor with SHA-256 digests that
   bundle manifests record and `vn verify` checks (C§5.17).

### 5. Generators and artifacts (glue is checked in; CI fails on regeneration diffs)
| When | Target | Artifact and notes |
|---|---|---|
| M2 | **Rust host traits** | one trait per interface, implemented by the server and the client core; a new function breaks the build until implemented |
| M2 | **Luau binding** (the only script binding) | mlua glue per side; `@vn/<side>`, `@gen/<resource>`, `@plugin/<id>` modules; a small prelude (error subclasses, `vn.sleep`, `vn.durableKey`, `kv.typed`); camelCase members, PascalCase types; `vec3` → `vector`, `list<u8>` → `buffer`; TS reaches it through `vn-tsc` |
| M2 | **Typings** | `.d.luau` and `.d.ts` per side (`@vinetwork/types@<api>`, `this: void` per W08, `lib.vn.d.ts`); per-resource typings filtered by capability; branded `EntityId`, `IdemKey`, `Lease`, `Receipt`; comments carry since, deprecated, throws, `callers`, delivery class and dialect notes |
| M2 | **Validators** | Rust validators for every `client->*` message, `mutating` argument, plugin argument and result, `ui-message` (§8) |
| M2 | **Fuzz targets, docs, IR** | a cargo-fuzz target and corpus per first-party `client->*` event; MDX per interface (TS/Luau tabs; side, capability, delivery, cost, `callers`, version badges), changelog from IR diffs; versioned `api.json` |
| M2 | **Wire codec input** | components and net events with ordinals, `max-bytes`, `entity-id` marks and a schema hash checked at Hello (network-architect owns the encoding) |
| M3 | **Plugin ABI** | `vn_plugin.h` (C11 table and types incl. `vn_call_ctx`), header-only `vn_plugin.hpp` (C++23, `vn::Result = std::expected`), `vn-plugin-sdk` traits with the reference receipt verifier, IPC stubs from the same table, a libFuzzer harness per entry point (`vn plugin fuzz`); server only, plugin-host child by default (ADR-0001 §2) |
| later / never | WASM worlds via wasmtime `bindgen!`; V8 glue only via 4§b.5; C# (D7) and compatibility facades (D9) never | — |

### 6. Type mapping (script-visible worlds)
| WIT | TS (on Luau) | Luau | Rust | C (`vn_plugin.h`) | C++23 |
|---|---|---|---|---|---|
| bool, f32/f64, u8..u32, s8..s32 | boolean, number (checked; X1, X4-X6) | boolean, number | bool, f32/f64, u8..i32 | `bool`, float/double, `(u)intN_t` | same |
| u64/s64 + `safe-int`; `entity-id` | branded `number` ≤ 2^53−1 (X7); `EntityId` (wire id on clients) | number | newtype; `EntityId` | `uint64_t`/`int64_t`; `vn_entity_id` | strong typedef; `vn::EntityId` |
| bare u64/s64 | **rejected** | **rejected** | u64/i64 | `uint64_t` (plugins only) | `std::uint64_t` |
| string; list<u8> | string (UTF-8 bytes, X3); `Buffer` (a Luau `buffer`) | string; `buffer` | `String`; `Vec<u8>` | `vn_str`, `vn_bytes` `{ptr, len}` | `std::string_view`; `std::span<const std::byte>` |
| list<T> | `readonly T[]` | `{T}` | `Vec<T>` | `{const T* ptr; size_t len}` | `std::span<const T>` / `std::vector<T>` |
| `lease`, `receipt`, `idem-key` | branded opaque `Lease`, `Receipt`, `IdemKey` | opaque | newtypes | `vn_lease`, `vn_bytes`, `vn_str` | classes |
| record; flags | interface (camelCase); `Readonly<Record<flag, boolean>>` | table type; table of booleans | struct; bitflags | struct; `uint32_t`/`uint64_t` mask | struct; bitmask `enum class` |
| variant / enum | `{tag, val}` / string union (`open` adds `"other"`) | same shapes | enum (`#[non_exhaustive]` if open) | tagged struct / `int32_t` | `std::variant` / `enum class` |
| option<T> | `T \| undefined` (never `null`, X2); trailing ones optional | `T?` | `Option<T>` | `{bool has; T value}` | `std::optional<T>` |
| result<T,E> | T, throws `VnError<E>` (or `VnResult`) | T, `error(VnError)` (or `VnResult`) | `Result<T,E>` | `vn_status` + out-params | `vn::Result<T,E>` |
| tuple; resource | `[A, B]` (discouraged); class with `dispose()` | multiple returns; userdata with `:close()` | `(A, B)`; struct + `Drop` | struct; opaque handle + release | `std::tuple`; RAII class |
| async func; stream<T> | `Promise<T>` (X13); `Stream<T>` with `next()` (no `for await`) | yields; yielding iterator | `async fn`; `Stream` | callback + completion token; callback per item | `vn::Future<T>` (callbacks, no coroutines across `abi/`); callback per item |

### 7. Game natives and safety classes (Q-005 [UNKNOWN])
- The adapter (ADR-0005) exports `natives/<adapter>-<build>.json` (name, hash if any, typed parameters, `thread`,
  safety class); `vn-idl` makes it `vn:game-<adapter>@<build>`, `@unstable(feature = game-natives)`, client world only.
- Classes [INVENTED; ADR-0005 assigns natives]: `pure`, `world-read`, `world-local`, `hud`, `camera`, `audio`,
  `input-local`, `world-owned-write`, `player-control`, `file-system`, `network`, `online-services`, `save-data`,
  `telemetry`, `process`, else `unclassified`. The last seven are dropped from the client world, so server-supplied
  code cannot name them; the rest are filtered at load against the client ceiling and grants (4§h).
- Raw `invoke(hash, args)` (`vn:game/raw`) exists only in dev client builds, for local resources, on loopback worlds
  unless allow-listed (C§5.12). The mock adapter's natives file covers every class, so the ceiling and generator are
  tested at M2; nothing in stable `vn:*` depends on GTA VI natives.

### 8. Validation, fuzzing and primitives conformance (C§5.13, C§5.14)
- **Validators** check shape, size, UTF-8, cases, `range`, `max-len`, finiteness. Gateways run them on every
  `client->*` message before routing, enforce rate, burst and the attest cap, and sign `attest` receipts; executors
  run them again; unknown client cases are rejected; `mutating` arguments and plugin arguments and results are
  validated too. Marshalling: depth ≤64, ≤65,536 elements, ≤16 MB per value [INVENTED], cycles rejected, never an
  abort. Rejections are dropped, counted and logged (C§5.8). Validation is not authorization.
- **Fuzzing:** a cargo-fuzz target and boundary corpus (min−1, min, max, max+1, NaN, ±Inf, −0, `max-len`+1, invalid
  UTF-8, unknown case) per first-party `client->*` event, 60 s per PR and continuous; `vn check --fuzz-events` and
  `vn plugin fuzz` for third parties; marshalling and wire codecs too.
- **Primitives conformance**, generated from the tags (CI `tests/conformance`; owners via `vn check --test`): a
  retried `mutating` call has one effect at a mock receiver (P3); a `fenced` call from a non-member, outside the active
  Space or with a stale epoch is refused, and with a holder split across two Spaces exactly one of two racing calls
  succeeds (P4); `receipt=` functions refuse missing, expired, replayed, foreign-player and wrong-event receipts (P6);
  out-of-reach or out-of-sight `reach` claims are refused (V5); KV refuses stale fences atomically and a resource at
  its KV limits keeps checkpoint and other-resource p99 in budget (P9); RES-5 and RES-14 (4§d.2, 4§h).

### 9. Spike and exit criteria (before M2 code)
**Model in WIT:** (1) entity read/write and a component; (2) a `client->sim` event with `range`, `max-len`, `attest`
and `reach`; (3) the §3 packages; (4) a natives file. **Generate** the Rust traits, Luau binding, `.d.luau`, `.d.ts`,
validators, codec marks, `vn_plugin.h` and IPC stubs, **then** write 4§e in TS and Luau. **Pass if:** (a)
`wit-parser` 0.263+ accepts the full gated API (W09; W11 covers §3); (b) TS and Luau share the binding with no
per-language glue; (c) validators reject the whole boundary corpus; (d) scripting-engineer judges the signatures
idiomatic; (e) full-API codegen < 5 s; (f) `vn idl diff` catches every seeded forbidden change; (g) 4§e's test passes
on the generated bindings against a mock plugin. **Fail →** Option 2 (KDL front end, same IR).

### 10. SDK (scripting-engineer; tooling-engineer for docs, CLI and distribution)

| Piece | What ships | When |
|---|---|---|
| Generated packages | `@vinetwork/types@<api>` (per-side `.d.ts`, `lib.vn.d.ts`) and `.d.luau` for luau-lsp, per minor with digests (§4.8); `@gen/<resource>`, `@plugin/<id>` typings from WIT; `vn-tsc`; `vn-plugin-sdk`, `vn_plugin.h`/`.hpp`; receipt verifiers in Rust and TS (Node owner backends) on shared test vectors. npm with provenance pins until M5, then the TUF SDK channel (C§5.17) | M2; plugins M3 |
| Docs site | static, host-agnostic, from the §5 MDX: TS/Luau reference with badges; guides (programming model, primitives, X1-X15 dialect, F6 owner guidance, security checklist, versioning and deprecation per §4); examples compiled in CI; one version per minor | M2 |
| Templates (`vn new`) | `resource-ts`, `resource-luau`, `gamemode-freeroam`, `plugin-rust`, `plugin-c`, `plugin-cpp` (C++23 mode, Q-015 pending); `ui-view` after ADR-0009 | M2; plugins M3 |
| Examples (`sdk/examples`, **non-normative**, C§1 F4) | `freeroam` in Luau and TS (spawns, vehicles, commands, KV preferences, HUD); `economy-safely` = 4§e on an owner DB plugin with idempotency keys, fencing and receipts | M2 (HTTP mock backend); M3 (sample DB plugin) |
| Test harness | `vn check --test` (TS and Luau test APIs): resources in one process on `vn-mockworld` with `vn-mock-client` bots in 4§j's deterministic mode; client events through the generated validators, receipts from a mock gateway; plugins and HTTP stubbed from WIT; chaos switches (handoffs, Space changes, Cell crashes at 0.5 C/0.9 C, VM taints, retries, lost replies); §8 conformance on the resource's own tags | M2 |
| Dev loop | `vn new` → `vn dev` (loopback dev profile: watch, compile, hot reload < 1 s, unsigned resources, mock world with `vn-bot`, `--chaos-handoff`; `vn-luau-dap` from M3) → `vn check` (types, lints, `--differential`, `--fuzz-events`, `--test`) → `vn build` → `vn verify` → `vn deploy` | M2 |

## Consequences
- **Positive:** one schema language for API, resources and plugins; one binding, so TS and Luau cannot drift;
  delivery, ACLs, ranges, fences, receipts, reach and wire marks are declared once and enforced by generated code;
  owners reach their database through typed, grant-gated plugin modules; clients lack never-grantable natives and
  server-only interfaces by construction.
- **Negative:** doc tags are only lint-checked; frozen shapes force add-and-deprecate churn (W06); natives classes
  wait on adapter metadata ([UNKNOWN]); typings are a pinned build input; fenced, receipt-checked calls cost more.
- **Revisit if** WIT gains custom attributes, the spike fails, 4§b.5 adds V8, or codecs outgrow WIT.
  **Follow-ups:** scripting-engineer (`vn-idl`, spike, harness); tooling-engineer (docs, gates); network-architect
  (codecs, gateway receipts); security-engineer (classes, receipt verifier); `spec/runtime.md` (tag reference).

## Revision 4 — 2026-11-29
Applies D11 and contracts rev 3 (other findings: contracts' Revision 4 table). The revision 2 and 3 changelogs are
removed for length; the r2 and r3 reviews keep every earlier outcome.

**Removed under D11:** `vn:db/sql` (`tx`, `sql-text`, `db-value`), `vn:econ/ledger`, `vn:items/drops`; the types
`amount`, `durable-key`, `record-id`, `singleton-lease`; the `amount` and `sql` tags, money-field lint and SQL checks;
the `acme:fuel` schema and typings; economy assertions and two-backend conformance; `db.tx`, `SqlText`.
**Generalized:** `singleton-lease` + `under` parameter → `lease` + a `fence` option checked at the lease authority;
"acting player = payer" → `caller-context`, `attest`, `receipt=`; `claim-drop` → `reach`; economy assertions →
primitives conformance (§8). **Added:** delivery classes, `plugin-service`, `vn:leases`, `vn:connect`, `@plugin/<id>`
modules, §10.

| Finding | Resolution |
|---|---|
| SEC-1 (critical); RED-4; RED-5 / SEC-3 (`vn:db`, `vn:econ`, `tx` limits) | Moot under D11 (F2, W1); owner databases sit behind `plugin-service` interfaces reachable only with `plugin:` grants (§2, §5) |
| RED-3 / SEC-2 `fenced` without an active Space; payout budget | `fenced` = P4 admission (epoch, holder membership, active Space) at the lease authority (§2, §3a); payout budget rejected (W3) for `vn.durableKey(lease.key, lease.epoch, slot)` |
| RED-8 / SEC-10 caller context; `@vn value-intent` | context bound by TD5 (§2); `attest` + `receipt=` with Ed25519 receipts owners verify without a shared secret (W4); RES-3 |
| SEC-11; SEC-16; SEC-18 | escrow moot, `reach=<kind>` (§2, §8); `exclusive-with` across dependencies and callers, eval-flow flags (§2); `plugin-service` interfaces with host-validated calls and per-grant modules (§2, §5) |
| RED-16 (cross-document); RED-20 | `space-ref.id` is a `safe-int` u64, was u32 (§3a); resource monitor `vn admin top` (§4) |
| r3 per-document and cross-document edits | `vn:db` limits and EXECUTE path moot; `fenced` checks active Space and membership; principal bound by assignment; typings digest in C§5.17 (§4.8); 20 s deadline in C§5.2 (§1) |
| Earlier partials | security #6 → `lease`, `fenced`; security #8 → moot; SE-3 → RES-3; SE-17 → no `mgmt.*` before ADR-0007 (RES-15); red team #6, security #27, RT-10 (fuel) → moot |

Not aimed here: RED-1, RED-2, RED-6, RED-7, RED-9 to RED-15, RED-17 to RED-19, RED-21; SEC-4 to SEC-9, SEC-12 to
SEC-15, SEC-17, SEC-19 to SEC-23.
