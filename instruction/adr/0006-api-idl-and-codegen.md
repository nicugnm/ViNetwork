# ADR-0006: Public API IDL, code generation, SDKs, versioning and docs

- Status: **Proposed** (revision 4.3, 2026-12-02; wave-6 rulings on receipts, the package rule and argument spelling,
  changelog at the end). Author: runtime-architect. Reviewers: chief-architect,
  scripting-engineer (generators, harness), network-architect (codecs, wire ids, receipts), security-engineer
  (validation, receipts, natives classes, plugin harnesses), tooling-engineer (docs site, CI).
- Review r4 2026-11-29: **converged** — accept with minor edits / milestone gates after the r4.1 paragraph fixes; see
  `reviews/2026-11-29-review-r4.md`. Revision 4.1 applies the receipt binding (changelog at the end).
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
| `attest audience=<plugin:<p>/<svc>\|service:<resource>/<service>\|https://<host>>` (`client->*` event) | the session's bound gateway signs a receipt per accepted event for that one audience (P6), within the ≤2/s attest cap (C§5.11); names kebab-case, the whole audience ≤128 B; the receipt names the declaring resource (rev 4.3); rules under "Receipt audiences" |
| `reach=<kind>` (`entity-id` field of a `client->sim` event) | V5: before dispatch the host checks mutual visibility at the claim tick, the kind's reach radius and line of sight |
| `ui-message dir=script->view\|view->script max-bytes=<n>` (record) | typed UI traffic (4§j) |
| `export` / `service placement=singleton\|keyed key=<type>` / `plugin-service` (interface) | sync exports; async resource services (C§5.4); plugin services (P8) behind `plugin:<id>/<service>[#<fn>]` |
| `callers=<list>` (export or service function) | ACL: `self` (export default), `self-sim`, `self-service`, `dependents`, `granted` (`svc:` grant), `any-resource` (warning); required on services |
| `mutating` (function) | at-least-once: the runtime supplies an idempotency key (the CallId by default; a typed field for plugins) and dedupes resource services per P3 (rev 4.3: CallIds in memory with unknown retries refused, owner keys durably per calling resource, ≥24 h by default) |
| `fenced` (`mutating` function) | needs a `fence` option; the receiving host (plugin host, service runtime, `store`, `egress`) requests admission at the lease authority, which admits only if the epoch is current and the TD5-bound actor is in the holder and its active Space (P4); the callee gets (key, epoch) |
| `receipt=<event>` + `receipt-bind(<arg path> = <event field>, …)` (service or plugin function) | the call carries a fresh, unused receipt and the attested event record; before invoking, the plugin host (or the service runtime) checks the signature, the bound gateway, the declaring resource (= the event's package, rev 4.3), audience = self, event type = `<event>`, `exp` and single use, recomputes the payload digest and refuses unless every bound argument equals its attested field (P6). The callee gets `ctx.attested` (verified player and event) and acts only for that player. Reserved paths: `$key` (the service key) on the left, `$player` (the attested PlayerId) on the right; a `receipt=` method of a `placement=keyed` service must bind `$key` |
| `unbound` (field of a `receipt=` function's argument) | the owner accepts that this field is not tied to the player's event (docs badge) |
| `server-only`, `exclusive-with=<cap>`, `provenance=first-party` (interface) | never in the client world; not requestable together (`script.eval` ⟂ `http`, also across dependencies and callers); first-party provenance only (TD2) |
| `spatial`, `errors=value`, `yields` (function) | visibility-bounded (V6; joins the cheat-bot isolation cases); results as values; yielding badge |
| `capability=<id>` (interface; function: extra grant), `consent` (interface) | e.g. `instances.move.locked`; `consent` needs the prompt |
| `class=<safety-class> thread=game\|any` (natives); `options`, `open`, `replaced-by=<path>`, `opaque-int` | §7; evolution helpers (§4); a client-facing `safe-int` that is deliberately not an id |

**Caller context.** Every export, service and plugin call gets a `caller-context` (§3a; the acting player is the root
of the causal chain). Scripts cannot forge it. Receivers accept the resource principal only if the cell manager's
assignment says the sender hosts it, and the acting player only if the sender holds its authority Cell or the call
carries that player's receipt (TD5); nested calls forward the inbound receipt, and a service child without one sends a
service-originated call with no acting player (P6). The callee's `player` and `session` are set by the receiving host
only from a receipt it verified, spent or as evidence (rev 4.3, C§5.3 P6); otherwise they are absent. A compromised
script child can still assert what it hosts and spend receipts it received, once per audience, within 30 s, only with
the arguments the player sent (RES-3).

**Receipt audiences (revision 4.2).** One event, one audience, one receipt. `plugin:<p>/<svc>` is verified by the
plugin host, `https://<host>` by the owner backend (SDK verifier), `service:<resource>/<service>` by that service's
runtime before the turn (`<service>` = a `[sides.service.<name>]` of `<resource>`). A receipt is **spent** only where
audience = self and only by a `receipt=` function naming its event (every other function verifies it as evidence
only, rev 4.3); every hop may **carry** it, and any receipt ≤30 s old is acting-player evidence for nested calls. `service:` receipts are verified inside the script domain (the callee's
script child), so they bound compromised *callers* only; against a compromised child hosting the audience use
`plugin:`/`https:` or `isolation = "dedicated"` (RES-3). Single use per audience is enforced per activation (its replay
cache; a new activation incarnation refuses receipts minted before it started), and binding `$key` sends each receipt
to exactly one activation; singleton services need no binding. `client->service` events get an implicit receipt
(audience = the target service) for player assertion only; it draws on the attest-cap bucket and, over the cap, the
event is delivered without one (not refused). An explicit `attest` on a `client->service` event may name any audience
and follows the explicit rules (refused over the cap). `vn check` warns when no bundle in the build spends an event's
`service:` or `plugin:` audience.

**Lint gate** (`vn idl lint`, CI; error unless noted): unknown or misplaced tag; bare 64-bit integer in a script world;
a `client->*` event missing `rate`/`burst`/`max-bytes`, `range` or `max-len`; `attest`, `reach` or `receipt=` in the
wrong place or naming a non-`attest` event; `attest` without `audience`, with an audience outside the three forms or >128 B, or with `max-bytes` > 512
[INVENTED, rev 4.3; was 768]; a resource schema declaring an item outside its own package (`<ns>:<name>` for resource
`<ns>-<name>`, rev 4.3); a `receipt=` method of a keyed service without `receipt-bind($key = …)`; a
`receipt=` function with an argument field neither bound by `receipt-bind` nor marked `unbound`, a `receipt-bind` path
or field that does not type-match, or a `player-id` argument (the callee uses `ctx.attested`); `fenced` without
`mutating`; a component without `max-bytes`; a service function without `callers`; `any-resource` (warning); an `open`
type without `other`; a `vn:*` item with no gate or both (W09); a client world importing `server-only`; an ad-hoc
`safe-int` in a client-facing record (warning). `vn check` adds paired `exclusive-with` capabilities,
`provenance=first-party` in third-party bundles and the 4§h eval-flow flags.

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
  /// Gateway receipt plus its attested event record (P6, C§5.3), opaque to scripts; `attest` events are <= 512 B
  /// (rev 4.3; envelope v2).
  /// @vn max-len=1024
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
  /// Set only by the host after P6 verification; `event` is the canonical encoding of the attested record.
  record attested { player: player-id, event-type: string, event: list<u8> }
  record caller-context { %resource: string, side: side, node: u32, player: option<player-id>,
    entity: option<entity-id>, space: space-ref, call-id: string, idem: idem-key, fence: option<lease>,
    receipt: option<receipt>, attested: option<attested> }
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
  /// @vn net-event dir=client->sim rate=1/s burst=2 max-bytes=8 attest audience=plugin:acme-bank/shop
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
  /// No player and no amount: the plugin acts for ctx.attested's player and prices from its own data.
  record purchase { item: u16, count: u8 }
  /// @vn open
  enum bank-error { other, insufficient, stale-fence, nothing-due }
}
/// @vn plugin-service
interface shop {
  use types.{purchase, bank-error};
  /// Prices from the owner's catalog; debit and item grant in one transaction of the owner's database.
  /// @vn mutating receipt=acme:shop/types.buy-request receipt-bind(p.item = item, p.count = count) errors=value
  buy: async func(p: purchase) -> result<_, bank-error>;
}
/// @vn plugin-service
interface bank {
  use types.{bank-error};
  /// Pays the verified player's share of the fenced (key, epoch) once; the amount comes from the plugin's own table.
  /// @vn mutating fenced receipt=acme:heist/types.collect-share errors=value
  credit: async func() -> result<_, bank-error>;
}
```
Resources get `@plugin/acme-bank` (needs `plugin:acme-bank/shop`): `buy(this: void, p: Purchase, opts?: CallOpts):
Promise<VnResult<void, BankError>>`, `CallOpts = { idem?, fence?, receipt? }`; the binding sends the attested event
record with the receipt. The plugin implements it in its `vn_plugin.h` table and gets a `vn_call_ctx` with the key,
the fence and `attested` (the verified player and event). Acting only for that player, with amounts from its own data,
it cannot be made to buy another item or count, nor to mint a share, by a child holding a click's receipt; 4§e must use
these signatures (`shop.buy({ item, count }, { receipt })`, `bank.credit({ fence, receipt, idem })`).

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
  validated too; from revision 4.2 the service runtime validates **every** service call's arguments before the turn
  and before `receipt-bind` (M2 exit), results from M3. Marshalling: depth ≤64, ≤65,536 elements, ≤16 MB per value [INVENTED], cycles rejected, never an
  abort. Rejections are dropped, counted and logged (C§5.8). Validation is not authorization.
- **One spelling (revision 4.3).** On the script wire every record field and parameter is spelled as the generated
  binding spells it (camelCase of the WIT name); validators of script-wire values accept that spelling only, at every
  depth, and treat any other spelling as an unknown field. What the handler receives is the value that was validated,
  never the raw bytes; `receipt-bind` paths are resolved to that spelling when declarations load.
- **Fuzzing:** a cargo-fuzz target and boundary corpus (min−1, min, max, max+1, NaN, ±Inf, −0, `max-len`+1, invalid
  UTF-8, unknown case) per first-party `client->*` event, 60 s per PR and continuous; `vn check --fuzz-events` and
  `vn plugin fuzz` for third parties; marshalling and wire codecs too.
- **Primitives conformance**, generated from the tags (CI `tests/conformance`; owners via `vn check --test`): a
  retried `mutating` call has one effect at a mock receiver (P3); a `fenced` call from a non-member, outside the active
  Space or with a stale epoch is refused, and with a holder split across two Spaces exactly one of two racing calls
  succeeds (P4); `receipt=` functions refuse missing, expired, replayed, foreign-player, wrong-event, cross-audience
  and foreign-gateway receipts, and valid receipts with altered bound arguments, also on nested calls (P6);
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

### 11. Management catalogue and notifications (revision 4.2; ADR-0007 deltas 16-17)
- **`vn:mgmt` is the ADR-0007 operation catalogue, not a script API.** It lives in `sdk/mgmt/*.wit` with its own
  train (`vn:mgmt@1.x` = `/mgmt/v1`) and lock `sdk/mgmt/mgmt.lock.json`, under the §4.3-§4.4 diff rules; it is not in
  `sdk/api`, not in the `vn:*` script train, and `vn idl lint` refuses any `vn:api/*` world that imports or exports a
  `vn:mgmt` item and any `@vn mgmt` tag outside `sdk/mgmt`. Shape: one interface per op family (`sessions`, `deny`,
  `resources`, …); one function per op taking one `<op>-args` record (the HTTP body) and returning
  `result<<op>-result, problem>`; the op id is `<interface>.<function>` with `-` → `_` (`sessions.kick_many`).
  Function tag: `@vn mgmt class=r0|r0s|r1|r2|r3 [mass] step-up=none|s1|s2|s2-cond|q scope=<world|region|group|
  instances|resource|own> roles=<v,mo,op,ow,au> [local-only] [lro] [cancel] [since-slice=<A-G>]` (`s2-cond` =
  `config.reload`'s rule, decided in code). Field tags (`max-len`, `range`, `safe-int`) drive the validators.
  Generators: Rust dispatch trait and validators for `vn-mgmt`, OpenAPI 3.1, MDX docs, and the TS client
  `@vinetwork/mgmt` (plain TypeScript for Node and browsers: not `vn-tsc`, not the X1-X15 dialect). No Luau, no
  script typings, no `vn_plugin.h` entries. Until codegen lands, slice A's hand-written table is diffed against it.
- **Script command registration moves out of `vn:mgmt`.** `sdk/api/mgmt.wit`'s `commands` and `commands-dispatch`
  move unchanged into `vn:runtime` (script surface `commands.register` unchanged): step 1 marks them `@deprecated`
  and relocks; step 2 bumps the train to 0.2.0 (a breaking bump while 0.x), removes them from `vn:mgmt`, adds them to
  `vn:runtime`, removes `sdk/api/mgmt.wit` and updates examples to `api = "0.2"`. Reason: the client world imports
  commands, G2 forbids management in client worlds, and commands are owner policy, not management RBAC (delta 16).
- **`mgmt.notify`** (ADR-0004 §h) is script-facing and stays in the script train, in `vn:runtime`:
  ```wit
  /// Owner notification sink for management events (ADR-0007 §D6); detection only.
  /// @vn server-only capability=mgmt.notify namespace=audit
  interface mgmt-notify {
    use vn:types/core@0.2.0.{handler, subscription};
    /// One handler per world, refused unless world config `mgmt.notify.handler` names this resource.
    /// @vn handler=fn:mgmt-notify-dispatch.on-notify
    on-notify: func(fn: handler) -> subscription;
  }
  /// @vn server-only
  interface mgmt-notify-dispatch {
    use vn:types/core@0.2.0.{time-ms};
    /// @vn open
    enum op-class { other, r0s, r1, r2, r3 }
    /// @vn open
    enum outcome { other, succeeded, failed, denied }
    /// The audit record minus `detail`. `seq` is the dedupe key (at-least-once, ordered).
    record notice { /** @vn safe-int */ seq: u64, at: time-ms, /** @vn max-len=64 */ op: string, class: op-class,
      /** @vn max-len=64 */ principal: string, outcome: outcome, /** @vn max-len=128 */ scope: string }
    on-notify: func(n: notice);
  }
  ```
  (Field tags inline for brevity; the real file uses `///` lines. Gates elided: `@since` the train that ships it.)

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

The per-finding table (r3 ids) was removed in revision 4.1 for length; the r4 reviews' "Earlier findings: status"
tables record each outcome against this ADR.

## Revision 4.1 — 2026-11-29
Paragraph fixes from `reviews/2026-11-29-review-r4.md` (RED4-2 / SEC4-1 major, SEC4-9, RED4-6, RED4-15).

| Finding | Resolution |
|---|---|
| Receipts not bound to the call (major) | §2: `attest audience=…`; `receipt=<event>` + `receipt-bind(…)` checked by the host before invoking against the carried event record, plus bound gateway, audience and `exp`; `ctx.attested`; `unbound` tag; lint for unbound fields, type mismatches, `player-id` arguments and a missing audience; `receipt=any` withdrawn (a binding needs one event schema) |
| SDK example can mint (SEC4-9) | §3b: `purchase` loses `player`, `grant` (units 1..1,000,000) removed; `buy` binds item and count; `credit` takes no amount; the plugin acts for `ctx.attested`'s player only. ADR-0004 §e must follow (hand-off) |
| Conformance; nested calls; attest_seq | §8 adds altered bound arguments, cross-audience, foreign-gateway and nested-call cases; §2 caller context forwards receipts on nested calls (contracts P6) |
| Consistency (RED4-7; §3a) | `fenced`: the receiving host requests admission (P4); §3a `caller-context.attested` and a `receipt` large enough for its event record (`attest` events ≤768 B [INVENTED], lint) |

## Revision 4.2 — 2026-12-01
Wave-5 rulings (runtime-architect; report `handoff/wave5/RA-rulings.md`; contract deltas listed there).

| Item | Resolution |
|---|---|
| H2: `service:` audience | Ratified: §2 `attest` row, `receipt=` reserved paths `$key`/`$player`, lint (three forms, ≤128 B, keyed services bind `$key`), "Receipt audiences" paragraph (spend vs carry, in-script-domain verification bound, implicit `client->service` receipts over the cap delivered without one). `tools/vn-idl` `valid_audience` accepts `service:<kebab>/<kebab>` |
| H2: service declarations | `vn build` emits the resource's IR fragment (its `api.json` subset: service methods with `callers`, `mutating`, `fenced`, `receipt=`, `receipt-bind`, argument types and tags, ordinals) into the bundle as `schema.json`, covered by the manifest's file hashes; the service runtime reads declarations and validators from it; the interim `services.json` is retired |
| H2: limits | §8: every service call's arguments validated at M2, results at M3; P3 for services in ADR-0004 revision 4.2 |
| H1b: J3 deferral | WIT unchanged; semantics in ADR-0004 §d.4.1 |
| ADR-0012 F11 | `vn:runtime/time` doc comments take the verbatim text in ADR-0004 revision 4.2 (doc-only; no lock change expected) |
| ADR-0007 deltas 16-17 | §11: `vn:mgmt` = management catalogue in `sdk/mgmt`, own train and lock, never in a script world; script commands move to `vn:runtime` (two-step, train 0.2.0); `mgmt.notify` interface |

**ADR-0011 D8 (voice) against this profile** — fixes for the voice owner before slice V0's `sdk/api/voice.wit`:
1. Versions: `vn:voice` joins the train (`@0.x`, `use vn:types/core@<train>`), not `@1.0.0`; every item gated, and
   `@unstable(feature = vn-voice)` until the voice slices ship (§4.5).
2. Inline `/** @vn … */` is not valid input: field tags go on `///` lines above the field, parameter tags as
   `@vn param=<name> …` on the function (`set-volume`: `param=gain range=0..2 finite`; `bind-talk-slot`:
   `param=slot range=0..3`; `mute`/`deafen`: `param=ttl-s range=1..86400`).
3. Unbounded values: `channel-opts.max-listeners` `range=1..10000`; `member-opts.priority` a range; `report.note`
   `max-len=256` and `reason` `range=0..15`; `voice-report.source` needs `range` (lint: numbers in `client->*` events).
4. Floats: `range-m` and `gain` add `finite` (server-only records are not covered by the client-float rule).
5. Tuples are discouraged (§6): `members` returns `list<member>` (`record member { player, opts }`) and pages with
   `max-results=1024` plus a cursor, since channels allow 10,000 listeners; `source-kind.channel` takes a record
   `{ handle: u16, tag: option<string> }`.
6. `voice.broadcast` is described as a value-dependent grant; capabilities are per function, so add
   `create-broadcast` with `@vn capability=voice.broadcast` and cap `create` at the world's listener limit.
7. `rolloff` and `floor` will grow: mark them `@vn open` with `other` first now (W06).
8. `proximity.get` is synchronous while the state lives at the voice role: make it `async`, or document that it reads
   the executor's replicated view (and its staleness).
9. Hooks: `voice.speakingChanged` becomes a `@vn hook=voice.speakingChanged` registration with a dispatch interface,
   like the other §5.5 hooks; the report hook likewise, delivering `report` on the service side.
10. Client: `sources`, `channels`, `slots` get `max-results`; client labels and tags are server-supplied text, so the
   client core renders them as text only. No other conflict: interfaces with an explicit capability are server-only
   grants, `vn:voice/client` without one is the client baseline (profile capability rule), and no PlayerId or
   channel-id reaches clients (u16 handles), which fits G2 and L10.

## Revision 4.3 — 2026-12-02
Chief-architect ruling (T3) on the wave-6 reviews (`handoff/wave6/R2-security-review.md` W6secu-2, -3, -7, -11;
contract text `spec/contracts.md` revision 4.4 P6; implementation `handoff/wave6/fix-plan.md` "Step 0 rulings"). Clean
break before the first release: no version-1 envelope or receipt reader remains.

| Item | Resolution |
|---|---|
| W6secu-3 (major): a resource declared a look-alike event (another resource's event id, or its own with another's audience) and got valid receipts for that resource's `receipt=` functions | **Package rule** (§2 lint, contracts P6): a resource's schema `<ns>:<name>` belongs to resource `<ns>-<name>`, and every item it declares lies in that package; `vn idl lint`/`vn build` refuse others, and so do the world loader (the resource fails to load; production refuses to start or to reload) and the gateway's event registry (never signs for one). Event ids are therefore unique per world. **Receipt v2** signs the declaring resource; every verifier checks it against the event's package and checks the event type against the callee's `receipt=` |
| W6secu-2 (major): unverified receipts set the acting player | "Caller context" and "Receipt audiences": spend only at a `receipt=` function naming the event; elsewhere evidence only; `player`/`session` only from a verified receipt (ADR-0004 revision 4.3 item 2) |
| W6secu-7 (minor): both spellings of a parameter | §8 "One spelling" |
| W6secu-11 (minor): key sets without freshness | verifier rules below (contracts P6 "Key-set freshness") |
| S1-api02 (wave 6): deprecation of an interface could never be removed | recorded: §4.4 deprecation covers an interface's or world's members and the world entries naming a deprecated interface, which leave with it at a breaking bump (`tools/vn-idl` diff `deprecated_paths`); lint `world-mgmt` refuses any world outside `vn:mgmt` that imports or exports a `vn:mgmt` interface (§11) |

**Receipt envelope v2** (`runtime/vn-receipt`; vn-types codec, little-endian, strings varint-length-prefixed; all
sizes [INVENTED]):

```
envelope  = version u8 (= 2) ‖ receipt ‖ record (varint length, ≤ 512 B)          total ≤ 1,024 B
receipt   = world WorldId ‖ gateway NodeId ‖ session SessionId ‖ player PlayerId ‖
            resource ResourceId (≤ 64 B) ‖ event_type (schema id, ≤ 160 B) ‖ audience (≤ 128 B) ‖
            payload_digest [32] ‖ attest_seq u64 ‖ tick u64 ‖ exp UnixMillis ‖ sig [64]
signed    = "vn-bus/receipt/v2\0" ‖ every receipt field except sig, in this order
```

The gateway fills `resource` with the resource under which its registry found the event (the routing key), never by
parsing the id. A worst-case envelope (every string at its bound, record at 512 B) must encode within 1,024 B (unit
test); `vn:types/core.receipt` keeps `max-len=1024`. `MAX_RECORD` = 512.

**Verifier (Rust `vn_receipt::Verifier`, Node `@vinetwork/receipt`), in order.** *Spend* (a `receipt=` function, an
owner backend): decode (version ≠ 2 → `P6.malformed`); world; a key set installed and fresh (`P6.keyset`,
`P6.keyset_stale`); a valid key of the signing gateway (`P6.signer`) and a strict signature (`P6.signature`);
`resource` = `<ns>-<name>` of the event type's package (`P6.resource`); bound gateway where the host knows it
(`P6.bound_gateway`); audience = self (`P6.audience`); event type = the expected one, which is now **required**
(`P6.event`; a Node `verify` without `eventType` throws a configuration error); player if asserted (`P6.player`);
`exp` and lifetime; payload digest; issued-before-start; single use per (gateway, session, `attest_seq`). *Evidence*
(new `Verifier::evidence(&self, …)`, no state change): the same checks up to the signature and resource, bound
gateway, `exp`, lifetime and digest; never audience, event, issued-before-start or single use. Both return the
declaring resource with the player, session, event type and record.

**Key sets.** `install` refuses a set whose `version` is not above the installed one or is older than
`max_age` = 10 min [INVENTED] by the verifier's wall clock (+ skew); spends and evidence checks fail `P6.keyset_stale`
while the installed set is older than `max_age`. The Node verifier takes `minVersion` (the version its backend
persisted) and returns the installed version for the backend to persist; its README makes persisting it a MUST for
production backends and states the ≤10 min window otherwise. Shared vectors (`sdk/receipt/vectors`) are regenerated
for v2 and gain: a v1 envelope, a foreign-package receipt (resource ≠ package), a missing `eventType`, a stale and a
rolled-back key set, an evidence pass with a foreign audience.
