<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# sdk/api: the ViNetwork v0 API in WIT

The single source of the framework API (ADR-0006 rev 4.1, contracts §5.3 and §5.13). The `vn:*`
packages share one version train (`0.2.0`; resources declare `api = "0.2"`), and every item carries `@since` or
`@unstable`. In 0.x a new minor is breaking: a host serves exactly its own minor.
`tools/vn-idl` turns these files into the IR (`api.json`), Rust host traits and validators,
TypeScript typings for TSTL, Luau types and glue, Markdown docs and `api.lock.json`. The generated
output is checked in under `sdk/types/`.

| Package | Contents |
|---|---|
| `vn:types` | ids (`entity-id`, `player-id`, ...), `lease`, `receipt`, `vec3`, `subscription`; server-only `space-ref`, `caller-context`, `attested` |
| `vn:runtime` | log, time, call ids and `durable-key` (P3), config, resource lifecycle hooks, `script.eval`, command registration (`commands`, `commands-dispatch`; moved from `vn:mgmt` in 0.2.0, ADR-0006 revision 4.2 §11) |
| `vn:events`, `vn:net` | local events, cluster messages, client/server network events (P1, P2, P6) |
| `vn:entities`, `vn:state`, `vn:timers` | entities and components, replicated state records, timers |
| `vn:spatial`, `vn:players` | queries, area sets, Spaces; players, sessions, identity claims |
| `vn:leases`, `vn:links`, `vn:instances` | fenced leases (P4); links, locks and placement hints (P5); Instances |
| `vn:kv`, `vn:http`, `vn:services` | KV (P9), HTTP via egress (P7), exports, resource services and plugin services (P8) |
| `vn:connect`, `vn:client`, `vn:diag` | connection hooks and identity providers, client storage, the client error report |
| `vn:api` | the side worlds `client`, `sim`, `service` and `shared` |

`vn:mgmt` is not a script package. It is reserved for the management catalogue (`sdk/mgmt`, its own train and
lock, ADR-0006 revision 4.2 §11; not written yet). The lint rule `world-mgmt` refuses any world that imports or
exports a `vn:mgmt` interface, directly or through a `use`.

There are no gameplay, money, item or database APIs (D11, contracts F2). Owners build those on
these primitives.

## Commands

```sh
vn-idl lint sdk/api                                    # ADR-0006 §2 lint gate
vn-idl diff sdk/api --lock sdk/api/api.lock.json      # §4 versioning gate (CI)
vn-idl lock sdk/api --lock sdk/api/api.lock.json      # after an allowed change: new ordinals and hashes
vn-idl gen  sdk/api --out sdk/types --lock sdk/api/api.lock.json [--check]
vn-idl lint --deps sdk/api <resource-schema-dir>       # owner schemas resolve against sdk/api
```

`cargo test -p vn-idl` fails if `sdk/types` or `api.lock.json` is stale. To regenerate both, run
`VN_IDL_BLESS=1 cargo test -p vn-idl --test golden`.

## Profile additions awaiting ratification (runtime-architect, ADR-0006 §2)

The M2 implementation needed these. They are marked `profile` in `tools/vn-idl/src/tags.rs`.

| Addition | Meaning |
|---|---|
| `namespace=<name>` / `root` (interface) | the script-facing namespace (default: the interface name); `root` puts the members at the module root (`callId()`) |
| `brand` (alias, record) | opaque in TS (`VnBrand<T>`) and a newtype in Rust; scripts read these values but cannot construct them |
| `typed=<param>` / `payload=<param>` (function) | a `schema-id` parameter makes the function generic over a declared schema record (`emit(BuyRequest, {...})`); the payload `list<u8>` becomes `T` |
| `handler=<param>:<iface>.<fn>` / `hook=<name>` (function) | the `handler` parameter is a callback typed like the exported dispatch function; `hook` folds the function into `on("<name>", fn)` (contracts §5.5) |
| `param=<name> <tags>` (function) | constraints of one parameter (WIT parameters carry no docs) |
| `finite` (field, parameter, alias) | floats must be finite even outside client input (the task's tag list) |
| capability rule | an interface with an explicit `@vn capability=` needs a manifest request and an operator grant. Without one it is the side's **baseline** API, and its capability id defaults to its name. This matches `vn-runtime-core`'s capability list |
| `entity-id` in client events | needs no `range`, because the type bounds it (1..2^53-1) and the gateway translates and checks wire ids (C§2.5) |
| `exclusive-with` lint | the named capability must exist among the loaded interfaces or functions |
| comments | wit-parser 0.263 keeps plain `//` comments in `Docs`, so the front end blanks them first (byte offsets are preserved); only `///` lines are docs |
