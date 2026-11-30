<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# sdk/types: generated from sdk/api (do not edit)

Everything here except this README is written by
`vn-idl gen sdk/api --out sdk/types --lock sdk/api/api.lock.json`. `cargo test -p vn-idl` fails
if a file is stale, and `VN_IDL_BLESS=1 cargo test -p vn-idl --test golden` rewrites them.

| Path | What | Consumer |
|---|---|---|
| `ts/lib.vn.d.ts`, `ts/types.d.ts`, `ts/<side>.d.ts` | `@vn/<side>` modules for TSTL (`this: void`, `@noSelf`, branded ids, `VnResult`, `VnError`) | `@vinetwork/types`, `vn-tsc` |
| `luau/prelude.luau`, `luau/<side>.luau` | the one script binding: the prelude, and glue the runtime calls as `glue(host, prelude)` | `vn-runtime-luau` |
| `luau/<side>.d.luau` | strict-mode type stubs | luau-lsp |
| `rust/vn_api.rs` | `Host` / `Dispatch` traits, types, `Validate` impls, argument and result validators, `Schema` and capability metadata, the world tables | `vn-api` (mount with `#[path = ".../vn_api.rs"] mod vn_api;`) |
| `docs/` | Markdown reference, one page per interface (TS and Luau signatures, badges) | docs site |
| `api.json` | the language-neutral IR (format 1) | tools |
| `digests.json` | SHA-256 of every generated file (ADR-0006 §4.8) | bundle manifests, `vn verify` |

The host table contract of the Luau glue (implemented by `runtime/vn-runtime-luau` from
`rust/vn_api.rs`'s `bind` module): `host["<package>/<interface>#<function>"]` is present only when
the side imports the interface, the capability is granted and a host provides it. Functions that
return `result<T, E>` return `(ok, value_or_error)`; `async func`s return a pending id that
`prelude.await` turns into the value (Luau: the task yields) or a promise (TypeScript bundles,
`rt.mode = "promise"`); registrations return a subscription (`cancel`, `close`). `handler`
arguments arrive as prelude tokens and `typed` arguments as schema ids; `host["@sleep"](ms)` is the
scheduler's sleep. Generated `@gen` and `@plugin` modules call
`host["@call"](kind, path, key, opts, ...)` (the runtime answers `unavailable` until `vn build`
passes the callee's schema codec).
