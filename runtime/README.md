<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# runtime/: the ViNetwork script runtime

| Crate | What |
|---|---|
| `vn-api` | the generated host API: mounts `sdk/types/rust/vn_api.rs` (written by `vn-idl gen sdk/api`; never edit it): types, one `Host<Ctx>` trait per interface, `Dispatch` traits, validators, the VM-independent binding `bind::{call, register, Hosts}` |
| `vn-runtime-core` | VM-agnostic executor: manifests, capabilities, scheduler, events, exports, budgets, hot reload, the guards in front of embedder hosts, async host calls; **the embedding API** (`vn_runtime_core::embed`) |
| `vn-runtime-luau` | the Luau host: sandboxed VM per (resource, unit), the generated glue (`sdk/types/luau`) on a raw host table built from `vn_api::bind`, the CPU watchdog and its overrun escalation |
| `vn-receipt` | P6 gateway receipts: the envelope scripts carry as `ctx.receipt`, gateway minting, the `auth`-signed receipt key set and the reference verifier (service runtime, plugin host, owner backends) |

## Scripts see exactly the generated SDK

`require("@vn/sim")` (`@vn/service`, `@vn/client`, `@vn/shared`) is built by the generated glue
(`sdk/types/luau/<side>.luau` + `prelude.luau`), so a Luau resource and a TypeScript resource compiled by
`vn-tsc` against `sdk/types/ts` call the same functions with the same shapes (`vn.log.info`, `vn.on("player.joined",
fn)`, `vn.net.on(Schema, fn)`, `await vn.kv.get(key)`, ...). Every host call is decoded and validated by
`vn_api::bind` (the generated `validate_*_args`) before any host sees it. An interface the side does not import, the
resource is not granted, or no host provides is absent from the module. Errors are the prelude's `VnError`
(`err.error`, `err.message`). In Luau bundles `async func`s yield the task; a `.ts` manifest entry selects promise
mode (`await` settles from the job queue).

## Embedding (server sim and service executors, client core)

Read the module docs of `vn_runtime_core::embed` (`cargo doc -p vn-runtime-core --open`). In short:

```rust
use std::rc::Rc;
use vn_runtime_core::executor::{Executor, ExecutorConfig};
use vn_runtime_core::host::Hosts;
use vn_runtime_luau::LuauFactory;

let mut hosts = Hosts::default();
hosts.api.kv_kv = Some(Rc::new(MyStoreKv::new(...)));          // impl vn_api::kv::kv::Host<CallerContext>
hosts.api.net_server = Some(Rc::new(MyGateway::new(...)));      // impl vn_api::net::server::Host<CallerContext>
hosts.api.entities_entities = Some(Rc::new(MyCell::new(...)));  // ... one field per generated interface
let exec = Executor::new(cfg, Box::new(LuauFactory::new()), hosts, clock, entities);
exec.set_escalation_hook(|e| { /* an unenforceable deadline: restart the executor (contracts §5.10) */ });
vn_runtime_luau::set_overrun_hook(|o| { /* still stuck in a builtin: exit, the supervisor restarts us */ });
exec.load_world(requests)?;

// each tick
exec.begin_scope();
exec.begin_tick();
use vn_runtime_core::vn_api::players::players_dispatch::{Dispatch as _, PlayerJoined};
exec.deliver().context(ctx).on_joined(PlayerJoined { player, session });   // typed hooks and events
exec.deliver_client_event(player, &resource, schema_id, payload, ctx)?;   // client -> server events (bus-validated)
exec.pump();                                                              // host completions, timers
let restarts = exec.end_scope(tick_panicked);
```

Entities a sim executor restores from a checkpoint (a Cell crash, a migration through the store) arrive through
`exec.arrive_recovered(entity, space)`, not a plain `on_arrived`: with `exec.set_lease_recheck(...)` set (P4; the
reference host is `vn_services::fence_host::AuthorityRecheck` over the lease authority) it asks whether a live fenced
lease names the entity with another active Space before any handler runs, and answers `RecoveredArrival::Stale` for
such a copy, which the embedder despawns. While the authority cannot see every lease (a failover) it answers
`RecoveredArrival::Unavailable`: no handler ran, keep the copy recovering and ask again. `receipt=` service methods
check `vn_runtime_core::receipt::check_binds` (`receipt-bind`) after `vn_receipt::Verifier` accepted the receipt.

Async dispatches (`deliver_async`, e.g. `services-dispatch.on-call`) answer when the handler finishes, also after it
yielded; a handler that returns a promise (TypeScript `async`, any thenable) answers with the settled value. Dropping
the returned future cancels the dispatch: the VM never resumes its handler, promise settlements or jobs again, so a
service turn cut off at its 20 s deadline commits nothing afterwards (contracts §5.2).

The runtime implements the runtime-internal interfaces itself (`vn_runtime_core::idl::RUNTIME_INTERFACES`). Async
host functions return `HostFuture`s (`vn_runtime_core::calls::{ready, oneshot}`), polled by `pump`; the 20 s SR5
deadline cancels them. `vn_runtime_core::fakes` (feature `fakes`) has reference implementations of the main hosts.

## Tests

`cargo test -p vn-runtime-core -p vn-runtime-luau`. `vn-runtime-luau/tests/` covers sandbox escapes, budgets and
the unenforceable-deadline escalation, the primitives through the generated binding, hot reload, the scheduler,
taint-and-restart, the embedding API, the vn-tsc host contract, and TypeScript compiled by vn-tsc running on the
production host (`tests/ts`: a sim fixture in `out/` and a service fixture in `out-service/`, rebuilt with
`node runtime/vn-runtime-luau/tests/ts/build.mjs [--check]` after `node tools/vn-tsc/scripts/build.mjs`).
