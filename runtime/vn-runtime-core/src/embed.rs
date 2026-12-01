// SPDX-License-Identifier: MIT OR Apache-2.0
//! # Embedding the runtime (the server's sim and service executors, the client core)
//!
//! This module is documentation only: it explains how an embedder drives an [`Executor`] with the Luau host
//! (`vn_runtime_luau::LuauFactory`). Everything named here is public API of `vn-runtime-core`, `vn-runtime-luau` and
//! the generated `vn-api` (re-exported as [`crate::vn_api`]).
//!
//! ## 1. What the embedder provides
//!
//! | Piece | Type | Notes |
//! |---|---|---|
//! | Configuration | [`ExecutorConfig`] | side (`Sim`, `Service`, `Client`), node, profile, the host API version, the world operator (provenance), CallId seed, fuel (`Some` only in deterministic test mode), client natives |
//! | VM factory | `Box<dyn VmFactory>` | `Box::new(vn_runtime_luau::LuauFactory::new())` |
//! | Hosts | [`Hosts`] | `api`: the generated interfaces you implement; `natives` (client); `registrations` (optional) |
//! | Clock | `Rc<dyn Clock>` | the world tick and monotonic time; [`crate::host::ManualClock`] in tests |
//! | Entity directory | `Rc<dyn EntityDirectory>` | entities carrying a resource's components (A6 restarts, reloads) |
//!
//! ### Host traits are generated
//! Every primitive is a trait generated from `sdk/api` (ADR-0006 §5): `vn_api::kv::kv::Host<CallerContext>`,
//! `vn_api::leases::leases::Host<CallerContext>`, `vn_api::net::server::Host<CallerContext>`, ... A new IDL function
//! breaks your build until you implement it. Put each implementation into the matching field of
//! [`Hosts::api`] (an [`crate::idl::ApiHosts`]); leave a field `None` and that interface is simply absent from
//! scripts (its functions do not resolve). Which hosts belong where:
//!
//! | Executor | Typical `api` fields |
//! |---|---|
//! | sim (cell worker) | `entities_entities`, `entities_components`, `state_state`, `spatial_*`, `players_*`, `net_server` (gateway), `events_cluster`, `kv_kv` (store), `leases_leases` (lease authority), `http_http` (egress), `services_services`, `services_plugins`, `links_*`, `instances_*` |
//! | service | as sim without the entity/spatial hosts; plus `players_sessions` |
//! | client | `net_client` (the session), `entities_view`, `state_client_view`, `client_storage`; `natives` |
//!
//! The runtime implements the runtime-internal interfaces itself ([`crate::idl::RUNTIME_INTERFACES`]: log, time,
//! ids, config, lifecycle, `script.eval`, local events, exports, timers, entity timers); values you put there are
//! ignored. For each VM the executor keeps only interfaces the side's world imports, whose capability the resource
//! holds and whose `@unstable` feature (e.g. `vn-layers`) its manifest enables, and it puts guards in front of KV
//! (namespaces), HTTP (allow-list), plugins (per-method grants) and net (declared schemas, direction, rates)
//! ([`crate::guard`]). Arguments reach your host decoded and validated by the generated binding (types, ranges,
//! `max-len`, finiteness): validation is not authorization, so apply your own checks (TD5, P4 fences, P6 receipts).
//!
//! ### Async functions
//! An `async func` returns `vn_api::support::HostFuture<T>` (`Send + 'static`). Return a ready future
//! ([`crate::calls::ready`]) or a pending one, e.g. [`crate::calls::oneshot`] whose [`crate::calls::HostCompleter`]
//! you complete from any thread (an I/O task, a bus reply). The executor polls it from [`Executor::pump`]; the 20 s
//! SR5 deadline cancels (drops) it. Every call gets a [`CallerContext`]: resource, side, node, acting player,
//! session, entity and Space of the task, a fresh CallId (the default idempotency key, P3), the trace and the
//! forwarded inbound receipt (P6). Scripts cannot forge it.
//!
//! ## 2. Lifecycle of resources
//!
//! ```text
//! let exec = Executor::new(cfg, Box::new(LuauFactory::new()), hosts, clock, entities);
//! exec.load_world(requests)?;            // dependency order, world policy (script.eval ⟂ http), budgets, resource.start
//! exec.load(request)?;                   // one resource; its dependencies must be loaded
//! exec.reload(&id, manifest, bundle, events)?;   // dev hot reload: beforeReload → stop → fresh VM → start → arrived{reload}
//! exec.hold_events(&id);                 // hold client events during a switch; reload releases them (≤500 ms)
//! exec.unload(&id)?;                     // dependents first; resource.stop
//! exec.resume(&id)?;                     // lift a suspension (3 kills in 60 s, repeated faults, memory)
//! ```
//!
//! A [`LoadRequest`] carries the validated manifest, the source bundle (Luau, and vn-tsc output for `.ts` entries),
//! the operator's approval, the provenance record, config overrides and the resource's declared event schemas
//! (`events`: schema id, direction, rate, burst, size, record; until `vn build` passes the resource WIT).
//!
//! ## 3. The tick loop
//!
//! ```text
//! exec.begin_scope();      // containment scope of one Cell tick or service turn (A6)
//! exec.begin_tick();       // roll budgets, run deferred work, resume next-tick waiters
//! ... deliver hooks and events (section 4) ...
//! exec.pump();             // poll async host calls, deliver completions, fire timers and entity timers
//! let restarts = exec.end_scope(tick_panicked);   // a faulted scope restarts every VM that ran in it
//! ```
//!
//! Call `pump` whenever host completions may have arrived (at least once per tick). Entity timers migrate with
//! their entity: [`Executor::take_entity_timers`] on the old executor, [`Executor::put_entity_timers`] on the new.
//!
//! ## 4. Delivering hooks and events
//!
//! Scripts register handlers through generated registration functions (`on("player.joined", fn)`,
//! `net.on(Schema, fn)`, `events.on(Schema, fn)`, `commands.register(...)` ...); the runtime keeps them. Embedders
//! deliver with the **generated `Dispatch` traits**, implemented for every [`Delivery`]:
//!
//! ```text
//! use vn_runtime_core::vn_api::players::players_dispatch::{Dispatch as _, PlayerJoined};
//! exec.deliver().context(ctx).on_joined(PlayerJoined { player, session });
//!
//! use vn_runtime_core::vn_api::entities::entity_dispatch::Dispatch as _;
//! exec.deliver().deadline(Some(Duration::from_millis(2))).on_leaving(ev);   // §5.5: 2 ms
//!
//! // only one resource, only registrations whose `schema` argument matches:
//! exec.deliver().to(&id).matching("schema", Val::str("acme:shop/types.stock")).on_change(Some(payload));
//!
//! // async dispatch functions (connection hooks, service calls) return a HostFuture of the first handler's result:
//! let decision = exec.deliver().to(&id).on_request(player, claims, build, &join);
//! ```
//!
//! [`Delivery::subscriptions`] targets exact subscription ids when you evaluate registration filters yourself; set
//! [`Hosts::registrations`] to learn about registrations as they happen (state and cluster subscriptions, area sets,
//! commands, service entries).
//!
//! Network events have dedicated entries that apply the event bus first:
//!
//! - [`Executor::deliver_client_event`] (sim, service): a client → server event of the resource's declared
//!   `client->*` schema; validated and rate-limited per player (not authorized), held during a switch; handlers get
//!   `(player, payload, ctx)` with the session, tick and receipt.
//! - [`Executor::deliver_server_event`] (client): a server → client event of a declared `*->client` schema.
//! - Outbound: scripts' `net.emitTo/emitArea/emitSpace/emitNear` reach your `net_server` host after the bus checked
//!   the declared `*->client` schema, the target and the rate; `net.emit` on clients reaches your `net_client` host
//!   after the `client->*` schema, payload and rate check (excess is dropped locally with an error to the script).
//!
//! Hook payloads are typed records (`PlayerJoined`, `EntityArrived`, ...). [`Executor::dispatch_hook`] remains for
//! untyped payloads; the executor itself delivers `resource.start/stop/beforeReload`, `entity.arrived{recovered |
//! reload}` after A6 restarts and reloads, local events, exports and entity timers.
//!
//! Entities **you** restore from a checkpoint (a Cell crash, a migration through the store) go through
//! [`Executor::arrive_recovered`]: with a P4 re-check host set ([`Executor::set_lease_recheck`]) it asks the lease
//! authority before any handler runs, and a copy of an entity that a live entity lease is anchored on, restored
//! outside the lease's active Space, comes back as [`RecoveredArrival::Stale`]: no script saw it, despawn it
//! (contracts §5.3 P4). Scene members and the other members of an attachment group are never reported stale. While
//! the authority cannot see every lease (a failover in progress) the answer is [`RecoveredArrival::Unavailable`]: no
//! script saw the copy either; keep it recovering and call `arrive_recovered` again later.
//!
//! ## 5. Budgets and escalation
//!
//! Every entry runs under its deadline (contracts §5.10; deterministic fuel in test mode) and the VM's memory
//! ceiling; kills that `pcall` cannot swallow, 3 kills in 60 s suspend the resource. Luau cannot interrupt a long
//! builtin (T4code-24). Two mechanisms cover it:
//!
//! - **After the entry:** an entry that used more than [`crate::executor::UNENFORCEABLE_FACTOR`] times its deadline is
//!   [`EntryStatus::Overran`]: a kill strike, the VM is restarted, and an [`Escalation`] is recorded
//!   ([`Executor::escalations`]) and passed to [`Executor::set_escalation_hook`].
//! - **While stuck:** `vn_runtime_luau::set_overrun_hook` is called from the Luau watchdog thread when an entry is
//!   still running past that point (one builtin call that does not return). The executor thread is blocked, so only
//!   the process can act.
//!
//! Contracts §5.10: "an unenforceable deadline escalates to an executor restart". A server script child should exit
//! from the overrun hook (its supervisor restarts it and A6 recovery replays `entity.arrived{recovered}`) and treat
//! a burst of escalations the same way; the client core unloads the resource.
//!
//! ## 6. What scripts see
//!
//! The Luau host builds `@vn/<side>` from the generated glue (`sdk/types/luau/<side>.luau` with
//! `sdk/types/luau/prelude.luau`), so Luau resources and TypeScript compiled by vn-tsc see exactly the generated
//! SDK (`sdk/types/luau/*.d.luau`, `sdk/types/ts/*.d.ts`). Every host call goes through
//! `vn_api::bind::call` / `vn_api::bind::register` (decoding plus the generated `validate_*_args`). Errors are
//! `VnError` tables `{ error = <WIT error value or runtime kind>, message }` ([`crate::ErrorKind::kind_name`]).
//! `async func`s yield the task in Luau and return promises (settled from the job queue) in TypeScript bundles.
//!
//! [`Executor`]: crate::executor::Executor
//! [`ExecutorConfig`]: crate::executor::ExecutorConfig
//! [`LoadRequest`]: crate::executor::LoadRequest
//! [`Hosts`]: crate::host::Hosts
//! [`Hosts::api`]: crate::host::Hosts::api
//! [`Hosts::registrations`]: crate::host::Hosts::registrations
//! [`CallerContext`]: crate::host::CallerContext
//! [`Delivery`]: crate::executor::Delivery
//! [`Delivery::subscriptions`]: crate::executor::Delivery::subscriptions
//! [`Executor::pump`]: crate::executor::Executor::pump
//! [`Executor::take_entity_timers`]: crate::executor::Executor::take_entity_timers
//! [`Executor::put_entity_timers`]: crate::executor::Executor::put_entity_timers
//! [`Executor::deliver_client_event`]: crate::executor::Executor::deliver_client_event
//! [`Executor::deliver_server_event`]: crate::executor::Executor::deliver_server_event
//! [`Executor::dispatch_hook`]: crate::executor::Executor::dispatch_hook
//! [`Executor::arrive_recovered`]: crate::executor::Executor::arrive_recovered
//! [`Executor::set_lease_recheck`]: crate::executor::Executor::set_lease_recheck
//! [`RecoveredArrival::Stale`]: crate::executor::RecoveredArrival::Stale
//! [`RecoveredArrival::Unavailable`]: crate::executor::RecoveredArrival::Unavailable
//! [`Executor::escalations`]: crate::executor::Executor::escalations
//! [`Executor::set_escalation_hook`]: crate::executor::Executor::set_escalation_hook
//! [`EntryStatus::Overran`]: crate::executor::EntryStatus::Overran
//! [`Escalation`]: crate::executor::Escalation
