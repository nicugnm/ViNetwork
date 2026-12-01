# H4-plugin-host — final report (server-engineer, wave 4b, 2026-12-01)

## Result

M3 native plugins work end to end on Linux. `vn_plugin.h`/`.hpp` are generated from the IDL and the freshness gate
passes. The plugin host verifies and loads sealed memfd images, runs plugins in worker children over IPC through the
same generated table (in-process only as an opt-in, with a warning), validates every argument and result, enforces
`plugin:` grants and declared host calls, and contains crashes, hangs and hostile workers. There is a Rust SDK, a Rust
template and a C++23 template, each with a non-normative DB-driver example plugin and generated fuzz harnesses.
The WIP that wave 4 left did not build its tests: the fixture and template WIT used the keywords `func` and `list`
(the build scripts exited 1; this was not a mere warning). Beyond that, I found and fixed 8 real bugs, each with a
regression test, listed below. A C++ plugin and a Rust plugin from the two templates both give identical answers
through the real host, in a worker child and in-process.

## Findings (H4-n, new this wave; wave-3 handoff has no open plugin-host ids)

| id | finding | status / regression test |
|---|---|---|
| H4-1 | fixture WIT `host-call: func(func: string)` and template WIT `list: func()` use WIT keywords; build scripts exit 1, so no test ever built | fixed (`name`, `vehicles`); every build script still fails loudly (exit 1). Covered by all suites building |
| H4-2 | `handle::Completer`: a second completion landed after the caller took the first value | fixed (`resolved` flag); `handle::tests::first_completion_wins_and_waiters_wake` (failed before) |
| H4-3 | tests could not find the fixture cdylib under cargo 1.100's new build-dir layout | fixed: `tests/common/fixture.rs` locator (both layouts); all 17 integration tests run |
| H4-4 | a completion made inside an `invoke` that then fails reached the caller (ABI: drop it); in-process and worker | fixed (held until `invoke` returns); `a_completion_made_by_a_failing_invoke_is_dropped`, which failed on the old host (line 370) and the old worker (line 363) |
| H4-5 | workers were spawned on the thread calling `start()`; `PR_SET_PDEATHSIG` follows that thread, so a short-lived caller thread killed every worker | fixed: all spawns on the group's supervisor thread; `workers_outlive_the_thread_that_started_the_host` (failed before) |
| H4-6 | a worker that stops reading blocked `PluginHost::call` forever (blocking send under the socket mutex), and the watchdog deadlocked behind it | fixed: byte-bounded outbox + one writer thread per worker; `a_worker_that_stops_reading_never_blocks_callers` (failed before: `call()` blocked) |
| H4-7 | `vn_plugin::wire`: Rust decoded `list<u8>` with the 65,536-element cap; host, C and C++ use the 16 MiB byte cap, so Rust plugins refused valid byte lists | fixed (`Wire::{encode,decode}_list`, u8 byte form); `wire::tests::byte_lists_are_bounded_by_the_message_cap_not_the_element_cap` |
| H4-8 | glibc reuses a loaded object by name: a closed `/proc/self/fd/N` reused by the next image could return the wrong library | fixed: `Library` keeps its fd for the process lifetime. No dedicated test (needs a refused-after-load in-process plugin plus fd reuse); reasoning from glibc `_dl_map_object` name matching |
| H4-9 | caller context trusted as given | hardened: empty CallId filled in (`vnph-<nonce>-<n>`) and idem defaults to the CallId (retries keep both); resource side must be sim/service; ctx strings ≤ `MAX_CTX_STR` 1024 [INVENTED]; resources never reach `vn:*` interfaces even with a grant; `deadline_ms` = time left at (re)dispatch. Tests `the_host_fills_in_call_ids_and_refuses_forged_contexts`, `a_crash_mid_call_is_retried_with_the_same_call_id` |
| H4-10 | SDK `rt::query` (safe pub fn) dereferenced the raw host pointer (clippy) | `rt::query` and the exported `vn_plugin_query_v1` are now `unsafe` with a documented contract |
| H4-11 | example plugins' idempotency: keyed on `idem` only (another player's key could replay their answer), check and record not atomic | scoped per (player, method, key), held across check-act-record, in both templates; tested in template tests and the C++ smoke |
| H4-12 | C++ plugin exported libstdc++ template instantiations (interposition between plugins in a shared worker) | `plugin.map` version script: exports only `vn_plugin_query_v1` (verified with `nm -D`) |
| H4-13 | template generated files were never generated; vn-idl `plugin_templates_are_fresh` was `#[ignore]`d | generated with the real generator and checked in; test un-ignored and passing; CMake fails clearly if `gen/` is missing |
| H4-14 | vn-cli `every_template_and_example_has_a_round_trip` failed on the new templates (orchestrator item) | `NOT_VN_NEW` list with reasons + new `plugin_templates_copy_through_vn_new` (`vn new` must copy the template byte for byte). See NEEDS |

## Implemented vs remaining

Implemented: everything listed under Result; Linux-only modules cfg-gated (non-Linux builds export `config`, `handle`
and `SUPPORTED = false`; the worker binary exits 2); `examples/garage.rs` (cross-language driver); criterion bench.

Remaining (not done):
- Manifest DSSE signature and SBOM checks.
- `LoadConfig` delivery of the data and secrets directories (always default).
- A real `Gatekeeper` for P4 lease admission and P6 receipts (default `FailClosed`). Windows loading.
- RES-13: dependency preload by soname is implemented (deps `RTLD_GLOBAL` from sealed memfds) but unproven by a test.
- Host calls over IPC do not forward the caller ctx to `HostFunctions`.
- Plugins in one `group` share a trust domain (one may answer another's seq), by design.
- Perf: `Schema` builds an `Index` per call.
- vn-server wiring (see role API).

## Role API for vn-server (integration agent)

```text
let host = PluginHost::builder(pinned_ir)            // vn_idl::ir::Api: approved plugin WIT + sdk/api (deps external)
    .spawner(Arc::new(SandboxSpawner))                // impl Spawner { fn spawn(&self, group, sock: OwnedFd) -> io::Result<Box<dyn WorkerProcess>> }
    .host_functions(Arc::new(HostFns))                // impl HostFunctions { fn call(&self, plugin, "iface#fn", args) -> Result<Vec<u8>, Status> }
    .gatekeeper(Arc::new(Gate))                       // impl Gatekeeper { admit_fence, verify_receipt } (default FailClosed)
    .grants(grants)                                   // Grants::grant_all(resource, world caps) per resource
    .limits(Limits::default())                        // all [INVENTED], tunable
    .plugin(PluginSpec { manifest, path, sha256, deps, isolation, group })
    .build()?;                                        // ConfigError (bad id, duplicate, unpinned iface, in-process refused, no spawner)
host.start();                                         // any thread; returns final states [(id, PluginStatus)]
host.call(CallRequest { caller: Caller::Resource(r) | Caller::Framework, plugin, iface, func, ctx, args, receipt, deadline })
    -> CallHandle                                     // Future or .wait()/.wait_timeout(); Result<Vec<u8>, CallError{status, failure}>
host.set_grants(g); host.plugins(); host.status(id); host.reset(id); host.verified_sha256(id); host.shutdown();
```
- The worker child: run binary `vn-plugin-worker` (socket fd in `VN_PLUGIN_WORKER_FD`), or call
  `vn_plugin_host::worker::run(sock: OwnedFd) -> i32` from vn-server's own child mode.
- The `Spawner` applies the I5 sandbox (`plugin-N` identity, `secrets/plugins/<id>/`, `data/plugins/<id>/`). It is
  called on the group's supervisor thread. It must leave the child `/proc/self/fd` and the socket descriptor.
- `CommandSpawner` is development and test only (no sandbox).
- In-process plugins run in the process that owns the `PluginHost`. vn-server must create such a host only inside a
  script child (ADR-0001 §2); the host cannot check this.
- Framework callers (`auth`) use `Caller::Framework` and reach only `vn:connect/*`. The resource ctx (player, entity,
  space, session, CallId) must come from the runtime's TD5-bound assignment.
- Linux only: gate the wiring with `#[cfg(target_os = "linux")]` or `vn_plugin_host::SUPPORTED`.

## Verified (vn-build, real output, 2026-12-01)

- `cargo test -p vn-plugin -p vn-plugin-sdk -p vn-plugin-host -p vn-plugin-host-fixture -p acme-garage-plugin -p vn-idl --no-fail-fast`:
  all pass, 0 ignored. vn-plugin 19 · vn-plugin-host 10 unit + 17 integration · SDK 3 · acme-garage-plugin 3 ·
  vn-idl lib 15 (incl. `checked_in_framework_artifacts_are_fresh`, `plugin_templates_are_fresh`) + 9/11/6/15/6/7/7 in its test files.
- `cargo test -p vn-cli --test roundtrip -- every_template_and_example_has_a_round_trip plugin_templates_copy_through_vn_new template_luau_basic_round_trip`: 3 passed.
- `cargo clippy --all-targets -- -D warnings` on those 6 packages + vn-cli: exit 0. `cargo fmt -- --check`: exit 0.
- Regression probes against `refs/wip/wave4` host.rs/worker.rs (swapped in, then restored): H4-4/5/6 tests FAILED there.
- `cargo check --target x86_64-pc-windows-gnu` and `x86_64-apple-darwin` (lib + bins): clean. All-targets cross is
  blocked by criterion's `alloca` needing a cross C compiler.
- C++ template, g++-14 14.2 + cmake 3.28, `-Wall -Wextra -Wpedantic -Werror -Wconversion`: builds clean; ctest 4/4
  (smoke + 3 fuzz replays); `nm -D` shows only `vn_plugin_query_v1`.
- C++ libFuzzer (clang 18.1.3 + user-space libc++ 18, ASan+UBSan): 200,000 runs × 3 entry points, no finding.
  Rust cargo-fuzz (nightly): 200,000 runs × 3, no finding.
- `vn_plugin.h` + `acme_garage.h` as strict C11 (gcc-14 and clang, `-Wpedantic -Werror`): compile; `sizeof(vn_call_ctx)==200`.
- `examples/garage` against the C++ and the Rust template plugins, worker child and in-process: identical results; a
  plate over `max-len=8` was refused by the host validator.
- criterion (`cargo bench -p vn-plugin-host --bench call`): `schema/check_args_echo` 201 ns, `schema/check_result_echo`
  151 ns, `call/echo_in_process` 1.20 µs, `call/echo_worker_ipc` 110 µs (WSL2; IPC round trip crosses 4 thread
  hand-offs; an optimisation candidate).
- Disk: C: 41 GB free at the end; my target dir 4.7 GB (no clean needed).

## Deviations

- I edited `tools/vn-cli/tests/roundtrip.rs` (orchestrator-authorised), nothing else in vn-cli.
- In vn-build, in user space: rustup targets `x86_64-pc-windows-gnu` and `x86_64-apple-darwin` (for the cfg checks),
  and libc++ 18 extracted to `~/tools/libcxx18` (for clang libFuzzer). Nothing system-wide.
- Breaking SDK change: `vn_plugin_query_v1` and `rt::query` are now `unsafe`. Direct Rust callers need `unsafe {}`;
  the fuzz driver and the host already use the `unsafe extern "C"` type.

## Assumptions / Unknowns

- No game facts used. [CONFIRMED by test, glibc 2.39 / Ubuntu 24.04] `dlopen("/proc/self/fd/N")` of a sealed memfd
  works. musl is still [ASSUMED].
- [ASSUMED] RES-13: the loader satisfies `DT_NEEDED` from preloaded `RTLD_GLOBAL` objects by soname. Untested.
- [CONFIRMED here] clang ≤ 18 + libstdc++ cannot compile `vn_plugin.hpp` (`std::expected`; clang 18 reports
  `__cpp_concepts` 201907L). This bears on contracts §4.3 / Q-015; I have not added it to `04-open-questions.md`,
  which belongs to chief-architect.
- [INVENTED] limits: `OUTBOX_CALL_BYTES` 32 MiB, `OUTBOX_MAX_BYTES` 64 MiB, `MAX_CTX_STR` 1024, worker
  `MAX_OUTSTANDING` 65,536, plus the earlier `Limits` defaults.

## User-facing notes for README

- M3 plugins: partial. The plugin host, SDK and both templates work on Linux. Signature/SBOM checks, data/secrets
  dirs, real lease/receipt gate and vn-server wiring are still to do.
- Templates: `sdk/templates/plugin-rust` (`cargo test -p acme-garage-plugin`) and `sdk/templates/plugin-cpp`
  (`cmake -S . -B build -DCMAKE_CXX_COMPILER=g++-14 && cmake --build build && ctest --test-dir build`).
- C++ plugins need g++ ≥ 12, clang ≥ 19, or clang with libc++.

## NEEDS

NEEDS: chief-architect (route to tooling-engineer, vn-cli owner) — `vn new` embeds every `sdk/templates` dir, so `vn new plugin-rust|plugin-cpp` currently writes a plain copy whose Rust path deps (`../../../runtime/vn-plugin-sdk`, `../../../tools/vn-idl`) and C++ `VN_ABI_DIR` default resolve only inside this repo. Decide: make plugin templates real `vn new` targets (SDK-path placeholders, matching the ADR-0006 `plugin-rust`/`plugin-cpp` template names) or skip template dirs without `vn-resource.toml`; then replace the copy round trip in `tools/vn-cli/tests/roundtrip.rs`. Also `vn plugin fuzz` (run the generated harnesses) is not built.
NEEDS: chief-architect — record the C++ toolchain floor in contracts §4.3 / Q-015: `vn::Result = std::expected` needs g++ ≥ 12, clang ≥ 19 with libstdc++, or libc++ ≥ 16; Ubuntu 24.04's default clang 18 fails with libstdc++.
NEEDS: chief-architect (route to security-engineer) — review the unsafe code in `server/vn-plugin-host/src/{image,chan,table,worker,host}.rs` and `runtime/vn-plugin-sdk/src/{rt,fuzz}.rs`, and confirm two new host rules: resources are refused `vn:*` plugin interfaces regardless of grants, and a resource caller's side must be `sim`/`service`.
NEEDS: chief-architect (route to the vn-server integrator) — wire `PluginHost` per the role API above (sandboxing `Spawner`, `HostFunctions`, a `Gatekeeper` over the lease authority and `vn-receipt`, world-config grants, `LoadConfig` dirs), Linux-gated.
