# H4-plugin-host — running report (server-engineer, wave 4b)

Status: IN PROGRESS (started 2026-12-01). This file is updated after every milestone; the final report replaces it.

## State found (2026-12-01, first look)

- WIP from wave 4 present, all untracked: `server/vn-plugin-host` (chan, config, handle, host, image, table, worker,
  bin, benches, tests + fixture plugin), `runtime/vn-plugin` (abi, wire, ipc, schema), `runtime/vn-plugin-sdk`
  (rt, fuzz, connect), `sdk/templates/plugin-rust`, `sdk/templates/plugin-cpp`, `tools/vn-idl/src/codegen/plugin/*`,
  `abi/vn_plugin.h`, `abi/vn_plugin.hpp`; workspace members and the `vn-idl plugin` subcommand registered.
- `cargo check -p vn-plugin -p vn-plugin-sdk -p vn-plugin-host -p acme-garage-plugin -p vn-idl --all-targets` in
  vn-build: **fails** — the fixture's build script exits 1 (not just a warning):
  `probe.wit:33: expected an identifier or string, found keyword func` (`host-call: async func(func: string)`).
  The template WIT uses `list` as a function name (`list: async func()`), also a WIT keyword. So the WIP never
  built its tests; the 2026-11-30 "compiled, running tests" claim covered the libraries only.
- Early review notes (to fix): `handle::Completer` lets a second completion land after the first value was taken
  (its own unit test asserts the opposite); worker forwards a completion made inside a failing `invoke`
  (ABI says ignore it).

## Milestone 1 (builds, baseline tests)

- Fixed: fixture WIT `func` param -> `name`; template WIT `list` fn -> `vehicles` (Rust + C++ copies).
- Fixed: template test used a non-`Send` `static Mutex<Box<VnHostV1>>` (did not compile).
- Fixed: `handle::Completer` second completion after take (regression: `handle::tests::first_completion_wins_and_waiters_wake`,
  failed before, passes after).
- Fixed: integration tests could not find the fixture cdylib under cargo 1.100's new build-dir layout
  (`<profile>/build/<pkg>/<hash>/out/`); new shared locator `tests/common/fixture.rs` (both layouts).
- `cargo test -p vn-plugin-host`: 10 unit + 12 integration passed (2026-12-01).

## Plan

1. Fix the two WIT keyword bugs; make every build script fail loudly (already exit 1; verify).
2. Get the crates building on Linux, then review host/worker/table/image/chan line by line (unsafe, IPC, bounds).
3. Run and fix tests: IPC round trip, malformed response, crash, capability denial, hash mismatch.
4. Templates: Rust example + C++23 template smoke test with g++-14/cmake; generated fuzz harnesses.
5. Non-Linux: decide cfg gating.
6. clippy -D warnings, fmt, benches; final report with role API for vn-server.
