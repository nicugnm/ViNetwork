# C1-client — final report (client-engineer, wave 5, 2026-12-01)

Status: **DONE**. Task: finish W3secu-2 (client allows private asset origins on the server's word). Routed item
"client-engineer (W3secu-2)" in `instruction/handoff/wave4/integration-needs.md`: **DONE (wave 5, C1-client)**.
CARGO_TARGET_DIR label: `C1-client` (vn-build, `~/.cache/vinetwork/target/C1-client`).

## Result

- **W3secu-2: DONE (wave 5, C1-client).** The client now decides on private (loopback, RFC 1918, link-local, ULA)
  asset origins without taking the server's word:
  - The transport is closed by default. `HttpsFetch::new` is now `PrivateOrigins::Never` whether the roots are the
    web PKI or pinned anchors. Only the host's explicit dev flag sets `DevJobs`.
  - The job rule is wired in. At `script/mod.rs` (old line 746) the job sets `allow_private` from
    `ClientScripts::private_origins_allowed()`, which calls
    `assets::private_origin_allowed(profile == Dev, host flag, game server IP)`.
  - The game server IP is the client's own view of the session: the new `ClientCore::server_addr()` (vn-net's
    `server_addr()` of the current attempt). It is captured when the session starts and cleared when it ends.
- **The host flag** is `ScriptsConfig::allow_private_dev_origins` in Rust and
  `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS = 0x1` in the C ABI:
  - The bit lives in the existing `vn_core_scripts_config.flags` field. That field was documented "0 (no flags are
    defined)", and the 1.2 core refuses every non-zero bit.
  - Core ABI goes 1.2 → **1.3**. The struct is unchanged at 80 B. The zero default denies. Undefined bits are still
    refused.
  - The header is regenerated with cbindgen 0.29.4. The layout tests are updated.
- **Effective rule over HTTPS:** a private origin needs a dev world (from `Welcome`) **and** the host flag.
  - A local game server alone does not open the transport. Otherwise a hostile peer on a LAN or overlay VPN could make
    the client probe the rest of that network.
  - The game-server branch of `private_origin_allowed` still narrows what a custom `Fetch` transport is asked for.
- **vn-mock-client** sets the flag only in its dev/loopback modes:
  - It sets it for `--dev-server` and for `--server` plus a dev token key (loopback only).
  - It never sets it for `--token-file`, with or without `--assets-ca`.
  - It prints which case applies on stderr.
- **vn-bot:** no change needed. It builds no scripts config (no `ClientScripts` and no `vn_core_scripts_enable` in
  tools/vn-bot).

## Changed

- `client/core/vn-client-core/src/assets/mod.rs`:
  - `HttpsFetch::new` is always `Never`.
  - Docs on `PrivateOrigins`, `private_origin_allowed` and `HttpsFetch`.
  - Unit test renamed and inverted: `pinned_roots_alone_never_dial_a_private_origin_only_the_host_flag_does`.
- `client/core/vn-client-core/src/assets/https.rs`: the refusal message names the dev-origins flag.
- `client/core/vn-client-core/src/script/mod.rs`:
  - New: `ScriptsConfig::allow_private_dev_origins`, the `ClientScripts` fields `host_dev_origins` and `game_server`,
    and `ClientScripts::private_origins_allowed()`.
  - The transport gate is now set from the flag.
  - The job rule is wired in.
- `client/core/vn-client-core/src/session.rs`: `ClientCore::server_addr()`.
- `client/core/vn-client-core/src/ffi.rs`:
  - ABI minor 3 and `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS`.
  - The flag check now refuses unknown bits only.
  - The flag is mapped into `ScriptsConfig`.
  - Const assert `offset_of!(flags) == 4`.
  - Docs.
- `client/core/vn-client-core/src/devassets.rs`:
  - New `AssetsDouble::connections()`: TCP accepts, used to prove nothing was dialled.
  - Its TLS test now sets `DevJobs`, so the untrusted-CA case really reaches TLS verification.
- `client/core/vn-client-core/tests/common/mod.rs`:
  - `scripts_config` is a player's host (no flag).
  - New `Rig::with_server_at`: the dev-server double at any in-memory address; the token is sealed with
    `vn_net::generate_connect_token` as `auth` does.
- `client/core/vn-client-core/tests/scripts.rs`:
  - 3 new W3secu-2 tests.
  - The session test and `production_worlds_never_fetch_assets_from_private_addresses` now set the flag for the
    dev-world case and also assert `connections() == 0`.
- `client/core/vn-client-core/tests/c_abi.rs`:
  - The version is 0x1_0003.
  - The unknown-flag cases use 0x2, 0x8000_0000, `!flag` and `u32::MAX`.
  - The resource-run test uses the dev flag.
  - New zero-flags test.
- `client/host/vn-mock-client/src/main.rs`: `scripts_flags()`, the stderr line, and a unit test.
- `client/host/vn-mock-client/tests/run.rs`: asserts the dev-server mode line.
- `abi/vn_client_core.h`: regenerated.
- `abi/tests/layout.c`, `abi/tests/layout.cpp`:
  - ABI 1.3, flag value and `flags` offset pins.
  - `layout.cpp` `may_throw` gets `[[maybe_unused]]` (see Deviations).

## Regression tests (W3secu-2)

| test | proves | fails before the fix |
|---|---|---|
| `scripts::a_server_claiming_dev_never_gets_a_private_origin_fetch_from_a_web_pki_client` | web PKI, no flag: dev claim from a loopback or a public game server, 0 requests and 0 TCP connections to the private origin; a public server makes the host not even ask (`allow_private == false` at the transport) | see "Verified" (pre-fix mutant) |
| `scripts::pinned_roots_without_the_host_dev_flag_never_dial_a_private_origin` | pinned CA, no flag, dev world on loopback: refused, 0 connections; public dev world: nothing private asked | see "Verified" |
| `scripts::a_local_dev_world_on_a_development_host_runs_its_resources` | pinned CA + flag, dev world on loopback: resource runs (≥ 3 requests); the flag is the host's choice at any server address | n/a (must pass on both) |
| `c_abi::scripts_abi_zero_flags_never_dial_a_private_origin_even_with_pinned_roots` | through the C ABI, flags 0 (every 1.2 host) + pinned CA + dev world: refused, 0 bytes, 0 connections | see "Verified" |
| `assets::tests::pinned_roots_alone_never_dial_a_private_origin_only_the_host_flag_does` | transport level: `new(Some(roots))` is `Never`, refuses without connecting; `DevJobs` reaches the origin | see "Verified" |
| `vn-mock-client` unit `the_private_dev_origins_flag_is_set_only_in_dev_and_loopback_modes` | flag for `--dev-server` and `--server`+key; 0 for `--token-file` with or without `--assets-ca` | new function |

## Verified

All runs are in vn-build, target `~/.cache/vinetwork/target/C1-client`.

**Fails before the fix.** I built a pre-fix mutant:
- A `git archive HEAD` copy at `~/.cache/vinetwork/C1-prefix`, outside the repo and deleted afterwards.
- My vn-client-core overlaid on it.
- Exactly the three fix lines reverted:
  - `HttpsFetch::new` infers `DevJobs` from pinned roots;
  - the script host's gate gives `DevJobs` for pinned roots;
  - the job sets `allow_private = profile == Dev`.

Results on the mutant:

| test | result on the mutant |
|---|---|
| `assets::tests::pinned_roots_alone_never_dial_a_private_origin_only_the_host_flag_does` | FAILED (mod.rs:685, `private_origins() == Never`) |
| `scripts::a_server_claiming_dev_never_gets_a_private_origin_fetch_from_a_web_pki_client` | FAILED (scripts.rs:824, "a public world's dev claim asked for a private origin") |
| `scripts::pinned_roots_without_the_host_dev_flag_never_dial_a_private_origin` | FAILED (the refusal never came: the resource ran from the loopback origin; 30 s wait) |
| `c_abi::scripts_abi_zero_flags_never_dial_a_private_origin_even_with_pinned_roots` | FAILED (c_abi.rs:631, "the private origin was used") |
| `scripts::a_local_dev_world_on_a_development_host_runs_its_resources` | ok (the true local dev world works before and after) |

Totals: lib 0/1, scripts 1 passed / 2 failed, c_abi 0/1.

**Final runs on the real tree.** My first final run was invalid, so I cleaned and reran:
- Why it was invalid: the scratch workspace has the same relative paths, so cargo gave it the same unit hashes in my
  shared target dir. Its cleanup had also been disabled, so its sources still existed, and cargo reused the mutant's
  artifacts. That run showed the mutant's lib failure.
- What I did: deleted the copy, ran `cargo clean -p vn-client-core -p vn-mock-client` (877 MiB), and reran
  everything.

Results after the clean rebuild:
- `cargo test -p vn-client-core --features dev-server --no-fail-fast`: **95 passed, 0 failed**:
  - lib 56;
  - c_abi 9 (incl. `version_and_status_names`, `scripts_abi_zero_flags_…`, `scripts_enable_validates_…`);
  - e2e 10, panic_abort 2, script_budgets 2;
  - scripts 16 (incl. the three W3secu-2 tests and `production_worlds_never_fetch_assets_from_private_addresses`).
- `cargo test -p vn-client-core` (default features): 95 passed, 0 failed.
- `cargo test -p vn-mock-client`: unit 1 passed (`the_private_dev_origins_flag_is_set_only_in_dev_and_loopback_modes`),
  run.rs 5 passed. The run.rs suite includes `a_client_resource_runs_in_the_mock_client_and_receives_the_server_event`,
  which now asserts the "allowed (dev/loopback mode)" line.
- `cargo clippy --all-targets -- -D warnings`: clean on all three:
  - vn-client-core `--features dev-server`;
  - vn-client-core default features;
  - vn-mock-client.
- `cargo fmt -p vn-client-core -p vn-mock-client -- --check`: clean.
- `sh abi/gen-headers.sh --check`: up to date (cbindgen 0.29.4).
- C/C++ ABI compile: see Log M3. All PASS:
  - gcc-14 and clang as C11, for layout.c and a header-only TU;
  - g++-14 and clang++ as C++2b, for layout.cpp.
- Downstream: `cargo check -p vn-bot --all-targets`: clean.
- Disk: 28 GB free on C:.

**Not verified:**
- **vn-it M2 demo/examples.** `cargo check -p vn-it` stopped in vn-server, which another wave-5 stream is editing:
  `hex32` was not found at `server/vn-server/src/receipts.rs:58` at the time. These tests drive
  `vn-mock-client --server … --token-key-file … --assets-ca`, a mode that sets the flag, so they should keep their
  private loopback origin.
- **CMake/ctest build of `client/`.** I invoked the compilers directly with `vn_target_defaults`' flags instead.
- **`cargo doc` with `-D warnings`.** It is not a gate and fails on pre-existing `[INVENTED]`/`[ASSUMED]` tag-style
  links. None of the errors point at the doc links I added.
- **Fuzz.** fz21 uses only `private_origin_allowed` / `is_local_network`, whose signatures and behaviour did not
  change. I did not rebuild it.

## Deviations

- **A flag bit, not a new field.** The task asked for "versioned struct size, zero-default = deny". I used bit 0 of
  the existing, reserved `flags` field and bumped the minor to 1.3.
  - Zero-default = deny holds: every 1.2 host passes `flags = 0`.
  - The struct size does not change (80 B), so no host has to resize or recompile.
  - An old 1.2 core refuses the new bit with `VN_E_INVALID_ARGUMENT`, so a 1.3 dev host on an old core fails closed
    and visibly. A new trailing field would have been silently ignored by an old core.
  - ADR-0005 §2 rules hold: additive minor; the input-struct size check is unchanged.
- **Behaviour change for 1.2 hosts (intended).** Pinned `tls_roots_pem` no longer imply private origins. A dev host
  must set the flag. The in-repo hosts are updated: vn-mock-client and the tests.
  - The vn-it M2 demo and examples drive `vn-mock-client --server … --assets-ca`, a mode that gets the flag. They
    are not run by me (see Verified).
- **The flag works with the web PKI roots too** (the host's explicit choice). This covers a LAN dev origin with a
  DNS name and a real certificate. Players' hosts never set it.
- **Pre-existing clang++ failure fixed in passing.** `abi/tests/layout.cpp` failed under clang++ -Werror
  (`-Wunneeded-internal-declaration` on `may_throw`, line 49).
  - Verified on HEAD's copy: same error.
  - Fixed with `[[maybe_unused]]`.
  - g++-14 was already clean.

## Assumptions / Unknowns

- No game facts involved. No [ASSUMED]/[UNKNOWN] items; nothing added to `instruction/04-open-questions.md`.
- [INVENTED] none new: the flag value 0x1 is an ABI choice, not a game fact.

## NEEDS

NEEDS: chief-architect — Record the client core C ABI 1.3 and ratify the flag-bit deviation, then write down the client
asset address rule:
- The ABI change: `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS` is bit 0 of the existing
  `vn_core_scripts_config.flags`. Record it in ADR-0001 rev 4 §3 / contracts §4.2 (client ABI history).
- The deviation: the task asked for a versioned struct-size field; I used the existing reserved flag field instead.
- The rule, for contracts (assets / §5.12): a client dials a private, loopback or link-local assets origin only for a
  world whose Welcome says dev **and** with the host's explicit dev flag. Pinned roots, the server's claim and a local
  game server never imply it.

NEEDS: security-engineer — T3 review (author ≠ reviewer) of the W3secu-2 closure. Two choices need a look:
- Over HTTPS, a LAN or loopback game server alone does not unlock private origins. This is stricter than the
  W3secu-2 fix text; the reason is hostile LAN or overlay-VPN peers.
- The host flag also applies with the web PKI roots.

NEEDS: qa-engineer — At the gate, run vn-it `m2_demo` / `m2_examples` against ABI 1.3. They use
`vn-mock-client --server … --token-key-file … --assets-ca`, which now sets the dev flag. I could not run them because
vn-server was mid-edit by another stream.

## User-facing notes for README

- Client core C ABI 1.3: `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS` in `vn_core_scripts_config.flags`.
- Players' clients never download assets from loopback, private or LAN addresses, whatever the server announces and
  whatever assets CA is pinned.
- Development hosts opt in with that flag. `vn-mock-client` does so in its `--dev-server` and `--server` (dev token)
  modes and never with `--token-file`.

## Log

- M1: Code done (not yet compiled):
  - `HttpsFetch::new` is always `Never`; new `ScriptsConfig::allow_private_dev_origins` and
    `ClientScripts::private_origins_allowed()`; the game server IP is captured from `ClientCore::server_addr()`.
  - ffi.rs: ABI 1.3 flag bit; `AssetsDouble::connections()`.
  - cbindgen 0.29.4 installed to `~/.cache/vinetwork/tools/bin`.
- M2: Test rig, regression tests, C ABI tests and mock client done.
  - `cargo test -p vn-client-core --features dev-server`: 95 passed, 0 failed (lib 56, c_abi 9, e2e 10, panic_abort 2,
    script_budgets 2, scripts 16).
  - `cargo test -p vn-mock-client`: unit 1 + run.rs 5 passed.
  - clippy `-D warnings` clean on both crates. fmt clean.
- M3: Header regenerated with `sh abi/gen-headers.sh` (cbindgen 0.29.4); `--check` reports it up to date.
  - Compiled and ran, all with `-Wall -Wextra -Wpedantic -Wshadow -Werror` (plus `-fno-exceptions -fno-rtti` for
    C++): all PASS.
    - gcc-14 14.2.0 `-std=c11`: abi/tests/layout.c and a header-only TU;
    - clang 18.1.3 `-std=c11`: the same two;
    - g++-14 and clang++ `-std=c++2b`: abi/tests/layout.cpp.
  - Pre-existing: HEAD's layout.cpp fails under clang++ (`may_throw`, `-Wunneeded-internal-declaration`). Fixed with
    `[[maybe_unused]]`.
- M4: Pre-fix mutant: the 4 regression tests FAIL, the local-dev test passes (table above).
