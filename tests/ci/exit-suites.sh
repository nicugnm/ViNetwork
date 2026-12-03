#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# M1 and M2 exit suites (contracts §6), in the order they must run. Each step can run alone:
#
#   sh tests/ci/exit-suites.sh perf     timing-sensitive perf gates: RELEASE build, one test at a time, nothing else
#                                       running on the host (tick p99 < 15 ms in-process and over UDS, honest clients
#                                       on S11 links, reload < 1 s in the runtime and through a release vn-server's
#                                       `vn admin reload`, the 200-bot binary run on a release vn-server)
#   sh tests/ci/exit-suites.sh m1       the vn-it suite (debug; perf gates are listed as ignored there) and the
#                                       process tests against the vn-server binary: worker kill, two consecutive
#                                       worker kills with checkpoints accepted after recovery (durability), cm, store
#                                       and auth kills (tree and entities, and sessions kept through the kill),
#                                       session end of disconnected clients (both layouts), ring attribution,
#                                       supervisor kill, restarts and whole-world power cuts
#   sh tests/ci/exit-suites.sh m2       runtime (A6, reload semantics), I5 escape and no-Landlock tests, the example
#                                       gamemode (runtime and vn-server; honest clients never flagged; reload runs the
#                                       new code), the scripted demo in both layouts, the crate-level P4 / P6 / P9
#                                       conformance (vn-services, vn-receipt, vn-egress, vn-kv) and the resume-proof
#                                       negative tests (vn-front over real HTTPS in front of vn-auth)
#   sh tests/ci/exit-suites.sh fuzz     fuzz smoke (cargo-fuzz, nightly): hostile client, hostile world and every
#                                       target, each replaying the committed reproducers first; then a build and
#                                       replay-only pass over every target run-smoke.sh lists
#   sh tests/ci/exit-suites.sh tsdiff   the vn-tsc differential suite (Node 22)
#   sh tests/ci/exit-suites.sh plugins  `vn new plugin-rust|plugin-cpp` projects build and pass their own tests
#                                       outside the repository (cargo build + test offline; CMake, g++-14, ctest)
#   sh tests/ci/exit-suites.sh known    the known-failure tests (expected to fail until their NEEDS land)
#   sh tests/ci/exit-suites.sh simstress
#                                       nightly: the deterministic cluster simulator tests (vn-cell-worker sim_basic
#                                       and sim_chaos) run VN_SIM_STRESS_RUNS times each (default 30), every run
#                                       sorted into pass / assertion / killed by a signal (tests/ci/sim-stress.sh;
#                                       a signal on these safe-Rust binaries is a suspected host fault, Q1-simcrash)
#   sh tests/ci/exit-suites.sh all      perf, m1, m2, fuzz, tsdiff, plugins, simstress (not known)
#
# Automated: .github/workflows/nightly.yml runs `m1 m2 plugins` every night (02:17 UTC) and on demand on a GitHub
# ubuntu-24.04 runner, with VN_REQUIRE_TSC=1 (W6code-14). perf, fuzz, tsdiff and simstress are not in it: perf needs a
# quiet dedicated host, fuzz the nightly toolchain; run them by hand before an exit.
#
# Why perf is separate: the tick gate and the honest-movement checks are release-build numbers. Under parallel
# debug load the harness's own loop stalls and the tests fail for reasons a deployment does not have (T4code-17),
# so debug builds list them as `ignored` (cfg_attr(debug_assertions, ignore), never as passed) and only this serial
# release step gates them.
#
# Honours CARGO_TARGET_DIR (binaries are looked up there) and CARGO_BUILD_JOBS; never writes into the checkout
# (fuzz artifacts and corpora, vn-tsc stages and server logs go under $HOME/.cache/vinetwork or CARGO_TARGET_DIR).
# Knobs: VN_IT_FUZZ_SECS (fuzz seconds per target, default 60), VN_TSC_HOME (vn-tsc stage for the TypeScript
# example and the differential suite, default $HOME/.cache/vinetwork/vn-tsc-it), VN_SIM_STRESS_RUNS (simstress runs
# per binary, default 30). Exit status: 0 only if every step of the selection passed.

set -u
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
cd "$root" || exit 2

target=${CARGO_TARGET_DIR:-$root/target}
export VN_TSC_HOME="${VN_TSC_HOME:-$HOME/.cache/vinetwork/vn-tsc-it}"
failed=""
passed=""

run() {
    name=$1
    shift
    printf '\n==> %s: %s\n' "$name" "$*"
    if "$@"; then
        passed="$passed $name"
    else
        failed="$failed $name"
        echo "<== FAILED: $name" >&2
    fi
}

perf() {
    run perf-build cargo build --release -p vn-server -p vn-bot
    # The reload gate builds the examples with `vn` and runs the client side in vn-mock-client (debug is fine: only
    # the server's `took_ms` is gated).
    run perf-build-tools cargo build -p vn-cli -p vn-mock-client -p vn-adapter-mock
    run perf-vn-tsc tsc_build
    # --no-fail-fast here and in every step with several test binaries: a failing binary must not hide the others.
    run perf-vn-it cargo test --release --no-fail-fast -p vn-it --test m1_tick_p99 --test m1_edge_chaos \
        --test m2_runtime -- --test-threads 1 --nocapture
    run perf-binary-200 env VN_SERVER_BIN="$target/release/vn-server" VN_BOT_BIN="$target/release/vn-bot" \
        cargo test --release -p vn-it --test m1_process -- --ignored --exact binary_dev_200_bots_tick_p99 --nocapture
    run perf-binary-reload env VN_SERVER_BIN="$target/release/vn-server" VN_BIN="$target/debug/vn" \
        VN_MOCK_CLIENT_BIN="$target/debug/vn-mock-client" \
        cargo test --release -p vn-it --test m2_examples -- --ignored --exact \
        binary_examples_run_on_both_sides_in_vn_server_and_reload_under_one_second --nocapture
}

m1() {
    # m1_loss_oracle (W6code-15): the bounded loss oracle fails an entity stuck in a handoff and passes an honest
    # crash recovery (deterministic simulator, no binary).
    run m1-vn-it cargo test --no-fail-fast -p vn-it --test m1_edge_chaos --test m1_gap_routing --test m1_quarantine \
        --test m1_rtj_chaos_bus --test m1_rtj_chaos_sim --test m1_serialize_always --test m1_store_latency \
        --test m1_tick_p99 --test m1_loss_oracle
    run m1-build cargo build -p vn-server -p vn-bot
    run m1-process cargo test -p vn-it --test m1_process -- --ignored --skip known_failure --skip binary_dev_200 \
        --test-threads 2 --nocapture
}

tsc_build() {
    node tools/vn-tsc/scripts/build.mjs --quiet
}

m2() {
    run m2-build cargo build -p vn-server -p vn-cli -p vn-mock-client -p vn-adapter-mock
    run m2-vn-tsc tsc_build
    run m2-runtime cargo test -p vn-it --test m2_runtime -- --nocapture
    run m2-vn-it cargo test --no-fail-fast -p vn-it --test m2_i5_escape --test m2_examples -- --ignored \
        --test-threads 1 --nocapture
    # The scripted demo (the integrator's test): both examples, vn-bot and vn-mock-client, one-process and child layout.
    run m2-demo cargo test -p vn-it --test m2_demo -- --ignored --test-threads 1 --nocapture
    run m2-p9-kv cargo test -p vn-kv --test fairness -- --include-ignored --nocapture
    # P4 fenced leases (split holder under chaos, stale copy, recovered arrivals) and P6 receipts (replayed, expired,
    # substituted-argument, cross-audience, foreign-gateway, key-set rotation) at crate level: the lease authority and
    # service runtime (vn-services), the receipt envelope and reference verifier (vn-receipt), and the economy-safely
    # flow through the real egress broker (vn-egress). End to end through vn-server: m2_primitives, BLOCKED below.
    run m2-p4-leases cargo test --no-fail-fast -p vn-services --test p4_fenced_leases --test p4_recovered_copy \
        --test script_services --test host
    # Service turns in both languages: async (TypeScript) handlers answer when their promise settles, and a turn cut
    # off at its deadline never continues (contracts §5.2); the committed vn-tsc fixtures must be current.
    run m2-service-turns cargo test --no-fail-fast -p vn-runtime-luau --test ts_runtime --test embedding
    run m2-ts-fixtures node runtime/vn-runtime-luau/tests/ts/build.mjs --check
    run m2-p6-receipts cargo test -p vn-receipt --test p6_receipts
    run m2-p4-p6-egress cargo test -p vn-egress --test fenced_owner_backend
    # Resume-proof negative test (contracts §6 M2, T5, TMR-6): replays and substitutions a compromised front could
    # try all fail, over real HTTPS (vn-front) in front of the real vn-auth. Crate level: vn-server does not serve
    # front yet.
    run m2-resume-proof cargo test -p vn-front --test https_flow
    run m2-resume-proof-auth cargo test -p vn-auth --test resume
    # P4 and P6 end to end through vn-server (wave 5): gating, in both layouts. They need the vn, vn-server,
    # vn-mock-client and vn-adapter-mock binaries.
    run m2-primitives-build cargo build -p vn-cli -p vn-server -p vn-mock-client -p vn-adapter-mock
    # The look-alike attack (R0-1, W6secu-3): a hostile resource's look-alike event never spends at another
    # resource's receipt= method (both layouts; the filter matches both tests).
    run m2-primitives cargo test -p vn-it --test m2_primitives -- --ignored --test-threads 1 \
        p6_replayed_expired_substituted_and_cross_audience_receipts_are_refused_in_one_process \
        p6_replayed_expired_substituted_and_cross_audience_receipts_are_refused_in_the_child_layout \
        p6_a_look_alike_event_of_another_resource_cannot_spend_at_its_receipt_method_in_ \
        p4_fenced_calls_are_admitted_only_for_the_live_epoch_in_one_process \
        p4_fenced_calls_are_admitted_only_for_the_live_epoch_in_the_child_layout
    # Listed, not gating: the criteria still BLOCKED end to end (two Spaces, stale copy, foreign gateway, P9) fail with
    # BLOCKED and the missing piece.
    cargo test -p vn-it --test m2_primitives -- --ignored --test-threads 1 \
        p4_split_holder_across_two_spaces p4_a_stale_entity_copy_never_acts p6_a_foreign_gateway_receipt_is_refused \
        p9_a_hostile_resource || echo "m2 primitives end to end: BLOCKED criteria listed above"
}

fuzz() {
    if [ ! -d "${VN_FUZZ_CORPUS:-$HOME/.cache/vinetwork/fuzz-corpus-it}" ] && [ -d "$HOME/.cache/vinetwork/fuzz-corpus" ]; then
        cp -r "$HOME/.cache/vinetwork/fuzz-corpus" "${VN_FUZZ_CORPUS:-$HOME/.cache/vinetwork/fuzz-corpus-it}"
    fi
    run fuzz cargo test -p vn-it --test m2_toolchains -- --ignored --test-threads 1 --nocapture fuzz_smoke
    # Build every target fuzz/run-smoke.sh lists (fz24_backup_archive included) and replay every committed
    # reproducer, KNOWN_OPEN ones expected to crash (W3secu-7). No fuzzing, so nothing lands in fuzz/artifacts.
    run fuzz-replay fuzz_replay
}

# `cargo fuzz build` rewrites a stale fuzz/Cargo.lock: keep the checkout's bytes and report the staleness.
fuzz_replay() {
    lock_copy=$(mktemp)
    cp "$root/fuzz/Cargo.lock" "$lock_copy"
    bash "$root/fuzz/run-smoke.sh" 0
    status=$?
    if ! cmp -s "$lock_copy" "$root/fuzz/Cargo.lock"; then
        echo "fuzz/Cargo.lock is stale (restored): refresh it with a fuzz build" >&2
        cp "$lock_copy" "$root/fuzz/Cargo.lock"
    fi
    rm -f "$lock_copy"
    return "$status"
}

tsdiff() {
    run tsdiff cargo test -p vn-it --test m2_toolchains -- --ignored --nocapture ts_differential
}

plugins() {
    run plugins-vn-new cargo test -p vn-cli --test roundtrip -- --ignored --exact \
        plugin_projects_from_vn_new_build_and_test_outside_the_repository --nocapture
    # The plugin-rust template through the live server (Linux): a Luau script calls it; a killed worker restarts.
    run plugins-build cargo build -p vn-cli -p vn-server -p vn-mock-client -p vn-adapter-mock -p acme-garage-plugin
    run plugins-live cargo test -p vn-it --test m3_plugins -- --ignored --test-threads 1
}

known() {
    run known cargo test -p vn-it --test m1_process -- --ignored --nocapture known_failure
    # QA7 (wave 7): a planned migration of recovered Cells raises repl.resolve_fail on honest receivers (both transports).
    run known-rebalance cargo test -p vn-it --test m1_rebalance_after_recovery -- --ignored --test-threads 1 \
        --nocapture known_failure
}

simstress() { run sim-stress sh "$here/sim-stress.sh" "${VN_SIM_STRESS_RUNS:-30}"; }

[ $# -eq 0 ] && set -- all
for step in "$@"; do
    case $step in
        perf) perf ;;
        m1) m1 ;;
        m2) m2 ;;
        fuzz) fuzz ;;
        tsdiff) tsdiff ;;
        plugins) plugins ;;
        known) known ;;
        simstress) simstress ;;
        all) perf; m1; m2; fuzz; tsdiff; plugins; simstress ;;
        -h | --help) sed -n '3,48p' "$0"; exit 0 ;;
        *) echo "exit-suites: unknown step: $step" >&2; exit 2 ;;
    esac
done
printf '\nexit suites: passed:%s\n' "${passed:- none}"
if [ -n "$failed" ]; then
    printf 'exit suites: FAILED:%s\n' "$failed" >&2
    exit 1
fi
