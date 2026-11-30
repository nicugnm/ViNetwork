# H2-primitives-services — running report (wave 4b, scripting-engineer, T3)

Status: IN PROGRESS (started 2026-12-01). This file is updated after every milestone; the final report replaces it.

## State found (from the wave-4 WIP)

- New crates present: `core/vn-seclog` (writer, catalogue, chain, bridge, prune, clock), `runtime/vn-receipt`
  (envelope, keyset, mint, verify, tests/p6_receipts.rs). New vn-services modules `fence.rs` (P4 authority),
  `fence_host.rs` (host traits + `vn:leases` host), `script.rs` (service-scope scripts) with tests
  `p4_fenced_leases.rs`, `p4_recovered_copy.rs`, `script_services.rs`; `server/vn-egress/tests/economy_safely.rs`;
  `runtime/vn-runtime-core/src/receipt.rs`; edits to runtime-core executor/embed/host/wire, vn-kv and vn-egress
  (actor Space in the bound caller).
- First Linux `cargo check --all-targets` of vn-seclog, vn-receipt, vn-runtime-core, vn-services, vn-kv, vn-egress:
  compiles, no warnings (34 s).

## Plan

1. Review each WIP file that was mid-edit (fence.rs, script.rs, embed.rs, vn-receipt, vn-seclog) for correctness
   against contracts P4/P6, §5.4 and threat model §9; fix defects at the root with regression tests.
2. Run test, clippy -D warnings, fmt on the owned crates; vn-runtime-luau and vn-tsc suites (runtime touched).
3. Conformance: P4 split holder, P4 stale copy, P6 replayed/expired, P9 hostile resource, economy-safely.
4. Keep tests/vn-it m2_primitives honest (end to end BLOCKED on vn-server wiring), exit-suites m2 lines.
5. Final report: findings, commands with real results, NEEDS lines (gateway minting API, cm journal/partition
   wiring, vn-server embedding), off-catalogue security event types.
