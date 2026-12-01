// SPDX-License-Identifier: MIT OR Apache-2.0
//! M2 exit (contracts §6 M2 row): "primitives conformance (P4 split holder, stale copy, P9 hostile resource,
//! replayed/expired, substituted-argument, cross-audience and foreign-gateway receipts)" (contracts §5.3).
//!
//! State in wave 4b, re-checked against the code on 2026-12-01 (a blocked criterion is never reported as a pass):
//!
//! | Criterion | Crate level (run by `tests/ci/exit-suites.sh m2`) | End to end through `vn-server` |
//! |---|---|---|
//! | P4 split holder: a holder forced across two Spaces attempts the same fenced operation from both, exactly one succeeds | `vn-services` `tests/p4_fenced_leases.rs` (the lease authority, `vn_services::fence`), `vn-egress` `tests/fenced_owner_backend.rs` (the egress broker refuses the split holder and a stale epoch) | BLOCKED: `vn-server` hosts no lease authority (no journal over the cell manager's log, no bus types for lease calls) and its sim executors get no `vn:leases` host; `vn-kv` and `vn-egress` are not given a `FenceAdmission` backed by it |
//! | P4 stale copy: a stale entity copy never acts (`entity.arrived{recovered}` re-checks the entity lease before scripts run) | `vn-services` `tests/p4_recovered_copy.rs` (`Executor::arrive_recovered` with the authority's re-check; fails closed with `RecoveredArrival::Unavailable` while the authority does not serve every partition) | BLOCKED: `vn-server` does not call `arrive_recovered` on checkpoint restores nor set a lease re-check on its executors |
//! | P9 hostile resource at its limits keeps checkpoint and other-resource p99 in budget | `vn-kv` `tests/fairness.rs` (memory and redb engines) | BLOCKED: KV is not wired into `vn-server`'s sim executors |
//! | P6 receipts: replayed, expired, substituted-argument, cross-audience, foreign-gateway | `vn-receipt` `tests/p6_receipts.rs` (envelope, minting, signed key sets, the reference verifier), `vn-services` `tests/script_services.rs` (the service runtime's receipt gate) | BLOCKED: the gateway mints no receipts, auth signs no receipt key set, `vn-server`'s sim executors deliver client events with `receipt: None`, and there is no services child |
//!
//! The crate-level suites were written in wave 4 and first compiled and run on Linux in wave 4b (2026-12-01, all
//! passing; the report `instruction/handoff/wave4/H2-primitives-services.md` has the counts). They prove the
//! primitives in process (the authority, the receiving hosts, real Luau executors, the real egress broker); they do
//! not prove the wiring. The end-to-end tests below fail with `BLOCKED:` and the missing piece when run
//! (`--ignored`), so the exit suite lists them instead of silently omitting them. Each becomes a real binary-level
//! test once `vn-server` wires its piece.
#![allow(clippy::panic)]

fn blocked(criterion: &str, missing: &str) -> ! {
    panic!("BLOCKED: {criterion}: {missing}");
}

#[test]
#[ignore = "BLOCKED: the P4 lease authority is not wired into vn-server; run with --ignored to list it"]
fn p4_split_holder_exactly_one_fenced_operation_succeeds() {
    blocked(
        "P4 split holder, end to end",
        "vn-server hosting vn_services::fence::LeaseAuthority (journal over the cell manager's ConsensusLog, bus \
         types for LeaseMutate / LeaseAdmit / LeaseHolderCheck), the vn:leases host in its sim executors, and \
         FenceAdmission for vn-kv / vn-egress through vn_services::fence_host::admit_fenced. Crate level: vn-services \
         --test p4_fenced_leases, vn-egress --test fenced_owner_backend",
    );
}

#[test]
#[ignore = "BLOCKED: recovered arrivals are not re-checked in vn-server; run with --ignored to list it"]
fn p4_a_stale_entity_copy_never_acts() {
    blocked(
        "P4 stale copy, end to end",
        "vn-server calling Executor::set_lease_recheck and Executor::arrive_recovered for every entity restored \
         from a checkpoint (despawning on RecoveredArrival::Stale, keeping the copy recovering on \
         RecoveredArrival::Unavailable), backed by the lease authority above. Crate \
         level: vn-services --test p4_recovered_copy",
    );
}

#[test]
#[ignore = "BLOCKED: no receipts are minted or verified in vn-server; run with --ignored to list it"]
fn p6_replayed_expired_substituted_cross_audience_and_foreign_gateway_receipts_are_refused() {
    blocked(
        "P6 receipts, end to end",
        "receipt minting at the gateway for @vn attest events (vn_receipt::Minter in the edge), the auth-signed \
         receipt key set broadcast to verifiers, receipts in EntryContext for client events (scripts/sim.rs passes \
         None) and a services child running vn_services::script::ScriptServices. Crate level: vn-receipt --test \
         p6_receipts, vn-services --test script_services",
    );
}
