// SPDX-License-Identifier: MIT OR Apache-2.0
//! M2 exit (contracts §6 M2 row): "primitives conformance (P4 split holder, stale copy, P9 hostile resource,
//! replayed/expired, substituted-argument, cross-audience and foreign-gateway receipts)" (contracts §5.3).
//!
//! State in wave 3, re-checked against the code on 2026-11-30 (a blocked criterion is never reported as a pass):
//!
//! | Criterion | State | Why |
//! |---|---|---|
//! | P4 split holder: a holder forced across two Spaces attempts the same fenced operation from both, exactly one succeeds | BLOCKED | the lease authority has no fenced leases (`server/vn-cell-manager/src/manager.rs`: "TODO(M2): fenced leases P4"); `vn-kv` and `vn-egress` admit fenced operations only through `FenceAdmission`, whose only production implementation is `NoLeaseAuthority` (refuses every fenced write); the sim executors in `vn-server` (`scripts/sim.rs`) provide no `vn:leases` host |
//! | P4 stale copy: a stale entity copy never acts (`entity.arrived{recovered}` re-checks the entity lease before scripts run) | BLOCKED | no lease re-check on recovered arrivals in `vn-runtime-core`'s executor, and no lease authority (above) |
//! | P9 hostile resource at its limits keeps checkpoint and other-resource p99 in budget | crate level only | `server/vn-kv/tests/fairness.rs` drives the real `KvService` (memory and redb engines); KV is not wired into `vn-server`'s sim executors, so there is no end-to-end run through a script child and the store child (KV also commits beside, not through, the store's partition groups: vn-kv crate docs). Run by `tests/ci/exit-suites.sh m2` |
//! | P6 receipts: replayed, expired, substituted-argument, cross-audience, foreign-gateway | BLOCKED | no receipt issuer or verifier exists: `vn-gateway` `gateway.rs` / `events.rs` ("TODO(M2): ... gateway receipts for `@vn attest` ... (P6)"), `vn-auth` `keys.rs` ("TODO(M2): P6 receipt key-set signing"), and `vn-server` `scripts/sim.rs` delivers every client event with `receipt: None` |
//!
//! The blocked tests below fail with `BLOCKED:` and the missing piece when run (`--ignored`), so the exit suite
//! lists them instead of silently omitting them. Each becomes a real test once its API exists.
#![allow(clippy::panic)]

fn blocked(criterion: &str, missing: &str) -> ! {
    panic!("BLOCKED: {criterion}: {missing}");
}

#[test]
#[ignore = "BLOCKED: no P4 fenced-lease authority yet; run with --ignored to list it"]
fn p4_split_holder_exactly_one_fenced_operation_succeeds() {
    blocked(
        "P4 split holder",
        "fenced leases in the cell manager (leases.acquire, active Space, linearizable admission) and a \
         FenceAdmission for vn-kv / egress / services backed by it",
    );
}

#[test]
#[ignore = "BLOCKED: no P4 lease re-check on recovered arrivals yet; run with --ignored to list it"]
fn p4_a_stale_entity_copy_never_acts() {
    blocked(
        "P4 stale copy",
        "the runtime's entity-lease re-check before scripts run on entity.arrived{recovered}, and the lease \
         authority it asks",
    );
}

#[test]
#[ignore = "BLOCKED: no P6 receipts yet; run with --ignored to list it"]
fn p6_replayed_expired_substituted_cross_audience_and_foreign_gateway_receipts_are_refused() {
    blocked(
        "P6 receipts",
        "gateway receipt issuance for @vn attest events, the auth-signed receipt key set, and the verifier \
         (plugin host, service runtime, SDK reference verifier)",
    );
}
