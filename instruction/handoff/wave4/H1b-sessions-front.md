# H1b-sessions-front — running report (server-engineer, T3)

Status: IN PROGRESS (started 2026-12-01). This file is updated after every milestone.

## State found (WIP from the crashed wave-4 attempt, unverified)

- vn-server: new `src/lane.rs` (auth lanes: gateway -> auth `Ended`/`Live`, auth -> gateway `TokenKeys`,
  front <-> auth `Call`/`Reply`; SOCK_SEQPACKET in the child layout, bounded mpsc in one process) and
  `src/front_child.rs` (front as an edge-domain child). `plan.rs`: cascade no longer restarts the edge on
  auth/store/cm deaths; `front` kind added. `roles/auth.rs`: table snapshot to `secrets/auth/sessions.snap`,
  end-reported / live-report reconciliation, JoinService effects published (Record -> SessionRecord, Evict -> bus
  Evict), front lane answers. `edge/mod.rs`: SessionClosed -> lane Ended, live reports, Evict -> gateway close,
  peers (auth, cm) followed by role.
- vn-gateway: `Gateway::evict`, `bound_sessions`, `CloseReason::{Evicted,Resumed}`, mirror `heard_from` (W3code-4
  hypothesis: idle entities pruned). Regression test
  `an_idle_entity_of_a_live_cell_stays_mirrored_and_its_owner_records_are_accepted` reported FAILING on Windows.
- vn-auth: small changes in config/join/keys/token. tests/vn-it: m1_process, m2_demo, m2_examples, m2_toolchains
  edited.
- Nothing verified on Linux.

## Plan

1. Get the owned crates compiling and their tests green on vn-build; triage the WIP.
2. W3code-4 root cause (gateway test first, then the M2 demo flow).
3. Session end / W3secu-1 lifecycle; W3code-3 cascade + auth table persistence; front child; J3/J4 hooks.
4. W3code-5, W3code-6, minors, backup/restore over mgmt.
5. vn-it m1/m2 suites against the real binary; clippy, fmt.

## Findings

(pending)

## Commands run

(pending)

## NEEDS

(pending)
