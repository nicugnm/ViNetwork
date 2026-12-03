# A3-authority — running report (server-engineer, wave 6, T3)

Status: IN PROGRESS (2026-12-01). Target dir `$HOME/.cache/vinetwork/target/H1a-clock` (warm), debug.
Fuzz target dir label `A3-fuzz` (cleaned after use).

## State found
- HEAD 69956f9 (wave 5 checkpoint), tree clean in owned paths. vn-build `/` 43 GB used (limit 65), C: 9.0 GB free.
- Gate red only on P2 (`m1_rtj_chaos_bus` `uds_chaos_ttl_crash` / `inproc_chaos_target_kill_at_half_c`:
  `repl.resolve_fail` / `A3.resolve` on honest Cells after a worker death; recovery correct).

## Plan (task order)
1. P2 root cause + fix + regression test, >= 10 passes in a row.
2. Rev 4.3 §9 (source_fenced removal with brief step 5, Drop forgets incoming, Passed only with Commit, Resolve
   index as cache, ReopenSweep, store skips dead proofs, cold start reads kept batches, drain with skips not
   Migrated; trace replays h1, k1, k4, §9 traces, sc1).
3. A2 leftovers (gateway on AuthorityView, H6-3/H6-4/H6-5, step 5 window/re-send, per-entity Commit in checkpoints,
   b1/b2 testkit replays, OFFERING count in TickStats/census).
4. fz07/fz27.
5. net.md N-A1/N-A4 rows.

## Progress log
- (start) documents read.
