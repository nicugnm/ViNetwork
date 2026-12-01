# Wave 5 — integration brief (orchestrator, 2026-12-01)

Wave 4b is committed and pushed (`9fc6326` code, `6aaea1d` docs): the gate is green except the tracked AL003, 1,904
tests pass, vn-it M1 20/20 and M2 demo/examples 4/4. Wave 5 integrates what wave 4b built at crate level into the
live server, fixes the authority protocol per the TLA+ findings, and closes the routed follow-ups.

## Read first (binding)

- `instruction/handoff/wave4/README.md` — **build environment and rules are unchanged** (Windows host + Git Bash;
  cargo/tests/fuzz/g++/java in the `vn-build` WSL distro; never touch the `Ubuntu` distro; disk discipline; LF;
  SPDX; no panics on untrusted input; regression tests that fail before the fix; real command output; no git
  commit/push/stash/reset/checkout; no README.md edits).
- `instruction/handoff/wave4/integration-needs.md` — every routed item with its source report. Your task lists the
  items that are yours; mark each `DONE (wave 5, <label>)` or `NOT DONE: <why>` in your report, not in that file.
- The wave-4b reports of the streams you build on (`instruction/handoff/wave4/H*.md`).

## Running report (crash-safe)

Keep `instruction/handoff/wave5/<your-label>.md` current from your first ~15 minutes, update it after every milestone,
and end with the final report: per item done/not done (+ regression test names), implemented vs remaining, commands
with real results, deviations, NEEDS, README notes.

## Disk

C: has ~37 GB free for all wave-5 agents together. Use exactly the CARGO_TARGET_DIR label your task names (some
reuse a warm wave-4b cache), keep `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only`, no release builds
unless your task needs them, and `cargo clean` your dir if `df -h /mnt/c` drops below 8 GB.
