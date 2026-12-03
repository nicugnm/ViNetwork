# Wave 7 — fix wave brief (orchestrator, 2026-12-02)

Fixes the wave-6 review findings and finishes the authority amendments. Plan and groups:
`instruction/handoff/wave6/fix-plan.md`; the reviews: `wave6/R1-code-review.md`, `wave6/R2-security-review.md`.
Last verified checkpoint: `69956f9` (gate green except QA5's P2). S1's API 0.2.0 bump is in the working tree,
uncommitted, with clippy/fmt/vn-it verification pending.

## Environment (CHANGED — read carefully)

- Windows host, Git Bash; repo `F:\vinetwork` (Read/Edit/Write with Windows paths; keep LF).
- All cargo/test/fuzz/g++/java/TLC commands run in the WSL distro **`vn-build`**, whose disk is now on **D:**
  (`D:\vncache\wsl\vn-build`). Pattern:
  `MSYS_NO_PATHCONV=1 timeout 540 wsl -d vn-build -- bash -lc 'cd /mnt/f/vinetwork && export CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/<shared-dir> CARGO_BUILD_JOBS=8 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only && …'`
  Use `run_in_background` for anything longer than ~9 min. Batch work into few `wsl` calls (each VM start writes a
  trace file to C:).
- **Shared target dirs** (cargo locks them; another agent may hold the lock for a while — that is expected):
  `core` (authority + lease groups) and `server` (everything else). Your task names yours. Do NOT create others.
- **Disk:** D: has ~40 GB free for everything. Check `df -h /` inside vn-build before builds; stop and report if
  it shows more than 30 GB used. No release builds and no fuzz builds unless your task says so. Never copy the
  rootfs, home or target dirs (that filled the disk on 2026-12-02 01:16); for snapshots use
  `git -C /mnt/f/vinetwork archive <sha> | tar -x -C ~/<label>-src` and delete it when done.
- Never touch the WSL distro named `Ubuntu`; never `wsl --shutdown`/`--terminate`/`--unregister`.
- **Host CPU:** a test killed by a signal (SIGSEGV/SIGILL/SIGBUS/SIGABRT) may be a hardware fault on this host
  (`wave5/Q1-simcrash.md`) — re-run before treating it as a code bug; assertion failures are real. Record
  `cat /proc/loadavg` next to every vn-it result.
- Tools in vn-build: rustc 1.100.1 + nightly, clippy, rustfmt, nextest, cargo-deny, cargo-fuzz, g++-14, clang,
  cmake, node 22, python3, shellcheck, OpenJDK 21, `~/tools/tla2tools.jar`, deploy validators in `~/.local/bin`.

## Rules (unchanged)

Write only inside your OWNED PATHS. Root `Cargo.toml`: only add members / workspace deps, re-read before editing.
SPDX header on every source file; no panics on untrusted input; licences per `deny.toml`. Fix each finding at its
root with a regression test that fails before the fix (prove it by reverting the fix once); never weaken a test.
Run `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` on your crates and report REAL output.
No git commit/push/stash/reset/checkout. No README.md edits.

## Running report (crash-safe)

Keep `instruction/handoff/wave7/<label>.md` current from your first ~15 minutes; end with the final report: per finding
id fixed (+ regression test) / not fixed and why, commands with real results, deviations, NEEDS, README notes.
