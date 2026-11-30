# Wave 4b — resume brief (orchestrator, 2026-12-01)

Wave 4 (workflow wf_e37af98d-a29) ran 2026-11-30 14:56–23:31 and died without any report: the WSL `Ubuntu` distro
crashed (ext4 now `emergency_ro`), the QA and review phases never ran. Its partial, **unverified** work is in the
working tree (and snapshotted at `refs/wip/wave4`). Wave 4b resumes each workstream from that on-disk state.

## Every agent in wave 4b

1. **Read first:** `AGENTS.md`, `instruction/decisions.md` (D1–D12), `instruction/handoff/wave3.md` (open findings
   W3code-N / W3secu-N and the still-partial T4code/T4secu ids, each agent's remaining work), and what your task
   needs from `instruction/spec/contracts.md`, `instruction/spec/threat-model.md` and `instruction/adr/`.
2. **Start from the WIP, don't restart.** Run `git diff HEAD -- <your owned paths>` and `git status` to see what the
   previous attempt of your task wrote. Keep what is right, fix what is wrong, finish what is missing. Untracked
   files in your owned paths are yours.
3. **Running report (crash-safe):** keep `instruction/handoff/wave4/<your-label>.md` current. Write it within your first
   ~15 minutes (state found, plan) and update it after every milestone. At the end it holds your final report:
   - per finding id: fixed (with the regression test name) or not fixed and why;
   - implemented vs remaining;
   - the commands you ran with their REAL results (pass/fail counts);
   - deviations; NEEDS lines; user-facing notes for README.

## Build environment (changed — read carefully)

- The host is **Windows**; your Bash tool is Git Bash. The repo is `F:\vinetwork` (use Windows paths such as
  `F:\vinetwork\core\vn-net\src\udp.rs` with the Read/Edit/Write tools). Keep LF line endings.
- **All cargo / test / fuzz / g++ / java commands run in the dedicated Linux distro `vn-build`** (Ubuntu 24.04,
  user `vn`; repo at `/mnt/f/vinetwork`). Pattern from Git Bash:

  ```sh
  MSYS_NO_PATHCONV=1 wsl -d vn-build -- bash -lc 'cd /mnt/f/vinetwork && \
    export CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/<your-label> CARGO_BUILD_JOBS=4 \
           CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only && \
    cargo test -p <crate> 2>&1 | tail -40'
  ```
- **Never** touch the WSL distro named `Ubuntu` (broken, and it runs the human's other projects), never run
  `wsl --shutdown` / `--terminate` / `--unregister`.
- Installed in vn-build: rustc 1.100.1 (pinned) + nightly, clippy, rustfmt, cargo-nextest 0.9.152, cargo-deny
  0.22.2, cargo-fuzz 0.13.2, g++-14 / gcc-14 / clang / cmake, node 22, python3, shellcheck, OpenJDK 21,
  `~/tools/tla2tools.jar`. No sudo needed; if you need something else, install it in user space.
- **Disk:** C: (which holds vn-build) has ~60 GB free for SEVEN agents. Use only your own target dir, keep the env
  vars above (they cut target size), and do not build release unless your task needs it. If
  `df -h /mnt/c` shows < 8 GB free, run `cargo clean` in your own target dir and say so in your report.
  Never build under `/mnt/f` (F: is 98 % full).
- Tool-call timeout is 10 min: run long test suites with `run_in_background` and wait for the notification, or
  split them.
- **Host clock note:** on this machine CLOCK_REALTIME steps about +1.8 s every ~31 s relative to CLOCK_MONOTONIC
  inside WSL. Code must tolerate wall-clock steps and skew; never anchor long-lived logic to a one-time wall reading.

## Rules (unchanged from wave 4)

- Write only inside your OWNED PATHS (plus your report file). Root `Cargo.toml`: only add your crates as members or
  add/hoist `[workspace.dependencies]`; re-read it right before editing (other agents edit it too).
- Consume other crates through their public API; if something is missing, write a `NEEDS:` line.
- Keep the workspace compiling: small steps, `cargo check -p <your crates>` after each edit cycle.
- SPDX header `MIT OR Apache-2.0` on every source file. No panics on untrusted input. Dependency licences per D10
  (`deny.toml`).
- Fix each finding at its root and add a regression test that fails before the fix. Tests test what their names
  claim — no weakening, no `#[ignore]` to get green.
- Run `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` on your crates; report the
  real output.
- Do NOT `git commit`, push, stash, reset, checkout or switch branches. Do not edit `README.md`.
