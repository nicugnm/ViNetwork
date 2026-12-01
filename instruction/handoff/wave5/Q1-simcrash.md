# Q1-simcrash — running report (qa-engineer, wave 5, T3)

Status: FINAL (2026-12-01 16:35). The crash is a fault of the build host's CPU, not of our code. The final report
is at the end of this file.

## Task
Reproduce the vn-cell-worker `sim_basic` / `sim_chaos` SIGSEGV/SIGILL (H1a wave 4b, A1 wave 5) on the committed
checkpoint `6aaea1d` and on a snapshot of the current working tree, both built on ext4 inside vn-build
(`~/q1/src`, `~/q1/wt`), >= 60 runs each incl. `--test-threads=1`; find the root cause or rule causes out.

## State found
- A1: 37/60 SIGSEGV on a pre-Part-2 working-tree build; fault in `Vec<CellId>::dedup` with a null data pointer;
  `RUST_MIN_STACK=64MiB` no effect; ASan on the later tree found nothing, the later tree did not crash (4 runs).
- Host CPU: Intel Core i9-14900K (Raptor Lake Refresh), WSL2 kernel 6.18.33.2. Hypothesis list (to test, not
  assumed): unsafe in the workspace or a dependency, miscompile, or a hardware/firmware fault (Raptor Lake
  instability is a known class for this CPU family).

## Plan
1. Snapshot 6aaea1d (git archive) and the working tree (tar excluding target/) into vn-build ext4.
2. Build both with `--features testkit`, run the two test binaries >= 60x each, record exit signals.
3. Audit unsafe/FFI in the dependency graph of the two test binaries.
4. If reproducible: core dumps + gdb, sanitizers, a pure-Rust control stress loop.

## Progress log
- 15:02 snapshots: `~/q1/src` = `git archive 6aaea1d`, `~/q1/wt` = working tree (tar, no target/). The wt snapshot
  does NOT compile (vn-bus vs vn-repl mid-edit by another agent: `OfferHeader` has no field `attempt` etc.); will
  re-snapshot later. Note: cargo hashes path packages relative to the workspace root, so two trees in one target dir
  share artifact paths and mtimes decide freshness: binaries are copied to `~/q1/bin/{src,wt}` right after each build.
- 15:04 REPRODUCED on 6aaea1d immediately (first run: sim_chaos `--test-threads=1` SIGSEGV after 0.24 s).
- Core dumps: WSL's `core_pattern` pipes to `/wsl-capture-crash`; ELF cores land in
  `C:\Users\Nicu\AppData\Local\Temp\wsl-crashes` (last ~10 kept). gdb 15.1 extracted into `~/q1/gdbroot` (user space).
- First look at the cores (superseded by the classifier entry below): faults while freeing in
  `Cell::publish_ghosts` (cell.rs 1605/1611/1614) or `Sim::check_invariants` drops; one `free(): invalid pointer`.
- No `unsafe` in vn-cell-worker / vn-repl / vn-spatial / vn-types / vn-proto / vn-bus at 6aaea1d (grep).
- Host: i9-14900K, microcode 0x12F (Windows registry), no WHEA errors since Feb 2026, no unexpected reboots.
- valgrind 3.22 extracted into `~/q1/vgroot`; glibc debug info bind-mounted at /usr/lib/debug inside
  `unshare -rm` (no root). memcheck runs of all sim tests started.
- 15:19 second working-tree snapshot `~/q1/wt2` builds (binaries `~/q1/bin/wt/`, file list + md5 in `~/q1/wt2.md5`).
- Core classifier (`classify.py`, gdb python) over 9 cores of the 6aaea1d binaries:
  - 6/9: `rip` = a stack address, `[rsp-8] == rip`, and the return address into `RawVec<T>::drop` sits at
    `rsp+0x18` (T = CellId, SecurityEvent, SignedOffer): every one is the same `ret` of `RawVecInner::deallocate`
    executed with rsp 0x20 below its frame, i.e. `add $0x28,%rsp` acting like `add $0x08,%rsp`.
  - 1/9: `rip` = `publish_ghosts+1105`, which is the middle of the 8-byte `movb $0x0,0xcbe(%rsp)` at +1099;
    rax still holds the drop-glue pointer loaded at +1080 for the `call *%rax` at +1095.
  - 1/9: `rip = 0x2` popped by a `ret`; 1/9: glibc `free(): invalid pointer` abort (heap metadata already bad).
  None of these states is reachable by any memory write: the stack slots around each fault are exactly what a
  correct execution leaves there. They are instruction-execution faults.
- valgrind memcheck (6aaea1d binaries, every instruction of every library incl. ring / curve25519-dalek SIMD /
  sha2 / tokio / glibc checked): all five tests (sim_basic; sim_chaos kill_target, single_worker, power_cut, and the
  proptest with `VN_CHAOS_CASES=2`): `ERROR SUMMARY: 0 errors from 0 contexts`, all passed (246-721 s each).
- Control program (dependency-free safe std Rust, the publish_ghosts allocation shape, every epoch checksum compared
  with the first): 4 x 300 s at load ~45: 2,070 epochs, 0 mismatches, no crash (uninformative at that load).
- New `tests/ci/sim-stress.sh` (shellcheck clean; trial on the wt2 snapshot: 4 passed, exit 0).
- ASan (nightly 1.102.0, `-Zsanitizer=address`) build of 6aaea1d done; runs started.
- Crash rate vs host load (6aaea1d sim_chaos, same binary, same deterministic workload): runs 1-8 (15:05-15:07,
  host lightly loaded, 1-31 s per run): 7 SIGSEGV of 8. Runs 9-18 (15:08-15:20, another agent's TLA+ `java` took
  ~24 of 32 threads, load average 32-47, runs took 48-111 s): 0 of 10. All 11 kernel-logged crashes since VM boot
  are between 176 s and 347 s uptime (15:05:13-15:07:26). A software bug's rate does not fall to zero when the same
  instructions run slower; a CPU running out of voltage margin at single-core boost clocks does exactly that.
- 15:42 6aaea1d stress complete: sim_chaos 7 SIGSEGV / 30 (all 7 in runs 1-8, 15:05-15:07), sim_basic 2 SIGSEGV +
  1 SIGABRT / 30 (all three 15:05:30-15:05:57). ASan: sim_basic 2/2 passed, sim_chaos `--test-threads=1` passed
  (4 tests, 634.6 s), no AddressSanitizer report; second chaos run in progress. `git fsck --no-dangling`: clean.
- 15:51 ASan complete: 4 runs (sim_basic x2, sim_chaos `--test-threads=1` and `=2`), all passed, no report.
- `mixed1` (100 min, interleaves 6aaea1d and wt2 binaries plus the control program, logs load per run) running.
- 16:31 `mixed1` stopped after 134 runs (15:25-16:31, load average 35.8-53.1, mean 43.7; no light-load window
  came): 6aaea1d sim_chaos 15/15 and sim_basic 45/45 passed; wt2 sim_chaos 15/15 and sim_basic 45/45 passed;
  control program 14 x 30 s, 0 mismatches. `df -h /mnt/c`: 2.1 GB free (other agents' writes), so the target dir
  `Q1-simcrash` was cleaned (`Removed 2212 files, 989.6MiB total`) and deleted. `~/q1` (352 MB) is kept for the
  follow-up: binaries `~/q1/bin/{src,wt}`, cores `~/q1/cores`, logs, scripts, user-space gdb and valgrind.

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (Q1-simcrash, qa-engineer, wave 5)

## Result

- **Reproduced on the committed checkpoint `6aaea1d`**, built from `git archive` on ext4 in vn-build: 10 of 120 runs
  killed by a signal, all of them while the host was lightly loaded (15:05:13-15:07:26). From 15:08 another agent's
  TLA+ model checking kept the load average at 32-53, and from then on 0 of 82 runs of the same binary crashed.
- **Root cause: the host CPU executes instructions wrongly. Our code is not the cause.** The cores show register
  states that no memory write can produce:
  - In 6 of 9 cores, `RawVecInner::deallocate` ran its epilogue `add $0x28,%rsp; ret` as if it were
    `add $0x08,%rsp`. The `ret` then popped the saved `self` pointer, a stack address, as its return address.
  - In 1 core, execution resumed 8 bytes past a correct return address, in the middle of an instruction.
  - valgrind memcheck finds 0 errors in all five sim tests. It checks every instruction of every library,
    including the third-party SIMD/asm crypto and glibc. ASan finds nothing either.
  - None of our crates in these binaries uses `unsafe`, FFI, signal handlers or `static mut`.
  - The same deterministic, single-threaded workload stops crashing when the host is busy. That fits a CPU that
    runs out of voltage margin at single-core boost clocks.
  - The host is an i9-14900K. [ASSUMED] This is the family with Intel's published 13th/14th-gen Vmin-shift
    instability. Its microcode 0x12F stops further degradation but does not repair a degraded part. This was
    not confirmed by a hardware test here.
- **Working tree (snapshot 15:19, `~/q1/wt2`): 0 of 64 runs crashed, but every one of them ran under heavy
  load.** At that load the 6aaea1d binary does not crash either, so this result neither shows nor rules out the
  fault on the current tree. Under the same conditions the two builds behaved the same (0/60 vs 0/60,
  interleaved).
- **No code fix exists or is needed.** No patch for A1's or I1's crates. The tests must not be weakened. H1a's
  wave-4b SIGSEGV/SIGILL pair and A1's 37/60 are the same host fault.
- **Added `tests/ci/sim-stress.sh`.** It reruns sim_basic and sim_chaos N times (threads 1/2/4/default),
  prints the load average per run and sorts each run into pass / test failure / killed by a signal, with the
  triage steps in its header.

## Reproduction rates (every number is a real run)

| Build | Runs | Killed by a signal | Conditions |
|---|---|---|---|
| 6aaea1d debug, sim_chaos | 45 (9 at `--test-threads=1`) | 7 SIGSEGV | 7/8 at light load (runs 1-8, 15:05-15:07); 0/37 at load 32-53 |
| 6aaea1d debug, sim_basic | 75 (15 at `=1`) | 2 SIGSEGV + 1 SIGABRT (`free(): invalid pointer`) | 3/30 at light load (15:05-15:06); 0/45 at load 36-53 |
| working tree 15:19 debug, sim_chaos | 17 (4 at `=1`) | 0 | all at load 36-53: not informative |
| working tree 15:19 debug, sim_basic | 47 (10 at `=1`) | 0 | all at load 36-53: not informative |
| 6aaea1d ASan (nightly 1.102.0) | 4 (basic x2, chaos `=1`/`=2`) | 0, no ASan report | load ~44 |
| 6aaea1d valgrind memcheck | 5 (every test; proptest at 2 cases) | 0, `ERROR SUMMARY: 0 errors` | |
| control program (pure std, no deps) | 4 x 300 s + 14 x 30 s | 0 crashes, 0 checksum mismatches | load ~44: not informative |

## Ruled out (and how)

- `unsafe`, FFI, `static mut`, `set_len`, `MaybeUninit`, `transmute`, raw pointers, `Send`/`Sync` impls and
  signal handlers in vn-cell-worker, vn-repl, vn-spatial, vn-bus and vn-types: grep of both snapshots found
  none. No mlua/Luau in these binaries (`cargo tree`).
- Memory errors anywhere, including third-party `unsafe` (curve25519-dalek AVX2, sha2 SHA-NI, ring, tokio,
  proptest, glibc): valgrind memcheck 0 errors on all five tests; ASan 0 reports.
- Miscompilation: the faulting functions' machine code is correct (`RawVecInner::deallocate`:
  `sub $0x28,%rsp ... add $0x28,%rsp; ret`).
- Data race: the crash also happens with `--test-threads=1` (one sim thread).
- Stack overflow: frames are small, and A1's 64 MiB stack changed nothing.
- Time-dependent logic: the sim reads the clock only for `tick_ns` statistics.
- CET shadow stacks: the binary has no CET marking.
- rseq or signals moving rip/rsp: no handlers, and the kernel never changes rsp or lands mid-instruction.
- Disk/RAM corruption of the binary: the same file passes and fails in alternation; `git fsck` is clean.
- Not run: Miri (whole sim plus SIMD crypto is not feasible); TSan/MSan (the fault is single-threaded and
  memcheck covers uninitialised reads); rr (WSL2 exposes no PMU: there is no `cpu` entry in
  `/sys/bus/event_source/devices`). Not measured: the working tree and the control program at light load (no
  light-load window between 15:08 and 16:31). The host's CPU cannot be told apart from the hypervisor from inside
  the VM; the load dependence points at clock and voltage.

## Changed

- `tests/ci/sim-stress.sh` (new, POSIX sh, SPDX, shellcheck clean).
- `instruction/handoff/wave5/Q1-simcrash.md` (this report).

## Commands (real output)

- `stress.sh` 6aaea1d sim_chaos x30 → `src-chaos: runs 30 pass 23 fail 7 (signals 7)`; sim_basic x30 →
  `src-basic: runs 30 pass 27 fail 3 (signals 3)`.
- `vgrun.sh` (valgrind 3.22 memcheck in `unshare -rm` with libc6-dbg bind-mounted) → `ERROR SUMMARY: 0 errors
  from 0 contexts` on all five runs; test results ok (246.30 s, 255.67 s, 283.16 s, 436.90 s, 721.16 s).
- ASan → `test result: ok. 1 passed` (x2), `test result: ok. 4 passed ... finished in 634.59s` and `575.58s`.
- `gdb -batch -x classify.py` over 9 cores → 6x `[rsp-8]==rip` with `RawVec<T>::drop+15/17` at `rsp+0x18`,
  1x `MID-INSTRUCTION` at `publish_ghosts+1105`, 1x `rip=0x2`, 1x SIGABRT in `free()`.
- `sh tests/ci/sim-stress.sh 2` (wt2 snapshot) → `sim stress: 4 passed, 0 failed, 0 killed by a signal`, exit 0.

## Assumptions / Unknowns

- [ASSUMED] That the fault is the CPU's known Raptor Lake instability, not a hypervisor bug: the evidence shows an
  instruction-execution fault whose rate depends on host load; no hardware diagnostic has been run. No game facts
  involved; nothing added to `04-open-questions.md`.

## NEEDS

- NEEDS: human (via orchestrator) — the build host's CPU (i9-14900K, microcode 0x12F, Gigabyte Z790 BIOS F10)
  mis-executes instructions under light load. Decide the hardware action. In order of cost:
  (1) set the Windows power plan's "Maximum processor state" to 99 % (turbo off, reversible) and run
      `sh tests/ci/sim-stress.sh 30` in vn-build with nothing else running: 0 signals there and signals with
      turbo on confirms it;
  (2) BIOS "Intel Default Settings" / Intel Baseline profile, or lower the P-core ratio limit;
  (3) Intel Processor Diagnostic Tool, and an RMA if it persists.
  Until then, any test of safe Rust killed by a signal on this host is a suspected host fault: rerun it before
  routing it to an engineer. Rare silent corruption of build outputs is possible too, so build release
  artefacts on CI.
- NEEDS: tooling-engineer (owner of `tests/ci/exit-suites.sh`) — add the nightly step (exact lines in the final
  message of Q1-simcrash): a header line for `simstress`, a function
  `simstress() { run sim-stress sh "$here/sim-stress.sh" "${VN_SIM_STRESS_RUNS:-30}"; }`, a `simstress) simstress ;;`
  case, `; simstress` appended to `all)`, and the `-h` sed range widened to the new header length.
- NEEDS: orchestrator — C: has 2.1 GB free (`df -h /mnt/c` at 16:31), below the 8 GB rule. Other agents must
  `cargo clean` their target dirs. Q1-simcrash's dir is already removed.
- NEEDS: orchestrator — after the hardware action, or in any quiet-host window, run `sh tests/ci/sim-stress.sh 30`
  on the current tree with nothing else running. That is the acceptance test, and the light-load measurement of
  the working tree this task could not get.
