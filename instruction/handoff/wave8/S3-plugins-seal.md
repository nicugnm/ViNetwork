# S3-plugins-seal — wave 8 running report (server-engineer, T3)

Status: IN PROGRESS (started 2026-12-03). Target dir: `$HOME/.cache/vinetwork/target/server` (shared with C2-budgets).
Disk stop rule: `df -h /` in vn-build > 35 GB used.

Tasks (from `handoff/wave8/CA-rulings.md` NEEDS — server-engineer, non-authority half):
1. ADR-0013 "Remaining for implementers" 1-5: `ToWorker::Seal`/`FromWorker::Sealed`, seal filter (TSYNC, PROT_EXEC
   mmap/mprotect/pkey_mprotect, shmat(SHM_EXEC), memfd_create), 4-probe self-test (fail closed), `exec_memory`
   opt-out (own worker), plugins child without `resources/` (supervisor pushes `PluginGrants`), events
   `plugin.seal_failed`/`plugin.unsealed`.
2. `UnknownGateway` out of `is_forgery` (counted only).
3. `[resources.<r>]` limits → `[resources.limits.<r>]`; `[resources]` refuses unknown keys (ADR-0004 rev 4.4).
4. Refuse `plugin:<id>` connection hooks at config time until M3.
5. Cap the auth session-snapshot rewrite rate (~10 MB/s); delta journal = M3 item.

6. (coordinator, added) child bus-certificate renewal: vn-server never calls `vn_ca::Ca::renew`; renew at ~2/3 of
   the lifetime with jitter, rotate without dropping links, regression test with a shortened lifetime.
7. (S2 early notes) W8secu-1: executable mappings made before the seal must not survive it changeable;
   `plugin.unsealed` action `none`; `plugin.seal_failed` one record per plugin.

## Log

- 2026-12-03: read wave7 README, CA-rulings, ADR-0013, F2-followups; surveying code.
- Design: the seal lives in the worker (`vn-plugin-host/src/seal.rs`), not as a hook from vn-server: the worker runs
  in three hosts (vn-server child, vn-server dev `plugin-worker`, the crate's own `vn-plugin-worker`); vn-plugin-host
  cannot depend on vn-server. sandbox.rs keeps the base filter plus the one exception the seal needs
  (`seccomp(SET_MODE_FILTER, TSYNC)` for PluginWorker) and cross-checks the base list against the seal (test).
  No plugin ABI bump: the frames are host<->worker, always one build; an old worker refuses `Seal` (fail closed).
- Written: ipc.rs `ToWorker::Seal` (0x07), `FromWorker::Sealed{ok, failed: Option<SealCheck>}` (0x88, contradictory
  answers refused), `SealCheck` (7 checks: install, 4 ADR probes, read-implies-exec, exec-mappings); seal.rs (hand
  BPF: arch/x32 guard, PROT_EXEC on mmap/mprotect/pkey_mprotect, SHM_EXEC, memfd_create, personality except query;
  warm-up libgcc_s; TSYNC install; self-test; W8secu-1 maps scan after the filter); worker: Seal handling, `Load`
  after the seal refused `"sealed"`, images recorded; host: Seal after the last load, `plugin.seal_failed` one
  record per plugin, `plugin.unsealed` action `none` per spawn, `ExecMemoryShared` grouping refusal, "exec" label;
  `Manifest.exec_memory`; fixture `map-exec` + `VN_PROBE_RWX_AT_INIT`.
- vn-server written: `[[plugins.plugin]] exec_memory`, group mixing refused in `check()`; `GrantTable` (≤1 MiB JSON,
  sealed memfd), `PushedGrants`, `Grantor` (dev hub / pushed); supervisor pushes `PluginGrants` after `Start` of the
  `plugins` child and before relaying an accepted reload (too large: refused); child waits for the first table
  (30 s, fail closed); `resources_readers` no longer has Plugins; self-test bits `RESOURCES`, `SELF_MEM`;
  control.rs `PluginGrants`(37), `Renew`(38). Deviations: control.rs, dev.rs (one line: `Grantor::Hub`).
- Run 1 (load 2.6): vn-plugin 20 passed; vn-plugin-host lib 12 passed, plugin_host 22 passed (new: sealed worker
  EPERM + lives, failed self-test refuses, rwx-at-init refused, exec_memory unsealed + grouping refusal).
