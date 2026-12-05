# S3-plugins-seal — wave 8 report (server-engineer, T3)

Status: **DONE** (started 2026-12-03, completed 2026-12-05).

Tasks (from `handoff/wave8/CA-rulings.md` NEEDS — server-engineer, non-authority half, plus S2 security follow-ups W8secu-2..5):
1. [x] ADR-0013 "Remaining for implementers" 1-5: `ToWorker::Seal`/`FromWorker::Sealed`, seal filter (TSYNC, PROT_EXEC
   mmap/mprotect/pkey_mprotect, shmat(SHM_EXEC), memfd_create), 4-probe self-test (fail closed), `exec_memory`
   opt-out (own worker), plugins child without `resources/` (supervisor pushes `PluginGrants`), events
   `plugin.seal_failed`/`plugin.unsealed` (Linux-verified in Run 1 below; compiles cleanly on macOS).
2. [x] `UnknownGateway` out of `is_forgery` (counted only): `runtime/vn-receipt/src/verify.rs` + test in
   `runtime/vn-receipt/tests/p6_receipts.rs` (`cargo test -p vn-receipt`: 27/27 passed).
3. [x] `[resources.<r>]` limits → `[resources.limits.<r>]`; `[resources]` refuses unknown keys (ADR-0004 rev 4.4):
   `server/vn-server/src/resources.rs` (`#[serde(deny_unknown_fields, default)]`, removed `#[serde(flatten)]`;
   `cargo test -p vn-server --lib resources::`: 5/5 passed).
4. [x] Refuse `plugin:<id>` connection hooks at config time until M3: `server/vn-server/src/hooks.rs`
   (`ConnectionSection::check` refuses `HookTarget::Plugin` even if approved; `cargo test -p vn-server --lib hooks::`: 6/6 passed).
5. [x] Cap the auth session-snapshot rewrite rate (~10 MB/s); derive `receives_keyset` from `<ReceiptKeySet as Routed>::RULE`:
   `server/vn-server/src/roles/auth.rs` (`SNAPSHOT_RATE_BYTES_PER_SEC`, `MAX_SNAPSHOT_COOLDOWN`, `snapshot_rewrite_rate_is_capped`;
   `cargo test -p vn-server --lib roles::auth::`: 12/12 passed; delta journal remains M3).
6. [x] Child bus-certificate renewal: `vn_ca::verify::cert_validity(der)`, `Msg::Renew` relay + `pending_renew` +
   non-fatal `Msg::Failed` in `server/vn-server/src/supervisor.rs` (15/15 passed), rotatable `Arc<RwLock<Arc<BusTls>>>`
   + background `spawn_renewal_task` at 2/3 lifetime ±10% jitter in `server/vn-server/src/child.rs` + real CA / UDS
   mTLS test `child_certificate_renews_and_rotates_tls_without_dropping_live_links` (passed).
7. [x] S2 security fixes:
   - W8secu-1: pre-seal RWX maps check + `plugin.unsealed` action `none` + `plugin.seal_failed` one record per plugin (Run 1).
   - W8secu-2: bounded priority `Mailbox` in `core/vn-seclog/src/writer.rs` (`Audit`/`Important` separate from `Floodable`,
     `detail.queue_full_types` in `log.dropped`; `cargo test -p vn-seclog`: 37/37 passed).
   - W8secu-3: weak/small-order Ed25519 key rejection in `server/vn-ca/src/{verify,service}.rs` (`ed25519-dalek`
     `VerifyingKey::is_weak()`; `cargo test -p vn-ca`: 52/52 passed).
   - W8secu-4: typed `RefusalKind { HashMismatch, Malformed }` in `server/vn-plugin-host/src/host.rs` (no `"SHA-256 mismatch"`
     substring matching).
   - W8secu-5: explicit normative rules for all 6 `vn_net::SecurityKind` variants in `server/vn-server/src/edge/mod.rs`
     (`T8`, `T9`, `T9.supersede`, `T9.echo`, `§5.11`, `ADR-0002 §D5`; no `"unspecified"`).

## Log

- 2026-12-03 (Linux): read wave7 README, CA-rulings, ADR-0013, F2-followups; implemented Task 1 + W8secu-1; Run 1:
  `vn-plugin` 20 passed, `vn-plugin-host` lib 12 passed, `plugin_host` 22 passed (sealed worker EPERM + lives, failed
  self-test refuses, rwx-at-init refused, `exec_memory` unsealed + grouping refusal).
- 2026-12-05 (macOS arm64): completed Tasks 2–6 + W8secu-2..5, plus `#[cfg(not(target_os = "linux"))]` Unix socket
  portability (`FD_CLOEXEC`, `SO_NOSIGPIPE`, `SOCK_DGRAM` for `control::pair()`) in `vn-server/src/{control,front_child,lane}.rs`
  keeping Linux paths 100% unchanged. Linux-only seccomp/Landlock/plugin-worker runtime tests were NOT re-run on macOS.
