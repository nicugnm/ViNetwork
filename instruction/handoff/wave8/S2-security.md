# S2-security — wave 8 (security-engineer, T3, 2026-12-03)

Status: DONE (final report below the log).

Tasks (from `handoff/wave8/CA-rulings.md` NEEDS — security-engineer):
1. ADR-0011 rev 2 delta review (§D3 libopus/TMR-10, voice telemetry vs DPA template, FZ-33 oracle).
2. Catalogue `plugin.seal_failed`, `plugin.unsealed`, `voice.limit_changed` (audit) in vn-seclog + threat-model §9.
3. Threat-model F-4 receipt skew 5 s -> 2 s.
4. Open review requests in `handoff/wave4/integration-needs.md` (F2, G5, Q2, RES-3/RES-4/F-4, vn-ca small-order keys).

## Log
- 2026-12-03: started; read AGENTS.md, 01/02/03, wave7 README, CA-rulings, ADR-0011 (rev 2.1, all), ADR-0013, the
  threat model, vn-seclog catalogue.rs, catalogue_scan.rs and writer.rs, integration-needs (waves 5-8), the wave-6 R2
  review, and the wave-7 F2 and G5 reports.
- At the start, the ADR-0013 code was not in the tree. From about 06:00, S3-plugins-seal was writing it (`seal.rs`,
  `ipc.rs`, `host.rs`, `worker.rs`, `PluginGrants`). I took early notes only; the full review waits for S3's hand-off.
- Task 2 code: done. vn-build runs at 05:57 and 06:0x (load 1.4-9.2, disk 25-26 GB of 30 GB):
  - `cargo test -p vn-seclog`: 10+4+3+19 passed; catalogue_scan green.
  - `cargo clippy -p vn-seclog --all-targets --no-deps -- -D warnings`: clean.
  - `cargo fmt -p vn-seclog --check`: clean after one fix.
  - Fail-first: with the three entries removed, `catalogue::tests::every_threat_model_type_is_present` FAILED
    (panic at catalogue.rs:489). Restored the file (cmp OK); green again.
- Incident avoided: a `wsl -- bash -lc "...\$F..."` call had `$F` expanded to empty by WSL's outer shell (the wave-6
  trap). `cp` failed with "missing destination" and nothing changed. I switched to a script file run as
  `wsl -d vn-build -- bash -l <script>`, with no variables on the outer command line.

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (S2-security, wave 8)

## Result

**1. ADR-0011 rev 2: nothing blocks acceptance.** The dated note is in ADR-0011 under "Security delta review of
rev 2". It sets conditions C1-C5, all text edits for the accepting revision:
- C1: the client re-validates every S→C VOICE frame.
- C2: no roll-over in latch mode.
- C3: anonymisation rules (a)-(f) for the telemetry export.
- C4: no payload bytes in shadow-mode reports.
- C5: rate-limit `set-spurt-limit`.

It also gives recommendations R1-R3. Telemetry as specified in rev 2 is personal data; under C3 the export is
anonymous statistics (legal confirmation pending, see NEEDS). FZ-33's differential oracle is in threat model §10.

**2. Catalogued** in `core/vn-seclog/src/catalogue.rs` and in threat model §9 rev 4.3. All three are audit types:
- `plugin.seal_failed` (high);
- `plugin.unsealed` (info);
- `voice.limit_changed` (info; ratified ahead of ADR-0011; the rest of the `voice` family stays reserved).

New §9 rule: an audit type that a script can trigger must sit behind an API rate limit.

**3. F-4:** skew changed to 2 s. F-4 also gained a short "as implemented" paragraph.

**4. Review requests (by reading the code; no runtime checks):**

| Request | Answer |
|---|---|
| F2 `check_plugin_binds` (`server/vn-server/src/plugins.rs:963` (line as of 06:1x; S3 is editing the file)) | **Sound.** The checked values are the positional decode of the bytes the worker receives (`vn-plugin-host/src/host.rs` `check_args`, `finish()`). Integers beyond ±2^53 are refused (plugins.rs:928-955). `nil` equals only `nil`, and `vn idl lint` (`tools/vn-idl/src/lint.rs:1258-1330`) refuses unknown paths and type mismatches. The receipt is spent before the check, which fails safe. Functional limits only (both fail closed): enum, variant and flags arguments cannot be bound, and `f32` arguments match only f32-exact values. |
| F2 auth `SessionRecord` receivers (`roles/auth.rs:1212`) | **Sound.** Receivers come from the bus rule. The only role added is `PluginHost` (the Rust host, not the workers). The record holds no IP or AccountId, and B4 enforces `from: AUTH`. Low: `receives_keyset` (auth.rs:1230) is still a hand-kept list; derive it the same way. |
| F2 edge `net.*` mapping (`server/vn-server/src/edge/mod.rs:242-256`) | **Actions sound**: they match `core/vn-net/src/server.rs` (decode error → disconnect, reassembly pressure → kick, supersede → old candidate dropped). **W8secu-5 [LOW]**: only `cap_exceeded` has a rule; the other five are logged with `rule: "unspecified"`. Fix: handshake → `T8`, rebind_reject → `T9`, supersede → `T9.supersede`, promote_fail → `T9.echo`, decode_error → `ADR-0002 §D5`. Then assert in the test at edge/mod.rs:1655 that none is "unspecified". |
| G5 plugin-host refusal-at-load mapping (`server/vn-plugin-host/src/host.rs:452-459`) | **W8secu-4 [LOW]**: the event type is picked by a substring match ("SHA-256 mismatch") over free text. That text includes the worker-supplied `LoadFailed.reason` (host.rs:~1078). A plugin can therefore make its own load failure log as `supply.plugin_hash_mismatch` (high, audit-chained). Rewording `ImageError` would silently downgrade a real pin mismatch to `sbx.plugin_malformed`. Fix: a typed refusal cause, with the event type mapped from the variant. Test: a reason containing that text still yields `sbx.plugin_malformed`. |
| G5 reserve audit floor (`core/vn-seclog/src/writer.rs:961-975`) | **Sound.** High-severity records need ≥11 tokens and audit records ≥1, so audit gets priority on the last 10 tokens and all of the refill; 1/8 of the reserve bytes is audit-only. **W8secu-2 [MINOR]**: before any of that, the shared emit queue drops audit and high-severity records too (writer.rs:325-343, `try_send`, 4,096 entries at :104), counted only as `queue_full` with no type names. A one-tick burst or a stalled disk is enough, and this breaks the §9 rule. Fix: a separate bounded channel or reserved headroom for audit and high-severity records, and their types named in `log.dropped`. Test: fill the queue while the writer is paused, then emit one audit record. |
| G5 store copy of audit families | **Open** (known since W6secu-6). Nothing appends audit records to the store; the per-child file is the only copy. Proposal: the supervisor forwards chain-verified audit lines to `mgmt`, which appends them to store partition 0 (TD1: children never write the store). Gate: before a public M3 world or ADR-0007 slice A. |
| Q2 `Budget` (`runtime/vn-runtime-luau/src/vm.rs:196-405`, incl. C2's uncommitted run-queue change) | **Sound.** A kill happens only once the thread has used its deadline in CPU time. Blocked time counts toward the 16× wall backstop; run-queue wait does not, and a script cannot inflate it. Every fallback is the stricter rule. Notes: hypervisor steal makes kills early, never late. A host call that blocks forever escapes the backstop, so host functions need their own timeouts. Sandboxed children probably cannot read `/proc/thread-self` [ASSUMED], so they keep the wave-7 rule; do not widen Landlock for it. |
| RES-3/RES-4/F-4 rewording | **Done** in threat model rev 4.3. RES-4 now says that `https:` verifiers cannot check the bound gateway, so a compromised gateway signs receipts they accept for any player. A fix (an auth-signed session binding) is proposed under NEEDS. |
| `vn-ca` small-order keys (`server/vn-ca/src/service.rs:143-153`, renew :489) | **W8secu-3 [LOW, E3]**, confirmed by reading. `parse_csr` checks size, signature and algorithm only. ring accepts small-order Ed25519 keys [ASSUMED, from R2; not re-verified]. A compromised child can renew with such a key; its certificate then lets anyone who sees it forge mTLS signatures and act as that node until the node is deny-listed at exit. Fix: `ed25519_dalek::VerifyingKey::from_bytes` + `is_weak()` in `parse_csr`, and the same check in `verify_peer`, as `vn-auth/src/identity.rs:259` and `vn-server/src/receipts.rs:371` already do. |
| ADR-0013 code (in flight, S3) | Early notes only. **W8secu-1 [MINOR]**: RWX or `MAP_SHARED` executable mappings created before the seal survive it, so the ADR's claim "after start no code injection" fails for them. Fix (an ADR revision): the base worker filter refuses `PROT_WRITE` together with `PROT_EXEC`, and `PROT_EXEC` on `MAP_SHARED`. Also: `plugin.unsealed` uses `action = "allow"` (not in §9; logged as `none`), and `plugin.seal_failed` puts its ids in `plugins`, not `subject.plugin`. |

## Changed
- `instruction/adr/0011-voice.md`: the review note, added before "Revision history".
- `instruction/spec/threat-model.md` (rev 4.3):
  - header;
  - T-46..T-53;
  - F-4;
  - RES-3, RES-4, TMR-9..11;
  - §9 extension rev 4.3 and its rules;
  - FZ-33;
  - changelog.
- `core/vn-seclog/src/catalogue.rs`: three entries, the doc text and the unit tests.
- `instruction/handoff/wave8/S2-security.md`: this report.

## Verified
- vn-seclog: test, clippy and fmt results and the fail-first run as in the log above.
- Every other answer comes from reading the code at the working tree of 2026-12-03 ~06:00. Several files were being
  edited by S3 at the time. No runtime checks were run for task 4.

## Assumptions / Unknowns
- [ASSUMED] The following are not fetched or verified in this session:
  - ring accepts small-order Ed25519 keys;
  - libopus assertions are off unless enabled at configure time;
  - Landlock denies `/proc/thread-self` in sandboxed children;
  - the GDPR Art. 4(1) / Recital 26 reading behind the telemetry classification.
- None of these was added to `04-open-questions.md` (chief-architect's file); they are routed under NEEDS.

## NEEDS
NEEDS: chief-architect — apply ADR-0011 conditions C1-C5 when accepting it. Add a Q-033 note: rev 2 telemetry is
personal data; the anonymisation rules are (a)-(f). Route the legal classification to the human (DPA owner). Record
the [ASSUMED] items above in `04-open-questions.md`.
NEEDS: chief-architect — W8secu-1 is a revision of ADR-0013 (W^X in the base worker filter and no shared executable
mappings).
NEEDS: network-architect — RES-4: an `auth`-signed session binding in the receipt envelope, so `https:` verifiers can
check the bound gateway.
NEEDS: server-engineer — fix W8secu-3 (vn-ca), W8secu-4 (plugin-host typed refusal), W8secu-5 (edge net rules);
derive `receives_keyset` from the bus rule; design the store audit copy. S3: `plugin.unsealed` action `none`, one
`plugin.seal_failed` record per plugin with `plugin = id`, and W8secu-1.
NEEDS: tooling-engineer (vn-seclog writer owner) — fix W8secu-2 (audit and high-severity records lost at a full emit
queue).
NEEDS: orchestrator — the seclog catalogue change is a prerequisite for S3's new emitters (the scan test would fail
without it). Run the full ADR-0013 code review after S3 hands off.
