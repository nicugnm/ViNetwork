# N3-docs — wave 7 (network-architect, T2, documents only; 2026-12-02)

## Result
spec/net.md N-A1: seven ⟨rev 4.4⟩ rows (Receipt v2 with `resource` and `vn-bus/receipt/v2\0`, envelope v2 ≤1,024 B with record ≤512 B, `ClientBatch` v2, `ServiceCall` v3 + `idem` ≤64 B, `ServiceReply` codes 16 `DUPLICATE` / 17 `IDEM_UNAVAILABLE` (both final), B12 side binding, ALPN confirmation). Below them: a normative layout block (Receipt v2 at most 505 B, envelope at most 1,020 B [computed]) and a B12 side table. N-A9 gains five ⟨rev 4.4⟩ code-vs-spec deltas, assigned to G4. The idem lane is recorded as "not a bus type yet".
ADR-0011 rev 2 (still Proposed): Q-0004 defaults (10 m range, `max_streams` checked against `down_cap` at load, local mute frees the slot, 8 s hold limit, per-slot spurt override through the new `voice.long-spurt`, 300 ms gap with client roll-over, noise-suppression default gated on Q-034, emitters P1 after M5). Q-0005: `VoiceDecoder` trait, libopus as the M5 default, `opus-rs` in shadow mode behind the 8-point gate (no switch before 2027-06), VF9/VF10 corrected, VF11 added, bot talk model and τ sweep, aggregate telemetry. §D8 WIT rewritten for the 10 ADR-0006 rev 4.2 fixes. FZ-28..30 renumbered to FZ-31..33. New VA14. Revision entry added.
## Changed
instruction/spec/net.md (N-A1, N-A9 only); instruction/adr/0011-voice.md; this file.
## Verified
Documents only, no builds. Sizes: I computed the byte counts by hand from the vn-types codec (fixed-width LE, LEB128 lengths); no test has checked them. I read the code facts from core/vn-bus/src/msg/{common,service,session,mod}.rs on 2026-12-02, and G4 is editing those files. I ran no lint on the ADR's WIT sketch.
## Assumptions / Unknowns
No game facts. All numbers are [INVENTED] or [computed] (Q-047). I did not edit 04-open-questions.md, which the orchestrator owns.
## NEEDS:
NEEDS: chief-architect — ratify choices the rulings did not fix: ServiceReply codes 16/17; `PluginHost` removed from `ServiceCall.from` (B12 gives it no side); bus check receipt.resource = item.resource in `ClientBatch`; `attested_record` ≤512 B; an `idem` equal to the CallId refused at decode.
NEEDS: chief-architect — on accepting ADR-0011: new capability `voice.long-spurt`, the new `[voice]` keys, and the proposed event `voice.limit_changed`.
NEEDS: orchestrator — forward the net.md N-A1/N-A9 rev 4.4 rows to G4; update 04-open-questions: Q-032 answered (gate, ≥2027-06), Q-033 stays open (τ sweep + telemetry), Q-034 measurement gate.
NEEDS: security-engineer — add the differential oracle to the FZ-33 row; decide whether the aggregate voice telemetry is personal data.
