# H6-tla — TLA+ model of handoff / RTJ / Resolve (network-architect, wave 4b)

Status: IN PROGRESS (running report, crash-safe). Last update: 2026-12-01, start.

## State found
- `spec/tla/Authority.tla` (1049 lines), `spec/tla/run.sh`, 17 configs in `spec/tla/models/` from the wave-4
  attempt (2026-11-30 16:44-16:46). Untracked. run.sh says the EXPECT lines were hand-derived and never run.
- No results, no README.
- Toolchain: vn-build has OpenJDK 21.0.13.1, `~/tools/tla2tools.jar` (TLC 2026.11.28). run.sh defaults to a
  different jar path; must be pointed at `~/tools/tla2tools.jar`.

## Plan
1. Review Authority.tla against contracts §3.4 A3/A4, §3.5 C1-C6, ADR-0003 §D7, ADR-0002 §D9, ADR-0008 §D4.
2. Parse with SANY, run every model with TLC, record states / distinct / depth / runtime / verdict.
3. Check each counterexample trace is a real design issue (not a modelling artefact); fix spec bugs.
4. Add sanity (mutation) configs that must fail.
5. Write spec/tla/README.md (scope, abstractions, how to run, results table).
6. Final report here.
