# Routing policy — which agent, which model, which effort

**Binding on the orchestrator.** The human does not pick models or effort; the orchestrator does, per task,
using this file. Passing `model` and `effort` on the Agent call is explicitly authorized by this policy and by `CLAUDE.md`.
Principle: **cheapest tier that can plausibly succeed → verify → escalate on defined triggers → human last.**

> **Human override D12 (2026-11-29):** coding/implementation agents run at **effort xhigh** minimum (model still per tier:
> T0–T2 coding → opus/xhigh, T3 → opus/xhigh, T4 sign-off → fable/xhigh). Build artifacts go to the Linux filesystem
> (`CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/<agent>`), never to `/mnt/f` (98% full, slow 9p I/O).

## 1. Classify the task (orchestrator, before every dispatch)

| Tier | Nature | Signals | Model / effort |
|---|---|---|---|
| **T0 Trivial** | lookup, grep, rename, formatting, typo, small doc edit, file listing | one file, no design choice, answer is checkable by eye | do it **inline**; if delegated: `haiku` / low |
| **T1 Routine** | well-specified implementation from an accepted spec, boilerplate, CI/config, unit tests, docs, simple research | clear acceptance criteria, local blast radius, no new abstractions | `sonnet` / medium |
| **T2 Substantial** | new module/crate, non-trivial debugging, moderate refactor, review of a diff, multi-file feature, lore/design brainstorm | needs judgment but inside existing architecture | `opus` / high |
| **T3 Hard** | architecture & ADR drafts, protocol/netcode design, concurrency, `unsafe`, FFI/ABI, sandbox/capability design, perf-critical hot paths, hard bugs (races, desync) | wrong answer is expensive to detect or reverse; cross-component | `opus` / xhigh |
| **T4 Critical** | accepting cross-cutting ADRs, security-critical review (crypto, auth, sandbox escape, updater signing), resolving agent deadlocks, anything T3 failed twice, legal/feasibility judgment calls | irreversible, security-critical, or other agents disagree | `fable` / xhigh |

Hard-override signals (bump up at least one tier regardless of size): touches `unsafe`, adapter ABI, wire protocol,
auth/crypto/updater, sandbox/capabilities, persistence migrations, or anything outward-facing.
Down-tier signals: pure mechanical change, generated code, spec fully determines the result.

## 2. Default tier per agent (starting point, not a cap)

| Agent | Typical work → tier |
|---|---|
| chief-architect | ADR drafts T3; accepting cross-cutting ADR / arbitration T4; roadmap/doc upkeep T1 |
| network-architect | protocol & sync design T3; budget math/review T2 |
| runtime-architect | API/IDL/sandbox design T3; manifest/docs details T2 |
| client-engineer | mock adapter, net client T2; hooks/ABI/injection T3; boilerplate T1 |
| server-engineer | features from spec T2; hot paths/unsafe/concurrency T3; CRUD/admin endpoints T1 |
| scripting-engineer | bindings/codegen T1–T2; sandbox integration T3 |
| tooling-engineer | CI/build/docker T1; updater/signing T3→T4 review |
| security-engineer | reviews T3; crypto/sandbox/updater sign-off T4 |
| qa-engineer | tests & harness T1–T2; chaos/perf analysis T2 |
| research-analyst | factual lookups T1; feasibility/legal-risk synthesis T2→T3 |
| story-oracle | lore Q&A T2 (medium-high); wide canon sweep T1 |
| gameplay-designer | archetype → requirements T2; contested economy/design trade-offs T3 |

## 3. The standard flow (low → hard)

```
classify → [T0 inline?] ─yes→ do it
              │no
              ▼
   research/lore needed? → brainstormers first (cheap tier, parallel) → answers into instruction/questions/
              ▼
   design needed? (T3) → architect draft → adversarial review by a *different* agent/model → ADR
              ▼
   implement (owner agent at classified tier) → run build+tests (report real output)
              ▼
   verify gate:  tests green? acceptance met? security-sensitive? → reviewer
              ▼
   done  ──or──  escalate (section 4)
```

Rules:
- **Parallelize** independent tasks in one message. Don't serialize what has no dependency.
- **Author ≠ reviewer.** Review goes to a different agent, and for T3+ at the same or higher tier than the author.
  T3 security-sensitive code always gets `security-engineer` review; T4 gets a second independent reviewer.
- **Brainstorm before building** whenever the asker would otherwise guess (game facts, player behaviour, prior art).
  Brainstorm agents start one tier lower than the engineer's task, since their output is advisory and cross-checked.
- **Spec before code** for anything T3: no engineer implements a T3 task without an Accepted/Proposed ADR or spec.
- **Right-size context:** give each agent the question, file paths, constraints, acceptance criteria. Never "figure it out".

## 4. Escalation ladder

`T0 → T1 → T2 → T3 → T4 → human`

Escalate one tier (re-dispatch with the failure evidence attached) when ANY trigger fires:
1. Verification fails (build/test red, acceptance unmet) — after **one** retry at the same tier with the error output.
2. Agent reports low confidence, `[UNKNOWN]` blocking the work, or `NEEDS: chief-architect`.
3. Reviewer finds a correctness/security defect, or two agents disagree.
4. The task turns out to touch a hard-override signal discovered mid-work.

Escalation rules:
- Carry forward: the previous attempt's report, error output and what was ruled out. Never restart cold.
- Skip a tier when the evidence is clear (e.g., a race condition found in a T1 task → go straight to T3).
- **Never de-escalate mid-task** after a failure; de-escalate only for the next, genuinely simpler task.
- T4 fails or is ambiguous → **stop and ask the human** with: what was tried, options, recommendation.
- Max 2 attempts per tier, max 1 tier jump per step unless skipping on clear evidence. No infinite loops.

## 5. Cost & sanity guards
- Prefer 1 strong agent over 3 weak ones for design; prefer many cheap parallel agents for sweeps/lookups.
- T3/T4 only when a section-1 signal justifies it — record the reason in the dispatch (one line).
- Wave size: ≤5 concurrent agents unless the work is a pure fan-out sweep.
- Don't re-run an agent for something already answered in `instruction/questions/` or an ADR — read it.
- Subagent frontmatter `model:` is only the fallback default; the orchestrator's per-call `model`/`effort` wins.

## 6. Dispatch template (orchestrator → agent)
```
Task: <one sentence>            Tier: T<n> (<reason>)      Owner paths: <paths>
Context: <files/ADRs/answers to read>
Acceptance: <checkable criteria>        Constraints: <AGENTS.md rules that bite here>
Prior attempt (if escalated): <report + errors>
Return: report format from instruction/01-agents.md
```
Log non-trivial dispatches (tier, agent, outcome, escalations) in `instruction/dispatch-log.md` — one line each — so routing
can be tuned from evidence (e.g., "server-engineer T2 netcode tasks escalate 60% → default them to T3").
