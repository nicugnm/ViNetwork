# Orchestration protocol

## Roles of the main session (orchestrator)
1. Break the human's goal into tasks, assign each to exactly one owner agent (see ownership map).
2. Launch independent agents **in parallel** (one message, multiple Agent calls). Pass: goal, file paths, constraints, expected report format.
3. Collect reports; process every `NEEDS:` line (below); resume or re-launch the asker with the answer.
4. Before declaring done: definition of done (below) checked, ADRs/open-questions updated.

## Question routing (brainstorm loop)
```
engineer/architect ──NEEDS: story-oracle — "<q>"──► orchestrator
orchestrator ──► brainstorm agent (fresh, given q + lore/ + relevant context)
brainstorm agent ──► writes instruction/questions/NNNN-<slug>.md  (Question, Answer, Confidence, Alternatives)
orchestrator ──► resumes asker with the answer (SendMessage if available, else new launch with the file path)
```
Rules:
- Brainstorm answers must offer **2–3 options + a recommendation**, and tag claims `[CONFIRMED]/[ASSUMED]/[INVENTED]`.
- `[INVENTED]` lore/design is fine and encouraged **if labelled**, so it can be swapped when real info appears.
- For decisions touching architecture the chief-architect gets the answer too and may record an ADR.
- If two brainstormers are relevant (e.g. lore + gameplay), run them in parallel, then have `gameplay-designer` reconcile.
- Questions are numbered sequentially; never edit a past answer — add a superseding file.

## ADRs
`instruction/adr/NNNN-title.md` from the template. Status: Proposed → Accepted/Rejected → Superseded.
Anyone may propose; architects review; chief-architect accepts. Engineers cite ADR numbers in code comments where relevant.

## Definition of done (any code task)
- Builds in CI config for its language; unit tests added/updated and **actually run** (report the result).
- Public API changes reflected in IDL + docs. Protocol changes bump version + note in `instruction/spec/net.md`.
- Security-sensitive changes get a `security-engineer` review pass.
- No `[ASSUMED]` game fact outside an adapter. New unknowns appended to `04-open-questions.md`.

Routing of every dispatch (model, effort, escalation) follows `07-routing.md`.

## Conflict resolution
Agent ↔ agent disagreement → both state position in ≤10 lines → `chief-architect` rules → ADR. Humans can overrule anyone.

## Escalate to the human when
Legal/EULA risk, anything outward-facing (publishing, releases, accounts), spending money, destructive repo ops, or two ADR-worthy options with real trade-offs the human should own.

## Hygiene
- Agents write only within their ownership paths; cross-boundary edits go through the owner.
- Never put secrets, keys, or leaked game data in the repo.
- Reports are honest: "not verified" is an acceptable answer; "should work" is not a substitute for running it.
