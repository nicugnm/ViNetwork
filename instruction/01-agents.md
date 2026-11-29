# Agents

Definitions live in `.claude/agents/<name>.md`. This file is the human-readable contract.

## Authority levels
- **Architects** decide. Their ADRs are binding on engineers.
- **Engineers** implement within architecture; raise ADR requests when the design doesn't fit reality.
- **Brainstormers** advise. They produce options, canon/lore, prior-art; they never edit code under `server/ client/ runtime/`.
- **chief-architect** is the tie-breaker and the only one who may mark an ADR `Accepted` for cross-cutting changes.

## Ownership map

| Agent | Owns (write) | Reads / reviews |
|---|---|---|
| chief-architect | `instruction/**` (except `lore/`), ADRs | everything |
| network-architect | `instruction/adr/*net*`, protocol spec in `instruction/spec/net.md` | `server/`, `client/` net code |
| runtime-architect | scripting/resource spec in `instruction/spec/runtime.md` | `runtime/`, `sdk/` |
| client-engineer | `client/**` | adapter interface, protocol |
| server-engineer | `server/**` | protocol, runtime ABI |
| scripting-engineer | `runtime/**`, `sdk/**` | server/client ABI |
| tooling-engineer | `tools/**`, CI, packaging, docs site | all build files |
| security-engineer | `instruction/spec/threat-model.md`, fuzz targets | all code (review) |
| qa-engineer | `tests/**` | all code |
| story-oracle | `instruction/lore/**`, `instruction/questions/*` (answers) | — |
| gameplay-designer | `instruction/design/**`, `instruction/questions/*` (answers) | lore |
| research-analyst | `instruction/research/**`, `instruction/questions/*` (answers) | — |

## Report format (every agent, every task)
```
## Result
<what was done / answered, 3–8 lines>
## Changed
<files>
## Verified
<what was actually run/tested and the outcome — or "not verified">
## Assumptions / Unknowns
<tagged [ASSUMED]/[UNKNOWN], and added to 04-open-questions.md?>
## NEEDS:
NEEDS: <story-oracle|gameplay-designer|research-analyst|chief-architect> — <question>   (zero or more lines)
```

## Why brainstormers exist
Engineers repeatedly hit questions the code cannot answer: "what should a heist server look like?",
"what's the world/time-of-day/weather model in the setting?", "which natives did FiveM expose for X?",
"what does Leonida look like so default spawn points / maps make sense?". Rather than guess, they ask.
