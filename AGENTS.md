# AGENTS.md — ViNetwork

ViNetwork is an open-source multiplayer framework for Grand Theft Auto VI (FiveM / RageMP style:
dedicated server, injected client runtime, scripting API, resources, UI layer).

This file is the entry point for **every** AI agent working in this repo. Read it fully, then read
`instruction/decisions.md` (binding human decisions) and `instruction/README.md`. Human-facing docs live in `README.md`.

## Ground rules (apply to all agents)

1. **Scope (D11):** build a complete, production-grade multiplayer **framework/platform** (FiveM/RageMP class) — networking,
   runtimes, scripting, APIs/SDKs, tooling. **Not a game server:** database, economy, inventory, admin panels and gamemodes
   are owner decisions built on our APIs. Offer generic primitives and non-normative examples instead of built-in gameplay.
2. **Game-agnostic core.** GTA VI PC is not released/reverse-engineered yet. Everything that touches the game
   lives behind a **Game Adapter** interface (`instruction/02-architecture.md`). The server, protocol,
   scripting runtime and tooling must be buildable and testable with a *mock adapter* today.
3. **Never invent game facts.** Offsets, function signatures, native hashes, engine behaviour, and story
   details are tagged `[CONFIRMED]` (source cited), `[ASSUMED]` (inferred from RAGE/GTA V lineage), or
   `[UNKNOWN]`. Do not write code that silently depends on an `[ASSUMED]` fact; put it behind the adapter and log it
   in `instruction/04-open-questions.md`.
4. **Decisions are written down.** Any non-trivial technical decision gets an ADR in `instruction/adr/`
   (template: `instruction/adr/0000-template.md`). No ADR → not decided.
5. **Languages (decision D7, ADR-0001):** Rust for every server role, the shared core (protocol, replication, script hosts),
   the client core and all tools. C++ (C++23 compile mode with C++20 idioms + allow-list, pending Q-015) only for game-facing client code
   (loader, hooks, Game Adapter, overlay) — on hold per D1. C for the three ABI headers and native plugins. Scripting:
   **Luau and TypeScript in parallel** (D5), TypeScript compiled to Luau on both sides (D8). **No C#/.NET.** Any D3DX9 usage writes
   `#include <directxsdk/d3dx9.h>` (user rule). Names, crates and roles: `instruction/spec/contracts.md`.
6. **Security by default.** Server-authoritative. Never trust client input. Treat resource code from third parties as hostile.
7. **Licence & clean-room (D9, D10).** Dual MIT OR Apache-2.0; no GPL code in the repo. FiveM/RageMP/alt:V are design
   references only: never copy their code, docs, names or marks, and build no porting tools.
8. **Legal posture.** No Rockstar/Take-Two assets, leaked code, or leaked data in the repo. Clean-room only.
   Do not ship anything that bypasses anti-cheat of the official online mode; ViNetwork is a separate
   standalone-session framework. Flag anything ambiguous to the human.
9. **Small, reviewable changes.** One concern per commit. Tests accompany code. CI must stay green.
10. **Keep README.md current (human rule).** Any change that alters what is implemented, how to run it, the architecture
    or the API updates README.md in the same change: status per milestone (done / partial / not), the architecture
    diagram, the quickstart and the examples. Work lands on the existing `main` branch (no feature branches).
11. **Honesty over progress.** If something is blocked, unverified or failed, say so plainly in the report.

## Agent roster

Defined in `.claude/agents/`. Details and handoff rules in `instruction/01-agents.md`.

| Group | Agent | Purpose |
|---|---|---|
| Architecture | `chief-architect` | Owns overall design, ADRs, resolves cross-team conflicts |
| Architecture | `network-architect` | Protocol, sync model, netcode, scalability |
| Architecture | `runtime-architect` | Scripting runtime, resource system, sandboxing, API design |
| Engineering | `client-engineer` | C++ client: injection, hooks, game adapter, overlay |
| Engineering | `server-engineer` | Rust server: sessions, state, entity replication, persistence |
| Engineering | `scripting-engineer` | Luau/TypeScript hosts, natives binding, resource manifest, SDK |
| Engineering | `tooling-engineer` | Build, CI, launcher/updater, CLI, packaging, docs site |
| Engineering | `security-engineer` | Threat model, anti-cheat, sandbox review, fuzzing |
| Engineering | `qa-engineer` | Tests, simulation, load/soak, netcode chaos testing |
| Brainstorm | `story-oracle` | GTA VI story/setting/characters — canon vs. invented, answers lore questions |
| Brainstorm | `gameplay-designer` | Game modes, roleplay systems, economy, what players do on a server |
| Brainstorm | `research-analyst` | RAGE engine lineage, FiveM/RageMP/alt:V prior art, feasibility notes |

## Model and effort routing
The orchestrator picks model and effort per task, autonomously, from `instruction/07-routing.md` (tiers T0–T4, escalation ladder, author≠reviewer). Humans do not need to specify them.

## How agents collaborate (summary)

Claude Code subagents cannot spawn other subagents, so the **main session is the orchestrator**.
Full protocol: `instruction/03-protocol.md`. Short version:

- An agent that is blocked on a story/design/prior-art question ends its report with a line
  `NEEDS: <story-oracle|gameplay-designer|research-analyst> — <question>`.
- The orchestrator routes the question to the brainstorm agent, writes the answer to
  `instruction/questions/NNNN-<slug>.md`, then resumes the asking agent with the answer.
- Architects decide, engineers implement, brainstormers advise. **Brainstormers never override architects.**
- Disagreement between agents → `chief-architect` rules, records an ADR.

## Repo layout (target)

Canonical crate/target table: `instruction/spec/contracts.md` (supersedes the sketch below).

```
vinetwork/
  AGENTS.md  CLAUDE.md  README.md
  instruction/        specs, protocol, ADRs, open questions, lore bible
  .claude/agents/     subagent definitions
  server/             Rust workspace (vn-server, vn-net, vn-core, vn-persist ...)
  client/             C++20 (vn-client, vn-adapter-gtavi, vn-adapter-mock, vn-overlay)
  runtime/            scripting hosts + natives binding
  sdk/                public API, TS types, templates, example resources
  tools/              CLI, launcher, updater, build scripts
  tests/              integration, sim, chaos
```
