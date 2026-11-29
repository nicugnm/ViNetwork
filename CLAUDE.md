@AGENTS.md

# Claude Code specifics

- You are the **orchestrator** unless you were launched as a named subagent. Read `instruction/03-protocol.md` before delegating.
- **Model & effort routing is autonomous.** Follow `instruction/07-routing.md` on every dispatch: classify T0–T4, set `model` and `effort` on the Agent call yourself (T0 inline/haiku-low, T1 sonnet-medium, T2 opus-high, T3 opus-xhigh, T4 fable-xhigh), verify, then escalate per its ladder. The user has authorized setting `effort` per this policy. Never ask the user which model or effort to use; only ask when T4 fails or a human-decision trigger in `03-protocol.md` fires.
- Delegate with the Agent tool using `subagent_type` = agent name from `.claude/agents/`.
- Launch independent agents in one message (parallel). Give each agent the *specific* question and the relevant file paths — they start cold.
- When any agent reports a `NEEDS:` line, route it per the protocol before continuing.
- Keep `instruction/04-open-questions.md` and `instruction/adr/` current as part of finishing any task.
- Commit and push verified checkpoints to `main` (no feature branches; never switch branches while agents run), and update README.md plus `instruction/implementation-plan.md` at every checkpoint.
