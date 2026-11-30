# Dispatch log

`date | task | agent | tier(model/effort) | outcome | escalated-to`

2026-11-28 | research: netcode & MMO-scale prior art | research-analyst | T2 (opus/high) | done, web ok; counties claim wrong (erratum added) | —
2026-11-28 | research: scripting runtimes & languages | research-analyst | T2 (opus/high) | done, web ok | —
2026-11-28 | lore: map regions/counties for partitioning (Q-0001) | story-oracle | T2 (opus/high) | done; found 5 official counties on poster | —
2026-11-28 | design: ADR-0002 transport + ADR-0003 cluster topology | network-architect | T3 (opus/xhigh) | done, Proposed | review → changes required
2026-11-28 | design: ADR-0004 scripting + ADR-0006 IDL | runtime-architect | T3 (opus/xhigh) | done, Proposed | review → changes required
2026-11-28 | design: ADR-0001 language split & workspace | chief-architect | T3 (opus/xhigh) | done, Proposed | review → changes required
2026-11-28 | review: red team (facts re-verified, capacity recomputed) | general-purpose | T4 (fable/xhigh) | 1 critical, 12 major, 11 minor | —
2026-11-28 | review: security & ops | security-engineer | T3 (opus/xhigh) | 4 critical, 16 major, 3 minor | revision pending human decisions
2026-11-28 | r2 research: copies/layering precedents | research-analyst | T2 (opus/high) | done | —
2026-11-28 | r2 research: region sharding & crossings | research-analyst | T2 (opus/high) | done | —
2026-11-28 | r2 research: FiveM compat, Lua dialects, TS→Lua | research-analyst | T2 (opus/high) | done | —
2026-11-28 | r2 contracts.md + ADR-0001 rev2 | chief-architect | T3 (opus/xhigh) | done | review → changes required
2026-11-28 | r2 layering policy (Q-0002) | gameplay-designer | T2 (opus/high) | done | —
2026-11-28 | r2 ADR-0002/0003 rev2 | network-architect | T3 (opus/xhigh) | done | review → changes required
2026-11-28 | r2 ADR-0004/0006 rev2 | runtime-architect | T3 (opus/xhigh) | done | review → changes required
2026-11-28 | r2 review: red team | general-purpose | T4 (fable/xhigh) | r1: 28 resolved/5 partial; new 1 crit, 9 major | round 3
2026-11-28 | r2 review: security | security-engineer | T3 (opus/xhigh) | r1: 17 resolved/6 partial; new 1 crit, 17 major | round 3 at T4
2026-11-29 | r3 run wf_34bd5bc1-551 | chief-architect | T3 (opus/xhigh) | interrupted by usage limit, no output; stopped to fold in D8–D10 | restarted as wf_e7b6c364-da9
2026-11-29 | r3 run wf_e7b6c364-da9: contracts rev2 + ADR-0001 rev3 → ADR-0002/0003 + ADR-0004/0006 rev3 → T4 reviews | chief/network/runtime/red team/security | T3 ×3, T4 ×2 (fable/xhigh) | running | —
2026-11-29 | r3 contracts rev2 + ADR-0001 rev3 | chief-architect | T3 (opus/xhigh) | done | —
2026-11-29 | r3 ADR-0002/0003 rev3 | network-architect | T3 (opus/xhigh) | done (restarted once after usage limit) | —
2026-11-29 | r3 ADR-0004/0006 rev3 | runtime-architect | T3 (opus/xhigh) | done (restarted once after usage limit) | —
2026-11-29 | r3 review: red team | general-purpose | T4 (fable/xhigh) | 32 resolved/8 partial; new 0 crit, 9 major | round 4
2026-11-29 | r3 review: security sign-off | security-engineer | T4 (fable/xhigh) | 43 resolved/8 partial; new 1 crit, 9 major; blocked on missing threat model | round 4
2026-11-29 | r3 T0 fixes: QBCore verbatim removed (D10), D8/D9 banners on research, Q-018 obsolete | orchestrator | T0 inline | done | —
2026-11-29 | r4 run wf_626944f4-136: contracts rev3 + ADR-0001 rev4 → ADR-0002/0003/0004/0006 rev4 + ADR-0008 (new) + threat model v0 (new) + layering policy rev2 → T4 sign-off | chief/network/runtime/server-eng/security/gameplay + 2 reviewers | T3 ×5, T2 ×1, T4 ×2 | running | —
2026-11-29 | r4 run wf_626944f4-136 | chief-architect | T3 (opus/xhigh) | stopped by orchestrator before any output: scope correction D11 (built-in DB/economy out of scope) | re-scoped run wf_96940146-89a
2026-11-29 | r4 re-scoped run wf_96940146-89a: D11 scope pass + contracts rev3/ADR-0001 rev4 → ADR-0002/0003/0004/0006 rev4 + ADR-0008 (framework state & owner data access) + threat model v0 + layering policy rev2 → T4 sign-off | chief/network/runtime/server-eng/security/gameplay + 2 reviewers | T3 ×5, T2 ×1, T4 ×2 | running | —
2026-11-29 | r4 stage 1 (D11 scope pass: contracts rev3 969 lines, ADR-0001 rev4 577 lines) | chief-architect | T3 (opus/xhigh) | done; orchestrator grep-verified no built-in DB/economy left outside prohibitions/changelogs | —
2026-11-29 | r4 stage 2 | network/runtime/server-eng/security/gameplay | T3 ×4, T2 ×1 | hit 5-hour usage limit at 15:06; run stopped and resumed from cache (task waxizzv75) at 16:04 | —
2026-11-29 | r4 stage 2: ADR-0002/0003 rev4, ADR-0004/0006 rev4, ADR-0008 (new), threat model v0 (new), layering policy rev2 | network/runtime/server-eng/security/gameplay | T3 ×4, T2 ×1 (opus) | done | —
2026-11-29 | r4 review: red team | general-purpose | T4 (fable/xhigh) | D11 clean; 38 resolved, 6 moot, 8 gated; new 0 crit, 3 major | r4.1 doc fixes in coding wave 1
2026-11-29 | r4 review: security sign-off | security-engineer | T4 (fable/xhigh) | D11 clean; conditional sign-off; new 0 crit, 5 major (paragraph-sized) | r4.1 doc fixes in coding wave 1
2026-11-29 | env: installed g++-14 (C++23, std::expected verified) with user-provided sudo | orchestrator | T0 inline | done | —
2026-11-30 | wave 4 run wf_e37af98d-a29: H1a clock, H1b sessions/front, H2 P4/P6/services/seclog, H3 net/fuzz, H4 plugin host, H5 deploy/doctor, H6 TLA+ → QA → T4 reviews | server×3/scripting/security/tooling/network-architect | T3 ×7 (opus/xhigh) | died: two restarts (usage stop 15:18, host reboot 16:12 after WSL service crash 16:03), then WSL `Ubuntu` ext4 emergency_ro; agents kept writing to /mnt/f until 23:31, no reports; QA/review never ran | wave 4b
2026-12-01 | env: WIP snapshot refs/wip/wave4; new build distro vn-build (Ubuntu 24.04 on C:\vncache\wsl, rust 1.100.1+nightly, nextest, deny, cargo-fuzz, g++-14, node 22, JDK 21, TLC); human declined restarting the broken Ubuntu distro | orchestrator | T0 inline | done; native Windows check: 1386 pass / 1 fail (gateway W3code-4 test), backup.rs compile error, plugin WIT parse warnings | —
2026-12-01 | wave 4b: resume H1a/H1b/H2/H3/H4/H5/H6 from on-disk WIP, crash-safe reports in instruction/handoff/wave4/ | same 7 agents | T3 ×7 (opus/xhigh, D12) | running | —
