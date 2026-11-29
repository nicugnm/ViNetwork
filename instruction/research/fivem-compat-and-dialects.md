# Research: FiveM script compatibility, Lua dialects, TypeScript alongside Lua

Author: research-analyst · Date: 2026-11-28 · Routing tier T2 · Status: advisory. Feeds ADR-0004 rev 2 (D5, D6) and ADR-0006. Architects decide; D6 is the human's call.

Web access worked: WebSearch, WebFetch, the `gh` API, the npm registry, crates.io, and `git clone --depth 1` of the frameworks listed in §A.4. Every `[CONFIRMED]` source was accessed **2026-11-28** unless a different date is given. Tags: `[CONFIRMED](url)` = checked against that source today. `[ASSUMED]` = inference or training knowledge, not verified. `[UNKNOWN]` = not established. `[INVENTED]` = a budget or number I chose.
This file uses no leaked GTA VI material and makes no claim about GTA VI internals; those remain Q-001 and Q-005.
Abbreviations: **RS** = `research/scripting-runtimes.md`, **NS** = `research/netcode-scale.md`, **TSTL** = TypeScriptToLua.

---

## TL;DR

> **Superseded in part (orchestrator, 2026-11-29):** per human decision **D9**, ViNetwork builds **no** FiveM porting tools —
> the migration-kit / converter / DB-wrapper / facade recommendations (TL;DR item 2 and §E) are withdrawn. FiveM is a
> clean-room *design reference* only. Erratum (red team r3 #17): the Luau integer RFC (PR #269) was opened 2026-10-29 and
> merged 2026-11-20; treat the 'merged 2026-10-29' / 'removed in 0.747' wording below as superseded by ADR-0004 rev 3 F03.


1. **"Run FiveM scripts unchanged" is impossible in practice, and the blocker is the game, not Lua.** About 6,400 GTA V natives make up most of the FiveM client API. GTA VI's native system is [UNKNOWN] (Q-005), and RedM already shows that the same Cfx framework on a different RAGE game does not run FiveM client scripts. In the 13 open-source resources I measured, **6-31 % of client code lines call a GTA V native directly**. Server lines do so only 1-7 % of the time, and many of those hits are Cfx server natives that share a GTA name (§A.4). The portable part is **server logic and the framework API idioms**: events, exports, state bags, threads, commands and DB calls.
2. **Recommendation for D6: a migration kit, not a runtime compat layer.** (a) A `vn migrate cfxlua` codemod (CfxLua to Luau, built on the Rust `full-moon` parser, which already has a `cfxlua` feature). (b) An optional community "cfx-style" facade library that covers framework calls only, never natives. (c) A migration guide. See §E.
3. **The Lua dialect gap is permanent.** Luau decided on **2026-10-29 that it will never add 64-bit integers** and will take no more RFCs for them. The in-progress integer code was removed in 0.747 (2026-11-13). So integers, bitwise operators, `goto`, `<close>` and backtick hashes always need a rewrite. Most of that rewrite can be done mechanically (porting table in §B.3).
4. **CfxLua is MIT and reusable.** `citizenfx/lua` (branch `luaglm-548`, which now reports **Lua 5.4.9**) carries MIT notices from Lua.org, GLM and gottfriedleibniz. FiveM's own Lua-side `Citizen` scheduler (`data/shared/.../scheduler.lua`) is **not** in the LGPL list of the FiveM LICENSE, so it falls under the Take-Two "all rights reserved / Creator Platform License Agreement (CPLA)" default. A clean-room reimplementation is fine. Copying that file is not.
5. **TypeScript to Luau through TSTL exists, but it is not drop-in.** TSTL 1.37.3 (2026-11-24) has a `Luau` target. It builds on the **TS 6.0 compiler API**, not TS 7. I found one bug by reading its compiled source: **for Luau it emits native `&`/`|`/`<<` operators, which Luau cannot parse**. FiveM use of TSTL is marginal: 3 repos, at most 6 stars.
6. **Legal facts (the human decides).** alt:V (2026-02-09) and RAGE:MP (2026-05-25) both cited only Rockstar's position that FiveM is "the only authorized platform … as defined in their Platform License Agreement", acting "at Take-Two's request". **Neither statement mentions API compatibility or copyright in an API.** In API case law, Google v. Oracle (US, 2021) held that reimplementing an API was fair use on its facts, and SAS v WPL (CJEU, 2012) held that functionality and programming languages are not protected by copyright. Neither case touches contract or ToS claims.

---

## A. FiveM scripting today

### A.1 Runtimes
| Runtime | Client | Server | Tag |
|---|---|---|---|
| **CfxLua** (patched Lua 5.4 with LuaGLM) | yes | yes | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/runtimes/lua/). Lua 5.3 was removed 2025-06-24 [CONFIRMED](https://forum.cfx.re/t/removal-of-lua-5-3-support/5335232). The `lua54` manifest key is now "deprecated and unnecessary" [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/resource-manifest/) |
| Lua version actually shipped | the pinned submodule `vendor/lua` points to `citizenfx/lua` branch `luaglm-548`, commit `4b086dc` (2026-09-30, "Merge … 'lua/v5.4' into luaglm-548"), with `LUA_VERSION_RELEASE "9"` | | [CONFIRMED](https://github.com/citizenfx/lua/tree/4b086dc082da96a8e21aaa38ef7c0f4a7697f2a4) via `gh api`. **This corrects RS §C.3, which said 5.4.8** |
| JavaScript | V8 (no Node APIs) | Node.js 16 by default, `node_version '22'` opt-in | [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/resource-manifest/) and RS §B.7 |
| C# | Mono, being replaced by .NET 10 | same | [CONFIRMED] RS §D. Irrelevant under D7 |

### A.2 CfxLua dialect extensions, verified against source
Sources: the `citizenfx/lua` README "Power Patches" section, which documents the flags [CONFIRMED](https://github.com/citizenfx/lua/blob/luaglm-548/README.md), and **the flags FiveM actually compiles in** from `code/vendor/lua.lua` [CONFIRMED](https://github.com/citizenfx/fivem/blob/master/code/vendor/lua.lua). The FiveM docs page itself documents only vectors/quats, backtick hashes and relative paths [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/runtimes/lua/).

| Extension (build flag) | Syntax | Enabled in FiveM | Seen in my 13-repo sample (§A.4) |
|---|---|---|---|
| Vectors / quaternions / matrices as **first-class types** (LuaGLM) | `vector3(x,y,z)`, `vec(...)`, `quat(...)`, `mat(...)`. Swizzles (`v.zyx`), arithmetic, `#v` = magnitude, `v.n` = dimension, immutable | yes (`LUA_GLM_INCLUDE_ALL`) | pervasive in client code |
| Compound assignment (`GRIT_POWER_COMPOUND`) | `+= -= *= /= <<= >>= &= \|= ^=`. No `++`/`--` | yes | 249 lines |
| Safe navigation (`GRIT_POWER_SAFENAV`) | `t?.x?.y` | yes | **0** |
| In-unpacking (`GRIT_POWER_INTABLE`) | `local a,b,c in t` ≡ `local a,b,c = t.a,t.b,t.c` | yes | **0** |
| Set constructors (`GRIT_POWER_TABINIT`) | `{ .a, .b }` ≡ `{ a = true, b = true }` | yes | not measured (rare) [ASSUMED] |
| C-style comments (`GRIT_POWER_CCOMMENT`) | `/* … */` | yes | 0 (strict count) |
| Compile-time Jenkins hashes (`GRIT_POWER_JOAAT`) | `` `adder` `` → integer, sign-extended. Runtime form is `joaat(s [, ignore_casing])` | yes | **≈2,685 literals** (mostly model and weapon names in data tables) |
| `defer` | Docs describe a Ravi-style `defer … end` statement, but **FiveM compiles `GRIT_POWER_DEFER_OLD`**, which is `_G.defer` = `func2close`, a function rather than a statement | function form only | 0 |
| `each` iteration / `__iter` (`GRIT_POWER_EACH`) | `for k,v in each(t)`, plus a to-be-closed 4th value | yes | 13 |
| `__ipairs` metamethod back (`GRIT_COMPAT_IPAIRS`) | | yes | not measured |
| String blobs (`GRIT_POWER_BLOB`) | `string.blob`, `string.blob_pack/unpack` | yes | not measured |
| Extended API (`GRIT_POWER_WOW`) | `table.create(narr,nrec)`, `table.wipe`, `table.clone`, `table.type`, `string.strjoin/strtrim/strconcat` | yes | not measured |
| Other build defines | `LUA_SANDBOX` (trims `ldblib`). **`LUA_NO_BYTECODE` is commented out** | | whether binary chunks are blocked elsewhere is [UNKNOWN] |
| Bundled globals | `json` (dkjson 2.5), `promise` (lua-promises), `msgpack` (lua-MessagePack 0.3.3) | yes | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/runtimes/lua/) |

Standard Lua 5.4 features that ported scripts also use (sample counts): `goto` in 17 of 762 files, `<close>`/`<const>` on 122 lines (ox_inventory uses `local hooks <close> = …`), and integer bitwise operators on about 122 lines (for example `` `FORMAT_STACK_TRACE` & 0xFFFFFFFF ``) [CONFIRMED by grep of the cloned repos; regex counts, so ±noise].

### A.3 Scripting API surface (framework idioms)
| Area | API | Tag |
|---|---|---|
| Threads | `Citizen.CreateThread`, `Citizen.Wait`, `Citizen.SetTimeout`, `Citizen.Await`. All coroutine-based | [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/runtimes/lua/server-functions/) |
| Events | `AddEventHandler`, `RegisterNetEvent` (needed before an event can be triggered over the network), `TriggerEvent`, `TriggerServerEvent`, `TriggerClientEvent` (target `-1` = all), and the `Latent` variants (default 25,000 B/s). The global `source` is "only guaranteed to be valid for the initial event call", and `Wait` resets it | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/working-with-events/triggering-events/), [listening](https://docs.fivem.net/docs/scripting-manual/working-with-events/listening-for-events/). These docs give **no** "never trust the client" guidance [CONFIRMED by absence] |
| Exports | `exports('name', fn)` and `exports.res:name(...)`. Synchronous cross-resource calls | [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/resource-manifest/) |
| State bags | `GlobalState`, `Player(src).state`, `LocalPlayer.state`, `Entity(e).state`. Server writes replicate by default. **By default the owning client may write player and entity bags**, and only `sv_stateBagStrictMode` limits writes to the server. Access is shallow: `state.x.y = …` does not replicate | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/networking/state-bags/) |
| Callbacks | No core primitive. Frameworks add them (`lib.callback` 147 uses, QBCore/ESX callbacks) | [CONFIRMED by grep] |
| NUI | `ui_page`, `SendNUIMessage`, `RegisterNUICallback` (183 uses in the sample). CEF-based [ASSUMED] | manifest key [CONFIRMED] |
| Manifest | `fxmanifest.lua` with `fx_version 'cerulean'`, `game 'gta5'\|'rdr3'\|'common'`, `client_script(s)`/`server_script(s)`/`shared_script(s)` (globs), `files`, `dependencies`, `provide`, `node_version`, `use_experimental_fxv2_oal`… | [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/resource-manifest/) |
| Natives | `natives.json` has **6,416 GTA V entries in 44 namespaces**. `natives_cfx.json` has Cfx natives split by apiset: server/common 260, client/common 146, shared/common 61, client/gta5 408, server/gta5 24, rdr3 29 | [CONFIRMED](https://runtime.fivem.net/doc/natives.json) (downloaded and counted) |

Idiom frequency in the 13-repo sample [CONFIRMED by grep]: `exports` 734, `RegisterNetEvent` 481, `Wait(` 481, `TriggerClientEvent` 452, `MySQL.` 253, `TriggerServerEvent` 218, state bags 196, `CreateThread` 177, `GetPlayers()` 17.

### A.4 Community frameworks: licence, size, client/server split
Licences come from the GitHub API and LICENSE files. Sizes are non-blank, non-comment Lua lines after a shallow clone today. "Native lines" are lines calling a name in `natives.json`. This **over-counts server-side**, because Cfx server natives like `GetEntityCoords` share names with GTA ones. Side is inferred from the directory name (`client/`, `server/`, `shared/`, `config/` …).

| Resource | Licence | Last push | Lua code lines | Client share | Client lines calling a GTA V native | Server lines calling a GTA-named native |
|---|---|---|---|---|---|---|
| ESX Legacy `esx_core` | GPL-3.0 (es_extended LICENSE; GitHub shows "none" at root) | 2026-10-27 | 34,253 | 19 % | 10.6 % | 1.7 % |
| QBCore `qb-core` | GPL-3.0 | 2026-08-25 | 9,620 | 14 % | 30.5 % | 3.6 % |
| Qbox `qbx_core` (`provide 'qb-core'` bridge) | GPL-3.0 | 2026-10-30 | 17,758 | 11 % | 15.5 % | 2.1 % |
| `overextended/ox` (ox_lib, renamed; old URL redirects) | LGPL-3.0 | 2026-11-28 | 7,709 Lua + 6.2k TS | 36 % | 13.5 % | 0.7 % |
| `ox_core` | LGPL-3.0 | 2026-11-18 | 297 Lua (TS-first, 5k TS lines) | 28 % | 1.2 % | 1.0 % |
| `ox_inventory` | GPL-3.0 | 2026-11-05 | 9,505 | 28 % | 10.1 % | 0.9 % |
| `oxmysql` | LGPL-3.0, TS on Node `mysql2` 3.24.5 | 2026-11-26 | (TS) | n/a | n/a | n/a |
| ND_Core | GPL-3.0 | 2026-03-20 | 4,411 | 37 % | 14.7 % | 4.4 % |
| vRP | MIT | 2025-05-15 | (not cloned) | | | |
| Gameplay resources: qbx_police / ambulancejob / garages / vehiclekeys / hud, qb-policejob | GPL-3.0 [ASSUMED for the qbx resources, not checked one by one] | 2026 | 1.2k-7.3k each | **31-88 %** | 6.4-19.9 % | 2.3-7.3 % |
| CommunityOx forks (ox_lib/ox_core/ox_inventory/oxmysql) | LGPL/GPL-3.0 | **archived** 2026-02 to 04 | | | | |

Source: GitHub API and cloned repos [CONFIRMED]. Numbers come from my own regex classifier and carry about ±20 % noise [ASSUMED error bar].

**What fraction is game-agnostic?**
- **Server logic**: 14-61 % of framework code and 7-66 % of gameplay resources. It is mostly CRUD on players, money, jobs and inventory, plus events, exports and SQL. **Logically portable**, but written against sync exports, `GetPlayers()` loops and trusted net events, which ADR-0004 §g forbids at cluster scale.
- **Shared data** (24-65 % of framework lines in qb/qbx/ESX) is mostly GTA V vehicle, weapon, item and ped tables keyed by backtick model hashes. **It is game content, not portable** to GTA VI as written.
- **Client code** is 11-37 % of frameworks and **31-88 % of gameplay resources**. It is a direct native call every 3-16 lines, and the rest is glue around those calls (markers, blips, anims, peds). Treat it as **0 % portable** without a GTA V-to-GTA VI native mapping, which does not exist (Q-005) [ASSUMED].
- Overall estimate: **roughly 30-50 % of a typical FiveM server's own Lua is game-agnostic server logic that can be ported with rewrites, and about 0 % runs unchanged** [ASSUMED, derived from the table].

### A.5 What "run FiveM scripts unchanged" would really require
1. GTA V native semantics on GTA VI. That is [UNKNOWN] (Q-005), and the GTA VI adapter is on hold anyway (D1).
   - Precedent: Cfx itself splits its API into `common` and per-game sets (`gta5`, `rdr3`, `ny`) [CONFIRMED natives_cfx.json apisets]. RedM resources use different natives on the same framework [CONFIRMED by `game 'rdr3'` manifest key]. Even Rockstar's own platform does not run FiveM client scripts on another RAGE game.
2. The CfxLua VM with 64-bit integers and LuaGLM types, so Luau cannot be the default engine for that code (§B).
3. Node.js on the server for oxmysql (`mysql2`) and npm resources. ADR-0004 excludes Node.
4. FiveM's trust model: client-writable state bags, untyped net events, sync exports. This conflicts with AGENTS.md rule 6 and the cluster design.
5. Paid "escrow" or Marketplace resources cannot legally be moved: the CPLA forbids redistributing them "outside of a Custom Server" and forbids reverse-engineering them (§D.3).

### A.6 Prior art for compat shims and converters
| Project | What it does | Tag |
|---|---|---|
| Qbox `qbx_core` | `provide 'qb-core'` plus a `bridge/qb` directory: a **framework-level** facade so QBCore resources run on Qbox | [CONFIRMED] (cloned fxmanifest) |
| NextVM `@nextvm/compat` (LGPL-3.0) | runtime shim exposing ESX/QBCore-shaped exports ("most-used 80 %": player data, money, job, inventory). Read-mostly. Framework events not bridged | [CONFIRMED](https://nextvm-official.github.io/nextvm/concept/compatibility-layer) |
| Cfx forum "FiveM to RedM wrapper" | proposal to override natives so FiveM scripts run on RedM | [CONFIRMED that it exists](https://forum.cfx.re/t/project-fivem-to-redm-wrapper/1362739). Outcome [UNKNOWN] |
| alt:V / RAGE:MP ↔ FiveM | **no** public runtime shim found. Each had its own API. A Rockstar-team "conversion tool" article exists ([rockstarintel](https://rockstarintel.com/new-fivem-conversion-tool-released-by-rockstar-games-owned-team-2/)) but returned HTTP 429 today | [UNKNOWN] contents |

Lesson: shims that worked in practice sit at the **framework layer** (ESX/QBCore object shapes), not the native layer [ASSUMED from the above].

---

## B. Lua dialects

### B.1 Comparison for our needs
| | PUC Lua 5.4.9 / 5.5.1 | CfxLua (citizenfx/lua, LuaGLM) | **Luau 0.748** | LuaJIT 2.1 |
|---|---|---|---|---|
| Status | 5.4.9 is the final 5.4 (2026-08-25, "no further 5.4 releases"). 5.5.1 released 2026-08-03, adding global declarations, named vararg tables, compact arrays, incremental major GC [CONFIRMED](https://www.lua.org/versions.html) | tracks 5.4.9 plus power patches [CONFIRMED §A.1] | weekly releases. 0.748 on 2026-11-20 [CONFIRMED](https://github.com/luau-lang/luau/releases) | rolling, Lua 5.1 semantics [CONFIRMED RS §C.1] |
| Licence | MIT | MIT notices in `lua.h` (Lua.org, GLM, gottfriedleibniz). No root LICENSE file, so GitHub shows none [CONFIRMED](https://github.com/citizenfx/lua/blob/luaglm-548/lua.h) | MIT | MIT |
| Hostile-code sandbox | DIY (`_ENV`, strip `load`/`string.dump`/`debug`…) | DIY. FiveM's `LUA_SANDBOX` trims only `ldblib` [CONFIRMED build file] | designed for it: read-only builtins, no bytecode loading, interrupts [CONFIRMED RS §C.2] | DIY. The FFI is a hole unless removed [ASSUMED] |
| Performance | baseline | baseline, plus native vectors | faster interpreter, opt-in native codegen [CONFIRMED RS §C.2] | fastest (JIT) |
| Types / tooling | none built in (LuaLS annotations) | LuaLS + Cfx stubs [ASSUMED] | gradual types, `luau-analyze`, luau-lsp | none |
| 64-bit integers | yes | yes | **no, permanently** (RFC PR #269 merged 2026-10-29: "We will not be adding a 64-bit Integer Type"; integer code clipped in 0.747) [CONFIRMED](https://github.com/luau-lang/rfcs/pull/269), [0.747 notes](https://github.com/luau-lang/luau/releases) | no (FFI int64 cdata) |
| FiveM portability | high for syntax-free code | 100 % (it is the dialect) | needs a codemod (§B.3) | low |
| Rust host | mlua `lua54`/`lua55` | not packaged. Would need our own `-sys` crate (C, onelua) [ASSUMED effort] | mlua `luau`, `luau-jit` | mlua `luajit` |

**Can a third party reuse CfxLua?** By licence, yes: it is MIT [CONFIRMED notice text]. Whether MIT covers everything is my reading, not legal advice [ASSUMED legal reading]. Practical caveats:
- it is maintained by Cfx.re, a Take-Two subsidiary, so we would depend on a competitor's fork;
- it has no packaged Rust binding;
- adopting it does not give the sandbox properties ADR-0004 needs.
- The upstream `gottfriedleibniz/lua` mirror is also public (pushed 2026-11-18) [CONFIRMED gh API].

### B.2 What Luau already shares with CfxLua, and what breaks
| Feature | CfxLua | Luau | Tag |
|---|---|---|---|
| `+= -= *= /=` | yes | yes (also `//= %= ^= ..=`) | [CONFIRMED](https://luau.org/syntax/) |
| `<<= >>= &= \|=` | yes | **no** | same |
| `continue` | no (uses `goto continue`) | yes (contextual keyword) | same |
| Generalized iteration / `__iter` | `each(t)` + `__iter` | `for k,v in t do` + `__iter` | [CONFIRMED](https://luau.org/compatibility) |
| `const` | `local x <const>` | `const x = …` (contextual) | same |
| Backticks | **Jenkins-hash integer** | **string interpolation**. A bare `` `adder` `` is silently the string "adder", not a hash [ASSUMED: the page does not say whether brace-less backtick strings are legal; training knowledge says they are] | same |
| Integers, `math.type`, `math.tointeger`, `%d` with huge values | yes | no (doubles; exact to 2^53) | [CONFIRMED](https://luau.org/compatibility) |
| `& \| ~ << >>` operators | yes | no, `bit32` (32-bit) | same |
| `goto`, `<close>`, `__gc`, ephemerons, `__pairs`/`__ipairs` | yes | no | same |
| `//`, `utf8`, `string.pack`, `table.move`, `coroutine.close`, yieldable `pcall` | yes | yes | same |
| Native vector type | `vector2/3/4`, `quat`, `mat`, swizzles, `#v` = magnitude | `vector` (3-wide, 4-wide via build flag). No quat or mat. `#v` is an error [ASSUMED] | partly RS §C.4 |
| `?.`, `in`-unpacking, `{ .a }`, `/* */` | yes | no | [CONFIRMED by absence on luau.org/syntax] |

### B.3 Porting table: CfxLua → Luau → codemod
Codemod engine: **`full-moon` 3.0.0 (Rust, MPL-2.0, 2026-10-01)**. It has `cfxlua` and `luau` feature flags, and its test corpus covers compound operators, `?.`, `in`-unpacking, set constructors, C comments, backtick hashes and `each` [CONFIRMED](https://github.com/Kampfkarren/full-moon) (Cargo.toml and `tests/cfxlua_cases`). StyLua exposes the same `cfxlua` feature [CONFIRMED](https://github.com/JohnnyMorganz/StyLua). "Auto" means a pure syntax rewrite. "Auto+flag" means rewrite and emit a review warning.

| # | CfxLua construct | Luau equivalent | Codemod |
|---|---|---|---|
| 1 | `x += 1`, `-=`, `*=`, `/=` | unchanged | Auto (no-op) |
| 2 | `x &= m`, `\|=`, `<<=`, `>>=` | `x = bit32.band(x, m)` … | Auto+flag (32-bit unsigned vs 64-bit signed) |
| 3 | `a & b`, `a \| b`, `~a`, `a ~ b`, `a << n`, `a >> n` | `bit32.band/bor/bnot/bxor/lshift/arshift` | Auto+flag (same reason; `>>` in 5.4 is logical, so map to `rshift`) |
| 4 | `` `adder` `` | numeric literal = sign-extended `joaat("adder")` (fits a double) | **Auto**, plus a flag when the string is a GTA V model or native name, because it means nothing in GTA VI |
| 5 | `joaat(s)` runtime | `vn.hash.joaat(s)` shim | Auto |
| 6 | `a?.b?.c` | `(a and a.b and a.b.c)`, hoisting `a` into a local if it has side effects | Auto (semantics differ only for `false` receivers [ASSUMED]) |
| 7 | `local a, b in t` | `local a, b = t.a, t.b` (temp local if `t` is an expression) | Auto |
| 8 | `{ .a, .b }` | `{ a = true, b = true }` | Auto |
| 9 | `/* c */` | `--[=[ c ]=]` | Auto |
| 10 | `goto continue` with `::continue::` at loop end | `continue` | Auto when the pattern matches. Other `goto`s: Manual |
| 11 | `local x <const> = v` | `const x = v` | Auto |
| 12 | `local h <close> = …` / `_G.defer(fn)` | `pcall` + explicit cleanup (try/finally pattern) | Manual |
| 13 | `for k, v in each(t)` / `__iter` | `for k, v in t` with `__iter` | Auto (the to-be-closed 4th value is dropped, so flag it) |
| 14 | `__ipairs`, `__pairs` metamethods | `__iter` | Manual |
| 15 | `__gc` | host-side destructor (userdata tag) | Manual |
| 16 | `vector3(x,y,z)`, `v.x`, `v + w`, `v * s` | `vector.create(x,y,z)` + a `vn.vec` shim | Auto+flag |
| 17 | `vector2`, `vector4`, `quat`, `mat`, swizzles `v.xy`, `#v` | `vn.vec2/vec4/quat` userdata shim, `vector.magnitude(v)` | Auto with type info, otherwise Manual |
| 18 | `math.tointeger`, `math.type`, `%d` of values > 2^53, `0x7FFF…` literals | number ops / `math.floor` | Manual (flag all) |
| 19 | `table.create(narr, nrec)` | `table.create(narr)` (in Luau the 2nd argument is a fill value [ASSUMED]) | Auto (drop the 2nd argument) |
| 20 | `table.wipe`, `table.clone`, `table.type` | `table.clear`, `table.clone`, shim | Auto |
| 21 | `string.strjoin/strtrim/strconcat`, `string.blob*` | shim / `buffer` library | Auto (shim) / Manual (blob) |
| 22 | `load(bytecode)`, `string.dump`, `io.*`, `os.execute` | not available (sandbox) | Manual / refuse |
| 23 | `Citizen.CreateThread(fn)`, `Wait(ms)`, `SetTimeout` | `task.spawn`, `task.wait` (ADR-0004 §c) via facade | Auto (facade names) |
| 24 | `json`, `msgpack`, `promise` globals | `vn.json`, `vn.msgpack`, a promise shim | Auto (facade) |
| 25 | Any GTA V native call | **none** (Q-005) | Flag only. Never auto |

Estimate: rows 1-11, 13, 16, 19-21, 23 and 24 are mechanical. On the measured sample, the **syntax** work is mostly mechanical, and the bulk of manual effort is **natives (row 25) and trust-model rewrites**, not dialect [ASSUMED].

---

## C. TypeScript in parallel with Lua

### C.1 TypeScriptToLua (TSTL)
| Fact | Tag |
|---|---|
| Latest **1.37.3** (npm, 2026-11-24). MIT. **peerDependency `typescript` 6.0.2**. 1.36.0 was "[Breaking] Upgraded to TypeScript 6.0". It uses the JS compiler API, so it **cannot use TS 7** (no API in 7.0; 7.1 API only in beta, RS §A.1) | [CONFIRMED](https://www.npmjs.com/package/typescript-to-lua) (registry JSON), [CHANGELOG](https://github.com/TypeScriptToLua/TypeScriptToLua/blob/master/CHANGELOG.md) |
| `luaTarget`: `universal` (default), `5.0`, `5.1`, `5.2`, `5.3`, `5.4`, **`5.5`** (since 1.34, "mostly the same as 5.4"), `JIT`, **`Luau`** (since 1.29: emits `continue` and `if … then … else` expressions) | [CONFIRMED](https://typescripttolua.github.io/docs/configuration) plus the `LuaTarget` enum in `src/CompilerOptions.ts` |
| **Luau bitwise bug:** in `dist/transformation/visitors/binary-expression/bit.js` (1.37.3), only Universal/5.0/5.1/JIT/5.2 map to `bit`/`bit32`. **`Luau` falls through to the 5.3+ branch and emits native `&`, `\|`, `<<`, `>>`**, which Luau does not have. That is a load-time parse error | [CONFIRMED] by reading the npm tarball source. Not executed |
| async/await: lualib `__TS__AsyncAwaiter` wraps a **coroutine** in a lualib Promise, and `await` = `coroutine.yield`. Promises resolve **synchronously** (no microtask queue). Async generators and `for await` are unsupported | [CONFIRMED](https://typescripttolua.github.io/docs/caveats), lualib source, CHANGELOG 1.37.0 |
| Source maps: `sourceMapTraceback` rewrites `debug.traceback` to point at TS lines | [CONFIRMED](https://typescripttolua.github.io/docs/configuration) |
| lualib: `luaLibImport` = `inline`/`require`/`require-minimal`/`none`. The full `lualib_bundle.lua` is **88.7 KB** (93 top-level functions, 117 `__TS__*` helpers). It includes `Map`, `Set`, `WeakMap`, `Promise`, `Symbol`, string/array helpers, and **no `RegExp`, no `Date`, no `JSON`** | [CONFIRMED] tarball inspection |
| Declarations for host APIs need `@noSelf` / `@noSelfInFile` / `this: void`. Otherwise TSTL passes a `self` first argument | [CONFIRMED](https://typescripttolua.github.io/docs/advanced/writing-declarations) |
| FiveM usage: `Z3rio/fivem-tstolua` (6★, 2023), `JaRoLoz/tstl-fivem-template` (3★, 2024), `tstl-fivem-natives` (0★). The mainstream FiveM TS templates target V8/Node (`project-error/fivem-typescript-boilerplate`, `overextended/fivem-ts`) | [CONFIRMED] gh search |
| Performance of TSTL output vs hand-written Lua: no primary benchmark found. Overhead is expected in lualib calls (array methods, classes, spread, Map/Set) and near zero for plain arithmetic and loops | [UNKNOWN] / [ASSUMED]. Needs our own benchmark |

### C.2 roblox-ts
TS to Luau, MIT. npm `latest` is **3.0.0 (2024-09-12)**, pinned to TypeScript 5.5.3. The `next` dev builds run to 2026-10-01 [CONFIRMED](https://www.npmjs.com/package/roblox-ts) (registry JSON). It is built around the Roblox runtime (`RuntimeLib`, `@rbxts/*` types) [ASSUMED, training knowledge]. **Not reusable outside Roblox without a fork.** TSTL is the general-purpose option.

### C.3 TS semantics pitfalls when the target is Lua (TSTL)
From the TSTL caveats page [CONFIRMED](https://typescripttolua.github.io/docs/caveats) unless tagged otherwise:
- `null` and `undefined` both become `nil`. Keys holding them vanish. Arrays with holes give a different `.length` (`#`).
- **Truthiness**: `0`, `""` and `NaN` are truthy in Lua. `==` is treated as `===`.
- `Array.sort` is unstable (`table.sort`). `for…in` over arrays is disallowed. The 200-local limit applies.
- Numbers: Luau has doubles only. On 5.4, integer and float subtypes leak (`tostring(10/2)` = `"5.0"`) [ASSUMED]. `>>` is rejected on 5.3+.
- Strings are byte strings: `.length` and indexing are bytes, not UTF-16 units [ASSUMED].
- `Map`/`Set` are lualib classes (insertion order preserved), not native tables [CONFIRMED source]. `Object` key iteration order differs from JS.
- **Async**: TSTL's `await` yields the *current coroutine*. A host API that also yields (for example `task.wait`) inside an async function interleaves with TSTL's own scheduler. That interleaving must be specified and tested [ASSUMED risk].

### C.4 One TS codebase for V8 (server) and Lua (client)?
- **Possible but not free.** The same generated `.d.ts` can serve both if every host function is declared `this: void` (TSTL needs it, and V8 ignores it). The code must stay inside the **intersection subset**: no RegExp, Date, BigInt, async generators or `for await`; no null/undefined distinction; strict booleans; `eqeqeq`; and no reliance on JS number/string semantics. Enforce the subset with an ESLint profile [ASSUMED design].
- **Toolchain split:** V8 code is type-checked with `tsc` 7 and stripped by oxc (ADR-0004 §b). TSTL code compiles through **TS 6.0**. That means two compiler versions, plus a risk that TSTL lags when TS 6 is retired [ASSUMED risk; the TS 6/7 timeline is RS §A.1].
- **Alternative:** V8 `--jitless` on the client (ADR-0004 option A). Full JS semantics, a single engine for TS, but a V8 patch SLA and binary size (RS §B.2; ADR-0004 §a).

---

## D. Legal and licensing facts (facts only: **the human decides**, Q-002)

| # | Fact | Tag |
|---|---|---|
| D.1 | `citizenfx/fivem` LICENSE: "© 2023 Take-Two Interactive Software, Inc. All rights reserved. Use of this software is subject to the Rockstar Games Creator Platform License Agreement". **Only** these paths are LGPL **v2** ("GNU Library General Public License … version 2"): `code/client/{shared,citicore,launcher,common}/`, `code/tools/`, `code/components/citizen-*/`, `code/components/{font-renderer,vfs-core}/`, `code/vendor/*.lua`. GitHub reports `NOASSERTION` | [CONFIRMED](https://github.com/citizenfx/fivem/blob/master/LICENSE) |
| D.2 | The Lua-side Citizen API (`data/shared/citizen/scripting/lua/scheduler.lua`, `deferred.lua`, `natives_loader.lua` …) sits under `data/`, which is **not** on the LGPL list, so the default CPLA terms apply. The C++ Lua host (`code/components/citizen-scripting-lua`) **is** LGPL-2.0. The Lua fork is a separate MIT repo (§B.1) | paths [CONFIRMED] (gh API) · licence consequence [ASSUMED legal reading] |
| D.3 | Creator Platform License Agreement ("Last Updated: Sept. 10 2026", served at fivem.net/terms):<br>• §2.2: no right to "create derivative works based on … the Covered Games via the Creator Services other than as expressly permitted".<br>• "we own all copyrights … to the Covered Games, the elements thereof, and any derivative works based thereon including, without limitation, Creator Content except to the extent you hold any separate intellectual property rights under applicable law in any Creator Content that you create".<br>• Marketplace Content: no redistribution "outside of a Custom Server", no "disassemble, decompile, reverse-engineer".<br>• §2.3: no implying Rockstar endorsement.<br>• §5.2: Rockstar may designate "Unauthorized Service Providers" | [CONFIRMED](https://static.cfx.re/platform-license-agreement-10-sept-2026.pdf) (text extracted locally). The list of "Covered Games" was not extractable: [UNKNOWN] whether GTA VI is in it |
| D.4 | alt:V statement (Discord, 2026-02-09): "Rockstar Games and Take-Two Interactive have made it clear that FiveM is the only authorized multiplayer platform for GTAV … as enshrined in their Platform License Agreement (PLA) … at the request of Take-Two, alt:V will begin a phased shutdown". Dates: 2026-03-02, 05-04, 07-06 | [CONFIRMED, secondary](https://ixbt.games/en/news/2026/02/09/izdatel-gta-v-zakryl-alternativnyi-multipleer-altv-razrabotciki-opublikovali-obrashhenie-na-russkom-iazyke.html) |
| D.5 | RAGE:MP statement (2026-05-25): same wording, "as defined in their Platform License Agreement (PLA) … at Take-Two's request, RAGE: MP will begin a structured shutdown process". Kotaku's coverage mentions no copyright, API, EULA or DMCA claim, and Take-Two did not comment publicly | [CONFIRMED, secondary](https://kotaku.com/take-two-forcing-another-popular-gta-roleplay-multiplayer-platform-to-shut-down-2000699497) (2026-05-26) |
| D.6 | So the stated ground was **being an unlicensed GTA V multiplayer platform**, not API compatibility. Neither platform ran FiveM's API [ASSUMED, training knowledge]. Take-Two's actual legal theory (contract, copyright in the game, DMCA §1201, trademark) is not public | ground as stated [CONFIRMED] · theory [UNKNOWN] |
| D.7 | Google LLC v. Oracle America (US Sup. Ct., No. 18-956, 2021-04-05, 6-2): Google's copying of Java API declarations was **fair use**. The Court assumed, without deciding, that the API was copyrightable | holding [CONFIRMED](https://www.law.cornell.edu/supremecourt/text/18-956) via search summary · "assumed without deciding" [ASSUMED, training] |
| D.8 | SAS Institute v WPL (CJEU C-406/10, 2012-05-02): "The functionality of a computer program and the programming language cannot be protected by copyright". Data file formats are likewise excluded per commentary. Copying manuals or code text is a separate matter | [CONFIRMED, press-release quote via secondary](https://www.scl.org/2436-sas-v-wpl-no-copyright-says-ecj/) |
| D.9 | Risk of re-implementing FiveM's **API names and semantics** in a game-agnostic framework: under D.7 and D.8, low on copyright grounds if clean-room (no copied docs or code, no `data/` Lua) [ASSUMED, not legal advice]. **Higher risks** are trademark/endorsement ("FiveM" / "Cfx" in names, CPLA §2.3), contract claims against contributors who accepted the CPLA, and the platform-exclusivity posture in D.4 and D.5, which a drop-in "FiveM-compatible" pitch sharpens. Re-implementing **GTA V native names** is game-specific and moot without a GTA VI adapter | [ASSUMED] analysis. Flag for the human (legal counsel) |
| D.10 | Licences of what users would bring: ESX, QBCore, Qbox, ox_inventory and ND_Core are GPL-3.0; ox/ox_core/oxmysql are LGPL-3.0; vRP is MIT. GPL code ported into a server is fine for the operator. **Bundling GPL resources into ViNetwork's own SDK or examples would make those parts GPL** (affects Q-014) | licences [CONFIRMED] · effect [ASSUMED] |
| D.11 | `@citizenfx/client` and `@citizenfx/server` typings: ISC, 2.0.38781-1 (2026-11-17). They describe GTA V natives, so they are of little use without a GTA adapter | [CONFIRMED](https://www.npmjs.com/package/@citizenfx/client) |

---

## E. Options and recommendation for D6, plus implications for D5

**D6 options**
| Option | What | Value | Cost and risk |
|---|---|---|---|
| **A. Clean break** | Docs only | cheapest | FiveM developers must rewrite by hand |
| **B. Migration kit (recommended)** | (1) a `vn migrate cfxlua` codemod on full-moon (Rust) implementing the §B.3 Auto rows and emitting a report of Manual and native rows. (2) An optional community `cfx-style` facade over the ViNetwork API for events, exports, state bags, threads, commands and convars, with **typed/validated net events forced on** and no native names. (3) An ESX/QBCore-shaped facade *pattern* doc (NextVM/Qbox precedent). (4) A `MySQL.*`-shaped wrapper over our own DB API (no Node) | ports the 30-50 % that is portable; one-command triage of a resource | about 1 engineer-quarter [INVENTED]. Facade naming must avoid "FiveM"/"Cfx" marks (D.9) |
| **C. Runtime compat host** | A second Lua host (PUC 5.4.9 or the citizenfx/lua MIT fork) running CfxLua unmodified, server-side only, plus the facade | scripts with no natives run as-is | a 4th in-process engine (breaks the ADR-0004 3-engine cap); DIY sandbox; 64-bit integers crossing the IDL; still 0 % for client code; sharpest legal optics (D.9) |

**Recommendation: B.** Revisit C only if all three hold: Q-002 resolves to a licensed or clear posture, GTA VI turns out to expose a GTA V-like native API (Q-005), and demand data shows server-only CfxLua reuse is worth a fourth engine.

**D5 implications**
1. **Lua: Luau is the only Lua host.** The integer decision (2026-10-29) makes the gap permanent, so commit to ADR-0004's "entity IDs ≤ 2^53−1; hashes 32-bit" rule now.
2. **TypeScript: two viable client paths.**
   - (i) V8 jitless, as in ADR-0004.
   - (ii) TSTL → Luau. This reuses the Luau sandbox and has no V8 in the game process, but it needs a patched or forked TSTL (the bitwise bug), a pinned TS 6, the subset lint and our own lualib audit.
   Either way, ship **one generated `.d.ts`** with `this: void` signatures so both emitters accept it, and a `vn-ts-portable` ESLint profile for `shared/` code.
   Suggested order: server TS on V8, client TS on (ii) behind a flag in the first scripting release, and (i) once security-engineer signs off. The runtime-architect decides.
3. **Benchmarks to run before ADR-0004 rev 2 is accepted:**
   - TSTL→Luau vs hand-written Luau vs V8-jitless on three canonical client scripts, measuring CPU per frame and memory;
   - lualib `require-minimal` size per resource.

---

## Corrections to earlier docs
1. RS §C.3 and ADR-0004 say FiveM's CfxLua is **5.4.8**. FiveM's pinned submodule now reports **5.4.9** (merged 2026-09-30) [CONFIRMED §A.1].
2. RS §C.4 lists `?.` and `in`-unpacking as notable porting hazards. Both are **real but unused** in the 13-repo sample (0 hits). The real dialect load is **backtick hashes (≈2,685)**, bitwise/integer code, `goto` (17 files) and `<close>` (§A.2).
3. "`defer`" in FiveM is the **`_G.defer` function** (`GRIT_POWER_DEFER_OLD`), not the `defer … end` statement that the upstream README describes [CONFIRMED build file].
4. ADR-0004 §g says "about 90 % of a FiveM script's surface is GTA V natives [ASSUMED]". Measured: **6-31 % of client lines and 1-7 % of server lines** call natives directly. Client code is still effectively 100 % game-bound through the glue around those calls, and the server is mostly portable. Rephrase §g accordingly.
5. Luau 64-bit integers are **not** coming (RFC reversal, 2026-10-29). Any plan of "wait for Luau integers" is void.
6. `overextended/ox_lib` is now **`overextended/ox`** (the old URL redirects). The CommunityOx forks are **archived**.
7. 04-open-questions Q-013 should point here. The answer is "no runtime compat; migration kit".

## Sources (primary first; all accessed 2026-11-28)
- FiveM: https://github.com/citizenfx/fivem (LICENSE, .gitmodules, code/vendor/lua.lua, data/shared/citizen/scripting/lua/) · https://github.com/citizenfx/lua (luaglm-548 README, lua.h) · https://docs.fivem.net/docs/scripting-manual/runtimes/lua/ · https://docs.fivem.net/docs/scripting-reference/resource-manifest/ · https://docs.fivem.net/docs/scripting-manual/networking/state-bags/ · https://docs.fivem.net/docs/scripting-manual/working-with-events/triggering-events/ · https://docs.fivem.net/docs/scripting-manual/working-with-events/listening-for-events/ · https://docs.fivem.net/docs/scripting-reference/runtimes/lua/server-functions/ · https://runtime.fivem.net/doc/natives.json · https://runtime.fivem.net/doc/natives_cfx.json · CPLA: https://static.cfx.re/platform-license-agreement-10-sept-2026.pdf
- Frameworks (GitHub API and shallow clones): esx-framework/esx_core, qbcore-framework/qb-core, Qbox-project/qbx_core (+ qbx_police, qbx_ambulancejob, qbx_garages, qbx_vehiclekeys, qbx_hud), qbcore-framework/qb-policejob, overextended/{ox, ox_core, ox_inventory, oxmysql}, ND-Framework/ND_Core, vRP-framework/vRP, CommunityOx/* · https://nextvm-official.github.io/nextvm/concept/compatibility-layer
- Lua/Luau: https://www.lua.org/versions.html · https://luau.org/compatibility · https://luau.org/syntax/ · https://github.com/luau-lang/rfcs/pull/269 · https://github.com/luau-lang/luau/releases · https://github.com/Kampfkarren/full-moon · https://github.com/JohnnyMorganz/StyLua
- TS→Lua: https://typescripttolua.github.io/docs/configuration · https://typescripttolua.github.io/docs/caveats · https://typescripttolua.github.io/docs/advanced/writing-declarations · https://github.com/TypeScriptToLua/TypeScriptToLua (CHANGELOG, src/CompilerOptions.ts) · npm registry: typescript-to-lua 1.37.3, roblox-ts, @citizenfx/client · https://github.com/roblox-ts/roblox-ts
- Legal: https://kotaku.com/take-two-forcing-another-popular-gta-roleplay-multiplayer-platform-to-shut-down-2000699497 · https://ixbt.games/en/news/2026/02/09/izdatel-gta-v-zakryl-alternativnyi-multipleer-altv-razrabotciki-opublikovali-obrashhenie-na-russkom-iazyke.html · https://www.law.cornell.edu/supremecourt/text/18-956 · https://www.scl.org/2436-sas-v-wpl-no-copyright-says-ecj/

---

## Report (instruction/01-agents.md format)

## Result
Answered routed questions A to D:
- **(A)** FiveM compatibility: "unchanged" is infeasible. Measured: client code is 6-31 % native-call lines and effectively game-bound, server code 1-7 %. Recommend a migration kit (codemod + facade), not a runtime layer.
- **(B)** Luau only. Its integer gap is now permanent. The 25-row CfxLua→Luau porting table is mostly automatable with full-moon.
- **(C)** TSTL has a Luau target but pins TS 6 and has a Luau bitwise emission bug. One shared `.d.ts` with `this: void` and a portable-subset lint lets a single TS codebase target V8 and Luau.
- **(D)** Licence and legal facts: FiveM is mostly CPLA with LGPL-2.0 islands, the Lua fork is MIT, the shutdowns cited the PLA rather than API copying, and API case law is summarised.
## Changed
/mnt/f/vinetwork/instruction/research/fivem-compat-and-dialects.md (new). Nothing else, as instructed.
## Verified
- Web and primary sources fetched today.
- Shallow-cloned 13 FiveM resources and classified their Lua lines with a script, using native lists downloaded from runtime.fivem.net. Regex-based, about ±20 %.
- Read TSTL 1.37.3 compiled source from the npm tarball. The bitwise bug was found by reading, **not by running** TSTL.
- Extracted CPLA text locally from the PDF.
- No ViNetwork code was built.
## Assumptions / Unknowns
Tagged inline. Not written to 04-open-questions.md because the task restricted writes. For the orchestrator to add:
- the CPLA "Covered Games" list [UNKNOWN];
- Take-Two's legal theory [UNKNOWN];
- whether FiveM blocks binary chunks at runtime [UNKNOWN];
- TSTL vs hand-written Lua performance [UNKNOWN];
- Q-013 answer pointer.
Q-001 is unchanged (no PC date as of the latest coverage). Q-003 and Q-005 are unchanged.
## NEEDS:
NEEDS: chief-architect — D6: accept option B (migration kit, no runtime compat) or escalate option C to the human. Add the Q-013 pointer and the corrections above to ADR-0004 §g.
NEEDS: runtime-architect — Pick the client TS path: V8 jitless, or TSTL→Luau with a patched fork for the Luau bitwise bug and a pinned TS 6. Commission the §E benchmark.
NEEDS: human — Legal (Q-002): would a "cfx-style" API facade or a migration codemod change the risk posture given D.3-D.9? Counsel review recommended before shipping anything named after FiveM/Cfx.
