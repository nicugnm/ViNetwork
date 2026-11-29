# Research: scripting runtimes and implementation languages

Author: research-analyst · Date: 2026-11-28 · Routing tier T2 · Status: advisory (architects decide; feeds ADR-0001, ADR-0004, ADR-0006)

Web access worked (WebSearch, WebFetch, plus `curl` against the crates.io, GitHub and raw-file APIs). Every source below was accessed 2026-11-28 unless a different date is given.
Tags: `[CONFIRMED](url)` = verified against the cited source today · `[ASSUMED]` = inference or training knowledge, not verified · `[UNKNOWN]` = not established.
This file contains no leaked GTA VI material. It makes no claims about GTA VI engine internals; those remain Q-001 and Q-005.

---

## TL;DR (decision-relevant)

> **Superseded in part (orchestrator, 2026-11-29):** per human decision **D8**, TypeScript is compiled to Luau on server and
> client; there is no V8 (client or server) at first. Recommendations below about client V8, QuickJS or .NET are historical.


1. **TypeScript is not "built on Rust".** The official TypeScript 7.0 compiler (`tsc`, formerly "Project Corsa" / `typescript-go`) is written in **Go** and shipped 2026-07-08. Much of the *surrounding* toolchain is Rust: SWC, oxc, Rolldown, Rspack and Deno. No version of TypeScript is a runtime. TS always becomes JS that needs a JS engine (V8, QuickJS and so on).
2. **JS engine choice is a ~35-70x performance decision.** On the v8-v7 (Octane-family) suite, V8 with JIT scores 43,897, QuickJS 1,282, QuickJS-NG 643 and Boa 217. That puts V8 at roughly 68x QuickJS-NG and roughly 200x Boa. QuickJS-NG costs about 1.8 MB, V8 adds about 40 MB (gzipped static lib).
3. **Luau is the strongest "Lua" for third-party code.** It has a sandbox by design, interrupts, gradual types, opt-in native codegen and an MIT licence, and mlua supports it. The cost is real: FiveM's CfxLua is Lua 5.4.8, and porting to Luau breaks integers, bitwise operators, `goto`, `<close>`, `__gc`, FiveM backtick hashes (backticks mean string interpolation in Luau), `?.` and `in`-unpacking.
4. **.NET cannot sandbox in-process.** There is no CAS and no AppDomains ([CONFIRMED], Microsoft Learn), so hosted C# is **trusted-code-only**. FiveM itself is moving from Mono to **.NET 10** (announced 2026-07-01).
5. **wasmtime is the only universal in-process sandbox here.** Component model, C API and Winch are Tier 1, WASI 0.3 shipped 2026-06-11, epoch interruption is up to 2-3x cheaper than fuel, and instantiation takes single-digit microseconds with the pooling allocator. WIT is also a strong candidate for the single API IDL (ADR-0006).
6. **Language split (Rust server, C++20 client adapter) is supported by the evidence.** The Rust hooking stack exists (windows-rs, retour, minhook, ilhook, hudhook for DX9/11/12). MSVC C++ class and vtable interop from Rust is still the pain point, and that is exactly where the game adapter lives.
7. **Legal (not my core brief, but blocking): Take-Two had alt:V (Feb 2026) and RAGE:MP (May 2026, full shutdown 2026-08-31) shut down.** It cited FiveM as "the only authorized platform" under its Platform License Agreement. This needs a human decision. See the Corrections section.
8. **Scale (10k-50k players) changes the scripting design more than the engine choice.** Every candidate VM (Lua, Luau, V8 isolate, QuickJS) is single-threaded per state. One script VM cannot drive a 50k-player world, so the script API must be shard-aware (see Implications).

---

## A. TypeScript: native compiler and Rust-based tooling

### A.1 TypeScript 7 ("Project Corsa", microsoft/typescript-go)
| Fact | Tag |
|---|---|
| TypeScript 7.0 released **2026-07-08**, "a native port of TypeScript built in Go". Beta 2026-04-21, RC 2026-06-18. | [CONFIRMED](https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/) |
| Speedups: typically 8-12x on full builds. vscode 125.7 s → 10.6 s (11.9x). Editor time-to-first-error 17.5 s → <1.3 s. New `--checkers`, `--builders`, `--singleThreaded`, rebuilt `--watch`. | [CONFIRMED](https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/) |
| Ships `tsc` via the normal `typescript` npm package, plus an LSP-based language service. **No programmatic API in 7.0**. A new API is planned for 7.1. Vue/Svelte/Astro/MDX/Angular tooling stays on TS 6 (`@typescript/typescript6`, `tsc6`). | [CONFIRMED](https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/) |
| **TypeScript 7.1 beta** (around 2026-10-20) adds a split API (`typescript/sync`, `/async`, `/fs`, `/ast`) and stable `es2026` target/lib. 7.1 stable is not confirmed as of today. | [CONFIRMED](https://devblogs.microsoft.com/typescript/announcing-typescript-7-1-beta/) (beta exists) · stable date [UNKNOWN] |
| typescript-go repo: Go 82% by bytes. Type checking, emit, declaration emit, watch, build mode and incremental are all "done". The repo is archived and development moved to microsoft/TypeScript. | [CONFIRMED](https://github.com/microsoft/typescript-go) · language stats via GitHub API |
| Why Go, not Rust: the team needed a *port*, not a rewrite, for maximum compatibility. Idiomatic Go is structurally close to the existing TS code, and Go gives memory-layout control with GC (Ryan Cavanaugh, 2025-03-05). | [CONFIRMED](https://github.com/microsoft/typescript-go/discussions/411) |
| It is a **compiler/type checker/LSP, not a JS engine**. It does not execute code. | [CONFIRMED] (same sources: emit + type-check + LSP only) |
| Deno can use tsgo for `deno check` behind `--unstable-tsgo`, spawned as a subprocess over IPC. | [CONFIRMED](https://docs.deno.com/runtime/fundamentals/typescript/) |

### A.2 Rust-based TS/JS tooling
| Tool | What it does with TS | Type-checks? | Tag |
|---|---|---|---|
| **SWC** | "Super-fast TypeScript / JavaScript compiler written in Rust", usable as a Rust library. Strips and transpiles TS. | No | [CONFIRMED](https://github.com/swc-project/swc) (Rust 97%). "No type-check" is [ASSUMED] (training knowledge; the README does not claim one) |
| **oxc** | Rust parser/linter/transformer. TS stripping in the transformer pipeline, plus **isolated-declarations `.d.ts` emit "without using the TypeScript compiler"**. | No (transformer) | [CONFIRMED](https://oxc.rs/docs/guide/usage/transformer.html) |
| **Rolldown** | Rust bundler. 1.0 stable around 2026-05. Default bundler in Vite 8 (stable 2026-03-12). | No | [CONFIRMED](https://vite.dev/blog/announcing-vite8) · 1.0 date via [VoidZero](https://voidzero.dev/posts/announcing-rolldown-1-0) |
| **Rspack** | Rust webpack-compatible bundler (Rust ~48% by bytes). | No | [CONFIRMED] GitHub API language stats |
| **Deno** | Rust + V8 + Tokio runtime that runs `.ts` directly (strips via its Rust toolchain, type-checks with bundled tsc or tsgo). `deno_core` 0.413.0 (2026-10-21). | Optional (`deno check`) | [CONFIRMED](https://crates.io/crates/deno_core) |
| **Node.js type stripping** | Uses Amaro, a wrapper around `@swc/wasm-typescript` (**SWC compiled to WASM**). Enabled by default since v23.6.0/v22.18.0, **stable since v24.12.0/v25.2.0**. Erasable syntax only: enums, runtime namespaces, parameter properties and import aliases throw. No `tsconfig`, **no type checking**. `--experimental-transform-types` was removed in v26. | No | [CONFIRMED](https://nodejs.org/download/nightly/v27.0.0-nightly202610259b5d938fad/docs/api/typescript.md), [amaro](https://github.com/nodejs/amaro) |

### A.3 What the user's belief gets right and wrong
- **Wrong:** "new versions of TypeScript are built on Rust". The official compiler, TS 7, is **Go** [CONFIRMED].
- **Wrong (implicit):** TypeScript is not a scripting runtime in any version. ViNetwork still has to embed a **JS engine**. The TS choice and the JS-engine choice are separate decisions.
- **Right:** the fast *transpile/bundle* layer of the ecosystem is largely Rust (SWC, oxc, Rolldown, Rspack, Deno), and even Node's built-in TS support is SWC. For a **Rust server** this is useful: we can strip TS at resource load time **in-process** with `swc` or `oxc` crates, with no Node and no tsc.
- **Practical consequence:** in-process type-checking at load time is not viable. TS 7.0 has no API, and 7.1's is beta and Go-hosted. Type-checking belongs in the SDK/CI/editor (`tsc` 7 + generated `.d.ts`). The server only strips types (oxc/swc) and runs the JS.

---

## B. JS engines to embed

### B.1 Performance and size (one benchmark, same harness)
Source: [ahaoboy/js-engine-benchmark](https://github.com/ahaoboy/js-engine-benchmark), a fork of Mozilla arewefastyet's v8-v7 suite. Results timestamp 2026-11-28, Ubuntu column [CONFIRMED]. The suite is JIT-friendly compute and overstates the gap for FFI-heavy game scripts [ASSUMED].

| Engine | Score (Ubuntu) | Windows score | Size (total) | Notes |
|---|---|---|---|---|
| JavaScriptCore | 46,854 | 72,295 | 74.8 MB | |
| **V8** (16.0) | **43,897** | 76,217 | 71.4 MB (exe 0.95 MB + libs) | |
| Node 27 alpha | 41,553 | 73,052 | 125.5 MB | |
| Deno 2.9.8 | 41,432 | 72,901 | 94.8 MB | |
| SpiderMonkey | 19,648 | 31,599 | 46.9 MB | |
| Hermes 0.12 | 1,512 | 1,708 | 36 MB | interpreter |
| QuickJS (Bellard 2026-06-04) | 1,282 | 2,579 | 5.8 MB | |
| **QuickJS-NG 0.18** | **643** | 1,457 | **1.8 MB** | |
| rquickjs (CLI) | 755 | n/a | 1.5 MB | QuickJS-NG under the hood |
| **Boa 0.22** | **217** | not supported in harness | 35.4 MB | |

Ratios: V8 ≈ **68x** QuickJS-NG, ≈ 34x QuickJS, ≈ **200x** Boa on this suite [CONFIRMED arithmetic on the table above]. Bellard's own page notes QuickJS 2026-06-04 is 42% faster than the previous release on bench-v8 [CONFIRMED via search snippet of bellard.org/quickjs; the bench page itself returned 404 today].

### B.2 V8 from Rust (rusty_v8 / deno_core) and from C++
| Fact | Tag |
|---|---|
| `v8` crate **152.2.0** (2026-08-20). Major version tracks Chrome major every ~4 weeks. The README on `main` reports V8 15.8.62.23 (ahead of the last crate release). | [CONFIRMED](https://crates.io/crates/v8), [README](https://github.com/denoland/rusty_v8) |
| Prebuilt static libs per release, **including `x86_64-pc-windows-msvc`** (`rusty_v8_release_x86_64-pc-windows-msvc.lib.gz`, **≈40 MB gzipped**). A source build takes ~30 min and needs Python 3, libclang ≥21.1 and the Chromium gn/ninja/clang toolchain. | [CONFIRMED](https://github.com/denoland/rusty_v8/releases/tag/v152.2.0) (GitHub release assets API) |
| Heap limits: `CreateParams::heap_limits(initial, max)`, `set_max_old_generation_size_in_bytes`, and so on. Snapshots: `CreateParams::snapshot_blob`. | [CONFIRMED](https://docs.rs/v8/latest/v8/struct.CreateParams.html) |
| `IsolateHandle::terminate_execution()` / `request_interrupt()` are callable **from any thread without a Locker**. This is the watchdog primitive. | [CONFIRMED](https://docs.rs/v8/latest/v8/struct.IsolateHandle.html) |
| `AddNearHeapLimitCallback` exists. Reaching the hard heap limit is otherwise a fatal OOM for the **whole process**, so embedders must raise the limit in the callback and terminate the isolate. | Callback [CONFIRMED](https://v8.github.io/api/head/classv8_1_1Isolate.html) · fatal-OOM behaviour [ASSUMED] (training knowledge; Deno/Cloudflare use this pattern) |
| Isolates are cheap: Cloudflare runs thousands of tenants per process, "each guest cannot take more than a couple megabytes". Strict process isolation costs ~10x CPU. Cloudflare still adds process-level sandboxing (namespaces, seccomp) and a patch gap under 24 h. **An isolate alone is not treated as a sufficient security boundary.** | [CONFIRMED](https://blog.cloudflare.com/mitigating-spectre-and-other-security-threats-the-cloudflare-workers-security-model/) |
| The V8 heap sandbox is enabled by default in 64-bit Chrome with ~1% overhead, but per the V8 team "there are still a number of issues to resolve before it becomes a strong security boundary". It is a build-time flag (`v8_enable_sandbox`). | [CONFIRMED](https://v8.dev/blog/sandbox) |
| From C++: V8's native API is C++ and is what FiveM uses (`vendor/v8/12.4` submodule, components `citizen-scripting-v8client`, `citizen-scripting-v8node`). | [CONFIRMED](https://github.com/citizenfx/fivem) (`.gitmodules`, `code/components` listing) |
| V8 inside a game process: FiveM ships it in the GTA V client process, so it is feasible. Expect JIT W^X page flipping, V8 worker threads and Chromium-toolchain/CRT friction with MSVC. | Feasible: [CONFIRMED] (FiveM) · friction details [ASSUMED] |

### B.3 QuickJS-NG + rquickjs
- QuickJS-NG is an MIT fork of Bellard's QuickJS that revives development. Latest **v0.18.0 (2026-11-01)** [CONFIRMED](https://github.com/quickjs-ng/quickjs).
- `rquickjs` **0.15.0 (2026-11-27)** binds **QuickJS-NG** (git submodule `quickjs-ng/quickjs`) [CONFIRMED](https://github.com/DelSkayn/rquickjs). It provides `Runtime::set_memory_limit` (no effect with custom Rust allocator features) and `set_interrupt_handler` (return `true` raises an uncatchable exception, which gives timeouts) [CONFIRMED](https://docs.rs/crate/rquickjs-core/0.12.0/source/src/runtime/base.rs).
- Reference-counting GC with cycle collection gives deterministic, low-pause memory. Startup is fast, and many runtimes per process are cheap [CONFIRMED rquickjs README feature list]. QuickJS-NG builds on Windows (Windows score in the table above) [CONFIRMED].
- ES support: Bellard QuickJS is advertised as ES2023 [CONFIRMED benchmark repo description]. Exact QuickJS-NG test262 pass rate [UNKNOWN].

### B.4 Boa (pure Rust)
Boa 0.22 (2026-08-28). Self-described "experimental" interpreter. Supports ">90%" of the latest spec. MIT/Unlicense. No JIT [CONFIRMED](https://github.com/boa-dev/boa). It is about 3x slower than QuickJS-NG and 200x slower than V8 on v8-v7 [CONFIRMED table]. **Not production-suitable for gameplay scripts today** [ASSUMED judgement].

### B.5 Hermes / Static Hermes
Hermes V1 became React Native's default engine in RN 0.84 (2026-02-11) [CONFIRMED](https://reactnative.dev/blog/2026/02/11/react-native-0.84). Hermes V1 descends from the `static_h` (Static Hermes) branch [CONFIRMED via search snippet of meta/hermes README]. It is optimised for AOT bytecode and mobile startup, and its v8-v7 score (1,512) is interpreter-class. There is no maintained Rust binding and no documented general-purpose embedding story outside React Native/JSI that I could find [UNKNOWN]. **Not recommended** [ASSUMED judgement].

### B.6 JavaScriptCore
Fastest on Ubuntu in the table (46,854) and runs on Windows [CONFIRMED table]. It has a stable C API, but the C++ internals are not a stable embedding API, there are no mature Rust bindings, and it is a WebKit-tree build [ASSUMED, training knowledge]. **Not recommended**: same speed class as V8 with a worse embedding story.

### B.7 What prior art uses
| Platform | Client JS | Server JS | Tag |
|---|---|---|---|
| FiveM | V8 (ES2017 stdlib, no Node/browser APIs on client) | Customised **Node.js 16** default, **Node 22** opt-in via `node_version '22'` | [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/runtimes/javascript/) + repo components |
| alt:V | V8 | Node.js (js-module v1); js-module-v2 is "client V8, server Node.js" | [CONFIRMED](https://docs.altv.mp/sdk/modules-for-reference.html) |
| RAGE:MP | JS (engine not documented; V8 [ASSUMED]) | Node.js | [CONFIRMED](https://wiki.rage.mp/wiki/RAGE_Multiplayer) (Node) |
| open.mp / SA-MP | none | Pawn (`Server/Components/Pawn`) plus a C API component (`CAPI`) for other languages. Core is C++. | [CONFIRMED](https://github.com/openmultiplayer/open.mp) |

Takeaway: the incumbents give server authors **Node** (npm ecosystem) and client authors **bare V8**. Users will expect npm packages server-side. `deno_core` gives bare V8 only. Node compatibility needs the much heavier `deno_runtime`/`deno` node-compat layer, or embedding libnode as FiveM does [ASSUMED].

---

## C. Lua options

### C.1 Versions
| Option | Status | Tag |
|---|---|---|
| PUC **Lua 5.4.9** (2026-08-25); **Lua 5.5.0** released 2025-12-22, 5.5.1 on 2026-08-03 | maintained | [CONFIRMED](https://www.lua.org/versions.html) |
| **LuaJIT** | "Actively developed and maintained". **Rolling releases, no tarballs/binaries**. v2.1 = production branch, next dev branch "TBA". Lua **5.1** semantics (plus selected 5.2 extensions [ASSUMED]). **GC64 is on by default for x64 in v2.1** (Makefile offers `LUAJIT_DISABLE_GC64`), which removes the old 2 GB process-wide GC heap cap. | [CONFIRMED](https://luajit.org/status.html), [Makefile](https://github.com/LuaJIT/LuaJIT/blob/v2.1/src/Makefile) · 2 GB history [CONFIRMED](https://blog.openresty.com/en/luajit-gc64-mode/) |
| **Luau** 0.748 (2026-11-20). Derived from Lua 5.1, MIT licence, open-sourced 2021-11-03. | very active | [CONFIRMED](https://github.com/luau-lang/luau/releases), [luau.org](https://luau.org/2021/11/03/luau-goes-open-source.html) |

### C.2 Luau: why it fits hostile third-party code
- **Sandbox by design:** `io` and `package` removed. `os` reduced to clock/date/difftime/time, `debug` to traceback/info. `dofile`/`loadfile` removed. **`loadstring` rejects bytecode**, and `string.dump`/`load` are removed. Builtin libraries, the string metatable and globals are **read-only**, with a per-script global table that `__index`es the protected builtins. There is **no `__gc`** (tag-based host destructors instead) [CONFIRMED](https://luau.org/sandbox).
- **Interrupts:** a host interrupt handler is called at function calls and loop iterations, and Roblox uses it as a 10 s watchdog. **Memory limits are not applied by default**, but the host can enforce them through the allocator. OOM is memory-safe but can kill the process if unbounded [CONFIRMED](https://luau.org/sandbox).
- **Performance:** interpreter "noticeably faster than Lua 5.x", can match the LuaJIT *interpreter* on some workloads. Optional native codegen on **x64 and arm64** for explicitly marked functions/modules, with no tracing [CONFIRMED](https://luau.org/performance).
- **Gradual types:** optional annotations with nocheck/nonstrict/strict modes. Roblox moved the **new type solver out of beta** (old solver available through 2026) [CONFIRMED](https://devforum.roblox.com/t/general-release-luau%E2%80%99s-new-type-solver/4084991). Standalone CI analysis is available via `luau-lsp analyze` / `luau-analyze` [CONFIRMED via Chocolatey listing; ASSUMED stable].
- **Syntax extras:** compound assignment (`+= -= *= /= //= %= ^= ..=`), `continue`, if-expressions, **backtick string interpolation**, `//` floor division, native vectors [CONFIRMED](https://luau.org/syntax/).
- **Rust embedding:** `mlua` 0.12.3 features `luau`, `luau-jit`, `luau-vector4` (also `lua51`…`lua55`, `luajit`), MIT. `Lua::sandbox()` and `Lua::set_interrupt()` are **Luau-only**. `set_memory_limit()` works for all versions. Non-Luau versions use `set_hook()` for instruction limits [CONFIRMED](https://docs.rs/mlua/latest/mlua/struct.Lua.html), [repo](https://github.com/mlua-rs/mlua).
- **Adoption outside Roblox:** Remedy's Northlight engine (Alan Wake 2) moved its scripting to Luau [CONFIRMED](https://remedygames.com/article/how-northlight-makes-alan-wake-2-shine). Warframe, Farming Simulator 25 (from LuaJIT) and Second Life's SLua are reported but unverified at primary level [ASSUMED, via Wikipedia](https://en.wikipedia.org/wiki/Luau_(programming_language)).

### C.3 FiveM CfxLua (what users will bring)
- "A modified version of Lua 5.4 is used in FiveM, called CfxLua." It adds Grit-engine patches: **vectors/quaternions as real primitive types** (`vector2/3/4`, `quat`), **backtick compile-time Jenkins hashes** (`` `adder` ``), relative path literals. It bundles `json` (dkjson), `promise`, `msgpack` [CONFIRMED](https://docs.fivem.net/docs/scripting-manual/runtimes/lua/).
- Lua 5.3 removed from FiveM on 2025-06-24, and the 5.4 runtime updated to **5.4.8** [CONFIRMED](https://forum.cfx.re/t/removal-of-lua-5-3-support/5335232).
- Power patches: compound assignment (`+=`, `&=`…), **safe navigation `?.`**, `in`-unpacking (`local a, b in t`), set constructors [CONFIRMED as community-documented via the full-moon CfxLua dialect docs](https://www.mintlify.com/Kampfkarren/full-moon/api/versions/cfxlua). Exact semantics changed in 5.4.8 [CONFIRMED forum].
- `Citizen.CreateThread`/`Citizen.Wait` are coroutine-based: the scheduler uses `coroutine.yield` and `Citizen.CreateThreadNow`, and wake-time logic lives in native code [CONFIRMED partially, scheduler.lua](https://github.com/citizenfx/fivem/blob/master/data/shared/citizen/scripting/lua/scheduler.lua). A loop without `Wait` freezes the game [CONFIRMED](https://docs.fivem.net/docs/scripting-reference/runtimes/lua/functions/Citizen.CreateThread/).

### C.4 What porting typical FiveM Lua to Luau would break
From the [Luau compatibility table](https://luau.org/compatibility) [CONFIRMED] vs CfxLua [CONFIRMED above]:
1. **64-bit integers.** Luau numbers are doubles only. `math.tointeger`, `%d` formatting and integer overflow semantics change. **Native hashes and entity handles above 2^53 lose precision** [ASSUMED impact, depends on our handle design].
2. **Bitwise operators** `& | ~ << >>`: absent in Luau (use `bit32`, 32-bit only).
3. **`goto`**: absent. **`<close>`**: absent. **`<const>`**: absent (Luau has its own `const` form). **`__gc`, ephemeron tables**: absent.
4. **Backtick hash literals** collide with **Luau backtick string interpolation**. This is a silent semantic change, not a parse error, and is the single nastiest porting hazard.
5. CfxLua-only syntax: `?.`, `in`-unpacking, set constructors. All absent in Luau. Compound assignment survives.
6. `vector3(x,y,z)` maps loosely to Luau native `vector` (3-wide, or 4-wide with `luau-vector4`). Constructors, swizzles, quaternions and metamethods need a shim.
7. `load` with bytecode, `string.dump`, `io`, `os.execute`, `package`/`require` semantics: removed or different. Most FiveM scripts don't use these; ESX/QBCore-style frameworks occasionally do [ASSUMED].
8. Coroutine-based `CreateThread`/`Wait` **ports cleanly**: Luau has coroutines, and mlua `async` works with Luau [CONFIRMED mlua README].

Estimate: most gameplay scripts port with a mechanical codemod (`full-moon` already parses CfxLua) plus a `bit32`/vector shim. Integer-dependent and backtick-hash code needs manual review [ASSUMED].

---

## D. C# / .NET hosting

| Fact | Tag |
|---|---|
| **.NET 10 is LTS** (released 2025-11-11, latest patch 10.0.15 on 2026-11-10). **.NET 11 (STS) released 2026-11-10**. Both supported to 2028-11-14. .NET 8 and 9 reached end of support 2026-11-10. | [CONFIRMED](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core) |
| **No in-process sandbox:** "Creating more app domains isn't supported, and there are no plans to add this capability". CAS "is no longer treated as a security boundary". Microsoft says to use OS boundaries (processes, containers, user accounts). | [CONFIRMED](https://learn.microsoft.com/en-us/dotnet/core/porting/net-framework-tech-unavailable) |
| Hosting: `hostfxr`/`nethost`. Rust crate **netcorehost 0.22.0** (2026-07-26) wraps them: `initialize_for_runtime_config` → `get_delegate_loader_for_assembly` → `get_function_with_unmanaged_callers_only`. | [CONFIRMED](https://github.com/OpenByteDev/netcorehost), [crates.io](https://crates.io/crates/netcorehost) |
| Hot reload: collectible `AssemblyLoadContext`. **Unload is cooperative, not forced**. Any thread on a resource's frames, static or GC-handle reference, or `RegisteredWaitHandle` keeps it alive. Leaks are debugged with WinDbg+SOS. C++/CLI not supported, ReadyToRun code ignored in collectible ALCs. | [CONFIRMED](https://learn.microsoft.com/en-us/dotnet/standard/assembly/unloadability) |
| NativeAOT: fully AOT-compiled, no JIT, so no runtime assembly loading. That rules it out for hot-reloadable *resources*, though it suits trusted host-side tools. | [ASSUMED] (training knowledge) |
| Prior art: **FiveM** C# was Mono. A new runtime **based on .NET 10 replacing Mono** was announced 2026-07-01 (old API kept), and the Enhanced docs say "Mono was replaced by .NET". **alt:V** coreclr-module (C++ host + C# runtime). **RAGE:MP** C# "bridge" plugin on .NET Core. | [CONFIRMED](https://forum.cfx.re/t/development-update-2-fivem-for-gtav-enhanced/5412576), [FiveM docs](https://docs.fivem.net/docs/developers/legacy-vs-enhanced/), [alt:V](https://docs.altv.mp/sdk/modules-for-reference.html), [RAGE wiki](https://wiki.rage.mp/wiki/ServersideCSharpFAQ) |
| FiveM's old Mono "sandboxing removed a lot of system packages", breaking many NuGet packages. That is the trade-off of DIY API-surface sandboxing. | [CONFIRMED (forum, secondary)](https://forum.cfx.re/t/new-c-runtime-update-going-on/5413465) |

**Conclusion:** hosted CoreCLR is **trusted-code-only** (server operator's own code). Untrusted C# means C# compiled to WASM (section E) or running in a separate OS process.

---

## E. WebAssembly (wasmtime and alternatives)

| Fact | Tag |
|---|---|
| wasmtime **51.0.0** (2026-11-20). Tier 1: **component model**, `component-model-async`, **C API**, **Winch** (baseline compiler), memory64, GC proposal, **`x86_64-pc-windows-msvc`**. Threads are Tier 2. | [CONFIRMED](https://docs.wasmtime.dev/stability-tiers.html), [crates.io](https://crates.io/crates/wasmtime) |
| **WASI 0.3.0 released 2026-06-11** (native async: `async func`, `stream<T>`, `future<T>`; `wasi:io` gone). **Wasmtime ≥46 enables WASI 0.3 and component-model-async by default**. 0.2 components still run. WASI 1.0 planned late 2026 / early 2027. | [CONFIRMED](https://wasi.dev/releases/wasi-p3) · 1.0 plan via search snippet [ASSUMED] |
| Interruption: **fuel** is deterministic but instrumentation is "somewhat expensive". **Epoch interruption** is faster ("up to 2-3x") but non-deterministic. Use fuel only where determinism matters (e.g. replay). | [CONFIRMED](https://docs.rs/wasmtime/latest/wasmtime/struct.Config.html) |
| Instantiation: pooling allocator + copy-on-write images + `InstancePre`. Maintainers report "low single-digit microseconds" per instantiation with pooling, and a `wasmtime serve` throughput jump of 5,984 → 34,981 req/s with pooling enabled. | Techniques [CONFIRMED](https://docs.wasmtime.dev/examples-fast-instantiation.html) · µs figures [CONFIRMED as maintainer statements, Zulip/GitHub; not an official benchmark](https://bytecodealliance.github.io/zulip-archive/stream/206238-general/topic/Component.20model.20.26.20instantiation.20time.html) |
| Memory limits per store via `ResourceLimiter` / `StoreLimits` (bounded linear memory, tables, instances). | [ASSUMED] (training knowledge; API long-standing) |
| **C/C++ embedding:** the C API ships `component.h/.hh`, `component/{func,instance,linker,val,types}.h/.hh`, `wasi.hh`, `async.h`, so a C++ host can load components. | [CONFIRMED](https://github.com/bytecodealliance/wasmtime/tree/main/crates/c-api/include/wasmtime) (directory listing) |

**Guest languages for components**
| Language | Toolchain | Maturity / cost | Tag |
|---|---|---|---|
| Rust | `wit-bindgen` 0.63.0 | first-class | [CONFIRMED](https://crates.io/crates/wit-bindgen) |
| C/C++ | `wit-bindgen` + `wasm-tools` (+ wasi-sdk) | good | [CONFIRMED](https://component-model.bytecodealliance.org/language-support.html) |
| JS/TS | `jco` 1.42.0 → **ComponentizeJS 0.24.0** → **StarlingMonkey (SpiderMonkey)**. "**Experimental**", engine embedding "**around 8 MB**" per component, interpreter inside WASM (no JIT) | slow and large but truly sandboxed | [CONFIRMED](https://github.com/bytecodealliance/ComponentizeJS) |
| Python | `componentize-py` 0.25.1 | works, large | [CONFIRMED](https://github.com/bytecodealliance/componentize-py) · size [ASSUMED] |
| C# | **componentize-dotnet** (NativeAOT-LLVM from dotnet/runtimelab + WASI SDK) | experimental, since NativeAOT-LLVM is a runtimelab branch | [CONFIRMED](https://component-model.bytecodealliance.org/language-support/building-a-simple-component/csharp.html) · "experimental" [ASSUMED from runtimelab status] |
| Go | **componentize-go** (`//go:wasmexport`) | newer than TinyGo path | [CONFIRMED](https://component-model.bytecodealliance.org/language-support/building-a-simple-component/go.html) |

**Wasmer** 7.5.0 (2026-10-01) [CONFIRMED](https://crates.io/crates/wasmer) is an alternative runtime, but its component-model/WASI 0.3 alignment with the Bytecode Alliance stack is weaker [ASSUMED]. **Recommend wasmtime.**

---

## F. Rust vs C++ for this domain

### F.1 Windows game-process work in Rust (client side)
| Crate | State | Tag |
|---|---|---|
| `windows` 0.62.2 / `windows-sys` 0.61.2 (Microsoft's official projection) | mature | [CONFIRMED](https://crates.io/crates/windows) |
| `retour` 0.3.1 (2025-09-11): detours with trampolines, x86/x64, MSVC CI. `static_detour!` needs nightly, `GenericDetour` is stable. **No injection**, and no EIP relocation of running threads. | usable, slow cadence | [CONFIRMED](https://github.com/Hpmason/retour-rs) |
| `minhook` 0.9.0 (2025-12-14), `ilhook` 2.3.0 (2025-10-31), `dll-syringe` 0.18.2 (injection) | usable | [CONFIRMED](https://crates.io/crates/minhook) (crates.io API) |
| `hudhook` 0.9.3 (2026-09-08): Dear ImGui overlays for **DX9, DX11, DX12, OpenGL 3** (no Vulkan), MIT | usable | [CONFIRMED](https://github.com/veeenu/hudhook) |
| `imgui` (imgui-rs) 0.12.0, **last release 2024-05**, stale; `dear-imgui-rs` 0.23.0 (2026-11-22) is the active alternative | caution | [CONFIRMED](https://crates.io/crates/imgui) |
| `cef` 158.0.0 (2026-11-27), CEF bindings for Rust | young | [CONFIRMED](https://crates.io/crates/cef) |
| `cxx` 1.0.205: safe Rust↔C++ bridge for a "regime of commonality", with std strings/vectors/`UniquePtr` | mature | [CONFIRMED](https://cxx.rs/) |
| `autocxx` 0.31.0: docs say "no longer actively maintained" | avoid | [CONFIRMED](https://google.github.io/autocxx/) |
| `cbindgen` 0.29.4, `bindgen` 0.73.2 | mature | [CONFIRMED](https://crates.io/crates/bindgen) |

**Pain point:** a game adapter must call into, and hook, **MSVC-compiled C++ classes it did not write**. That means `thiscall`/MS x64 member-call ABI, vtable slot indices, multiple inheritance, RTTI, SEH and `std::` layouts of a specific MSVC STL version. `cxx` targets *your own* C++ through generated shims and does not model foreign inheritance or virtual dispatch. In Rust this becomes hand-written `#[repr(C)]` vtable structs and `extern "thiscall"`/`"system"` fn pointers, all `unsafe` [ASSUMED, training knowledge; the cxx page does not mention inheritance/virtuals, CONFIRMED by absence]. This is the strongest argument for keeping the **adapter and hooks in C++20**, as AGENTS.md already says.

### F.2 Rust server ecosystem
`tokio` 1.54.1, `quinn` 0.11.12 (QUIC), `mlua` 0.12.3, `deno_core` 0.413.0 / `v8` 152.2.0, `rquickjs` 0.15.0, `wasmtime` 51.0.0, `sqlx` 0.9.1, `netcorehost` 0.22.0. All released in the last ~4 months [CONFIRMED crates.io API]. Every scripting option in this report has a maintained Rust host binding. The C++ side has equivalents (sol2/LuaBridge for Lua, V8 native, wasmtime C/C++ API, hostfxr native). Neither language blocks any runtime choice [ASSUMED for the C++ libraries].

### F.3 Prior-art core languages
- **FiveM:** C++ 61%, JavaScript 31%, TypeScript 3%, C# 3% by bytes. Vendors **`citizen_enet`** (an ENet fork), V8 12.4, libnode, Lua and GLM [CONFIRMED](https://github.com/citizenfx/fivem) (GitHub languages API, `vendor/` listing, `.gitmodules`). *Note for network-architect: the user's ENet idea has direct FiveM precedent.*
- **alt:V:** C++ core and cpp-sdk; JS module (V8/Node), C# module (C++ host + .NET runtime) [CONFIRMED](https://docs.altv.mp/sdk/modules-for-reference.html).
- **open.mp:** C++ (~99% by bytes), Pawn component, C API component [CONFIRMED](https://github.com/openmultiplayer/open.mp).
- **RAGE:MP:** closed source. C++ core [ASSUMED].

---

## G. Hot reload and sandboxing per engine

| Engine | Unit of isolation | Kill runaway code | Memory cap | Hot reload | Security boundary strength |
|---|---|---|---|---|---|
| **V8 isolate** (rusty_v8) | isolate (own heap), or context within an isolate | `terminate_execution()` from any thread [CONFIRMED] | `heap_limits` + near-heap-limit callback, else process OOM [CONFIRMED/ASSUMED] | drop isolate/context, re-create from snapshot (ms-scale) [ASSUMED] | good but **not sufficient alone** per V8 team and Cloudflare. Needs fast patching and ideally an OS sandbox [CONFIRMED] |
| **QuickJS-NG** (rquickjs) | `Runtime` | interrupt handler → uncatchable exception [CONFIRMED] | `set_memory_limit` [CONFIRMED] | drop runtime (µs-ms) [ASSUMED] | C codebase, smaller attack surface than V8, less fuzzed [ASSUMED] |
| **Luau** (mlua) | `lua_State` + per-script env | `set_interrupt` [CONFIRMED] | allocator limit (`set_memory_limit`) [CONFIRMED] | re-load chunk into fresh env/state [ASSUMED] | designed for hostile code. Read-only builtins, no bytecode loading, fuzzed [CONFIRMED] |
| **PUC Lua 5.4/5.5** | `lua_State` + `_ENV` | debug hook (`set_hook`) with per-instruction-count cost [CONFIRMED API] | allocator limit [CONFIRMED] | as above | DIY: must strip `load`/bytecode, `string.dump`, `io`/`os`/`debug`, metatable escapes yourself [ASSUMED] |
| **wasmtime** | `Store` per instance | epoch (cheap) or fuel (deterministic) [CONFIRMED] | `ResourceLimiter` [ASSUMED] | re-instantiate (µs with pooling) [CONFIRMED-ish] | strongest in-process option. Memory-safe guest, Cranelift fuzzed [ASSUMED] |
| **.NET CoreCLR** | collectible `AssemblyLoadContext` | **no safe forced abort** (no `Thread.Abort` in .NET Core [ASSUMED]) | none per-ALC [ASSUMED] | cooperative unload, leak-prone [CONFIRMED] | **none** in-process [CONFIRMED]. Trusted code only |

---

## Implications for ViNetwork

Recommendations for runtime-architect and chief-architect. These are options, not decisions; each needs an ADR.

1. **Language split: keep the AGENTS.md split.** That means Rust for the server, protocol and tooling, and C++20 for the client injection, hooks and game adapter. Rust can still be used client-side for *non-adapter* parts (net client, script hosts) behind a C ABI if the team wants one net/runtime codebase on both ends. The adapter's foreign-MSVC-class interop is the part where C++ clearly wins. (Feeds ADR-0001.)
2. **Scripting tiers (option A, recommended).**
   - **Tier "sandboxed default": Luau** via mlua (server) / Luau C++ API (client). Third-party resources, typed via Luau annotations, native codegen for hot paths. Ship a **CfxLua→Luau codemod + `bit32`/vector shim** and document the 8 breakages in C.4.
   - **Tier "JS/TS": V8** via rusty_v8 (server) / V8 C++ (client, like FiveM). TS is stripped in-process with **oxc or swc** at resource load (Rust, no Node). Type-checking via `tsc` 7 in the SDK/CI against generated `.d.ts`. One isolate per resource (or per trust domain), watchdog via `terminate_execution`, heap caps + near-limit callback. Defer full Node compatibility (npm) to a separate ADR: it costs ~100 MB and a big attack surface.
   - **Tier "any language, hostile-safe": wasmtime components.** Epoch interruption, pooling allocator, `ResourceLimiter`. Rust/C/C++/Go guests are first-class. JS-in-WASM (ComponentizeJS, ~8 MB, interpreter) and C#-in-WASM (componentize-dotnet) are experimental fallbacks.
   - **Tier "trusted operator code": .NET 10 LTS** via netcorehost, server-only, documented as *no sandbox*. Hot reload via collectible ALC with leak detection.
   - **Option B (simpler):** Luau + wasmtime only, with JS/TS as WASM. Lowest attack surface, but JS performance is about 30-70x lower than V8 and incumbents' JS users would balk.
   - **Option C (max compat):** PUC Lua 5.4 + Node (libnode) + .NET, i.e. FiveM's model. Best script portability, worst sandboxing; it contradicts AGENTS.md rule 6 for third-party code.
3. **QuickJS-NG (rquickjs) as a niche, not the main JS engine.** Good for tiny, many, short-lived contexts (UI glue, config scripts, per-player sandboxes on the client), at 1.8 MB with deterministic GC. Too slow (≈68x below V8) for heavy server gameplay.
4. **Reject:** Boa (experimental, ≈200x slower), Hermes/Static Hermes (no general embedding story), JavaScriptCore (embedding friction), LuaJIT as the default (5.1 semantics, rolling releases, no sandbox design, and it doesn't help FiveM 5.4 portability).
5. **IDL (ADR-0006): evaluate WIT as the single source of truth.** It already generates Rust/C/C++/Go/JS/Python/C# guest bindings and wasmtime host bindings. Lua, Luau and V8 bindings plus `.d.ts` would be our own generator from the same WIT. This avoids inventing a bespoke `.idl` [ASSUMED fit, needs a spike].
6. **Scale (10k-50k players) constrains the script API more than the engine choice.**
   - All of these VMs are single-threaded per state [CONFIRMED by design: V8 isolate needs a Locker per thread; Lua/Luau states are not thread-safe ([ASSUMED])]. One gameplay VM cannot own 50k players, so **script hosts must be per shard/zone process**. Cross-shard interaction needs async events, not synchronous calls into entities owned elsewhere.
   - **No per-player-per-tick script callbacks in the API.** At 50k players × 30 Hz that is 1.5 M VM entries per second. Even at about 100 ns to 1 µs per native↔script transition [ASSUMED order of magnitude] that is 0.15-1.5 CPU-seconds per second before any work. The API should be event-driven and batched (spatial queries returning arrays, components updated in bulk).
   - **Entity handles must be stable, opaque and shard-migratable.** No raw pointers, no FiveM-style small ints reused across zones. They must also fit in a double (≤2^53) if Luau is a target, or be a userdata type.
   - **Global "world" scripts** (economy, chat, admin) should run in a separate service process talking to shards over the internal bus, not inside a shard VM.
   - This belongs to network-architect and runtime-architect jointly. Flag as an ADR-0003/0004 coupling.
7. **Untrusted code on the *client*** (server-pushed resources): same Luau/V8/wasmtime choice. A V8 renderer-class vulnerability inside a game process means RCE on players' PCs, so the client should prefer Luau + wasmtime for server-downloaded code, with V8 opt-in [ASSUMED risk assessment; security-engineer to review].

---

## Corrections to the user's / orchestrator's assumptions

1. **"New versions of TypeScript are built on Rust": incorrect.** TypeScript 7.0 (2026-07-08) is a **Go** port. Rust powers the *ecosystem* transpilers and bundlers (SWC, oxc, Rolldown, Rspack, Deno), and Node's built-in TS stripping is SWC compiled to WASM. Either way, **TypeScript needs a JS engine at runtime**. Choosing "TypeScript" does not choose a runtime.
2. **"Lua" is four different languages for our purposes:** PUC 5.4/5.5, LuaJIT (5.1), Luau (5.1-derived, sandboxed, typed) and CfxLua (FiveM's patched 5.4.8). The baseline architecture's "Lua 5.4 (default)" should be revisited. Luau is better for hostile third-party code. Lua 5.4 is better only for FiveM script portability.
3. **"C# (.NET hosted or WASM)" (AGENTS.md / 02-architecture.md):** hosted .NET **cannot** be sandboxed in-process [CONFIRMED, Microsoft]. It must be labelled trusted-only, or C# must go through WASM (experimental) or a separate process.
4. **FiveM's C# is no longer "Mono"** in current builds. It is moving to .NET 10 (2026-07-01 announcement). Prior-art notes elsewhere that say "FiveM (Mono)" are outdated.
5. **"QuickJS or V8: ADR" (02-architecture.md):** the gap is ≈68x on compute benchmarks, not a small trade-off. V8 for heavy server JS, QuickJS-NG only for lightweight contexts.
6. **ENet:** FiveM vendors an ENet fork (`citizen_enet`) [CONFIRMED], so the user's instinct has precedent. Whether ENet suits 10k-50k players per world is network-architect's question. This report does not validate that scale.
7. **Legal context changed materially in 2026. Escalate to the human (Q-002).**
   - alt:V announced shutdown in Feb 2026 at Take-Two's request (end of support 2026-07-06) [CONFIRMED, secondary press](https://ixbt.games/en/news/2026/02/09/izdatel-gta-v-zakryl-alternativnyi-multipleer-altv-razrabotciki-opublikovali-obrashhenie-na-russkom-iazyke.html).
   - RAGE:MP announced on 2026-05-25 a "structured shutdown process" at Take-Two's request, with full shutdown 2026-08-31, quoting "FiveM is the only authorized platform for GTA V multiplayer modding, as defined in their Platform License Agreement" [CONFIRMED, Kotaku 2026-05-26](https://kotaku.com/take-two-forcing-another-popular-gta-roleplay-multiplayer-platform-to-shut-down-2000699497).
   - Rockstar mod guidelines posted around 2026-09-10 reportedly restrict multiplayer mods to Rockstar's "official licensed Creator Platform" (Cfx.re) or a direct licence. [UNVERIFIED at primary level: only secondary coverage](https://tech-insider.org/rockstar-gta-6-mod-policy-8-rules-2026/), and Rockstar's support page timed out today.
   - Two of the four prior-art platforms named in our own mission statement were shut down by the IP holder this year. That bears directly on ViNetwork's viability for GTA VI and on vision.md's "ready to pivot" clause.
8. **GTA VI PC:** as of the latest coverage found, GTA VI was dated 2026-11-19 for PS5/Xbox Series only, with **no PC version announced** [CONFIRMED as secondary reporting](https://www.pcgamer.com/no-gta-6-pc-release-announced). Whether the console launch actually happened on that date was not verified today [UNKNOWN]. Q-001 stays open, and nothing in this report depends on it.

---

## Sources (primary first)
- TypeScript 7.0: https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/ · 7.1 beta: https://devblogs.microsoft.com/typescript/announcing-typescript-7-1-beta/ · repo: https://github.com/microsoft/typescript-go · Why Go: https://github.com/microsoft/typescript-go/discussions/411
- Node TS: https://nodejs.org/download/nightly/v27.0.0-nightly202610259b5d938fad/docs/api/typescript.md · https://github.com/nodejs/amaro
- oxc: https://oxc.rs/docs/guide/usage/transformer.html · SWC: https://github.com/swc-project/swc · Vite 8: https://vite.dev/blog/announcing-vite8 · Rolldown: https://voidzero.dev/posts/announcing-rolldown-1-0 · Deno TS: https://docs.deno.com/runtime/fundamentals/typescript/
- rusty_v8: https://github.com/denoland/rusty_v8 · https://docs.rs/v8/latest/v8/struct.IsolateHandle.html · https://docs.rs/v8/latest/v8/struct.CreateParams.html · V8 API: https://v8.github.io/api/head/classv8_1_1Isolate.html · V8 sandbox: https://v8.dev/blog/sandbox · Cloudflare: https://blog.cloudflare.com/mitigating-spectre-and-other-security-threats-the-cloudflare-workers-security-model/
- Benchmarks: https://github.com/ahaoboy/js-engine-benchmark · QuickJS-NG: https://github.com/quickjs-ng/quickjs · rquickjs: https://github.com/DelSkayn/rquickjs · Boa: https://github.com/boa-dev/boa · Hermes V1: https://reactnative.dev/blog/2026/02/11/react-native-0.84
- Lua: https://www.lua.org/versions.html · LuaJIT: https://luajit.org/status.html · Luau: https://luau.org/sandbox · https://luau.org/performance · https://luau.org/compatibility · https://luau.org/syntax/ · Remedy: https://remedygames.com/article/how-northlight-makes-alan-wake-2-shine · mlua: https://github.com/mlua-rs/mlua · https://docs.rs/mlua/latest/mlua/struct.Lua.html
- FiveM: https://docs.fivem.net/docs/scripting-manual/runtimes/lua/ · https://docs.fivem.net/docs/scripting-manual/runtimes/javascript/ · https://forum.cfx.re/t/removal-of-lua-5-3-support/5335232 · https://forum.cfx.re/t/development-update-2-fivem-for-gtav-enhanced/5412576 · https://docs.fivem.net/docs/developers/legacy-vs-enhanced/ · https://github.com/citizenfx/fivem
- alt:V: https://docs.altv.mp/sdk/modules-for-reference.html · RAGE:MP: https://wiki.rage.mp/wiki/RAGE_Multiplayer · open.mp: https://github.com/openmultiplayer/open.mp
- .NET: https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core · https://learn.microsoft.com/en-us/dotnet/core/porting/net-framework-tech-unavailable · https://learn.microsoft.com/en-us/dotnet/standard/assembly/unloadability · https://github.com/OpenByteDev/netcorehost
- wasmtime: https://docs.wasmtime.dev/stability-tiers.html · https://docs.rs/wasmtime/latest/wasmtime/struct.Config.html · https://docs.wasmtime.dev/examples-fast-instantiation.html · WASI 0.3: https://wasi.dev/releases/wasi-p3 · components: https://component-model.bytecodealliance.org/language-support.html · ComponentizeJS: https://github.com/bytecodealliance/ComponentizeJS
- Rust client: https://github.com/Hpmason/retour-rs · https://github.com/veeenu/hudhook · https://cxx.rs/ · https://google.github.io/autocxx/ · crates.io API for all version numbers
- Legal context (secondary): https://kotaku.com/take-two-forcing-another-popular-gta-roleplay-multiplayer-platform-to-shut-down-2000699497 · https://ixbt.games/en/news/2026/02/09/izdatel-gta-v-zakryl-alternativnyi-multipleer-altv-razrabotciki-opublikovali-obrashhenie-na-russkom-iazyke.html · https://tech-insider.org/rockstar-gta-6-mod-policy-8-rules-2026/

---

## Report (instruction/01-agents.md format)

## Result
Researched sections A-G (TS 7 / Rust TS tooling, JS engines, Lua/Luau/CfxLua, .NET hosting, wasmtime/WASI, Rust vs C++ client tooling, hot reload and sandboxing) with primary sources dated 2026-11-28. Main correction: TypeScript 7 is Go, not Rust, and TS still needs a JS engine. Recommended four scripting tiers: Luau default, V8 for JS/TS with oxc/swc stripping, wasmtime components for hostile any-language code, .NET 10 trusted-only. Flagged that 10k-50k players forces shard-aware, event-driven script APIs. Also surfaced 2026 Take-Two shutdowns of alt:V and RAGE:MP as a blocking legal item.
## Changed
/mnt/f/vinetwork/instruction/research/scripting-runtimes.md (new)
## Verified
Web sources fetched today. Crate and release versions pulled live from the crates.io and GitHub APIs. No code built or benchmarks run locally. The benchmark numbers are third-party.
## Assumptions / Unknowns
Tagged inline. Not added to 04-open-questions.md because this task restricted writes to this file. The orchestrator should add: QuickJS-NG test262 rate [UNKNOWN], TS 7.1 stable date [UNKNOWN], Rockstar Sept-2026 guideline text [UNVERIFIED], GTA VI console launch status [UNKNOWN].
## NEEDS:
NEEDS: chief-architect — Legal escalation to the human (Q-002/ADR-0010): Take-Two had alt:V (Feb 2026) and RAGE:MP (shutdown 2026-08-31) shut down, citing FiveM's exclusive Platform License Agreement. Does ViNetwork proceed, change scope (e.g. standalone/mock showcase), or seek a licence?
NEEDS: network-architect — The 10k-50k target requires per-shard script hosts and async cross-shard events. Please define the shard/zone ownership and entity-handle model so runtime-architect can make the script API shard-aware (ADR-0003 ↔ ADR-0004 coupling).
NEEDS: runtime-architect — Decide scripting tiers (Option A/B/C above) and whether WIT becomes the API IDL (ADR-0004, ADR-0006). Decide whether server JS needs Node/npm compatibility (cost ≈100 MB and attack surface) or bare V8 is enough.
NEEDS: security-engineer — Review client-side execution of server-pushed V8 code inside the game process vs Luau/wasmtime-only for downloaded resources.
