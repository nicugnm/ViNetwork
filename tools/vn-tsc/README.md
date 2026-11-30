# vn-tsc: TypeScript to Luau

`vn-tsc` compiles ViNetwork TypeScript to Luau for every side (`client`, `sim`, `service`; `shared` code
is compiled into them). One VM family, Luau, runs it on servers and clients (D8, ADR-0004 §b, contracts
§5.17). It is a pinned fork of TypeScriptToLua 1.37.3 on TypeScript 6.0.2 plus an audited lualib. Node is
needed **at build time only**; nodes and clients never run Node (contracts §5.6).

| Path | What |
|---|---|
| `vendor/` | the TypeScriptToLua 1.37.3 npm tarball (byte-identical to the registry), its MIT licence, `provenance.json` |
| `patches/` | the fork: strict unified diffs on the tarball's `dist/` JavaScript, applied in `series` order |
| `lualib/` | the audited lualib: `features.json` lists upstream features kept byte for byte, ViNetwork replacements (`*.luau`) and dropped features |
| `src/` | the driver: request protocol, confined compiler host, TP4 checks (`portability.ts`), the `vn-ts-portable` lint (`lint.ts`), plugin, digests |
| `scripts/` | `build.mjs` (stage, `npm ci --ignore-scripts`, provenance check, patch, lualib, digests), `test.mjs`, `check-licences.mjs`, `patch.mjs` |
| `digests.lock.json` | the pinned toolchain digests `vn verify` accepts |
| `test/patches/` | emission and lint regression tests (`node --test`), one or more per patch and rule |
| `test/diff/` | the differential suite (cases, Node's recorded output, golden Luau) |
| `runner/` | `vn-tsc-runner` (workspace crate, bin `vn-tsc-run`): runs vn-tsc output on mlua's Luau |

## Build and test

```sh
node tools/vn-tsc/scripts/build.mjs          # -> $VN_TSC_HOME/stage/build/vn-tsc/cli.js
node tools/vn-tsc/scripts/test.mjs           # licences, regression tests, determinism, golden, Node vs Luau
cargo test -p vn-tsc-runner                  # Luau side on the committed golden output (no Node needed)
node tools/vn-tsc/scripts/check-licences.mjs --sbom
```

`VN_TSC_HOME` defaults to `~/.cache/vinetwork/vn-tsc`; nothing is written into the source tree (the build
refuses a `VN_TSC_HOME` inside it). The build fails when the built toolchain's digests differ from
`digests.lock.json`; after a reviewed change to `vendor/`, `patches/`, `lualib/`, `src/` or the lockfile, run
`build.mjs --update-lock` and commit the new lock. Requirements: Node 22 LTS (`engines`), npm, and cargo for
the Luau side of `test.mjs` (or `VN_TSC_RUNNER=<path of vn-tsc-run>`).

`vn-tsc-run --bundle <dir> [--plain] [--interrupts N] [--timeout-ms MS] [--memory BYTES] <module id>...` runs
each module in a fresh sandboxed VM on its own thread. CPU is bounded twice: an interrupt count (deterministic)
and a wall-clock deadline (default 10 s), because Luau never calls the interrupt inside a C builtin: a loop of
slow builtins ends on the clock, and a single builtin call that outlives the deadline by 1 s is abandoned with an
error (T4code-24; `runner/tests/sandbox.rs`).

npm (D10, ADR-0004 §b.6): `.npmrc` sets `ignore-scripts`, exact pins and the lockfile; `package-lock.json`
pins every package by sha512; `check-licences.mjs` fails on any licence outside the D10 allow-list (the
`deny.toml` list), any source other than registry.npmjs.org or the vendored tarball, and any install script.
Current set: 17 packages, MIT, ISC (graceful-fs), BSD-3-Clause (source-map), Apache-2.0 (typescript).

## Provenance

`vendor/provenance.json` records the tarball's registry URL, sha512 integrity, sha256 and size, and the
upstream tag `v1.37.3` and commit. `build.mjs` checks the tarball against it and that the lockfile pins the
same integrity and TypeScript 6.0.2. The tarball is never modified; the fork is the tarball plus `patches/`.

## The patches

ADR-0004 TP1-TP10, plus TF1-TF6: upstream Luau-target bugs found by the differential suite (to be offered
upstream; ids proposed for the ADR). Every patch is a strict diff (each hunk's old text must occur exactly
once) and has regression tests in `test/patches/` and behavioural cases in `test/diff/`.

| Id | Where | Status |
|---|---|---|
| TP1 bitwise via `bit32` | `0001` | done |
| TP2 ToInt32/ToUint32 results, exact operand conversion | `0001` | done; NaN operands rely on the hardware double→int64 conversion [ASSUMED x86-64/AArch64] |
| TP3 async on host microtasks, FIFO at entry end | lualib `Promise`, `Await`, `Promise*` | done in the lualib (`__vn_microtask`, spec job order, thenable and userdata host-promise adoption); the host's `vn.Promise` and `VnError` types are the runtime's (pending) |
| TP4 unsupported features fail to compile | `src/portability.ts` (VNTS1xxx) | done |
| TP5 stable sort | lualib `ArraySort` | done |
| TP6 inline array helpers (LM4) | — | **not done** (performance only; gate of ADR-0004 §b.5 (a)) |
| TP7 audited, trimmed lualib | `lualib/`, `0004`, plugin VNTS3001 | done |
| TP8 `%` → `math.fmod` | `0002` | done |
| TP9 JS Number-to-String | `0003`, lualib `NumberToString`, `VnToString`, `NumberToFixed` | done |
| TP10 >64 named imports share one local | `0005` | done |
| TF1 `continue` in `for` skipped the incrementor (infinite loop) | `0006` | done |
| TF2 `for (let ...)` closures shared one local; now per-iteration copies when captured | `0006` | done |
| TF3 `Math.max/min/round/pow`, `**`, `Math.log10/log2` differ from JS | `0007`, lualib `VnMath*`, `VnPow` | done |
| TF4 try/catch in async functions reordered jobs (promise-chain lowering); pcall lowering on Luau | `0008` | done |
| TF5 `arr.push(x)` computed the slot before `x` (await, side effects) | `0009` | done |
| TF6 `continue` inside a `switch` only left the switch (rest of the loop body ran; a later `break` acted as continue) on every loop kind; now a per-switch flag continues the loop after the switch (T4code-15) | `0010` | done |

The driver also forces module semantics for every file (`moduleDetection: force`; otherwise TSTL makes the
top-level declarations of a file without import/export globals shared across modules), turns any transpiler
exception into a VNTS3000 diagnostic, and copies a source's first-line SPDX expression into its Luau module.

## Audited lualib (TP7)

`lualib/features.json`: 92 upstream features kept byte for byte from the tarball, 25 ViNetwork features, 7
dropped (decorators, `using`, language extensions, `SourceMapTraceBack`). Replacements and why:
`Promise*`/`Await` (TP3), `ArraySort`/`ArrayToSorted` (TP5), `NumberToString`/`NumberToFixed`/`VnToString`/
`ArrayJoin`/`Error`/`Number`/`ParseInt` (TP9, JS spellings and ToString), `StringTrim*`/`VnWhitespace` (JS
whitespace set), `Map`/`Set` (the audit found upstream iteration stops when the current entry is deleted or at
a `false` key, and NaN/undefined keys throw; ours use SameValueZero keys and survive mutation during
iteration), `VnMath*`/`VnPow` (TF3). Code using a feature outside this set fails with VNTS3001.

## Diagnostics

| Code | Meaning |
|---|---|
| `TS<n>`, `TSTL<n>` | TypeScript 6.0.2 and TypeScriptToLua errors (TSTL also rejects e.g. `var`, `new Array(n)`, `Math.hypot`, `Math.cbrt`, `Number.isSafeInteger`, `String.prototype.lastIndexOf`/`at`) |
| VNTS1001-1015 | TP4: BigInt, RegExp literals, labels, async generators/`for await`, globals outside the dialect (Date, JSON, console, timers, ...), `arguments`, `import()`/`import.meta`, top-level await, holes/null/undefined in array literals, another side's host module, `delete arr[i]`, decorators, `using`, `#private` names |
| VNTS2001-2008 | the `vn-ts-portable` lint (below) |
| VNTS3000 | the transpiler failed on an unsupported construct |
| VNTS3001 | needs a lualib feature outside the audited set |
| VNTS3002 | output would include Lua not compiled from the resource's TypeScript |
| VNTS3003 | a source outside the resource root, or the module (1 MB) / side (16 MB) cap |
| VNTS3004 | output contains the absolute resource path (non-deterministic) |

### The `vn-ts-portable` lint profile (ADR-0004 §b.2, §b.3)

Errors fail the build, warnings are reported. `lint: "off"` disables the profile, never TP4.

| Code | Rule | Severity | Row |
|---|---|---|---|
| VNTS2001 | strict-boolean-expressions (conditions, `!`, `&&`/`||` left operands, `||=`/`&&=`) | error | X1 |
| VNTS2002 | no-null | warning | X2 |
| VNTS2003 | eqeqeq (nullish checks allowed) | warning | X12 |
| VNTS2004 | no order-dependent key iteration (`for...in`, `Object.keys/values/entries` unless `.length`/`.sort`) | warning | X10 |
| VNTS2005 | max-locals at 150 | warning | X14 |
| VNTS2006 | restrict-plus-operands (`+` picks `..` or `+` statically) | error | — |
| VNTS2007 | no-host-import-in-shared (only relative imports and `@vn/shared`) | error | §c |
| VNTS2008 | no array or tuple element type admitting `undefined`/`null` | error | X2, X11 |

## How `vn build` and `vn verify` call vn-tsc

The interface is a versioned JSON protocol (`src/protocol.ts`, version 1) over the command line:

```sh
node $VN_TSC_HOME/stage/build/vn-tsc/cli.js compile --request request.json --out <dir>   # JSON response on stdout
node .../cli.js verify --request request.json --expect response.json [--bundle <dir>]   # JSON report on stdout
node .../cli.js toolchain                                                              # versions, digests, pinned
```

Exit status: 0 ok; 1 diagnostics with errors, or a verify mismatch; 2 usage or request error; 3 the running
toolchain is not the pinned one (refused unless `--allow-unpinned`, which `vn build` and `vn verify` never pass).
`vn-tsc build --root ... --side ... --entry ...` is the same compile from flags for people.

**Request** (validated as untrusted input; unknown fields are refused): `{ "v": 1, "root": <absolute resource
directory>, "side": "client"|"sim"|"service"|"shared", "entries": [<root-relative .ts files>], "types":
[<.d.ts files or directories: @vinetwork/types and the generated @gen/* typings>], "sharedRoots":
[<root-relative shared directories>], "sourceMaps": true, "lint": "vn-ts-portable" }`. The compiler host reads
only the root, the declaration inputs, TypeScript's lib files and the audited lualib.

**Response**: `{ "v": 1, "ok", "side", "entry": <module id>, "toolchain": { "digests": { "vn_tsc",
"typescript", "lualib", "types" }, "pinned" }, "files": [{ "path", "module", "sha256", "bytes" }],
"diagnostics": [{ "severity", "code", "file", "line", "column", "message" }] }`. Paths are root-relative with `/`;
module ids are paths without `.luau`, `/` replaced by `.` (dots in path segments become `_`); the side's
lualib is `lualib_bundle.luau` (module `lualib_bundle`). Diagnostics are sorted; output is deterministic.

**`vn build`** (per resource, per side in the manifest):
1. `toolchain` must report `pinned: true`;
2. write the request and run `compile --out <side dir>`; fail the build on `ok: false`;
3. record in the manifest, per side, the four digests (`vn_tsc`, `typescript`, `lualib`, `types`) and each
   file's `sha256`;
4. compile every emitted chunk with the pinned Luau compiler under the §h caps (this is `vn build`'s own step,
   so Luau's 200-local and 255-register limits fail the build, X14);
5. bundle the Luau source and source maps, never bytecode.

**`vn verify`** (on the operator's build machine, from the publisher's source):
1. the running toolchain must be the pinned one (`toolchain`, exit 3 otherwise) and its digests must be ones
   the operator accepts; unknown lualib or toolchain digests are refused;
2. run `verify --request <the build's request> --expect <the manifest's response> --bundle <shipped side dir>`;
   it recompiles and requires the same toolchain and declaration digests, the same file set and byte-identical
   files, and that the shipped files equal the recompile;
3. on `ok: true`, write the operator-signed attestation into `resources.lock` (that step is `vn verify`'s).

### The vn-tsc host contract (what a Luau host must provide)

`vn-tsc-runner` implements it for tests and `runtime/vn-runtime-luau` for production (there, a `.ts` manifest
entry selects the generated prelude's promise mode: `async func` host calls and `sleep` return host promises that
settle from the job queue; `runtime/vn-runtime-luau/tests/ts_runtime.rs` runs vn-tsc output compiled against
`sdk/types/ts`):
- `require(id)` resolves module ids from the bundle only (no filesystem), runs each module once as source text
  (bytecode refused), caches its return value (`true` if none) and refuses cycles; `@vn/*`, `@gen/*` and
  `@plugin/*` ids are the host's own modules (vn-tsc leaves them unresolved);
- `__vn_microtask(job)` queues `job`; the host calls each job with no arguments, in FIFO order, at the end of
  every entry (event handler, timer, call), including jobs queued by jobs, under the entry's budget (TP3, X13);
- the Luau libraries `bit32`, `math`, `string`, `table`, `utf8`, `coroutine` (`pcall` must be yieldable: TF4)
  and `buffer`;
- calling convention: with `noImplicitSelf`, functions declared in project and declaration files take no `self`;
  callbacks typed by the TypeScript lib (`Promise`, array methods) take `self` first; host promises are tables
  or userdata with `then(self, onFulfilled, onRejected)` that call `onFulfilled(nil, value)`.

## The differential suite (ADR-0004 §b.4)

`test/diff/cases/*.ts` are shared TypeScript programs that write lines with `out(line)` (`harness.d.ts`).
`test.mjs` compiles them once with TypeScript for Node (preload `harness.node.cjs`) and once with vn-tsc,
runs both, and fails on any difference from `cases/<name>.out`, which holds **Node's** output
(`--update-expected` rewrites it from Node only). `test/diff/golden/` is the committed vn-tsc output; `test.mjs`
fails when vn-tsc no longer produces it byte for byte (`--update-golden` after review), and `cargo test -p
vn-tsc-runner` runs it against the `.out` files without Node. `test/diff/dialect/*.ts` pin documented
divergences (X2, X3, X12) on Luau against hand-written `.out` files. Inputs cover −0, NaN, ±Infinity,
2^31/2^32/2^53 neighbourhoods, subnormals, multi-byte UTF-8 and the X rows; cases include bitwise hashes, `%`,
number formatting, parsing, Math, stable sort, promise and async job order, Map/Set order and mutation,
classes and errors, control flow, loops with closures and TP10 imports.

Known limits: one Node (22.16.0) and one platform (Linux x86-64, glibc) verified so far; transcendental Math
functions come from the host libm on Luau and fdlibm in V8, so last-ulp differences are possible on inputs
the suite does not cover [ASSUMED equal on the covered inputs, checked]; `toFixed` relies on an exact C `%f`
[ASSUMED for glibc, musl, UCRT; the suite checks it per CI host]; ADR-0004 asks for `tsc` 7 on the Node side,
which has no programmatic API yet (F08), so TypeScript 6.0.2 emits the Node side (ES2022, types stripped).
