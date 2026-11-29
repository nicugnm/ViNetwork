// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Emission regression tests for the ADR-0004 patches TP1-TP10 (behaviour is in test/diff).

import assert from "node:assert/strict";
import { test } from "node:test";
import { build, codes, lualib, luau } from "./helpers.mjs";

test("TP1: every bitwise operator is a bit32 call, never a native operator", () => {
    const code = luau("export function f(a: number, b: number): number[] { return [a & b, a | b, a ^ b, ~a, a << b, a >> b, a >>> b]; }");
    for (const fn of ["band", "bor", "bxor", "bnot", "lshift", "arshift", "rshift"]) assert.match(code, new RegExp(`bit32\\.${fn}\\(`));
    assert.doesNotMatch(code, /[^~]~[^=]|<<|>>|\s&\s|\s\|\s/);
});

test("TP1: compound bitwise assignments use bit32", () => {
    const code = luau("let v = 1; v &= 3; v |= 4; v ^= 5; v <<= 1; v >>= 1; v >>>= 1; export { v };");
    assert.equal((code.match(/bit32\./g) ?? []).length >= 6, true);
});

test("TP2: signed results get the ToInt32 wrapper, >>> stays unsigned", () => {
    const signed = luau("export const f = (a: number, b: number): number => a & b;");
    assert.match(signed, /bit32\.bxor\(\s*bit32\.band\([\s\S]*\),\s*2147483648\s*\) - 2147483648/);
    const unsigned = luau("export const f = (a: number): number => a >>> 1;");
    assert.doesNotMatch(unsigned, /2147483648/);
});

test("TP2: operands are reduced with math.fmod(x, 2^32) unless literal or already uint32", () => {
    const code = luau("export const f = (a: number): number => (a | 0) & -1;");
    assert.match(code, /math\.fmod\(\s*a,\s*4294967296\s*\)/);
    assert.match(code, /4294967295/); // -1 folded to ToUint32(-1)
    assert.equal((code.match(/math\.fmod/g) ?? []).length, 1); // the inner a | 0 result is reused raw
});

test("TP2: literal shift counts are masked at compile time", () => {
    const code = luau("export const f = (a: number): number => a << 33;");
    assert.match(code, /bit32\.lshift\([\s\S]*,\s*1\s*\)/);
});

test("TP3: async functions and promises use the audited lualib on the host microtask queue", () => {
    const src = "export async function f(): Promise<number> { await Promise.resolve(1); return 2; }";
    assert.match(luau(src), /__TS__AsyncAwaiter/);
    const lib = lualib(src);
    assert.match(lib, /__vn_microtask/);
    assert.doesNotMatch(lib, /coroutine\.yield\(\)\s*--\s*immediate/);
});

test("TP4: unsupported features fail to compile with VNTS1xxx", () => {
    const cases = {
        VNTS1001: "export const x = 10n;",
        VNTS1002: "export const r = /a+/;",
        VNTS1003: "outer: for (const a of [1]) { for (const b of [2]) { if (a === b) continue outer; } }",
        VNTS1004: "export async function* g(): AsyncGenerator<number> { yield 1; }",
        VNTS1005: "export const d = Date.now();",
        VNTS1006: "export function f(): number { return arguments.length; }",
        VNTS1007: "export const m = import(\"./x\");",
        VNTS1008: "await Promise.resolve(1);",
        VNTS1009: "export const a = [1, , 2];",
        VNTS1011: "const a = [1, 2]; delete a[0]; export { a };",
        VNTS1013: "function dec(_t: unknown, _c: ClassDecoratorContext): void {} @dec export class C {}",
        VNTS1014: "export function f(): void { using x = { [Symbol.dispose]() {} }; void x; }",
        VNTS1015: "export class C { #x = 1; get x(): number { return this.#x; } }",
    };
    for (const [code, source] of Object.entries(cases)) {
        const r = build({ "main.ts": source });
        assert.equal(r.ok, false, `${code}: ${source}`);
        assert.ok(codes(r, "error").includes(code), `${code} not in ${codes(r).join(",")} for ${source}`);
    }
});

test("TP4: null and undefined in array literals are refused (X2)", () => {
    for (const src of ["export const a = [1, null];", "export const a = [undefined, 1];"]) {
        assert.ok(codes(build({ "main.ts": src }), "error").includes("VNTS1009"), src);
    }
});

test("TP4: const, let and allowed globals are not flagged", () => {
    const r = build({ "main.ts": "const a = 1; let b = Math.max(a, 2); b++; export const c = [a, b, Number.isNaN(b), new Map<string, number>().size];" });
    assert.equal(r.ok, true, JSON.stringify(r.diagnostics));
});

test("TP4: a host module of another side is refused", () => {
    const files = { "main.ts": "import { x } from \"@vn/client\"; export const y = x;", "vn.d.ts": "declare module \"@vn/client\" { export const x: number; }" };
    const r = build(files, { side: "sim", types: ["vn.d.ts"] });
    assert.ok(codes(r, "error").includes("VNTS1010"));
    const ok = build(files, { side: "client", types: ["vn.d.ts"] });
    assert.equal(ok.ok, true, JSON.stringify(ok.diagnostics));
    assert.match(ok.contents.get("main.luau"), /require\("@vn\/client"\)/);
});

test("TP5: sort is the audited stable merge sort, not table.sort", () => {
    const src = "export const a = [3, 1, 2].sort((x, y) => x - y);";
    assert.match(luau(src), /__TS__ArraySort/);
    const lib = lualib(src);
    assert.match(lib, /local function merge/);
    assert.doesNotMatch(lib, /table\.sort/);
});

test("TP7: the bundle holds only audited features and the licence header", () => {
    const lib = lualib("export const m = new Map<string, number>([[\"a\", 1]]);");
    assert.match(lib, /^-- SPDX-License-Identifier: MIT OR Apache-2.0\n-- lualib_bundle: generated by vn-tsc/);
    assert.match(lib, /Copyright \(c\) TypeScriptToLua Contributors/);
    assert.match(lib, /SameValueZero|NIL_KEY/); // the audited Map, not upstream's
    assert.doesNotMatch(lib, /SourceMapTraceBack|__TS__Decorate/);
});

test("TP8: % is math.fmod, never Luau's floored %", () => {
    const code = luau("export const f = (a: number, b: number): number => a % b; let c = 7; c %= 3; export { c };");
    assert.match(code, /math\.fmod\(a, b\)/);
    assert.match(code, /c = math\.fmod\(c, 3\)/);
    assert.doesNotMatch(code, /\s%\s/);
});

test("TP9: number formatting goes through the JS algorithm", () => {
    const code = luau("export const f = (n: number, u: unknown): string[] => [`${n}`, \"\" + n, String(n), n.toString(), String(u), `${1e21} ${-0} ${1e-7}`];");
    assert.match(code, /__TS__NumberToString\(n\)/);
    assert.match(code, /__TS__VnToString\(u\)/);
    assert.match(code, /"1e\+21" \.\. " "\) \.\. "0"\) \.\. " "\) \.\. "1e-7"/); // literals formatted at compile time
    assert.doesNotMatch(code, /tostring\(/);
});

test("TP10: more than 64 named imports from one module share one local", () => {
    const names = Array.from({ length: 70 }, (_, i) => `v${i}`);
    const lib = names.map(n => `export const ${n} = 1;`).join("\n");
    const use = `import { ${names.join(", ")} } from "./lib";\nexport const sum = ${names.join(" + ")};`;
    const r = build({ "main.ts": use, "lib.ts": lib });
    assert.equal(r.ok, true, JSON.stringify(r.diagnostics));
    const code = r.contents.get("main.luau");
    assert.equal((code.match(/^local /gm) ?? []).length, 2); // the module table and ____exports
    assert.match(code, /^local ____lib_vn0 = require\("lib"\)$/m);
    assert.match(code, /____lib_vn0\.v69/);
    const few = build({ "main.ts": `import { v0, v1 } from "./lib";\nexport const s = v0 + v1;`, "lib.ts": lib });
    assert.match(few.contents.get("main.luau"), /local v0 = /);
});
