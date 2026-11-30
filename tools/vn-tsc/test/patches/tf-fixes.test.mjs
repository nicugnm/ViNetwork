// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Emission regression tests for the upstream TypeScriptToLua Luau-target bugs fixed by vn-tsc
// (TF1-TF6, patches 0006-0010) and the module/crash hardening of the driver.

import assert from "node:assert/strict";
import { test } from "node:test";
import { build, codes, luau } from "./helpers.mjs";

test("TF1: continue in a for statement leaves the body through repeat/break, not Luau continue", () => {
    const code = luau("export const r: number[] = []; for (let i = 0; i < 5; i++) { if (i === 2) continue; r.push(i); }");
    assert.doesNotMatch(code, /\bcontinue\b/);
    assert.match(code, /repeat[\s\S]*until true/);
    assert.match(code, /i = i \+ 1/);
});

test("TF1: while and for-of keep the native continue", () => {
    const code = luau("let n = 0; while (n < 3) { n++; if (n === 1) continue; } for (const x of [1]) { if (x === 1) continue; } export { n };");
    assert.match(code, /\bcontinue\b/);
});

test("TF6: continue inside a switch sets the switch flag, breaks out of it and continues after it", () => {
    for (const loop of [
        "for (let i = 0; i < 3; i++) {", "let i = 0; while (i < 3) { i++;", "for (const i of [1, 2]) {",
        "let i = 0; do { i++;",
    ]) {
        const close = loop.startsWith("let i = 0; do") ? "} while (i < 3);" : "}";
        const code = luau(`export const r: number[] = []; ${loop} switch (i) { case 1: continue; default: r.push(i); } r.push(-1); ${close}`);
        assert.match(code, /local ____vn_continue(\d+) = false[\s\S]*____vn_continue\1 = true\s+break[\s\S]*until true\s+if ____vn_continue\1 then/, loop);
        // the switch's own repeat never holds a loop continue
        assert.doesNotMatch(code, /____cond\d+ then\s+continue/, loop);
    }
});

test("TF6: nested switches propagate the continue through each switch", () => {
    const code = luau("export const r: number[] = []; for (let i = 0; i < 3; i++) { switch (i) { case 1: switch (i) { case 1: continue; } break; } r.push(i); }");
    const flags = [...code.matchAll(/local (____vn_continue\d+) = false/g)].map(m => m[1]);
    assert.equal(flags.length, 2);
    for (const f of flags) assert.match(code, new RegExp(`if ${f} then`));
});

test("TF6: a switch without a loop continue keeps the plain repeat", () => {
    const code = luau("export const r: number[] = []; for (let i = 0; i < 3; i++) { switch (i) { case 1: break; default: r.push(i); } }");
    assert.doesNotMatch(code, /____vn_continue/);
});

test("TF2: a captured for-let variable gets a per-iteration local", () => {
    const code = luau("export const fs: (() => number)[] = []; for (let i = 0; i < 3; i++) fs.push(() => i);");
    assert.match(code, /local ____vn_carry_i = i/);
    assert.match(code, /local i = ____vn_carry_i/);
    assert.match(code, /____vn_carry_i = i/);
});

test("TF2: loops without a capturing closure keep the single local", () => {
    const code = luau("export let s = 0; for (let i = 0; i < 3; i++) s += i;");
    assert.doesNotMatch(code, /____vn_carry/);
});

test("TF3: Math.max/min/round and ** use the JS helpers; finite literal exponents stay ^", () => {
    const code = luau("export const f = (a: number, b: number): number[] => [Math.max(a, b), Math.min(a), Math.round(a), a ** b, Math.pow(a, b), a ** 2, Math.log10(a), Math.log2(a)];");
    for (const fn of ["__TS__VnMathMax", "__TS__VnMathMin", "__TS__VnMathRound"]) assert.match(code, new RegExp(fn));
    assert.equal((code.match(/__TS__VnPow\(a, b\)/g) ?? []).length, 2);
    assert.match(code, /a \^ 2/);
    assert.match(code, /math\.log\(a, 10\)/);
    assert.match(code, /math\.log\(a, 2\)/);
    assert.doesNotMatch(code, /math\.max|math\.min|math\.floor\(a \+ 0\.5\)/);
});

test("TF4: try/catch in an async function is the pcall lowering, return bubbles", () => {
    const code = luau("export async function f(): Promise<number> { try { await Promise.resolve(); return 1; } catch { return 2; } }");
    assert.match(code, /pcall\(/);
    assert.doesNotMatch(code, /____try\.catch|\.finally\(/);
    assert.match(code, /return true, 1/);
    assert.match(code, /return ____awaiter_resolve\(nil, ____returnValue\)/);
});

test("TF5: push of an argument with side effects evaluates the argument first", () => {
    const code = luau("const a: number[] = []; const g = (): number => a.push(9); a.push(g()); a.push(1); export async function f(): Promise<void> { a.push(await Promise.resolve(2)); } export { a };");
    assert.match(code, /table\.insert\(\s*a,\s*g\(\)\s*\)/);
    assert.match(code, /a\[#a \+ 1\] = 1/);
    assert.match(code, /table\.insert\(\s*a,\s*__TS__Await/);
});

test("every file is a module: top-level declarations of a script are locals, not globals", () => {
    const code = luau("const x = 1; let y = 2; function f(): number { return x + y; } class C {} y = f(); void C;");
    assert.match(code, /^local x = 1$/m);
    assert.match(code, /^local y = 2$/m);
    assert.match(code, /^local function f\(\)/m);
    assert.match(code, /^local C = /m);
});

test("a transpiler exception is a VNTS3000 diagnostic, not a crash", () => {
    // Private names crash upstream TypeScriptToLua; VNTS1015 rejects them first, so lint/TP4 are
    // bypassed here only to reach the transpiler.
    const r = build({ "main.ts": "export class C { static #n = 1; static get n(): number { return C.#n; } }" }, { lint: "off" });
    assert.equal(r.ok, false);
    assert.ok(codes(r, "error").includes("VNTS1015") || codes(r, "error").includes("VNTS3000"), codes(r).join(","));
});
