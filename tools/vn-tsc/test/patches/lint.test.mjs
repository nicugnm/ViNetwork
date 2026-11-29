// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The vn-ts-portable lint profile (src/lint.ts): every rule fires on its pattern and stays quiet
// on the portable spelling.

import assert from "node:assert/strict";
import { test } from "node:test";
import { build, codes } from "./helpers.mjs";

const fires = (code, source, severity, opts) => {
    const r = build({ "main.ts": source }, opts);
    assert.ok(codes(r, severity).includes(code), `${code} expected for ${source}, got ${codes(r).join(",") || "none"}`);
};
const quiet = (code, source, opts) => {
    const r = build({ "main.ts": source }, opts);
    assert.ok(!codes(r).includes(code), `${code} unexpected for ${source}: ${JSON.stringify(r.diagnostics)}`);
};

test("VNTS2001 strict-boolean-expressions (X1)", () => {
    for (const src of [
        "export const f = (n: number): number => (n ? 1 : 2);",
        "export const f = (s: string): boolean => !s;",
        "export function f(n: number): void { if (n) return; }",
        "export function f(n: number): number { while (n) n--; return n; }",
        "export const f = (n: number, m: number): number => n || m;",
        "export function f(): number { let n = 0; n ||= 5; return n; }",
        "export function f(): number { let n = 1; n &&= 0; return n; }",
        "export const f = <T>(v: T): boolean => (v ? true : false);",
    ]) fires("VNTS2001", src, "error");
    for (const src of [
        "export const f = (n: number): number => (n !== 0 ? 1 : 2);",
        "export const f = (b: boolean, o?: { x: number }): boolean => b && o !== undefined;",
        "export function f(o: { x: number } | undefined): number { if (o) return o.x; return 0; }",
        "export function f(): number | undefined { let n: number | undefined; n ??= 5; return n; }",
    ]) quiet("VNTS2001", src);
});

test("VNTS2002 no-null (X2) is a warning", () => {
    fires("VNTS2002", "export const x: string | null = null;", "warning");
    quiet("VNTS2002", "export const f = (x: string | undefined): boolean => x == null;");
});

test("VNTS2003 eqeqeq (X12) is a warning, nullish checks allowed", () => {
    fires("VNTS2003", "export const f = (a: unknown, b: unknown): boolean => a == b;", "warning");
    quiet("VNTS2003", "export const f = (a: unknown): boolean => a != undefined;");
});

test("VNTS2004 order-dependent iteration (X10) is a warning", () => {
    fires("VNTS2004", "export const f = (o: Record<string, number>): string[] => Object.keys(o);", "warning");
    fires("VNTS2004", "export function f(o: Record<string, number>): void { for (const k in o) void k; }", "warning");
    quiet("VNTS2004", "export const f = (o: Record<string, number>): number => Object.keys(o).length;");
    quiet("VNTS2004", "export const f = (o: Record<string, number>): string[] => Object.keys(o).sort();");
});

test("VNTS2005 max-locals (X14) warns at 150", () => {
    const body = Array.from({ length: 160 }, (_, i) => `const v${i} = ${i};`).join(" ");
    fires("VNTS2005", `export function f(): number { ${body} return v0; }`, "warning");
});

test("VNTS2006 restrict-plus-operands", () => {
    fires("VNTS2006", "export const f = (a: unknown, b: number): unknown => (a as number | string) + b;", "error");
    quiet("VNTS2006", "export const f = (a: number, b: string): string => a + b;");
});

test("VNTS2007 no-host-import-in-shared", () => {
    const files = {
        "shared/a.ts": "import { x } from \"@vn/sim\"; export const y = x;",
        "vn.d.ts": "declare module \"@vn/sim\" { export const x: number; } declare module \"@vn/shared\" { export const z: number; }",
    };
    const r = build(files, { side: "sim", sharedRoots: ["shared"], types: ["vn.d.ts"], entries: ["shared/a.ts"] });
    assert.ok(codes(r, "error").includes("VNTS2007"), codes(r).join(","));
    const ok = build({ ...files, "shared/a.ts": "import { z } from \"@vn/shared\"; export const y = z;" },
        { side: "sim", sharedRoots: ["shared"], types: ["vn.d.ts"], entries: ["shared/a.ts"] });
    assert.ok(!codes(ok).includes("VNTS2007"), JSON.stringify(ok.diagnostics));
});

test("VNTS2008 no-nullable-array-element (X2, X11)", () => {
    fires("VNTS2008", "export const a: (number | undefined)[] = [];", "error");
    fires("VNTS2008", "export function f(xs: Array<string | null>): number { return xs.length; }", "error");
    fires("VNTS2008", "export const t: [number, string?] = [1];", "error");
    quiet("VNTS2008", "export const a: number[] = []; export const m = new Map<string, number | undefined>();");
});

test("lint off disables the profile but not TP4", () => {
    const r = build({ "main.ts": "export const f = (n: number): number => (n ? 1 : 2); export const r = /x/;" }, { lint: "off" });
    assert.ok(!codes(r).includes("VNTS2001"));
    assert.ok(codes(r).includes("VNTS1002"));
});
