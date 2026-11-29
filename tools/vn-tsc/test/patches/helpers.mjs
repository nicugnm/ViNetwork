// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Helpers for the vn-tsc regression tests: compile a throw-away project (under $VN_TSC_HOME, never
// the source tree) with the built vn-tsc and look at the Luau or the diagnostics.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { vnTscHome } from "../../scripts/home.mjs";

export const stage = join(vnTscHome(), "stage");
const requireStaged = createRequire(join(stage, "package.json"));
export const { compile, normalizeRequest, RequestError } = requireStaged("./build/vn-tsc/compile.js");
export const cli = join(stage, "build", "vn-tsc", "cli.js");

/** Writes `files` ({ path: text }) into a fresh directory and returns it. */
export function project(files) {
    const base = join(vnTscHome(), "test", "patches");
    mkdirSync(base, { recursive: true });
    const root = mkdtempSync(join(base, "p-"));
    for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true });
        writeFileSync(join(root, rel), text);
    }
    return root;
}

/** Compiles `files`; the first .ts file is the entry unless opts.entries says otherwise. */
export function build(files, opts = {}) {
    const root = project(files);
    try {
        const entries = opts.entries ?? [Object.keys(files).find(f => f.endsWith(".ts") && !f.endsWith(".d.ts"))];
        const request = { v: 1, root, side: opts.side ?? "shared", entries, sourceMaps: opts.sourceMaps ?? false, lint: opts.lint ?? "vn-ts-portable" };
        if (opts.types) request.types = opts.types;
        if (opts.sharedRoots) request.sharedRoots = opts.sharedRoots;
        const { response, contents } = compile(request);
        return { ...response, contents };
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
}

/** Diagnostic codes, optionally of one severity. */
export function codes(result, severity) {
    return result.diagnostics.filter(d => severity === undefined || d.severity === severity).map(d => d.code);
}

/** The Luau of a one-file project (throws with the diagnostics when it does not compile). */
export function luau(source, opts = {}) {
    const r = build({ "main.ts": source }, opts);
    if (!r.ok) throw new Error("does not compile: " + JSON.stringify(r.diagnostics, null, 1));
    return r.contents.get("main.luau");
}

/** The lualib bundle of a one-file project. */
export function lualib(source, opts = {}) {
    const r = build({ "main.ts": source }, opts);
    if (!r.ok) throw new Error("does not compile: " + JSON.stringify(r.diagnostics, null, 1));
    return r.contents.get("lualib_bundle.luau") ?? "";
}
