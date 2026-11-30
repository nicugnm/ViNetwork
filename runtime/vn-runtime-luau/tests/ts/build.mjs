// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Recompiles the TypeScript contract fixture with the built vn-tsc against the generated typings and writes the
// Luau into out/ (committed; tests/ts_runtime.rs runs it, and fails if it is stale).
//
//   node tools/vn-tsc/scripts/build.mjs        # once, builds vn-tsc into $VN_TSC_HOME
//   node runtime/vn-runtime-luau/tests/ts/build.mjs [--check]

import { mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..", "..", "..", "..");
const { vnTscHome } = await import(join(repo, "tools", "vn-tsc", "scripts", "home.mjs"));
const stage = join(vnTscHome(), "stage");
const requireStaged = createRequire(join(stage, "package.json"));
const { compile } = requireStaged("./build/vn-tsc/compile.js");

const request = {
    v: 1,
    root: here,
    side: "sim",
    entries: ["src/sim/main.ts"],
    types: [join(repo, "sdk", "types", "ts")],
    sourceMaps: false,
    lint: "vn-ts-portable",
};
const { response, contents } = compile(request);
for (const d of response.diagnostics) console.error(`${d.severity} ${d.code} ${d.file}:${d.line}:${d.column} ${d.message}`);
if (!response.ok) process.exit(1);
const check = process.argv.includes("--check");
const out = join(here, "out");
let stale = false;
for (const [path, text] of contents) {
    const target = join(out, path);
    if (check) {
        if (!existsSync(target) || readFileSync(target, "utf8") !== text) {
            console.error(`stale: ${path}`);
            stale = true;
        }
        continue;
    }
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, text);
}
if (stale) process.exit(1);
console.log(check ? "ts fixture: up to date" : `ts fixture: wrote ${[...contents.keys()].join(", ")}`);
