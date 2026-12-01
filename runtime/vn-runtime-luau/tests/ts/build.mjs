// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Recompiles the TypeScript contract fixtures with the built vn-tsc against the generated typings and writes the
// Luau into out/ and out-service/ (committed; tests/ts_runtime.rs runs them, and fails if they are stale). One
// compile per side, each with its own lualib bundle (vn-tsc includes only the lualib features a program uses): the
// sim fixture (src/sim -> out/) and the service fixtures (src/service: orders, gate -> out-service/).
//
//   node tools/vn-tsc/scripts/build.mjs        # once, builds vn-tsc into $VN_TSC_HOME
//   node runtime/vn-runtime-luau/tests/ts/build.mjs [--check]

import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..", "..", "..", "..");
const { vnTscHome } = await import(join(repo, "tools", "vn-tsc", "scripts", "home.mjs"));
const stage = join(vnTscHome(), "stage");
const requireStaged = createRequire(join(stage, "package.json"));
const { compile } = requireStaged("./build/vn-tsc/compile.js");

const jobs = [
    { side: "sim", entries: ["src/sim/main.ts"], out: "out" },
    { side: "service", entries: ["src/service/orders.ts", "src/service/gate.ts"], out: "out-service" },
];
const check = process.argv.includes("--check");
let stale = false;
const wrote = [];
for (const job of jobs) {
    const request = {
        v: 1,
        root: here,
        side: job.side,
        entries: job.entries,
        types: [join(repo, "sdk", "types", "ts")],
        sourceMaps: false,
        lint: "vn-ts-portable",
    };
    const { response, contents } = compile(request);
    for (const d of response.diagnostics) console.error(`${d.severity} ${d.code} ${d.file}:${d.line}:${d.column} ${d.message}`);
    if (!response.ok) process.exit(1);
    const out = join(here, job.out);
    for (const [path, text] of contents) {
        const target = join(out, path);
        if (check) {
            if (!existsSync(target) || readFileSync(target, "utf8") !== text) {
                console.error(`stale: ${job.out}/${path}`);
                stale = true;
            }
            continue;
        }
        mkdirSync(dirname(target), { recursive: true });
        writeFileSync(target, text);
        wrote.push(`${job.out}/${path}`);
    }
}
if (stale) process.exit(1);
console.log(check ? "ts fixture: up to date" : `ts fixture: wrote ${wrote.join(", ")}`);
