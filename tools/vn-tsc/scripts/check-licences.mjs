// SPDX-License-Identifier: MIT OR Apache-2.0
//
// npm dependency gate for vn-tsc (D10, ADR-0004 b.6): every package in package-lock.json must
//   - carry an SPDX licence expression satisfied by the D10 allow-list (the same list as deny.toml);
//   - come from registry.npmjs.org or the vendored tarball, with a sha512 integrity pin;
//   - have no install scripts that would run (npm runs none: .npmrc ignore-scripts=true; listed);
// and, when the staged install exists, the installed package.json must match the lockfile.
//
// Usage: node scripts/check-licences.mjs [--sbom]   (--sbom prints a JSON SBOM to stdout)
// Exit status: 0 ok, 1 a violation.

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { vnTscHome } from "./home.mjs";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sbom = process.argv.includes("--sbom");

// D10 / ADR-0001 rev 4 section 11 "Allowed" (deny.toml [licenses].allow). CDLA-Permissive-2.0 and
// OFL-1.1 are scope-restricted (data, fonts) and granted per package only; none is needed here.
const ALLOWED = new Set([
    "MIT", "MIT-0", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Zlib", "0BSD", "BSL-1.0", "Unicode-3.0", "CC0-1.0",
]);

/** Evaluates a simple SPDX expression (OR / AND / WITH, optional parentheses). */
export function licenceAllowed(expression) {
    if (typeof expression !== "string" || expression.trim() === "") return false;
    const tokens = expression.replace(/\(/g, " ( ").replace(/\)/g, " ) ").trim().split(/\s+/);
    let i = 0;
    const parseOr = () => {
        let ok = parseAnd();
        while (tokens[i] === "OR") {
            i++;
            const right = parseAnd();
            ok = ok || right;
        }
        return ok;
    };
    const parseAnd = () => {
        let ok = parseAtom();
        while (tokens[i] === "AND") {
            i++;
            const right = parseAtom();
            ok = ok && right;
        }
        return ok;
    };
    const parseAtom = () => {
        if (tokens[i] === "(") {
            i++;
            const ok = parseOr();
            if (tokens[i] !== ")") throw new Error(`unbalanced licence expression: ${expression}`);
            i++;
            return ok;
        }
        let id = tokens[i++];
        if (id === undefined) throw new Error(`truncated licence expression: ${expression}`);
        if (tokens[i] === "WITH") {
            id = `${id} WITH ${tokens[i + 1]}`;
            i += 2;
        }
        return ALLOWED.has(id);
    };
    try {
        const ok = parseOr();
        return ok && i === tokens.length;
    } catch {
        return false;
    }
}

const lock = JSON.parse(readFileSync(join(repo, "package-lock.json"), "utf8"));
const provenance = JSON.parse(readFileSync(join(repo, "vendor", "provenance.json"), "utf8"));
const problems = [];
const components = [];
const stagedModules = join(vnTscHome(), "stage", "node_modules");

if (lock.lockfileVersion !== 3) problems.push(`package-lock.json lockfileVersion ${lock.lockfileVersion}, expected 3`);
for (const [path, entry] of Object.entries(lock.packages ?? {})) {
    if (path === "") continue;
    const name = path.replace(/^.*node_modules\//, "");
    const where = `${name}@${entry.version}`;
    if (!licenceAllowed(entry.license)) problems.push(`${where}: licence ${JSON.stringify(entry.license)} is not on the D10 allow-list`);
    if (typeof entry.integrity !== "string" || !entry.integrity.startsWith("sha512-")) problems.push(`${where}: no sha512 integrity pin`);
    const vendored = entry.resolved === `file:${provenance.artifact.file}`;
    if (!vendored && !(typeof entry.resolved === "string" && entry.resolved.startsWith("https://registry.npmjs.org/"))) {
        problems.push(`${where}: resolved from ${JSON.stringify(entry.resolved)}, not registry.npmjs.org or the vendored tarball`);
    }
    if (vendored && entry.integrity !== provenance.artifact.integrity) problems.push(`${where}: integrity differs from vendor/provenance.json`);
    if (entry.hasInstallScript === true) problems.push(`${where}: has install scripts (refused even though ignore-scripts=true)`);
    const installed = join(stagedModules, ...name.split("/"), "package.json");
    if (existsSync(installed)) {
        const pkg = JSON.parse(readFileSync(installed, "utf8"));
        if (pkg.version !== entry.version) problems.push(`${where}: installed version is ${pkg.version}`);
        if (pkg.license !== entry.license) problems.push(`${where}: installed licence field is ${JSON.stringify(pkg.license)}`);
    }
    components.push({
        name, version: entry.version, licence: entry.license, integrity: entry.integrity,
        source: vendored ? `vendored (${provenance.artifact.registry_url})` : entry.resolved,
        scope: entry.dev === true ? "build-dev" : "build",
    });
}
const npmrc = readFileSync(join(repo, ".npmrc"), "utf8");
if (!/^ignore-scripts=true$/m.test(npmrc)) problems.push(".npmrc must set ignore-scripts=true");

if (sbom) {
    process.stdout.write(JSON.stringify({
        schema: "vn-tsc/sbom/1",
        component: "@vinetwork/tsc",
        note: "build-time only (Node is never needed on nodes or clients, contracts 5.6)",
        components: components.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
    }, null, 2) + "\n");
}
if (problems.length > 0) {
    for (const p of problems) console.error(`vn-tsc licences: ${p}`);
    process.exit(1);
}
if (!sbom) console.log(`vn-tsc licences: ok (${components.length} packages, all on the D10 allow-list, pinned)`);
