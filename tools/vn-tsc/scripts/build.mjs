// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Builds vn-tsc (ADR-0004 b, contracts 5.17) outside the source tree:
//   1. stages this package into $VN_TSC_HOME/stage (default ~/.cache/vinetwork/vn-tsc/stage);
//   2. `npm ci --ignore-scripts` there (lockfile integrity; Node is needed at build time only);
//   3. checks the vendored typescript-to-lua tarball against vendor/provenance.json;
//   4. copies the pristine typescript-to-lua package to build/typescript-to-lua and applies
//      patches/series strictly (scripts/patch.mjs);
//   5. replaces its lualib with the audited one (lualib/features.json);
//   6. compiles the driver (src/*.ts) with the pinned TypeScript;
//   7. computes the toolchain digests and compares them with digests.lock.json (--update-lock
//      rewrites the lock after a reviewed change).
//
// Usage: node scripts/build.mjs [--update-lock] [--quiet]
// Output: $VN_TSC_HOME/stage/build/vn-tsc/cli.js (the `vn-tsc` command) and build/toolchain.json.

import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
    copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { vnTscHome } from "./home.mjs";
import { applyPatch } from "./patch.mjs";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = new Set(process.argv.slice(2));
const updateLock = args.has("--update-lock");
const quiet = args.has("--quiet");
const log = (...m) => { if (!quiet) console.log(...m); };

function sha256(data) {
    return createHash("sha256").update(data).digest("hex");
}

function fail(message) {
    console.error(`vn-tsc build: ${message}`);
    process.exit(1);
}

function listFiles(dir, base = dir) {
    const out = [];
    for (const name of readdirSync(dir).sort()) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) out.push(...listFiles(p, base));
        else out.push(relative(base, p).split(sep).join("/"));
    }
    return out;
}

// --- 1. stage ------------------------------------------------------------------------------------
const home = vnTscHome();
if (resolve(home).startsWith(repo + sep)) fail(`VN_TSC_HOME (${home}) must be outside the source tree`);
const stage = join(home, "stage");
mkdirSync(stage, { recursive: true });
const stagedEntries = [
    "package.json", "package-lock.json", ".npmrc", "tsconfig.json", "digests.lock.json",
    "vendor", "patches", "lualib", "src",
];
for (const entry of stagedEntries) {
    const from = join(repo, entry);
    const to = join(stage, entry);
    rmSync(to, { recursive: true, force: true });
    if (!existsSync(from)) {
        if (entry === "digests.lock.json") continue;
        fail(`missing ${entry}`);
    }
    cpSync(from, to, { recursive: true });
}
// Text inputs are hashed as LF (a CRLF checkout must not change any digest).
for (const rel of listFiles(stage).filter(f => !f.startsWith("node_modules/") && !f.startsWith("build/"))) {
    if (rel.endsWith(".tgz")) continue;
    const p = join(stage, rel);
    const text = readFileSync(p, "utf8");
    if (text.includes("\r")) writeFileSync(p, text.replace(/\r\n/g, "\n"));
}

// --- 2. npm ci (only when the lockfile or the vendored tarball changed) ----------------------------
const provenance = JSON.parse(readFileSync(join(stage, "vendor", "provenance.json"), "utf8"));
const tarball = readFileSync(join(stage, provenance.artifact.file));
const installKey = sha256(
    readFileSync(join(stage, "package.json")) + "\n" + readFileSync(join(stage, "package-lock.json")) + "\n" + sha256(tarball),
);
const installMarker = join(stage, "node_modules", ".vn-tsc-install");
if (!existsSync(installMarker) || readFileSync(installMarker, "utf8") !== installKey) {
    log("vn-tsc build: npm ci --ignore-scripts");
    const npm = process.platform === "win32" ? "npm.cmd" : "npm";
    const r = spawnSync(npm, ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"], {
        cwd: stage,
        stdio: quiet ? "pipe" : "inherit",
        shell: process.platform === "win32",
    });
    if (r.status !== 0) fail(`npm ci failed (exit ${r.status})${quiet && r.stderr ? ": " + r.stderr : ""}`);
    writeFileSync(installMarker, installKey);
}

// --- 3. provenance ---------------------------------------------------------------------------------
if (sha256(tarball) !== provenance.artifact.sha256) fail("vendored tarball sha256 differs from vendor/provenance.json");
const integrity = "sha512-" + createHash("sha512").update(tarball).digest("base64");
if (integrity !== provenance.artifact.integrity) fail("vendored tarball sha512 differs from vendor/provenance.json");
const lock = JSON.parse(readFileSync(join(stage, "package-lock.json"), "utf8"));
const lockEntry = lock.packages["node_modules/typescript-to-lua"];
if (!lockEntry || lockEntry.integrity !== provenance.artifact.integrity) fail("package-lock.json does not pin the vendored tarball");
const tsLock = lock.packages["node_modules/typescript"];
if (!tsLock || tsLock.version !== provenance.peer.typescript || tsLock.integrity !== provenance.peer.typescript_integrity) {
    fail("package-lock.json does not pin TypeScript " + provenance.peer.typescript);
}
const installedTs = JSON.parse(readFileSync(join(stage, "node_modules", "typescript", "package.json"), "utf8"));
const installedTstl = JSON.parse(readFileSync(join(stage, "node_modules", "typescript-to-lua", "package.json"), "utf8"));
if (installedTs.version !== provenance.peer.typescript) fail(`installed TypeScript is ${installedTs.version}`);
if (installedTstl.version !== provenance.version) fail(`installed typescript-to-lua is ${installedTstl.version}`);

// --- 4. fork: pristine copy + patches ---------------------------------------------------------------
const build = join(stage, "build");
rmSync(build, { recursive: true, force: true });
const fork = join(build, "typescript-to-lua");
const pristine = join(stage, "node_modules", "typescript-to-lua");
mkdirSync(fork, { recursive: true });
copyFileSync(join(pristine, "package.json"), join(fork, "package.json"));
copyFileSync(join(pristine, "LICENSE"), join(fork, "LICENSE"));
for (const rel of listFiles(join(pristine, "dist"))) {
    // JavaScript only: declarations are not needed at run time; the lualib is rebuilt below.
    if (!rel.endsWith(".js") || rel.startsWith("lualib/")) continue;
    const to = join(fork, "dist", rel);
    mkdirSync(dirname(to), { recursive: true });
    copyFileSync(join(pristine, "dist", rel), to);
}
const series = readFileSync(join(stage, "patches", "series"), "utf8")
    .split("\n").map(l => l.trim()).filter(l => l !== "" && !l.startsWith("#"));
const patched = new Set();
for (const name of series) {
    for (const path of applyPatch(fork, join(stage, "patches", name), name)) patched.add(path);
    log(`vn-tsc build: applied ${name}`);
}

// --- 5. audited lualib ---------------------------------------------------------------------------
const features = JSON.parse(readFileSync(join(stage, "lualib", "features.json"), "utf8"));
const upstreamInfo = JSON.parse(readFileSync(join(pristine, "dist", "lualib", "universal", "lualib_module_info.json"), "utf8"));
const lualibDir = join(fork, "dist", "lualib", "universal");
mkdirSync(lualibDir, { recursive: true });
const moduleInfo = {};
const code = {};
for (const name of features.upstream) {
    if (features.vn[name] !== undefined) fail(`lualib feature ${name} is both upstream and vn`);
    const info = upstreamInfo[name];
    if (info === undefined) fail(`unknown upstream lualib feature ${name}`);
    const deps = (info.dependencies ?? []).filter(d => d !== name);
    moduleInfo[name] = deps.length > 0 ? { exports: info.exports, dependencies: deps } : { exports: info.exports };
    code[name] = readFileSync(join(pristine, "dist", "lualib", "universal", `${name}.lua`), "utf8");
}
for (const [name, entry] of Object.entries(features.vn)) {
    const deps = entry.dependencies ?? [];
    moduleInfo[name] = deps.length > 0 ? { exports: entry.exports, dependencies: deps } : { exports: entry.exports };
    // The audited sources keep their comments; the shipped feature drops the leading comment block.
    const source = readFileSync(join(stage, "lualib", entry.file), "utf8");
    const lines = source.split("\n");
    let first = 0;
    while (first < lines.length && lines[first].startsWith("--")) first++;
    code[name] = lines.slice(first).join("\n");
}
for (const [name, info] of Object.entries(moduleInfo)) {
    for (const dep of info.dependencies ?? []) {
        if (moduleInfo[dep] === undefined) fail(`lualib feature ${name} depends on ${dep}, which the audited lualib does not provide`);
    }
}
const names = Object.keys(moduleInfo).sort();
const sortedInfo = {};
for (const name of names) {
    sortedInfo[name] = moduleInfo[name];
    writeFileSync(join(lualibDir, `${name}.lua`), code[name]);
}
writeFileSync(join(lualibDir, "lualib_module_info.json"), JSON.stringify(sortedInfo, null, 4) + "\n");
// Full bundle (luaLibImport "require"); vn-tsc emits require-minimal bundles, this one is a self-test.
const ordered = [];
const seen = new Set();
const visit = name => {
    if (seen.has(name)) return;
    seen.add(name);
    for (const dep of sortedInfo[name].dependencies ?? []) visit(dep);
    ordered.push(name);
};
names.forEach(visit);
const exportsList = ordered.flatMap(name => sortedInfo[name].exports);
writeFileSync(join(lualibDir, "lualib_bundle.lua"),
    ordered.map(name => code[name]).join("\n") + `\nreturn {\n${exportsList.map(e => `  ${e} = ${e}`).join(",\n")}\n}\n`);

// --- 6. driver --------------------------------------------------------------------------------------
const ts = (await import("node:module")).createRequire(join(stage, "package.json"))("typescript");
const configPath = join(stage, "tsconfig.json");
const config = ts.readConfigFile(configPath, ts.sys.readFile);
if (config.error) fail(ts.flattenDiagnosticMessageText(config.error.messageText, "\n"));
const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, stage, undefined, configPath);
if (parsed.errors.length > 0) fail(parsed.errors.map(d => ts.flattenDiagnosticMessageText(d.messageText, "\n")).join("\n"));
const program = ts.createProgram(parsed.fileNames, parsed.options);
const emitted = program.emit();
const diagnostics = ts.getPreEmitDiagnostics(program).concat(emitted.diagnostics);
if (diagnostics.length > 0) {
    fail("driver does not compile:\n" + ts.formatDiagnostics(diagnostics, {
        getCanonicalFileName: f => f, getCurrentDirectory: () => stage, getNewLine: () => "\n",
    }));
}

// --- 7. digests -----------------------------------------------------------------------------------
const cli = join(build, "vn-tsc", "cli.js");
const r = spawnSync(process.execPath, [cli, "toolchain", "--compute"], { encoding: "utf8" });
if (r.status !== 0) fail(`toolchain digest failed: ${r.stderr}`);
const toolchain = JSON.parse(r.stdout);
writeFileSync(join(build, "toolchain.json"), JSON.stringify(toolchain, null, 4) + "\n");
const lockPath = join(repo, "digests.lock.json");
const pinned = existsSync(lockPath) ? JSON.parse(readFileSync(lockPath, "utf8")) : null;
const pinnedView = pinned && JSON.stringify(pinned.digests);
const builtView = JSON.stringify(toolchain.digests);
if (updateLock) {
    const next = {
        schema: "vn-tsc/digests-lock/1",
        comment: "Pinned toolchain digests (ADR-0004 b.6, contracts 5.17). vn verify refuses bundles built with any other set. Regenerate with `node scripts/build.mjs --update-lock` only after review.",
        versions: toolchain.versions,
        digests: toolchain.digests,
    };
    writeFileSync(lockPath, JSON.stringify(next, null, 4) + "\n");
    // the staged copy is what the running toolchain compares itself with (toolchain.ts LOCK_FILE)
    writeFileSync(join(stage, "digests.lock.json"), JSON.stringify(next, null, 4) + "\n");
    log(`vn-tsc build: wrote ${relative(process.cwd(), lockPath)}`);
} else if (pinnedView !== builtView) {
    fail(`toolchain digests differ from digests.lock.json\n  built:  ${builtView}\n  pinned: ${pinnedView}\n` +
        "  (an unreviewed change to vendor/, patches/, lualib/ or src/, or a different lockfile; " +
        "review it, then run with --update-lock)");
}
log(`vn-tsc build: ok (${patched.size} patched files, ${names.length} lualib features)`);
log(`vn-tsc build: ${cli}`);
for (const [k, v] of Object.entries(toolchain.digests)) log(`  ${k.padEnd(10)} sha256:${v}`);
