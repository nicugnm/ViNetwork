// SPDX-License-Identifier: MIT OR Apache-2.0
//
// vn-tsc test driver (`npm test`; ADR-0004 b.1, b.4, b.6). Needs a finished `node scripts/build.mjs`.
//
//   0. the toolchain is the pinned one; npm dependencies pass the D10 licence gate (check-licences.mjs);
//   1. patch and lint regression tests: `node --test test/patches/` (every TP/TF and VNTS rule);
//   2. determinism gate (b.6): the differential suite is compiled from two copies in different
//      directories; the outputs must be byte-identical and equal test/diff/golden/;
//   3. differential suite (b.4): every test/diff/cases/*.ts runs under Node (TypeScript output) and
//      under Luau (vn-tsc output, through tools/vn-tsc/runner); both must print exactly
//      test/diff/cases/<name>.out, which is Node's output. test/diff/dialect/*.ts pin the documented
//      dialect rows (X1-X15) on Luau against hand-written test/diff/dialect/<name>.out.
//
// Flags: --update-golden   rewrite test/diff/golden/ from the current vn-tsc (review the diff!)
//        --update-expected rewrite test/diff/cases/*.out from Node (never from Luau)
//        --no-luau         skip the Luau run (it also runs in `cargo test -p vn-tsc-runner`)
//        --only <name>     run one case
// Env:   VN_TSC_RUNNER     path of a built vn-tsc-run (default: `cargo build -p vn-tsc-runner`)

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { vnTscHome } from "./home.mjs";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const workspace = resolve(repo, "..", "..");
const argv = process.argv.slice(2);
const flag = name => argv.includes(name);
const onlyIndex = argv.indexOf("--only");
const only = onlyIndex >= 0 ? argv[onlyIndex + 1] : undefined;
const updateGolden = flag("--update-golden");
const updateExpected = flag("--update-expected");
const noLuau = flag("--no-luau");

const home = vnTscHome();
const stage = join(home, "stage");
const cli = join(stage, "build", "vn-tsc", "cli.js");
if (!existsSync(cli)) {
    console.error("vn-tsc test: run `node scripts/build.mjs` first");
    process.exit(2);
}
const requireStaged = createRequire(join(stage, "package.json"));
const { compile } = requireStaged("./build/vn-tsc/compile.js");
const { toolchain } = requireStaged("./build/vn-tsc/toolchain.js");
const ts = requireStaged("typescript");

const failures = [];
const fail = message => {
    failures.push(message);
    console.error(`FAIL ${message}`);
};
const pass = message => console.log(`ok   ${message}`);

function listFiles(dir, base = dir) {
    const out = [];
    if (!existsSync(dir)) return out;
    for (const name of readdirSync(dir).sort()) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) out.push(...listFiles(p, base));
        else out.push(relative(base, p).split(sep).join("/"));
    }
    return out;
}

// --- 0. toolchain -----------------------------------------------------------------------------------
const tc = toolchain();
if (!tc.pinned) fail("toolchain digests differ from digests.lock.json (run node scripts/build.mjs)");
else pass("toolchain is the pinned one");

// --- 0b. npm licences and pins (D10) -------------------------------------------------------------------
{
    const r = spawnSync(process.execPath, [join(repo, "scripts", "check-licences.mjs")], { encoding: "utf8", env: { ...process.env, VN_TSC_HOME: home } });
    if (r.status !== 0) fail(`npm licence gate: ${r.stderr.trim()}`);
    else pass(r.stdout.trim().replace(/^vn-tsc licences: /, "npm licences: "));
}

// --- 1. patch and lint regression tests ---------------------------------------------------------------
{
    const tests = listFiles(join(repo, "test", "patches")).filter(f => f.endsWith(".test.mjs"))
        .map(f => join(repo, "test", "patches", f));
    const r = tests.length === 0 ? { status: 1 } : spawnSync(process.execPath, ["--test", "--test-reporter=dot", ...tests], {
        stdio: "inherit",
        env: { ...process.env, VN_TSC_HOME: home },
    });
    if (tests.length === 0) fail("no patch regression tests found");
    else if (r.status !== 0) fail(`patch regression tests (node --test test/patches, exit ${r.status})`);
    else pass(`patch regression tests (${tests.length} files)`);
}

// --- 2. compile the differential suite twice, compare with golden ------------------------------------
const diffDir = join(repo, "test", "diff");
const goldenDir = join(diffDir, "golden");
const caseNames = listFiles(join(diffDir, "cases")).filter(f => f.endsWith(".ts")).map(f => f.slice(0, -3))
    .filter(n => only === undefined || n === only);
const dialectNames = listFiles(join(diffDir, "dialect")).filter(f => f.endsWith(".ts")).map(f => f.slice(0, -3))
    .filter(n => only === undefined || n === only);
const sources = listFiles(diffDir).filter(f => f.endsWith(".ts") && !f.startsWith("golden/"));

function copySources(to) {
    rmSync(to, { recursive: true, force: true });
    for (const rel of sources) {
        mkdirSync(dirname(join(to, rel)), { recursive: true });
        cpSync(join(diffDir, rel), join(to, rel));
    }
}

function compileSuite(root) {
    const entries = [...caseNames.map(n => `cases/${n}.ts`), ...dialectNames.map(n => `dialect/${n}.ts`)];
    return compile({ v: 1, root, side: "shared", entries, types: ["harness.d.ts"], sourceMaps: false, lint: "vn-ts-portable" });
}

const copyA = join(home, "test", "a", "diff");
const copyB = join(home, "test", "b", "some", "deeper", "place");
copySources(copyA);
copySources(copyB);
const first = compileSuite(copyA);
const second = compileSuite(copyB);
const errors = first.response.diagnostics.filter(d => d.severity === "error");
for (const d of first.response.diagnostics) {
    console.error(`  ${d.file ?? ""}${d.line !== undefined ? `:${d.line}:${d.column}` : ""} ${d.severity} ${d.code}: ${d.message}`);
}
if (!first.response.ok) {
    fail(`differential suite does not compile with vn-tsc (${errors.length} errors)`);
} else {
    pass(`vn-tsc compiled ${caseNames.length + dialectNames.length} cases (${first.response.files.length} files)`);
    const same = first.contents.size === second.contents.size &&
        [...first.contents].every(([p, d]) => second.contents.get(p) === d);
    if (!same) fail("determinism: two copies of the suite in different directories compiled differently (ADR-0004 b.6)");
    else pass("determinism: byte-identical output from two directories");

    if (only === undefined) {
        if (updateGolden) {
            rmSync(goldenDir, { recursive: true, force: true });
            for (const [p, d] of first.contents) {
                mkdirSync(dirname(join(goldenDir, p)), { recursive: true });
                writeFileSync(join(goldenDir, p), d);
            }
            pass(`golden: rewrote ${first.contents.size} files (review the diff)`);
        } else {
            const golden = new Set(listFiles(goldenDir));
            const problems = [];
            for (const [p, d] of first.contents) {
                if (!golden.has(p)) problems.push(`missing golden/${p}`);
                else if (readFileSync(join(goldenDir, p), "utf8") !== d) problems.push(`golden/${p} differs`);
                golden.delete(p);
            }
            for (const p of golden) problems.push(`stale golden/${p}`);
            if (problems.length > 0) fail(`golden output (run with --update-golden after review): ${problems.join(", ")}`);
            else pass(`golden: ${first.contents.size} files byte-identical`);
        }
    }
}

// --- 3a. Node side ------------------------------------------------------------------------------------
const nodeOut = join(home, "test", "node");
rmSync(nodeOut, { recursive: true, force: true });
{
    const rootNames = sources.map(s => join(copyA, s));
    const program = ts.createProgram(rootNames, {
        target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.Node16, moduleResolution: ts.ModuleResolutionKind.Node16,
        lib: ["lib.es2023.d.ts"], types: [], strict: true, rootDir: copyA, outDir: nodeOut, newLine: ts.NewLineKind.LineFeed,
        skipLibCheck: true,
    });
    const emitted = program.emit();
    const diags = ts.getPreEmitDiagnostics(program).concat(emitted.diagnostics);
    if (diags.length > 0) {
        fail("tsc does not compile the suite:\n" + ts.formatDiagnostics(diags, {
            getCanonicalFileName: f => f, getCurrentDirectory: () => copyA, getNewLine: () => "\n",
        }));
    }
}

function runNode(rel) {
    const r = spawnSync(process.execPath, [
        "--unhandled-rejections=strict", "--require", join(diffDir, "harness.node.cjs"), join(nodeOut, `${rel}.js`),
    ], { encoding: "utf8", cwd: nodeOut });
    const last = r.stdout.trimEnd().split("\n").pop() ?? "";
    let lines = [];
    try {
        lines = JSON.parse(last).lines;
    } catch {
        return { lines, error: `no output (exit ${r.status}): ${r.stderr}` };
    }
    return { lines, error: r.status === 0 ? null : (r.stderr.split("\n").find(l => /Error|error/.test(l)) ?? `exit ${r.status}`) };
}

const readLines = path => {
    const text = readFileSync(path, "utf8");
    return text === "" ? [] : text.replace(/\n$/, "").split("\n");
};

function compareLines(what, want, got) {
    const multi = got.findIndex(l => /[\r\n]/.test(l));
    if (multi >= 0) return `${what}: line ${multi + 1} contains a line break (escape it in the case)`;
    const n = Math.max(want.length, got.length);
    for (let i = 0; i < n; i++) {
        if (want[i] !== got[i]) {
            return `${what}: line ${i + 1}: expected ${JSON.stringify(want[i] ?? "<end>")}, got ${JSON.stringify(got[i] ?? "<end>")}`;
        }
    }
    return undefined;
}

const nodeResults = new Map();
for (const name of caseNames) {
    const result = runNode(`cases/${name}`);
    nodeResults.set(name, result);
    const expectedPath = join(diffDir, "cases", `${name}.out`);
    if (result.error !== null) {
        fail(`node cases/${name}: ${result.error}`);
        continue;
    }
    if (updateExpected) {
        if (result.lines.some(l => /[\r\n]/.test(l))) {
            fail(`node cases/${name}: an output line contains a line break (escape it in the case)`);
            continue;
        }
        writeFileSync(expectedPath, result.lines.map(l => l + "\n").join(""));
        pass(`node cases/${name}: wrote ${result.lines.length} expected lines`);
        continue;
    }
    if (!existsSync(expectedPath)) {
        fail(`cases/${name}.out is missing (run with --update-expected; it records Node's output)`);
        continue;
    }
    const problem = compareLines(`node cases/${name} vs cases/${name}.out`, readLines(expectedPath), result.lines);
    if (problem !== undefined) fail(problem);
    else pass(`node cases/${name} (${result.lines.length} lines)`);
}

// --- 3b. Luau side ------------------------------------------------------------------------------------
if (noLuau) {
    console.log("skip Luau side (--no-luau)");
} else if (first.response.ok) {
    let runner = process.env.VN_TSC_RUNNER;
    if (runner === undefined) {
        const build = spawnSync("cargo", ["build", "--quiet", "-p", "vn-tsc-runner", "--message-format=json"], {
            cwd: workspace, encoding: "utf8", maxBuffer: 64 * 1024 * 1024,
        });
        if (build.status !== 0) {
            fail(`cargo build -p vn-tsc-runner failed: ${build.stderr}`);
        } else {
            for (const line of build.stdout.split("\n")) {
                if (!line.startsWith("{")) continue;
                const msg = JSON.parse(line);
                if (msg.reason === "compiler-artifact" && msg.target?.name === "vn-tsc-run" && msg.executable) runner = msg.executable;
            }
        }
    }
    if (runner !== undefined) {
        const bundleDir = join(home, "test", "luau");
        rmSync(bundleDir, { recursive: true, force: true });
        for (const [p, d] of first.contents) {
            mkdirSync(dirname(join(bundleDir, p)), { recursive: true });
            writeFileSync(join(bundleDir, p), d);
        }
        const modules = [...caseNames.map(n => `cases.${n}`), ...dialectNames.map(n => `dialect.${n}`)];
        const r = spawnSync(runner, ["--bundle", bundleDir, ...modules], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
        if (r.status === 2) fail(`vn-tsc-run: ${r.stderr}`);
        const records = new Map(r.stdout.split("\n").filter(l => l.startsWith("{")).map(l => {
            const rec = JSON.parse(l);
            return [rec.module, rec];
        }));
        for (const [kind, names] of [["cases", caseNames], ["dialect", dialectNames]]) {
            for (const name of names) {
                const rec = records.get(`${kind}.${name}`);
                const expectedPath = join(diffDir, kind, `${name}.out`);
                if (rec === undefined) {
                    fail(`luau ${kind}/${name}: no result`);
                    continue;
                }
                if (rec.error !== null) {
                    fail(`luau ${kind}/${name}: ${rec.error} (after ${rec.lines.length} lines)`);
                    continue;
                }
                const want = kind === "cases" && updateExpected ? nodeResults.get(name)?.lines ?? [] :
                    existsSync(expectedPath) ? readLines(expectedPath) : undefined;
                if (want === undefined) {
                    fail(`${kind}/${name}.out is missing`);
                    continue;
                }
                const problem = compareLines(`DIVERGENCE luau ${kind}/${name} vs ${kind}/${name}.out`, want, rec.lines);
                if (problem !== undefined) fail(problem);
                else pass(`luau ${kind}/${name} (${rec.lines.length} lines)`);
            }
        }
    }
}

console.log(failures.length === 0 ? "\nvn-tsc test: all passed" : `\nvn-tsc test: ${failures.length} failure(s)`);
process.exit(failures.length === 0 ? 0 : 1);
