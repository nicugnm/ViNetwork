// SPDX-License-Identifier: MIT OR Apache-2.0
//
// vn-tsc command line (README "How vn build and vn verify call vn-tsc"). Run as
// `node <VN_TSC_HOME>/stage/build/vn-tsc/cli.js ...` (no shebang, no npm bin link).
//
//   vn-tsc compile [--request <file>|-] [--out <dir>] [--allow-unpinned]
//       JSON request in (protocol.ts CompileRequest), JSON response out (CompileResponse).
//   vn-tsc build --root <dir> --side <side> --entry <file>... [--types <path>...] [--shared <dir>...]
//                [--out <dir>] [--no-source-maps] [--lint off] [--json] [--allow-unpinned]
//       The same compile from flags, with readable diagnostics.
//   vn-tsc verify --request <file> --expect <response.json> [--bundle <dir>] [--allow-unpinned]
//       Recompiles and requires byte-identical output: every file's SHA-256 must equal the expected
//       response (and the files under --bundle, when given), with the same toolchain digests.
//   vn-tsc toolchain [--compute]
//       The running toolchain's versions and digests, and whether they equal digests.lock.json.
//
// Exit status: 0 ok; 1 diagnostics with errors or a verify mismatch; 2 usage or request error;
// 3 the toolchain is not the pinned one (refused unless --allow-unpinned).

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { compile, RequestError } from "./compile";
import type { CompileRequest, CompileResponse, Diagnostic } from "./protocol";
import { computeDigests, readPinned, readVersions, sameDigests, sha256Hex, toolchain } from "./toolchain";

class UsageError extends Error {}

interface Flags {
    values: Map<string, string[]>;
    switches: Set<string>;
}

function parseFlags(argv: string[], valued: readonly string[], switches: readonly string[]): Flags {
    const flags: Flags = { values: new Map(), switches: new Set() };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (switches.includes(arg)) {
            flags.switches.add(arg);
        } else if (valued.includes(arg)) {
            const value = argv[++i];
            if (value === undefined) throw new UsageError(`${arg} needs a value`);
            const list = flags.values.get(arg) ?? [];
            list.push(value);
            flags.values.set(arg, list);
        } else {
            throw new UsageError(`unknown argument: ${arg}`);
        }
    }
    return flags;
}

function one(flags: Flags, name: string, required = true): string | undefined {
    const list = flags.values.get(name);
    if (list === undefined || list.length === 0) {
        if (required) throw new UsageError(`${name} is required`);
        return undefined;
    }
    if (list.length > 1) throw new UsageError(`${name} given more than once`);
    return list[0];
}

function readRequest(path: string): unknown {
    const text = path === "-" ? readFileSync(0, "utf8") : readFileSync(path, "utf8");
    try {
        return JSON.parse(text);
    } catch (err) {
        throw new RequestError(`request is not valid JSON: ${(err as Error).message}`);
    }
}

function requirePinned(flags: Flags): void {
    if (flags.switches.has("--allow-unpinned")) return;
    const tc = toolchain();
    if (!tc.pinned) {
        process.stderr.write(
            "vn-tsc: this toolchain's digests differ from digests.lock.json; refusing to compile (ADR-0004 b.6).\n" +
            `  running: ${JSON.stringify(tc.digests)}\n  pinned:  ${JSON.stringify(readPinned() ?? null)}\n` +
            "  Rebuild with `node tools/vn-tsc/scripts/build.mjs`, or pass --allow-unpinned for local experiments.\n");
        process.exit(3);
    }
}

function writeOutputs(out: string, contents: Map<string, string>): void {
    const base = resolve(out);
    for (const [rel, data] of contents) {
        const target = resolve(base, rel);
        const back = relative(base, target);
        if (back.startsWith("..") || isAbsolute(back)) throw new Error(`refusing to write outside --out: ${rel}`);
        mkdirSync(dirname(target), { recursive: true });
        writeFileSync(target, data);
    }
}

function formatDiagnostic(d: Diagnostic): string {
    const where = d.file === undefined ? "" : `${d.file}${d.line !== undefined ? `:${d.line}:${d.column ?? 1}` : ""}: `;
    return `${where}${d.severity} ${d.code}: ${d.message}`;
}

function cmdCompile(argv: string[]): number {
    const flags = parseFlags(argv, ["--request", "--out"], ["--allow-unpinned"]);
    requirePinned(flags);
    const request = readRequest(one(flags, "--request", false) ?? "-");
    const { response, contents } = compile(request);
    const out = one(flags, "--out", false);
    if (out !== undefined && response.ok) writeOutputs(out, contents);
    process.stdout.write(JSON.stringify(response, null, 2) + "\n");
    return response.ok ? 0 : 1;
}

function cmdBuild(argv: string[]): number {
    const flags = parseFlags(argv, ["--root", "--side", "--entry", "--types", "--shared", "--out", "--lint"],
        ["--no-source-maps", "--json", "--allow-unpinned"]);
    requirePinned(flags);
    const lint = one(flags, "--lint", false);
    const request: CompileRequest = {
        v: 1,
        root: resolve(one(flags, "--root") as string),
        side: one(flags, "--side") as CompileRequest["side"],
        entries: flags.values.get("--entry") ?? [],
        types: (flags.values.get("--types") ?? []).map(t => resolve(t)),
        sharedRoots: flags.values.get("--shared") ?? [],
        sourceMaps: !flags.switches.has("--no-source-maps"),
        lint: lint === undefined ? "vn-ts-portable" : (lint as CompileRequest["lint"]),
    };
    const { response, contents } = compile(request);
    const out = one(flags, "--out", false);
    if (out !== undefined && response.ok) writeOutputs(out, contents);
    if (flags.switches.has("--json")) {
        process.stdout.write(JSON.stringify(response, null, 2) + "\n");
    } else {
        for (const d of response.diagnostics) process.stderr.write(formatDiagnostic(d) + "\n");
        if (response.ok) {
            for (const f of response.files) process.stdout.write(`${f.sha256}  ${f.path}\n`);
        }
    }
    return response.ok ? 0 : 1;
}

function cmdVerify(argv: string[]): number {
    const flags = parseFlags(argv, ["--request", "--expect", "--bundle"], ["--allow-unpinned"]);
    requirePinned(flags);
    const request = readRequest(one(flags, "--request") as string);
    const expected = JSON.parse(readFileSync(one(flags, "--expect") as string, "utf8")) as CompileResponse;
    const { response, contents } = compile(request);
    const problems: string[] = [];
    if (!response.ok) problems.push("the recompile failed: " + response.diagnostics.filter(d => d.severity === "error").map(formatDiagnostic).join("; "));
    const want = expected.toolchain?.digests;
    const got = response.toolchain.digests;
    if (want === undefined || want.vn_tsc !== got.vn_tsc || want.typescript !== got.typescript || want.lualib !== got.lualib || want.types !== got.types) {
        problems.push(`toolchain or declaration digests differ: expected ${JSON.stringify(want ?? null)}, running ${JSON.stringify(got)}`);
    }
    const expectedFiles = new Map((expected.files ?? []).map(f => [f.path, f.sha256]));
    const actualFiles = new Map(response.files.map(f => [f.path, f.sha256]));
    for (const [path, sha] of expectedFiles) {
        const actual = actualFiles.get(path);
        if (actual === undefined) problems.push(`missing from the recompile: ${path}`);
        else if (actual !== sha) problems.push(`differs: ${path} (expected ${sha}, recompiled ${actual})`);
    }
    for (const path of actualFiles.keys()) {
        if (!expectedFiles.has(path)) problems.push(`not in the expected output: ${path}`);
    }
    const bundle = one(flags, "--bundle", false);
    if (bundle !== undefined) {
        for (const [path, data] of contents) {
            let shipped: Buffer;
            try {
                shipped = readFileSync(join(bundle, path));
            } catch {
                problems.push(`missing from --bundle: ${path}`);
                continue;
            }
            if (sha256Hex(shipped) !== sha256Hex(data)) problems.push(`--bundle file differs from the recompile: ${path}`);
        }
    }
    const report = { v: 1, ok: problems.length === 0, problems, toolchain: response.toolchain };
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return report.ok ? 0 : 1;
}

function cmdToolchain(argv: string[]): number {
    const flags = parseFlags(argv, [], ["--compute"]);
    if (flags.switches.has("--compute")) {
        const digests = computeDigests();
        const result = { schema: "vn-tsc/toolchain/1", versions: readVersions(), digests, pinned: sameDigests(digests, readPinned()) };
        process.stdout.write(JSON.stringify(result) + "\n");
        return 0;
    }
    process.stdout.write(JSON.stringify(toolchain(), null, 2) + "\n");
    return 0;
}

function main(argv: string[]): number {
    const [command, ...rest] = argv;
    switch (command) {
        case "compile":
            return cmdCompile(rest);
        case "build":
            return cmdBuild(rest);
        case "verify":
            return cmdVerify(rest);
        case "toolchain":
            return cmdToolchain(rest);
        case "--version":
            process.stdout.write(`vn-tsc protocol 1, typescript-to-lua ${readVersions().typescript_to_lua} (patched), TypeScript ${readVersions().typescript}\n`);
            return 0;
        default:
            throw new UsageError("usage: vn-tsc <compile|build|verify|toolchain> ... (see README)");
    }
}

try {
    process.exitCode = main(process.argv.slice(2));
} catch (err) {
    if (err instanceof UsageError || err instanceof RequestError) {
        process.stderr.write(`vn-tsc: ${err.message}\n`);
        process.exitCode = 2;
    } else {
        process.stderr.write(`vn-tsc: internal error: ${(err as Error).stack ?? String(err)}\n`);
        process.exitCode = 70;
    }
}
