// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The vn build / vn verify contract (README): request validation, confinement of the compiler host
// to the resource root, deterministic output, caps, the verify command and the patch applier.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { applyPatch, parsePatch } from "../../scripts/patch.mjs";
import { build, cli, codes, compile, project, RequestError } from "./helpers.mjs";

const request = (root, extra = {}) => ({ v: 1, root, side: "shared", entries: ["main.ts"], ...extra });

test("requests are validated as untrusted input", () => {
    const root = project({ "main.ts": "export const x = 1;", "notes.txt": "x" });
    try {
        const bad = [
            null, 42, [], {}, { ...request(root), v: 2 }, { ...request(root), extra: 1 },
            { ...request(root), root: "relative/dir" }, { ...request(root), side: "server" },
            request(root, { entries: [] }), request(root, { entries: ["../main.ts"] }),
            request(root, { entries: ["/etc/passwd"] }), request(root, { entries: ["a\\b.ts"] }),
            request(root, { entries: ["./main.ts"] }), request(root, { entries: ["notes.txt"] }),
            request(root, { entries: ["missing.ts"] }), request(root, { entries: ["x.d.ts"] }),
            request(root, { sharedRoots: ["../x"] }), request(root, { lint: "loose" }), request(root, { sourceMaps: "yes" }),
            request(root, { entries: Array.from({ length: 300 }, () => "main.ts") }),
        ];
        for (const r of bad) assert.throws(() => compile(r), RequestError, JSON.stringify(r));
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
});

test("an entry that is a symlink out of the root is refused", () => {
    const outside = project({ "secret.ts": "export const s = 1;" });
    const root = project({ "main.ts": "export const x = 1;" });
    try {
        symlinkSync(join(outside, "secret.ts"), join(root, "link.ts"));
        assert.throws(() => compile(request(root, { entries: ["link.ts"] })), RequestError);
    } finally {
        rmSync(root, { recursive: true, force: true });
        rmSync(outside, { recursive: true, force: true });
    }
});

test("imports outside the resource root are not read", () => {
    const outside = project({ "secret.ts": "export const secret = \"TOP-SECRET\";" });
    const root = project({ "main.ts": `import { secret } from "${join(outside, "secret")}"; export const s = secret;` });
    try {
        const { response, contents } = compile(request(root));
        assert.equal(response.ok, false);
        assert.ok(codes(response, "error").some(c => c === "TS2307" || c === "VNTS3003"), codes(response).join(","));
        for (const data of contents.values()) assert.doesNotMatch(data, /TOP-SECRET/);
        const rel = project({ "main.ts": "import { secret } from \"../../../../../../../../etc/hostname\"; export const s = secret;" });
        assert.equal(compile(request(rel)).response.ok, false);
        rmSync(rel, { recursive: true, force: true });
    } finally {
        rmSync(root, { recursive: true, force: true });
        rmSync(outside, { recursive: true, force: true });
    }
});

test("output is deterministic, root-relative and free of absolute paths", () => {
    const files = { "src/main.ts": "import { f } from \"./util/f\"; export const x = f(2);", "src/util/f.ts": "export const f = (n: number): number => n * 2;" };
    const a = build(files, { entries: ["src/main.ts"], sourceMaps: true });
    const b = build(files, { entries: ["src/main.ts"], sourceMaps: true });
    assert.equal(a.ok, true, JSON.stringify(a.diagnostics));
    assert.deepEqual([...a.contents.keys()].sort(), ["lualib_bundle.luau", "src/main.luau", "src/main.luau.map", "src/util/f.luau", "src/util/f.luau.map"].filter(p => a.contents.has(p)));
    assert.deepEqual(a.files, b.files);
    for (const [p, d] of a.contents) assert.equal(b.contents.get(p), d, p);
    assert.equal(a.entry, "src.main");
    assert.match(a.contents.get("src/main.luau"), /require\("src\.util\.f"\)/);
    const map = JSON.parse(a.contents.get("src/main.luau.map"));
    for (const s of map.sources) assert.ok(!s.startsWith("/") && !/^[A-Za-z]:/.test(s), s);
    for (const f of a.files) assert.match(f.sha256, /^[0-9a-f]{64}$/);
    assert.match(a.toolchain.digests.types, /^[0-9a-f]{64}$/);
});

test("the module cap (contracts 5.17) fails the build", () => {
    const big = `export const s = "${"x".repeat(1024 * 1024 + 10)}";`;
    const r = build({ "main.ts": big });
    assert.equal(r.ok, false);
    assert.ok(codes(r, "error").includes("VNTS3003"));
});

test("vn-tsc verify accepts a faithful bundle and rejects a tampered one", () => {
    const root = project({ "main.ts": "export const x = 1 + 1;" });
    const out = project({});
    try {
        const req = join(out, "request.json");
        writeFileSync(req, JSON.stringify(request(root)));
        const built = spawnSync(process.execPath, [cli, "compile", "--request", req, "--out", join(out, "bundle")], { encoding: "utf8" });
        assert.equal(built.status, 0, built.stderr);
        writeFileSync(join(out, "response.json"), built.stdout);
        const ok = spawnSync(process.execPath, [cli, "verify", "--request", req, "--expect", join(out, "response.json"), "--bundle", join(out, "bundle")], { encoding: "utf8" });
        assert.equal(ok.status, 0, ok.stdout + ok.stderr);
        assert.equal(JSON.parse(ok.stdout).ok, true);
        const shipped = join(out, "bundle", "main.luau");
        writeFileSync(shipped, readFileSync(shipped, "utf8").replace("1 + 1", "1 + 2"));
        const bad = spawnSync(process.execPath, [cli, "verify", "--request", req, "--expect", join(out, "response.json"), "--bundle", join(out, "bundle")], { encoding: "utf8" });
        assert.equal(bad.status, 1);
        assert.match(JSON.parse(bad.stdout).problems.join("\n"), /differs from the recompile: main\.luau/);
        const expected = JSON.parse(built.stdout);
        expected.toolchain.digests.lualib = "0".repeat(64);
        writeFileSync(join(out, "unknown.json"), JSON.stringify(expected));
        const unknown = spawnSync(process.execPath, [cli, "verify", "--request", req, "--expect", join(out, "unknown.json")], { encoding: "utf8" });
        assert.equal(unknown.status, 1);
        assert.match(JSON.parse(unknown.stdout).problems.join("\n"), /toolchain or declaration digests differ/);
    } finally {
        rmSync(root, { recursive: true, force: true });
        rmSync(out, { recursive: true, force: true });
    }
});

test("vn-tsc toolchain reports the pinned digests", () => {
    const r = spawnSync(process.execPath, [cli, "toolchain"], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    const tc = JSON.parse(r.stdout);
    assert.equal(tc.pinned, true);
    assert.equal(tc.versions.typescript, "6.0.2");
    assert.equal(tc.versions.typescript_to_lua, "1.37.3");
    for (const k of ["vn_tsc", "typescript", "lualib"]) assert.match(tc.digests[k], /^[0-9a-f]{64}$/);
});

test("the patch applier is strict: no fuzz, no ambiguous hunks, no path escapes", () => {
    const dir = project({ "pkg/f.js": "a\nb\nc\nb\nc\n" });
    try {
        const write = (name, text) => {
            writeFileSync(join(dir, name), text);
            return join(dir, name);
        };
        const ambiguous = write("amb.patch", "--- a/f.js\n+++ b/f.js\n@@ -1,2 +1,2 @@\n b\n-c\n+C\n");
        assert.throws(() => applyPatch(join(dir, "pkg"), ambiguous, "amb"), /matches 2 times/);
        const missing = write("miss.patch", "--- a/f.js\n+++ b/f.js\n@@ -1,2 +1,2 @@\n x\n-y\n+z\n");
        assert.throws(() => applyPatch(join(dir, "pkg"), missing, "miss"), /matches 0 times/);
        assert.throws(() => parsePatch("--- a/../x\n+++ b/../x\n@@ -1 +1 @@\n-a\n+b\n", "esc"), /escapes/);
        const good = write("good.patch", "--- a/f.js\n+++ b/f.js\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n");
        applyPatch(join(dir, "pkg"), good, "good");
        assert.equal(readFileSync(join(dir, "pkg", "f.js"), "utf8"), "a\nB\nc\nb\nc\n");
        mkdirSync(join(dir, "pkg2"));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test("a source's SPDX line is carried into its Luau module and the source map is shifted", () => {
    const withHeader = build({ "main.ts": "// SPDX-License-Identifier: BSD-3-Clause\nexport const x = 1;\n" }, { sourceMaps: true });
    assert.equal(withHeader.ok, true, JSON.stringify(withHeader.diagnostics));
    const code = withHeader.contents.get("main.luau");
    assert.match(code, /^-- SPDX-License-Identifier: BSD-3-Clause\nlocal ____exports = \{\}/);
    const plain = build({ "main.ts": "// not a licence line\nexport const x = 1;\n" }, { sourceMaps: true });
    const shifted = JSON.parse(withHeader.contents.get("main.luau.map")).mappings;
    const original = JSON.parse(plain.contents.get("main.luau.map")).mappings;
    assert.equal(shifted, ";" + original);
    for (const injected of ["// SPDX-License-Identifier: MIT]] os.exit() --[[", "// SPDX-License-Identifier: MIT\\nerror()"]) {
        const r = build({ "main.ts": `${injected}\nexport const x = 1;\n` });
        assert.doesNotMatch(r.contents.get("main.luau"), /^-- SPDX/, injected);
    }
});
