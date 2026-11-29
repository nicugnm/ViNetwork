// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Toolchain digests (ADR-0004 b.6, contracts 5.17). Each digest is the SHA-256 of a manifest: one
// line "<path>\0<sha256 of the file>\n" per file, sorted by path, paths relative to the component
// root with forward slashes. The build (scripts/build.mjs) produces LF files only, so the digests
// are the same on every platform and Node LTS.

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type { Toolchain, ToolchainDigests } from "./protocol";

/** build/vn-tsc (this file's directory after compilation). */
export const DRIVER_DIR = __dirname;
/** build/ */
export const BUILD_DIR = join(DRIVER_DIR, "..");
/** The staged package root (holds node_modules, lib/, digests.lock.json). */
export const PACKAGE_DIR = join(BUILD_DIR, "..");
export const FORK_DIR = join(BUILD_DIR, "typescript-to-lua");
export const LUALIB_DIR = join(FORK_DIR, "dist", "lualib", "universal");
export const TYPESCRIPT_DIR = join(PACKAGE_DIR, "node_modules", "typescript");
export const LOCK_FILE = join(PACKAGE_DIR, "digests.lock.json");

export function sha256Hex(data: string | Uint8Array): string {
    return createHash("sha256").update(data).digest("hex");
}

function walk(dir: string, base: string, out: string[]): void {
    for (const name of readdirSync(dir).sort()) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) walk(p, base, out);
        else out.push(relative(base, p).split(sep).join("/"));
    }
}

/** Manifest digest over `files` (paths relative to `base`). */
export function manifestDigest(base: string, files: readonly string[]): string {
    const lines = [...files]
        .sort()
        .map(rel => `${rel}\0${sha256Hex(readFileSync(join(base, rel)))}\n`)
        .join("");
    return sha256Hex(lines);
}

function listUnder(dir: string, prefix: string): string[] {
    if (!existsSync(dir)) return [];
    const out: string[] = [];
    walk(dir, dir, out);
    return out.map(f => (prefix === "" ? f : `${prefix}/${f}`));
}

export function computeDigests(): ToolchainDigests {
    // vn_tsc: the fork's JavaScript (without the lualib) and the driver.
    const forkFiles = ["package.json", "LICENSE", ...listUnder(join(FORK_DIR, "dist"), "dist")]
        .filter(f => !f.startsWith("dist/lualib/"));
    const driverFiles = listUnder(DRIVER_DIR, "").filter(f => f.endsWith(".js"));
    const vnTscLines = [
        `fork\0${manifestDigest(FORK_DIR, forkFiles)}\n`,
        `driver\0${manifestDigest(DRIVER_DIR, driverFiles)}\n`,
    ].join("");
    const tsFiles = [
        "package.json",
        "lib/typescript.js",
        ...readdirSync(join(TYPESCRIPT_DIR, "lib"))
            .filter(f => f.startsWith("lib.") && f.endsWith(".d.ts"))
            .map(f => `lib/${f}`),
    ];
    return {
        vn_tsc: sha256Hex(vnTscLines),
        typescript: manifestDigest(TYPESCRIPT_DIR, tsFiles),
        lualib: manifestDigest(LUALIB_DIR, listUnder(LUALIB_DIR, "")),
    };
}

export function readVersions(): Toolchain["versions"] {
    const ts = JSON.parse(readFileSync(join(TYPESCRIPT_DIR, "package.json"), "utf8")) as { version: string };
    const tstl = JSON.parse(readFileSync(join(FORK_DIR, "package.json"), "utf8")) as { version: string };
    return { vn_tsc_protocol: 1, typescript: ts.version, typescript_to_lua: tstl.version, node: process.version };
}

export function readPinned(): ToolchainDigests | undefined {
    if (!existsSync(LOCK_FILE)) return undefined;
    const lock = JSON.parse(readFileSync(LOCK_FILE, "utf8")) as { digests?: ToolchainDigests };
    return lock.digests;
}

export function sameDigests(a: ToolchainDigests, b: ToolchainDigests | undefined): boolean {
    return b !== undefined && a.vn_tsc === b.vn_tsc && a.typescript === b.typescript && a.lualib === b.lualib;
}

let cached: Toolchain | undefined;

/** The running toolchain, hashed once per process. */
export function toolchain(): Toolchain {
    if (cached === undefined) {
        const digests = computeDigests();
        cached = {
            schema: "vn-tsc/toolchain/1",
            versions: readVersions(),
            digests,
            pinned: sameDigests(digests, readPinned()),
        };
    }
    return cached;
}

/** Digest of declaration inputs: manifest over (path relative to its input root, content). */
export function typesDigest(inputs: readonly { root: string; files: readonly string[] }[]): string {
    const lines = inputs
        .map((input, index) => `${index}\0${manifestDigest(input.root, input.files)}\n`)
        .join("");
    return sha256Hex(lines);
}
