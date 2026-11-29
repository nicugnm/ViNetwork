// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The vn-tsc request/response protocol (version 1), used by `vn build` and `vn verify` (README,
// "How vn build and vn verify call vn-tsc"). Everything here is plain JSON.

/** Resource sides (contracts 5.1). `shared` code is compiled into the other sides. */
export const SIDES = ["client", "sim", "service", "shared"] as const;
export type Side = (typeof SIDES)[number];

export interface CompileRequest {
    /** Protocol version, always 1. */
    v: 1;
    /** Absolute path of the resource directory; every source file must be inside it. */
    root: string;
    side: Side;
    /** Root-relative `.ts` entry files (forward slashes, no `..`). Imports are followed from them. */
    entries: string[];
    /** Declaration inputs (`@vinetwork/types`, generated `@gen/*` typings): `.d.ts` files or directories. */
    types?: string[];
    /** Root-relative directories that hold `shared` code (no-host-import-in-shared applies to them). */
    sharedRoots?: string[];
    /** Emit source maps next to every module (default true). */
    sourceMaps?: boolean;
    /** Lint profile (default "vn-ts-portable"). */
    lint?: "vn-ts-portable" | "off";
}

export type Severity = "error" | "warning";

export interface Diagnostic {
    severity: Severity;
    /** `TS<n>` (TypeScript), `TSTL<n>` (TypeScriptToLua) or `VNTS<n>` (vn-tsc, see README). */
    code: string;
    /** Root-relative file, absent for global diagnostics. */
    file?: string;
    /** 1-based. */
    line?: number;
    /** 1-based, in UTF-16 code units of the TypeScript source. */
    column?: number;
    message: string;
}

export interface OutputFile {
    /** Root-relative output path, e.g. `src/sim/main.luau` or `lualib_bundle.luau`. */
    path: string;
    /** Luau module id used by `require` (absent for source maps). */
    module?: string;
    sha256: string;
    bytes: number;
}

export interface ToolchainDigests {
    /** The patched typescript-to-lua JavaScript and the vn-tsc driver. */
    vn_tsc: string;
    /** TypeScript 6.0.2: typescript.js, its lib.*.d.ts files and package.json. */
    typescript: string;
    /** The audited lualib (every feature file, the module info and the full bundle). */
    lualib: string;
}

export interface Toolchain {
    schema: "vn-tsc/toolchain/1";
    versions: { vn_tsc_protocol: 1; typescript: string; typescript_to_lua: string; node: string };
    digests: ToolchainDigests;
    /** true when the digests equal digests.lock.json. */
    pinned: boolean;
}

export interface CompileResponse {
    v: 1;
    ok: boolean;
    side: Side;
    /** Module id of the first entry. */
    entry?: string;
    toolchain: { digests: ToolchainDigests & { types: string }; pinned: boolean };
    files: OutputFile[];
    diagnostics: Diagnostic[];
}

/** Caps from contracts 5.17 [INVENTED there]. */
export const MAX_MODULE_BYTES = 1024 * 1024;
export const MAX_BUNDLE_BYTES = 16 * 1024 * 1024;
