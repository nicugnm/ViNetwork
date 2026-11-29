// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The vn-tsc plugin for the patched typescript-to-lua:
//   VNTS3001 (TP7) code needs a lualib feature the audited lualib does not provide;
//   VNTS3002 the output would include a Lua file that is not compiled from the project's TypeScript
//            (no prebuilt Lua from node_modules or the disk: everything shipped is compiled here).

import ts = require("typescript");
import { readFileSync } from "node:fs";
import { join, normalize } from "node:path";
import type * as Tstl from "typescript-to-lua";
import { createDiagnostic } from "./portability";
import { LUALIB_DIR } from "./toolchain";

let curated: ReadonlySet<string> | undefined;

/** Feature names in the audited lualib (its lualib_module_info.json). */
export function curatedFeatures(): ReadonlySet<string> {
    if (curated === undefined) {
        const info = JSON.parse(readFileSync(join(LUALIB_DIR, "lualib_module_info.json"), "utf8")) as Record<string, unknown>;
        curated = new Set(Object.keys(info));
    }
    return curated;
}

export function createVnPlugin(projectFiles: ReadonlySet<string>): Tstl.Plugin {
    const features = curatedFeatures();
    const sourceFileVisitor = (node: ts.SourceFile, context: Tstl.TransformationContext): Tstl.File => {
        const [file] = context.superTransformNode(node) as Tstl.File[];
        for (const feature of [...context.usedLuaLibFeatures]) {
            if (!features.has(feature)) {
                context.diagnostics.push(createDiagnostic(node, 3001,
                    `this module needs the lualib feature '${feature}', which the audited ViNetwork lualib does not provide (ADR-0004 TP7); the construct using it is outside the dialect`));
                context.usedLuaLibFeatures.delete(feature);
            }
        }
        return file;
    };
    return {
        visitors: { [ts.SyntaxKind.SourceFile]: sourceFileVisitor } as Tstl.Visitors,
        beforeEmit(program: ts.Program, _options: Tstl.CompilerOptions, _host: Tstl.EmitHost, result: Tstl.EmitFile[]) {
            const diagnostics: ts.Diagnostic[] = [];
            for (const file of result) {
                const sources = file.sourceFiles ?? [];
                const fromProject = sources.length > 0 && sources.every(sf => projectFiles.has(normalize(sf.fileName)));
                const isLualib = sources.length === 0 && /(^|[\\/])lualib_bundle\.luau$/.test(file.outputPath);
                if (!fromProject && !isLualib) {
                    const first = program.getSourceFiles().find(sf => projectFiles.has(normalize(sf.fileName)));
                    const message = `the output would include '${file.outputPath}', which is not compiled from this resource's TypeScript; vn-tsc does not bundle prebuilt Lua`;
                    diagnostics.push(first !== undefined ? createDiagnostic(first, 3002, message) :
                        { category: ts.DiagnosticCategory.Error, code: 3002, file: undefined, start: undefined, length: undefined, messageText: message, source: "vn-tsc" });
                }
            }
            return diagnostics;
        },
    };
}
