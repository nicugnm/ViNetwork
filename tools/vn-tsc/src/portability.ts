// SPDX-License-Identifier: MIT OR Apache-2.0
//
// TP4 (ADR-0004 b.1, b.3): language features with no faithful Luau translation fail to compile, with
// a VNTS1xxx error at the use site, instead of compiling to code that behaves differently.
//
//   VNTS1001 BigInt (X7)                       VNTS1008 top-level await
//   VNTS1002 regular expression literals (X8)  VNTS1009 null or holes in array literals (X2, X11)
//   VNTS1003 labels (X8)                       VNTS1010 a host module of another side
//   VNTS1004 async generators, for await (X8)  VNTS1011 delete on an array element (X11)
//   VNTS1005 a standard global outside the dialect (X8, X15)
//   VNTS1006 the `arguments` object            VNTS1013 decorators
//   VNTS1007 import(), import.meta             VNTS1014 `using` declarations
//                                              VNTS1015 ECMAScript private names (#x)

import ts = require("typescript");
import type { Side } from "./protocol";

/** Standard-library values the audited lualib implements (everything else is VNTS1005). */
export const ALLOWED_GLOBALS: ReadonlySet<string> = new Set([
    "Array", "Object", "String", "Number", "Boolean", "Math", "Map", "Set", "WeakMap", "WeakSet", "Promise",
    "Symbol", "Error", "EvalError", "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError",
    "AggregateError", "parseInt", "parseFloat", "isNaN", "isFinite", "NaN", "Infinity", "undefined",
]);

const GLOBAL_HINTS: Readonly<Record<string, string>> = {
    Date: "use vn.time (tick time) or vn.time.wall()",
    RegExp: "use vn.text (linear-time patterns)",
    JSON: "use vn.json",
    Intl: "locale-dependent formatting is not available",
    Proxy: "not available",
    Reflect: "not available",
    WeakRef: "not available (garbage-collection timing is not observable)",
    FinalizationRegistry: "not available (garbage-collection timing is not observable)",
    BigInt: "integers are doubles, exact to 2^53 (X7)",
    eval: "code from strings is not available (script.eval is a host capability)",
    Function: "code from strings is not available",
    globalThis: "there is no global object",
    console: "use the host's logging API",
    setTimeout: "use the host's timers API",
    setInterval: "use the host's timers API",
    queueMicrotask: "host microtasks drain at entry end (X13)",
    ArrayBuffer: "use vn.buffer",
    SharedArrayBuffer: "not available",
    DataView: "use vn.buffer",
    Atomics: "not available",
    encodeURIComponent: "not available",
    decodeURIComponent: "not available",
    encodeURI: "not available",
    decodeURI: "not available",
};

/** Host module prefixes per side (`@vn/<side>`); `@vn/shared` is usable everywhere. */
const SIDE_HOST_MODULES: Readonly<Record<string, Side | "any">> = {
    "@vn/client": "client",
    "@vn/sim": "sim",
    "@vn/service": "service",
    "@vn/shared": "any",
};

export function createDiagnostic(
    node: ts.Node | ts.SourceFile,
    code: number,
    message: string,
    category: ts.DiagnosticCategory = ts.DiagnosticCategory.Error,
): ts.Diagnostic {
    const file = node.getSourceFile();
    const start = ts.isSourceFile(node) ? 0 : node.getStart(file);
    const length = ts.isSourceFile(node) ? 0 : node.getEnd() - start;
    return { category, code, file, start, length, messageText: message, source: "vn-tsc" };
}

function isInTypePosition(node: ts.Node): boolean {
    for (let n: ts.Node | undefined = node.parent; n !== undefined; n = n.parent) {
        if (ts.isTypeNode(n) || ts.isTypeAliasDeclaration(n) || ts.isInterfaceDeclaration(n)) return true;
        if (ts.isExpressionWithTypeArguments(n) && n.parent !== undefined && ts.isHeritageClause(n.parent) &&
            n.parent.token === ts.SyntaxKind.ImplementsKeyword) return true;
        if (ts.isStatement(n) || ts.isSourceFile(n)) return false;
    }
    return false;
}

/** True when `id` is a value reference (not a declaration name, property name or type). */
function isValueReference(id: ts.Identifier): boolean {
    const parent = id.parent;
    if (parent === undefined) return false;
    if ((ts.isPropertyAccessExpression(parent) || ts.isQualifiedName(parent)) &&
        (ts.isPropertyAccessExpression(parent) ? parent.name === id : parent.right === id)) return false;
    if ((ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent) || ts.isMethodDeclaration(parent) ||
        ts.isPropertySignature(parent) || ts.isMethodSignature(parent) || ts.isGetAccessor(parent) ||
        ts.isSetAccessor(parent) || ts.isEnumMember(parent)) && parent.name === id) return false;
    if ((ts.isVariableDeclaration(parent) || ts.isFunctionDeclaration(parent) || ts.isClassDeclaration(parent) ||
        ts.isParameter(parent) || ts.isBindingElement(parent) || ts.isImportSpecifier(parent) ||
        ts.isImportClause(parent) || ts.isNamespaceImport(parent) || ts.isExportSpecifier(parent) ||
        ts.isLabeledStatement(parent) || ts.isBreakOrContinueStatement(parent) || ts.isFunctionExpression(parent) ||
        ts.isClassExpression(parent) || ts.isTypeParameterDeclaration(parent) || ts.isModuleDeclaration(parent) ||
        ts.isEnumDeclaration(parent) || ts.isInterfaceDeclaration(parent) || ts.isTypeAliasDeclaration(parent)) &&
        (parent as ts.NamedDeclaration).name === id) return false;
    if (ts.isJsxAttribute(parent)) return false;
    return !isInTypePosition(id);
}

function isDefaultLibSymbol(program: ts.Program, symbol: ts.Symbol): boolean {
    const declarations = symbol.getDeclarations();
    if (declarations === undefined || declarations.length === 0) return false;
    return declarations.every(d => program.isSourceFileDefaultLibrary(d.getSourceFile()));
}

function isArrayLike(checker: ts.TypeChecker, type: ts.Type): boolean {
    if (checker.isArrayType(type) || checker.isTupleType(type)) return true;
    if (type.isUnion()) return type.types.some(t => isArrayLike(checker, t));
    return false;
}

export function checkPortability(program: ts.Program, files: readonly ts.SourceFile[], side: Side): ts.Diagnostic[] {
    const checker = program.getTypeChecker();
    const out: ts.Diagnostic[] = [];

    const visit = (node: ts.Node, functionDepth: number): void => {
        switch (node.kind) {
            case ts.SyntaxKind.BigIntLiteral:
            case ts.SyntaxKind.BigIntKeyword:
                out.push(createDiagnostic(node, 1001, "BigInt is not available in the ViNetwork dialect: numbers are doubles, integers are exact to 2^53 (ADR-0004 X7)"));
                break;
            case ts.SyntaxKind.RegularExpressionLiteral:
                out.push(createDiagnostic(node, 1002, "regular expressions are not available in the ViNetwork dialect; use vn.text (ADR-0004 X8)"));
                break;
            case ts.SyntaxKind.LabeledStatement:
                out.push(createDiagnostic(node, 1003, "labels are not available in the ViNetwork dialect (ADR-0004 X8)"));
                break;
            case ts.SyntaxKind.ForOfStatement:
                if ((node as ts.ForOfStatement).awaitModifier !== undefined) {
                    out.push(createDiagnostic(node, 1004, "for await is not available in the ViNetwork dialect (ADR-0004 X8)"));
                }
                break;
            case ts.SyntaxKind.Decorator:
                out.push(createDiagnostic(node, 1013, "decorators are not available in the ViNetwork dialect"));
                break;
            case ts.SyntaxKind.PrivateIdentifier:
                // TypeScriptToLua turns #x into an ordinary "#x" key (visible to Object.keys, `in`)
                // and crashes on static ones, so neither is faithful.
                out.push(createDiagnostic(node, 1015, "ECMAScript private names (#x) are not available in the ViNetwork dialect; use the TypeScript `private` modifier"));
                break;
            case ts.SyntaxKind.MetaProperty:
                out.push(createDiagnostic(node, 1007, "import.meta is not available in the ViNetwork dialect"));
                break;
            case ts.SyntaxKind.ArrayLiteralExpression:
                for (const element of (node as ts.ArrayLiteralExpression).elements) {
                    if (element.kind === ts.SyntaxKind.OmittedExpression) {
                        out.push(createDiagnostic(node, 1009, "array literals with holes are not available: Luau arrays cannot hold gaps (ADR-0004 X11)"));
                    } else if (element.kind === ts.SyntaxKind.NullKeyword ||
                        (ts.isIdentifier(element) && element.text === "undefined")) {
                        out.push(createDiagnostic(element, 1009, "null and undefined in array literals are not available: both are nil, which ends a Luau array (ADR-0004 X2)"));
                    }
                }
                break;
            case ts.SyntaxKind.DeleteExpression: {
                const target = (node as ts.DeleteExpression).expression;
                if (ts.isElementAccessExpression(target) && isArrayLike(checker, checker.getTypeAtLocation(target.expression))) {
                    out.push(createDiagnostic(node, 1011, "delete on an array element is not available: it would leave a gap (ADR-0004 X11); use splice"));
                }
                break;
            }
            case ts.SyntaxKind.CallExpression: {
                const call = node as ts.CallExpression;
                if (call.expression.kind === ts.SyntaxKind.ImportKeyword) {
                    out.push(createDiagnostic(node, 1007, "dynamic import() is not available: modules are imported statically (ADR-0004 d.1)"));
                }
                break;
            }
            case ts.SyntaxKind.AwaitExpression:
                if (functionDepth === 0) {
                    out.push(createDiagnostic(node, 1008, "top-level await is not available; await inside an async function"));
                }
                break;
            case ts.SyntaxKind.VariableDeclarationList: {
                // AwaitUsing is Const | Using, so compare the block-scope bits, not single flags.
                const kind = (node as ts.VariableDeclarationList).flags & ts.NodeFlags.BlockScoped;
                if (kind === ts.NodeFlags.Using || kind === ts.NodeFlags.AwaitUsing) {
                    out.push(createDiagnostic(node, 1014, "using declarations are not available in the ViNetwork dialect yet"));
                }
                break;
            }
            case ts.SyntaxKind.ImportDeclaration:
            case ts.SyntaxKind.ExportDeclaration: {
                const spec = (node as ts.ImportDeclaration | ts.ExportDeclaration).moduleSpecifier;
                if (spec !== undefined && ts.isStringLiteral(spec)) {
                    const owner = SIDE_HOST_MODULES[spec.text];
                    if (owner !== undefined && owner !== "any" && side !== "shared" && owner !== side) {
                        out.push(createDiagnostic(spec, 1010, `"${spec.text}" is the ${owner} side's host module; this is ${side} code`));
                    }
                }
                break;
            }
            case ts.SyntaxKind.Identifier: {
                const id = node as ts.Identifier;
                if (!isValueReference(id)) break;
                if (id.text === "arguments") {
                    const symbol = checker.getSymbolAtLocation(id);
                    const declarations = symbol?.getDeclarations();
                    if (symbol === undefined || declarations === undefined || declarations.length === 0 || isDefaultLibSymbol(program, symbol)) {
                        out.push(createDiagnostic(id, 1006, "the arguments object is not available; use rest parameters"));
                    }
                    break;
                }
                const symbol = checker.getSymbolAtLocation(id);
                if (symbol === undefined || !isDefaultLibSymbol(program, symbol)) break;
                if (!ALLOWED_GLOBALS.has(id.text)) {
                    const hint = GLOBAL_HINTS[id.text];
                    out.push(createDiagnostic(id, 1005, `${id.text} is not available in the ViNetwork dialect${hint !== undefined ? `: ${hint}` : ""} (ADR-0004 X8, X15)`));
                }
                break;
            }
            default:
                break;
        }
        if (ts.isFunctionLike(node)) {
            const fn = node as ts.SignatureDeclaration & { asteriskToken?: ts.AsteriskToken };
            const isAsync = ts.getCombinedModifierFlags(node as ts.Declaration) & ts.ModifierFlags.Async;
            if (fn.asteriskToken !== undefined && isAsync) {
                out.push(createDiagnostic(node, 1004, "async generators are not available in the ViNetwork dialect (ADR-0004 X8)"));
            }
            ts.forEachChild(node, child => visit(child, functionDepth + 1));
            return;
        }
        ts.forEachChild(node, child => visit(child, functionDepth));
    };

    for (const file of files) {
        ts.forEachChild(file, child => visit(child, 0));
    }
    return out;
}
