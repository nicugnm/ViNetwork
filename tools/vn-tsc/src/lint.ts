// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The `vn-ts-portable` lint profile (ADR-0004 b.2, b.3): rules for TypeScript that is valid but would
// behave differently on Luau than on a JS engine. Errors fail the build; warnings are reported.
//
//   VNTS2001 strict-boolean-expressions   error    X1: 0, "" and NaN are truthy in Luau
//   VNTS2002 no-null                      warning  X2: null and undefined are both nil
//   VNTS2003 eqeqeq                       warning  X12: == acts as ===
//   VNTS2004 no-order-dependent-iteration warning  X10: table order is not insertion order
//   VNTS2005 max-locals                   warning  X14: Luau allows 200 live locals per function
//   VNTS2006 restrict-plus-operands       error    `+` picks Luau `..` or `+` from the static types
//   VNTS2007 no-host-import-in-shared     error    shared code imports only @vn/shared (ADR-0004 c)
//   VNTS2008 no-nullable-array-element    error    X2, X11: nil cannot be stored in a Luau array

import ts = require("typescript");
import { createDiagnostic } from "./portability";
import type { Side } from "./protocol";

export const MAX_LOCALS_WARNING = 150;

const BAD_CONDITION_FLAGS =
    ts.TypeFlags.Number | ts.TypeFlags.NumberLiteral | ts.TypeFlags.String | ts.TypeFlags.StringLiteral |
    ts.TypeFlags.BigInt | ts.TypeFlags.BigIntLiteral | ts.TypeFlags.Any | ts.TypeFlags.Unknown |
    ts.TypeFlags.Enum | ts.TypeFlags.EnumLiteral | ts.TypeFlags.TemplateLiteral | ts.TypeFlags.StringMapping;

const OK_CONDITION_FLAGS =
    ts.TypeFlags.Boolean | ts.TypeFlags.BooleanLiteral | ts.TypeFlags.Null | ts.TypeFlags.Undefined |
    ts.TypeFlags.Void | ts.TypeFlags.Never | ts.TypeFlags.ESSymbol | ts.TypeFlags.UniqueESSymbol |
    ts.TypeFlags.Object | ts.TypeFlags.NonPrimitive;

/** Why a condition of this type can differ between JS and Luau, or undefined when it cannot. */
function conditionProblem(checker: ts.TypeChecker, type: ts.Type, depth = 0): string | undefined {
    if (depth > 8) return undefined;
    if (type.isUnion()) {
        for (const t of type.types) {
            const p = conditionProblem(checker, t, depth + 1);
            if (p !== undefined) return p;
        }
        return undefined;
    }
    if (type.isIntersection()) {
        for (const t of type.types) {
            if ((t.flags & BAD_CONDITION_FLAGS) !== 0) return checker.typeToString(t);
        }
        return undefined;
    }
    if ((type.flags & ts.TypeFlags.TypeParameter) !== 0) {
        const constraint = checker.getBaseConstraintOfType(type);
        if (constraint === undefined || constraint === type) return checker.typeToString(type);
        return conditionProblem(checker, constraint, depth + 1);
    }
    if ((type.flags & BAD_CONDITION_FLAGS) !== 0) return checker.typeToString(type);
    if ((type.flags & OK_CONDITION_FLAGS) !== 0) {
        // `{}` and `Object` admit primitives
        if ((type.flags & ts.TypeFlags.Object) !== 0 && checker.getPropertiesOfType(type).length === 0 &&
            type.getCallSignatures().length === 0 && type.getConstructSignatures().length === 0 &&
            checker.getIndexInfosOfType(type).length === 0) {
            return checker.typeToString(type);
        }
        return undefined;
    }
    return undefined;
}

type PlusKind = "number" | "string" | "boolean" | "other";

function plusKind(type: ts.Type): PlusKind {
    const parts = type.isUnion() ? type.types : [type];
    const all = (flags: ts.TypeFlags) => parts.every(t => (t.flags & flags) !== 0);
    if (all(ts.TypeFlags.NumberLike)) return "number";
    if (all(ts.TypeFlags.StringLike)) return "string";
    if (all(ts.TypeFlags.BooleanLike)) return "boolean";
    return "other";
}

function isObjectKeysCall(node: ts.Node): boolean {
    if (!ts.isCallExpression(node)) return false;
    const callee = node.expression;
    return ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) &&
        callee.expression.text === "Object" &&
        ["keys", "values", "entries", "getOwnPropertyNames"].includes(callee.name.text);
}

/** `Object.keys(x).length` and `Object.keys(x).sort(...)` do not depend on the order. */
function orderInsensitiveUse(call: ts.Node): boolean {
    const parent = call.parent;
    if (parent === undefined || !ts.isPropertyAccessExpression(parent) || parent.expression !== call) return false;
    return ["length", "sort", "toSorted"].includes(parent.name.text);
}

function isBooleanContext(node: ts.Expression): boolean {
    const parent = node.parent;
    if (parent === undefined) return false;
    if ((ts.isIfStatement(parent) || ts.isWhileStatement(parent) || ts.isDoStatement(parent)) && parent.expression === node) return true;
    if (ts.isForStatement(parent) && parent.condition === node) return true;
    if (ts.isConditionalExpression(parent) && parent.condition === node) return true;
    if (ts.isPrefixUnaryExpression(parent) && parent.operator === ts.SyntaxKind.ExclamationToken) return true;
    if (ts.isParenthesizedExpression(parent)) return isBooleanContext(parent);
    if (ts.isBinaryExpression(parent) &&
        (parent.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || parent.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
        // the left operand decides the result; the right one matters when the whole is a condition
        return parent.left === node || isBooleanContext(parent);
    }
    if (ts.isBinaryExpression(parent) && parent.left === node &&
        (parent.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandEqualsToken || parent.operatorToken.kind === ts.SyntaxKind.BarBarEqualsToken)) {
        // `a ||= b` and `a &&= b` test the truthiness of a
        return true;
    }
    return false;
}

function countFunctionLocals(body: ts.Node): number {
    let count = 0;
    const visit = (node: ts.Node): void => {
        if (node !== body && ts.isFunctionLike(node)) {
            if (ts.isFunctionDeclaration(node) && node.name !== undefined) count++;
            return;
        }
        if (ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node)) {
            if (ts.isIdentifier(node.name)) count++;
        } else if (ts.isClassDeclaration(node) || ts.isEnumDeclaration(node)) {
            count++;
        } else if (ts.isImportSpecifier(node) || ts.isNamespaceImport(node) || (ts.isImportClause(node) && node.name !== undefined)) {
            count++;
        }
        ts.forEachChild(node, visit);
    };
    if (ts.isFunctionLike(body)) {
        for (const p of (body as ts.SignatureDeclaration).parameters) visit(p);
        const b = (body as ts.FunctionLikeDeclaration).body;
        if (b !== undefined) visit(b);
    } else {
        ts.forEachChild(body, visit);
    }
    return count;
}

/** True when `type` admits undefined, null or void (unknown and any are left to the author). */
function admitsNil(type: ts.Type): boolean {
    const parts = type.isUnion() ? type.types : [type];
    return parts.some(t => (t.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null | ts.TypeFlags.Void)) !== 0);
}

/** The element types of an array or tuple type whose elements may be nil, as text, else undefined. */
function nullableElement(checker: ts.TypeChecker, type: ts.Type): string | undefined {
    if (checker.isArrayType(type)) {
        const [element] = checker.getTypeArguments(type as ts.TypeReference);
        return element !== undefined && admitsNil(element) ? checker.typeToString(element) : undefined;
    }
    if (checker.isTupleType(type)) {
        const target = (type as ts.TypeReference).target as ts.TupleType;
        const elements = checker.getTypeArguments(type as ts.TypeReference);
        for (const [i, element] of elements.entries()) {
            const optional = (target.elementFlags[i] & ts.ElementFlags.Optional) !== 0;
            if (admitsNil(element) || optional) return checker.typeToString(element);
        }
    }
    return undefined;
}

function isRelative(specifier: string): boolean {
    return specifier.startsWith("./") || specifier.startsWith("../");
}

export function lintPortable(
    program: ts.Program,
    files: readonly ts.SourceFile[],
    side: Side,
    isSharedFile: (file: ts.SourceFile) => boolean,
): ts.Diagnostic[] {
    const checker = program.getTypeChecker();
    const out: ts.Diagnostic[] = [];
    const warn = ts.DiagnosticCategory.Warning;

    for (const file of files) {
        const shared = side === "shared" || isSharedFile(file);
        const visit = (node: ts.Node): void => {
            if (ts.isFunctionLike(node) && (node as ts.FunctionLikeDeclaration).body !== undefined) {
                const locals = countFunctionLocals(node);
                if (locals >= MAX_LOCALS_WARNING) {
                    out.push(createDiagnostic(node, 2005, `this function declares ${locals} locals; Luau refuses more than 200 live locals per function (ADR-0004 X14)`, warn));
                }
            }
            const isLogical = ts.isBinaryExpression(node) &&
                (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || node.operatorToken.kind === ts.SyntaxKind.BarBarToken);
            if (ts.isExpression(node) && !ts.isParenthesizedExpression(node) && !isLogical && isBooleanContext(node)) {
                const problem = conditionProblem(checker, checker.getTypeAtLocation(node));
                if (problem !== undefined) {
                    out.push(createDiagnostic(node, 2001, `condition of type '${problem}' is not a boolean: 0, "" and NaN are truthy in Luau (ADR-0004 X1); compare explicitly`));
                }
            }
            if (node.kind === ts.SyntaxKind.NullKeyword && !(node.parent !== undefined && ts.isLiteralTypeNode(node.parent))) {
                const parent = node.parent;
                const looseNullCheck = parent !== undefined && ts.isBinaryExpression(parent) &&
                    (parent.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken || parent.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken);
                if (!looseNullCheck) {
                    out.push(createDiagnostic(node, 2002, "null is nil in Luau, the same as undefined: keys holding it vanish and === null also matches undefined (ADR-0004 X2); use undefined", warn));
                }
            }
            if (ts.isBinaryExpression(node)) {
                const op = node.operatorToken.kind;
                if (op === ts.SyntaxKind.EqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken) {
                    const isNullish = (e: ts.Expression) => e.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(e) && e.text === "undefined");
                    if (!isNullish(node.left) && !isNullish(node.right)) {
                        out.push(createDiagnostic(node.operatorToken, 2003, "== and != do not coerce in Luau: they act as === and !== (ADR-0004 X12); write === or !==", warn));
                    }
                }
                if (op === ts.SyntaxKind.PlusToken || op === ts.SyntaxKind.PlusEqualsToken) {
                    const lt = checker.getTypeAtLocation(node.left);
                    const rt = checker.getTypeAtLocation(node.right);
                    const l = plusKind(lt);
                    const r = plusKind(rt);
                    const ok = (l === "number" && r === "number") ||
                        (l === "string" && r !== "other") || (r === "string" && l !== "other");
                    if (!ok) {
                        out.push(createDiagnostic(node, 2006, `+ with operand types '${checker.typeToString(lt)}' and '${checker.typeToString(rt)}': vn-tsc picks Luau's .. or + from the static types, so both must be numbers or one a string; convert explicitly`));
                    }
                }
            }
            // X2, X11: an array type whose elements may be undefined or null, where it is declared
            // (array literals with them are VNTS1009). Optional tuple elements count too.
            if ((ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isPropertyDeclaration(node) ||
                ts.isPropertySignature(node)) && node.type !== undefined) {
                const element = nullableElement(checker, checker.getTypeFromTypeNode(node.type));
                if (element !== undefined) {
                    out.push(createDiagnostic(node.type, 2008, `array elements of type '${element}' may be undefined or null, which is nil in Luau: storing it ends the array (ADR-0004 X2, X11); use a sentinel value or a Map`));
                }
            }
            if (ts.isForInStatement(node)) {
                out.push(createDiagnostic(node, 2004, "for...in follows Luau table order, not insertion order (ADR-0004 X10); use a Map or sort the keys", warn));
            }
            if (isObjectKeysCall(node) && !orderInsensitiveUse(node)) {
                out.push(createDiagnostic(node, 2004, "Object.keys/values/entries follow Luau table order, not insertion order (ADR-0004 X10); use a Map or sort the keys", warn));
            }
            if (shared && (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
                node.moduleSpecifier !== undefined && ts.isStringLiteral(node.moduleSpecifier)) {
                const spec = node.moduleSpecifier.text;
                const typeOnly = ts.isImportDeclaration(node) ? node.importClause?.isTypeOnly === true : node.isTypeOnly;
                if (!typeOnly && !isRelative(spec) && spec !== "@vn/shared") {
                    out.push(createDiagnostic(node.moduleSpecifier, 2007, `shared code may import only relative shared modules and @vn/shared, not "${spec}" (ADR-0004 c)`));
                }
            }
            ts.forEachChild(node, visit);
        };
        const topLevel = countFunctionLocals(file);
        if (topLevel >= MAX_LOCALS_WARNING) {
            out.push(createDiagnostic(file, 2005, `this module declares ${topLevel} top-level locals; Luau refuses more than 200 live locals per function (ADR-0004 X14)`, warn));
        }
        ts.forEachChild(file, visit);
    }
    return out;
}
