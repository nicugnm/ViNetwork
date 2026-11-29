// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Shared helpers for the differential cases (also exercises cross-module require).

/** JS String(x), plus a marker for -0 (String(-0) is "0"). */
export function num(x: number): string {
    if (x === 0 && 1 / x < 0) return "-0";
    return String(x);
}

/** Control characters as escapes, so a value fits on one output line. */
export function esc(s: string): string {
    return s.replaceAll("\\", "\\\\").replaceAll("\n", "\\n").replaceAll("\r", "\\r").replaceAll("\t", "\\t");
}

/** Writes `label: v1 v2 ...` with num() for every value. */
export function show(label: string, ...values: number[]): void {
    out(label + ": " + values.map(v => num(v)).join(" "));
}

/** Writes `label: true|false`. */
export function check(label: string, value: boolean): void {
    out(label + ": " + (value ? "true" : "false"));
}

/** The edge values every numeric case uses (ADR-0004 b.4 inputs). */
export const EDGE: readonly number[] = [
    0, -0, 1, -1, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5, 0.1, 0.2, 0.30000000000000004, 1 / 3, 2 / 3,
    NaN, Infinity, -Infinity,
    2 ** 31 - 1, 2 ** 31, -(2 ** 31), -(2 ** 31) - 1, 2 ** 32 - 1, 2 ** 32, 2 ** 32 + 1, -(2 ** 32),
    2 ** 53 - 1, 2 ** 53, 2 ** 53 + 2, -(2 ** 53), -(2 ** 53) - 2, 2 ** 64, 2 ** 70 + 2 ** 20,
    1e21, 1e-7, 1.5e-7, 1e-6, 123e-20, 1e300, 1.7976931348623157e308, -1.7976931348623157e308,
    5e-324, -5e-324, 2.2250738585072014e-308, 2.225073858507201e-308,
    123456789, 0.000123, 100, 1e20, 4.35, 255.5, -255.75, 3.14159, 9.999999999999999e22,
];
