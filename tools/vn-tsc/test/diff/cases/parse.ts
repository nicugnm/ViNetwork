// SPDX-License-Identifier: MIT OR Apache-2.0
// Number(), parseInt, parseFloat, isNaN/isFinite and the Number.* predicates.
import { esc, num } from "../lib/fmt";

const inputs = [
    "", " ", "0", "-0", "+1", "1e3", "1E-3", ".5", "5.", "0x1f", "0X1F", "-0x1f", "0b101", "0o17", "1_000",
    "12px", "  42  ", "\t\n7 ", "Infinity", "-Infinity", "+Infinity", "infinity", "NaN", "1e400", "-1e400",
    "9007199254740993", "0.1e1", "1e", "e1", "--1", "1.2.3", "٣", "0x", "00012", "-.5e-3",
];
for (const s of inputs) {
    out(`[${esc(s)}] Number=${num(Number(s))} int=${num(parseInt(s))} int16=${num(parseInt(s, 16))} float=${num(parseFloat(s))}`);
}
for (const [s, radix] of [["ff", 16], ["zz", 36], ["777", 8], ["102", 2], ["10", 37], ["10", 1], ["10", 0], ["-7f", 16], ["0x10", 16], ["0x10", 10]] as [string, number][]) {
    out(`parseInt(${s}, ${radix}) = ${num(parseInt(s, radix))}`);
}
for (const x of [0, -0, 1.5, NaN, Infinity, -Infinity, 2 ** 53, 2 ** 53 + 2, 1e300, -1]) {
    out(`${num(x)}: isNaN=${isNaN(x)} isFinite=${isFinite(x)} N.isNaN=${Number.isNaN(x)} N.isFinite=${Number.isFinite(x)} N.isInteger=${Number.isInteger(x)}`);
}
out(`${num(Number(true))} ${num(Number(false))} ${num(Number(undefined))}`);
out(`${num(Number.MAX_SAFE_INTEGER)} ${num(Number.MIN_SAFE_INTEGER)} ${num(Number.EPSILON)} ${num(Number.MAX_VALUE)} ${num(Number.MIN_VALUE)}`);
out(`${num(Number.POSITIVE_INFINITY)} ${num(Number.NEGATIVE_INFINITY)} ${num(Number.NaN)}`);
