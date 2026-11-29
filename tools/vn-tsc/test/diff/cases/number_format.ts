// SPDX-License-Identifier: MIT OR Apache-2.0
// X5 / TP9: JS Number-to-String in String(), templates, concatenation and toString().
import { EDGE } from "../lib/fmt";

for (const x of EDGE) {
    const viaString = String(x);
    const viaTemplate = `${x}`;
    const viaConcat = "" + x;
    const viaMethod = x.toString();
    out(viaString + (viaTemplate === viaString && viaConcat === viaString && viaMethod === viaString ? "" : " MISMATCH"));
}

// literals are formatted at compile time
out(`${0.1} ${-0} ${1e21} ${1e-7} ${5e-324} ${2 ** 53} ${123e-20} ${-1.5e300}`);
out("lit " + 1e100 + " " + -2.5e-8 + " " + 0x10 + " " + 1_000_000);

// arithmetic results
out(String(0.1 + 0.2) + " " + String(1 / 3) + " " + String(2 / 3) + " " + String(-1 / 0) + " " + String(0 / 0));
out(String(9007199254740993) + " " + String(2 ** 53 + 1) + " " + String(-(2 ** 53) - 1));
out(String(1e21 - 1) + " " + String(999999999999999900000) + " " + String(1e21 + 1e5));
out(String(1 / 3 * 1e-6) + " " + String(4.35 * 100) + " " + String(1.005 * 1000));

// radix toString (integers and fractions)
for (const x of [0, 1, -1, 255, -255, 4294967295, 2 ** 53, 0.5, -0.25, 3.75]) {
    out(`${x}: ${x.toString(2)} ${x.toString(8)} ${x.toString(16)} ${x.toString(36)}`);
}
out((NaN).toString(16) + " " + (Infinity).toString(2) + " " + (-Infinity).toString(36));

// toFixed
for (const x of [0, -0, 1, 1.5, 2.5, -2.5, 1.005, 0.000001, 123.456, -0.0001, 1e20, 1e21, NaN, Infinity]) {
    out(`${String(x)} ${x.toFixed(0)} ${x.toFixed(2)} ${x.toFixed(5)}`);
}

// values of other static types
const values: (number | string | boolean)[] = [1, "s", true, false];
out(values.map(v => String(v)).join("|"));
const nothing: number | undefined = values.length > 100 ? 0 : undefined;
out(String(nothing) + " " + `${nothing}`);
const maybe: number | undefined = values.length > 100 ? 1 : undefined;
out(`maybe=${maybe} n=${values.length}`);
const flag = values.length > 2;
out("flag " + flag + " " + String(!flag));
