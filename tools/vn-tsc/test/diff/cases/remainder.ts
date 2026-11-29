// SPDX-License-Identifier: MIT OR Apache-2.0
// X4 / TP8: % is the JS truncating remainder.
import { EDGE, num } from "../lib/fmt";

const divisors = [1, -1, 2, -2, 3, -3, 0.5, 0.3, -0.75, 7, 2 ** 32, NaN, Infinity, -Infinity, 0, -0];
for (const x of EDGE) {
    const row: string[] = [];
    for (const d of divisors) row.push(num(x % d));
    out(num(x) + ": " + row.join(" "));
}
let acc = 17;
acc %= 5;
out("assign " + num(acc));
let neg = -17;
neg %= 5;
out("assign " + num(neg));
out(num(-7 % 3) + " " + num(7 % -3) + " " + num(-7 % -3) + " " + num(5.5 % 2) + " " + num(-5.5 % 2));
const big = 2 ** 53;
out(num(big % 3) + " " + num((big + 2) % 7) + " " + num(-big % 10));
