// SPDX-License-Identifier: MIT OR Apache-2.0
// Math functions on the edge values.
import { EDGE, num } from "../lib/fmt";

for (const x of EDGE) {
    out(`${num(x)}: floor=${num(Math.floor(x))} ceil=${num(Math.ceil(x))} round=${num(Math.round(x))} trunc=${num(Math.trunc(x))} sign=${num(Math.sign(x))} abs=${num(Math.abs(x))}`);
}
for (const x of [0, -0, 0.25, 1, 2, 4, 1e-300, 1e300, NaN, Infinity, -1]) {
    out(`${num(x)}: sqrt=${num(Math.sqrt(x))} ln=${num(Math.log(x))} exp=${num(Math.exp(x))}`);
}
for (const [a, b] of [[2, 10], [2, 0.5], [-8, 1 / 3], [0, 0], [NaN, 0], [1, NaN], [1, Infinity], [-1, Infinity], [-1, -Infinity], [0.5, Infinity], [2, -Infinity], [-0, -1], [0, -1], [-2, 3], [10, 21], [10, -7], [Infinity, 0], [-Infinity, 3]] as [number, number][]) {
    out(`pow(${num(a)}, ${num(b)}) = ${num(a ** b)} ${num(Math.pow(a, b))}`);
}
let sq = 3;
sq **= 3;
out(`sq=${sq} ${2 ** 3 ** 2} ${(-2) ** 2}`);
out(`max=${num(Math.max(1, 3, 2))} min=${num(Math.min(1, 3, 2))} max0=${num(Math.max(-0, 0))} min0=${num(Math.min(0, -0))}`);
out(`maxNaN=${num(Math.max(1, NaN, 3))} minNaN=${num(Math.min(NaN, 1))} maxNone=${num(Math.max())} minNone=${num(Math.min())}`);
out(`atan2=${num(Math.atan2(1, 1))} ${num(Math.atan2(-0, -1))} ${num(Math.atan2(0, -0))}`);
out(`trig=${num(Math.sin(0))} ${num(Math.cos(0))} ${num(Math.tan(0))} ${num(Math.asin(1))} ${num(Math.acos(1))} ${num(Math.atan(1))}`);
out(`log10=${num(Math.log10(1000))} log2=${num(Math.log2(8))}`);
out(`PI=${num(Math.PI)} E=${num(Math.E)} LN2=${num(Math.LN2)} SQRT2=${num(Math.SQRT2)}`);
out(`fround-free arithmetic: ${num(0.1 * 3)} ${num(1e16 + 1)} ${num(2 ** 53 + 1 - 2 ** 53)} ${num(5e-324 / 2)} ${num(-5e-324 / 2)}`);
out(`div: ${num(1 / 0)} ${num(-1 / 0)} ${num(1 / -0)} ${num(0 / 0)} ${num(-0 * 5)} ${num(-0 + 0)} ${num(-0 - 0)}`);
let i = 0;
const incs = [i++, i++, ++i, i--, --i];
out(`incs=${incs.join(",")} i=${i}`);
