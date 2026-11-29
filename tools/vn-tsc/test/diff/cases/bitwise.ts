// SPDX-License-Identifier: MIT OR Apache-2.0
// X6 / TP1 + TP2: 32-bit bitwise operators with ToInt32/ToUint32 results.
import { EDGE, num } from "../lib/fmt";

const others = [0, 1, -1, 3, 31, 32, 33, -33, 2 ** 31, 0x0f0f0f0f, -0x12345678, 1.9, -1.9, NaN];
for (const x of EDGE) {
    out(`${num(x)}: ~${num(~x)} |0 ${num(x | 0)} >>>0 ${num(x >>> 0)} >>0 ${num(x >> 0)}`);
    const row: string[] = [];
    for (const y of others) {
        row.push(`${num(x & y)},${num(x | y)},${num(x ^ y)},${num(x << y)},${num(x >> y)},${num(x >>> y)}`);
    }
    out("  " + row.join(" "));
}

// literals and nesting
out(`${5 & 3} ${5 | 3} ${5 ^ 3} ${~5} ${1 << 31} ${1 << 32} ${-1 >>> 0} ${-1 >>> 28} ${-1 >> 28} ${0xffffffff | 0}`);
out(`${(0xdeadbeef ^ 0xcafebabe) >>> 0} ${((0x7fffffff + 1) | 0)} ${~~3.7} ${~~-3.7} ${-(2 ** 31) >> 31}`);

// compound assignment
let v = 0x12345678;
v &= 0xff00ff00;
out(num(v));
v |= 0x0f;
out(num(v));
v ^= -1;
out(num(v));
v <<= 4;
out(num(v));
v >>= 2;
out(num(v));
v >>>= 1;
out(num(v));

// Jenkins one-at-a-time ("joaat"), the usual name-hash shape (ADR-0004 LM1-2)
function joaat(s: string): number {
    let h = 0;
    for (let i = 0; i < s.length; i++) {
        h = (h + s.charCodeAt(i)) | 0;
        h = (h + (h << 10)) | 0;
        h ^= h >>> 6;
    }
    h = (h + (h << 3)) | 0;
    h ^= h >>> 11;
    h = (h + (h << 15)) | 0;
    return h >>> 0;
}
for (const name of ["", "adder", "ADDER", "vinetwork", "a-much-longer-identifier_0123456789"]) {
    out(`joaat(${name}) = ${joaat(name)}`);
}

// FNV-1a 32 with explicit 16-bit multiply halves (Math.imul is not used)
function fnv1a(s: string): number {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) {
        h ^= s.charCodeAt(i);
        const lo = (h & 0xffff) * 0x193;
        const hi = ((h >>> 16) * 0x193) & 0xffff;
        h = (lo + (hi << 16) + ((h & 0xffff) << 24)) >>> 0;
    }
    return h >>> 0;
}
for (const name of ["", "a", "foobar", "vinetwork"]) out(`fnv1a(${name}) = ${fnv1a(name)}`);

// xorshift32 PRNG sequence
let state = 2463534242;
const seq: string[] = [];
for (let i = 0; i < 8; i++) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    seq.push(String(state >>> 0));
}
out(seq.join(" "));
