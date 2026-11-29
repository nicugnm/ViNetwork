// SPDX-License-Identifier: MIT OR Apache-2.0
// X10: Map and Set keep insertion order; array methods.
import { num } from "../lib/fmt";

const m = new Map<string, number>();
for (const k of ["z", "a", "m", "b", "y"]) m.set(k, k.charCodeAt(0));
m.delete("m");
m.set("z", 0);
m.set("m", 13);
out([...m.keys()].join(",") + " size=" + String(m.size));
out([...m.entries()].map(([k, v]) => `${k}=${v}`).join(","));
let sum = 0;
m.forEach(v => {
    sum += v;
});
out(`sum=${sum} has(a)=${m.has("a")} has(m)=${m.has("m")} get(q)=${m.get("q")}`);

const numKeys = new Map<number, string>([[3, "c"], [1, "a"], [2, "b"]]);
numKeys.set(0.5, "half");
numKeys.set(-0, "zero");
out([...numKeys].map(([k, v]) => `${num(k)}:${v}`).join(" ") + ` get0=${numKeys.get(0)}`);

const set = new Set<number>([5, 1, 5, 3, 1, 4]);
set.add(2);
set.delete(1);
set.add(1);
out([...set].join(",") + ` size=${set.size} has3=${set.has(3)}`);
const objKey = { id: 1 };
const objSet = new Set<object>([objKey, { id: 1 }]);
out(`objSet=${objSet.size} ${objSet.has(objKey)} ${objSet.has({ id: 1 })}`);

// arrays
const xs = [5, 3, 8, 1, 9, 2];
out(xs.map((x, i) => x * i).join(","));
out(xs.filter(x => x % 2 === 1).join(","));
out(String(xs.reduce((a, b) => a + b, 0)) + " " + String(xs.reduce((a, b) => (a > b ? a : b))));
out(String(xs.reduceRight((acc, x) => acc + String(x), "")));
out(`${xs.indexOf(8)} ${xs.indexOf(7)} ${xs.includes(9)} ${xs.find(x => x > 5)} ${xs.findIndex(x => x > 5)} ${xs.some(x => x > 8)} ${xs.every(x => x > 0)}`);
out(`${[NaN].includes(NaN)} ${[NaN].indexOf(NaN)} ${[-0].includes(0)} ${[0].indexOf(-0)}`);
const ys = xs.slice();
const removed = ys.splice(1, 2, 100, 200, 300);
out(`${ys.join(",")} removed=${removed.join(",")}`);
out(`${xs.slice(-2).join(",")} ${xs.slice(1, -1).join(",")} ${xs.concat([0], [7, 7]).join(",")}`);
out(`${[[1, 2], [3, [4, 5]]].flat().length} ${[1, 2, 3].flatMap(x => [x, x * 10]).join(",")}`);
const rev = [1, 2, 3];
rev.reverse();
out(`${rev.join(",")} ${[1, 2, 3].toReversed().join(",")} ${[1, 2, 3].with(1, 9).join(",")}`);
const filled = [0, 0, 0, 0].fill(7);
out(`${filled.join(",")} ${Array.from({ length: 3 }, (_, i) => i * i).join(",")} ${Array.isArray(filled)} ${Array.isArray(m)}`);
const un = [3, 4];
un.unshift(1, 2);
un.push(5, 6);
const popped = un.pop();
const shifted = un.shift();
out(`${un.join(",")} popped=${popped} shifted=${shifted} len=${un.length}`);
const trunc = [1, 2, 3, 4, 5];
trunc.length = 2;
out(`${trunc.join(",")} ${trunc.length} at=${[1, 2, 3].at(-1)} ${[1, 2, 3].at(5)}`);
const entries: string[] = [];
for (const [i, v] of ["a", "b"].entries()) entries.push(`${i}${v}`);
out(entries.join(","));

// objects with fixed key sets (sorted keys: order-independent)
const obj: Record<string, number> = { b: 2, a: 1, c: 3 };
out(Object.keys(obj).sort().join(",") + " " + String(Object.keys(obj).length));
const merged = Object.assign({}, obj, { d: 4 });
out(Object.entries(merged).map(([k, v]) => `${k}${v}`).sort().join(","));
const { a, ...rest } = merged;
out(`${a} ${Object.keys(rest).sort().join("")}`);
const spread: Record<string, number> = { ...obj, a: 10 };
out(`${spread["a"]} ${spread["b"]}`);
out(`${"a" in obj} ${"z" in obj} ${Object.values(obj).sort().join(",")} ${Object.fromEntries([["k", 1]]).k}`);

// mutation during iteration (TP7 audit: upstream Map/Set stopped early)
const mm = new Map<string, number>([["a", 1], ["b", 2], ["c", 3], ["d", 4]]);
const visited: string[] = [];
for (const [k] of mm) {
    visited.push(k);
    if (k === "a") mm.delete("a");
    if (k === "b") mm.delete("c");
    if (k === "d") mm.set("e", 5);
    if (k === "e") mm.delete("e");
}
out(`${visited.join(",")} left=${[...mm.keys()].join(",")} size=${mm.size}`);
const tail = new Map<number, string>([[1, "x"], [2, "y"]]);
const tailSeen: number[] = [];
tail.forEach((_, k) => {
    tailSeen.push(k);
    if (k === 2) {
        tail.delete(2);
        tail.set(3, "z");
    }
});
out(`${tailSeen.join(",")} ${[...tail.keys()].join(",")}`);
const ss = new Set<number>([1, 2, 3]);
const sSeen: number[] = [];
for (const v of ss) {
    sSeen.push(v);
    ss.delete(v);
    if (v < 3) ss.add(v + 10);
    if (sSeen.length > 10) break;
}
out(`${sSeen.join(",")} ${[...ss].join(",")}`);
const cleared = new Map<number, number>([[1, 1], [2, 2]]);
const cSeen: number[] = [];
for (const [k] of cleared) {
    cSeen.push(k);
    if (k === 1) {
        cleared.clear();
        cleared.set(9, 9);
    }
}
out(`${cSeen.join(",")} size=${cleared.size}`);

// SameValueZero keys: NaN, -0, false, undefined
const special = new Map<number | boolean | undefined, string>();
special.set(NaN, "nan");
special.set(-0, "zero");
special.set(false, "false");
special.set(undefined, "undef");
special.set(true, "true");
out(`${special.get(NaN)} ${special.get(0)} ${special.get(false)} ${special.get(undefined)} ${special.has(NaN)} size=${special.size}`);
let specialKeys = "";
special.forEach((_, k) => {
    specialKeys += String(k) + ",";
});
out(specialKeys);
special.delete(NaN);
special.delete(undefined);
out([...special.keys()].map(k => String(k)).join(",") + ` size=${special.size} ${special.has(undefined)}`);
const sset = new Set<number>([NaN, NaN, 0, -0, 1]);
out(`${sset.size} ${sset.has(NaN)} ${[...sset].map(v => num(v)).join(",")}`);
const iterA = new Map<string, number>([["k", 1]]).entries();
const r1 = iterA.next();
const r2 = iterA.next();
out(`${String(r1.done)} ${String(r2.done)}`);
