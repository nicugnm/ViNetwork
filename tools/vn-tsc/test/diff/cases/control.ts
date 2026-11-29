// SPDX-License-Identifier: MIT OR Apache-2.0
// Control flow, closures, destructuring, optional chaining, generators.

// switch with fallthrough and default in the middle
function classify(n: number): string {
    let r = "";
    switch (n) {
        case -1:
        case 0:
            r += "zero;";
            break;
        case 1:
            r += "small;";
            break;
        default:
            r += "other;";
            break;
        case 2:
        case 3:
            r += "two-three;";
    }
    return r;
}
out([-1, 0, 1, 2, 3, 4].map(n => classify(n)).join(" "));

// per-iteration let bindings in closures
const fns: (() => number)[] = [];
for (let i = 0; i < 3; i++) fns.push(() => i * 10);
out(fns.map(f => String(f())).join(","));

// break/continue
const kept: number[] = [];
for (let i = 0; i < 20; i++) {
    if (i % 3 === 0) continue;
    if (i > 13) break;
    kept.push(i);
}
out(kept.join(","));
let w = 0;
do {
    w += 3;
} while (w < 10);
out(String(w));

// destructuring and defaults
const [p, q = 5] = [1];
const [head, ...others] = [1, 2, 3, 4];
out(`${p} ${q} ${head} ${others.join(",")}`);
const { x: renamed, y = "dflt", z: { deep } } = { x: 1, z: { deep: "d" } } as { x: number; y?: string; z: { deep: string } };
out(`${renamed} ${y} ${deep}`);
function opts({ a = 1, b = 2 }: { a?: number; b?: number } = {}): number {
    return a * 10 + b;
}
out(`${opts()} ${opts({ a: 5 })} ${opts({ b: 9 })}`);
let s1 = 1;
let s2 = 2;
[s1, s2] = [s2, s1];
out(`${s1} ${s2}`);

// optional chaining and nullish coalescing
interface Node1 { value: number; next?: Node1; label?: string }
const list: Node1 = { value: 1, next: { value: 2, label: "two" } };
out(`${list.next?.value} ${list.next?.next?.value} ${list.next?.label ?? "none"} ${list.label ?? "none"}`);
const zero = 0;
const empty = "";
out(`${zero ?? 7} ${empty ?? "e"} ${list.next?.next?.value ?? -1}`);
let lazy: number | undefined;
lazy ??= 4;
lazy ??= 5;
let orAssign = false;
orAssign ||= true;
let andAssign = true;
andAssign &&= false;
out(`${lazy} ${orAssign} ${andAssign}`);

// generators
function* range(from: number, to: number, step = 1): Generator<number> {
    for (let i = from; i < to; i += step) yield i;
}
out([...range(0, 10, 3)].join(","));
function* fib(): Generator<number> {
    let [a, b] = [0, 1];
    for (;;) {
        yield a;
        [a, b] = [b, a + b];
    }
}
const fibs: number[] = [];
for (const f of fib()) {
    if (f > 100) break;
    fibs.push(f);
}
out(fibs.join(","));
function* delegating(): Generator<string> {
    yield "a";
    yield* ["b", "c"];
    yield "d";
}
out([...delegating()].join(""));
const gen = range(0, 2);
const r1 = gen.next();
const r2 = gen.next();
const r3 = gen.next();
out(`${r1.value},${r1.done} ${r2.value},${r2.done} ${r3.done}`);

// typeof, equality, ternaries
const vals: unknown[] = [1, "s", true, {}, [], () => 1];
const nothing: unknown = undefined;
out(vals.map(v => typeof v).join(",") + " " + typeof nothing);
const nan: number = NaN;
const zeroes: number[] = [0, -0];
const arr1: number[] = [];
const arr2: number[] = [];
out(`${nan === nan} ${nan !== nan} ${zeroes[0] === zeroes[1]} ${"1" === String(1)} ${arr1 === arr2} ${arr1 === arr1} ${1 < 2 && 2 < 3} ${!(1 > 2)}`);

// recursion and closures over mutable state
function makeCounter(): { inc: () => number; get: () => number } {
    let n = 0;
    return { inc: () => ++n, get: () => n };
}
const ctr = makeCounter();
ctr.inc();
ctr.inc();
out(`counter=${ctr.get()}`);
function ack(m: number, n: number): number {
    if (m === 0) return n + 1;
    if (n === 0) return ack(m - 1, 1);
    return ack(m - 1, ack(m, n - 1));
}
out(`ack(2,3)=${ack(2, 3)}`);
// enums
enum Color { Red, Green = 5, Blue }
enum Dir { Up = "UP", Down = "DOWN" }
out(`${Color.Red} ${Color.Green} ${Color.Blue} ${Color[5]} ${Dir.Up} ${Dir.Down}`);
