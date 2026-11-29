// SPDX-License-Identifier: MIT OR Apache-2.0
// TF1 + TF2: continue in for statements, and per-iteration let bindings captured by closures.
export {};

// continue must still run the incrementor (TF1)
const odd: number[] = [];
for (let i = 0; i < 10; i++) {
    if (i % 2 === 0) continue;
    odd.push(i);
}
out(odd.join(","));
let total = 0;
for (let i = 0, j = 10; i < j; i += 2, j--) {
    if (i === 4) continue;
    total += i * j;
}
out(`total=${total}`);

// closures capture each iteration's copy (TF2)
const fns: (() => string)[] = [];
for (let i = 0; i < 4; i++) {
    if (i === 2) continue;
    fns.push(() => `i${i}`);
}
out(fns.map(f => f()).join(","));
const pairs: (() => string)[] = [];
for (let a = 0, b = 5; a < 3; a++, b--) pairs.push(() => `${a}:${b}`);
out(pairs.map(f => f()).join(" "));

// the body may change the variable; the next iteration starts from that value
const seen: (() => number)[] = [];
for (let i = 0; i < 10; i++) {
    if (i === 3) i = 6;
    seen.push(() => i);
}
out(seen.map(f => String(f())).join(","));

// closures in the condition and incrementor see their own iteration too
const conds: (() => number)[] = [];
for (let i = 0; (conds.push(() => i), i < 3); i++) { /* empty */ }
out(conds.map(f => String(f())).join(","));

// a closure that mutates its copy does not affect the loop
const bumpers: (() => number)[] = [];
for (let i = 0; i < 3; i++) bumpers.push(() => ++i);
out(bumpers.map(f => String(f())).join(",") + " " + bumpers.map(f => String(f())).join(","));

// break, nested loops, labels are not part of the dialect
const grid: string[] = [];
for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
        if (c > r) break;
        if ((r + c) % 2 === 1) continue;
        grid.push(`${r}${c}`);
    }
}
out(grid.join(" "));

// destructuring in the initializer, captured
const ds: (() => string)[] = [];
for (let [x, y] = [0, 100]; x < 3; x++, y -= 10) ds.push(() => `${x}/${y}`);
out(ds.map(f => f()).join(" "));

// while/do-while with continue
let n = 0;
const ws: number[] = [];
while (n < 8) {
    n++;
    if (n % 3 === 0) continue;
    ws.push(n);
}
out(ws.join(","));
let m = 0;
const dw: number[] = [];
do {
    m++;
    if (m === 2) continue;
    dw.push(m);
} while (m < 5);
out(dw.join(","));

// for...of creates a binding per iteration
const ofs: (() => string)[] = [];
for (const s of ["a", "b", "c"]) ofs.push(() => s);
out(ofs.map(f => f()).join(""));

// continue inside try inside a for loop
const tc: number[] = [];
for (let i = 0; i < 5; i++) {
    try {
        if (i === 1) continue;
        if (i === 3) throw new Error("three");
        tc.push(i);
    } catch {
        tc.push(-i);
        continue;
    } finally {
        tc.push(100 + i);
    }
}
out(tc.join(","));
