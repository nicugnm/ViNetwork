// SPDX-License-Identifier: MIT OR Apache-2.0
// X9 / TP5: Array.prototype.sort is stable; default order is by ToString.
interface Rec { key: number; id: string }

const recs: Rec[] = [];
for (let i = 0; i < 40; i++) recs.push({ key: (i * 7) % 5, id: `r${i}` });
recs.sort((a, b) => a.key - b.key);
out(recs.map(r => `${r.key}${r.id}`).join(","));

// descending, still stable
recs.sort((a, b) => b.key - a.key);
out(recs.map(r => r.id).join(","));

// default comparator: ToString order
const nums = [10, 9, 1, 100, -1, -10, 0.5, 2e21, 1e-7, 25, 3];
nums.sort();
out(nums.map(n => String(n)).join(","));
const strs = ["b", "a", "B", "A", "aa", "", "ä", "z", "Ω", "~", "0"];
strs.sort();
out(strs.join(","));

// comparator returning NaN or non-integers counts by sign
const fracs = [3, 1, 2, 5, 4];
fracs.sort((a, b) => (a - b) / 10);
out(fracs.join(","));
const nanCmp = [3, 1, 2];
nanCmp.sort(() => NaN);
out(nanCmp.join(","));

// toSorted leaves the source alone
const src = [5, 3, 4, 1, 2];
const sorted = src.toSorted((a, b) => a - b);
out(src.join(",") + " / " + sorted.join(","));

// many equal keys, larger input
const big: number[] = [];
let seed = 12345;
for (let i = 0; i < 500; i++) {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    big.push(seed % 50);
}
const tagged = big.map((v, i) => ({ v, i }));
tagged.sort((a, b) => a.v - b.v);
let stable = true;
for (let i = 1; i < tagged.length; i++) {
    if (tagged[i - 1].v === tagged[i].v && tagged[i - 1].i > tagged[i].i) stable = false;
}
out(`stable=${stable} first=${tagged[0].v}:${tagged[0].i} last=${tagged[tagged.length - 1].v}:${tagged[tagged.length - 1].i}`);

// sort returns the same array
const same = [2, 1];
out(String(same.sort((a, b) => a - b) === same));
