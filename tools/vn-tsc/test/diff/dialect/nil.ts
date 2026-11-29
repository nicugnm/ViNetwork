// SPDX-License-Identifier: MIT OR Apache-2.0
// X2 (documented dialect, Luau only): null and undefined are both nil.
export {};
const n: string | null = Number("1") > 0 ? null : "x";
out(`typeof null ${typeof n}`);
out(`null === undefined ${(n as unknown) === undefined}`);
const o: { a?: number | null; b: number } = { a: null, b: 1 };
out(`keys ${Object.keys(o).join(",")}`);
out(`in ${"a" in o}`);
