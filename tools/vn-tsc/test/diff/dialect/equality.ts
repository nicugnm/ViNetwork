// SPDX-License-Identifier: MIT OR Apache-2.0
// X12 (documented dialect, Luau only): == does not coerce, it acts as ===.
export {};
const one: unknown = "1";
const num1: unknown = 1;
out(`"1" == 1 ${one == num1}`);
const zero: unknown = 0;
const empty: unknown = "";
out(`0 == "" ${zero == empty}`);
