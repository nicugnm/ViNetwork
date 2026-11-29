// SPDX-License-Identifier: MIT OR Apache-2.0
// X3 (documented dialect, Luau only): strings are UTF-8 bytes. .length, indices, charCodeAt and
// slice count bytes; case mapping is ASCII only. JS (UTF-16) prints different values for these.
export {};
const s = "héllo";
out(`length ${s.length}`);
out(`charCodeAt(1) ${s.charCodeAt(1)} charCodeAt(2) ${s.charCodeAt(2)}`);
out(`slice(0, 2) bytes ${s.slice(0, 3) === "hé"}`);
out(`indexOf(l) ${s.indexOf("l")}`);
out(`upper ${"héllo wörld".toUpperCase()}`);
out(`emoji length ${"🎉".length}`);
