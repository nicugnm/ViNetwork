// SPDX-License-Identifier: MIT OR Apache-2.0
// String operations whose results do not depend on the string encoding (X3 lists the ones that do:
// lengths and indices of non-ASCII text). Multi-byte UTF-8 passes through unchanged.
const words = ["héllo", "wörld", "日本語", "emoji 🎉", "ascii", "", "Ω≈ç√∫", "tab\there"];
out(words.join("|"));
out(words.map(w => `[${w}]`).join(""));
for (const w of words) {
    out(`${w}: ${w === "héllo"} ${w.includes("l")} ${w.startsWith("w")} ${w.endsWith("o")} ${w.split(" ").length} ${w.repeat(2)} ${w + w}`);
}
const csv = "a,b,,c,日本,";
out(csv.split(",").map(s => `<${s}>`).join(""));
out("a-b-c".split("-", 2).join("+"));
out("abc".split("").join(" "));
out(["x", "y", "z"].join());

// ASCII indexing and slicing
const s = "The quick brown fox";
out(`${s.length} ${s.indexOf("quick")} ${s.indexOf("q", 5)} ${s.indexOf("zzz")} ${s.charAt(4)} ${s.charCodeAt(0)} ${s[1]}`);
out(`${s.slice(4, 9)}|${s.slice(-3)}|${s.slice(-3, -1)}|${s.substring(10, 4)}|${s.substring(-5, 3)}|${s.slice(100)}|`);
out(`${s.toUpperCase()} ${s.toLowerCase()}`);
out(`${"5".padStart(3, "0")} ${"5".padEnd(4, "ab")} ${"abc".padStart(2)} ${"x".padStart(5)}|`);
out(`${s.replace("o", "0")} ${s.replaceAll("o", "0")} ${"aaa".replaceAll("a", "bb")} ${"x.y.z".replace(".", "")}`);
out(`[${"  trim me \t\n".trim()}] [${" ﻿js-space 　".trim()}] [${"  l".trimStart()}] [${"r  ".trimEnd()}]`);
out(`${"abc" < "abd"} ${"B" < "a"} ${"" < "a"} ${"ä" > "z"} ${"10" < "9"}`);

// building strings
let acc = "";
for (let i = 0; i < 10; i++) acc += String(i * i) + ";";
out(acc);
const parts: string[] = [];
for (let i = 0; i < 5; i++) parts.push(`${i}:${i % 2 === 0 ? "even" : "odd"}`);
out(parts.join(" "));
out(`${["a", "b"].concat(["c"]).join("")} ${String.fromCharCode(72, 105)} ${"Hi".charCodeAt(1)}`);
