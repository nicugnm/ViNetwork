// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Strict unified-diff applier for the vn-tsc fork (ADR-0004 b.1). No fuzz: the old text of every hunk
// (context and removed lines) must occur exactly once in the target file, so a patch can never land
// in the wrong place after an upstream change. Line numbers in the @@ headers are informational.
// Supports modifying existing files only (the fork adds no files).

import { readFileSync, writeFileSync } from "node:fs";
import { join, normalize, isAbsolute } from "node:path";

/** Parses a patch file into [{ path, hunks: [{ oldText, newText }] }]. */
export function parsePatch(text, patchName) {
    const lines = text.replace(/\r\n/g, "\n").split("\n");
    const files = [];
    let file = null;
    let hunk = null;
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.startsWith("--- ") && i + 1 < lines.length && lines[i + 1].startsWith("+++ ")) {
            const oldPath = line.slice(4).split("\t")[0];
            const newPath = lines[i + 1].slice(4).split("\t")[0];
            if (!oldPath.startsWith("a/") || !newPath.startsWith("b/") || oldPath.slice(2) !== newPath.slice(2)) {
                throw new Error(`${patchName}: unsupported file header ${oldPath} -> ${newPath}`);
            }
            const path = oldPath.slice(2);
            if (isAbsolute(path) || normalize(path).startsWith("..")) {
                throw new Error(`${patchName}: path escapes the package: ${path}`);
            }
            file = { path, hunks: [] };
            files.push(file);
            hunk = null;
            i++;
            continue;
        }
        if (line.startsWith("@@")) {
            if (file === null) throw new Error(`${patchName}: hunk before file header`);
            hunk = { oldLines: [], newLines: [] };
            file.hunks.push(hunk);
            continue;
        }
        if (hunk === null) continue; // description text before the first file
        if (line.startsWith(" ")) {
            hunk.oldLines.push(line.slice(1));
            hunk.newLines.push(line.slice(1));
        } else if (line.startsWith("-")) {
            hunk.oldLines.push(line.slice(1));
        } else if (line.startsWith("+")) {
            hunk.newLines.push(line.slice(1));
        } else if (line.startsWith("\\")) {
            throw new Error(`${patchName}: "no newline at end of file" hunks are not supported`);
        } else if (line === "") {
            // a blank line ends the hunk (diff writes context blanks as " ")
            hunk = null;
        } else {
            hunk = null;
        }
    }
    for (const f of files) {
        if (f.hunks.length === 0) throw new Error(`${patchName}: ${f.path} has no hunks`);
    }
    return files;
}

function countOccurrences(haystack, needle) {
    let count = 0;
    let from = 0;
    for (;;) {
        const at = haystack.indexOf(needle, from);
        if (at < 0) return count;
        count++;
        from = at + 1;
    }
}

/** Applies one patch file to the package at `root`. Throws on any mismatch. */
export function applyPatch(root, patchPath, patchName) {
    const files = parsePatch(readFileSync(patchPath, "utf8"), patchName);
    for (const { path, hunks } of files) {
        const target = join(root, path);
        let content = readFileSync(target, "utf8");
        if (content.includes("\r")) throw new Error(`${patchName}: ${path} has CR line endings`);
        for (const [index, { oldLines, newLines }] of hunks.entries()) {
            const oldText = "\n" + oldLines.join("\n") + "\n";
            const newText = "\n" + newLines.join("\n") + "\n";
            const padded = "\n" + content;
            const count = countOccurrences(padded, oldText);
            if (count !== 1) {
                throw new Error(`${patchName}: hunk ${index + 1} for ${path} matches ${count} times (expected exactly 1)`);
            }
            content = padded.replace(oldText, () => newText).slice(1);
        }
        writeFileSync(target, content);
    }
    return files.map(f => f.path);
}
