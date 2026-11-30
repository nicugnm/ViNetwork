// SPDX-License-Identifier: MIT OR Apache-2.0
// TF6 (T4code-15): `continue` inside a switch continues the enclosing loop, on every loop kind,
// through nested switches and try blocks, and a later real `break` still breaks.
export {};

// for statement (TF1 path); the case from the review
const a: string[] = [];
for (let i = 0; i < 4; i++) {
    switch (i) {
        case 1:
            continue;
        default:
            a.push("d" + i);
    }
    a.push("e" + i);
}
out(`for: ${a.join(",")}`);

// a real break after a continue-in-switch iteration still breaks (it acted as continue before TF6)
const fb: string[] = [];
for (let i = 0; i < 10; i++) {
    switch (i % 3) {
        case 0:
            fb.push("z" + i);
            continue;
        case 1:
            fb.push("o" + i);
            break;
        default:
            fb.push("t" + i);
    }
    if (i >= 4) break;
    fb.push("after" + i);
}
out(`for+break: ${fb.join(",")}`);

// while (native Luau continue path)
const w: string[] = [];
let k = 0;
while (k < 5) {
    k++;
    switch (k) {
        case 2:
        case 4:
            continue;
        default:
            w.push("d" + k);
    }
    w.push("e" + k);
}
out(`while: ${w.join(",")}`);

// do-while: continue jumps to the condition
const dw: string[] = [];
let m = 0;
do {
    m++;
    switch (m) {
        case 3:
            continue;
    }
    dw.push("m" + m);
} while (m < 5);
out(`do-while: ${dw.join(",")}`);

// for-of
const fo: string[] = [];
for (const s of ["a", "skip", "b", "stop", "c"]) {
    switch (s) {
        case "skip":
            continue;
        case "stop":
            fo.push("!");
            break;
        default:
            fo.push(s);
    }
    fo.push("|");
}
out(`for-of: ${fo.join("")}`);

// nested switches: the continue leaves both
const ns: string[] = [];
for (let i = 0; i < 3; i++) {
    switch (i) {
        case 1:
            switch (i * 10) {
                case 10:
                    ns.push("inner" + i);
                    continue;
            }
            ns.push("never");
            break;
        default:
            ns.push("outer" + i);
    }
    ns.push("tail" + i);
}
out(`nested: ${ns.join(",")}`);

// the continue targets the innermost loop only
const il: string[] = [];
for (let r = 0; r < 3; r++) {
    for (let c = 0; c < 3; c++) {
        switch (c) {
            case 1:
                continue;
        }
        il.push(`${r}${c}`);
    }
    il.push("/");
}
out(`inner loop: ${il.join(" ")}`);

// grouped cases and a default after the continuing case
const ft: string[] = [];
for (let i = 0; i < 5; i++) {
    switch (i) {
        case 0:
        case 1:
            ft.push("low" + i);
            continue;
        case 2:
            ft.push("two");
            break;
        default:
            if (i === 4) continue;
            ft.push("high" + i);
    }
    ft.push("end" + i);
}
out(`grouped: ${ft.join(",")}`);

// try inside the switch, and a switch inside try
const tr: string[] = [];
for (let i = 0; i < 4; i++) {
    switch (i) {
        case 1:
            try {
                tr.push("try" + i);
                continue;
            } finally {
                tr.push("fin" + i);
            }
        case 2:
            try {
                switch (i) {
                    case 2:
                        continue;
                }
                tr.push("never");
            } catch {
                tr.push("caught");
            }
    }
    tr.push("x" + i);
}
out(`try: ${tr.join(",")}`);

// per-iteration let bindings captured by closures (TF2 path)
const fns: (() => string)[] = [];
for (let i = 0; i < 5; i++) {
    switch (i) {
        case 1:
        case 3:
            continue;
    }
    fns.push(() => "c" + i);
}
out(`captured: ${fns.map(f => f()).join(",")}`);

// async: await before and inside the switch
async function run(): Promise<string> {
    const got: string[] = [];
    for (let i = 0; i < 4; i++) {
        await Promise.resolve();
        switch (i) {
            case 2:
                got.push("skip" + (await Promise.resolve(i)));
                continue;
        }
        got.push("v" + i);
    }
    return got.join(",");
}
run().then(s => out(`async: ${s}`));
