// SPDX-License-Identifier: MIT OR Apache-2.0
// TF4 + TP3: try/catch/finally, return, break and continue inside async functions; job order.
export {};
const log: string[] = [];

async function tick(label: string): Promise<void> {
    await undefined;
    log.push(label);
}

async function withTry(fail: boolean): Promise<string> {
    try {
        log.push("try-start");
        await tick("t1");
        if (fail) throw new Error("fail");
        return "from-try";
    } catch (e) {
        log.push(`catch ${(e as Error).message}`);
        await tick("c1");
        return "from-catch";
    } finally {
        log.push("finally");
    }
}

async function loopy(): Promise<number> {
    let sum = 0;
    for (let i = 0; i < 6; i++) {
        try {
            await undefined;
            if (i === 1) continue;
            if (i === 4) break;
            sum += i;
        } finally {
            log.push(`f${i}`);
        }
    }
    return sum;
}

async function nested(): Promise<string> {
    try {
        try {
            await Promise.reject(new Error("inner"));
        } finally {
            log.push("inner-finally");
        }
    } catch (e) {
        return `outer-caught ${(e as Error).message}`;
    }
    return "unreachable";
}

async function earlyReturn(x: number): Promise<string> {
    if (x > 0) {
        try {
            await undefined;
            return "positive";
        } catch {
            return "never";
        }
    }
    return "non-positive";
}

async function main(): Promise<void> {
    log.push(await withTry(false));
    log.push(await withTry(true));
    log.push(`loopy=${await loopy()}`);
    log.push(await nested());
    log.push(await earlyReturn(1));
    log.push(await earlyReturn(0));
    out(log.join(" | "));
    log.length = 0;

    // interleaving of two async functions with try against a plain chain
    const a = (async () => {
        try {
            log.push("a1");
            await undefined;
            log.push("a2");
            await Promise.reject(new Error("x"));
        } catch {
            log.push("a-catch");
        }
        log.push("a3");
    })();
    const b = Promise.resolve().then(() => log.push("b1")).then(() => log.push("b2")).then(() => log.push("b3")).then(() => log.push("b4"));
    await Promise.all([a, b]);
    out(log.join(" "));
}
main().then(() => out("done"), (e: unknown) => out(`main failed: ${String(e)}`));
