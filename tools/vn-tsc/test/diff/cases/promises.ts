// SPDX-License-Identifier: MIT OR Apache-2.0
// X13 / TP3: promise jobs and await continuations interleave as in JS engines (FIFO microtasks).

const log: string[] = [];
const flush = (label: string) => {
    out(label + ": " + log.join(" "));
    log.length = 0;
};

// 1. basic ordering: sync code first, then reactions in registration order
log.push("start");
Promise.resolve(1).then(v => log.push(`a${v}`));
Promise.resolve(2).then(v => log.push(`b${v}`)).then(() => log.push("b-next"));
new Promise<number>(resolve => {
    log.push("executor");
    resolve(3);
}).then(v => log.push(`c${v}`));
log.push("end");

// 2. async functions
async function child(name: string): Promise<string> {
    log.push(`${name}-sync`);
    await undefined;
    log.push(`${name}-after1`);
    await Promise.resolve();
    log.push(`${name}-after2`);
    return name;
}
async function parent(): Promise<void> {
    const x = await child("x");
    log.push(`parent-got-${x}`);
    try {
        await Promise.reject(new Error("boom"));
    } catch (e) {
        log.push(`caught-${(e as Error).message}`);
    } finally {
        log.push("finally");
    }
}
const done = parent();
log.push("after-parent-call");

// 3. thenable adoption takes two extra jobs
const thenable: PromiseLike<string> = {
    then<A = string, B = never>(
        this: unknown,
        onFulfilled?: ((value: string) => A | PromiseLike<A>) | null,
    ): PromiseLike<A | B> {
        log.push("thenable-then");
        if (onFulfilled != null) onFulfilled("T");
        return Promise.resolve<A | B>(undefined as unknown as A);
    },
};
Promise.resolve().then(() => thenable).then(v => log.push(`adopted-${v}`));
Promise.resolve().then(() => log.push("p1")).then(() => log.push("p2")).then(() => log.push("p3")).then(() => log.push("p4"));

done.then(() => {
    flush("phase1");
    return phase2();
}).then(() => flush("phase2"));

// 4. combinators
async function phase2(): Promise<void> {
    const all = await Promise.all([1, Promise.resolve(2), new Promise<number>(r => r(3))]);
    log.push(`all=${all.join(",")}`);
    const settled = await Promise.allSettled([Promise.resolve("ok"), Promise.reject(new Error("no"))]);
    log.push(settled.map(s => s.status === "fulfilled" ? `F:${s.value}` : `R:${(s.reason as Error).message}`).join(","));
    const first = await Promise.race([new Promise<string>(r => r("slow")), Promise.resolve("fast")]);
    log.push(`race=${first}`);
    const any = await Promise.any([Promise.reject(new Error("e1")), Promise.resolve("any-ok")]);
    log.push(`any=${any}`);
    try {
        await Promise.any([Promise.reject(new Error("e1")), Promise.reject(new Error("e2"))]);
    } catch (e) {
        log.push(`any-rejected=${e instanceof AggregateError} ${(e as AggregateError).errors.length}`);
    }
    const chained = await Promise.resolve(1).then(v => v + 1).then(v => Promise.resolve(v * 10)).finally(() => log.push("fin"));
    log.push(`chained=${chained}`);
    const caught = await Promise.reject(new Error("late")).catch((e: Error) => `recovered-${e.message}`);
    log.push(caught);
    let order = "";
    const ps: Promise<void>[] = [];
    for (const n of [3, 1, 2]) {
        ps.push((async () => {
            for (let i = 0; i < n; i++) await undefined;
            order += String(n);
        })());
    }
    await Promise.all(ps);
    log.push(`order=${order}`);
}
