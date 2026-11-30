// SPDX-License-Identifier: MIT OR Apache-2.0
// The runtime's TypeScript contract (tests/ts_runtime.rs): this file is compiled by vn-tsc against the generated
// typings (sdk/types/ts) and its committed Luau output (../out) runs on the production Luau host in promise mode.
// Every call below is the generated SDK exactly; a drift between typings and runtime fails the compile or the test.
import * as vn from "@vn/sim";

const Buy: NetEvent<{ count: number }> = { id: "ts-app/types.buy", kind: "net-event" };
const Toast: NetEvent<{ text: string }> = { id: "ts-app/types.toast", kind: "net-event" };

function say(line: string): void {
    vn.log.info(line);
}

vn.on("resource.start", async info => {
    say(`start reloaded=${info.reloaded}`);
    await vn.sleep(10);
    say("slept");
    const version = await vn.kv.set("greeting", buffer.fromstring("hello"));
    say(`set v${version}`);
    const entry = await vn.kv.get("greeting");
    say(`get ${entry === undefined ? "none" : buffer.tostring(entry.value)} v${entry === undefined ? 0 : entry.version}`);
    try {
        await vn.kv.set("greeting", buffer.fromstring("x"), { ifVersion: 7 });
        say("cas unexpectedly ok");
    } catch (err) {
        say(`cas threw ${vn.isError(err)} ${vn.kind(err)}`);
    }
    try {
        // vn:runtime/ids durable-key: `@vn param=parts max-len=16`
        const parts: string[] = [];
        for (let i = 0; i < 17; i++) parts.push(`p${i}`);
        vn.durableKey(parts);
        say("17 parts unexpectedly ok");
    } catch (err) {
        say(`validation threw ${vn.isError(err)} ${vn.isError(err) ? String(err.error) : "?"}`);
    }
    // Host promises are thenables: then() runs as a job after the current one, as in JS.
    const viaThen = vn.kv.get("greeting").then(e => (e === undefined ? -1 : e.version));
    say("before then");
    say(`then ${await viaThen}`);
});

vn.net.on(Buy, (player, msg, ctx) => {
    say(`buy ${msg.count} by ${player} session ${ctx.session}`);
    vn.net.emitTo(player, Toast, { text: `bought ${msg.count}` });
});

vn.on("player.joined", async ev => {
    const lines: string[] = [];
    const sub = vn.timers.every(5, () => {
        lines.push("tick");
    });
    await vn.sleep(20);
    sub.cancel();
    say(`joined ${ev.player} ticks>=2 ${lines.length >= 2}`);
});

say("module loaded");
