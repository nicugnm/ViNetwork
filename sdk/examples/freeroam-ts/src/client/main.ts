// SPDX-License-Identifier: MIT OR Apache-2.0
// Non-normative example (D11): the client side of the freeroam gamemode. There is no UI API yet (ADR-0009), so
// everything is shown through the client log and driven by commands (/say, /car, /respawn).
import { commands, entities, log, net, on, state, timers } from "@vn/client";
import type { Subscription } from "@vn/client";
import { ChatLine, ChatSay, Nameplate, RespawnRequest, Status, VehicleRequest } from "@gen/example-freeroam-ts";
import { TIPS, VEHICLES, label } from "../shared/content";

/** `chat-say.text` max-len; longer lines would be dropped by the gateway. `length` counts bytes (dialect X3). */
const MAX_CHAT_BYTES = 140;

const me = entities.localPlayer();

// The gateway drops a client event that arrives before the player's ped exists: nothing in the world could receive
// it yet (at-most-once, no retry). The world places the ped a few seconds after the join, later on a busy server, so
// a command typed before that holds its event here. Held events go out in order once `localPed()` exists, one per
// second, because every client->sim event in this schema allows 1/s.
const POLL_MS = 100;
/** 10 x 100 ms = 1 s between two held events. */
const SPACING_POLLS = 10;
const MAX_HELD = 8;

const held: Array<() => void> = [];
/** Keep the handle: a dropped subscription cancels its timer. */
let poller: Subscription | undefined = undefined;
let wait = 0;

function sendHeld(): void {
    if (wait > 0) {
        wait -= 1;
        return;
    }
    if (held.length === 0) {
        poller?.cancel();
        poller = undefined;
        return;
    }
    if (entities.localPed() === undefined) {
        return;
    }
    const send = held.shift();
    if (send !== undefined) {
        send();
    }
    wait = SPACING_POLLS - 1;
}

/** Run `send` (one `net.emit`) now if our ped exists and nothing is held, else hold it. */
function whenPlaced(send: () => void): void {
    if (poller === undefined && entities.localPed() !== undefined) {
        send();
        return;
    }
    if (held.length >= MAX_HELD) {
        log.warn("still waiting to be placed in the world; command dropped");
        return;
    }
    held.push(send);
    if (poller === undefined) {
        wait = 0;
        poller = timers.every(POLL_MS, sendHeld);
    }
}

net.on(ChatLine, (line) => {
    if (line.system) {
        log.info(`[server] ${line.text}`);
    } else if (line.speaker !== me) {
        // our own lines are shown when typed
        log.info(`[${label(line.speaker)}] ${line.text}`);
    }
});

// The tip line is world-wide replicated state: every client sees the same record, no broadcast needed.
state.subscribe(Status, "", (status) => {
    const tip = status === undefined ? undefined : TIPS[status.tip];
    if (tip !== undefined) {
        log.info(`[tip] ${tip}`);
    }
});

commands.register("say", { help: "Talk to the players near you: /say <text>" }, (inv) => {
    const text = inv.args.join(" ");
    if (text === "") {
        return;
    }
    if (text.length > MAX_CHAT_BYTES) {
        log.warn(`chat lines are at most ${MAX_CHAT_BYTES} bytes`);
        return;
    }
    log.info(`[you] ${text}`);
    whenPlaced(() => net.emit(ChatSay, { text }));
});

commands.register("car", { help: "Get a vehicle: /car <0-3>" }, (inv) => {
    const choice = parseInt(inv.args[0] ?? "0", 10);
    if (!Number.isInteger(choice) || choice < 0 || choice >= VEHICLES.length) {
        log.warn(`usage: /car <0-${VEHICLES.length - 1}>`);
        return;
    }
    whenPlaced(() => net.emit(VehicleRequest, { choice }));
});

commands.register("respawn", { help: "Go back to where you arrived" }, () => {
    whenPlaced(() => net.emit(RespawnRequest, { confirm: 1 }));
});

// The nameplate the server put on our ped is a replicated component: read it like any other client would.
on("resource.start", () => {
    timers.after(5000, () => {
        const ped = entities.localPed();
        const plate = ped === undefined ? undefined : entities.component(ped, Nameplate);
        if (plate !== undefined) {
            log.info(`you appear to others as ${plate.label}`);
        }
    });
});
