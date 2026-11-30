// SPDX-License-Identifier: MIT OR Apache-2.0
// Non-normative example (D11): the server side of a freeroam gamemode, the TypeScript twin of ../freeroam-luau.
//
// It runs on every cell worker; each copy handles the players whose peds it hosts. Two rules shape the code:
// - per-player state lives in components on the ped (`Rider`), never in maps of this VM, because the ped moves to
//   another executor at a cell handoff and a map would stay behind;
// - nothing a client sends is trusted beyond its schema: vehicle models come from the server's own list, positions
//   from the host, and every handler checks that the player's ped exists here.
import { components, config, entities, log, net, on, players, state, time, timers } from "@vn/sim";
import type { EntityId, PlayerId, Scope } from "@vn/sim";
import { ChatLine, ChatSay, Nameplate, RespawnRequest, Rider, Status, VehicleRequest } from "@gen/example-freeroam-ts";
import { TIPS, VEHICLES, errorKind, label } from "../shared/content";

const WORLD: Scope = { tag: "world" };
/** `status` is a singleton record. */
const STATUS_KEY = "";

function configNumber(key: string, fallback: number): number {
    const v = config.get(key);
    return v !== undefined && v.tag === "number" ? v.val : fallback;
}

/** A server line to one player (`speaker` is set to the recipient: system lines have none). */
function tell(player: PlayerId, text: string): void {
    net.emitTo(player, ChatLine, { speaker: player, text, system: true });
}

/** The player's ped and gamemode state, if this executor has authority over the ped. */
function hostedRider(player: PlayerId): [EntityId, Rider] | undefined {
    const ped = players.ped(player);
    if (ped === undefined || !entities.isAuthority(ped)) {
        return undefined;
    }
    const rider = components.get(ped, Rider);
    return rider === undefined ? undefined : [ped, rider];
}

// Spawn: the framework places the player's ped; the gamemode dresses it and remembers where it arrived.
on("player.joined", (ev) => {
    const ped = players.ped(ev.player);
    if (ped === undefined || !entities.isAuthority(ped)) {
        return; // another executor hosts this ped and handles the join there
    }
    components.set(ped, Nameplate, { label: label(ev.player), color: ev.player % 16 });
    components.set(ped, Rider, { home: entities.position(ped), lastRespawn: 0 });
    tell(ev.player, `Welcome to freeroam. ${TIPS[0] ?? ""}`);
});

on("player.left", (ev) => {
    const hosted = hostedRider(ev.player);
    const vehicle = hosted?.[1].vehicle;
    // Best effort: a vehicle hosted by another executor stays until a sweep (a real gamemode tags and sweeps them).
    if (vehicle !== undefined && entities.exists(vehicle) && entities.isAuthority(vehicle)) {
        try {
            entities.despawn(vehicle);
        } catch {
            // already gone
        }
    }
});

// Chat: validated text (<= 140 bytes, <= 1/s, burst 3), relayed only to players who can see the speaker.
net.on(ChatSay, (player, msg) => {
    const text = msg.text.trim();
    if (text === "" || hasControlCharacter(text)) {
        return; // empty, or control characters a client could render badly
    }
    const ped = players.ped(player);
    if (ped === undefined) {
        return; // no ped: nobody can see the speaker
    }
    net.emitNear(ped, configNumber("chat_radius_m", 60), ChatLine, { speaker: player, text, system: false });
});

function hasControlCharacter(text: string): boolean {
    for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        if (c < 32 || c === 127) {
            return true;
        }
    }
    return false;
}

// Vehicles: the client picks an index (range-checked by the schema), the server picks the model.
net.on(VehicleRequest, (player, req) => {
    const hosted = hostedRider(player);
    const model = VEHICLES[req.choice];
    if (hosted === undefined || model === undefined) {
        return;
    }
    const [ped, rider] = hosted;
    if (rider.vehicle !== undefined && entities.exists(rider.vehicle)) {
        try {
            entities.despawn(rider.vehicle);
        } catch {
            tell(player, "Your previous vehicle is out of reach; it stays where it is.");
        }
    }
    // At the ped's own position: TypeScript cannot build a Vec3 yet (see README), so both variants avoid vector
    // maths. How the adapter resolves a spawn on an occupied spot is [UNKNOWN]; a real gamemode picks a free spot.
    let car: EntityId | undefined;
    try {
        car = entities.spawn("vehicle", entities.position(ped), { model, heading: entities.heading(ped), owner: player });
    } catch {
        tell(player, "No vehicle right now (quota reached or model unavailable).");
    }
    components.set(ped, Rider, { home: rider.home, vehicle: car, lastRespawn: rider.lastRespawn });
});

// Respawn: a cooldown kept on the ped, then a delay. The Luau twin arms an entity timer, which migrates with the
// ped; an entity timer needs a Buffer payload that TypeScript cannot build yet, so this one uses a VM timer and
// re-checks authority when it fires (a ped that changed cell during the delay is not moved).
net.on(RespawnRequest, (player) => {
    const hosted = hostedRider(player);
    if (hosted === undefined) {
        return;
    }
    const [ped, rider] = hosted;
    const now = time.now();
    // `lastRespawn` is world time (`time.now`, which starts at 0 with the world); 0 means "never respawned".
    if (rider.lastRespawn !== 0 && now - rider.lastRespawn < configNumber("respawn_cooldown_ms", 20000)) {
        tell(player, "You respawned a moment ago; try again shortly.");
        return;
    }
    components.set(ped, Rider, { home: rider.home, vehicle: rider.vehicle, lastRespawn: now });
    const delay = configNumber("respawn_delay_ms", 3000);
    timers.after(delay, () => {
        if (entities.exists(ped) && entities.isAuthority(ped)) {
            entities.setPosition(ped, rider.home);
        }
    });
    tell(player, `Respawning in ${Math.floor(delay / 1000)} s.`);
});

// The world-wide tip: replicated state instead of a message to every player. Every executor runs this timer;
// compare-and-set on the record version lets one of them advance the tip, the others see `conflict` (or
// `rate-limited`: world-scope writes are capped per resource) and do nothing.
async function rotateTip(): Promise<void> {
    try {
        const version = await state.version(WORLD, Status, STATUS_KEY);
        const current = await state.fetch(WORLD, Status, STATUS_KEY);
        const next =
            current === undefined
                ? { tip: 0, rotations: 1 }
                : { tip: (current.tip + 1) % TIPS.length, rotations: (current.rotations + 1) % 1000000 };
        await state.write(WORLD, Status, STATUS_KEY, next, version);
    } catch (e) {
        const kind = errorKind(e);
        if (kind !== "conflict" && kind !== "rate-limited") {
            log.warn(`tip rotation failed: ${kind ?? "unknown error"}`);
        }
    }
}

on("resource.start", (info) => {
    timers.every(configNumber("tip_interval_ms", 120000), () => {
        void rotateTip();
    });
    log.info(info.reloaded ? "freeroam reloaded" : "freeroam started");
});
