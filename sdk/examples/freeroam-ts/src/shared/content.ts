// SPDX-License-Identifier: MIT OR Apache-2.0
// Content both sides read: the tip lines and the vehicle list. Pure data, no host calls.

/** Index = `status.tip`. */
export const TIPS: readonly string[] = [
    "Type /say <text> to talk to the players near you.",
    "Type /car <0-3> to get a vehicle; your previous one goes away.",
    "Type /respawn to go back to where you arrived.",
    "Chat carries only as far as other players can see you.",
];

/**
 * What `vehicle-request.choice` selects. The names are opaque adapter model names [INVENTED]: the Game Adapter maps
 * them to game models, so nothing here depends on the game.
 */
export const VEHICLES: readonly string[] = ["example.compact", "example.sports", "example.utility", "example.motorbike"];

/** A nameplate label for a player id (at most 24 bytes: "Player " plus up to 16 digits). */
export function label(player: number): string {
    return `Player ${player}`;
}

/**
 * The case name of a host error (`VnError.error`: an enum string or a `{ tag, val }` variant), e.g. "conflict",
 * "not-authority"; undefined for anything else.
 */
export function errorKind(e: unknown): string | undefined {
    if (typeof e !== "object") {
        return undefined;
    }
    const inner = (e as { readonly error?: unknown }).error;
    if (typeof inner === "string") {
        return inner;
    }
    if (typeof inner === "object") {
        const tag = (inner as { readonly tag?: unknown }).tag;
        return typeof tag === "string" ? tag : undefined;
    }
    return undefined;
}
