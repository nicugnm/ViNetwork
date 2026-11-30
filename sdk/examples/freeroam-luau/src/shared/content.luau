-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Content both sides read: the tip lines and the vehicle list. Pure data, no host calls.
local M = {}

-- Index = `status.tip` (0-based on the wire, so `TIPS[tip + 1]` here).
M.TIPS = table.freeze({
	"Type /say <text> to talk to the players near you.",
	"Type /car <0-3> to get a vehicle; your previous one goes away.",
	"Type /respawn to go back to where you arrived.",
	"Chat carries only as far as other players can see you.",
})

-- What `vehicle-request.choice` selects. The names are opaque adapter model names [INVENTED]: the Game Adapter maps
-- them to game models, so nothing here depends on the game.
M.VEHICLES = table.freeze({
	"example.compact",
	"example.sports",
	"example.utility",
	"example.motorbike",
})

-- A nameplate label for a player id (at most 24 bytes: "Player " plus up to 16 digits).
function M.label(player: number): string
	return `Player {player}`
end

return M
