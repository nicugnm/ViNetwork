-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Non-normative example (D11): cell-worker telemetry plugin.
-- Tracks player joins/leaves on each cell worker and logs structured JSON telemetry lines
-- that the live metrics dashboard (`sdk/mgmt/dashboard`) and `vn admin top` visualize.
local vn = require("@vn/sim")
local gen = require("@gen/example-metrics-telemetry")

local joins = 0
local leaves = 0
local active = 0

local function emitMetric(eventName: string, player: number)
	vn.log.info(
		"metrics.telemetry event="
			.. eventName
			.. " player="
			.. tostring(player)
			.. " joins="
			.. tostring(joins)
			.. " leaves="
			.. tostring(leaves)
			.. " active="
			.. tostring(active)
	)
end

vn.on("player.joined", function(ev)
	local ped = vn.players.ped(ev.player)
	if ped == nil or not vn.entities.isAuthority(ped) then
		return
	end
	vn.components.set(ped, gen.SessionMarker, { joinedAt = vn.time.nowMs() })
	joins += 1
	active += 1
	emitMetric("player_joined", ev.player)
end)

vn.on("player.left", function(ev)
	leaves += 1
	if active > 0 then
		active -= 1
	end
	emitMetric("player_left", ev.player)
end)
