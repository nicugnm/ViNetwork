-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Non-normative example (D11): the client side of the freeroam gamemode. There is no UI API yet (ADR-0009), so
-- everything is shown through the client log and driven by commands (/say, /car, /respawn).
local vn = require("@vn/client")
local gen = require("@gen/example-freeroam-luau")
local content = require("../shared/content")

local MAX_CHAT_BYTES = 140 -- `chat-say.text` max-len; longer lines would be dropped by the gateway

local me = vn.entities.localPlayer()

vn.net.on(gen.ChatLine, function(line)
	if line.system then
		vn.log.info(`[server] {line.text}`)
	elseif line.speaker ~= me then -- our own lines are shown when typed
		vn.log.info(`[{content.label(line.speaker)}] {line.text}`)
	end
end)

-- The tip line is world-wide replicated state: every client sees the same record, no broadcast needed.
vn.state.subscribe(gen.Status, "", function(status)
	local tip = if status ~= nil then content.TIPS[status.tip + 1] else nil
	if tip ~= nil then
		vn.log.info(`[tip] {tip}`)
	end
end)

vn.commands.register("say", { help = "Talk to the players near you: /say <text>" }, function(inv)
	local text = table.concat(inv.args, " ")
	if text == "" then
		return
	end
	if #text > MAX_CHAT_BYTES then
		vn.log.warn(`chat lines are at most {MAX_CHAT_BYTES} bytes`)
		return
	end
	vn.log.info(`[you] {text}`)
	vn.net.emit(gen.ChatSay, { text = text })
end)

vn.commands.register("car", { help = "Get a vehicle: /car <0-3>" }, function(inv)
	local choice = tonumber(inv.args[1] or "0")
	if choice == nil or choice ~= math.floor(choice) or choice < 0 or choice >= #content.VEHICLES then
		vn.log.warn(`usage: /car <0-{#content.VEHICLES - 1}>`)
		return
	end
	vn.net.emit(gen.VehicleRequest, { choice = choice })
end)

vn.commands.register("respawn", { help = "Go back to where you arrived" }, function(_inv)
	vn.net.emit(gen.RespawnRequest, { confirm = 1 })
end)

-- The nameplate the server put on our ped is a replicated component: read it like any other client would.
vn.on("resource.start", function(_info)
	vn.timers.after(5000, function()
		local ped = vn.entities.localPed()
		local plate = if ped ~= nil then vn.entities.component(ped, gen.Nameplate) else nil
		if plate ~= nil then
			vn.log.info(`you appear to others as {plate.label}`)
		end
	end)
end)
