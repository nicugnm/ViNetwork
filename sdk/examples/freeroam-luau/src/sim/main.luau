-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Non-normative example (D11): the server side of a freeroam gamemode.
--
-- It runs on every cell worker; each copy handles the players whose peds it hosts. Two rules shape the code:
-- - per-player state lives in components on the ped (`Rider`), never in tables of this VM, because the ped moves to
--   another executor at a cell handoff and a table would stay behind;
-- - nothing a client sends is trusted beyond its schema: vehicle models come from the server's own list, positions
--   from the host, and every handler checks that the player's ped exists here.
local vn = require("@vn/sim")
local gen = require("@gen/example-freeroam-luau")
local content = require("../shared/content")

local WORLD = { tag = "world" }
local STATUS_KEY = "" -- `status` is a singleton record
local RESPAWN_TIMER = "freeroam.respawn"

local function configNumber(key: string, fallback: number): number
	local v = vn.config.get(key)
	if v ~= nil and v.tag == "number" then
		return v.val
	end
	return fallback
end

-- A server line to one player (`speaker` is set to the recipient: system lines have none).
local function tell(player: number, text: string)
	vn.net.emitTo(player, gen.ChatLine, { speaker = player, text = text, system = true })
end

-- The player's ped and gamemode state, if this executor has authority over the ped.
local function hostedRider(player: number): (number?, any)
	local ped = vn.players.ped(player)
	if ped == nil or not vn.entities.isAuthority(ped) then
		return nil, nil
	end
	return ped, vn.components.get(ped, gen.Rider)
end

-- Spawn: the framework places the player's ped; the gamemode dresses it and remembers where it arrived.
vn.on("player.joined", function(ev)
	local ped = vn.players.ped(ev.player)
	if ped == nil or not vn.entities.isAuthority(ped) then
		return -- another executor hosts this ped and handles the join there
	end
	vn.components.set(ped, gen.Nameplate, { label = content.label(ev.player), color = ev.player % 16 })
	vn.components.set(ped, gen.Rider, { home = vn.entities.position(ped), vehicle = nil, lastRespawn = 0 })
	tell(ev.player, `Welcome to freeroam. {content.TIPS[1]}`)
end)

vn.on("player.left", function(ev)
	local ped, rider = hostedRider(ev.player)
	if ped == nil or rider == nil or rider.vehicle == nil then
		return
	end
	-- Best effort: a vehicle hosted by another executor stays until a sweep (a real gamemode tags and sweeps them).
	if vn.entities.exists(rider.vehicle) and vn.entities.isAuthority(rider.vehicle) then
		pcall(vn.entities.despawn, rider.vehicle)
	end
end)

-- Chat: validated text (<= 140 bytes, <= 1/s, burst 3), relayed only to players who can see the speaker.
vn.net.on(gen.ChatSay, function(player, msg, _ctx)
	local text = string.match(msg.text, "^%s*(.-)%s*$") or ""
	if text == "" or string.find(text, "%c") ~= nil then
		return -- empty, or control characters a client could render badly
	end
	local ped = vn.players.ped(player)
	if ped == nil then
		return -- no ped: nobody can see the speaker
	end
	vn.net.emitNear(ped, configNumber("chat_radius_m", 60), gen.ChatLine, { speaker = player, text = text, system = false })
end)

-- Vehicles: the client picks an index (range-checked by the schema), the server picks the model.
vn.net.on(gen.VehicleRequest, function(player, req, _ctx)
	local ped, rider = hostedRider(player)
	local model = content.VEHICLES[req.choice + 1]
	if ped == nil or rider == nil or model == nil then
		return
	end
	if rider.vehicle ~= nil and vn.entities.exists(rider.vehicle) then
		if not pcall(vn.entities.despawn, rider.vehicle) then
			tell(player, "Your previous vehicle is out of reach; it stays where it is.")
		end
	end
	-- At the ped's own position: the TypeScript variant cannot build a vector yet, so both variants avoid vector
	-- maths. How the adapter resolves a spawn on an occupied spot is [UNKNOWN]; a real gamemode picks a free spot.
	local ok, car = pcall(vn.entities.spawn, "vehicle", vn.entities.position(ped), {
		model = model,
		heading = vn.entities.heading(ped),
		owner = player,
	})
	if not ok then
		tell(player, "No vehicle right now (quota reached or model unavailable).")
		car = nil
	end
	vn.components.set(ped, gen.Rider, { home = rider.home, vehicle = car, lastRespawn = rider.lastRespawn })
end)

-- Respawn: a cooldown kept on the ped, then an entity timer. Entity timers migrate with the entity, so the respawn
-- still happens if the ped changes cell during the delay.
vn.net.on(gen.RespawnRequest, function(player, _req, _ctx)
	local ped, rider = hostedRider(player)
	if ped == nil or rider == nil then
		return
	end
	local now = vn.time.now()
	-- `lastRespawn` is world time (`vn.time.now`, which starts at 0 with the world); 0 means "never respawned".
	if rider.lastRespawn ~= 0 and now - rider.lastRespawn < configNumber("respawn_cooldown_ms", 20000) then
		tell(player, "You respawned a moment ago; try again shortly.")
		return
	end
	vn.components.set(ped, gen.Rider, { home = rider.home, vehicle = rider.vehicle, lastRespawn = now })
	local delay = configNumber("respawn_delay_ms", 3000)
	vn.timers.arm(ped, RESPAWN_TIMER, delay, false, buffer.create(0))
	tell(player, `Respawning in {math.floor(delay / 1000)} s.`)
end)

vn.timers.onFired(RESPAWN_TIMER, function(ped, _payload)
	local rider = vn.components.get(ped, gen.Rider)
	if rider ~= nil then
		vn.entities.setPosition(ped, rider.home)
	end
end)

-- The world-wide tip: replicated state instead of a message to every player. Every executor runs this timer;
-- compare-and-set on the record version lets one of them advance the tip, the others see `conflict` (or
-- `rate-limited`: world-scope writes are capped per resource) and do nothing.
local function rotateTip()
	local ok, err = pcall(function()
		local version = vn.state.version(WORLD, gen.Status, STATUS_KEY)
		local current = vn.state.fetch(WORLD, gen.Status, STATUS_KEY)
		local status = if current ~= nil
			then { tip = (current.tip + 1) % #content.TIPS, rotations = (current.rotations + 1) % 1000000 }
			else { tip = 0, rotations = 1 }
		vn.state.write(WORLD, gen.Status, STATUS_KEY, status, version)
	end)
	local kind = if ok then nil else vn.kind(err)
	if not ok and kind ~= "conflict" and kind ~= "rate-limited" then
		vn.log.warn(`tip rotation failed: {tostring(err)}`)
	end
end

vn.on("resource.start", function(info)
	vn.timers.every(configNumber("tip_interval_ms", 120000), rotateTip)
	vn.log.info(if info.reloaded then "freeroam reloaded" else "freeroam started")
end)
