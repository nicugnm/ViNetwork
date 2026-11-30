-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__VnToString = ____lualib.__TS__VnToString
local __TS__AsyncAwaiter = ____lualib.__TS__AsyncAwaiter
local __TS__Await = ____lualib.__TS__Await
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__Promise = ____lualib.__TS__Promise
local ____exports = {}
local vn = require("@vn/sim")
local Buy = {id = "ts-app/types.buy", kind = "net-event"}
local Toast = {id = "ts-app/types.toast", kind = "net-event"}
local function say(line)
    vn.log.info(line)
end
vn.on(
    "resource.start",
    function(info)
        return __TS__AsyncAwaiter(function(____awaiter_resolve)
            say("start reloaded=" .. __TS__VnToString(info.reloaded))
            __TS__Await(vn.sleep(10))
            say("slept")
            local version = __TS__Await(vn.kv.set(
                "greeting",
                buffer.fromstring("hello")
            ))
            say("set v" .. __TS__NumberToString(version))
            local entry = __TS__Await(vn.kv.get("greeting"))
            say((("get " .. if entry == nil then "none" else buffer.tostring(entry.value)) .. " v") .. __TS__NumberToString(if entry == nil then 0 else entry.version))
            do
                local function ____catch(err)
                    say((("cas threw " .. __TS__VnToString(vn.isError(err))) .. " ") .. __TS__VnToString(vn.kind(err)))
                end
                local ____try, ____hasReturned = pcall(function()
                    __TS__Await(vn.kv.set(
                        "greeting",
                        buffer.fromstring("x"),
                        {ifVersion = 7}
                    ))
                    say("cas unexpectedly ok")
                end)
                if not ____try then
                    ____catch(____hasReturned)
                end
            end
            do
                local function ____catch(err)
                    say((("validation threw " .. __TS__VnToString(vn.isError(err))) .. " ") .. if vn.isError(err) then __TS__VnToString(err.error) else "?")
                end
                local ____try, ____hasReturned = pcall(function()
                    local parts = {}
                    do
                        local i = 0
                        while i < 17 do
                            table.insert(
                                parts,
                                "p" .. __TS__NumberToString(i)
                            )
                            i = i + 1
                        end
                    end
                    vn.durableKey(parts)
                    say("17 parts unexpectedly ok")
                end)
                if not ____try then
                    ____catch(____hasReturned)
                end
            end
            local ____self_0 = vn.kv.get("greeting")
            local viaThen = ____self_0["then"](
                ____self_0,
                function(____, e) return if e == nil then -1 else e.version end
            )
            say("before then")
            say("then " .. __TS__NumberToString(__TS__Await(viaThen)))
        end)
    end
)
vn.net.on(
    Buy,
    function(player, msg, ctx)
        say((((("buy " .. __TS__NumberToString(msg.count)) .. " by ") .. __TS__NumberToString(player)) .. " session ") .. __TS__NumberToString(ctx.session))
        vn.net.emitTo(
            player,
            Toast,
            {text = "bought " .. __TS__NumberToString(msg.count)}
        )
    end
)
vn.on(
    "player.joined",
    function(ev)
        return __TS__AsyncAwaiter(function(____awaiter_resolve)
            local lines = {}
            local sub = vn.timers.every(
                5,
                function()
                    lines[#lines + 1] = "tick"
                end
            )
            __TS__Await(vn.sleep(20))
            sub:cancel()
            say((("joined " .. __TS__NumberToString(ev.player)) .. " ticks>=2 ") .. __TS__VnToString(#lines >= 2))
        end)
    end
)
say("module loaded")
return ____exports
