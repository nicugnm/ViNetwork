-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__AsyncAwaiter = ____lualib.__TS__AsyncAwaiter
local __TS__Await = ____lualib.__TS__Await
local ____exports = {}
local vn = require("@vn/service")
vn.connection.onRequest(function(player, _claims, build, join)
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        join:defer({
            tag = "text",
            val = "checking player " .. __TS__NumberToString(player)
        })
        __TS__Await(vn.sleep(30000))
        join:update({tag = "text", val = "almost there"})
        if build ~= "1" then
            return ____awaiter_resolve(nil, {tag = "deny", val = {tag = "text", val = "update your client to build 1"}})
        end
        return ____awaiter_resolve(nil, {tag = "accept"})
    end)
end)
return ____exports
