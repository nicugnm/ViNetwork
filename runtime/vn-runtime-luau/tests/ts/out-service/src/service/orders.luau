-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__AsyncAwaiter = ____lualib.__TS__AsyncAwaiter
local __TS__Await = ____lualib.__TS__Await
local ____exports = {}
local vn = require("@vn/service")
vn.services.serve(
    "orders",
    function(method, _args, _ctx)
        return __TS__AsyncAwaiter(function(____awaiter_resolve)
            vn.log.info("start " .. method)
            __TS__Await(vn.sleep(100))
            vn.log.info("end " .. method)
            if method == "fail" then
                error("boom", 0)
            end
            return ____awaiter_resolve(
                nil,
                {
                    ok = true,
                    value = buffer.fromstring("late:" .. method)
                }
            )
        end)
    end
)
return ____exports
