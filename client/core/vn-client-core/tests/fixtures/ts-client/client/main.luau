-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__Class = ____lualib.__TS__Class
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local __TS__ArrayReduce = ____lualib.__TS__ArrayReduce
local __TS__New = ____lualib.__TS__New
local ____exports = {}
local vn = require("@vn/client")
local Greeter = __TS__Class()
Greeter.name = "Greeter"
function Greeter.prototype.____constructor(self, who)
    self.who = who
end
function Greeter.prototype.greet(self, n)
    return (("hello " .. self.who) .. " #") .. __TS__NumberToString(n)
end
vn.on(
    "resource.start",
    function()
        local parts = __TS__ArrayMap(
            {1, 2, 3},
            function(____, x) return x * 7 end
        )
        local sum = __TS__ArrayReduce(
            parts,
            function(____, a, b) return a + b end,
            0
        )
        vn.log.info((__TS__New(Greeter, "ts"):greet(#parts) .. " sum=") .. __TS__NumberToString(sum))
    end
)
return ____exports
