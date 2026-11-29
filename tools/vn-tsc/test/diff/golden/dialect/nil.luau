-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__Number = ____lualib.__TS__Number
local __TS__TypeOf = ____lualib.__TS__TypeOf
local __TS__VnToString = ____lualib.__TS__VnToString
local __TS__ObjectKeys = ____lualib.__TS__ObjectKeys
local ____exports = {}
local n = if __TS__Number("1") > 0 then nil else "x"
out("typeof null " .. __TS__TypeOf(n))
out("null === undefined " .. __TS__VnToString(n == nil))
local o = {a = nil, b = 1}
out("keys " .. table.concat(
    __TS__ObjectKeys(o),
    ","
))
out("in " .. __TS__VnToString(o.a ~= nil))
return ____exports
