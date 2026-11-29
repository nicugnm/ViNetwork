-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__VnToString = ____lualib.__TS__VnToString
local ____exports = {}
local s = "héllo"
out("length " .. __TS__NumberToString(#s))
out((("charCodeAt(1) " .. __TS__NumberToString(string.byte(s, 2) or 0 / 0)) .. " charCodeAt(2) ") .. __TS__NumberToString(string.byte(s, 3) or 0 / 0))
out("slice(0, 2) bytes " .. __TS__VnToString(string.sub(s, 1, 3) == "hé"))
out("indexOf(l) " .. __TS__NumberToString((string.find(s, "l", nil, true) or 0) - 1))
out("upper " .. string.upper("héllo wörld"))
out("emoji length " .. __TS__NumberToString(#"🎉"))
return ____exports
