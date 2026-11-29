-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__Number = ____lualib.__TS__Number
local __TS__ParseInt = ____lualib.__TS__ParseInt
local __TS__ParseFloat = ____lualib.__TS__ParseFloat
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__NumberIsNaN = ____lualib.__TS__NumberIsNaN
local __TS__NumberIsFinite = ____lualib.__TS__NumberIsFinite
local __TS__NumberIsInteger = ____lualib.__TS__NumberIsInteger
local __TS__VnToString = ____lualib.__TS__VnToString
local ____exports = {}
local ____fmt = require("lib.fmt")
local esc = ____fmt.esc
local num = ____fmt.num
local inputs = {
    "",
    " ",
    "0",
    "-0",
    "+1",
    "1e3",
    "1E-3",
    ".5",
    "5.",
    "0x1f",
    "0X1F",
    "-0x1f",
    "0b101",
    "0o17",
    "1_000",
    "12px",
    "  42  ",
    "\t\n7 ",
    "Infinity",
    "-Infinity",
    "+Infinity",
    "infinity",
    "NaN",
    "1e400",
    "-1e400",
    "9007199254740993",
    "0.1e1",
    "1e",
    "e1",
    "--1",
    "1.2.3",
    "٣",
    "0x",
    "00012",
    "-.5e-3"
}
for ____, s in ipairs(inputs) do
    out((((((((("[" .. esc(s)) .. "] Number=") .. num(__TS__Number(s))) .. " int=") .. num(__TS__ParseInt(s))) .. " int16=") .. num(__TS__ParseInt(s, 16))) .. " float=") .. num(__TS__ParseFloat(s)))
end
for ____, ____value in ipairs({
    {"ff", 16},
    {"zz", 36},
    {"777", 8},
    {"102", 2},
    {"10", 37},
    {"10", 1},
    {"10", 0},
    {"-7f", 16},
    {"0x10", 16},
    {"0x10", 10}
}) do
    local s = ____value[1]
    local radix = ____value[2]
    out((((("parseInt(" .. s) .. ", ") .. __TS__NumberToString(radix)) .. ") = ") .. num(__TS__ParseInt(s, radix)))
end
for ____, x in ipairs({
    0,
    -0,
    1.5,
    0 / 0,
    math.huge,
    -math.huge,
    2 ^ 53,
    2 ^ 53 + 2,
    1e+300,
    -1
}) do
    out((((((((((num(x) .. ": isNaN=") .. __TS__VnToString(__TS__NumberIsNaN(__TS__Number(x)))) .. " isFinite=") .. __TS__VnToString(__TS__NumberIsFinite(__TS__Number(x)))) .. " N.isNaN=") .. __TS__VnToString(__TS__NumberIsNaN(x))) .. " N.isFinite=") .. __TS__VnToString(__TS__NumberIsFinite(x))) .. " N.isInteger=") .. __TS__VnToString(__TS__NumberIsInteger(x)))
end
out((((num(__TS__Number(true)) .. " ") .. num(__TS__Number(false))) .. " ") .. num(__TS__Number(nil)))
out((((((((num(2 ^ 53 - 1) .. " ") .. num(-(2 ^ 53 - 1))) .. " ") .. num(2 ^ -52)) .. " ") .. num((2 - 2 ^ -52) * 2 ^ 1023)) .. " ") .. num(2 ^ -1074))
out((((num(math.huge) .. " ") .. num(-math.huge)) .. " ") .. num(0 / 0))
return ____exports
