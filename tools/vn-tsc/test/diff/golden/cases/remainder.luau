-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____exports = {}
local ____fmt = require("lib.fmt")
local EDGE = ____fmt.EDGE
local num = ____fmt.num
local divisors = {
    1,
    -1,
    2,
    -2,
    3,
    -3,
    0.5,
    0.3,
    -0.75,
    7,
    2 ^ 32,
    0 / 0,
    math.huge,
    -math.huge,
    0,
    -0
}
for ____, x in ipairs(EDGE) do
    local row = {}
    for ____, d in ipairs(divisors) do
        table.insert(
            row,
            num(math.fmod(x, d))
        )
    end
    out((num(x) .. ": ") .. table.concat(row, " "))
end
local acc = 17
acc = math.fmod(acc, 5)
out("assign " .. num(acc))
local neg = -17
neg = math.fmod(neg, 5)
out("assign " .. num(neg))
out((((((((num(math.fmod(-7, 3)) .. " ") .. num(math.fmod(7, -3))) .. " ") .. num(math.fmod(-7, -3))) .. " ") .. num(math.fmod(5.5, 2))) .. " ") .. num(math.fmod(-5.5, 2)))
local big = 2 ^ 53
out((((num(math.fmod(big, 3)) .. " ") .. num(math.fmod(big + 2, 7))) .. " ") .. num(math.fmod(-big, 10)))
return ____exports
