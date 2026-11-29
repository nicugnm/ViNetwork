-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local Error = ____lualib.Error
local EvalError = ____lualib.EvalError
local RangeError = ____lualib.RangeError
local ReferenceError = ____lualib.ReferenceError
local SyntaxError = ____lualib.SyntaxError
local TypeError = ____lualib.TypeError
local URIError = ____lualib.URIError
local AggregateError = ____lualib.AggregateError
local __TS__New = ____lualib.__TS__New
local ____exports = {}
local odd = {}
do
    local i = 0
    while i < 10 do
        do
            local __continue3
            repeat
                if math.fmod(i, 2) == 0 then
                    __continue3 = true
                    break
                end
                odd[#odd + 1] = i
                __continue3 = true
            until true
            if not __continue3 then
                break
            end
        end
        i = i + 1
    end
end
out(table.concat(odd, ","))
local total = 0
do
    local i = 0
    local j = 10
    while i < j do
        do
            local __continue6
            repeat
                if i == 4 then
                    __continue6 = true
                    break
                end
                total = total + i * j
                __continue6 = true
            until true
            if not __continue6 then
                break
            end
        end
        do
            i = i + 2
            j = j - 1
        end
    end
end
out("total=" .. __TS__NumberToString(total))
local fns = {}
do
    local i = 0
    local ____vn_carry_i = i
    local ____vn_first = true
    while true do
        local i = ____vn_carry_i
        if ____vn_first then
            ____vn_first = false
        else
            i = i + 1
        end
        if not (i < 4) then
            break
        end
        do
            local __continue9
            repeat
                if i == 2 then
                    __continue9 = true
                    break
                end
                fns[#fns + 1] = function() return "i" .. __TS__NumberToString(i) end
                __continue9 = true
            until true
            if not __continue9 then
                break
            end
        end
        ____vn_carry_i = i
    end
end
out(table.concat(
    __TS__ArrayMap(
        fns,
        function(____, f) return f() end
    ),
    ","
))
local ____pairs = {}
do
    local a = 0
    local b = 5
    local ____vn_carry_a = a
    local ____vn_carry_b = b
    local ____vn_first = true
    while true do
        local a = ____vn_carry_a
        local b = ____vn_carry_b
        if ____vn_first then
            ____vn_first = false
        else
            do
                a = a + 1
                b = b - 1
            end
        end
        if not (a < 3) then
            break
        end
        ____pairs[#____pairs + 1] = function() return (__TS__NumberToString(a) .. ":") .. __TS__NumberToString(b) end
        ____vn_carry_a = a
        ____vn_carry_b = b
    end
end
out(table.concat(
    __TS__ArrayMap(
        ____pairs,
        function(____, f) return f() end
    ),
    " "
))
local seen = {}
do
    local i = 0
    local ____vn_carry_i = i
    local ____vn_first = true
    while true do
        local i = ____vn_carry_i
        if ____vn_first then
            ____vn_first = false
        else
            i = i + 1
        end
        if not (i < 10) then
            break
        end
        if i == 3 then
            i = 6
        end
        seen[#seen + 1] = function() return i end
        ____vn_carry_i = i
    end
end
out(table.concat(
    __TS__ArrayMap(
        seen,
        function(____, f) return __TS__NumberToString(f()) end
    ),
    ","
))
local conds = {}
do
    local i = 0
    local ____vn_carry_i = i
    local ____vn_first = true
    while true do
        local i = ____vn_carry_i
        if ____vn_first then
            ____vn_first = false
        else
            i = i + 1
        end
        local ____temp_0 = #conds + 1
        conds[____temp_0] = function() return i end
        if not (i < 3) then
            break
        end
        ____vn_carry_i = i
    end
end
out(table.concat(
    __TS__ArrayMap(
        conds,
        function(____, f) return __TS__NumberToString(f()) end
    ),
    ","
))
local bumpers = {}
do
    local i = 0
    local ____vn_carry_i = i
    local ____vn_first = true
    while true do
        local i = ____vn_carry_i
        if ____vn_first then
            ____vn_first = false
        else
            i = i + 1
        end
        if not (i < 3) then
            break
        end
        bumpers[#bumpers + 1] = function()
            i = i + 1
            return i
        end
        ____vn_carry_i = i
    end
end
out((table.concat(
    __TS__ArrayMap(
        bumpers,
        function(____, f) return __TS__NumberToString(f()) end
    ),
    ","
) .. " ") .. table.concat(
    __TS__ArrayMap(
        bumpers,
        function(____, f) return __TS__NumberToString(f()) end
    ),
    ","
))
local grid = {}
do
    local r = 0
    while r < 4 do
        do
            local c = 0
            while c < 4 do
                do
                    local __continue34
                    repeat
                        if c > r then
                            break
                        end
                        if math.fmod(r + c, 2) == 1 then
                            __continue34 = true
                            break
                        end
                        table.insert(
                            grid,
                            __TS__NumberToString(r) .. __TS__NumberToString(c)
                        )
                        __continue34 = true
                    until true
                    if not __continue34 then
                        break
                    end
                end
                c = c + 1
            end
        end
        r = r + 1
    end
end
out(table.concat(grid, " "))
local ds = {}
do
    local x, y = 0, 100
    local ____vn_carry_x = x
    local ____vn_carry_y = y
    local ____vn_first = true
    while true do
        local x = ____vn_carry_x
        local y = ____vn_carry_y
        if ____vn_first then
            ____vn_first = false
        else
            do
                x = x + 1
                y = y - 10
            end
        end
        if not (x < 3) then
            break
        end
        ds[#ds + 1] = function() return (__TS__NumberToString(x) .. "/") .. __TS__NumberToString(y) end
        ____vn_carry_x = x
        ____vn_carry_y = y
    end
end
out(table.concat(
    __TS__ArrayMap(
        ds,
        function(____, f) return f() end
    ),
    " "
))
local n = 0
local ws = {}
while n < 8 do
    n = n + 1
    if math.fmod(n, 3) == 0 then
        continue
    end
    ws[#ws + 1] = n
end
out(table.concat(ws, ","))
local m = 0
local dw = {}
repeat
    do
        m = m + 1
        if m == 2 then
            continue
        end
        dw[#dw + 1] = m
    end
until not (m < 5)
out(table.concat(dw, ","))
local ofs = {}
for ____, s in ipairs({"a", "b", "c"}) do
    ofs[#ofs + 1] = function() return s end
end
out(table.concat(
    __TS__ArrayMap(
        ofs,
        function(____, f) return f() end
    ),
    ""
))
local tc = {}
do
    local i = 0
    while i < 5 do
        do
            local __continue50
            repeat
                do
                    local ____hasContinued
                    local function ____catch()
                        table.insert(tc, -i)
                        ____hasContinued = true
                        return
                    end
                    local ____try = pcall(function()
                        if i == 1 then
                            ____hasContinued = true
                            return
                        end
                        if i == 3 then
                            error(
                                __TS__New(Error, "three"),
                                0
                            )
                        end
                        tc[#tc + 1] = i
                    end)
                    local ____rethrow
                    if not ____try then
                        ____try, ____rethrow = pcall(function()
                            ____catch()
                        end)
                    end
                    do
                        table.insert(tc, 100 + i)
                    end
                    if not ____try then
                        error(____rethrow, 0)
                    end
                    if ____hasContinued then
                        __continue50 = true
                        break
                    end
                end
                __continue50 = true
            until true
            if not __continue50 then
                break
            end
        end
        i = i + 1
    end
end
out(table.concat(tc, ","))
return ____exports
