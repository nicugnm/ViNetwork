-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Number(value) (ECMA-262 ToNumber with StringToNumber, 7.1.4.1.1).
-- Strict grammar instead of Lua's tonumber, which also accepts "inf", "nan", "0x1p4" and other C
-- strtod spellings that are NaN in JS. Whitespace is ASCII plus the UTF-8 encodings of the Unicode
-- space separators, NBSP, BOM and the line/paragraph separators.
local __TS__Number
do
    local byte = string.byte
    local sub = string.sub
    local find = string.find
    local match = string.match
    local huge = math.huge

    -- [first, last] of s without leading and trailing JS whitespace (last < first when empty)
    local function trimBounds(s)
        local n = #s
        local first = 1
        while first <= n do
            local w = __TS__VnWhitespaceAt(s, first)
            if w == 0 then
                break
            end
            first = first + w
        end
        local last = n
        while true do
            local w = __TS__VnWhitespaceBefore(s, first, last)
            if w == 0 then
                break
            end
            last = last - w
        end
        return first, last
    end

    local function radixInteger(digits, radix)
        local value = 0
        for i = 1, #digits do
            local c = byte(digits, i)
            local d
            if c >= 48 and c <= 57 then
                d = c - 48
            elseif c >= 97 and c <= 122 then
                d = c - 87
            elseif c >= 65 and c <= 90 then
                d = c - 55
            else
                return 0 / 0
            end
            if d >= radix then
                return 0 / 0
            end
            value = value * radix + d
        end
        return value
    end

    local function stringToNumber(s)
        local first, last = trimBounds(s)
        if last < first then
            return 0
        end
        local t = sub(s, first, last)
        if t == "Infinity" or t == "+Infinity" then
            return huge
        elseif t == "-Infinity" then
            return -huge
        end
        local prefix = sub(t, 1, 2)
        if prefix == "0x" or prefix == "0X" then
            local digits = sub(t, 3)
            if digits == "" or find(digits, "[^%x]") then
                return 0 / 0
            end
            return radixInteger(digits, 16)
        elseif prefix == "0o" or prefix == "0O" then
            local digits = sub(t, 3)
            if digits == "" or find(digits, "[^0-7]") then
                return 0 / 0
            end
            return radixInteger(digits, 8)
        elseif prefix == "0b" or prefix == "0B" then
            local digits = sub(t, 3)
            if digits == "" or find(digits, "[^01]") then
                return 0 / 0
            end
            return radixInteger(digits, 2)
        end
        -- StrDecimalLiteral: [+-] (digits [. digits] | . digits) [(e|E) [+-] digits]
        local sign, body = match(t, "^([+-]?)(.*)$")
        local intPart, fracPart, expPart = match(body, "^(%d*)%.?(%d*)(.*)$")
        if intPart == "" and fracPart == "" then
            return 0 / 0
        end
        if find(body, ".", 1, true) == nil and fracPart ~= "" then
            return 0 / 0
        end
        if expPart ~= "" and match(expPart, "^[eE][+-]?%d+$") == nil then
            return 0 / 0
        end
        local value = tonumber(sign .. (intPart == "" and "0" or intPart) .. "." .. fracPart .. expPart)
        if value == nil then
            return 0 / 0
        end
        return value
    end

    function __TS__Number(value)
        local t = type(value)
        if t == "number" then
            return value
        elseif t == "string" then
            return stringToNumber(value)
        elseif t == "boolean" then
            return value and 1 or 0
        end
        return 0 / 0
    end
end
