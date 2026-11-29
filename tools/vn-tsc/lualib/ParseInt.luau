-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: parseInt(string, radix) (ECMA-262 19.2.5).
-- Radix 10 is correctly rounded (C strtod on the digit string); other radices accumulate in doubles,
-- exact up to 2^53 (larger values may differ from JS in the last bits).
local __TS__ParseInt
do
    local byte = string.byte
    local sub = string.sub
    local fmod = math.fmod
    local floor = math.floor

    local function leadingWhitespace(s)
        local n = #s
        local i = 1
        while i <= n do
            local w = __TS__VnWhitespaceAt(s, i)
            if w == 0 then
                break
            end
            i = i + w
        end
        return i
    end

    local function digitValue(c)
        if c >= 48 and c <= 57 then
            return c - 48
        elseif c >= 97 and c <= 122 then
            return c - 87
        elseif c >= 65 and c <= 90 then
            return c - 55
        end
        return 99
    end

    local function toInt32(x)
        if type(x) ~= "number" then
            x = __TS__Number(x)
        end
        if x ~= x or x == math.huge or x == -math.huge then
            return 0
        end
        x = fmod(x >= 0 and floor(x) or -floor(-x), 4294967296)
        if x < 0 then
            x = x + 4294967296
        end
        if x >= 2147483648 then
            x = x - 4294967296
        end
        return x
    end

    function __TS__ParseInt(numberString, radix)
        local s = numberString
        if type(s) ~= "string" then
            s = __TS__VnToString(s)
        end
        local i = leadingWhitespace(s)
        local sign = 1
        local c = byte(s, i)
        if c == 45 then
            sign = -1
            i = i + 1
        elseif c == 43 then
            i = i + 1
        end
        local r = radix == nil and 0 or toInt32(radix)
        local stripPrefix = true
        if r ~= 0 then
            if r < 2 or r > 36 then
                return 0 / 0
            end
            if r ~= 16 then
                stripPrefix = false
            end
        else
            r = 10
        end
        if stripPrefix then
            local p1, p2 = byte(s, i, i + 1)
            if p1 == 48 and (p2 == 120 or p2 == 88) then
                i = i + 2
                r = 16
            end
        end
        local j = i
        local n = #s
        while j <= n and digitValue(byte(s, j)) < r do
            j = j + 1
        end
        if j == i then
            return 0 / 0
        end
        local digits = sub(s, i, j - 1)
        local value
        if r == 10 then
            value = tonumber(digits)
        else
            value = 0
            for k = 1, #digits do
                value = value * r + digitValue(byte(digits, k))
            end
        end
        if value == 0 then
            return sign == -1 and -0.0 or 0
        end
        return sign * value
    end
end
