-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Number.prototype.toFixed (ECMA-262 21.1.3.3), TP9.
-- C printf rounds exact halfway cases to even; JS picks the larger n, so halfway cases (x * 2^(f+1)
-- is an odd integer, the only way a double can sit exactly between two f-digit decimals) are
-- rounded up here (this relies on the C library's %f being exact, which glibc, musl and the Windows
-- UCRT are [ASSUMED: per their documentation, checked by the differential suite on each CI host]).
-- -0 prints without a sign. Limit: Luau's string.format accepts at most 99
-- fraction digits, so toFixed(100) throws (JS allows it).
local __TS__NumberToFixed
do
    local floor = math.floor
    local huge = math.huge
    local format = string.format
    local byte = string.byte
    local sub = string.sub
    local char = string.char

    local function incrementDecimal(s)
        local digits = {byte(s, 1, -1)}
        local i = #digits
        while i >= 1 do
            local c = digits[i]
            if c ~= 46 then -- "."
                if c == 57 then -- "9"
                    digits[i] = 48
                else
                    digits[i] = c + 1
                    return char(table.unpack(digits))
                end
            end
            i = i - 1
        end
        return "1" .. char(table.unpack(digits))
    end

    function __TS__NumberToFixed(self, fractionDigits)
        local f = fractionDigits
        if f == nil then
            f = 0
        elseif f ~= f then
            f = 0
        else
            f = f >= 0 and floor(f) or -floor(-f)
        end
        if f < 0 or f > 99 then
            error("toFixed() digits argument must be between 0 and 99", 0)
        end
        local x = self
        if x ~= x then
            return "NaN"
        end
        if x >= 1e21 or x <= -1e21 then
            return __TS__NumberToString(x)
        end
        if x == 0 then
            x = 0 -- -0 is not < 0 in JS, so it prints without a sign; C printf would print "-0"
        end
        local sign = ""
        if x < 0 then
            sign = "-"
            x = -x
        end
        local scaled = x * 2 ^ (f + 1)
        if f + 1 <= 99 and scaled == floor(scaled) and scaled % 2 == 1 then
            local exact = format("%." .. (f + 1) .. "f", x)
            local truncated = sub(exact, 1, -2)
            if sub(truncated, -1) == "." then
                truncated = sub(truncated, 1, -2)
            end
            return sign .. incrementDecimal(truncated)
        end
        return sign .. format("%." .. f .. "f", x)
    end
end
