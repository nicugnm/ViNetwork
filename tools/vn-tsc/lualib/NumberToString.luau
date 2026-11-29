-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Number.prototype.toString (ECMA-262 Number::toString), TP9.
-- Radix 10: Luau prints the shortest round-trip digits (Schubfach, VM/src/lnumprint.cpp) with the same
-- fixed/scientific switch points as JS; only NaN, +-Infinity, -0 and the two-digit exponent differ.
-- Other radices follow the digit-generation algorithm JS engines use (shortest digits that still
-- identify the double, round half to even).
local __TS__NumberToString
do
    local radixChars = "0123456789abcdefghijklmnopqrstuvwxyz"
    local huge = math.huge
    local floor = math.floor
    local fmod = math.fmod
    local frexp = math.frexp
    local ldexp = math.ldexp
    local sub = string.sub
    local match = string.match
    local concat = table.concat
    local minDenormal = ldexp(1, -1074)

    local function decimal(n)
        if n ~= n then
            return "NaN"
        elseif n == 0 then
            return "0"
        elseif n == huge then
            return "Infinity"
        elseif n == -huge then
            return "-Infinity"
        end
        local s = tostring(n)
        local mantissa, sign, digits = match(s, "^(.-)e([+-])0*(%d+)$")
        if mantissa ~= nil then
            return mantissa .. "e" .. sign .. digits
        end
        return s
    end

    local function radixString(value, radix)
        local negative = value < 0
        if negative then
            value = -value
        end
        local integer = floor(value)
        local fraction = value - integer
        -- half the gap to the next double above value, at least the smallest denormal
        local _, e = frexp(value)
        local delta = ldexp(1, e - 54)
        if delta < minDenormal then
            delta = minDenormal
        end
        local fractionDigits = {}
        local count = 0
        if fraction >= delta then
            repeat
                fraction = fraction * radix
                delta = delta * radix
                local digit = floor(fraction)
                count = count + 1
                fractionDigits[count] = digit
                fraction = fraction - digit
                if fraction > 0.5 or (fraction == 0.5 and digit % 2 == 1) then
                    if fraction + delta > 1 then
                        -- round up, propagating the carry through trailing radix-1 digits
                        while true do
                            if count == 0 then
                                integer = integer + 1
                                break
                            end
                            local d = fractionDigits[count] + 1
                            if d < radix then
                                fractionDigits[count] = d
                                break
                            end
                            fractionDigits[count] = nil
                            count = count - 1
                        end
                        break
                    end
                end
            until not (fraction >= delta)
        end
        local integerDigits = {}
        local n = 0
        -- digits below the double's precision are zeros
        while integer / radix >= 9007199254740992 do
            integer = integer / radix
            n = n + 1
            integerDigits[n] = "0"
        end
        repeat
            local remainder = fmod(integer, radix)
            n = n + 1
            integerDigits[n] = sub(radixChars, remainder + 1, remainder + 1)
            integer = (integer - remainder) / radix
        until not (integer > 0)
        local parts = {}
        local p = 0
        if negative then
            p = 1
            parts[1] = "-"
        end
        for i = n, 1, -1 do
            p = p + 1
            parts[p] = integerDigits[i]
        end
        if count > 0 then
            p = p + 1
            parts[p] = "."
            for i = 1, count do
                p = p + 1
                local d = fractionDigits[i]
                parts[p] = sub(radixChars, d + 1, d + 1)
            end
        end
        return concat(parts)
    end

    function __TS__NumberToString(self, radix)
        if radix == nil or radix == 10 then
            return decimal(self)
        end
        if type(radix) ~= "number" then
            error("toString() radix must be a number", 0)
        end
        radix = radix >= 0 and floor(radix) or -floor(-radix)
        if radix < 2 or radix > 36 then
            error("toString() radix must be between 2 and 36", 0)
        end
        if radix == 10 or self ~= self or self == huge or self == -huge or self == 0 then
            return decimal(self)
        end
        return radixString(self, radix)
    end
end
