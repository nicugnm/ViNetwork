-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: JS ToString (ECMA-262 7.1.17) for values of any type, TP9.
-- Differences (ADR-0004 X2, X15): null and undefined are both nil and print "undefined"; functions
-- print "function"; an empty table prints "[object Object]" (an empty array prints "" in JS).
local __TS__VnToString
do
    local concat = table.concat
    local function arrayToString(value, depth)
        local n = #value
        local parts = {}
        for i = 1, n do
            local element = value[i]
            if element == nil then
                parts[i] = ""
            elseif depth > 64 then
                parts[i] = "..."
            elseif type(element) == "table" and getmetatable(element) == nil then
                parts[i] = arrayToString(element, depth + 1)
            else
                parts[i] = __TS__VnToString(element)
            end
        end
        return concat(parts, ",")
    end

    function __TS__VnToString(value)
        local t = type(value)
        if t == "string" then
            return value
        elseif t == "number" then
            return __TS__NumberToString(value)
        elseif t == "boolean" then
            return value and "true" or "false"
        elseif t == "nil" then
            return "undefined"
        elseif t == "table" then
            local mt = getmetatable(value)
            if type(mt) == "table" and mt.__tostring ~= nil then
                return tostring(value)
            end
            local toString = value.toString
            if type(toString) == "function" then
                return toString(value)
            end
            if mt == nil and #value > 0 then
                return arrayToString(value, 1)
            end
            return "[object Object]"
        elseif t == "function" then
            return "function"
        end
        return tostring(value)
    end
end
