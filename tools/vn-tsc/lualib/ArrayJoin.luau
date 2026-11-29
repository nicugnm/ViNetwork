-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Array.prototype.join with JS ToString per element (nil elements give ""), TP9.
local function __TS__ArrayJoin(self, separator)
    if separator == nil then
        separator = ","
    elseif type(separator) ~= "string" then
        separator = __TS__VnToString(separator)
    end
    local n = #self
    local parts = {}
    for i = 1, n do
        local element = self[i]
        if element == nil then
            parts[i] = ""
        else
            parts[i] = __TS__VnToString(element)
        end
    end
    return table.concat(parts, separator)
end
