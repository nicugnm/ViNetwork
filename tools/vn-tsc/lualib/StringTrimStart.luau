-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: String.prototype.trimStart (ECMA-262 22.1.3.34), linear in the string length.
local function __TS__StringTrimStart(self)
    local n = #self
    local first = 1
    while first <= n do
        local w = __TS__VnWhitespaceAt(self, first)
        if w == 0 then
            break
        end
        first = first + w
    end
    return string.sub(self, first)
end
