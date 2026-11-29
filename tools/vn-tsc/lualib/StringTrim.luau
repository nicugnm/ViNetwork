-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: String.prototype.trim (ECMA-262 22.1.3.32), linear in the string length.
local function __TS__StringTrim(self)
    local n = #self
    local first = 1
    while first <= n do
        local w = __TS__VnWhitespaceAt(self, first)
        if w == 0 then
            break
        end
        first = first + w
    end
    local last = n
    while true do
        local w = __TS__VnWhitespaceBefore(self, first, last)
        if w == 0 then
            break
        end
        last = last - w
    end
    return string.sub(self, first, last)
end
