-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: String.prototype.trimEnd (ECMA-262 22.1.3.33), linear in the string length.
local function __TS__StringTrimEnd(self)
    local last = #self
    while true do
        local w = __TS__VnWhitespaceBefore(self, 1, last)
        if w == 0 then
            break
        end
        last = last - w
    end
    return string.sub(self, 1, last)
end
