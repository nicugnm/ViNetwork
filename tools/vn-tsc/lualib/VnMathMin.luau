-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Math.min (ECMA-262 21.3.2.25), TF3. NaN if any argument is NaN, -0 below +0,
-- Infinity without arguments. math.min differs on all three.
local __TS__VnMathMin
do
    local select = select
    local huge = math.huge

    function __TS__VnMathMin(...)
        local result = huge
        local nan = false
        for i = 1, select("#", ...) do
            local v = (select(i, ...))
            if v ~= v then
                nan = true
            elseif v < result or (v == 0 and result == 0 and 1 / v < 0) then
                result = v
            end
        end
        if nan then
            return 0 / 0
        end
        return result
    end
end
