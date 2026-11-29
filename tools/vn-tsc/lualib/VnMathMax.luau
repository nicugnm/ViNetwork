-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Math.max (ECMA-262 21.3.2.24), TF3. NaN if any argument is NaN, +0 above -0,
-- -Infinity without arguments. math.max differs on all three.
local __TS__VnMathMax
do
    local select = select
    local huge = math.huge

    function __TS__VnMathMax(...)
        local result = -huge
        local nan = false
        for i = 1, select("#", ...) do
            local v = (select(i, ...))
            if v ~= v then
                nan = true
            elseif v > result or (v == 0 and result == 0 and 1 / v > 0) then
                result = v
            end
        end
        if nan then
            return 0 / 0
        end
        return result
    end
end
