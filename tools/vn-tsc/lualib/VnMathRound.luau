-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Math.round (ECMA-262 21.3.2.28), TF3. Rounds half up (towards +Infinity) and keeps
-- -0 for -0.5 <= x <= -0. floor(x) is exact and x - floor(x) is exact for every double, so the
-- comparison never rounds (unlike floor(x + 0.5), which is wrong for 0.49999999999999994 and for
-- odd integers above 2^52). NaN and +-Infinity are returned unchanged.
local __TS__VnMathRound
do
    local floor = math.floor

    function __TS__VnMathRound(x)
        local r = floor(x)
        if x - r >= 0.5 then
            r = r + 1
        end
        if r == 0 and (x < 0 or 1 / x < 0) then
            return -0.0
        end
        return r
    end
end
