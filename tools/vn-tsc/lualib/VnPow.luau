-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Number::exponentiate (ECMA-262 6.1.6.1.3) for ** and Math.pow, TF3. C pow (Luau ^)
-- returns 1 for pow(1, NaN) and pow(+-1, +-Infinity); JS returns NaN. Every other case is C pow.
-- vn-tsc emits a plain ^ when the exponent is a finite literal.
local __TS__VnPow
do
    local huge = math.huge

    function __TS__VnPow(base, exponent)
        if exponent ~= exponent then
            return exponent
        end
        if (exponent == huge or exponent == -huge) and (base == 1 or base == -1) then
            return 0 / 0
        end
        return base ^ exponent
    end
end
