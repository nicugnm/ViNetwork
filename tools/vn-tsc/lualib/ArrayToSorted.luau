-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Array.prototype.toSorted (ECMA-262 23.1.3.34), stable (TP5). Copies with a loop
-- instead of table.unpack, which fails on long arrays.
local function __TS__ArrayToSorted(self, compareFn)
    local n = #self
    local copy = {}
    for i = 1, n do
        copy[i] = self[i]
    end
    return __TS__ArraySort(copy, compareFn)
end
