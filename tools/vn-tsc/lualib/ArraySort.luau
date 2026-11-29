-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Array.prototype.sort (ECMA-262 23.1.3.30), TP5.
-- Stable merge sort, as JS requires since ES2019 (table.sort is not stable). Without a comparator,
-- elements compare by their JS ToString as byte strings (UTF-8 byte order equals code point order,
-- which differs from JS's UTF-16 order only between astral and U+E000-U+FFFF characters, X3); nil
-- elements go last. A comparator result that is NaN counts as 0. The number and order of comparator
-- calls differ from JS engines, which matters only for comparators with side effects or
-- inconsistent comparators (the order is then implementation-defined in JS too).
local __TS__ArraySort
do
    local function merge(src, dst, lo, mid, hi, before)
        local i, j, k = lo, mid, lo
        while i < mid and j < hi do
            if before(src[j], src[i]) then
                dst[k] = src[j]
                j = j + 1
            else
                dst[k] = src[i]
                i = i + 1
            end
            k = k + 1
        end
        while i < mid do
            dst[k] = src[i]
            i = i + 1
            k = k + 1
        end
        while j < hi do
            dst[k] = src[j]
            j = j + 1
            k = k + 1
        end
    end

    -- sorts items[1..n] stably; before(a, b) is true when b must not stay ahead of a
    local function mergeSort(items, n, before)
        -- insertion sort runs of 8, then bottom-up merges between two buffers
        local run = 8
        for lo = 1, n, run do
            local hi = lo + run - 1
            if hi > n then
                hi = n
            end
            for i = lo + 1, hi do
                local v = items[i]
                local j = i - 1
                while j >= lo and before(v, items[j]) do
                    items[j + 1] = items[j]
                    j = j - 1
                end
                items[j + 1] = v
            end
        end
        local src, dst = items, {}
        local width = run
        while width < n do
            local lo = 1
            while lo <= n do
                local mid = lo + width
                local hi = lo + 2 * width
                if mid > n + 1 then
                    mid = n + 1
                end
                if hi > n + 1 then
                    hi = n + 1
                end
                merge(src, dst, lo, mid, hi, before)
                lo = hi
            end
            src, dst = dst, src
            width = width * 2
        end
        if src ~= items then
            for i = 1, n do
                items[i] = src[i]
            end
        end
    end

    function __TS__ArraySort(self, compareFn)
        if compareFn ~= nil and type(compareFn) ~= "function" then
            error("The comparison function must be either a function or undefined", 0)
        end
        local n = #self
        if n < 2 then
            return self
        end
        if compareFn ~= nil then
            mergeSort(self, n, function(a, b)
                local r = compareFn(nil, a, b)
                return r < 0
            end)
        else
            local keyed = {}
            for i = 1, n do
                local v = self[i]
                keyed[i] = {v, v == nil and "" or __TS__VnToString(v)}
            end
            mergeSort(keyed, n, function(a, b)
                return a[2] < b[2]
            end)
            for i = 1, n do
                self[i] = keyed[i][1]
            end
        end
        return self
    end
end
