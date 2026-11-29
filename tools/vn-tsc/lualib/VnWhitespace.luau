-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib helper: JS WhiteSpace and LineTerminator code points (ECMA-262 12.2, 12.3) on UTF-8
-- bytes. Used by trim, Number() and parseInt instead of Lua patterns, which are quadratic on long
-- whitespace runs and see multi-byte characters as single bytes.
-- Set: TAB LF VT FF CR SPACE, U+00A0, U+1680, U+2000-U+200A, U+2028, U+2029, U+202F, U+205F,
-- U+3000, U+FEFF.
local __TS__VnWhitespaceAt, __TS__VnWhitespaceBefore
do
    local byte = string.byte

    -- the byte length of the whitespace sequence that starts at byte i of s, or 0
    function __TS__VnWhitespaceAt(s, i)
        local c = byte(s, i)
        if c == nil then
            return 0
        end
        if c == 32 or (c >= 9 and c <= 13) then
            return 1
        end
        if c == 0xC2 then
            return byte(s, i + 1) == 0xA0 and 2 or 0
        end
        if c == 0xE1 then
            local c2, c3 = byte(s, i + 1, i + 2)
            return (c2 == 0x9A and c3 == 0x80) and 3 or 0
        end
        if c == 0xE2 then
            local c2, c3 = byte(s, i + 1, i + 2)
            if c2 == 0x80 and c3 ~= nil and ((c3 >= 0x80 and c3 <= 0x8A) or c3 == 0xA8 or c3 == 0xA9 or c3 == 0xAF) then
                return 3
            end
            if c2 == 0x81 and c3 == 0x9F then
                return 3
            end
            return 0
        end
        if c == 0xE3 then
            local c2, c3 = byte(s, i + 1, i + 2)
            return (c2 == 0x80 and c3 == 0x80) and 3 or 0
        end
        if c == 0xEF then
            local c2, c3 = byte(s, i + 1, i + 2)
            return (c2 == 0xBB and c3 == 0xBF) and 3 or 0
        end
        return 0
    end

    -- the byte length of the whitespace sequence that ends at byte last of s and starts at or after
    -- byte first, or 0
    function __TS__VnWhitespaceBefore(s, first, last)
        if last < first then
            return 0
        end
        local c = byte(s, last)
        if c == 32 or (c >= 9 and c <= 13) then
            return 1
        end
        if c < 0x80 then
            return 0
        end
        if last - 1 >= first and __TS__VnWhitespaceAt(s, last - 1) == 2 then
            return 2
        end
        if last - 2 >= first and __TS__VnWhitespaceAt(s, last - 2) == 3 then
            return 3
        end
        return 0
    end
end
