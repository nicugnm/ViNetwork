-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Map (ECMA-262 24.1), replacing the upstream feature after the TP7 audit, which
-- found that upstream Map stops iterating when the current entry is deleted (a common
-- `for (const [k] of m) if (...) m.delete(k)` loop) or at a `false` key, keeps -0 as a key, and
-- throws on NaN and undefined keys (a Lua table index rejects both).
-- Here keys compare with SameValueZero (-0 is stored as +0; NaN and undefined are ordinary keys).
-- Entries are nodes of a doubly linked list in insertion order. A deleted node keeps its forward
-- link, so an iterator standing on it continues with the next live entry; a deleted tail links to
-- a shared "pending" node that the next append points at, so entries added after deleting the
-- tail are still visited, as in JS. Iterators that finished stay finished.
local Map
do
    local NIL_KEY = {}
    local NAN_KEY = {}

    local function slot(key)
        if key == nil then
            return NIL_KEY
        elseif key ~= key then
            return NAN_KEY
        elseif key == 0 then
            return 0
        end
        return key
    end

    local function append(map, node)
        local tail = map.tail
        node.prev = tail
        if tail == nil then
            map.head = node
        else
            tail.next = node
        end
        map.tail = node
        local pending = map.pending
        if pending.used then
            pending.next = node
            map.pending = {removed = true}
        end
    end

    local function unlink(map, node)
        local prev, nxt = node.prev, node.next
        if prev == nil then
            map.head = nxt
        else
            prev.next = nxt
        end
        if nxt == nil then
            map.tail = prev
            node.next = map.pending
            map.pending.used = true
        else
            nxt.prev = prev
        end
        node.removed = true
    end

    -- the first live node after `node`
    local function nextLive(node)
        local n = node.next
        while n ~= nil and n.removed do
            n = n.next
        end
        return n
    end

    local KEYS, VALUES, ENTRIES = 1, 2, 3

    local function iterate(map, kind)
        local current = nil
        local started = false
        local finished = false
        local iterator = {}
        iterator[Symbol.iterator] = function(self)
            return self
        end
        function iterator.next()
            if finished then
                return {done = true}
            end
            local n
            if started then
                n = nextLive(current)
            else
                started = true
                n = map.head
            end
            if n == nil then
                finished = true
                current = nil
                return {done = true}
            end
            current = n
            if kind == KEYS then
                return {done = false, value = n.key}
            elseif kind == VALUES then
                return {done = false, value = n.value}
            end
            return {done = false, value = {n.key, n.value}}
        end
        return iterator
    end

    Map = __TS__Class()
    Map.name = "Map"

    function Map.prototype.____constructor(self, entries)
        self.size = 0
        self.index = {}
        self.pending = {removed = true}
        if entries == nil then
            return
        end
        for ____, entry in __TS__Iterator(entries) do
            self:set(entry[1], entry[2])
        end
    end

    function Map.prototype.clear(self)
        local node = self.head
        while node ~= nil do
            local nxt = node.next
            node.removed = true
            if nxt == nil then
                node.next = self.pending
                self.pending.used = true
            end
            node = nxt
        end
        self.head = nil
        self.tail = nil
        self.index = {}
        self.size = 0
    end

    function Map.prototype.delete(self, key)
        local s = slot(key)
        local node = self.index[s]
        if node == nil then
            return false
        end
        self.index[s] = nil
        unlink(self, node)
        self.size = self.size - 1
        return true
    end

    function Map.prototype.forEach(self, callback, thisArg)
        local n = self.head
        while n ~= nil do
            if not n.removed then
                callback(thisArg, n.value, n.key, self)
            end
            n = nextLive(n)
        end
    end

    function Map.prototype.get(self, key)
        local node = self.index[slot(key)]
        if node == nil then
            return nil
        end
        return node.value
    end

    function Map.prototype.has(self, key)
        return self.index[slot(key)] ~= nil
    end

    function Map.prototype.set(self, key, value)
        local s = slot(key)
        local node = self.index[s]
        if node ~= nil then
            node.value = value
            return self
        end
        if key == 0 then
            key = 0
        end
        node = {key = key, value = value}
        self.index[s] = node
        append(self, node)
        self.size = self.size + 1
        return self
    end

    function Map.prototype.entries(self)
        return iterate(self, ENTRIES)
    end

    function Map.prototype.keys(self)
        return iterate(self, KEYS)
    end

    function Map.prototype.values(self)
        return iterate(self, VALUES)
    end

    Map.prototype[Symbol.iterator] = function(self)
        return iterate(self, ENTRIES)
    end
    Map.prototype[Symbol.toStringTag] = "Map"
    Map[Symbol.species] = Map
end
