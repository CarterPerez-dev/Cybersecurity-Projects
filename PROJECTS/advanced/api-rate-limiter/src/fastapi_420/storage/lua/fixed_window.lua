--[[
ⒸAngelaMos | 2025
fixed_window.lua

Atomic fixed window counter rate limiting.
Simple but has boundary burst problem - use sliding_window for production.
Counts a request in every key, or in none if one of them is full.
KEYS: one counter per rule
ARGV: now, then limit and window_seconds for each key
Returns for each key: {allowed (0/1), remaining, reset_after}
reset_after is a string because Redis cuts Lua numbers to integers.
--]]

local now = tonumber(ARGV[1])

local all_allowed = true
local counters = {}
local replies = {}

for i, key in ipairs(KEYS) do
    local limit = tonumber(ARGV[2 * i])
    local window_seconds = tonumber(ARGV[2 * i + 1])

    local current_window = math.floor(now / window_seconds)
    local window_key = key .. ":" .. current_window

    local count = tonumber(redis.call('GET', window_key)) or 0
    local reset_after = tostring(window_seconds - (now % window_seconds))

    if count < limit then
        replies[i] = {1, limit - count - 1, reset_after}
    else
        replies[i] = {0, 0, reset_after}
        all_allowed = false
    end

    counters[i] = {key = window_key, expires_in = window_seconds}
end

if all_allowed then
    for _, counter in ipairs(counters) do
        if redis.call('INCR', counter.key) == 1 then
            redis.call('EXPIRE', counter.key, counter.expires_in)
        end
    end
end

return replies
