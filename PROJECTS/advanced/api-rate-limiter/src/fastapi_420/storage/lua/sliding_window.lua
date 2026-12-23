--[[
ⒸAngelaMos | 2025
sliding_window.lua

Atomic sliding window counter rate limiting.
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
    local previous_window = current_window - 1
    local elapsed_ratio = (now % window_seconds) / window_seconds

    local current_key = key .. ":" .. current_window
    local previous_key = key .. ":" .. previous_window

    local current_count = tonumber(redis.call('GET', current_key)) or 0
    local previous_count = tonumber(redis.call('GET', previous_key)) or 0

    local weighted_count = math.floor(previous_count * (1 - elapsed_ratio) + current_count)
    local reset_after = tostring(window_seconds - (now % window_seconds))

    if weighted_count < limit then
        replies[i] = {1, limit - weighted_count - 1, reset_after}
    else
        replies[i] = {0, 0, reset_after}
        all_allowed = false
    end

    counters[i] = {key = current_key, expires_in = window_seconds * 2}
end

if all_allowed then
    for _, counter in ipairs(counters) do
        redis.call('INCR', counter.key)
        redis.call('EXPIRE', counter.key, counter.expires_in)
    end
end

return replies
