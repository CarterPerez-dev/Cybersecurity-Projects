--[[
ⒸAngelaMos | 2025
token_bucket.lua

Atomic token bucket rate limiting.
Takes tokens from every bucket, or from none if one has too few.
KEYS: one bucket per rule
ARGV: now, then capacity, refill_rate and tokens_to_consume for each key
Returns for each key: {allowed (0/1), remaining, reset_after}
reset_after is a string because Redis cuts Lua numbers to integers.
--]]

local now = tonumber(ARGV[1])

local all_allowed = true
local buckets = {}
local replies = {}

for i, key in ipairs(KEYS) do
    local capacity = tonumber(ARGV[3 * i - 1])
    local refill_rate = tonumber(ARGV[3 * i])
    local tokens_to_consume = tonumber(ARGV[3 * i + 1])

    local bucket_key = key .. ":bucket"
    local data = redis.call('HMGET', bucket_key, 'tokens', 'last_refill')

    local tokens = tonumber(data[1]) or capacity
    local last_refill = tonumber(data[2]) or now

    local elapsed = now - last_refill
    local tokens_to_add = elapsed * refill_rate
    tokens = math.min(capacity, tokens + tokens_to_add)

    if tokens >= tokens_to_consume then
        tokens = tokens - tokens_to_consume
        local time_to_full = (capacity - tokens) / refill_rate
        replies[i] = {1, math.floor(tokens), tostring(time_to_full)}
    else
        local wait_time = (tokens_to_consume - tokens) / refill_rate
        replies[i] = {0, 0, tostring(wait_time)}
        all_allowed = false
    end

    buckets[i] = {
        key = bucket_key,
        tokens = tokens,
        capacity = capacity,
        refill_rate = refill_rate,
        full_after = math.ceil(capacity / refill_rate),
    }
end

if all_allowed then
    for _, bucket in ipairs(buckets) do
        redis.call('HSET', bucket.key,
            'tokens', bucket.tokens,
            'last_refill', now,
            'capacity', bucket.capacity,
            'refill_rate', bucket.refill_rate)
        redis.call('EXPIRE', bucket.key, bucket.full_after)
    end
end

return replies
