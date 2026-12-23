# How the Rate Limiting Algorithms Actually Work

This package ships three algorithms. Most people just pick one without understanding what they actually do differently. Here is what is happening under the hood.

## The Short Version

| Algorithm | Good at | Bad at |
|-----------|---------|--------|
| Sliding Window | Memory efficiency, only a few requests too many at a boundary | An exact limit for every 60 seconds (see below) |
| Token Bucket | Letting clients go on soon after a burst | Can feel unpredictable |
| Fixed Window | Simplicity, speed | Boundary bursts (see below) |

Sliding window is the default because it needs only two numbers per client, and because the edge of a window gives nobody a second full budget. In exchange it is an estimate. [How accurate it is](#how-accurate-the-sliding-window-is) depends on how the requests arrive.

## Fixed Window (and why it has a problem)

Fixed window is the simplest approach. Divide time into chunks (say, 1 minute windows), count requests in each chunk, block when the count hits the limit.

```
Window 1 (0:00-0:59)    Window 2 (1:00-1:59)
[--------------------]  [--------------------]
      87 requests              12 requests
```

The problem nobody thinks about: what happens at the boundary?

Say you have a 100 requests/minute limit. A client sends 100 requests at 0:59 (allowed, counter is 100). Then at 1:00, the window resets and they send another 100 requests (allowed, new window). That is 200 requests in 2 seconds. The limit is supposed to be 100/minute but they got 200.

This is called the boundary burst problem. It is not theoretical. Attackers know about it.

```
0:00           0:59  1:00           1:59
[---------------||--][--||---------------]
                100     100
                   ^
                   200 requests in 2 seconds
```

Fixed window is still useful when you need maximum speed and can tolerate this edge case. But for most APIs, you want something better.

## Sliding Window Counter (the default)

This fixes the boundary problem by looking at two windows and doing weighted interpolation.

The idea: instead of hard window boundaries, calculate a weighted average based on how far into the current window you are.

```python
elapsed_ratio = (current_time % window_size) / window_size
weighted_count = (previous_window_count * (1 - elapsed_ratio)) + current_window_count
```

Say you are 40% into the current minute. You take 60% of the previous window count plus 100% of the current window count. This creates a "sliding" effect where the window smoothly moves forward rather than jumping.

```
Previous window    Current window
[-------50-------] [---20---.........]
                        ^
                        40% elapsed

weighted = (50 * 0.6) + 20 = 30 + 20 = 50
```

Memory cost is just two integers per client (previous count, current count). A perfect sliding window log would store the time of every request instead.

The price is an assumption: the formula treats the requests of the previous window as if they had been spread evenly over it. Here, 50 requests in the previous minute count as 30, no matter when in that minute they were sent.

## Token Bucket (for bursty traffic)

Token bucket thinks about rate limiting differently. Instead of counting requests, you have a bucket that fills with tokens over time. Each request takes a token. No tokens, no request.

```
Bucket capacity: 10 tokens
Refill rate: 1 token/second

[OOOOOOOOOO]  <- full bucket (10 tokens)

5 requests come in at once:
[OOOOO-----]  <- 5 tokens left

Wait 3 seconds:
[OOOOOOOO--]  <- refilled to 8 tokens
```

The key difference from sliding window: what happens after a burst.

With sliding window at 60 requests/minute, a client that sends all 60 at once has to wait for the next window, which can take a whole minute. After that it gets new requests one by one, while the burst slides out of the window.

With token bucket at 60 tokens/minute capacity and 1 token/second refill, the same client can send its next request after one second. The average rate is the same, but a burst does not lock anyone out for long.

The math:
```python
tokens = min(capacity, tokens + (elapsed_time * refill_rate))
if tokens >= 1:
    tokens -= 1
    return allowed
return denied
```

When to use it: APIs where legitimate clients have bursty patterns. Mobile apps that sync on open. Batch processing endpoints. Anything where a client should be able to go on right after a burst instead of waiting for the next window.

## How We Store This Stuff

All three algorithms need to track state per client. The storage layer handles this.

For sliding and fixed window, we store one counter per window. The last part of the key is the number of the window, which is the Unix time divided by the window size:
```
key: "ratelimit:v1:user:decorator:GET:/api/data:203.0.113.7:60:100:29966386"
value: 47
```

For token bucket:
```
key: "ratelimit:v1:user:decorator:GET:/api/data:203.0.113.7:60:100:bucket"
value: {tokens: 97.003, last_refill: 1797988759.625, capacity: 100, refill_rate: 1.6667}
```

In both, `203.0.113.7` is who the limit applies to and `60:100` is the rule, 100 requests in 60 seconds.

A counter is deleted when it no longer matters: a window at the latest two window lengths after its last request, a bucket after the time it takes to fill up. A full bucket and no bucket are the same thing, so nothing is lost.

Memory storage uses Python dicts with LRU eviction when you hit max keys. Redis storage uses Lua scripts to make the read-modify-write atomic (more on why in the architecture doc).

## Picking an Algorithm

Most of the time: sliding window. It is memory efficient, and at the edge of a window a client gets only a few requests more than the limit.

Use token bucket when:
- Your clients send in bursts and should not have to wait long after one
- "Average rate" matters more than "requests in this minute"
- You are rate limiting something like file uploads or batch operations
- The limit is so small that a single request more matters, such as 1/minute

Use fixed window when:
- You need maximum performance and minimal complexity
- The boundary burst is acceptable for your use case
- You are doing something like daily API quotas where minute-level precision does not matter

## How Accurate the Sliding Window Is

The formula is exact when the requests of the previous window were spread evenly over it. When they were not, it is wrong, and someone who knows that can use it.

Take a limit of 60/minute. A client sends 60 requests in the last tenth of a second of one minute. In the next minute those 60 lose weight as time goes on, although all of them are less than a minute old, so one new request per second gets through. After 59.6 seconds, 120 requests have passed. That is twice the limit in less than a minute.

`test_well_timed_requests_reach_twice_the_limit` in `tests/test_algorithms.py` sends exactly these requests. The same attempt with all three algorithms, at 60 requests per minute:

| Algorithm | Most requests in any 60 seconds | Most requests in the 0.2 seconds around a window edge | Next request after a burst of 60 at second 0 |
|-----------|------|------|------|
| Fixed Window | 120 | 120 | second 60 |
| Sliding Window | 120 | 61 | second 60 |
| Token Bucket | 119 | 60 | second 1 |

So none of the three promises "never more than 60 in any 60 seconds". What the sliding window and the token bucket do promise is that the second 60 arrive one per second instead of all at once, and that is the difference between a busy server and one that falls over. If you need the strict promise, store the time of every request, or set the limit to half of what you can handle.

The sliding window also has a small burst at the edge itself. Right after it, the old window already weighs a little less, and the estimate is rounded down. A client that has just used up its limit gets this many requests more:

| Limit | Just after the edge | Requests more | Passed in total |
|-------|---------------------|---------------|-----------------|
| 1000/minute | 1 second | 17 | 1,017 |
| 60/minute | 0.2 seconds | 1 | 61 |
| 1/minute | 0.2 seconds | 1 | 2 |

For a large limit that is next to nothing, but a limit of 1 is doubled. One old request always weighs less than 1 and is rounded down to 0, so with that limit the sliding window does the same as a fixed one. If a single request matters, as with an email that costs money, use the token bucket. It has the next token a whole minute after the last one was taken. `test_edge_of_a_window_lets_little_more_than_the_limit_through` measures the numbers in this table.

How much does this matter with real traffic? Cloudflare [compared the same formula with exact counting](https://blog.cloudflare.com/counting-things-a-lot-of-different-things/) for 400 million requests from 270,000 sources:

- 0.003% of the requests were wrongly allowed or rejected
- The calculated rate was 6% away from the real one on average
- Three sources got through although they were over their limit, none of them by more than 15%

These are averages over ordinary clients on Cloudflare's network. They are not an upper bound, and they say nothing about a client that times its requests on purpose.
