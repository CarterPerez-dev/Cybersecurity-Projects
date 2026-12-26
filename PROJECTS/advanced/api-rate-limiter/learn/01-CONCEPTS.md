# Core Security Concepts

This document explains the security concepts you'll encounter while building this project. These are not just definitions. We'll dig into why they matter and how they actually work.

## Rate Limiting Fundamentals

### What It Is

Rate limiting controls how many requests a client can make to an API within a time window. Instead of accepting unlimited traffic, you define rules like "100 requests per minute" or "5 login attempts per hour." When a client exceeds the limit, you reject their requests with HTTP 429 (Too Many Requests) or in this project's case, HTTP 420 (Enhance Your Calm).

The core mechanism is a counter. For each client, track how many requests they've made in the current time window. Increment on each request. If the count exceeds the limit, reject the request. Reset the counter when the window expires.

### Why It Matters

In September 2022, an attacker got into Uber's internal systems with the password of a contractor. The account had multi-factor authentication, so every login attempt sent an approval request to the contractor. The attacker tried again and again, and at some point [the contractor accepted one](https://www.uber.com/newsroom/security-update/). Nobody guessed anything. This is called push fatigue, and it works because nobody counts how often a login is allowed to ask.

Two things stop it: a second factor that cannot be approved by accident, like typing in a number that the login page shows, and a limit on the approval requests per account. With this library the limit is one line in the endpoint, before it sends the request:
```python
await limiter.check(request, "3/hour", key_func=lambda _: f"push:{account.id}")
```

Without the `key_func`, the limit would belong to the address of the attacker, who can use another one for the next attempt. And a limit on wrong codes would never have triggered, because there was no wrong code. What you count matters as much as whether you count.

Rate limiting prevents:
- **Resource exhaustion** - One client consuming all your server capacity
- **Cost runaway** - If you pay per API call to third parties, unlimited requests = unlimited bills
- **Guessing** - Passwords, codes and coupon numbers are only safe while nobody can try all of them

Without rate limiting, a single `while True: requests.get()` loop can take down your entire API.

### How It Works

The simplest implementation uses a counter and timestamp:
```python
# Naive approach (don't use this)
counters = {}

def check_rate_limit(client_id, limit, window_seconds):
    now = time.time()

    if client_id not in counters:
        counters[client_id] = {"count": 0, "window_start": now}

    client_data = counters[client_id]

    # Reset if window expired
    if now - client_data["window_start"] > window_seconds:
        client_data["count"] = 0
        client_data["window_start"] = now

    # Check limit
    if client_data["count"] >= limit:
        return False  # Rate limited

    client_data["count"] += 1
    return True  # Allowed
```

This only works as long as one thread of one process handles all requests. With several threads there are race conditions: two requests can both read `count=99`, both increment to 100, and both get allowed when the limit is 100. With several processes, each of them has counters of its own. A counter in Redis solves the second problem and brings back the first one, because reading and writing are two steps, and Redis serves other clients in between. You need atomic operations, which is why this project uses Redis Lua scripts (`src/fastapi_420/storage/lua/sliding_window.lua`).

### Common Attacks

1. **Distributed rate limit bypass** - Attacker uses 1000 IP addresses to make 99 requests each (under your 100/minute limit). Total: 99,000 requests/minute. Defense: Add a limit for the whole endpoint in addition to per-user limits. See `LayeredDefense.evaluate()` in `src/fastapi_420/defense/layers.py`.

2. **Boundary exploitation** - With fixed windows, if the window resets at :00, an attacker makes 100 requests at :59 and 100 at :01. That's 200 requests in 2 seconds, bypassing your "100/minute" limit. Defense: Use sliding windows instead. See concept below.

3. **Header spoofing** - Attacker sends a new `User-Agent`, API key or cookie with every request to appear as a different client. Defense: Never let something the client can change own a limit. Charge the address it connects from, or a token whose signature you checked. See `budget_owners()` in `src/fastapi_420/budgets.py`.

4. **URL variation** - Attacker requests `/items/1`, `/items/2`, `/items/3` to scrape a catalogue, and a limiter that counts per URL sees each of them once. Defense: Count per route, so all of them are `/items/{item_id}`. See `route_template()` in `src/fastapi_420/endpoints.py`. One route can also have two URLs. An app with the root path `/api/v1` serves its login at `/login` and at `/api/v1/login`, and a limit for `/login` that is compared with the URL only stops one of them. See `request_paths()` in the same file. And one file has any number of URLs: `/static/big.zip`, `/static//big.zip` and `/static/x/../big.zip` are the same download. Defense: Name a file the way the server does when it opens it. See `_name_file()`, also in that file. The method is one more way to ask for the same thing. A route for `GET` also answers `HEAD` and does the same work for it, so a limiter that keeps them apart lets a client use every limit twice. Defense: Count both as one. See `counted_method()`.

### Defense Strategies

This project implements layered defense:

- **Layer 1: Per-user per-endpoint** - Strict limits for individual clients. Stops single-user abuse.
- **Layer 2: Per-endpoint global** - Prevents one endpoint from being overwhelmed by distributed attacks.
- **Layer 3: Global circuit breaker** - Protects the entire API when far more requests arrive than it can serve.

Layer 1 is what `@limiter.limit()`, the dependencies and the middleware do. Layers 2 and 3 are off until you set `RATELIMIT_DEFENSE_ENABLED=true`, because the right numbers depend on how much your API can take. Then `LayeredDefense.evaluate()` in `src/fastapi_420/defense/layers.py` checks all three, and a request has to pass every one of them.

## Algorithm Comparison

### Sliding Window Counter

**What it is:**
Approximates a true sliding window using two fixed windows. Interpolates between the current and previous window based on elapsed time within the current window. Needs O(1) memory per client.

The formula (from `src/fastapi_420/storage/lua/sliding_window.lua`):
```lua
weighted_count = previous_count * (1 - elapsed_ratio) + current_count
```

If you're 30 seconds into a 60-second window, `elapsed_ratio = 0.5`. Previous window gets 50% weight, current gets 100%.

**Why it matters:**
Recommended default for production because it leaves next to nothing of the boundary burst and uses minimal memory. With a limit of 60/minute, 61 requests get through within 0.2 seconds around a boundary, not 120. True sliding windows require storing every request timestamp, consuming O(n) memory where n is the limit. This uses O(1) memory (just two counters) regardless of limit size.

**Tradeoff:**
It is an estimate that assumes evenly spread requests. A client that times its requests can get up to twice the limit through in one window length, half of it as a burst and the rest one by one. [ALGORITHMS.md](./ALGORITHMS.md#how-accurate-the-sliding-window-is) shows how, and what Cloudflare measured with real traffic.

**Implementation:**
See `SlidingWindowAlgorithm.check()` in `src/fastapi_420/algorithms/sliding_window.py`. The algorithm delegates to storage backends that handle the weighted calculation atomically.

### Token Bucket

**What it is:**
Imagine a bucket that holds tokens. Each request consumes one token. Tokens refill at a constant rate. If the bucket is empty, requests are rejected. The bucket has a maximum capacity, allowing bursts up to that size.

Implementation in `src/fastapi_420/storage/lua/token_bucket.lua`:
```lua
local elapsed = now - last_refill
local tokens_to_add = elapsed * refill_rate
tokens = math.min(capacity, tokens + tokens_to_add)
```

**When to use it:**
APIs that handle file uploads, image processing, or other bursty workloads. A client might be idle for minutes then suddenly upload 10 files. Token bucket allows the burst (if capacity=10) while enforcing average rate over time.

**Tradeoff:**
More complex to reason about than fixed/sliding windows. Clients must understand both the burst capacity and refill rate. Documentation becomes harder: "You can make 100 requests immediately, then 1.67 requests per second thereafter" vs simple "100 per minute."

### Fixed Window

**What it is:**
Divide time into fixed windows (00:00-00:59, 01:00-01:59). Count requests in the current window. Reset counter when window expires.

Implementation in `src/fastapi_420/storage/lua/fixed_window.lua`:
```lua
local current_window = math.floor(now / window_seconds)
local window_key = key .. ":" .. current_window
local count = tonumber(redis.call('GET', window_key)) or 0
```

**Boundary burst problem:**
At 12:00:59, client makes 100 requests (limit reached).
At 12:01:00, window resets. Client makes 100 more requests.
Result: 200 requests in 2 seconds, violating the intended "100/minute" limit by 100%.

This is exploitable. An attacker who knows your window boundaries can send double the limit at once.

You can reproduce it on either storage backend. `test_fixed_window_starts_empty` in `tests/test_redis_storage.py` sends 20 requests one second before the boundary and 20 more half a second after it, with a limit of 10, and gets 20 through.

**When to use it:**
Only if you need absolute simplicity and can tolerate boundary bursts. For example, internal admin tools where precision doesn't matter.

## Client Identity

### What It Is

Deciding whose limit a request counts against. Sounds simple: just use the IP address. But it's not that simple.

**Problem 1: NAT and proxies**
An office building might have 500 employees sharing one public IP via NAT. If you rate limit by IP, all 500 people share the same limit. One person's API abuse blocks everyone.

**Problem 2: IPv6 /64 blocks**
Users control entire /64 IPv6 prefixes (18 quintillion addresses). An attacker can rotate through millions of IPs without limitation. `IPExtractor._normalize_ip()` in `src/fastapi_420/fingerprinting/ip.py` cuts IPv6 addresses to their /64 prefix, treating all IPs in a block as one identity.

**Problem 3: Mobile networks**
Mobile carriers use carrier-grade NAT (CGNAT), which puts many customers behind one public address. Cloudflare [found in 2025](https://blog.cloudflare.com/detecting-cgn-to-reduce-collateral-damage/) that such addresses are rate limited three times as often as others, although the requests from them are no more likely to come from bots.

### Why It Matters

Whoever can hide behind many identities gets many limits. Limited sneaker releases are a good example, because there is money in it: Nike says that bots can make up [10% to 50% of all entries](https://www.nike.com/launch/t/inside-snkrs-bot-protection) for a launch in its SNKRS app. Anyone can rent a residential proxy network, where every request comes from the internet connection of a different household. To a limit per address that looks like many customers who ask once.

The tempting answer to all of this is a fingerprint: combine the address with the User-Agent, the API key, the cookies and whatever else the request contains, and give every combination its own limit. That does separate the people in an office. It also gives an attacker as many identities as they like, because everything except the address is text in the request. This is what 50 login attempts from one address look like at 5/minute:

| The attacker changes, on every request | Combination owns the limit | Address owns the limit |
|----------------------------------------|----------------------------|------------------------|
| nothing | 5 get through | 5 get through |
| `User-Agent` | 50 | 5 |
| `X-API-Key` | 50 | 5 |
| session cookie | 50 | 5 |
| `sub` in a JWT without a valid signature | 50 | 5 |

So sort what you know about a request by what it proves:

- **Proven:** the address the connection comes from, and the user named in a token whose signature you checked.
- **Claimed:** User-Agent, Accept headers, API keys and cookies nobody has looked up yet, and `X-Forwarded-For` unless your own proxy wrote it.

Only something proven may own a limit. A claim can divide the limit of an address between the clients behind it, but it can never add to it.

### How It Works

`budget_owners()` in `src/fastapi_420/budgets.py` decides who pays for a request:
```python
if fingerprint.auth_verified:
    return [BudgetOwner(f"auth:{fingerprint.auth_identifier}")]

level = settings.fingerprint.LEVEL
if settings.fingerprint.overrides:
    level = FingerprintLevel.CUSTOM

client = BudgetOwner(fingerprint.to_composite_key(level))
if not fingerprint.ip_normalized:
    return [client]

multiplier = settings.fingerprint.IP_LIMIT_MULTIPLIER
address = BudgetOwner(fingerprint.ip_normalized, multiplier)
return [address] if multiplier == 1 else [client, address]
```

A user with a verified token has a limit of their own on every network. Everyone else pays from the limit of their address.

That still leaves problem 1. `IP_LIMIT_MULTIPLIER` is the compromise: with a value of 4 and a rule of 5/minute, the address can send 20 requests, and each client behind it 5. Four people in the office can work at the same time, and an attacker who rotates headers stops at 20 instead of never. A higher number is kinder to large networks and more generous to attackers, so the default is 1.

The fingerprint level decides what counts as one client behind an address:

**Relaxed**: IP + Auth only
Best for: Internal APIs where users authenticate and IPs are stable.

**Normal** (default): IP + User-Agent + Auth
Best for: Most public APIs. Balances accuracy with false positive rate.

**Strict**: All attributes including headers and their order, TLS fingerprint, geo
Best for: High-security APIs where you can tolerate some legitimate users being fingerprinted differently across sessions.

Every level is a preset. The `USE_*` settings take single attributes out of it or add them, and these are the `overrides` in the code above.

Example fingerprint from `FingerprintData.to_composite_key()` in `src/fastapi_420/types.py`:
```
Normal level: "192.168.1.1:Mozilla/5.0...:user_abc123"
Strict level: "192.168.1.1:Mozilla/5.0...:en-US:gzip:8a3bc9:user_abc123:ja3_hash:AS15169"
```

### Common Pitfalls

**Mistake 1: Trusting X-Forwarded-For blindly**
```python
# Bad
client_ip = request.headers.get("X-Forwarded-For").split(",")[0]

# Good - from IPExtractor._parse_x_forwarded_for() in src/fastapi_420/fingerprinting/ip.py
client = None
for entry in reversed(chain.split(",")):
    address = _parse_forwarded_entry(entry)
    if address is None:
        return None

    client = str(address)
    if not self._is_trusted_proxy(address):
        break

return client
```

Every proxy appends the address that contacted it. If a client sends `X-Forwarded-For: 1.2.3.4` through your proxy, your app receives `1.2.3.4, 203.0.113.7`. The first entry is what the client claims, the last is what your proxy saw. That is why the list is read from the right, and why it ends at the first address that is not one of your own proxies.

Four details decide whether this holds:
- The header only counts if the request came from a trusted proxy. Whoever can reach the port of your app directly can write the whole list. `TRUSTED_PROXIES` names your proxies. If you leave it empty, `IPExtractor` cannot tell who is one, and then the header counts from anyone. That is only safe if there is no way around your proxy.
- The proxy has to append something. nginx passes a header on as the client wrote it until you configure it to set that header. `X-Real-IP` is the usual trap: it holds the address of the client on one server and whatever the client likes on the next. So this library reads one header only, and one switch, `TRUST_X_FORWARDED_FOR`, decides about it.
- Proxies are networks more often than single machines, so compare with `address in network`, not `==`.
- Some gateways append `203.0.113.7:50001`. With the port left in, every new connection is a new client.

**Mistake 2: Hashing the entire User-Agent**
User-Agent changes with browser updates. `Mozilla/5.0 (Version 120.0)` becomes `Mozilla/5.0 (Version 121.0)` next month. If you hash the full string, legitimate users appear as new clients after every browser update, bypassing limits.

Better: Extract just the browser and platform, ignore version: `Mozilla/5.0 (Windows)` instead of full string.

## Circuit Breakers

### What It Is

A circuit breaker monitors system load and automatically switches between states:

- **Closed** (normal): All requests allowed, circuit counts them
- **Open** (emergency): Reject most requests immediately, without looking at their limits

Implementation in `CircuitBreaker.check()` in `src/fastapi_420/defense/circuit_breaker.py`:
```python
async def check(self, storage: StorageBackend) -> bool:
    if self.open_for > 0:
        return False

    window = await storage.get_window_state(
        key=self.counter_key,
        window_seconds=self.window_seconds,
    )
    if self.open_for > 0:
        return False

    self._state.total_requests_in_window = window.current_count
    if window.current_count >= self.threshold:
        self._trip((window.current_window + 1) * self.window_seconds)
        return False

    if self._state.is_open:
        self._state.is_open = False
        logger.info("Circuit breaker closed")
    return True
```

Circuit breakers that protect calls to another service usually have a third state, half-open: let a few requests through and see whether they fail. That tells you something when the breaker trips on errors. This one trips on the number of requests, and a few trial requests say nothing about that. So it waits until the number can have changed. A count never goes down within its window, and `_trip()` gets the end of the full window for that reason: the circuit stays open for the recovery time, and at least until then. After that, the count of the new window decides.

### Why It Matters

During a DDoS attack, your rate limiter itself becomes a bottleneck. Checking limits requires database queries (Redis lookups). If you're getting 1 million requests/second, that's 1 million Redis queries/second. Redis will fall over.

The circuit breaker says: "We're under attack. Stop checking individual limits. Just reject everything except authenticated users." While the circuit is open, a rejected request costs no Redis query at all, because each process remembers that it is open.

Overload also feeds itself. On December 7, 2021, clients inside the AWS network answered delays with even more connection attempts and retries, and a bug kept them from backing off. [The congestion lasted for hours](https://aws.amazon.com/message/12721/). A server cannot make its clients wait. But it can reject requests while that is still cheap, and tell the well-behaved ones with `Retry-After` when to come back.

### Defense Modes

The circuit breaker is part of the flood protection, which `RATELIMIT_DEFENSE_ENABLED=true` switches on. `RATELIMIT_DEFENSE_MODE` decides who gets through while the circuit is open:

**Adaptive**: Allow authenticated users, block anonymous
Use when: Most attacks come from unauthenticated bots

**Lockdown**: Block everyone
Use when: What is behind your API needs the break more than your signed-in users need the API, for example because anyone can create an account

**Disabled**: No circuit breaker, only the limits per client and per endpoint
Use when: You have dedicated DDoS protection in front (Cloudflare, Akamai)

Authenticated means that the request carries a JWT whose signature was checked with `RATELIMIT_FP_JWT_SECRET`. If an API key that nobody looked up were enough, a botnet would add a made-up one to every request. Without a secret, nobody counts as authenticated, and adaptive mode blocks everyone too.

## HTTP 420 "Enhance Your Calm"

This project uses HTTP 420 instead of the standard 429 (Too Many Requests). Why?

It is a tribute. From January 2010 on, Twitter's Search API [answered with 420](https://groups.google.com/g/twitter-development-talk/c/PzsP043rmw8) and "Enhance Your Calm" when a client sent too many requests. There was no standard code for that yet. RFC 6585 added 429 in April 2012, and version 1.1 of Twitter's API switched to it.

420 is not an official status code. In the [IANA registry](https://www.iana.org/assignments/http-status-codes/http-status-codes.xhtml) 419 and 420 are unassigned, and 429 is the registered code for rate limiting.

Benefits:
- The message "Enhance Your Calm" is more friendly than "Too Many Requests"
- Easy to tell apart in logs: a 420 comes from this limiter, a 429 from something else

The price is that clients do not know it. RFC 9110 tells them to treat an unknown 4xx code like 400, and an HTTP library that waits and retries after a 429 does not do that for a 420. For a public API that others write clients for, 429 is the better choice.

The implementation in `EnhanceYourCalm` in `src/fastapi_420/exceptions.py` includes proper headers. The status line has no reason phrase, because uvicorn only knows the phrases of registered codes. The message is in the response body:
```
HTTP/1.1 420
RateLimit-Limit: 100
RateLimit-Remaining: 0
RateLimit-Reset: 45
Retry-After: 45
```

`Retry-After` is standard HTTP. The three `RateLimit-*` headers come from [version 06 of an IETF draft](https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-ratelimit-headers-06). Newer versions of the draft put the same numbers into two headers, `RateLimit` and `RateLimit-Policy`.

## Industry Standards and Frameworks

### OWASP Top 10

This project addresses:
- **A01:2021 - Broken Access Control** - One of its countermeasures is to rate limit API access, so that automated tools do less harm. A scraper that found an unprotected record gets a few of them instead of all.
- **A04:2021 - Insecure Design** - Limiting what one user can consume belongs in the design. Adding it later is harder and often incomplete.
- **A05:2021 - Security Misconfiguration** - The settings classes in `src/fastapi_420/config.py` refuse to start with a limit that cannot be parsed, a proxy that is not an address, a secret that cannot check the tokens it is meant for, or an argument that is not a setting. For an environment variable that is not a setting, they log a warning.
- **A07:2021 - Identification and Authentication Failures** - This is where brute force and credential stuffing belong. Without limits on `/login`, attackers can try millions of password combinations.

### MITRE ATT&CK

Relevant techniques this project makes harder:
- **T1110.001** - Password Guessing: With a limit of 10/hour on the login, one address gets 240 guesses a day instead of millions
- **T1110.003** - Password Spraying: The limit belongs to the address, so trying one password on many accounts uses it up as well. A limit per account would not notice
- **T1621** - Multi-Factor Authentication Request Generation: The other way round. Here you need a limit per account, which a `key_func` can give you
- **T1499** - Endpoint Denial of Service: Endpoint limits and the circuit breaker reject the excess before your code runs. T1498, Network Denial of Service, fills the network in front of the application, and nothing in this project helps against that
- **T1496** - Resource Hijacking: Prevents abuse of compute-heavy endpoints (ML inference, rendering)

### CWE

Common weakness enumerations covered:
- **CWE-770** - Allocation of Resources Without Limits: The entire purpose of this project
- **CWE-307** - Improper Restriction of Excessive Authentication Attempts: Solved by rate limiting auth endpoints
- **CWE-799** - Improper Control of Interaction Frequency: Broad category, rate limiting is the mitigation

## Real World Examples

### Case Study 1: GitHub's Approach

GitHub's API has [different limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) depending on who asks. A signed-in user gets 5,000 requests per hour, the token of a GitHub Actions job 1,000 per hour and repository, and a request without a login shares 60 per hour with everyone behind the same IP address.

Key lesson: One limit does not fit all. GitHub goes by who asks, the scoped limiters in `examples/app.py` by what an endpoint is for:
```python
auth_limiter = ScopedRateLimiter(
    prefix="/auth",
    endpoint_rules={
        "POST:/auth/login": ["3/minute", "10/hour"],      # Strict
        "POST:/auth/register": ["2/minute", "5/hour"],    # Very strict
    }
)

user_limiter = ScopedRateLimiter(
    prefix="/api",
    default_rules=["60/minute", "500/hour"],              # Relaxed for everyday requests
)
```

The login and the registration have a limit each. The routes below `/api` share theirs. That matters more the more routes there are: with 20 routes and a limit of 60/minute for each, a client that takes turns gets 1,200 requests per minute.

### Case Study 2: The 2016 Dyn DDoS Attack

On October 21, 2016, sites like Twitter, Netflix and Reddit could not be reached for hours, although nobody attacked them. The target was Dyn, the company that answered the DNS queries for their names. The traffic came from Mirai, a botnet of cameras, routers and other devices.

At first it looked like tens of millions of sources. [Dyn later corrected that](https://www.f5.com/company/blog/making-sense-of-the-last-month-of-ddos-attacks) to at most 100,000. The rest were ordinary DNS servers, which repeated their unanswered queries until Dyn saw 10 to 20 times its normal traffic. As with AWS above, the retries of innocent clients made it worse.

What this means for a rate limiter:
1. It would not have helped Dyn. The attack flooded the DNS port, and no web application was involved. A flood like this has to be absorbed by the network in front of the application.
2. The same botnet can also send HTTP requests to your login. 100,000 addresses with five attempts each are half a million attempts, and none of them exceeds a limit of 5/minute.

The second case is what the upper layers of `LayeredDefense` in `src/fastapi_420/defense/layers.py` are for. Layer 1 (per-user) does not notice anything. Layer 2 (per-endpoint global) counts all clients together and stops at `ENDPOINT_LIMIT_MULTIPLIER` times the limit of one user (default 10x), so 50 attempts per minute get through instead of half a million. Layer 3 (circuit breaker) does the same for the whole API. The price is that real users have to wait as well, which is why both are something you switch on deliberately.

## Testing Your Understanding

Before moving to architecture, make sure you can answer:

1. You have a 100/minute fixed window limit. At 12:00:30, a client has made 50 requests. At what time does their counter reset? Can they make 100 more requests at 12:00:59?

2. Your API serves both mobile and desktop users. Mobile users share IPs due to carrier NAT. How do you implement rate limiting that doesn't unfairly penalize mobile users? What could an attacker do with each of the attributes you use?

3. An attacker controls a /64 IPv6 block (18 quintillion addresses). You're rate limiting by IP. How many requests can they make before hitting your 100/minute limit? How do you fix this?

If these questions feel unclear, re-read the relevant sections. The implementation will make more sense once these fundamentals click.

## Further Reading

**Essential:**
- [IETF Rate Limit Headers Draft](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/) - Where the RateLimit-* headers come from, and where they are going
- [Redis Lua Scripting](https://redis.io/docs/latest/develop/programmability/eval-intro/) - How atomic operations work

**Deep dives:**
- [Counting things, a lot of different things](https://blog.cloudflare.com/counting-things-a-lot-of-different-things/) - Why Cloudflare chose the sliding window counter, with measurements
- [Generic Cell Rate Algorithm](https://en.wikipedia.org/wiki/Generic_cell_rate_algorithm) - A leaky bucket from telecom networks that stores nothing but a timestamp
- [Stripe's Rate Limiting](https://stripe.com/blog/rate-limiters) - How a major API company thinks about rate limiting

**Historical context:**
- [Search API: new HTTP response code 420](https://groups.google.com/g/twitter-development-talk/c/PzsP043rmw8) - The announcement by a Twitter engineer from December 2009
