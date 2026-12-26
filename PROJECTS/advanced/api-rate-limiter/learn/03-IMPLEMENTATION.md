# Implementation Guide

This document walks through the actual code. We'll build key features step by step and explain the decisions along the way.

## File Structure Walkthrough
```
src/fastapi_420/
├── __init__.py                    # Package exports
├── limiter.py                     # RateLimiter class (main entry point)
├── budgets.py                     # Whose limit a request uses
├── endpoints.py                   # Which route a request counts against
├── middleware.py                  # ASGI middleware integration
├── dependencies.py                # FastAPI dependency injection helpers
├── exceptions.py                  # Custom exceptions (EnhanceYourCalm)
├── config.py                      # Pydantic settings with validation
├── types.py                       # Data structures and protocols
├── algorithms/
│   ├── __init__.py               # Algorithm factory
│   ├── base.py                   # BaseAlgorithm protocol
│   ├── sliding_window.py         # Recommended algorithm
│   ├── token_bucket.py           # Burst-tolerant algorithm
│   └── fixed_window.py           # Simple algorithm
├── storage/
│   ├── __init__.py               # Storage factory
│   ├── base.py                   # What every backend can do
│   ├── memory.py                 # In-memory backend
│   ├── redis_backend.py          # Redis backend
│   └── lua/
│       ├── sliding_window.lua    # Atomic sliding window
│       ├── token_bucket.lua      # Atomic token bucket
│       └── fixed_window.lua      # Atomic fixed window
├── fingerprinting/
│   ├── __init__.py
│   ├── ip.py                     # IP extraction + IPv6 normalization
│   ├── headers.py                # Header fingerprinting
│   ├── auth.py                   # JWT/API key extraction
│   └── composite.py              # Combines all methods
└── defense/
    ├── __init__.py
    ├── circuit_breaker.py        # Global DDoS protection
    └── layers.py                 # Three-layer defense
```

## Building the Core: Sliding Window Algorithm

### Step 1: The Algorithm Interface

What we're building: A protocol that all rate limiting algorithms implement.

Create `src/fastapi_420/algorithms/base.py`:
```python
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fastapi_420.types import RateLimitResult, RateLimitRule, StorageBackend

class BaseAlgorithm(ABC):
    """
    Abstract base class for rate limiting algorithms
    """
    @property
    @abstractmethod
    def name(self) -> str:
        """Algorithm name for logging and debugging"""
        ...

    @abstractmethod
    async def check(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """Check if request is allowed under rate limit"""
        ...
```

**Why this code works:**
- `TYPE_CHECKING`: These names only appear in annotations, so a type checker imports them and the running program does not. That also prevents circular imports.
- `StorageBackend`: A protocol, not a base class. It lists the methods a storage needs, and every class that has them will do. An algorithm written against it works with Redis, with memory, and with a backend of your own.
- `name`: Abstract property forces subclasses to define a name. Used in logs to identify which algorithm is running.
- `check()`: The method signature is the contract. Every algorithm must accept storage, key, rule, and optional timestamp. Return type is always RateLimitResult.

The class has one method that is not abstract, `check_all()`. It takes several keys with a rule each and hands them to the storage in one call. Step 3 shows why that matters.

**Common mistakes here:**
```python
# Wrong approach
class BaseAlgorithm:
    def check(self, key, limit):  # No type hints
        count = storage.get(key)   # Where does storage come from?
        return count < limit       # Returns bool, not RateLimitResult

# Why this fails:
# 1. No dependency injection for storage
# 2. Missing type hints make it hard to use correctly
# 3. Returns primitive type instead of rich result object
```

### Step 2: Implementing Sliding Window

Now we need to actually implement the algorithm.

In `src/fastapi_420/algorithms/sliding_window.py`:
```python
class SlidingWindowAlgorithm(BaseAlgorithm):
    """
    Sliding window counter algorithm

    The recommended default for production rate limiting.
    Uses weighted interpolation between two fixed windows to
    approximate a true sliding window with O(1) memory per client.
    """
    @property
    def name(self) -> str:
        return Algorithm.SLIDING_WINDOW.value

    async def check(
        self,
        storage: StorageBackend,
        key: str,
        rule: RateLimitRule,
        timestamp: float | None = None,
    ) -> RateLimitResult:
        """
        Check and increment counter using sliding window algorithm
        """
        return await storage.increment(
            key=key,
            window_seconds=rule.window_seconds,
            limit=rule.requests,
            timestamp=timestamp,
        )
```

**What's happening:**
1. The docstring explains this is the recommended algorithm and why (an approximation that needs little memory).
2. The `name` property returns the enum value "sliding_window" for logging.
3. The `check()` method delegates to storage. The algorithm logic lives in storage backends (Redis Lua script or Python for memory).

**Why we do it this way:**
Separation of concerns. The algorithm defines what to do (sliding window counter). The storage defines how to do it (Lua script for Redis, Python locks for memory). This allows different storage backends to optimize implementation while the algorithm interface stays consistent.

**Alternative approaches:**
- **Approach A: Algorithm contains logic**: Would require duplicating increment logic for each storage backend. Error prone.
- **Approach B: Generic increment method**: Simpler but can't optimize for storage-specific features (Redis Lua atomicity).

### Step 3: The Storage Backend - Redis Lua Script

The actual sliding window math happens in Lua for atomicity.

In `src/fastapi_420/storage/lua/sliding_window.lua`:
```lua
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
        replies[i] = {1, limit - weighted_count - 1, reset_after}  -- Allowed
    else
        replies[i] = {0, 0, reset_after}  -- Denied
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
```

**Key parts explained:**

**One key per rule:**
A route with `"7/minute", "20/hour"` has two counters, so the script gets two keys, and two numbers for each of them in `ARGV`. The loop only looks. Counting happens in the second loop, after every counter has said yes. If one of them is full, nothing is written, and a rejected request does not use up the other limit. See [Several Limits, One Decision](./02-ARCHITECTURE.md#several-limits-one-decision) for what happens without this.

**Calculate which windows we're in:**
```lua
local current_window = math.floor(now / window_seconds)
local elapsed_ratio = (now % window_seconds) / window_seconds
```
If now=1234 and window_seconds=60, current_window=20 (we're in the 20th minute). elapsed_ratio=0.57 (57% through the current minute).

**The core algorithm:**
```lua
local weighted_count = math.floor(previous_count * (1 - elapsed_ratio) + current_count)
```
This is the sliding window formula. If we're 57% through the current window, previous window counts for 43% and current counts for 100%. Example: previous=80, current=30, weighted=80*0.43+30=64.4, rounded down to 64.

**Atomic increment:**
```lua
redis.call('INCR', counter.key)
redis.call('EXPIRE', counter.key, counter.expires_in)
```
Increment the current window counter and set expiration. Expiration is 2x window size to ensure previous window data is available for interpolation.

**A string for the time:**
```lua
local reset_after = tostring(window_seconds - (now % window_seconds))
```
Redis cuts every Lua number in a reply to an integer. Half a second before the window ends, a number would arrive as 0, and the client would be told to retry at once. A string arrives as it is, and `RedisStorage._count()` turns it back into a float.

**What happens if you remove this:**
Without Lua scripts, you'd need to:
1. GET current_key
2. GET previous_key
3. Calculate weighted_count
4. Check if over limit
5. INCR current_key
6. SET expiration

Between steps 4 and 5, another request could increment the counter. Race condition. Two requests both see count=99, both increment, both allowed when limit is 100. Lua executes atomically, preventing this.

## Building the Client Identity

### The Problem

What we're building: A limit that hits the right client, even when IPs aren't unique.

The naive approach:
```python
# Bad
def get_client_id(request):
    return request.client.host
```

This breaks for:
- Multiple users behind same NAT
- IPv6 address rotation
- Mobile carrier networks
- Proxy servers

The obvious improvement is worse:
```python
# Also bad
def get_client_id(request):
    return f"{request.client.host}:{request.headers.get('User-Agent')}"
```

Now the client decides how many limits it has. A new `User-Agent` with every request means a new limit with every request, and a login at 5/minute takes as many guesses as the attacker likes.

### Step 1: Collect the Fingerprint

In `src/fastapi_420/fingerprinting/composite.py`:
```python
async def extract(self, request: Request) -> FingerprintData:
    """Extract fingerprint data from request"""
    raw_ip = ""
    normalized_ip = ""
    user_agent = None
    # ... (other fields initialized)

    if self.use_ip:
        raw_ip, normalized_ip = self._ip_extractor.extract(request)

    if self.use_user_agent:
        user_agent = self._headers_extractor.extract_user_agent(request)

    if self.use_accept_headers:
        accept_language = self._headers_extractor.extract_accept_language(request)
        accept_encoding = self._headers_extractor.extract_accept_encoding(request)

    if self.use_header_order:
        headers_hash = self._headers_extractor.compute_headers_hash(request)

    if self.use_auth:
        auth_identifier, auth_verified = self._auth_extractor.identify(request)

    return FingerprintData(
        ip=raw_ip,
        ip_normalized=normalized_ip,
        user_agent=user_agent,
        # ... (all other fields)
        auth_verified=auth_verified,
    )
```

This code:
- `use_ip`: The IP extractor returns both raw and normalized IPs. Normalization handles IPv6 /64 prefixes.
- `use_user_agent`: Extract User-Agent only if configured. Some privacy-focused setups might disable this.
- `use_accept_headers`: Accept-Language and Accept-Encoding are opt-in. They're useful but change occasionally.
- `use_header_order`: Part of the strict level. A browser always sends its headers in the same order, and a tool that only copies the `User-Agent` sends them in another one. The hash covers the headers that identify a browser and no others. With `Cookie` in it, a browser would look like a new client on its second visit.
- `use_auth`: The identifier can come from a JWT, an API key or a session cookie. `auth_verified` is only true for a JWT whose signature `AuthExtractor` checked with `JWT_SECRET`.

The level sets all of these switches, and a `USE_*` setting overrides one of them. The constructor takes `None` for "not set", because `False` already means "switch it off". `FingerprintSettings.overrides` finds out what was set from `model_fields_set`, where pydantic keeps the names of the fields that got a value from an argument or the environment.

### Step 2: Decide Who Pays

In `src/fastapi_420/budgets.py`:
```python
def budget_owners(fingerprint, settings) -> list[BudgetOwner]:
    """List who pays for a request"""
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

- A verified user is one owner, on whatever address they are.
- Everyone else is charged to their address. That is the ceiling no header can raise.
- With `IP_LIMIT_MULTIPLIER` above 1 the address gets that many times the rule, and each client behind it still gets the rule once. A request counts for both or for neither, so a client that is already blocked cannot use up what the others behind the same address still have.

To see it work, run `uv run pytest tests/test_client_identity.py`. The tests send real requests, change what the client says about itself, and count how many get through.

`build_budgets()` in the same file then gives every owner and rule a counter:
```python
for owner in owners:
    for rule in rules:
        budget = RateLimitRule(
            requests=rule.requests * owner.multiplier,
            window_seconds=rule.window_seconds,
        )
        key = RateLimitKey(
            prefix=settings.KEY_PREFIX,
            version=settings.KEY_VERSION,
            layer=layer,
            source=source,
            endpoint=_shorten(endpoint),
            identifier=_shorten(owner.identifier),
            window=budget.window_seconds,
            requests=budget.requests,
        ).build()
        budgets[key] = budget
```

- An example key is `ratelimit:v1:user:decorator:POST:/api/upload:192.168.1.1:60:100`.
- `source` says where the limit was declared. Without it, a middleware and a decorator on the same route would count every request twice in one counter, and each limit would be reached at half its number.
- `endpoint` is what the limit is for. Usually that is one route. If a `ScopedRateLimiter` gives a limit to all routes below `/auth`, it is `/auth`, and every one of them counts in `ratelimit:v1:user:scoped:/auth:192.168.1.1:60:5`.
- `_shorten()` replaces a text of more than 128 characters with its hash. A made-up User-Agent can be thousands of characters long, and without this it would end up in a key.

`charge()` hands the dict to the storage in one call, except for the counters that an equal limit has already put this request in:
```python
due = {
    key: rule
    for key, rule in budgets.items()
    if key not in charges or declared_by in charges[key].limits
}
if due:
    for key, result in (await algorithm.check_all(storage, due)).items():
        charges[key] = Charge(result)

for key in budgets:
    charges[key].limits.append(declared_by)
return {key: charges[key].result for key in budgets}
```

- `charges` is part of `request.scope`. For every counter the request is in, it has the answer and the limits that know it.
- A router and a route in it with the same rule are two limits with one key. The first one counts. The second one finds the key and is not among its `limits`, so nothing is due, and it takes the answer. If both counted, 10/minute would be used up after 5 requests.
- A limit that is among the `limits` asks for the second time. That happens if the function it belongs to is called again, so it has to count again. Without this condition, a decorated function that sends a text message could be called in a loop for the price of one.
- Only what is due goes to the storage. A limit that shares one of its rules still counts in the others.

From the answers, `tightest()` picks the one the client has to know about. If budgets are used up, that is the one with the longest wait. If all have room, it is the one with the fewest requests left.

### Step 3: Tell Clients Behind One Address Apart

`FingerprintData.to_composite_key()` in `src/fastapi_420/types.py` names one client. It only matters while the multiplier is above 1:
```python
def to_composite_key(self, level: FingerprintLevel) -> str:
    """Generate composite fingerprint key based on level"""
    if level == FingerprintLevel.RELAXED:
        components = [self.ip_normalized]
        if self.auth_identifier:
            components.append(self.auth_identifier)
        return ":".join(filter(None, components))

    if level == FingerprintLevel.NORMAL:
        components = [
            self.ip_normalized,
            self.user_agent or "",
            self.auth_identifier or "",
        ]
        return ":".join(components)

    # STRICT and CUSTOM include all fields
    components = [
        self.ip_normalized, self.user_agent or "",
        self.accept_language or "", self.accept_encoding or "",
        self.headers_hash or "", self.auth_identifier or "",
        self.tls_fingerprint or "", self.geo_asn or "",
    ]
    return ":".join(components)
```

Result examples:
```
RELAXED:  "192.168.1.1:user_abc"
NORMAL:   "192.168.1.1:Mozilla/5.0...:user_abc"
STRICT:   "192.168.1.1:Mozilla/5.0...:en-US:gzip:8a3f:user_abc:ja3_hash:AS15169"
```

## Handling IPv6 Normalization

The special case for IPv6 in `src/fastapi_420/fingerprinting/ip.py`:
```python
def _normalize_ip(self, ip_str: str) -> str:
    """
    Normalize IP address for rate limiting

    IPv6 addresses are normalized to /64 network prefix
    since users typically control entire /64 blocks.
    """
    addr = _parse_address(ip_str)
    if addr is None:
        return ip_str  # Invalid IP, return as-is

    if isinstance(addr, IPv6Address):
        network = ip_network(
            f"{addr}/{self.ipv6_prefix_length}",
            strict=False,
        )
        return str(network.network_address)

    return str(addr)  # IPv4, return unchanged
```

**Important details:**
- This prevents IPv6 address rotation attacks. Without normalization, an attacker can use 18 quintillion addresses from their /64 block.
- `_parse_address()` converts IPv4-mapped IPv6 addresses (::ffff:192.0.2.1) to regular IPv4. A server that listens on IPv6 sees IPv4 clients, and your own proxies, in that form.
- The `strict=False` parameter allows host bits to be set. We only care about the network prefix.

Example:
```
Input:  2001:0db8:85a3:0000:0000:8a2e:0370:7334
Output: 2001:db8:85a3::

Input:  2001:0db8:85a3:ffff:ffff:ffff:ffff:ffff
Output: 2001:db8:85a3::  (same /64 network)
```

## Finding the Endpoint

A limit belongs to a route. Middleware runs before the router, so at that point nobody knows the route yet, only the URL. Counting per URL looks fine until a route has a parameter:

```python
@app.get("/items/{item_id}")
```

`/items/1`, `/items/2` and `/items/3` would each have a limit of their own, and someone who downloads the whole catalogue requests every URL only once.

`route_templates()` in `src/fastapi_420/endpoints.py` asks the routes of the app the same question the router is about to ask:
```python
for route in _iter_routes(routes):
    match, child_scope = route.matches(scope)
    if match is Match.NONE:
        continue

    templates = _describe(route, {**scope, **child_scope}, entered)
    if match is Match.FULL:
        return templates
    if partial is None:
        partial = templates
```

**Details that matter:**
- Order. The first full match wins, like in the router. A route that only rejects the method is the second choice, because that is the one that answers with 405.
- Included routers. Since FastAPI 0.137 `app.routes` is a tree, and a route in an included router does not know the prefix it was included with. `fastapi.routing.iter_route_contexts()` yields each route with its full path. Older versions keep a flat list, so there `iter()` does the same job.
- Mounted apps. `_describe()` follows a mount into its app and joins the templates. A mount with a parameter, like `/tenants/{tenant}`, stays a template too.
- Apps behind other middleware. In `app.mount("/shop", CORSMiddleware(shop))`, the mount only sees the middleware, and that has no routes. `find_app()` looks behind it, because nearly all middleware keeps the app it wraps in an attribute called `app`. `RateLimitMiddleware` finds its app the same way if you wrap it by hand. If it finds none, it logs a warning. Every URL would have a counter of its own then, and nothing else would tell you.
- Apps that are hidden completely, for example in a function. Nobody can see their routes from the outside. But a dependency of such an app runs when the request is already inside of it, and then the scope names the app. `entered` asks that app, and `_describe()` puts the path of the mount in front. Without that part, `/shop/items` and `/blog/items` would both be `/items` and share one counter.
- Paths without a route. They share one placeholder, so nobody gets a new counter for every made-up URL.
- Which path. `scope["path"]` is what the router matches. `request.url.path` is put together as a URL and parsed again, and URL parsing removes line breaks. A request for `/health%0A` then looks like `/health`, which is excluded from the limit.

## Building the Three-Layer Defense

`RateLimiter` uses `LayeredDefense` when `RATELIMIT_DEFENSE_ENABLED=true`. The order is layer 3 first, then 1 and 2 together. The reasons are in [02-ARCHITECTURE.md](./02-ARCHITECTURE.md#defense-layers).

### Layers 1 and 2: Per User and Per Endpoint

In `LayeredDefense.evaluate()` in `src/fastapi_420/defense/layers.py`:
```python
everyone = build_budgets(
    [BudgetOwner(EVERYONE, self._settings.defense.ENDPOINT_LIMIT_MULTIPLIER)],
    self._settings.endpoint_limits.get(endpoint, rules),
    endpoint,
    source,
    self._settings,
    Layer.ENDPOINT,
)
results = await charge(
    request,
    declared_by,
    budgets | everyone,
    self._algorithm,
    self._storage,
)
```

**What this does:**
- `budgets` comes from `RateLimiter`. It is what a limit without flood protection consists of.
- `everyone` is one more owner, called "global", with a multiplier like the one an address can have. If the limit per user is 100/minute, all users together get 1000/minute. That is room for 10 users at full rate.
- The endpoint follows the limit of the route, so a login with 3/minute stops at 30 for everyone. `endpoint_limits` in the settings replaces that for a single endpoint.
- `endpoint` is always the route. In `budgets`, a client can have one limit for all routes below `/auth`, but what a single route can take does not depend on that.
- `budgets | everyone` is one dict, so both layers are one decision. A client that is over its own limit cannot use up what everybody shares.

Afterwards `evaluate()` looks at the results of `budgets` first. If both layers are full, the client learns about its own limit, because that is the one it can do something about.

### Layer 3: Circuit Breaker

In `src/fastapi_420/defense/circuit_breaker.py`:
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

**State transitions:**
1. **Closed**: Normal operation. Count requests. If threshold reached, trip to Open.
2. **Open**: Reject almost all requests for recovery_time, and at least until the window ends. Then go by the count of the new window. If it is full as well, stay open. Otherwise change to Closed.

There is no Half-Open state. Letting one request through as a test would only tell you that one request got through, not whether the flood is over. The count answers that question.

**Why it stays open until the window ends:**
`_trip()` sets the moment at which the count is worth looking at again:
```python
self._state.open_until = max(now + self.recovery_time, window_end)
```
A count never goes down within its window. A breaker that only waits for the recovery time would open again right away, and a client that was told `Retry-After: 30` would come back for another rejection. `open_for` is the time that is left, and the 420 response passes it on. The end of the window is calculated from the number the storage returned. Its answer can take a moment, and by then the clock may already be in the next window.

**Why it asks for `open_for` twice:**
The count comes from Redis, and other requests run while this one waits for it. One of them may have opened the circuit in the meantime. A lock around the whole method would solve that too, but then every request of the process would wait in line for Redis, exactly when the most requests arrive.

**Who counts:**
`LayeredDefense._check_circuit()` calls `record_request()` once for each request that `check()` allows. A request can pass several limits, for example in a middleware and in a decorator, and each of them asks the circuit breaker. So the first one leaves a note in `request.scope`, and the others do not count the request again.

## Error Handling Patterns

### Storage Connection Failure

When Redis is unavailable, `RateLimiter._ask_storage()` in `src/fastapi_420/limiter.py` finds another way. `count` is the function that counts the request in a storage:
```python
failure: StorageError | None = None

for storage in self._usable_storages():
    try:
        verdict = await count(storage)
    except StorageError as error:
        self._start_outage(error)
        failure = error
        continue

    if storage is self._storage:
        self._end_outage()
    return verdict

if self._settings.FAIL_OPEN:
    return LayerResult(Layer.USER, RateLimitResult.unlimited())

raise StorageError(operation="check") from failure
```

`_usable_storages()` decides whether Redis is asked at all:
```python
now = time.monotonic()
if now >= self._retry_storage_at:
    if self._retry_storage_at:
        self._retry_storage_at = now + self._retry_interval
    yield self._storage

if self._fallback_storage:
    yield self._fallback_storage
```

**Why this specific handling:**
- **The call is the health check.** A ping before every check doubles the traffic and proves little. A Redis that is out of memory, or one that has become a read-only replica, answers pings and refuses to count.
- **Only a `StorageError` is an outage.** `RedisStorage` turns every `RedisError` into one, whatever the reason. Any other exception is a bug in this library, and a bug should be loud.
- **An outage has a memory.** `_start_outage()` sets the time of the next attempt. Until then nobody asks Redis. Otherwise every single request would wait for the timeout of a Redis that hangs.
- **One request tries again.** When the interval is over, the first request moves the time forward before it asks Redis, so the ones after it do not follow. If Redis answers, `_end_outage()` brings everyone back.

**What NOT to do:**
```python
# Bad: asking first, counting later
if await self._storage.health_check():
    return await count(self._storage)  # Can still fail, and then nobody catches it

# Bad: every exception is an outage
try:
    return await count(self._storage)
except Exception:
    return LayerResult(Layer.USER, RateLimitResult.unlimited())  # A typo switches off all limits
```

`tests/test_outage.py` goes through the combinations of `FALLBACK_TO_MEMORY` and `FAIL_OPEN`, with a Redis that is gone, one that hangs, and one that only answers pings.

### Rate Limit Exceeded

When a limit is hit, at the end of `RateLimiter._check_rate_limits()`:
```python
if result.allowed:
    return result

if self._settings.LOG_VIOLATIONS:
    logger.warning(
        "Rate limit exceeded",
        extra={
            "layer": verdict.layer.value,
            "endpoint": endpoint,
            "identifier": owners[0].identifier[:16],  # Truncate for privacy
            "remaining": result.remaining,
            "reset_after": result.reset_after,
        },
    )

if raise_on_limit:
    raise EnhanceYourCalm(
        result=result,
        message=self._settings.HTTP_420_MESSAGE,
        detail=verdict.detail or self._settings.HTTP_420_DETAIL,
        include_headers=self._settings.INCLUDE_HEADERS,
    )

return result
```

**Logging strategy:**
- Only log if configured. Production systems might disable this (too noisy).
- Name the layer. `user` means the client is over its own limit, `endpoint` and `global` mean that everyone together was too much.
- Truncate identifier to first 16 characters. Logging full identifiers (email addresses, JWTs) leaks PII.
- Use structured logging with `extra` dict. Makes it easy to filter logs: `grep '"remaining": 0'`

The same care applies to connection details. `redis://user:password@host:6379/0` is one string with a secret in it, so the warning about an unavailable Redis logs `RedisStorage.address`, which is only the host and port. The settings are careful as well. When a value is invalid, pydantic normally shows the input in its error, and a typo in the URL would write the password into the log of the failed start. `_Settings` in `src/fastapi_420/config.py` switches that off with `hide_input_in_errors=True`. It does so for all settings, because the error about one of them can show the others.

**Two response modes:**
- Decorator mode raises exception. FastAPI catches it and returns HTTP 420.
- Manual mode returns result. Caller decides what to do.

**What the client gets:**
`EnhanceYourCalm` puts the numbers into the body and into the headers. `INCLUDE_HEADERS=false` removes the `RateLimit-*` headers, for example because a gateway in front of the app sends its own. `Retry-After` stays, because a client that does not know when to come back tries again at once.

## Performance Optimizations

### Redis Script Caching

Sending a Lua script with every request (EVAL) wastes bandwidth. Redis keeps the scripts it has seen, and EVALSHA calls one by its 40-character hash. The catch is that this memory is only a cache. A restart, a failover or `SCRIPT FLUSH` empties it, and Redis answers `NOSCRIPT` to a hash it no longer knows.

`RedisStorage._get_session()` in `src/fastapi_420/storage/redis_backend.py` registers the scripts with redis-py, which handles both:
```python
client = redis.Redis(connection_pool=pool)
scripts = {
    name: client.register_script(source)
    for name, source in LUA_SCRIPTS.items()
}
session = Session(client, scripts, _close_with_loop(pool))
await anext(session.closer)
self._sessions[loop] = session
```

And `_execute_script()` calls them:
```python
session = await self._get_session()

try:
    return await session.scripts[script_name](keys=keys, args=args)

except RedisError as e:
    raise StorageError(
        operation="execute_script",
        backend=StorageType.REDIS,
        original_error=e,
    ) from e
```

`_get_session()` creates the client on first use and sends nothing. The pool opens a connection when a command needs one. So it does not matter whether Redis is up when the app starts, and the same client works again after an outage.

**What happens inside a registered script:**
- `register_script()` calculates the hash without asking Redis. Nothing is sent yet.
- Every call uses EVALSHA.
- If Redis answers `NOSCRIPT`, redis-py sends the script once with SCRIPT LOAD and repeats the call.

Writing the last step yourself is easy to get wrong. redis-py turns the reply into a `NoScriptError` and removes the word NOSCRIPT from the message, so a check like `if "NOSCRIPT" in str(e)` never matches. You can watch the recovery in `test_flushed_scripts_are_loaded_again` in `tests/test_redis_storage.py`, which empties the cache between two requests.

### One Session per Event Loop

A connection only works in the event loop that opened it. In any other one, asyncio raises a `RuntimeError`, usually `Event loop is closed`, and the request ends with HTTP 500. A server has one loop for its whole life, so you never notice. Tests do: a `TestClient` without a `with` block starts a loop for every request, and pytest-asyncio starts one for every test. So `_get_session()` looks up the session of the running loop, and creates one if there is none. Two loops that run at the same time in two threads each keep their connections that way.

The connections of a loop that ends are the harder part. Only that loop can close them, and by the time the next one starts, it is gone. They would stay open until Python cleans them up at some point, and a test suite with a thousand requests runs out of file descriptors before that. This is what the `closer` of a session is for:
```python
async def _close_with_loop(pool: BlockingConnectionPool[Any]) -> AsyncGenerator[None]:
    """Close the connections of a pool before their event loop is over"""
    try:
        yield
    finally:
        await pool.update_active_connections_for_reconnect()
        await pool.disconnect(inuse_connections=False)
```

`asyncio.run()` finishes all asynchronous generators before it closes the loop. `_get_session()` starts this one with `anext()`, and it waits at the `yield` until the loop ends, or until `RedisStorage.close()` ends it earlier. At that moment the loop still runs, so it can close the connections. `test_connections_are_closed_with_their_loop` in `tests/test_event_loop.py` checks that none is left.

There are two calls because of checks that are still running when someone closes the limiter. If their connection were cut, redis-py would repeat the script on a new one, and the request would count twice. So `disconnect()` only closes what is idle. The first call marks the rest, and a marked connection is closed when its check gives it back.

### Memory Storage Cleanup

The cleanup task in `src/fastapi_420/storage/memory.py`:
```python
async def _cleanup_loop(self) -> None:
    """Background loop to clean up expired entries"""
    while not self._closed:
        await asyncio.sleep(self.cleanup_interval)
        await self._cleanup_expired()
```

And the actual cleanup:
```python
async def _cleanup_expired(self) -> None:
    """Remove windows that no longer count and buckets that are full"""
    now = time.time()
    async with self._lock:
        expired_keys = [
            key for key, entry in self._windows.items() if entry.expires_at < now
        ]
        for key in expired_keys:
            del self._windows[key]

        expired_buckets = [
            key for key, state in self._buckets.items()
            if state.last_refill + state.capacity / state.refill_rate < now
        ]
        for key in expired_buckets:
            del self._buckets[key]
```

**When a bucket may go:**
A client without a bucket starts with a full one. So a bucket may only be deleted once it would be full anyway, which takes `capacity / refill_rate` seconds at most. That is a minute for 100/minute and a day for 100/day. With a fixed time like one hour, a client with a daily limit would only have to stay quiet for an hour to start over. The Lua script uses the same formula for `EXPIRE`.

**Why this approach:**
Without cleanup, every client that ever made a request would stay in memory until the cap of `MEMORY_MAX_KEYS` entries is reached. From then on, each new client would push out another one, which may still be counting.

The cleanup runs every 60 seconds by default. It's a background task, started by `start_cleanup_task()`, that doesn't block request handling.

**Trade-off:**
More frequent cleanup (every 10 seconds) uses more CPU but keeps memory lower. Less frequent (every 5 minutes) saves CPU but uses more memory. Default of 60 seconds is a reasonable middle ground.

## Configuration Management

### Loading Config

From `src/fastapi_420/config.py`:
```python
class RateLimiterSettings(_Settings):
    """Main rate limiter settings with environment variable support"""
    model_config = SettingsConfigDict(
        env_prefix="RATELIMIT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ENABLED: bool = True
    ALGORITHM: Algorithm = Algorithm.SLIDING_WINDOW
    DEFAULT_LIMIT: str = "100/minute"
    DEFAULT_LIMITS: Annotated[list[str], Field(min_length=1)] = ["100/minute", "1000/hour"]
    FAIL_OPEN: bool = True
    KEY_PREFIX: str = "ratelimit"
    KEY_VERSION: str = "v1"
    INCLUDE_HEADERS: bool = True
    LOG_VIOLATIONS: bool = True
    ENVIRONMENT: Literal["development", "staging", "production"] = "development"
    # ... (messages and endpoint_limits)

    storage: StorageSettings = Field(default_factory=StorageSettings)
    fingerprint: FingerprintSettings = Field(default_factory=FingerprintSettings)
    defense: DefenseSettings = Field(default_factory=DefenseSettings)
```

**Why this works:**
- `env_prefix`: Pydantic automatically reads environment variables prefixed with `RATELIMIT_`. Set `RATELIMIT_ALGORITHM=token_bucket` and it becomes `settings.ALGORITHM`.
- `env_file`: The `.env` file is optional. If present, variables load from there. If not, defaults are used.
- `extra="ignore"`: Unknown environment variables don't cause errors. All settings classes read the same `.env` file, so each of them sees the variables of the others.
- `default_factory`: The nested classes read variables of their own. With a plain default, `storage: StorageSettings = StorageSettings()`, Python creates the object when it imports the module. Variables that are set later, by `load_dotenv()` or by a test, would then change the algorithm but not the address of Redis, and every worker would count in its own memory without telling anyone. A factory runs each time the settings are created.
- `min_length=1`: A limit without rules limits nothing, so an empty list is a mistake.

`extra="ignore"` has a side effect: pydantic would also ignore a misspelled argument, and `RateLimiterSettings(default_limit="5/minute")` would run with 100/minute. `_Settings`, the base class of all four settings classes, compares the arguments with the fields and raises a `TypeError` for a name that does not exist.

### Validation

Two validators of the same class check the configuration at startup:
```python
@model_validator(mode="after")
def validate_limits(self) -> RateLimiterSettings:
    """Validate all limit strings can be parsed"""
    RateLimitRule.parse(self.DEFAULT_LIMIT)
    for limit in self.DEFAULT_LIMITS:
        RateLimitRule.parse(limit)
    return self

@model_validator(mode="after")
def validate_production_settings(self) -> RateLimiterSettings:
    """Enforce stricter settings in production"""
    if self.ENVIRONMENT == "production":
        if self.storage.REDIS_URL is None and not self.storage.FALLBACK_TO_MEMORY:
            raise ValueError(
                "Production requires Redis URL or FALLBACK_TO_MEMORY=True"
            )
    return self
```

If you set `DEFAULT_LIMIT="abc/minute"`, the app crashes at startup with:
```
ValidationError: 1 validation error for RateLimiterSettings
  Value error, Invalid request count: abc
```

This is good. Better to fail at startup than to fail mysteriously at runtime.

## Database/Storage Operations

### Memory Storage: Look First, Then Count

`MemoryStorage._count()` in `src/fastapi_420/storage/memory.py` does in Python what the Lua scripts do in Redis. `check` is the method for the chosen algorithm:
```python
results = {}
commits = []
async with self._lock:
    for key, numbers in counters.items():
        results[key], commit = check(key, now, *numbers)
        commits.append(commit)

    if all(result.allowed for result in results.values()):
        for commit in commits:
            commit()

return results
```

A check changes nothing. It returns the result and a function that counts, and that function is only called when every counter has room. For the two window algorithms this is the end of `_check_window()`:
```python
entry = self._look_up(self._windows, current_key)
if entry is None:
    entry = WindowEntry(
        window_start=current_window,
        expires_at=now + (window_seconds * 2),
    )

def count() -> None:
    entry.count += 1
    self._keep(self._windows, current_key, entry)

weighted_count = int(carried_over + entry.count)
allowed = weighted_count < limit
reset_after = window_seconds - (now % window_seconds)

return RateLimitResult(
    allowed=allowed,
    limit=limit,
    remaining=limit - weighted_count - 1 if allowed else 0,
    reset_after=reset_after,
    retry_after=None if allowed else reset_after,
), count
```

**Important details:**
- The lock is critical. Without it, two requests could both read count=99, both increment, both allowed when limit is 100. The lock ensures atomic read-modify-write.
- `carried_over` is what the previous window still weighs. The sliding window passes `previous_count * (1 - elapsed_ratio)`, the same formula as in the Lua script, and the fixed window passes 0.
- `_look_up()` moves an entry to the end of its OrderedDict, and `_keep()` drops entries from the front when there are more than `max_keys`. So the least recently used ones go first. Reading counts as using. Otherwise a blocked client, which is only looked at and never counted, would be the first one to be forgotten.

Both backends have to give the same answers. `test_same_requests_get_the_same_answers` in `tests/test_redis_storage.py` sends 600 requests to both, at irregular intervals, and compares every result.

## Testing Strategy

### Unit Tests

Example test for sliding window in `tests/test_algorithms.py`:
```python
@pytest.mark.asyncio
async def test_limit_exceeded(self) -> None:
    algo = SlidingWindowAlgorithm()
    storage = MemoryStorage()
    rule = RuleFactory.create(requests=5, window_seconds=WINDOW_MINUTE)

    for _ in range(5):
        result = await algo.check(storage, "limit_key", rule)
        assert result.allowed is True

    result = await algo.check(storage, "limit_key", rule)
    assert result.allowed is False
    assert result.retry_after is not None

    await storage.close()
```

**What this tests:**
- First 5 requests should succeed (under limit).
- 6th request should fail (at limit).
- `retry_after` is set (tells client when to retry).

**Why these specific assertions:**
Unit tests validate behavior, not implementation. We don't check the internal counter value. We check the observable behavior: first 5 allowed, 6th denied.

### Integration Tests

From `tests/test_integration.py`:
```python
@pytest.mark.asyncio
async def test_middleware_returns_420_when_exceeded(self) -> None:
    storage = MemoryStorage()
    limiter = RateLimiter(storage=storage)
    await limiter.init()

    app = create_app_with_middleware(limiter, "5/minute")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test"
    ) as client:
        for _ in range(5):
            response = await client.get("/api/test")
            assert response.status_code == 200

        response = await client.get("/api/test")
        assert_420_response(response)

    await limiter.close()
```

This tests the end-to-end flow: Request → Middleware → RateLimiter → Storage → Response.

### Redis Tests

`tests/test_redis_storage.py` needs no Redis server. The `redis_server` fixture in `tests/conftest.py` connects `RedisStorage` to fakeredis, which runs the real Lua scripts inside the test process. The scripts, redis-py and the error handling are tested together, and the test can take the server away (`redis_server.connected = False`) or empty its script cache.

A test that takes the `storage` fixture runs twice, once in memory and once on that Redis.

This Redis is reached without a socket, and that hides two things: a real connection belongs to one event loop, and its timeout goes on while that loop is blocked. The tests in `tests/test_event_loop.py` are about these two. They use the `redis_url` fixture, which serves fakeredis on a socket.

### Running Tests
```bash
# Install the test dependencies
uv sync --all-extras

# All tests
uv run pytest

# Just algorithm tests
uv run pytest tests/test_algorithms.py

# With coverage
uv run pytest --cov=src/fastapi_420

# Specific test
uv run pytest tests/test_limiter.py::TestRateLimiterInit::test_init_with_defaults
```

## Common Implementation Pitfalls

### Pitfall 1: Not Using Atomic Operations

**Symptom:**
Rate limiter allows more requests than configured limit under concurrent load.

**Cause:**
```python
# Problematic code (don't use)
count = await storage.get(key)
if count < limit:
    await storage.set(key, count + 1)
    return True  # Allowed
```

Between get and set, another request can modify the count. Both requests see count=99, both increment, both allowed when limit is 100.

**Fix:**
```python
# Correct approach (the idea behind MemoryStorage._count())
async with self._lock:
    # All operations inside lock are atomic
    count = self._windows.get(key, 0)
    if count >= limit:
        return False
    self._windows[key] = count + 1
    return True
```

Or use Redis Lua scripts which execute atomically.

**Why this matters:**
Under 1000 requests/sec, the race window is microseconds. Without locks, you'll see maybe 1% error. Under 10k requests/sec, it's 10% error. The system becomes unreliable.

### Pitfall 2: Forgetting to Set Key Expiration

**Problem:**
Memory leak in Redis. Keys never expire, Redis runs out of memory.

**Cause:**
```python
# Bad
redis.incr(f"ratelimit:{user}:{window}")
# No EXPIRE set, key lives forever
```

**Fix from** `src/fastapi_420/storage/lua/sliding_window.lua`:
```lua
redis.call('INCR', counter.key)
redis.call('EXPIRE', counter.key, counter.expires_in)
```

Every key gets expiration. After 2x window time (to keep previous window data), Redis automatically deletes it.

### Pitfall 3: Trusting Client Headers Blindly

**Problem:**
Attacker changes a header to bypass rate limits.

**Cause:**
```python
# Bad
client_ip = request.headers.get("X-Forwarded-For").split(",")[0]
```

Attacker sends `X-Forwarded-For: 1.2.3.4` and now they appear as IP 1.2.3.4 instead of their real IP. The same goes for a `key_func` that returns the `X-API-Key` header without looking it up.

**Fix from** `IPExtractor` in `src/fastapi_420/fingerprinting/ip.py`:
```python
peer = request.client.host if request.client else None
sent_by_proxy = peer is None or self._is_trusted_proxy(_parse_address(peer))

if self.trust_x_forwarded_for and (sent_by_proxy or not self.trusted_proxies):
    chain = ",".join(request.headers.getlist("X-Forwarded-For"))
    forwarded = self._parse_x_forwarded_for(chain)
    if forwarded:
        return forwarded
```

- Only trust X-Forwarded-For if request came from a trusted proxy (load balancer, CDN). Otherwise, use direct connection IP.
- `getlist()` instead of `get()`: a proxy may add a second `X-Forwarded-For` line instead of extending the first one. `get()` returns the first line, which is the one the client sent.
- A server on a unix socket reports no peer. Only a local proxy can connect there, so `None` counts as trusted.
- An empty `TRUSTED_PROXIES` means the last entry is used, whoever wrote it. That is safe only if every connection comes through your proxy, so `IPExtractor` logs a warning.
- `request.client` is not always the connection either. uvicorn reads the same header before your app does, by default for every request from `127.0.0.1` and `::1`. With a proxy on the same machine that is what you want. Without one, anyone on that machine can choose their address, so `examples/app.py` starts uvicorn with `proxy_headers=False`.

`_parse_x_forwarded_for()` then reads the list from the right. It is explained in [01-CONCEPTS.md](./01-CONCEPTS.md#common-pitfalls).

### Pitfall 4: Decorating Only Async Endpoints

**Symptom:**
`TypeError: 'dict' object can't be awaited`, and HTTP 500 for every request to an endpoint written as plain `def`.

**Cause:**
```python
# Bad
@functools.wraps(func)
async def wrapper(*args, **kwargs):
    await check_the_limit()
    return await func(*args, **kwargs)  # A plain def returns a dict, not a coroutine
```

Leaving out the `await` is not enough. FastAPI runs a plain `def` endpoint in a worker thread, so that it can block without stopping the others. But FastAPI only sees the wrapper, which is `async`, and runs that on the event loop. One `time.sleep(5)` in the endpoint would then stop the whole API for five seconds.

**Fix from** `_call_endpoint()` in `src/fastapi_420/limiter.py`:
```python
if any(map(inspect.iscoroutinefunction, (func, inspect.unwrap(func)))):
    return await func(*args, **kwargs)

response = await run_in_threadpool(func, *args, **kwargs)
return await response if inspect.isawaitable(response) else response
```

The wrapper does what FastAPI would have done. `inspect.unwrap()` and the last line are for endpoints with a second decorator, which can be a plain function that returns the coroutine of an async endpoint.

Endpoints that `yield` their response are a different case. Calling one does not run it, it only creates a generator, so the decorator refuses them when the app starts. A dependency runs before the endpoint, so `Depends(RateLimitDep("5/minute"))` works for them.

### Pitfall 5: Skipping a Limit Without Saying So

**Symptom:**
None, and that is the problem. The login has a decorator with 5/minute, and an attacker gets as many attempts as they like.

**Cause:**
```python
# Bad
request = find_request(args, kwargs)
if request is not None:
    await check_the_limit(request)
return await func(*args, **kwargs)
```

FastAPI passes an endpoint what it asks for. `async def login(form: LoginForm)` does not ask for the request, so there is nothing to find, and every call skips the limit.

**Fix from** `RateLimiter.limit()` in `src/fastapi_420/limiter.py`:
```python
if not _may_get_request(func):
    raise ConfigurationError(missing_request)

@functools.wraps(func)
async def wrapper(*args, **kwargs):
    if self._settings.ENABLED:
        request = self._extract_request(args, kwargs)
        if request is None:
            raise ConfigurationError(missing_request)
        # ... (check the limit)
```

The first check runs when Python imports the endpoint, so the app does not even start. `_may_get_request()` goes by the types of the parameters and not by their names: `r: Request` is the request, and `request: LoginForm` is not. For a parameter without a type, only the call can tell. That is what the second check is for, and it answers with HTTP 500.

A security control that cannot do its job has to be loud about it.

## Debugging Tips

### Issue Type 1: Rate Limits Not Working

**Problem:** Making unlimited requests, no 420 responses

**How to debug:**
1. Check if middleware is added: `app.add_middleware(RateLimitMiddleware, ...)` in your main.py
2. Check logs for "Rate limiter is disabled, all requests are allowed", which `RateLimiter` writes when it is created with `ENABLED=false`
3. Check logs for "Rate limit storage is unavailable". If it goes on with "allowing all requests", no limit works until Redis is back. With "counting in memory", every worker counts for itself

**Common causes:**
- Settings have `ENABLED=false`
- Endpoint path excluded in middleware config, or `include_paths` is set and the path is not below any of its entries
- `@limiter.limit()` is above `@app.get()`. FastAPI has registered the function by then and never calls the limited one

### Issue Type 2: All Requests Getting 420

**Problem:** First request immediately gets rate limited

**How to debug:**
1. Look at the `identifier` in the "Rate limit exceeded" log record. If it is the same address for all your users, it is the address of your proxy. Set `TRUST_X_FORWARDED_FOR` and `TRUSTED_PROXIES`
2. Verify limits aren't too low: "1/minute" limit will block heavily
3. If you switched on the flood protection, look at the `layer` in the same log record. `endpoint` means that all clients together are over the cap, `global` that the circuit is open. "Circuit breaker tripped" in the log says when that happened

**Solution:**
Look at the actual key being used. In Redis:
```bash
redis-cli -u "$RATELIMIT_REDIS_URL" --scan --pattern 'ratelimit:*'
```

A key like `ratelimit:v1:user:middleware:GET:/items/{item_id}:203.0.113.7:60:200:29966375` shows the route, the owner of the limit, the window in seconds and the number of requests. The parts are explained in [02-ARCHITECTURE.md](./02-ARCHITECTURE.md#memory-storage-single-instance).

### Issue Type 3: Redis Connection Errors

**Problem:** The log says "Rate limit storage is unavailable". With `FALLBACK_TO_MEMORY=false` and `FAIL_OPEN=false` the app does not start at all: `StorageConnectionError: Storage operation 'connect' failed on redis`

The log record has two more fields that help here. `redis_address` is where the limiter looked, and `error` is what redis-py said.

**Common causes:**
- Redis not running: `docker ps` shows no redis container
- Wrong port in `RATELIMIT_REDIS_URL`: the compose file publishes Redis on 6767, not on 6379
- Network issue: Redis in Docker network, app outside network
- Blocking code in an `async def` endpoint, if `error` says `Timeout reading from` and Redis is fine. The timeout goes on while your code keeps the event loop busy, see [Recovery Mechanisms](./02-ARCHITECTURE.md#recovery-mechanisms)

**Fix:**
```bash
# Start Redis, reachable from this machine only
docker compose -f examples/docker-compose.yml up -d
export RATELIMIT_REDIS_URL=redis://localhost:6767/0

# Test the URL the app uses
redis-cli -u "$RATELIMIT_REDIS_URL" ping  # Should return PONG
```

## Next Steps

You've seen how the code works. Now:

1. **Try the challenges** - [04-CHALLENGES.md](./04-CHALLENGES.md) has extension ideas like adding CAPTCHA integration, geolocation blocking, or custom algorithms
2. **Modify the code** - Change the sliding window algorithm to use different weighting or adjust the circuit breaker recovery strategy
3. **Read related projects** - The network-traffic-analyzer builds on packet-level rate limiting concepts
