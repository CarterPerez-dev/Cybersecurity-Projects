# System Architecture

This document breaks down how the system is designed and why certain architectural decisions were made.

## High Level Architecture
```
┌─────────────────────────────────────────────────────────────┐
│                        FastAPI App                          │
└───────────────────────┬─────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│                 RateLimitMiddleware                         │
│            (ASGI request interceptor)                       │
└───────────────────────┬─────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│                    RateLimiter                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │  Algorithm   │  │Fingerprinter │  │   Storage    │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
└───────────────────────┬─────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│         LayeredDefense (RATELIMIT_DEFENSE_ENABLED)          │
│  ┌────────────────┐  ┌──────────┐  ┌──────────┐           │
│  │Layer 3:        │→ │Layer 1:  │+ │Layer 2:  │           │
│  │Circuit Breaker │  │Per-User  │  │Endpoint  │           │
│  └────────────────┘  └──────────┘  └──────────┘           │
└───────────────────────┬─────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│              Storage Backend (Redis/Memory)                 │
│         Atomic counters + Lua scripts                       │
└─────────────────────────────────────────────────────────────┘
```

### Component Breakdown

**RateLimitMiddleware** (`src/fastapi_420/middleware.py`)
- Purpose: Intercept every HTTP request before it reaches route handlers
- Responsibilities: Apply default rate limits, exclude health check endpoints, add rate limit headers to responses
- Interfaces: ASGI middleware protocol, receives Request and call_next, returns Response

**RateLimiter** (`src/fastapi_420/limiter.py`)
- Purpose: Core orchestrator that coordinates all rate limiting logic
- Responsibilities: Initialize storage and algorithms, extract fingerprints, check limits, go around a storage that is down
- Interfaces: Can be used as decorator `@limiter.limit()`, dependency injection `Depends(RateLimitDep)`, or called directly `await limiter.check()`

**CompositeFingerprinter** (`src/fastapi_420/fingerprinting/composite.py`)
- Purpose: Collect what a request says about its client, and whether any of it was verified
- Responsibilities: Extract IP, User-Agent, auth tokens, TLS fingerprints, check JWT signatures
- Interfaces: `async extract(request) -> FingerprintData`, configurable via FingerprintLevel presets

**Endpoints** (`src/fastapi_420/endpoints.py`)
- Purpose: Find the route a request counts against, and the entry of an option that names it
- Responsibilities: Match the request against the routes of the app before the router does, following included routers and mounted apps, also behind other middleware. List the ways in which an option can write the route, and pick the entry that names the most of it
- Interfaces: `counted_method(request)` and `route_template(request)` for the counter, `whole_name(request)` for the keys in ENDPOINT_LIMITS, `route_names(request)` and `find_group(request, prefix)` for ScopedRateLimiter, `request_paths(request)` and `find_entry(entries, names)` for the middleware. `find_app(wrapped, kind)` returns the app behind its middleware

**Options** (`src/fastapi_420/options.py`)
- Purpose: Refuse options that would never apply, before the first request, and log those that look wrong
- Responsibilities: Parse the limits of the middlewares and of ScopedRateLimiter, check the form of paths, patterns, prefixes and keys
- Interfaces: `parse_limit()`, `parse_rules()`, `parse_paths()`, `compile_patterns()`, `warn_about_excluded()`, `require_prefix()` and `require_endpoint()`, which DefenseSettings use as well

**Budgets** (`src/fastapi_420/budgets.py`)
- Purpose: Decide whose limits a request uses, and name the counter of each
- Responsibilities: Give verified users a budget of their own, charge everyone else to their address, count a request once for equal limits
- Interfaces: `budget_owners(fingerprint, settings)`, `build_budgets(owners, rules, ...)`, `async charge(request, ...)` and `tightest(results)`, used by RateLimiter and LayeredDefense

**LayeredDefense** (`src/fastapi_420/defense/layers.py`)
- Purpose: Flood protection on top of the limits per client, off by default
- Responsibilities: Check the global circuit breaker, then the limits per user and per endpoint
- Interfaces: `async evaluate(...)` returns a LayerResult, called by RateLimiter. `async check_all_layers()` does the same without a RateLimiter and raises EnhanceYourCalm. Without a RateLimiter nobody handles an outage: if the storage fails, `check_all_layers()` raises `StorageError`, whatever `FAIL_OPEN` and `FALLBACK_TO_MEMORY` say, and the caller has to decide whether the request may go on

**Storage** (Redis: `src/fastapi_420/storage/redis_backend.py`, Memory: `src/fastapi_420/storage/memory.py`)
- Purpose: Atomic counter operations with window/bucket state management
- Responsibilities: Count a request in all of its budgets or in none, get current state, handle expiration, health checks
- Interfaces: The `StorageBackend` protocol in `src/fastapi_420/types.py`. `check_all()` counts in several budgets, `increment()`, `increment_fixed_window()` and `consume_token()` in one. `BaseStorage` in `src/fastapi_420/storage/base.py` implements all four on top of one method that a backend has to write, `_count()`

## Data Flow

### Primary Use Case Flow: Request Rate Limiting

Step by step walkthrough of what happens when a request hits the API:
```
1. Request arrives → RateLimitMiddleware.dispatch() (middleware.py)
   FastAPI receives request, passes to RateLimitMiddleware
   Middleware looks for the entry of its options that names the path best
   No limit if that excludes it, or if it is a health check

2. Middleware → RateLimiter.check() (limiter.py)
   Calls limiter with request object and the limit for this path

3. RateLimiter → CompositeFingerprinter.extract() (fingerprinting/composite.py)
   Extracts client fingerprint from request
   Returns FingerprintData with IP, User-Agent, auth, etc.

4. RateLimiter → budget_owners() (budgets.py)
   Verified user: a budget of their own
   Everyone else: the budget of their address

5. RateLimiter → counted_method() and route_template() (endpoints.py)
   HEAD /items/7 → GET:/items/{item_id}, like GET /items/7

6. RateLimiter → build_budgets() (budgets.py)
   One key per owner and rule, with the limit it is held to
   Routes that share a limit have the same key

7. RateLimiter → charge() (budgets.py) → Algorithm.check_all() → Storage
   Leaves out what an equal limit has already counted
   Redis runs lua/sliding_window.lua, memory does the same in Python
   Looks at every counter first, counts only if all of them have room
   Returns allowed, remaining and reset_after for each

8. RateLimiter → tightest() (budgets.py)
   Picks the result the client has to know about

9. Result propagates back → Middleware (middleware.py)
   If allowed: Pass to route handler, add RateLimit-* headers
   If denied: Return HTTP 420 with Retry-After header
```

Example with code references:
```
1. RateLimitMiddleware.dispatch() in middleware.py
   limit = self._find_limit(request_paths(request))
   if limit is None:
       return await call_next(request)

2. The same function, a few lines on
   result = await self.limiter.check(
       request, limit, key_func=self.key_func,
       source=LimitSource.MIDDLEWARE, declared_by=self,
   )

3. RateLimiter._check_rate_limits() in limiter.py
   endpoint = self._get_endpoint(request)
   fingerprint = await self._fingerprinter.extract(request)
   owners = budget_owners(fingerprint, self._settings)
   build_budgets(owners, rules, scope or endpoint, source, self._settings)

4. RateLimiter._count() in limiter.py
   results = await charge(
       request, declared_by, budgets, self._algorithm, storage,
   )
   return LayerResult(Layer.USER, tightest(results.values()))

5. RedisStorage._count() in storage/redis_backend.py
   replies = await self._execute_script(
       algorithm.value,
       keys=list(counters),
       args=[now, *chain.from_iterable(counters.values())],
   )

6. Back in RateLimitMiddleware.dispatch()
   except EnhanceYourCalm as exc:
       return await http_exception_handler(request, exc)
```

`scope` is empty for most limits, so each route counts for itself. A `ScopedRateLimiter` puts its prefix there, and all routes below it end up with the same keys.

`http_exception_handler` is the function FastAPI uses for an `HTTPException` in an endpoint. The middleware runs outside of FastAPI's error handling and has to call it itself. In return, a client gets the same body whether the middleware, a decorator or a dependency rejects it.

### Several Limits, One Decision

A route with `"7/minute", "20/hour"` has two counters, and one request has to fit into both. Checking them one after the other goes wrong: the request is counted in the first, rejected by the second, and nobody takes the first count back. A client that keeps retrying would use up its hour while it waits for the minute.

Asking both first and counting afterwards is not enough either. Between the two steps other requests are counted, and with 90 parallel requests that is enough to use up the hourly limit for 7 answers. So the storage gets all counters of a request in one call and decides once: count everywhere or nowhere. `tests/test_stacked_rules.py` checks this for every algorithm on both backends.

This covers the rules of one limit. A middleware and a decorator on the same route are two limits, checked one after the other. If the decorator rejects a request, the middleware has already counted it.

Two equal limits are a trap. A router with `RateLimitDep("10/minute")` and a route in it with the same rule have the same key. If both counted, every request would be in the counter twice, and both limits would be reached after 5 requests. So `charge()` in `budgets.py` notes in `request.scope` which counters the request is in and which limits have the answer. The second limit finds the answer of the first and does not count again.

Counting once per request would be too simple, though. If a decorated function sends a text message and an endpoint calls it in a loop, every message has to count. That is why a limit passes itself to `check()` as `declared_by`. Another limit gets the answer that is already there, and the same limit, asking a second time, counts again. A `check()` that you call yourself names no limit, so it always counts.

The response still has to describe the right limit. The middleware adds its headers after the endpoint has answered, and by then the answer may be a 420 from the decorator. With 97 of 100 requests left in the middleware, it would tell a blocked client `RateLimit-Remaining: 97`. So both middlewares leave a response alone that already has a `Retry-After` header.

### With Flood Protection

With `RATELIMIT_DEFENSE_ENABLED=true`, `RateLimiter._count()` leaves the work to `LayeredDefense.evaluate()` in `defense/layers.py`. That asks the circuit breaker first, adds a budget that all clients of the endpoint share, and hands everything to the same `check_all()`.

### Circuit Breaker Flow

Part of the flood protection, before any limit is looked at:
```
1. CircuitBreaker.check() → Get request count
   Read the number of requests in the current window
   Compare to threshold (default: 10,000/minute)

2. Request allowed → CircuitBreaker.record_request()
   Increment global counter: myapp:v1:global:circuit:requests:60:{window}

3. If threshold reached → CircuitBreaker._trip()
   Set is_open = True
   Set open_until to now + recovery_time (default: 30s),
   or to the end of the window if that comes later
   Log "Circuit breaker tripped" with the request count

4. Subsequent requests → LayeredDefense._should_bypass_circuit()
   Mode: ADAPTIVE → Allow users with a verified token
   Mode: LOCKDOWN → Allow nobody
   Mode: DISABLED → Allow everyone
   Everyone else → HTTP 420, Retry-After is the time until open_until,
   and no RateLimit-* headers, because it is not about their limit

5. After open_until → CircuitBreaker.check()
   Go by the count again, which is the one of a new window
   Full as well → trip again
   Otherwise → clear the is_open flag, normal operation resumes
```

The count is in the storage, so all processes that share a Redis add up to one threshold. The key begins with `KEY_PREFIX`, here `myapp`, and nothing else in it tells one app from another. Two apps with the same prefix on one Redis would add up as well, and a flood on one of them would lock out the users of both. So with Redis, `RateLimiter` refuses flood protection until somebody has set a prefix. The flag is in the process. That is what makes a rejection cheap: while the circuit is open, a request that may not pass is turned away without asking the storage. A request counts once, no matter how many limits its route has.

The breaker does not count requests while the circuit is open. During a flood that does not stop, it therefore lets one threshold of requests through per window.

Why the end of the window matters: the count cannot go down before. With a recovery time of 30 seconds, a flood in the first second of a minute would be over the threshold at second 31 just the same. A client that was told to come back then would be rejected again. So the circuit stays open until second 60, and `Retry-After` says 59.

## Design Patterns

### Factory Pattern for Algorithms and Storage

**What it is:**
Create objects without specifying exact class. Client code asks for "sliding window algorithm" and factory returns the correct instance.

**Where we use it:**
- Algorithm factory: `create_algorithm()` in `src/fastapi_420/algorithms/__init__.py`
- Storage factory: `create_storage()` in `src/fastapi_420/storage/__init__.py`

**Why we chose it:**
Runtime configuration. Users set `RATELIMIT_ALGORITHM=sliding_window` in environment variables. The factory picks the right class at startup rather than compile time. Makes testing easier too, you can mock the factory to return test implementations.

**Trade-offs:**
- Pros: Loose coupling, easy to add new algorithms without changing existing code
- Cons: Extra indirection layer, can make stack traces harder to follow

Example implementation from `src/fastapi_420/algorithms/__init__.py`:
```python
def create_algorithm(algorithm_type: Algorithm | str) -> BaseAlgorithm:
    algorithm_map: dict[Algorithm, type[BaseAlgorithm]] = {
        Algorithm.SLIDING_WINDOW: SlidingWindowAlgorithm,
        Algorithm.TOKEN_BUCKET: TokenBucketAlgorithm,
        Algorithm.FIXED_WINDOW: FixedWindowAlgorithm,
    }

    return algorithm_map[Algorithm(algorithm_type)]()
```

`Algorithm("leaky_bucket")` raises a `ValueError`. A factory could also fall back to the sliding window for a name it does not know. Then the app would run with a limit nobody chose, and nobody would find out.

### Strategy Pattern for Algorithms

**What it is:**
Define a family of interchangeable algorithms. All implement the same interface but with different behavior.

**Where we use it:**
All algorithms inherit from `BaseAlgorithm` (`src/fastapi_420/algorithms/base.py`), which asks for one method: `check_all()` counts a request in all of its budgets, or in none if one is used up. The three that ship with the library leave the counting to the storage. What they have in common is in `StorageAlgorithm`, and each of them only adds `check()` and `get_current_usage()`.

**Why we chose it:**
Allows swapping rate limiting algorithms at runtime without changing the RateLimiter code. Want to switch from sliding window to token bucket? Just change one config value.

**Trade-offs:**
- Pros: Clean separation of concerns, algorithms are independently testable
- Cons: Can't optimize for algorithm-specific features, must fit common interface

### Dependency Injection for Storage and Settings

**What it is:**
Instead of classes creating their dependencies (`storage = RedisStorage()`), they receive them as constructor arguments.

**Where we use it:**
`RateLimiter.__init__(settings, storage)` in `src/fastapi_420/limiter.py`

**Why we chose it:**
Testing and flexibility. In production, inject RedisStorage. In tests, inject MemoryStorage. In edge cases, inject a mock. The RateLimiter doesn't care what storage implementation it gets as long as it implements the protocol.

**Trade-offs:**
- Pros: Testability, flexibility, explicit dependencies
- Cons: More verbose initialization, dependency management complexity

Example from `src/fastapi_420/limiter.py`:
```python
def __init__(
    self,
    settings: RateLimiterSettings | None = None,
    storage: StorageBackend | None = None,
) -> None:
    self._settings = settings or get_settings()
    self._storage = storage  # Injected, not created
```

`StorageBackend` in `src/fastapi_420/types.py` is a `Protocol`: every class with the right methods counts, without inheriting from anything. That only helps if the limiter really uses nothing else. `test_protocol_is_all_a_backend_needs` in `tests/test_limiter.py` passes an object that has the methods of the protocol and not one attribute more.

One method less is an error. `RateLimiter` looks for all of them when it is created and raises a `ConfigurationError` with the names of the missing ones. Which methods are called depends on the limit, so otherwise the app would start and then fail on some routes only.

## Layer Separation
```
┌────────────────────────────────────────────────────────┐
│    Layer 1: Application (FastAPI Routes)              │
│    - Defines endpoints and business logic             │
│    - Doesn't know about rate limiting internals      │
└────────────────────────┬───────────────────────────────┘
                         ↓
┌────────────────────────────────────────────────────────┐
│    Layer 2: Rate Limiting Logic                       │
│    - RateLimiter, LayeredDefense, Algorithms          │
│    - Doesn't know about HTTP details                  │
└────────────────────────┬───────────────────────────────┘
                         ↓
┌────────────────────────────────────────────────────────┐
│    Layer 3: Storage Abstraction                       │
│    - Storage protocol, Redis/Memory implementations   │
│    - Doesn't know who is limited or why               │
└────────────────────────────────────────────────────────┘
```

### Why Layers?

Separation allows independent evolution. You can:
- Swap storage backends without touching rate limit logic
- Change algorithms without modifying HTTP handling
- Test each layer in isolation

Storage is the part that is most likely to change. GitHub [moved the counters of its API](https://github.blog/engineering/infrastructure/how-we-scaled-github-api-sharded-replicated-rate-limiter-redis/) from Memcached to a sharded, replicated Redis. It considered MySQL and decided against it, because the databases were busy enough already. The check itself went into a Lua script there as well, for the same reason as here: to read and count in one atomic step.

### What Lives Where

**Layer 1 (Application):**
- Files: `examples/app.py`, user route handlers
- Imports: FastAPI, depends on Layer 2 via middleware or dependencies
- Forbidden: Direct storage access, algorithm selection

**Layer 2 (Rate Limiting Logic):**
- Files: `limiter.py`, `budgets.py`, `endpoints.py`, `options.py`, `algorithms/`, `defense/`, `fingerprinting/`
- Imports: Storage protocol, Pydantic models, async utilities
- Forbidden: Building HTTP responses, storage implementation details

**Layer 3 (Storage):**
- Files: `storage/base.py`, `storage/memory.py`, `storage/redis_backend.py`, `storage/lua/*.lua`
- Imports: Redis client, asyncio, dataclasses
- Forbidden: Whose limit it is and why (clients, endpoints, layers), HTTP details

## Data Models

### RateLimitRule

From `src/fastapi_420/types.py`:
```python
@dataclass(frozen=True, slots=True)
class RateLimitRule:
    requests: int
    window_seconds: int
```

**Fields explained:**
- `requests`: Maximum number of requests allowed in the window. Must be positive integer. Setting this too low (like 1/minute) makes APIs unusable. Too high defeats the purpose.
- `window_seconds`: Time window in seconds. Common values: 1 (per second), 60 (per minute), 3600 (per hour), 86400 (per day). Must be positive.

**Relationships:**
- Multiple rules can apply to one endpoint (example: "100/minute AND 1000/hour")
- Rules are parsed from strings like "100/minute" via `RateLimitRule.parse()`
- Algorithms use the window_seconds to calculate which time bucket to check

### FingerprintData

From `src/fastapi_420/types.py`:
```python
@dataclass(slots=True)
class FingerprintData:
    ip: str
    ip_normalized: str
    user_agent: str | None = None
    accept_language: str | None = None
    accept_encoding: str | None = None
    headers_hash: str | None = None
    auth_identifier: str | None = None
    tls_fingerprint: str | None = None
    geo_asn: str | None = None
    auth_verified: bool = False
```

**Fields explained:**
- `ip`: Raw IP address of the client. With `TRUST_X_FORWARDED_FOR` on, it comes from the `X-Forwarded-For` header if a proxy in `TRUSTED_PROXIES` sent the request. If that list is empty, the header counts from anyone. In every other case this is the address of the connection, which behind a proxy is the one of the proxy.
- `ip_normalized`: Processed IP for rate limiting. For IPv6, this is the /64 network prefix. For IPv4, usually same as raw IP.
- `user_agent`: Browser identification string. Tells clients behind one address apart (easily spoofed).
- `auth_identifier`: User ID from JWT token, API key, or session cookie, hashed by default for privacy.
- `auth_verified`: True if `auth_identifier` comes from a JWT whose signature was checked. Only then does it get a limit of its own.
- `headers_hash`: SHA256 hash of the headers that identify a browser, with their values and their order. Browsers send headers in consistent order, bots often don't. Other headers, like `Cookie` and `Referer`, are left out because they come and go between two requests of the same browser. 16-character hex string, only used at the strict level or with `USE_HEADER_ORDER`.
- `tls_fingerprint`: JA3 hash of TLS handshake parameters. Requires proxy to populate X-JA3-Fingerprint header.

**Relationships:**
- Produced by `CompositeFingerprinter.extract()` in `src/fastapi_420/fingerprinting/composite.py`
- Turned into the owners of a budget by `budget_owners()` in `src/fastapi_420/budgets.py`
- `to_composite_key()` names one client behind an address. Different FingerprintLevels include different fields. If a `USE_*` setting changes the level, `budget_owners()` asks for the `CUSTOM` key, which has room for every field.

### RateLimitResult

From `src/fastapi_420/types.py`:
```python
@dataclass(frozen=True, slots=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_after: float
    retry_after: float | None = None
```

**Why frozen and slots:**
Results are immutable once created (frozen=True prevents modification). Slots reduce memory overhead by avoiding `__dict__` attribute, important when handling thousands of requests per second.

**From fractions to whole seconds:**
`reset_after` and `retry_after` are exact, but the headers only hold whole seconds. The `headers` property rounds up. Rounded down, a wait of 49.6 seconds would become `Retry-After: 49`, and a client that comes back exactly then is still 0.6 seconds too early and gets rejected again.

**What a limit of 0 means:**
The result is not about a limit of the client. `RateLimitResult.unlimited()` creates it for a request that nobody limited, and it has no headers. `RateLimitResult.overloaded()` creates it for a request that is rejected because all clients together send too much, and it only has `Retry-After`. The number of connections to Redis, the threshold of the circuit or what an endpoint takes from everyone would look like a limit of the client in `RateLimit-Limit`, and tell an attacker what it takes to reach it.

## Security Architecture

### Threat Model

What we're protecting against:
1. **Brute force authentication attacks** - Attacker tries millions of passwords on `/login`. With a limit of 5/minute, one address gets 7,200 attempts a day. Add an hourly limit to get below that.
2. **API scraping and data harvesting** - Competitor tries to download your entire product catalog. Rate limiting prevents bulk extraction.
3. **Resource exhaustion DoS** - Attacker floods expensive endpoints (ML inference, report generation) to consume CPU/memory.

What we're NOT protecting against (out of scope):
- **Network layer DDoS** - Use Cloudflare or AWS Shield for volumetric attacks (100+ Gbps). Application-layer rate limiting can't handle this volume.
- **Sophisticated bot farms** - If attackers control thousands of residential IPs with real browsers, rate limiting alone won't stop them. Need CAPTCHA or behavioral analysis.
- **Internal threats** - Authenticated users with valid credentials who abuse APIs. Requires different monitoring and response.

### Defense Layers

In the order in which `LayeredDefense.evaluate()` in `src/fastapi_420/defense/layers.py` checks them:
```
Layer 3: Circuit Breaker (DDoS protection)
    ↓
  Counts: requests of everyone to all endpoints
  Purpose: Protect entire API when under massive attack
  Example: 10 million requests/minute from botnet
    ↓
Layer 1: Per-User Per-Endpoint (most specific)
  Counts: requests of one user or address to POST:/api/upload
  Purpose: Stop individual user abuse
  Example: User makes 100 requests/sec to upload endpoint
    together with
Layer 2: Per-Endpoint Global (endpoint protection)
  Counts: requests of everyone to POST:/api/upload
  Purpose: Prevent endpoint overload from distributed sources
  Example: 1000 different users each making 10 requests/sec
```

**Why layers 1 and 2 are decided together:**
Layer 2 is one budget for all clients. With a route limit of 10/minute and the default multiplier of 10, everyone together gets 100 requests per minute. If a request were counted there although layer 1 rejects it, one client could send 100 requests, have 90 of them rejected by its own limit, and leave nothing for anyone else. The other way round, a full layer 2 would use up the limits of clients that get nothing for it. Decided in one step, a request counts in both layers or in neither. If both are full, the client is told about its own limit.

**Why layer 3 comes first:**
It is the only one that can say no without asking the storage. It is also the only one that counts a request which another layer then rejects, because it measures how much arrives, not how much is served.

**Why multiple layers?**
Each layer addresses different traffic. When Fortnite reached 3.4 million concurrent players in February 2018, the proxy in front of its account service was saturated and [signing in was mostly blocked](https://www.fortnite.com/news/postmortem-of-service-outage-at-3-4m-ccu). No attacker was involved, and a limit per user would not have changed anything, because no single player sent too much; there were simply too many players. A limit for the endpoint as a whole makes some of them wait, so that it keeps working for the others.

## Storage Strategy

### Memory Storage (Single Instance)

**What we store:**
- Window counters: `Dict[str, WindowEntry]` with keys like `ratelimit:v1:user:middleware:GET:/items/{item_id}:203.0.113.7:60:200:29966375`
- Token bucket states: `Dict[str, TokenBucketState]` with the same keys without the last part
- Both in an OrderedDict. When there are more than `max_keys` entries, the ones that were not used for the longest time are dropped, so a client that is blocked and keeps trying stays blocked

The parts of a key are prefix, version, layer, source of the limit, method and route template, owner of the budget, window in seconds, requests per window, and the number of the current window. A request with `HEAD` counts under `GET`, because the route for `GET` answers it. The source and the number of requests keep limits apart: a middleware limit of 200/minute and a decorator limit of 100/minute on the same route each have a counter of their own. Limits with the same source and the same rule share one, and [a request counts in it once](#several-limits-one-decision). Routes that share the default rules of a `ScopedRateLimiter` have its prefix in place of the method and the template, as in `ratelimit:v1:user:scoped:/auth:203.0.113.7:60:5:29966375`. A route or an owner with more than 128 characters is replaced by its hash, because clients choose most of that text and should not choose how much memory it takes.

**Why this storage:**
Simplicity and speed. In-memory access is microseconds vs Redis milliseconds. Perfect for development, testing, or single-instance APIs that don't need distributed state.

**Schema design from** `src/fastapi_420/storage/memory.py`:
```python
@dataclass
class WindowEntry:
    count: int = 0                    # Requests in this window
    window_start: int = 0             # Unix timestamp / window_seconds
    expires_at: float = 0.0           # When to delete this entry
```

**Limitations:**
- Lost on restart (no persistence)
- Doesn't scale horizontally (can't share state between servers)
- Max memory usage: `max_keys * ~350 bytes` = 35MB for the default of 100k keys. A client has two of them with the sliding window, one for each window

### Redis Storage (Distributed)

**What we store:**
- Sliding window: Two keys per client per window: `key:current_window` and `key:previous_window`
- Token bucket: Hash `key:bucket` with fields {tokens, last_refill, capacity, refill_rate}
- Lua scripts, called by their hash with EVALSHA. redis-py loads a script when Redis does not have it, on first use and again after a restart

**Why this storage:**
Production deployments run multiple API servers behind a load balancer. They need shared rate limit state. If Server A allows 50 requests and Server B allows 50, that's 100 total when the limit is 100. Redis provides the single source of truth.

**Schema design from** `src/fastapi_420/storage/lua/sliding_window.lua`:
```lua
local current_key = key .. ":" .. current_window
local previous_key = key .. ":" .. previous_window

local current_count = tonumber(redis.call('GET', current_key)) or 0
local previous_count = tonumber(redis.call('GET', previous_key)) or 0
```

Every key expires. A window is kept for two window lengths, because the next one still needs it. A bucket is kept for as long as it takes to fill up, `capacity / refill_rate` seconds, because after that it is full again and does not need to be remembered. For a limit of 100/day that is a day.

**Performance characteristics:**
- Latency: 0.2ms for a check with Redis on the same machine. Otherwise add the round trip on your network
- Memory: ~160 bytes per window, 1M keys = 160MB. ~280 bytes per token bucket

## Configuration

### Environment Variables

From the settings classes in `src/fastapi_420/config.py`:
```bash
RATELIMIT_ENABLED=true                  # Master switch, false allows everything
RATELIMIT_ALGORITHM=sliding_window      # sliding_window|token_bucket|fixed_window
RATELIMIT_DEFAULT_LIMIT=100/minute      # Used by the middleware when it gets no limit
RATELIMIT_FAIL_OPEN=true                # Allow requests if storage fails
RATELIMIT_KEY_PREFIX=myapp              # Name of the app in Redis, ratelimit if you do not set it
RATELIMIT_INCLUDE_HEADERS=true          # Add RateLimit-* headers, false leaves only Retry-After
RATELIMIT_LOG_VIOLATIONS=true           # Log when limits exceeded

# Storage
RATELIMIT_REDIS_URL=redis://localhost:6767/0   # If set, use Redis; else memory
RATELIMIT_REDIS_MAX_CONNECTIONS=100            # Connection pool size
RATELIMIT_REDIS_SOCKET_TIMEOUT=3               # Seconds to wait for Redis, and for a free connection
RATELIMIT_REDIS_RETRY_INTERVAL=5               # Seconds to leave Redis alone when it is down
RATELIMIT_FALLBACK_TO_MEMORY=true              # Count in memory while Redis is down
RATELIMIT_MEMORY_MAX_KEYS=100000               # LRU eviction threshold

# Fingerprinting
RATELIMIT_FP_LEVEL=normal                      # strict|normal|relaxed|custom
# RATELIMIT_FP_USE_USER_AGENT=false            # Changes one component of the level, like every USE_* setting
# RATELIMIT_FP_TRUST_X_FORWARDED_FOR=true      # Behind a proxy you need both: this one reads the client address from the header
# RATELIMIT_FP_TRUSTED_PROXIES='["10.0.0.0/8"]' # and this one says whose header counts. If it is empty, the header counts from anyone
RATELIMIT_FP_JWT_SECRET=                       # Key to check JWTs with, empty means nobody is verified
RATELIMIT_FP_IP_LIMIT_MULTIPLIER=1             # How many times a rule one address may use

# Defense
RATELIMIT_DEFENSE_ENABLED=false                # true switches on endpoint limits and the circuit breaker, which the others belong to
RATELIMIT_DEFENSE_ENDPOINT_LIMIT_MULTIPLIER=10 # How many times a rule all clients together may use
RATELIMIT_DEFENSE_ENDPOINT_LIMITS='{"GET:/search": ["2000/minute"]}' # Endpoints for which you set that limit yourself
RATELIMIT_DEFENSE_MODE=adaptive                # Who passes an open circuit: adaptive|lockdown, or disabled
RATELIMIT_DEFENSE_CIRCUIT_THRESHOLD=10000      # Requests per window that open the circuit
RATELIMIT_DEFENSE_CIRCUIT_WINDOW=60            # Seconds in that window
RATELIMIT_DEFENSE_CIRCUIT_RECOVERY_TIME=30     # Seconds it stays open, at least until the window ends
```

### Configuration Strategy

**Development:**
Use defaults with memory storage. Override via `.env` file in project root. Settings loaded by `get_settings()` in `src/fastapi_420/config.py`:
```python
@lru_cache
def get_settings() -> RateLimiterSettings:
    return RateLimiterSettings()  # Auto-loads from .env
```

**Production:**
Set environment variables in container orchestration (Kubernetes ConfigMap, Docker Compose, systemd). The `@lru_cache` decorator ensures settings load only once per process.

All four settings classes read the environment when `RateLimiterSettings` is created. That is not self-evident for the nested ones, see [Loading Config](./03-IMPLEMENTATION.md#loading-config).

**Validation:**
Pydantic validates settings at startup. Invalid values cause immediate failure with clear error messages, and so does an argument that is not a setting. See `RateLimiterSettings` in `src/fastapi_420/config.py`:
```python
@field_validator("DEFAULT_LIMIT", "DEFAULT_LIMITS")
@classmethod
def validate_limits(cls, limits: str | list[str]) -> str | list[str]:
    for limit in [limits] if isinstance(limits, str) else limits:
        RateLimitRule.parse(limit)  # Raises if invalid
    return limits
```

An environment variable that is not a setting is no error, because another program can have variables with the same prefix. But it is most likely a typo, and then a limit stays at its default. So `RateLimiterSettings.settings_customise_sources()` compares the names of all `RATELIMIT_` variables with the settings and logs a warning for each one that nothing reads.

Some settings are valid and still do nothing, because another one is missing: `TRUSTED_PROXIES` without `TRUST_X_FORWARDED_FOR`, any `RATELIMIT_DEFENSE_` variable without `RATELIMIT_DEFENSE_ENABLED`, `JWT_ALGORITHMS` without `JWT_SECRET`, a level like `strict` without `IP_LIMIT_MULTIPLIER`, and any `RATELIMIT_REDIS_` variable without `RATELIMIT_REDIS_URL`. The last one hurts most. The app works, every worker counts in its own memory, and with four workers each limit is four times as high. Each of these cases has a warning in the log as well.

## Performance Considerations

### Bottlenecks

Where this system gets slow under load:

1. **Redis network latency** - Every rate limit check is one Redis call, however many rules it has. At 5ms latency, max throughput is 200 requests/sec per connection. Solution: Connection pooling (default 100 connections = 20k requests/sec). When all connections are busy, a check waits for one, and after `REDIS_SOCKET_TIMEOUT` the request is [rejected](#recovery-mechanisms).

2. **Flood protection** - With `RATELIMIT_DEFENSE_ENABLED=true` a check takes three Redis calls instead of one, because the circuit breaker reads its counter and adds to it. Only the first limit of a request does that.

3. **Lua script compilation** - First execution of a Lua script requires compilation. Subsequent calls use EVALSHA with cached script hash. See `RedisStorage._get_session()` in `src/fastapi_420/storage/redis_backend.py` for how the scripts are registered.

4. **Route matching** - Middleware runs before the router, so `_find_way()` in `src/fastapi_420/endpoints.py` matches the request against the routes of the app once more. The cost grows with the number of routes. With 300 routes it measured about 0.3 ms, one to two times what the router itself needs. The answer stays in `request.scope`, so a second limit on the same route does not pay for it again.

### Optimizations

What we did to make it faster:

- **Registered Lua scripts**: A request sends the 40-character hash of a script (EVALSHA) instead of the script itself (EVAL).
- **Atomic operations**: Single Redis call per rate limit check instead of get-increment-set sequence. Eliminates race conditions and reduces network round trips.
- **Connection pooling**: Redis connection pool reuses connections (`RedisStorage._get_session()`). A new connection costs at least one more round trip.

Benchmark results for one process, in an app with 20 routes and 50 requests in parallel:

| Storage | Checks/sec with one or two rules | With flood protection |
|---------|----------------------------------|-----------------------|
| Memory | 20,000 | 16,000 |
| Redis on the same machine | 9,000 and 8,000 | 5,000 and 4,000 |

In memory, almost half of the time is route matching. With Redis 50ms away, 100 connections cannot do more than 100 / 0.05 = 2,000 checks/sec.

### Scalability

**Vertical scaling:**
Add more CPU cores to API servers and run one process per core. A check is CPU-bound with both storages, Redis only adds waiting time that other requests can use. With memory storage every process counts for itself, so more than one process needs Redis.

**Horizontal scaling:**
Add more API servers behind load balancer. Memory storage DOES NOT scale horizontally (each server has independent state). Redis storage scales perfectly (shared state).

For >100k requests/sec:
- Give each service or region its own Redis. A limit then counts per service or region. Redis Cluster is not supported, see [Deployment Architecture](#deployment-architecture)
- Write a custom storage backend. Subclass `BaseStorage`, implement `_count()` and the rest of the `StorageBackend` protocol, and pass an instance to `RateLimiter(storage=...)`

## Design Decisions

### Decision 1: Sliding Window as Default Algorithm

**What we chose:**
Sliding window counter with weighted interpolation between fixed windows.

**Alternatives considered:**
- **True sliding window** (store all timestamps): Rejected because O(n) memory per client where n = limit. A 1000/hour limit requires storing 1000 timestamps. Current approach uses O(1) memory (two counters).
- **Fixed window**: Rejected because of boundary burst problem. Attackers can make 2x limit by timing requests at window edges.
- **Token bucket**: Considered but sliding window is easier to explain. "100 per minute" is clearer than "100 tokens with 1.67/second refill rate."

**Trade-offs:**
- Gained: Constant memory, and only a few requests too many at a window edge
- Lost: It is an estimate. A client that times its requests can get up to twice the limit through in one window length, see [ALGORITHMS.md](./ALGORITHMS.md#how-accurate-the-sliding-window-is). Slightly more complex than fixed window

`SlidingWindowAlgorithm` in `src/fastapi_420/algorithms/sliding_window.py` hands the counting to the storage. The formula is in `storage/lua/sliding_window.lua` for Redis and in `MemoryStorage._check_sliding_window()` for memory.

### Decision 2: HTTP 420 Instead of 429

**What we chose:**
Return HTTP 420 "Enhance Your Calm" for rate limit violations.

**Alternatives considered:**
- **HTTP 429**: The registered code for this. Rejected because 420 is the point of this project: memorable, and easy to tell apart in logs
- **HTTP 503**: Service Unavailable, rejected because it implies the server is broken, not that the client is too fast

**Trade-offs:**
- Gained: Distinctive, friendly message, easy to grep logs for "420"
- Lost: Not IANA-registered. Clients treat it like a 400, and libraries that wait and retry after a 429 do not do so here

`EnhanceYourCalm` in `src/fastapi_420/exceptions.py` still includes standard headers (Retry-After, RateLimit-*) for compatibility.

### Decision 3: Three-Layer Defense

**What we chose:**
Per-user, per-endpoint, and global circuit breaker layers that all must pass. The last two are off by default.

**Alternatives considered:**
- **Single layer (per-user only)**: Rejected because distributed attacks bypass it
- **Two layers (per-user + global)**: Considered but doesn't protect individual endpoints from being overwhelmed while overall traffic is fine
- **On by default**: Rejected because the shared layers can lock out innocent users, and only you know how many requests your API can take. The default threshold is 10,000 requests per minute. An API that gets 170 per second on a normal day would reject everyone who is not signed in

**Trade-offs:**
- Gained: Comprehensive protection against different attack types
- Lost: Higher latency (3 Redis calls instead of 1), more complex configuration

See `LayeredDefense.evaluate()` in `src/fastapi_420/defense/layers.py`. An open circuit ends the check before anything is counted.

## Deployment Architecture

In production, this typically runs as:
```
┌──────────────────────────────────────────────────────┐
│                   Load Balancer                      │
│              (AWS ALB / Nginx / Cloudflare)          │
└───────────┬────────────────────┬─────────────────────┘
            │                    │
            ▼                    ▼
┌─────────────────┐    ┌─────────────────┐
│  API Server 1   │    │  API Server 2   │    (N servers)
│  FastAPI +      │    │  FastAPI +      │
│  Rate Limiter   │    │  Rate Limiter   │
└────────┬────────┘    └────────┬────────┘
         │                      │
         └──────────┬───────────┘
                    ▼
         ┌─────────────────────┐      ┌─────────────────────┐
         │   Redis primary     │ ───▶ │   Redis replica     │
         │  (Shared state)     │      │   (Failover)        │
         └─────────────────────┘      └─────────────────────┘
```

**Components:**
- **Load Balancer**: Distributes traffic, SSL termination, sets X-Forwarded-For header. Its address belongs in `TRUSTED_PROXIES`.
- **API Servers**: Run FastAPI with rate limiting middleware, 4-8 instances typical
- **Redis primary**: Holds every counter. `RATELIMIT_REDIS_URL` is one address and has to lead to the current primary.
- **Redis replica**: Has a copy of the counters and takes over when the primary fails. Something has to move the address then: the endpoint of a managed Redis, a TCP proxy, or a DNS name that your failover tool (Redis Sentinel, for example) updates. The replica does not have the Lua scripts, so the first checks after a failover load them.

**Redis Cluster does not work.** A cluster divides its keys into slots and gives each primary a part of them. The limiter talks to one address, and its scripts add the number of the window to the key themselves (`key .. ":" .. current_window`), so the counter can belong to a different node than the one that runs the script. What happens then depends on the route:

| Route | On the node with the slot of the key | On every other node |
|-------|--------------------------------------|---------------------|
| `/items`, one rule | Works in some windows, and fails in others with `Script attempted to access a non local key in a cluster node` | `MOVED` |
| `/items`, several rules | `Keys in request don't hash to the same slot` | `Keys in request don't hash to the same slot` |
| `/items/{item_id}` | Works | `MOVED` |

Do not let the last line fool you. If a key contains braces, Redis only hashes what is between them and calls that a hash tag. In the keys of `/items/{item_id}` that is `item_id`, so all counters of the route are in one slot, for every client, rule and window. If you try the limiter with such a route and happen to use the right node, everything looks fine. On the other nodes the same route fails with every request, and a route without a parameter is not reliable on any node.

Supporting a cluster takes three changes together: the `RedisCluster` client, a hash tag in the key so that all counters of a request are on one node, and passing every key to the script in `KEYS`. The client is a good tag, as in `{203.0.113.7}`, except with the flood protection, which adds a counter that all clients share. It has to come before the route, because only the first pair of braces counts.

**Infrastructure:**
Each API server: 2 vCPU, 4GB RAM, runs in Docker container
Redis: 4GB RAM, persistence enabled, replica for failover

## Error Handling Strategy

### Error Types

1. **Storage failures** - Redis is down, hangs, is out of memory or refuses writes because it is a replica. The storage turns all of these into a `StorageError`, and `RateLimiter._ask_storage()` in `src/fastapi_420/limiter.py` goes around it: count in memory if `FALLBACK_TO_MEMORY=true`, otherwise follow `FAIL_OPEN`. The log names the host and port of the Redis, never the URL, because the URL contains the password.

2. **Too few connections** - Redis works, but every connection to it is in use. The storage raises a `StorageBusyError`, and `_ask_storage()` rejects the request. That is not an outage, see below.

3. **Invalid configuration** - Malformed rate limit strings like "abc/minute", a hostname in `TRUSTED_PROXIES`, a misspelled argument like `default_limit`, a public key in `JWT_SECRET` while `JWT_ALGORITHMS` says `HS256`, or a path or key that no request can match, like `/items/*` or `get:/items`. The settings, the decorator, the dependencies and the middleware check what they get when they are created, and the application doesn't start. The server creates a middleware when it starts the app, so uvicorn has to run with `--lifespan on`. By default it takes any error at that point for an app without a lifespan, starts anyway and answers every request with a 500.

4. **Race conditions** - Multiple requests trying to increment the same counter simultaneously. Prevented by Lua scripts which execute atomically in Redis, and in memory by never waiting for anything between looking at a counter and changing it.

### Recovery Mechanisms

**Redis unavailable, at startup or later:**
- Detection: A call to Redis fails or takes longer than `REDIS_SOCKET_TIMEOUT` (3 seconds). There is no health check before a check, because it would double the traffic and prove nothing about the next call
- Response: Log "Rate limit storage is unavailable" once, with what happens now (counting in memory, allowing all requests, or rejecting all requests) and what Redis said
- Recovery: For `REDIS_RETRY_INTERVAL` (5 seconds) no request touches Redis. Then one request tries it again, while the others still go around it. If it works, the log says "Rate limit storage is available again" and every request uses Redis

A Redis that hangs is worse than one that is gone, because every call to it waits for the timeout. That is why requests stop asking. After the first timeout only one request per interval and process is slow, not all of them.

It is also why the timeout does not have to be short, and a short one has a price. The timeout is a timer in the event loop of your app. If an `async def` endpoint blocks the loop for two seconds with a synchronous call, the answer of Redis arrives in the meantime, but the timer runs out before anyone reads it. With a timeout of one second, that would count as an outage and give every client a second limit in memory. `test_blocked_loop_is_not_taken_for_an_outage` in `tests/test_event_loop.py` blocks the loop at exactly that moment. If you set `REDIS_SOCKET_TIMEOUT` to 1, the test fails.

While Redis is down, each process counts for itself and starts from zero. With four workers a client can get up to four times its limit, and once more when Redis comes back. That is the price for staying available. If it is too high, set `FALLBACK_TO_MEMORY=false` and `FAIL_OPEN=false`, and the API answers with an error for as long as Redis is down.

**All connections to Redis are in use:**
- Detection: A request gets its connection after more than `REDIS_SOCKET_TIMEOUT`, and no other call has failed while it was waiting. If one has, Redis is the problem, and the request takes part in the outage above
- Response: Reject the request with HTTP 420, "API is under heavy load", and `Retry-After` set to the timeout. Log "Rate limit storage is too busy" once per `REDIS_RETRY_INTERVAL`
- Recovery: The next request that gets a connection in time is counted as usual

`FALLBACK_TO_MEMORY` and `FAIL_OPEN` have no say in this. Counting the request in memory would give its client a second budget while the first one still counts in Redis. Allowing it would be worse: whoever sends enough requests at once to keep all connections busy could get past every limit.

This only works while the pool is the smaller number. If Redis itself runs out of connections (`maxclients`), it closes every new one without an answer. From here that looks like an outage, and requests are counted in memory although Redis works. So `REDIS_MAX_CONNECTIONS`, times the workers, times the limiters in each of them, has to stay below `maxclients`.

**Redis restarted or failed over:**
- Detection: Redis answers `NOSCRIPT`, because its script cache is empty
- Response: redis-py loads the script again and repeats the call. The client does not notice

**Circuit breaker tripped:**
- Detection: Global request count reaches threshold
- Response: Reject most traffic, allow authenticated users (adaptive mode)
- Recovery: After `CIRCUIT_RECOVERY_TIME` seconds, and not before the window ends, close if the count of the new window is below the threshold, otherwise stay open

## Extensibility

### Where to Add Features

Want to add a new algorithm (e.g., leaky bucket)?

1. Create `src/fastapi_420/algorithms/leaky_bucket.py` with a subclass of `StorageAlgorithm`
2. Add to the map in `create_algorithm()` in `src/fastapi_420/algorithms/__init__.py`
3. Update `Algorithm` enum in `src/fastapi_420/types.py`
4. Teach the storage backends to count that way: a script in `src/fastapi_420/storage/lua/` that is named like the enum value, and a method next to `MemoryStorage._check_token_bucket()` that `MemoryStorage._count()` calls. Then `check_all()` works without another line
5. Write tests in `tests/test_algorithms.py`. The `storage` fixture runs them on both backends

An algorithm that counts by itself, without help from the storage, subclasses `BaseAlgorithm` and writes `check_all()`. It gets every budget of a request at once, because it has to [decide about them together](#several-limits-one-decision). A route with two rules has two, and with the flood protection even a single rule has two.

Want to add geolocation-based blocking?

1. Extend `FingerprintData` in `src/fastapi_420/types.py` with `country_code` field
2. Add geo lookup in `CompositeFingerprinter.extract()` in `src/fastapi_420/fingerprinting/composite.py`
3. Add blocking logic at the start of `LayeredDefense.evaluate()` in `src/fastapi_420/defense/layers.py`. It runs for every limit once the flood protection is on

## Limitations

Current architectural limitations:

1. **No shared circuit state** - With Redis all servers count together, so the threshold holds for all of them. But each process finds out by itself that it is reached, and there is no way to open or close the circuit everywhere at once. With memory storage even the count is per process, so ten servers let ten times the threshold through. Fix requires: Shared circuit state in Redis.

2. **No adaptive rate limits** - Limits are static, don't adjust based on system load. Under heavy load, might want to reduce limits automatically. Fix requires: Monitor system metrics (CPU, memory) and dynamically calculate limits.

3. **No request cost weighting** - All requests count as 1. A request that does heavy computation should count more. Fix requires: Add `cost` parameter to `limiter.check()`, multiply count by cost.

4. **No limit for WebSocket connections** - `BaseHTTPMiddleware` hands them on, and the decorator and the dependencies need a `Request`. Fix requires: A middleware that also handles the ASGI scope `websocket`, and a way to tell the client why its connection was closed, because there is no status code 420 for that.

These are not bugs, they're conscious tradeoffs. Fixing them would require significant additional complexity.

## Comparison to Similar Systems

### vs. SlowAPI (Flask-Limiter port)

How we're different:
- Asynchronous Redis calls. SlowAPI also has async endpoints, but the `limits` library behind it is called synchronously, so the event loop waits for Redis
- Built-in flood protection. With SlowAPI you can write a limit for all clients together yourself, with a key function that returns the same value for everyone
- Token bucket. SlowAPI has fixed window, moving window and sliding window counter instead

Why we made different choices:
SlowAPI brings the interface of Flask-Limiter to Starlette and FastAPI and leaves the counting to `limits`, which supports more storages than Redis and memory. This project only knows those two, but controls every step from the request to the Lua script. For learning, that is the better trade.

### vs. Upstash Rate Limit (serverless-first)

How we're different:
- Self-hosted Redis vs Upstash cloud service
- Middleware-based vs edge function integration
- Per-server vs globally distributed state

Why we made different choices:
Upstash optimizes for serverless edge deployments (Vercel, Cloudflare Workers). This project targets traditional server deployments with more control over infrastructure.

## Key Files Reference

Quick map of where to find things:

- `src/fastapi_420/limiter.py` - Main orchestrator, start here to understand flow
- `src/fastapi_420/budgets.py` - Whose limit a request uses
- `src/fastapi_420/endpoints.py` - Which route a request counts against
- `src/fastapi_420/options.py` - Which limits, paths and keys are refused
- `src/fastapi_420/middleware.py` - ASGI integration, how it hooks into FastAPI
- `src/fastapi_420/algorithms/sliding_window.py` - Recommended default algorithm
- `src/fastapi_420/storage/base.py` - What every storage backend can do
- `src/fastapi_420/storage/redis_backend.py` - Production storage backend
- `src/fastapi_420/storage/lua/` - Atomic Lua scripts for Redis
- `src/fastapi_420/defense/layers.py` - Three-layer protection system
- `src/fastapi_420/fingerprinting/composite.py` - Client identification
- `src/fastapi_420/config.py` - All configuration with validation
- `examples/app.py` - Complete working example

## Next Steps

Now that you understand the architecture:
1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for detailed code walkthrough showing how each component is built
2. Try modifying `examples/app.py` to add custom rate limits on new endpoints
