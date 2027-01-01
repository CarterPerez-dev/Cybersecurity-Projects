# Extension Challenges

You've built the base project. Now make it yours by extending it with new features.

These challenges are ordered by difficulty. Start with the easier ones to build confidence, then tackle the harder ones when you want to dive deeper.

## Easy Challenges

### Challenge 1: Add Custom Rate Limit Headers

**What to build:**
Add custom headers to rate limit responses beyond the standard RateLimit-* headers. Include headers like X-RateLimit-Policy (which rule was hit) and X-RateLimit-Scope (user/endpoint/global).

**Why it's useful:**
Debugging and client-side logic. Clients can see exactly which limit they hit and adjust behavior accordingly. If they hit the per-endpoint limit vs per-user limit, they know whether to slow down across all endpoints or just the current one.

**What you'll learn:**
- Modifying the RateLimitResult data structure
- Adding information to HTTP responses via middleware
- Debugging rate limiting behavior

**Hints:**
- Look at `RateLimitResult` in `src/fastapi_420/types.py`. Add new fields for policy name and scope.
- Modify its `headers` property to include your new headers.
- Test it by making requests and checking response headers: `curl -i localhost:8000/api/test`

**Test it works:**
```bash
curl -i http://localhost:8000/api/test
# Should see:
# RateLimit-Limit: 100
# RateLimit-Remaining: 99
# X-RateLimit-Policy: default
# X-RateLimit-Scope: user
```

### Challenge 2: Add Endpoint-Specific Limits via Decorator

**What to build:**
Create a decorator that applies different limits to different endpoints without using middleware configuration. Allow developers to write `@rate_limit("10/minute", "100/hour")` directly on route functions.

**Why it's useful:**
More explicit than middleware configuration. Developers see limits directly in code next to the endpoint. Easier to maintain because limits live with the code they protect.

**What you'll learn:**
- Python decorators with parameters
- Preserving function metadata with functools.wraps
- Integrating with FastAPI's dependency injection system

**Hints:**
- Study the existing decorator, `RateLimiter.limit()` in `src/fastapi_420/limiter.py`
- The challenge is making it work without passing request explicitly. Use FastAPI's Depends() to inject request.
- Don't forget to call `functools.wraps(func)` to preserve the original function's name and docstring.

**Test it works:**
```python
@app.get("/custom")
@rate_limit("5/minute")
async def custom_endpoint():
    return {"limited": True}

# Make 5 requests, should work
# 6th request should return HTTP 420
```

### Challenge 3: Add Redis Key Prefix Per Environment

**What to build:**
Automatically prefix Redis keys with environment name (dev/staging/prod) so different environments can share a Redis instance without key collisions.

**Why it's useful:**
Cost savings. Instead of running 3 separate Redis instances, run one with namespaced keys. Development keys don't interfere with production keys.

**What you'll learn:**
- Redis key design patterns
- Environment-based configuration
- Key namespacing strategies

**Hints:**
- Modify `RateLimitKey.build()` in `src/fastapi_420/types.py` to include environment prefix
- Get environment from settings: `settings.ENVIRONMENT`. The keys are built in `build_budgets()` in `src/fastapi_420/budgets.py` and in `CircuitBreaker.from_settings()` in `src/fastapi_420/defense/circuit_breaker.py`
- Result should be: `dev:ratelimit:v1:user:...` instead of `ratelimit:v1:user:...`

**Test it works:**
```bash
# Set environment
export RATELIMIT_ENVIRONMENT=staging

# Start app, make requests
# Check Redis keys
redis-cli keys "*"
# Should see: staging:ratelimit:v1:user:...
```

## Intermediate Challenges

### Challenge 4: Implement Request Cost Weighting

**What to build:**
Allow different requests to consume different amounts of rate limit "budget." A simple GET might cost 1 point, while an expensive report generation costs 10 points. Clients with 100 points/minute can make 100 simple requests or 10 expensive ones.

**Real world application:**
OpenAI's API uses this pattern. Its [limits](https://developers.openai.com/api/docs/guides/rate-limits) count tokens per minute as well as requests per minute, so one long prompt can use up as much of the budget as many short ones. Same concept applies to APIs where some endpoints are computationally expensive.

**What you'll learn:**
- Extending rate limiting beyond simple request counting
- Designing flexible APIs that account for resource consumption
- Balancing simplicity with power

**Implementation approach:**

1. **Add cost parameter to check method**
   - Files to create: None (modify existing)
   - Functions to modify: `RateLimiter.check()` in `src/fastapi_420/limiter.py`, `charge()` in `src/fastapi_420/budgets.py`, `StorageAlgorithm.check_all()` in `src/fastapi_420/algorithms/base.py`, `BaseStorage.check_all()` in `src/fastapi_420/storage/base.py`

2. **Multiply counter by cost**
   - Pass cost to the Lua scripts and to `MemoryStorage._check_window()`, as one more number of each counter
   - The token bucket is almost done. Its counters already say how many tokens a request takes, `BaseStorage.check_all()` just always passes 1
   - Compare before you count: a request fits if `weighted_count + cost <= limit`

3. **Test edge cases:**
   - What if cost=0? (Free requests)
   - What if cost=1000 but limit is 100? (Single request exhausts limit)
   - What if cost is negative? (Should reject as invalid)

**Hints:**
- Start by adding an optional `cost: int = 1` parameter to `limiter.check()`
- In the Lua script, change `redis.call('INCR', counter.key)` to `redis.call('INCRBY', counter.key, counter.cost)`
- For testing, create endpoints with different costs: `/cheap` (cost=1), `/expensive` (cost=10)

**Extra credit:**
Make cost configurable per endpoint via decorator: `@limiter.limit("100/minute", cost=5)`

### Challenge 5: Add CAPTCHA Challenge for Suspicious Clients

**What to build:**
When a client hits rate limits repeatedly, instead of blocking them completely, return a CAPTCHA challenge. If they solve it, allow the request through. Track CAPTCHA success rate per client.

**Real world application:**
Cloudflare's [Managed Challenge](https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/) works this way. A firewall or rate limiting rule can answer with a challenge page instead of a hard block, and most people pass it without having to do anything. Reduces false positives (blocking legitimate users) while still stopping bots.

**What you'll learn:**
- Integrating third-party services (hCaptcha, reCAPTCHA)
- Progressive enforcement strategies
- Balancing security with user experience

**Implementation approach:**

1. **Track violation count per client**
   - Add counter: "violations:{identifier}" in Redis
   - Increment on rate limit exceeded
   - Reset on successful CAPTCHA

2. **Return CAPTCHA challenge instead of 420**
   - When violations > threshold (e.g., 3), return HTTP 429 with CAPTCHA challenge
   - Response body includes CAPTCHA site key
   - Client solves CAPTCHA, submits solution token

3. **Validate CAPTCHA solution**
   - New endpoint: POST /verify-captcha
   - Validate token with CAPTCHA API
   - If valid, grant temporary bypass (store token in Redis with expiration)

4. **Bypass rate limit with valid CAPTCHA**
   - Check for CAPTCHA bypass token in fingerprint extraction
   - If present and valid, skip rate limit check

**Hints:**
- Use hCaptcha (its API is compatible with reCAPTCHA, so you can switch later)
- Store bypass tokens with 5-minute expiration
- Track CAPTCHA solve rate: `captcha_solved / captcha_presented`

**Testing:**
Can't easily test CAPTCHA in automated tests. Instead:
1. Create mock CAPTCHA verifier that always returns true
2. Inject mock in test environment
3. In production, use real hCaptcha API

### Challenge 6: Implement Geolocation-Based Rate Limits

**What to build:**
Apply different rate limits based on client geographic location. Stricter limits for regions with high bot activity (e.g., limit clients from certain countries to 10/minute vs 100/minute for domestic traffic).

**Real world application:**
E-commerce sites often see bot traffic primarily from certain regions. Applying regional limits reduces fraud without impacting legitimate international customers.

**What you'll learn:**
- IP geolocation databases (MaxMind GeoIP2)
- Policy-based rate limiting
- Geographic discrimination considerations (be careful with this)

**Implementation approach:**

1. **Add geolocation lookup**
   - Library: `geoip2` with MaxMind database
   - On fingerprint extraction, lookup IP address
   - Add country code to FingerprintData

2. **Define geo-based policies**
   - Config: `GEO_LIMITS = {"US": "100/minute", "CN": "10/minute", "default": "50/minute"}`
   - Load from environment or config file

3. **Apply policy at rate limit check**
   - In `RateLimiter._check_rate_limits()`, once the fingerprint is there, check client's country code
   - Select appropriate limit from GEO_LIMITS
   - Fall back to default if country not configured

4. **Monitor and adjust**
   - Log rate limit violations by country
   - Dashboard showing requests/violations per region

**Hints:**
- MaxMind GeoLite2 database is free but requires registration
- Cache geo lookups (IP to country mapping doesn't change frequently)
- Consider privacy implications. Logging IP addresses with country codes might be PII in some jurisdictions.

**Ethical considerations:**
Geo-based limiting can be discriminatory. Only use it for legitimate security purposes. Document why certain regions have stricter limits. Consider offering CAPTCHA challenge instead of hard blocking.

## Advanced Challenges

### Challenge 7: Build a Rate Limit Dashboard

**What to build:**
Web dashboard showing real-time rate limiting stats. Metrics include requests/sec, top violators, circuit breaker status, algorithm performance. Built with FastAPI + htmx or React.

**Why this is hard:**
Requires collecting metrics without impacting rate limiting performance. Need efficient aggregation of high-frequency events. Must handle dashboard queries without slowing down rate limit checks.

**What you'll learn:**
- High-performance metrics collection
- Time-series data aggregation
- Building admin dashboards
- WebSocket or Server-Sent Events for real-time updates

**Architecture changes needed:**
```
┌─────────────────┐
│  Rate Limiter   │
│  (existing)     │
└────────┬────────┘
         │
         ├─ Check limit (fast path)
         │
         └─ Emit metrics (async, non-blocking)
                  ↓
         ┌────────────────┐
         │ Metrics Buffer │
         │ (in-memory)    │
         └────────┬───────┘
                  │
         Batch write every 5 seconds
                  ↓
         ┌────────────────┐
         │ Redis TimeSeries│
         │ or InfluxDB     │
         └────────┬───────┘
                  │
                  ↓
         ┌────────────────┐
         │   Dashboard    │
         │   (FastAPI)    │
         └────────────────┘
```

**Implementation steps:**

**Phase 1: Metrics Collection** (3-5 hours)
- Add metrics emitter to rate limiter
- Batch metrics in memory buffer
- Flush to Redis every 5 seconds
- Metrics: requests_total, violations_total, latency_histogram

**Phase 2: Aggregation** (3-5 hours)
- Create background task to aggregate 5-second metrics into 1-minute/1-hour/1-day buckets
- Store in Redis sorted sets: `ZADD metrics:requests:minute:{timestamp} {count} {endpoint}`
- Retention: Keep 5-second data for 10 minutes, 1-minute data for 24 hours, 1-hour data for 30 days

**Phase 3: Dashboard Backend** (4-6 hours)
- FastAPI endpoints:
  - `GET /api/metrics/summary` - Current state (last minute stats)
  - `GET /api/metrics/timeseries?metric=requests&window=1h` - Historical data
  - `GET /api/metrics/top-violators?limit=10` - Clients with most violations
- WebSocket endpoint: `/ws/metrics` - Real-time updates

**Phase 4: Dashboard Frontend** (6-8 hours)
- Chart.js or Recharts for time-series graphs
- Auto-refresh every 5 seconds
- Cards showing: Total requests, Rate limit violations, Circuit breaker status, Top endpoints
- Table of recent violations with client fingerprint (truncated), endpoint, timestamp

**Gotchas:**
- **Don't block rate limit checks**: Metrics collection must be async. Use `asyncio.create_task()` to fire-and-forget.
- **Buffer overflow**: If metrics buffer grows too large (million events), drop oldest or sample.
- **Redis memory**: Time-series data grows fast. Set expiration policies.

**Success criteria:**
Your implementation should:
- [ ] Collect metrics without adding >5ms latency to rate limit checks
- [ ] Display requests/sec updated every 5 seconds
- [ ] Show top 10 rate limit violators with endpoint breakdown
- [ ] Visualize circuit breaker state transitions
- [ ] Handle 10k requests/sec without overloading dashboard backend

### Challenge 8: Implement Distributed Circuit Breaker

**What to build:**
Circuit breaker that shares state across multiple API servers using Redis. When one server trips the circuit, all servers immediately enter the same state. In the current implementation the servers share the number of requests, but each process decides and remembers for itself whether the circuit is open.

**Estimated time:**
2-3 days for full implementation with testing

**Prerequisites:**
You should have completed Challenge 4 (request cost weighting) and Challenge 7 (dashboard) first because understanding metrics is crucial for distributed coordination.

**What you'll learn:**
- Distributed systems coordination
- Redis pub/sub for event propagation
- Eventually consistent state management
- Handling network partitions and race conditions

**Planning this feature:**

Before you code, think through:
- **Consensus**: How do servers agree on circuit state? (Redis as single source of truth)
- **Propagation delay**: Server A trips circuit, how long until Server B knows? (Pub/sub gives ~100ms)
- **Failure modes**: What if Redis connection fails? (Fall back to local circuit breaker)
- **Race conditions**: Multiple servers trying to trip circuit simultaneously (Use Redis SET NX)

**High level architecture:**
```
┌──────────────┐       ┌──────────────┐       ┌──────────────┐
│  Server 1    │       │  Server 2    │       │  Server 3    │
│  Circuit     │       │  Circuit     │       │  Circuit     │
│  Breaker     │       │  Breaker     │       │  Breaker     │
└──────┬───────┘       └──────┬───────┘       └──────┬───────┘
       │                      │                      │
       └──────────────────────┼──────────────────────┘
                              │
                   ┌──────────▼───────────┐
                   │      Redis           │
                   │  Circuit State:      │
                   │  - is_open           │
                   │  - trip_time         │
                   │  - request_count     │
                   │                      │
                   │  Pub/Sub Channel:    │
                   │  circuit:events      │
                   └──────────────────────┘
```

**Implementation phases:**

**Phase 1: Shared State** (6-8 hours)
- Store circuit state in Redis hash: `circuit:state`
- Fields: is_open (0/1), last_trip_time, failure_count, request_count
- Each server reads state before checking thresholds
- Use Redis TTL to auto-reset after recovery_time

**Phase 2: Atomic Tripping** (4-6 hours)
- Use Lua script for atomic trip operation:
```lua
  local threshold = tonumber(ARGV[1])
  local now = ARGV[2]

  if redis.call('HGET', 'circuit:state', 'is_open') == '1' then
      return 0
  end

  local current_count = tonumber(redis.call('GET', 'circuit:requests')) or 0
  if current_count >= threshold then
      redis.call('HSET', 'circuit:state', 'is_open', '1', 'trip_time', now)
      redis.call('PUBLISH', 'circuit:events', 'TRIPPED')
      return 1
  end
  return 0
```
- Only one server successfully trips, others see is_open=1 immediately

**Phase 3: Event Propagation** (5-7 hours)
- Subscribe to Redis pub/sub channel: `circuit:events`
- Events: TRIPPED, CLOSED
- Background task listens for events, updates local cache
- Local cache reduces Redis reads (check local first, Redis if stale)

**Phase 4: Graceful Degradation** (4-6 hours)
- If Redis connection fails, fall back to local circuit breaker
- Log warning: "Distributed circuit breaker unavailable, using local"
- When Redis reconnects, sync local state with distributed state
- Handle case where local circuit is open but distributed is closed (trust distributed)

**Known challenges:**

1. **Clock Skew**
   - Problem: Servers have slightly different clocks. Server A thinks circuit should close at 12:00:30, Server B thinks 12:00:31.
   - Hint: Use Redis TIME command to get server time, not local time. Or use TTL-based expiration instead of timestamp comparison.

2. **Network Partition**
   - Problem: Server C can't reach Redis, falls back to local circuit. Local circuit trips at lower threshold, blocks legitimate traffic.
   - Hint: Add "confidence" metric. If Redis connection is flaky, increase thresholds or disable circuit entirely (fail-open).

3. **Thundering Herd**
   - Problem: Circuit opens, 100 servers all close it again at the same moment after recovery_time, and everything that was held back arrives at once.
   - Hint: Randomize recovery time: `recovery_time ± random(0, 5)` so servers close one after the other.

**Success criteria:**
Your implementation should:
- [ ] Trip circuit across all servers within 500ms of threshold exceeded
- [ ] Sync state even if a server restarts (reads from Redis on startup)
- [ ] Gracefully handle Redis connection failure (fall back to local)
- [ ] Support manual circuit state changes via Redis CLI: `HSET circuit:state is_open 1`
- [ ] Pass load test: 10 servers, 100k requests/sec, circuit trips correctly across all

### Challenge 9: Build Custom Algorithm - Generic Cell Rate Algorithm (GCRA)

**What to build:**
Implement the GCRA algorithm used by ATM networks and some high-performance rate limiters. It lets the same bursts through as a token bucket, but stores a single timestamp per client.

**Estimated time:**
3-4 days including research, implementation, and thorough testing

**Prerequisites:**
Strong understanding of token bucket and sliding window algorithms. Read the GCRA spec before starting.

**What you'll learn:**
- Telecoms network algorithms
- Sub-second precision rate limiting
- Continuous vs discrete time modeling
- Algorithm correctness proofs

**How GCRA works:**

GCRA tracks "Theoretical Arrival Time" (TAT): the moment at which the next request would arrive from a client that sends them at exactly the allowed rate. If request arrives at time T:
```
if T >= TAT:
    TAT = T + 1/rate
    ALLOW
else:
    DENY
```

Without a tolerance there are no bursts at all. With one, a request may be early:
```
if T >= TAT - tolerance:
    TAT = max(TAT, T) + 1/rate
    ALLOW
else:
    DENY
```

For a burst of `limit` requests the tolerance is `(limit - 1) / rate`. The first request of a burst is on time, the second is `1/rate` early, and the last one `(limit - 1)` times that. A tolerance of `limit / rate` lets one request too many through.

**Implementation:**

1. **Create algorithm file**: `src/fastapi_420/algorithms/gcra.py`
2. **Define state**: Store TAT in Redis/memory
3. **Implement the algorithm**:
```python
import math
import time

from fastapi_420.algorithms import BaseAlgorithm
from fastapi_420.types import RateLimitResult, RateLimitRule


class GCRAAlgorithm(BaseAlgorithm):
    async def check_all(self, storage, budgets):
        now = time.time()
        results = {}
        arrivals = {}
        for key, rule in budgets.items():
            tat = await storage.get_gcra_state(key)
            results[key], arrivals[key] = self._check(tat, rule, now)

        # Only a request that fits into every budget counts, and then in all
        if all(result.allowed for result in results.values()):
            for key, tat in arrivals.items():
                await storage.set_gcra_state(key, tat, ttl=math.ceil(tat - now))
        return results

    def _check(self, tat, rule, now):
        interval = rule.window_seconds / rule.requests
        tolerance = (rule.requests - 1) * interval
        tat = max(tat or 0, now)

        # Every added interval rounds a little. Milliseconds are exact enough
        wait = round(tat - tolerance - now, 3)
        if wait > 0:
            return RateLimitResult(
                allowed=False,
                limit=rule.requests,
                remaining=0,
                reset_after=tat - now,
                retry_after=wait,
            ), tat

        tat += interval
        return RateLimitResult(
            allowed=True,
            limit=rule.requests,
            remaining=int(round(rule.requests - (tat - now) / interval, 3)),
            reset_after=tat - now,
        ), tat
```

4. **Add storage methods**: `get_gcra_state()` and `set_gcra_state()` to storage backends. That is enough to try it out, but it is not atomic: two requests can read the same TAT, and both get through
5. **Make it atomic**: Turn the methods into a script `src/fastapi_420/storage/lua/gcra.lua` and a `MemoryStorage._check_gcra()`, like the other algorithms. [Where to Add Features](./02-ARCHITECTURE.md#where-to-add-features) lists the places. After that the storages know the algorithm, so it can be a `StorageAlgorithm` and does not need a `check_all()` of its own any more
6. **Write comprehensive tests**: Edge cases like clock adjustments, very high rates, fractional rates

**Testing strategy:**
```python
import time_machine


async def test_burst_then_steady_rate(storage):
    algo = GCRAAlgorithm()
    rule = RateLimitRule(requests=10, window_seconds=10)  # 1 request per second

    async def send():
        return (await algo.check_all(storage, {"burst": rule}))["burst"]

    with time_machine.travel("2027-01-01", tick=False) as clock:
        # 10 requests at once are the burst
        for _ in range(10):
            assert (await send()).allowed

        # The 11th is one second too early
        denied = await send()
        assert not denied.allowed
        assert denied.retry_after == 1

        # One second later there is room for exactly one more
        clock.shift(1)
        assert (await send()).allowed
        assert not (await send()).allowed


async def test_rejected_requests_do_not_use_up_another_rule(storage):
    algo = GCRAAlgorithm()
    budgets = {
        "minute": RateLimitRule.parse("2/minute"),
        "hour": RateLimitRule.parse("20/hour"),
    }

    with time_machine.travel("2027-01-01", tick=False) as clock:
        for _ in range(100):
            await algo.check_all(storage, budgets)

        clock.shift(60)
        results = await algo.check_all(storage, budgets)
        assert all(result.allowed for result in results.values())


async def test_rounding_does_not_cost_a_request(storage):
    algo = GCRAAlgorithm()
    budgets = {"rounding": RateLimitRule.parse("300/minute")}

    with time_machine.travel("2027-01-01", tick=False):
        for _ in range(300):
            results = await algo.check_all(storage, budgets)
            assert results["rounding"].allowed
```

`time_machine` stops the clock, so the tests do not have to wait and do not depend on how fast the machine is. The second test is the one that shows why the interface is `check_all()`: a loop that stored every TAT right away would pass the other two.

**Compare with token bucket:**
With this tolerance, GCRA and a token bucket with a capacity of `limit` allow and deny the same requests. The difference is the state. A bucket stores how many tokens it has and when that was true, GCRA stores one timestamp that says both.

## Mix and Match

Combine features for bigger projects:

**Project Idea 1: Full Rate Limiting Dashboard with Geo Limits**
- Combine Challenge 7 (Dashboard) + Challenge 6 (Geolocation)
- Add map visualization showing requests by country
- Admin panel to adjust geo limits in real-time
- Result: Production-ready rate limiting with geographic policies

**Project Idea 2: Cost-Weighted Limits with CAPTCHA Bypass**
- Combine Challenge 4 (Cost Weighting) + Challenge 5 (CAPTCHA)
- Expensive operations cost more points
- When points exhausted, offer CAPTCHA to get temporary boost
- Result: Flexible system that allows bursts with verification

## Real World Integration Challenges

### Integrate with Prometheus for Monitoring

**The goal:**
Export rate limiting metrics to Prometheus for visualization in Grafana. Track requests, violations, algorithm latency, storage health.

**What you'll need:**
- prometheus-client library
- Grafana dashboard JSON
- Understanding of metric types (counter, gauge, histogram)

**Implementation plan:**
1. Add prometheus_client to dependencies
2. Create metrics in `src/fastapi_420/metrics.py`:
```python
   from prometheus_client import Counter, Histogram

   requests_total = Counter(
       'ratelimit_requests_total',
       'Total requests checked',
       ['algorithm', 'allowed']
   )

   check_latency = Histogram(
       'ratelimit_check_duration_seconds',
       'Time to check rate limit'
   )
```
3. Instrument code: `requests_total.labels(algorithm='sliding_window', allowed='true').inc()`
4. Expose metrics endpoint: `@app.get("/metrics")` returns `prometheus_client.generate_latest()`
5. Configure Prometheus scrape config, point at `/metrics`

**Watch out for:**
- High cardinality labels (don't include user IDs in labels, use <10 unique values per label)
- Metric name conventions (use underscores, suffix with unit)
- Performance impact (prometheus_client is fast but not free, adds ~1μs per metric update)

### Deploy to Kubernetes

**The goal:**
Run the rate-limited API in Kubernetes with Redis, monitoring, and auto-scaling.

**What you'll learn:**
- Kubernetes deployments and services
- ConfigMaps and Secrets for configuration
- Horizontal Pod Autoscaler
- Redis deployment with persistence

**Steps:**

1. **Create Dockerfile** for API:
```dockerfile
   FROM python:3.14-slim
   WORKDIR /app
   COPY requirements.txt .
   RUN pip install -r requirements.txt
   COPY src/ ./src/
   CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--lifespan", "on"]
```
   With `--lifespan on`, a mistake in the options of a middleware stops the container. Kubernetes then keeps the old pods, instead of replacing them with ones that answer everything with a 500

2. **Kubernetes manifests**:
```yaml
   # redis-deployment.yaml
   apiVersion: apps/v1
   kind: Deployment
   metadata:
     name: redis
   spec:
     replicas: 1
     template:
       spec:
         containers:
         - name: redis
           image: redis:7-alpine
           ports:
           - containerPort: 6379

   # api-deployment.yaml
   apiVersion: apps/v1
   kind: Deployment
   metadata:
     name: api
   spec:
     replicas: 3
     template:
       spec:
         containers:
         - name: api
           image: your-api:latest
           env:
           - name: RATELIMIT_REDIS_URL
             value: "redis://redis:6379"
           ports:
           - containerPort: 8000

   # api-service.yaml
   apiVersion: v1
   kind: Service
   metadata:
     name: api
   spec:
     selector:
       app: api
     ports:
     - port: 80
       targetPort: 8000
     type: LoadBalancer
```

3. **ConfigMap** for settings:
```yaml
   apiVersion: v1
   kind: ConfigMap
   metadata:
     name: ratelimit-config
   data:
     RATELIMIT_ALGORITHM: "sliding_window"
     RATELIMIT_DEFAULT_LIMIT: "100/minute"
     RATELIMIT_KEY_PREFIX: "myapp"  # Flood protection in Redis needs one
     RATELIMIT_DEFENSE_ENABLED: "true"
     RATELIMIT_DEFENSE_CIRCUIT_THRESHOLD: "10000"
```

4. **Horizontal Pod Autoscaler**:
```yaml
   apiVersion: autoscaling/v2
   kind: HorizontalPodAutoscaler
   metadata:
     name: api-hpa
   spec:
     scaleTargetRef:
       apiVersion: apps/v1
       kind: Deployment
       name: api
     minReplicas: 3
     maxReplicas: 10
     metrics:
     - type: Resource
       resource:
         name: cpu
         target:
           type: Utilization
           averageUtilization: 70
```

**Production checklist:**
- [ ] Redis has persistent volume for data
- [ ] Redis accepts enough connections. `RATELIMIT_REDIS_MAX_CONNECTIONS`, times the processes of all pods at the maximum of the autoscaler, stays below `maxclients`
- [ ] The API sees the addresses of its clients. A `LoadBalancer` service replaces them with the address of a node, so everyone shares one limit. Set `externalTrafficPolicy: Local`, or name your ingress in `RATELIMIT_FP_TRUSTED_PROXIES` and set `RATELIMIT_FP_TRUST_X_FORWARDED_FOR`
- [ ] Secrets used for sensitive config (not ConfigMap)
- [ ] Resource limits set (CPU/memory)
- [ ] Liveness and readiness probes configured
- [ ] Logging goes to stdout (captured by Kubernetes)
- [ ] Metrics endpoint exposed for Prometheus scraping

## Performance Challenges

### Challenge: Handle 100k Requests/Second

**The goal:**
Optimize the rate limiter to handle 100k requests/sec on a single machine without falling over.

**Current bottleneck:**
One process makes about 9,000 checks per second with Redis on the same machine, and it needs a whole CPU core for that. So the limit is Python, not Redis, and more connections do not help. That changes when Redis is far away. A connection carries one check per round trip, so at 20ms the default 100 connections cannot do more than 5,000 per second.

**Optimization approaches:**

**Approach 1: More Processes**
- How: Run one worker per core. They all count in the same Redis
- Gain: Grows with the number of cores, until the one core that Redis uses for its commands is full
- Tradeoff: Every process has its own pool, so there are more connections to Redis. If the round trip is long, raise `REDIS_MAX_CONNECTIONS` as well. All pools together have to stay below the `maxclients` of Redis

**Approach 2: Local Caching with Eventual Consistency**
- How: Cache rate limit state in-memory for 100ms. Only sync with Redis every 100ms.
- Gain: Reduce Redis calls by 90%, max 10x improvement
- Tradeoff: Accuracy drops to ~95%. Two servers might allow 110/100 requests in a window.

**Approach 3: Batching**
- How: Accumulate requests for 10ms, send to Redis in single pipeline
- Gain: Reduce network overhead, ~5x improvement
- Tradeoff: 10ms added latency, complexity

**Benchmark it:**
```bash
# Load test with wrk
wrk -t12 -c400 -d30s http://localhost:8000/api/test

# Should see:
# Requests/sec: 100000
# Latency avg: 4ms
# Latency 99th: 15ms
```

Target metrics:
- **Throughput**: >100k requests/sec
- **Latency p50**: <5ms
- **Latency p99**: <20ms

### Challenge: Reduce Memory Usage by 90%

**The goal:**
Reduce memory consumption for 1 million active rate limit keys from ~350MB to ~35MB.

**Current usage:**
Each key stores:
- String key (63 chars): 107 bytes
- WindowEntry with its numbers: 120 bytes
- OrderedDict entry: 105 bytes
Total with everything around it: ~350 bytes/key * 1M keys = 350MB

**Optimization areas:**

**Area 1: Use Redis instead of Memory**
- What's inefficient: Python objects have overhead
- How to fix: Store in Redis (more memory efficient)
- Savings: About half. The same counter takes 160 bytes there

**Area 2: Compress Keys**
- What's inefficient: Keys like "ratelimit:v1:user:middleware:POST:/api/endpoint:192.168.1.1:60:100:29966375" are 75 chars, and longer with long routes
- How to fix: Hash keys to 16-char hex strings
- Savings: About 60 bytes per key. Not more, because every Python string has 41 bytes of overhead

**Area 3: Use Slots**
- What's inefficient: Every WindowEntry has room for attributes that are added later
- How to fix: `@dataclass(slots=True)` on WindowEntry
- Savings: 120 bytes become 80

These three are not enough. Even a plain dict from 16 bytes to one integer takes 100 bytes per entry in Python. For the rest you need a structure of your own, for example a table in an `array`

## Security Challenges

### Challenge: Add JWT-Based Rate Limit Tiers

**What to implement:**
Different rate limits based on JWT claims. Free tier: 10/minute. Paid tier: 100/minute. Enterprise: 1000/minute.

**Threat model:**
This protects against:
- Free tier abuse (creating many accounts to get more quota)
- Fair resource allocation (paying customers get what they paid for)

**Implementation:**

1. **Extract tier from JWT**. `AuthExtractor` already checks the signature with `JWT_SECRET`, so take the tier from the payload it verified:
```python
   # In auth extractor
   payload = jwt.decode(token, self.jwt_secret, algorithms=self.jwt_algorithms)
   tier = payload.get('tier', 'free')  # free, paid, enterprise
```

2. **Add tier to fingerprint**:
```python
   # In FingerprintData
   tier: str | None = None
```

3. **Select limit based on tier**:
```python
   # In RateLimiter.check
   tier_limits = {
       'free': ['10/minute'],
       'paid': ['100/minute'],
       'enterprise': ['1000/minute'],
   }
   rules = [RateLimitRule.parse(l) for l in tier_limits.get(tier, tier_limits['free'])]
```

**Testing the security:**
- Try to forge JWT with tier=enterprise
- Should fail signature validation
- Try to create free account, abuse endpoint
- Should hit 10/minute limit
- Verify paid users can exceed free tier limits

### Challenge: Pass OWASP API Security Top 10

**The goal:**
Audit the rate limiter against OWASP API Security Top 10 and fix any gaps.

**Current gaps:**
- **API4:2023 - Unrestricted Resource Consumption**: Partially covered by rate limiting. Gap: Anonymous clients get the same number of requests as verified users.
- **API5:2023 - Broken Function Level Authorization**: Gap: Circuit breaker bypass doesn't check if "authenticated" user actually has permission.
- **API8:2023 - Security Misconfiguration**: Gap: Production starts without Redis as long as `FALLBACK_TO_MEMORY` is on, which is the default.

**Remediation:**

1. **Add stricter limits for unauthenticated**. Ask for `auth_verified`. An `auth_identifier` can also come from an API key or cookie that nobody checked:
```python
   if not fingerprint.auth_verified:
       # Stricter limits for anonymous
       rules = [RateLimitRule.parse('10/minute')]
```

2. **Add permission check to circuit bypass**. Add a field `permissions` to `FingerprintData`, let `AuthExtractor` fill it from the payload it verified, and ask for it in `LayeredDefense._should_bypass_circuit()`:
```python
   if mode == DefenseMode.ADAPTIVE:
       # Check actual permissions, not just authentication
       return fingerprint.auth_verified and 'circuit.bypass' in fingerprint.permissions
```

3. **Add production validation**:
```python
   @model_validator(mode='after')
   def validate_production(self):
       if self.ENVIRONMENT == 'production':
           if not self.storage.REDIS_URL:
               raise ValueError("Production requires Redis")
       return self
```

## Contribution Ideas

Finished a challenge? Share it back:

1. **Fork the repo**
2. **Implement your extension** in a feature branch: `git checkout -b feature/captcha-challenge`
3. **Document it** - Add to learn/ folder explaining how it works
4. **Submit a PR** with:
   - Your implementation
   - Tests proving it works
   - Documentation in learn/ folder
   - Example usage in examples/

Good extensions might get merged into the main project. Even if not merged, you'll have a portfolio piece showing real-world security engineering.

## Challenge Yourself Further

### Build Something New

Use the concepts you learned here to build:
- **API Gateway with rate limiting** - Reverse proxy that adds rate limiting to any backend API
- **Database query rate limiter** - Limit queries/second to prevent database overload
- **Distributed task queue throttler** - Rate limit background job execution

### Study Real Implementations

Compare your implementation to production tools:
- **Kong API Gateway** - Supports multiple rate limiting strategies, read their Lua plugin code
- **Cloudflare Workers** - Edge-based rate limiting, study their architecture blog posts
- **GitHub API** - Read their rate limiting docs, understand their tier system

Read their code, understand their tradeoffs, steal their good ideas.

### Write About It

Document your extensions:
- Blog post: "Adding Geolocation-Based Rate Limiting to FastAPI"
- Tutorial: "How I Built a Rate Limiting Dashboard in a Weekend"
- Comparison: "Sliding Window vs GCRA: Performance Benchmarks"

Teaching others is the best way to verify you understand it.

## Getting Help

Stuck on a challenge?

1. **Debug systematically**
   - What did you expect? (Specific behavior)
   - What actually happened? (Logs, errors, wrong output)
   - What's the smallest test case that reproduces it?

2. **Read the existing code**
   - Similar features already implemented? (Look at algorithms/ for patterns)
   - Tests showing how components work? (tests/test_*.py has examples)

3. **Search for similar problems**
   - GitHub issues on similar projects
   - Stack Overflow for specific errors
   - Redis/FastAPI docs for API questions

4. **Ask for help**
   - Open a GitHub discussion with:
     - Challenge you're working on
     - What you've tried
     - Specific error or unexpected behavior
     - Your hypothesis about what's wrong
   - Don't just paste errors. Explain your understanding.

## Challenge Completion

Track your progress:

- [ ] Easy Challenge 1: Custom headers
- [ ] Easy Challenge 2: Decorator syntax
- [ ] Easy Challenge 3: Environment prefixes
- [ ] Intermediate Challenge 4: Request cost weighting
- [ ] Intermediate Challenge 5: CAPTCHA integration
- [ ] Intermediate Challenge 6: Geolocation limits
- [ ] Advanced Challenge 7: Rate limit dashboard
- [ ] Advanced Challenge 8: Distributed circuit breaker
- [ ] Advanced Challenge 9: GCRA algorithm

Completed all of them? You've mastered rate limiting. Time to build something new or contribute back to the community.
