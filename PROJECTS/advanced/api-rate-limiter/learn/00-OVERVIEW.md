# API Rate Limiter (fastapi-420)

## What This Is

A production-ready rate limiting library for FastAPI that implements three battle-tested algorithms (sliding window, token bucket, fixed window) with Redis or in-memory storage, advanced client fingerprinting, and a three-layer defense system that scales from per-user limits to global DDoS protection.

## Why This Matters

An API has only so many CPU seconds, database connections and paid calls to other services. Without a limit, one client can use all of them, and it does not have to be an attacker. On July 11, 2008, many people could not activate the iPhone 3G they had just bought, because [the activation servers were overwhelmed](https://www.datacenterknowledge.com/archives/2008/07/11/itunes-activation-servers-overwhelmed). Rate limiting isn't just about security, it's about availability.

It does not stop every flood, though. On February 28, 2018, a DDoS attack with 1.35 terabits per second took GitHub offline from 17:21 to 17:26 UTC and disturbed it until 17:30. What ended it was not a rate limit. GitHub [sent its traffic through Akamai](https://github.blog/news-insights/company-news/ddos-incident-report/), whose network is large enough to take in such an attack and filter it. A limiter inside an application only sees the requests that make it through the network in front of it.

**Real world scenarios where this applies:**
- **Slowing down credential stuffing** - Between 2015 and 2018, attackers tried passwords from other data breaches on Dunkin' and got into [tens of thousands of customer accounts](https://ag.ny.gov/press-release/2020/attorney-general-james-gets-dunkin-fill-holes-security-reimburse-hacked-customers). With 3 logins per minute and 10 per hour, one address can try about 240 passwords a day instead of millions. An attacker with thousands of addresses still gets somewhere, so a login also needs a limit per account and a second factor.
- **API cost control** - If you're calling expensive third-party APIs or running ML inference, a single misbehaving client can cost you thousands of dollars in a few hours. Rate limits protect your budget.
- **Fair resource distribution** - Walmart blocked [more than 20 million bot attempts](https://corporate.walmart.com/news/2020/12/15/doing-our-part-to-ensure-customers-not-grinch-bots-can-buy-this-seasons-hottest-items) in the first 30 minutes of a PlayStation 5 sale in November 2020. A limit on the checkout keeps one client from taking what was meant for many.

## What You'll Learn

This project teaches you how production rate limiting actually works. By building it yourself, you'll understand:

**Security Concepts:**
- **Three-layer defense architecture** - Why you need per-user limits (stop individual abuse), per-endpoint limits (prevent endpoint-specific attacks), and global limits (DDoS protection). One layer isn't enough. A botnet can send a few requests from each of a hundred thousand addresses, and not one of them reaches a per-user limit.
- **Client identity** - Which parts of a request prove who sent it (the connecting address, a signed token) and which are only text an attacker can change (User-Agent, API key, cookies). You'll learn why IPv6 addresses have to be limited per /64 block (18 quintillion addresses), and how to be fair to the many people behind one NAT address without giving attackers extra attempts.
- **Algorithm tradeoffs** - Why sliding window is recommended for production (constant memory, and only a few requests too many where two windows meet), when token bucket makes sense (burst tolerance), and why fixed window has a boundary problem that attackers exploit.

**Technical Skills:**
- **Atomic operations with Lua scripts** - Rate limiting requires atomic read-modify-write operations. You'll see how Redis Lua scripts (stored in `src/fastapi_420/storage/lua/`) guarantee correctness even under heavy concurrent load.
- **ASGI middleware integration** - How to hook into FastAPI's request lifecycle with `RateLimitMiddleware` in `src/fastapi_420/middleware.py` to apply rate limits globally without modifying every endpoint.
- **Async Python patterns** - Why concurrent requests cannot disturb each other as long as nothing awaits in between (`MemoryStorage` in `src/fastapi_420/storage/memory.py`), how a semaphore hands out the connections to Redis (`RedisStorage` in `src/fastapi_420/storage/redis_backend.py`), and graceful shutdown.

**Tools and Techniques:**
- **Redis for distributed systems** - The in-memory storage at `src/fastapi_420/storage/memory.py` works for single instances, but production systems need Redis (`src/fastapi_420/storage/redis_backend.py`) to share state across multiple servers.
- **Pydantic settings validation** - `RateLimiterSettings` in `src/fastapi_420/config.py` validates environment variables at startup, failing fast if misconfigured instead of causing runtime errors.
- **Testing rate limiters** - The test suite shows patterns for testing time-dependent code without sleeping: explicit timestamps (`test_fixed_window_starts_empty` in `tests/test_redis_storage.py`) and a stopped clock (the `frozen_time` fixture in `tests/conftest.py`).

## Prerequisites

Before starting, you should understand:

**Required knowledge:**
- **Python async/await** - The entire codebase is async. You need to know the difference between `async def` and `def`, when to use `await`, and that other requests are handled while one of them awaits.
- **FastAPI basics** - Understand middleware, dependency injection with `Depends()`, and how request/response flow works. If you haven't built a FastAPI app before, do that first.
- **HTTP headers** - Know what `X-Forwarded-For`, `User-Agent`, and `Authorization` headers are for. The fingerprinting system relies heavily on header analysis.

**Tools you'll need:**
- **Python 3.14+** - The package does not install on older versions. `uv sync` downloads Python 3.14 if you don't have it
- **Redis (optional)** - For sharing limits between processes. The compose file in the quick start runs one that only this machine can reach. Never publish a Redis without a password on all interfaces.
- **httpx or curl** - For testing API endpoints

**Helpful but not required:**
- **Redis Lua scripting** - The project includes pre-written Lua scripts, but understanding them helps
- **OAuth/JWT basics** - The auth extractor (`src/fastapi_420/fingerprinting/auth.py`) can parse JWT tokens

## Quick Start

Get the project running locally:
```bash
# Clone and navigate
cd PROJECTS/advanced/api-rate-limiter

# Install dependencies
uv sync

# Optional: Start Redis for production-like testing
docker compose -f examples/docker-compose.yml up -d

# Run the example app
uv run python examples/app.py
```

Expected output: Server starts on http://127.0.0.1:42042 with multiple rate-limited endpoints. `APP_PORT` chooses another port. Send the same login four times from a second terminal:
```bash
for attempt in 1 2 3 4; do
  curl -i http://127.0.0.1:42042/auth/login -d "username=test&password=test"
done
```

The first three attempts return `HTTP/1.1 200 OK`. The fourth returns `HTTP/1.1 420` with `Retry-After` and `RateLimit-*` headers. The status line has no text after the number because 420 is not a registered code, so uvicorn has no phrase for it. "Enhance your calm" is in the response body.

## Project Structure
```
api-rate-limiter/
├── src/fastapi_420/
│   ├── algorithms/           # Rate limiting algorithms
│   │   ├── sliding_window.py # Recommended default
│   │   ├── token_bucket.py   # For burst tolerance
│   │   └── fixed_window.py   # Simple but has boundary issues
│   ├── storage/              # Storage backends
│   │   ├── base.py           # What both backends share
│   │   ├── memory.py         # In-memory (single instance)
│   │   ├── redis_backend.py  # Redis (distributed)
│   │   └── lua/              # Atomic Lua scripts
│   ├── fingerprinting/       # Client identification
│   │   ├── ip.py             # IP extraction with IPv6 /64 normalization
│   │   ├── headers.py        # User-Agent, Accept-* headers
│   │   ├── auth.py           # JWT, API keys, sessions
│   │   └── composite.py      # Combines all methods
│   ├── defense/              # Flood protection, off by default
│   │   ├── layers.py         # User/Endpoint/Global limits
│   │   └── circuit_breaker.py# Global limit
│   ├── limiter.py            # Main RateLimiter class
│   ├── budgets.py            # Whose budget a request is charged to
│   ├── endpoints.py          # Which route a request counts against
│   ├── middleware.py         # ASGI middleware
│   ├── dependencies.py       # FastAPI dependency injection
│   ├── options.py            # Refuses limits, paths and keys with a mistake
│   ├── config.py             # Settings with Pydantic
│   └── types.py              # Data structures
├── examples/
│   └── app.py                # Full working example
└── tests/                    # Comprehensive test suite
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn rate limiting fundamentals, algorithm differences, and why fingerprinting matters
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see the three-layer defense system and data flow
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for line-by-line implementation details
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas like adding geolocation blocking, CAPTCHA integration, or custom algorithms

## Common Issues

**The log says `Rate limit storage is unavailable, counting in memory`**
Solution: This is fine for development. The limiter was given a Redis address, but Redis does not answer there, so with `FALLBACK_TO_MEMORY=True` (default) it counts in memory. The example app has the address in its code, your own app takes it from `RATELIMIT_REDIS_URL`. If you want memory storage, leave that variable unset and the message goes away. In production, set it: every worker that counts in memory counts for itself.

**"Different clients are limited together", or "HTTP 420 on the first request"**
Solution: Check if you're behind a proxy. The app then sees the address of the proxy for every client, so all of them share one budget. Set `TRUST_X_FORWARDED_FOR=True` and list your proxies in `TRUSTED_PROXIES`, for example `["10.0.0.0/8"]`. Behind Cloudflare and nginx that has to include the Cloudflare networks as well as the address of nginx. See `IPExtractor` in `src/fastapi_420/fingerprinting/ip.py` for the logic.

If you switched on the flood protection (`RATELIMIT_DEFENSE_ENABLED=true`), check its circuit breaker too. If the threshold is too low (like 100) and you're load testing, the circuit opens for everyone and the log says `Circuit breaker tripped`. See `CircuitBreaker.check()` in `src/fastapi_420/defense/circuit_breaker.py`.

## Related Projects

If you found this interesting, check out:
- **api-security-scanner** - Tests from the outside if an API has rate limits, and if made-up `X-Forwarded-For` headers or another spelling of the URL get around them
- **haskell-reverse-proxy** - Limits each client address with token buckets in a proxy, before a request reaches the app
- **bug-bounty-platform** - Limits a whole FastAPI application with SlowAPI: a default for every route, and less for login, registration and password changes
