<!--
ⒸAngelaMos | 2026
USAGE.md
-->

# Using fastapi-420 as a Library

Reference guide for integrating `fastapi-420` into your own FastAPI project.
For security theory and architecture deep-dives, see the [learn modules](../learn/).

## Installation

```bash
uv add fastapi-420
```

Requires Python 3.14+. Dependencies (`fastapi`, `pydantic`, `pydantic-settings`, `redis`, `pyjwt`) are pulled in automatically.

## Minimal Setup

```python
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi_420 import RateLimiter, RateLimiterSettings, set_global_limiter

settings = RateLimiterSettings()
limiter = RateLimiter(settings=settings)

@asynccontextmanager
async def lifespan(app: FastAPI):
    await limiter.init()
    set_global_limiter(limiter)
    yield
    await limiter.close()

app = FastAPI(lifespan=lifespan)

@app.get("/items")
@limiter.limit("60/minute")
async def list_items(request: Request):
    return {"items": []}
```

`set_global_limiter` registers the instance so dependency injection (`RateLimitDep`, `ScopedRateLimiter`) can find it without passing the limiter around manually.

## Three Integration Patterns

### 1. Middleware (Global)

Applies a blanket limit to every route. Health/metrics endpoints are excluded by default.

```python
from fastapi_420 import RateLimiter, RateLimiterSettings
from fastapi_420.middleware import RateLimitMiddleware

limiter = RateLimiter(RateLimiterSettings())

app.add_middleware(
    RateLimitMiddleware,
    limiter=limiter,
    default_limit="200/minute",
    exclude_paths=["/internal/debug"],
    exclude_patterns=[r"^/admin/.*"],
    path_limits={
        "/api/upload": "10/minute",
        "/auth/login": "5/minute",
    },
)
```

Leave out `default_limit` to use `DEFAULT_LIMIT` from the settings.

A path in `path_limits` stands for itself and everything below it: the limit for `/api/upload` also applies to `/api/upload/image`, but not to `/api/uploads`. If several paths fit, the longest one counts. `include_paths` works the same way and limits nothing but the paths you list.

A limit counts per route, not per URL:

- `/items/1` and `/items/2` use the same budget, the one of `/items/{item_id}`. This also holds for included routers and mounted apps.
- Paths that match no route share one budget per client.
- Files served by `StaticFiles` or `app.frontend()` are counted per path, so one page with many assets does not use up its own limit.
- Other middleware around an app does not hide its routes, whether you wrap the app by hand, as in `RateLimitMiddleware(CORSMiddleware(app), limiter=limiter)`, or mount it, as in `app.mount("/v1", CORSMiddleware(v1))`. The only condition is that this middleware keeps the app in an attribute called `app`, and nearly all of it does.
- An app that is not a FastAPI or Starlette app does not show its routes. It is counted per path as well, so `/items/1` and `/items/2` are separate there. If you wrap such an app in `RateLimitMiddleware` by hand, the limiter logs a warning.

If a route also has a decorator or a dependency, each limit counts for itself and a request has to pass all of them. The middleware comes first, so it has already counted a request that the decorator rejects. Two equal limits are not used up twice as fast: if a router and a route in it both have `10/minute`, 10 requests get through.

There is also `SlowDownMiddleware` which adds progressive delays instead of hard-blocking:

```python
from fastapi_420.middleware import SlowDownMiddleware

app.add_middleware(
    SlowDownMiddleware,
    limiter=limiter,
    threshold_limit="50/minute",
    max_delay_seconds=5.0,
    delay_increment=0.5,
)
```

These are the default values. A client can send 40 requests per minute without a delay. The next 10 wait half a second longer each, from 0.5 to 5 seconds, and all others wait 5 seconds. If the threshold is too small for steps of `delay_increment`, the steps are larger: at `5/minute` they are 1.25 seconds, so that the first request still does not wait. Health and metrics endpoints are never delayed.

### 2. Decorator (Per-Route)

The function has to take the request, because the limiter reads from it who is asking. Any name will do, as long as the type is `Request`. Without such a parameter the limit could not be enforced, so the decorator raises a `ConfigurationError` when the app starts.

```python
@app.get("/search")
@limiter.limit("30/minute", "500/hour")
async def search(request: Request, q: str):
    return {"results": [], "query": q}
```

Keep this order. FastAPI registers the function it is given, so with `@limiter.limit()` above `@app.get()`, the route has no limit.

Multiple rules stack, and a request has to fit into all of them. If one is used up, the request is not counted in the others, so a client that keeps retrying within a minute does not use up its hour. The response describes the rule with the longest wait, or, as long as everything is allowed, the one that is reached first.

The endpoint can also be a plain `def`. It runs in a worker thread, as it would without the decorator. An endpoint that uses `yield` cannot be decorated, use `RateLimitDep` for it.

To limit something that happens inside of an endpoint, call the limiter yourself. `await limiter.check(request, "5/minute")` takes the same rules and raises the same error. Every call counts, also several during one request.

### 3. Dependency Injection

**Inline with `RateLimitDep`:**

```python
from fastapi import Depends
from fastapi_420 import RateLimitDep

@app.get("/settings", dependencies=[Depends(RateLimitDep("30/minute"))])
async def get_settings():
    return {"theme": "dark"}
```

**Access the result object:**

```python
from typing import Annotated
from fastapi_420 import RateLimitDep, RateLimitResult

@app.get("/data")
async def get_data(
    result: Annotated[RateLimitResult, Depends(RateLimitDep("100/minute"))],
):
    return {"remaining": result.remaining, "reset_in": result.reset_after}
```

**Default limits with `require_rate_limit`:**

```python
from fastapi_420 import require_rate_limit

@app.get("/default-limited")
async def default_limited(
    result: Annotated[RateLimitResult, Depends(require_rate_limit)],
):
    return {"remaining": result.remaining}
```

This uses whatever `DEFAULT_LIMITS` is set to in your `RateLimiterSettings`.

## Scoped Rate Limiters

Give a group of endpoints one limit that they share, and single endpoints a limit of their own.

```python
from typing import Annotated
from fastapi import Form
from fastapi_420 import ScopedRateLimiter

auth_limiter = ScopedRateLimiter(
    prefix="/auth",
    default_rules=["5/minute", "20/hour"],
    endpoint_rules={
        "POST:/auth/login": ["3/minute", "10/hour"],
        "POST:/auth/users/{user_id}/reset": ["2/minute", "5/hour"],
    },
)

@app.post("/auth/login", dependencies=[Depends(auth_limiter)])
async def login(
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
):
    return {"token": "..."}

@app.post("/auth/users/{user_id}/reset", dependencies=[Depends(auth_limiter)])
async def reset_password(user_id: int):
    return {"message": "Check your inbox"}

@app.get("/auth/session", dependencies=[Depends(auth_limiter)])
async def get_session():
    return {"user": "..."}

@app.post("/auth/logout", dependencies=[Depends(auth_limiter)])
async def logout():
    return {"message": "Goodbye"}
```

**Routes below `prefix` share `default_rules`.** A client can send 5 requests per minute to `/auth/session` and `/auth/logout` together, not 5 to each. Without `default_rules`, they share `DEFAULT_LIMIT` from the settings.

**Endpoints in `endpoint_rules` count for themselves.** A login does not use up the shared limit. The keys have the format `METHOD:/path`, with the path written as in the route: `/auth/users/{user_id}/reset` covers every user. A key for one concrete path, like `/auth/users/1/reset`, wins over the template.

The prefix does not apply the limiter to any route, only `Depends(auth_limiter)` does. A route outside of the prefix that uses it gets the same rules, but counts for itself. So does every route if you leave out `prefix`. In a mounted app, the prefix and the keys work with and without the path it is mounted at.

## Configuration

### RateLimiterSettings

All settings are [Pydantic Settings](https://docs.pydantic.dev/latest/concepts/pydantic_settings/) and can be set via environment variables with the `RATELIMIT_` prefix.

```python
from fastapi_420 import (
    RateLimiterSettings,
    StorageSettings,
    FingerprintSettings,
)
from fastapi_420.types import Algorithm, FingerprintLevel

settings = RateLimiterSettings(
    ENABLED=True,
    ALGORITHM=Algorithm.SLIDING_WINDOW,
    DEFAULT_LIMIT="100/minute",
    DEFAULT_LIMITS=["100/minute", "1000/hour"],
    FAIL_OPEN=True,
    KEY_PREFIX="myapp",
    INCLUDE_HEADERS=True,
    LOG_VIOLATIONS=True,
    ENVIRONMENT="production",
    storage=StorageSettings(
        REDIS_URL="redis://localhost:6767/0",
        REDIS_MAX_CONNECTIONS=100,
        FALLBACK_TO_MEMORY=True,
        MEMORY_MAX_KEYS=100_000,
    ),
    fingerprint=FingerprintSettings(
        LEVEL=FingerprintLevel.NORMAL,
        TRUST_X_FORWARDED_FOR=True,
        TRUSTED_PROXIES=["10.0.0.0/8"],
    ),
)
```

An argument that is not a setting raises a `TypeError`. Names are case-sensitive here, `default_limit` is not `DEFAULT_LIMIT`.

`DEFAULT_LIMIT` is what the middleware applies when it gets no limit of its own. `DEFAULT_LIMITS` are the rules for `require_rate_limit`, and for `@limiter.limit()`, `RateLimitDep()` and `limiter.check(request)` when you give them none. The list cannot be empty.

`ENABLED=False` switches the limiter off: every request passes, responses carry no `RateLimit-*` headers, `SlowDownMiddleware` does not wait, and Redis is not contacted.

### Environment Variables

Instead of passing values in code, set them in your environment or `.env` file:

```bash
RATELIMIT_ENABLED=true
RATELIMIT_ALGORITHM=sliding_window
RATELIMIT_DEFAULT_LIMIT=100/minute
RATELIMIT_KEY_PREFIX=myapp
RATELIMIT_FAIL_OPEN=true
RATELIMIT_ENVIRONMENT=production

RATELIMIT_REDIS_URL=redis://localhost:6767/0
RATELIMIT_REDIS_MAX_CONNECTIONS=100
RATELIMIT_FALLBACK_TO_MEMORY=true

RATELIMIT_FP_LEVEL=normal
RATELIMIT_FP_TRUST_X_FORWARDED_FOR=true
RATELIMIT_FP_TRUSTED_PROXIES='["10.0.0.0/8"]'
```

Then just use `RateLimiterSettings()` with no arguments and it picks up everything from the environment. It does so when it is called, not when the package is imported. For a file with another name, use `RateLimiterSettings(_env_file="production.env")`.

### Algorithms

| Algorithm | Best For | Trade-off |
|-----------|----------|-----------|
| `SLIDING_WINDOW` | General use (default) | After a burst, a client waits for the next window |
| `TOKEN_BUCKET` | Burst-tolerant APIs | A client can go on soon after a burst, which is harder to explain than "100 per minute" |
| `FIXED_WINDOW` | Simple counting | Twice the limit at once at window edges |

None of them guarantees the limit for every single minute. [How accurate they are](../learn/ALGORITHMS.md#how-accurate-the-sliding-window-is) shows what each one lets through.

```python
from fastapi_420.types import Algorithm

settings = RateLimiterSettings(ALGORITHM=Algorithm.TOKEN_BUCKET)
```

All three algorithms use atomic Lua scripts when backed by Redis, so they are safe under concurrent load.

### Who a Limit Applies To

A client can change its `User-Agent`, invent an API key or write a JWT with any name in it. None of that proves who is asking, so it never earns a new budget. Two things do:

| Client | Budget |
|--------|--------|
| Sends a JWT that is valid for `JWT_SECRET` | Its own, for the `sub` claim, whatever address it uses |
| Everyone else | The one of its address, or of its /64 network for IPv6 |

Set the key your tokens are signed with to give signed-in users their own budget:

```python
import os

settings = RateLimiterSettings(
    fingerprint=FingerprintSettings(
        JWT_SECRET=os.environ["JWT_SECRET"],
        JWT_ALGORITHMS=["HS256"],
    ),
)
```

The environment variables are `RATELIMIT_FP_JWT_SECRET` and `RATELIMIT_FP_JWT_ALGORITHMS`. For RS256 or ES256, `JWT_SECRET` is the public key in PEM format, and PyJWT needs `uv add "pyjwt[crypto]"`. The limiter checks the signature and the expiry, not the audience. For API keys and sessions, which only your app can check, use a [key function](#custom-key-functions).

### Many Clients Behind One Address

An office or a mobile carrier can have hundreds of people behind one address, and by default they share its budget. `IP_LIMIT_MULTIPLIER` (`RATELIMIT_FP_IP_LIMIT_MULTIPLIER`) raises what the address gets as a whole, while each client behind it still gets the plain rule. With `IP_LIMIT_MULTIPLIER=4` and `5/minute`, one client can send 5 requests and all of them together 20.

A higher number is kinder to large networks, but one attacker can use all of it. The setting covers every limit of a `RateLimiter`, so give logins an instance of their own that keeps the default.

The fingerprint level decides what counts as one client behind an address. It has no effect while the multiplier is 1:

| Level | Components | Use Case |
|-------|-----------|----------|
| `RELAXED` | IP + auth token (if present) | Public APIs, mobile apps |
| `NORMAL` | IP + User-Agent + auth token | General web applications |
| `STRICT` | IP + User-Agent + auth token + Accept headers + header order + TLS + geo | Anti-abuse, financial APIs |

A `USE_*` setting takes one component out of a level or adds one, for example `USE_USER_AGENT=False` (`RATELIMIT_FP_USE_USER_AGENT=false`). The others are `USE_IP`, `USE_AUTH`, `USE_ACCEPT_HEADERS`, `USE_HEADER_ORDER`, `USE_TLS` and `USE_GEO`. The level `CUSTOM` starts with the components of `NORMAL`.

Two of them matter for more than telling clients apart. Without `USE_AUTH` no token is checked, so signed-in users have no budget of their own. And without `USE_IP`, a client opens a new budget by changing a header, so keep it on. The limiter logs a warning if it is off.

### Behind a Proxy

Behind nginx, a load balancer or a CDN every connection comes from the proxy, so all clients would share its budget. Name the proxies, and the limiter takes the client address from `X-Forwarded-For`:

```python
settings = RateLimiterSettings(
    fingerprint=FingerprintSettings(
        TRUST_X_FORWARDED_FOR=True,
        TRUSTED_PROXIES=["10.0.0.0/8"],
    ),
)
```

`TRUSTED_PROXIES` takes addresses and networks. List every hop between the client and the app. The header is read from the right, and the first address that is not in the list is the client. Entries further left were sent by the client and are ignored, and so is the whole header when the request does not come from a listed proxy. If `X-Forwarded-For` gives no address, `X-Real-IP` from a listed proxy is used, so make sure the proxy overwrites it.

Some platforms do not tell you the address of their proxy. With an empty `TRUSTED_PROXIES` the last entry counts, the one that was added by whoever connected to the app. This is only safe if nobody can reach the app without the proxy, and the limiter logs a warning at startup.

uvicorn can do this too, and for a proxy on the same machine it does so by default: it takes the client address of every request from `127.0.0.1` or `::1` from `X-Forwarded-For`, before the limiter sees it. `--forwarded-allow-ips` replaces these two addresses with others. If uvicorn trusts your proxy, the limiter needs neither setting.

If there is no proxy, switch that off with `--no-proxy-headers`, which `fastapi run` and `fastapi dev` take as well. In `uvicorn.run()` it is `proxy_headers=False`, as in [`app.py`](app.py). Otherwise everyone on the same machine gets a new budget with every made-up header, and while you try out your limits, that is you.

### Flood Protection

A limit per client does not help when thousands of clients send a few requests each. `DefenseSettings` adds two limits that all clients share. They are off by default:

```python
from fastapi_420 import DefenseSettings, RateLimitRule

settings = RateLimiterSettings(
    defense=DefenseSettings(
        ENABLED=True,
        ENDPOINT_LIMIT_MULTIPLIER=10,
        CIRCUIT_THRESHOLD=50_000,
        CIRCUIT_WINDOW=60,
        CIRCUIT_RECOVERY_TIME=30,
    ),
    endpoint_limits={"GET:/search": [RateLimitRule.parse("200/minute")]},
)
```

**Per endpoint.** All clients together can send `ENDPOINT_LIMIT_MULTIPLIER` times the limit of the route. A login with `3/minute` accepts 30 per minute from everyone. `endpoint_limits` sets another limit to multiply for one endpoint, so here `/search` accepts 2,000 per minute, whatever a single client may send.

**For the whole API.** After `CIRCUIT_THRESHOLD` requests within `CIRCUIT_WINDOW` seconds, the circuit opens for `CIRCUIT_RECOVERY_TIME` seconds, and at least until that window ends. `Retry-After` says how long that still takes. `MODE` decides who gets through in the meantime:

| Mode | While the circuit is open |
|------|---------------------------|
| `ADAPTIVE` (default) | Users with a JWT that is valid for `JWT_SECRET`. Without a secret, nobody |
| `LOCKDOWN` | The same. `LOCKDOWN_ALLOW_AUTHENTICATED=False` stops them too |
| `DISABLED` | There is no circuit, only the limit per endpoint |

Choose the numbers before you switch this on. The limits are shared, so a flood also stops people who did nothing wrong, and an API with 170 requests per second reaches the default threshold of 10,000 per minute on a normal day. Only requests that meet a limit are counted and stopped. A route without one, or a path that the middleware excludes, is not covered.

The environment variables start with `RATELIMIT_DEFENSE_`, as in `RATELIMIT_DEFENSE_ENABLED=true`. An attack that fills the network connection of your server has to be stopped before it arrives there, for example by a CDN.

### Rate Limit Rule Format

Rules follow the pattern `count/unit`:

```
"100/minute"    "1000/hour"    "10000/day"    "5/second"
```

Accepted units: `second`, `seconds`, `sec`, `s`, `minute`, `minutes`, `min`, `m`, `hour`, `hours`, `hr`, `h`, `day`, `days`, `d`.

## Redis Setup

The `examples/docker-compose.yml` in this directory starts a Redis for local development. It has no password, so it only listens on `127.0.0.1`. Set `REDIS_PORT` to use another port than 6767. `examples/app.py` reads the same variable. Run this in the project directory:

```bash
docker compose -f examples/docker-compose.yml up -d
```

In production, keep Redis on a private network and give it a password. Anyone who can write to it can reset limits or lock clients out. The credentials go into the URL, `redis://user:password@host:6379/0`, and the limiter does not log them. Point the URL at the primary: a Redis Cluster does not work, see [Deployment Architecture](../learn/02-ARCHITECTURE.md#deployment-architecture).

### When Redis Is Down

It does not matter whether Redis is down when the app starts or goes away later. Two settings decide what happens until it is back:

| `FALLBACK_TO_MEMORY` | `FAIL_OPEN` | What happens |
|----------------------|-------------|--------------|
| `True` (default) | either | Each worker counts in its own memory |
| `False` | `True` (default) | Every request is allowed |
| `False` | `False` | Requests to limited routes fail with HTTP 500, and the app does not start |

While workers count in memory, a client can use its limit once with each of them.

A call to Redis fails after `REDIS_SOCKET_TIMEOUT` (3 seconds). Then the limiter leaves Redis alone for `REDIS_RETRY_INTERVAL` (5 seconds) before one request tries it again, so a Redis that hangs does not slow down every request. The log says when an outage starts and when it is over: `Rate limit storage is unavailable, counting in memory` and `Rate limit storage is available again`.

The timeout does not stop while your own code blocks the event loop, for example with a synchronous call in an `async def` endpoint. If that takes longer than the timeout, it looks like an outage. Put such code into a plain `def` endpoint, which runs in a worker thread, or raise the timeout.

## Error Handling

When a client exceeds their limit, the limiter raises `EnhanceYourCalm` (HTTP 420). The response is the same from the middleware, the decorator and the dependencies:

```json
{
    "detail": {
        "message": "Enhance your calm",
        "detail": "Rate limit exceeded. Take a breather.",
        "limit_info": {
            "RateLimit-Limit": "100",
            "RateLimit-Remaining": "0",
            "RateLimit-Reset": "45",
            "Retry-After": "45"
        }
    }
}
```

Everything in `limit_info` is sent as a header, too. The `RateLimit-*` headers follow version 06 of the IETF draft. Times are in seconds and rounded up, so a client that waits for `Retry-After` does not come back too early. If several limits apply to a route, the headers describe the one that was exceeded.

With `INCLUDE_HEADERS=False`, `Retry-After` is the only header that is left. The body does not change.

A request that is allowed gets its `RateLimit-*` headers from the middleware. The decorator and the dependencies do not touch the response of your endpoint, so without a middleware it has none. `RateLimitDep` gives you the numbers as a [result object](#3-dependency-injection) instead.

To customize the rejection message:

```python
settings = RateLimiterSettings(
    HTTP_420_MESSAGE="Slow down there",
    HTTP_420_DETAIL="You've exceeded your rate limit. Wait and try again.",
)
```

For another status or body, register an exception handler for `EnhanceYourCalm`. It changes the answers of the decorator and the dependencies. The middleware runs outside of FastAPI's error handling, so its answer stays the one above.

## Custom Key Functions

Override the default fingerprinting with your own key extraction logic:

```python
PARTNERS = {"key-of-acme": "acme", "key-of-globex": "globex"}

def key_by_partner(request: Request) -> str:
    return PARTNERS.get(request.headers.get("X-API-Key", ""), "unknown")

@app.get("/partner/data")
@limiter.limit("1000/hour", key_func=key_by_partner)
async def partner_data(request: Request):
    return {"data": "..."}
```

Every value the function returns has its own budget. Return something you looked up, never the header itself: whoever made up a new key for each request would get a new budget each time. Here all unknown keys share one.

This also works with `RateLimitDep`:

```python
dep = RateLimitDep("500/hour", key_func=key_by_partner)

@app.get("/partner/info", dependencies=[Depends(dep)])
async def partner_info():
    return {"info": "..."}
```

## Full Working Example

See [`app.py`](app.py) in this directory for a complete FastAPI application demonstrating all three integration patterns with tiered limits across auth, public, and user endpoint groups.

Run it:

```bash
docker compose -f examples/docker-compose.yml up -d
uv run python examples/app.py
```
