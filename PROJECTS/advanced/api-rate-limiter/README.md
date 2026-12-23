```regex
███████╗ █████╗ ███████╗████████╗ █████╗ ██████╗ ██╗     ██╗  ██╗██████╗  ██████╗
██╔════╝██╔══██╗██╔════╝╚══██╔══╝██╔══██╗██╔══██╗██║     ██║  ██║╚════██╗██╔═████╗
█████╗  ███████║███████╗   ██║   ███████║██████╔╝██║     ███████║ █████╔╝██║██╔██║
██╔══╝  ██╔══██║╚════██║   ██║   ██╔══██║██╔═══╝ ██║     ╚════██║██╔═══╝ ████╔╝██║
██║     ██║  ██║███████║   ██║   ██║  ██║██║     ██║          ██║███████╗╚██████╔╝
╚═╝     ╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝     ╚═╝          ╚═╝╚══════╝ ╚═════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%235-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/api-rate-limiter)
[![Python](https://img.shields.io/badge/Python-3.14+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![PyPI](https://img.shields.io/pypi/v/fastapi-420?color=3775A9&logo=pypi&logoColor=white)](https://pypi.org/project/fastapi-420)
[![FastAPI](https://img.shields.io/badge/FastAPI-compatible-009688?style=flat&logo=fastapi)](https://fastapi.tiangolo.com)

> Enterprise rate limiting for FastAPI using HTTP 420 "Enhance Your Calm".

*Learning Docs are here: [learn modules](#learn).*

## What It Does

- Three implementation methods: middleware (global), decorator (per route), dependency injection
- Sliding Window, Token Bucket, and Fixed Window rate limiting algorithms
- Redis support that [counts in memory while Redis is down](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/examples/USAGE.md#when-redis-is-down) and returns to it by itself
- Scoped rate limiters: one limit that a group of endpoints shares, and separate limits for single endpoints in it
- One budget per client address or verified JWT, so changing a header does not reset a limit
- Fingerprint levels (RELAXED, NORMAL, STRICT) to divide an address between the clients behind it
- Multiple stacking rules where the most restrictive limit applies, and a rejected request counts in none of them
- Optional [flood protection](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/examples/USAGE.md#flood-protection): a limit per endpoint for all clients together, and a circuit breaker for the whole API

## Quick Start

```bash
uv add fastapi-420
```

```python
from fastapi import FastAPI
from fastapi_420 import RateLimiter, RateLimiterSettings, RateLimitMiddleware

app = FastAPI()
limiter = RateLimiter(RateLimiterSettings(DEFAULT_LIMIT="69/minute"))
app.add_middleware(RateLimitMiddleware, limiter=limiter)
```

Each client can now send 69 requests per minute to each route, and the next one gets HTTP 420.

Counters are kept in the memory of the process. To share them between workers, set `RATELIMIT_REDIS_URL`. If several apps use the same Redis, give each of them its own `RATELIMIT_KEY_PREFIX`. If the app runs behind a proxy or load balancer, [name it in the settings](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/examples/USAGE.md#behind-a-proxy), or all clients share the address of the proxy.

Without a proxy, start uvicorn or `fastapi run` with `--no-proxy-headers`. By default, uvicorn takes the address of a client on the same machine from the `X-Forwarded-For` header, and a limit that you try out locally starts over with every made-up address.

## Upgrading from 1.x

Version 2 needs FastAPI 0.129, redis 7.2 and pydantic-settings 2.13, or newer ones.

A client can no longer reset the limit of a route or a file by changing a header, a cookie or the way it writes the URL. That makes the default limits stricter, and a few things have to change with it. What a client still chooses is the value of a path parameter. For a route like `/{language}/login`, it can write `/public/login` and gets what an option of `RateLimitMiddleware` says about `/public`. [Which Entry Applies](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/examples/USAGE.md#which-entry-applies) says what to do about that.

**Settings**

- Behind a proxy, set `RATELIMIT_FP_TRUST_X_FORWARDED_FOR=true` and name every proxy in front of the app, such as `RATELIMIT_FP_TRUSTED_PROXIES='["10.0.0.0/8"]'`. Without them, all clients share the budget of the proxy. If the list is empty, the last address in `X-Forwarded-For` counts. In 1.x that was the first one, which is only what the client says about itself. `X-Real-IP` is not read any more.
- Everyone behind one address shares its budget, whatever browser, API key or session cookie they use. Users with a token that is valid for `RATELIMIT_FP_JWT_SECRET` have one of their own. For offices and mobile carriers there is [`IP_LIMIT_MULTIPLIER`](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/examples/USAGE.md#many-clients-behind-one-address). Without it, the fingerprint level has no effect any more. A `USE_*` setting changes every level. In 1.x it only had an effect with `custom`.
- `RATELIMIT_ENABLED=false` switches the limiter off, and `RATELIMIT_DEFAULT_LIMIT` is the limit of `RateLimitMiddleware` and `ScopedRateLimiter` if you give them none. In 1.x, neither had an effect.
- `DefenseSettings` had no effect on a `RateLimiter`. Now they switch on the flood protection, once `RATELIMIT_DEFENSE_ENABLED=true` is set. With Redis it also needs a `RATELIMIT_KEY_PREFIX`. The mode `lockdown` lets nobody pass an open circuit.
- `endpoint_limits` is now `ENDPOINT_LIMITS` in `DefenseSettings`. It takes strings like `"2000/minute"`, and that is what all clients of the endpoint get together.
- `GLOBAL_LIMIT`, `ADAPTIVE_REDUCTION_FACTOR`, `LOCKDOWN_ALLOW_AUTHENTICATED`, `LOCKDOWN_ALLOW_KNOWN_GOOD` and `REDIS_DECODE_RESPONSES` are gone. So are the mode `challenge`, and the algorithm `leaky_bucket`, which was a sliding window under another name.
- A call to Redis fails after 3 seconds (`REDIS_SOCKET_TIMEOUT`), not 5, and is only repeated after a timeout with `REDIS_RETRY_ON_TIMEOUT=true`.
- If Redis is down, the app starts anyway, unless both `FALLBACK_TO_MEMORY` and `FAIL_OPEN` are off. In 1.x, one of them was enough to stop it.

**Limits and paths**

- The middlewares count per route. In 1.x they counted every URL for itself. Now `/items/1` and `/items/2` share one limit, and so do all paths without a route. With the default limit, a client that opens more than 100 different items in a minute is rejected. If your clients do that, raise the limit of that route in `path_limits`.
- `HEAD` counts as `GET` now, because FastAPI answers it with the route for `GET` since version 0.170, and runs the endpoint. A key for `GET` applies to both, unless there is one for `HEAD`.
- Limits on one route do not use up each other any more. In 1.x, a middleware with `100/minute` and a decorator with `10/minute` had one counter, and only 5 requests got through. A request that `3/minute` rejected still counted for `10/hour`.
- A key with a parameter in `endpoint_rules`, such as `GET:/items/{item_id}`, applies to the route now. In 1.x it never did, and the route had `default_rules`.
- The routes below the `prefix` of a `ScopedRateLimiter` share `default_rules`. In 1.x the prefix had no effect, and each route had that limit for itself. Leave the prefix out to keep it that way.
- `RateLimitMiddleware` goes by the path in the app that you add it to, and `ScopedRateLimiter` by the path of the route. So a root path, or the path where that app is mounted, can be left out. An option that names the whole path still works, with two exceptions: `exclude_patterns` only sees the path in the app, and below a mount with a parameter, like `/{tenant}`, `path_limits` and `exclude_paths` cannot name one value of it.
- `path_limits` and `include_paths` cover a path and what is below it: `/api` covers `/api/items`, but not `/apiary`.
- If several entries of the options fit a request, [the one that names more of the route wins](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/examples/USAGE.md#which-entry-applies). In 1.x, it was the first one in `path_limits`, unless another one was the exact path.
- `/health`, `/healthz`, `/ready` and `/metrics` can have a limit, if `path_limits` or `include_paths` has that very path. In 1.x, the middleware never limited them.
- A file served by `StaticFiles` has one budget and one limit, also if a client writes its path as `/static//logo.svg`.
- `SlowDownMiddleware` already delays the last requests before the threshold, and never those to `/health`, `/healthz`, `/ready` and `/metrics`.

**Errors when the app starts**

- An endpoint with `@limiter.limit()` has to take the `Request`.
- A limit that cannot be parsed, an empty list of rules, and a plain text where a list is needed are errors as soon as you create them. Start uvicorn with `--lifespan on`, so that a mistake in a middleware stops it too.
- So are paths and keys that no request can match: `api/items`, `/api/*` or `/items/{item_id}` in an option of `RateLimitMiddleware`, `get:/items` or `GET,POST:/items` in `endpoint_rules`, and `auth` as a `prefix`, because a path begins with a slash. `exclude_patterns` refuses `/`, which fits every path, `admin/`, which fits none, and `/admin/*`, which also fits `/administrator`.
- What looks like a mistake but could be meant that way is only a warning in the log, such as `/docs*` in `exclude_patterns`, which also fits `/documents`, or the method `ANY` in `endpoint_rules`. So read the log after the first start.
- `RATELIMIT_FP_TRUSTED_PROXIES` takes addresses and networks. A host name like `nginx` never matched, and it stops the app now.
- `KEY_PREFIX` cannot be empty.
- `RATELIMIT_FP_JWT_SECRET` has to be a key that can check the tokens of every algorithm in `RATELIMIT_FP_JWT_ALGORITHMS`. For RS256 and ES256, that is the public key of the pair and not the private one.
- A setting that does not exist raises a `TypeError` when you pass it in code. An environment variable that begins with `RATELIMIT_` and is not a setting is logged.

**Responses**

- The body of a 420 is below `detail` in every response, also in those of the middleware.
- With `RATELIMIT_INCLUDE_HEADERS=false`, a 420 only has the `Retry-After` header. In 1.x it had the `RateLimit-*` headers as well.
- A response that `SlowDownMiddleware` has delayed does not have `Retry-After` any more.
- A request that waits too long for a free connection to Redis is [rejected with a 420](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/examples/USAGE.md#when-all-connections-are-in-use).
- Counters in Redis start at zero once, because the keys have a new format.

**Code that uses more than the limits**

- The exceptions `RateLimitExceeded`, `StorageUnavailable`, `FingerprintError`, `CircuitBreakerOpen` and `InvalidRuleError` are gone. Nothing ever raised them. A client over its limit is an `EnhanceYourCalm`, and a mistake in an option is a `ValueError`, also if it is a `ConfigurationError`.
- A storage backend of your own needs `check_all()` and `increment_fixed_window()`, and its `consume_token()` takes a `timestamp`. An algorithm of your own implements `check_all()` and nothing else.
- `MemoryStorage.start_cleanup_task()`, `RedisStorage(decode_responses=...)`, `CircuitBreaker(defense_mode=...)`, `RateLimiterSettings.get_global_limit_rule()`, `CircuitState.half_open_requests`, `LimiterConfig`, `DefenseContext` and the protocols `Fingerprinter` and `RateLimitAlgorithm` are gone.
- `RateLimitDep`, `ScopedRateLimiter` and the middlewares keep their limits as `RateLimitRule` objects, not as strings.
- If `LayeredDefense` rejects a request because of all clients together, `result.limit` is 0. The number of requests that the API or an endpoint takes from everyone is not a limit of this client.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/learn/01-CONCEPTS.md) | Security theory and real-world breaches |
| [02 - Architecture](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/learn/04-CHALLENGES.md) | Extension ideas and exercises |


## License

AGPL 3.0
