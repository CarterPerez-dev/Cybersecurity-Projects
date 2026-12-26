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

Counters are kept in the memory of the process. To share them between workers, set `RATELIMIT_REDIS_URL`. If the app runs behind a proxy or load balancer, [name it in the settings](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/advanced/api-rate-limiter/examples/USAGE.md#behind-a-proxy), or all clients share the address of the proxy.

Without a proxy, start uvicorn or `fastapi run` with `--no-proxy-headers`. By default, uvicorn takes the address of a client on the same machine from the `X-Forwarded-For` header, and a limit that you try out locally starts over with every made-up address.

## Upgrading from 1.x

A client can no longer reset its limit by changing a header, a cookie or the URL. That makes the default limits stricter, and a few things have to change with it:

- Behind a proxy, set `RATELIMIT_FP_TRUST_X_FORWARDED_FOR=true` and name the proxy, such as `RATELIMIT_FP_TRUSTED_PROXIES='["10.0.0.0/8"]'`. Without them, all clients share the budget of the proxy.
- The body of a 420 is below `detail` in every response, also in those of the middleware.
- An endpoint with `@limiter.limit()` has to take the `Request`. The app does not start otherwise.
- A setting that does not exist raises a `TypeError` when you pass it in code. `GLOBAL_LIMIT` and `ADAPTIVE_REDUCTION_FACTOR`, which never had an effect, are gone.
- A storage backend of your own needs `check_all()` and `increment_fixed_window()`.
- Counters in Redis start at zero once, because the keys have a new format.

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
