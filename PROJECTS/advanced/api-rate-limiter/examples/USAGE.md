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

Limits, paths and keys are checked when you create them, and the error names the option. With `@limiter.limit("5/fortnight")` the app does not start, instead of failing at the first request. For a middleware this takes one more thing: start uvicorn with `--lifespan on`, an option that `fastapi run` does not have. A middleware is created while the server starts the app, and by default uvicorn takes an error at that moment for an app without a lifespan. Then it starts anyway and answers every request with a 500.

## Three Integration Patterns

### 1. Middleware (Global)

Applies a blanket limit to every HTTP route. `/health`, `/healthz`, `/ready` and `/metrics` have none, unless `path_limits` or `include_paths` has that very path, and [WebSocket routes](#websocket-routes) are not limited at all.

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

What the options cover:

- A path in `path_limits` stands for itself and everything below it, with or without a slash at its end: the limit for `/api/upload` also applies to `/api/upload/image`, but not to `/api/uploads`.
- `include_paths` works the same way and limits nothing but the paths you list, also if `path_limits` has others.
- `exclude_paths` only stands for the very paths in it.
- `exclude_patterns` can exclude everything below a path. They are regular expressions that have to fit the start of a path: `^/admin/` fits all of `/admin/...`. To give one a flag, pass what `re.compile()` returns.

If several paths fit a request, [the one that names more of the route wins](#which-entry-applies), whichever option it stands in. A pattern names no route: what it fits has no limit, whatever the other options say.

Write a path as in the route, `/api/upload` for `@app.post("/api/upload")`. It is compared as it is, so it starts with a slash, a space is a space and not `%20`, and there are no wildcards or parameters. No request could match `POST:/api/upload`, `/api/*` or `/items/{item_id}`, and the middleware refuses them. For the items, write `/items`, or give that route a limit of its own.

A pattern has traps of its own. The middleware refuses `admin/`, because a path starts with a slash, and `/admin/*`, because the star is no wildcard there and `/administrator` would fit as well. It logs a warning if a pattern probably fits more than you want: `/docs*` fits everything that begins with `/doc`, also `/documents`. There is another warning if a pattern takes the limit from an entry of `path_limits` or `include_paths`, from its path or from everything below it, as `^/admin/` does with `/admin`. A pattern for a part of what is below, such as `^/admin/static/`, is not logged. Neither is `^(?!/api/)`, which excludes everything but `/api/`, as long as it leaves something of the entry.

A limit counts per route, not per URL:

- `/items/1` and `/items/2` use the same budget, the one of `/items/{item_id}`. This also holds for included routers and mounted apps.
- `GET /items` and `POST /items` are two routes with a budget each. `HEAD` counts as `GET`, because FastAPI answers it with the route for `GET` since version 0.170, and runs the endpoint. Other methods have a budget each, also in a mounted app that does not look at the method. Small letters make no difference: `post` counts as `POST`, because some servers pass it on, and Flask takes it.
- Paths that match no route share one budget per client.
- Every file served by `StaticFiles` or `app.frontend()` has a budget of its own, so one page with many assets does not use up its limit. It is the same budget however a client writes the path, as in `/static//logo.svg`, also if the path leaves the directory and comes back through a link. The options apply to all of these ways. The file system can still have more names for a file: a symbolic link in the directory, or other capital letters if it ignores them, as on Windows. Each of these names has a budget, and an option that names one of them does not apply to the others.
- With `app.frontend()` or `StaticFiles(html=True)`, a folder and its `index.html` share one budget as well. In `path_limits` and `include_paths`, write the folder: `/docs` applies to both of them, and `/docs/index.html` does not apply to `/docs/`. `exclude_paths` only goes by single paths and needs both, `/docs/` and `/docs/index.html`.
- Paths without a file are counted one by one as well. A client can make up as many as it likes and gets a 404 for each of them, or the start page of a frontend that has a fallback. For one limit on all of a frontend, add it to a router with `dependencies=[Depends(ScopedRateLimiter(prefix="/", default_rules=["300/minute"]))]` instead of to the app.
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

### WebSocket Routes

None of the three limits a WebSocket connection. The middleware passes it on, the decorator refuses an endpoint that takes a `WebSocket`, and a dependency fails when a client connects, also if it belongs to the router or the app the route is in. `limiter.check()` needs a `Request` as well. Limit the HTTP route on which a client gets what it needs to connect, such as a ticket, or limit new connections in the proxy in front of the app.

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

**Endpoints in `endpoint_rules` count for themselves.** A login does not use up the shared limit. The keys have the format `METHOD:/path`, with the path written as in the route: `/auth/users/{user_id}/reset` covers every user. A key for one concrete path, like `/auth/users/1/reset`, wins over the template. It goes by the text of the URL, so do not use it for a stricter limit if there is a second way to write the same thing: with an integer as `user_id`, `/auth/users/01/reset` is the same user and gets the rules of the template. A key for `GET` also applies to `HEAD`, unless there is one for `HEAD` with the same path.

No request can match a key in another form, such as `post:/auth/login`, `GET,POST:/auth/login`, `*:/auth/login` or `POST:/auth/*`. The limiter refuses it when you create it, and an empty list of rules as well. A method that HTTP does not have, like `ANY` or `PSOT`, is accepted with a warning in the log, because some servers pass it on. It never stands for other methods.

What the limiter cannot see is whether the app has such a route. `POST:/auth/logn` and `PUT:/auth/login` have the right form, and `/auth/login` gets `default_rules` instead. So try out the limits you rely on.

The prefix does not apply the limiter to any route, only `Depends(auth_limiter)` does. A route outside of the prefix that uses it gets the same rules, but counts for itself. So does every route if you leave out `prefix`. In a mounted app, the prefix and the keys can name the mount, or leave it out. The next section says which key applies if several do.

There is one mount they cannot name: one with a parameter, like `/{tenant}`, in an app that the limiter cannot see. That is an app in a function, or behind middleware that does not keep it in an attribute called `app`. Leave such a mount out of the prefix and the keys, because an entry with it never applies. And give its parameter a name that no route behind it uses. Otherwise a client can write your prefix in its place and gets a budget of its own for that.

## Which Entry Applies

If an app is mounted in another one, or served behind a root path (`uvicorn --root-path` or `FastAPI(root_path=...)`), its routes have more than one path. An app that is mounted at `/shop` behind the root path `/api` has a login at:

| Path | What it names |
|------|---------------|
| `/auth/login` | The route, as in the app it belongs to |
| `/shop/auth/login` | The mount as well |
| `/api/shop/auth/login` | The root path as well, so this is the whole URL path |

A key of `endpoint_rules` can be any of them. So can an entry of `path_limits`, `include_paths` or `exclude_paths`, if the middleware was added to the app at `/shop`. There the first one is the simplest. It applies wherever the app is served, and whatever a client sends in front of the route. The others help if one limiter is used in several apps.

**A middleware in the main app needs the mount.** It limits the routes of mounted apps too, but in its app `/auth/login` is another route. So write `/shop/auth/login` there, or the whole path. With `/auth/login`, the login of the shop has the default limit.

If several entries fit a request, **the one that names more of the route wins**, whichever option it stands in. It does not matter which limit is stricter, or which entry comes first:

1. What counts first is how much of the route an entry leaves out at its end. `/auth/login` wins over `/auth`, and also over `/shop`.
2. Then it counts how much it leaves out in front. `/shop/auth/login` wins over `/auth/login`, and `/shop` over `/`.
3. The root path is in front of every route, so it comes last. It only decides between two entries that are the same without it.

With `exclude_paths=["/auth/login"]`, the login has no limit although `path_limits` has one for `/auth`. It has one if `path_limits` names `/shop/auth/login`. If both name the same path, it is excluded.

A key of `endpoint_rules` never leaves out anything at the end, so for keys the mount decides: `POST:/shop/login` wins over `POST:/login`. If two of them name the same mount, or none, the one with a value in place of a parameter wins: `GET:/items/1` over `GET:/items/{item_id}`.

Some apps need a closer look:

- **An app in a mounted app.** With one mount at `/shop` and another one in it at `/v1`, an entry can begin at each of them: `/shop/v1/items`, `/v1/items` or `/items`. If the middleware is in the app at `/shop`, the last one does not fit.
- **A mount with a parameter**, like `/{tenant}`. A client can write anything there, and nobody should get a higher limit or none for that. So an entry of `path_limits` or `exclude_paths` cannot name a value of the parameter, and `/acme/login` does not fit, whichever app has the middleware. Of a mount at `/shops/{shop}`, it can name `/shops`. `include_paths` can name a value, because it only adds limits.
- **Keys for such a mount.** In `endpoint_rules` you can write `GET:/{tenant}/items/{item_id}` for all tenants and `GET:/acme/items/{item_id}` for one. If another key has a value as well, as in `GET:/{tenant}/items/1`, the one that has it further in front wins. The key for `acme` is for everyone who sends `/acme`, so do not give it a higher limit unless your app checks the tenant. That can also happen by accident. If the app has the routes `/info` and `/public/info`, the key `GET:/public/info` fits the second one, and it fits `/info` for a tenant called `public`. Write `GET:/{tenant}/public/info` in that case.
- **A route with a parameter**, like `/{language}/login`, also if the parameter is in the prefix of an included router. Here all options of the middleware see what the client wrote, because otherwise none of them could name a path of a route like `/{path:path}`. So a client can pick an entry: with `path_limits={"/public": "100/minute"}`, it gets that limit for the login by writing `/public/login`, and with `exclude_paths=["/public/login"]` it gets none. Limit such a route with a decorator or a dependency, which go by the route and not by the value. Or have no entry that fits a value of the parameter.
- **An app behind a Starlette `Host`.** In a key, the host takes the place of the mount, as in `POST://shop.example.org/login`. The options of the middleware only see paths and cannot name a host.

`exclude_patterns` are not a part of this. They only see the path in the app that has the middleware, and they see it as the client wrote it. With a mount or a route at `/{language}` in that app, a client can write `/public/login`, and `^/public/` takes the limit from it. So write a pattern that says what stands in place of the parameter, such as `^/[a-z]{2}/status$`. For a mount, you can also add the middleware to the mounted app.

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

An argument that is not a setting raises a `TypeError`, and if one has a similar name, the message asks if you meant that. Names are case-sensitive here, `default_limit` is not `DEFAULT_LIMIT`.

`DEFAULT_LIMIT` is what the middleware applies when it gets no limit of its own. `DEFAULT_LIMITS` are the rules for `require_rate_limit`, and for `@limiter.limit()`, `RateLimitDep()` and `limiter.check(request)` when you give them none. The list cannot be empty.

`KEY_PREFIX` is the name of your app in Redis, and by default every app is called `ratelimit`. If several apps use one Redis, give each of them a name of its own. Otherwise a client that uses up `GET:/items` in one app has used it up in the others too, as far as they have the same route and limit. An empty name is an error, because it usually comes from a variable that somebody forgot to set.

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

A variable with a typo in its name does nothing, and your limit stays at the default. So the limiter logs a warning for every variable that starts with `RATELIMIT_` and is not a setting: it `has no effect, because there is no such setting`. This includes the ones in the `.env` file. The message names the variable, never its value.

There is also a warning for a setting that needs another one to have an effect:

- the ones for Redis without `RATELIMIT_REDIS_URL`
- `TRUSTED_PROXIES` without `TRUST_X_FORWARDED_FOR`
- `JWT_ALGORITHMS` without `JWT_SECRET`
- a [fingerprint level](#many-clients-behind-one-address) other than `NORMAL`, and most `USE_*` settings, without `IP_LIMIT_MULTIPLIER`
- the ones for the [flood protection](#flood-protection) without its `ENABLED=True`

### Algorithms

| Algorithm | Best For | Trade-off |
|-----------|----------|-----------|
| `SLIDING_WINDOW` | General use (default) | After a burst, a client waits for the next window. At window edges a few requests more get through |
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

Set the key that your tokens can be checked with to give signed-in users their own budget:

```python
import os

settings = RateLimiterSettings(
    fingerprint=FingerprintSettings(
        JWT_SECRET=os.environ["JWT_SECRET"],
        JWT_ALGORITHMS=["HS256"],
    ),
)
```

The environment variables are `RATELIMIT_FP_JWT_SECRET` and `RATELIMIT_FP_JWT_ALGORITHMS`. For HS256, the tokens are signed and checked with the same secret. RS256 and ES256 have a pair of keys: the private one signs, and `JWT_SECRET` is the public one, in PEM format. They also need `uv add "pyjwt[crypto]"`. The key has to fit every algorithm in the list. A public key together with `HS256`, the private key of an RSA pair, or an algorithm that PyJWT does not have, is an error when you create the settings. No token would be valid otherwise, and all users would count as anonymous. The limiter checks the signature and the expiry, not the audience. For API keys and sessions, which only your app can check, use a [key function](#custom-key-functions).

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

`TRUSTED_PROXIES` takes addresses and networks. List every hop between the client and the app. The header is read from the right, and the first address that is not in the list is the client. Entries further left were sent by the client and are ignored, and so is the whole header when the request does not come from a listed proxy.

This only works if every proxy adds the address it got the request from. Load balancers and CDNs usually do. nginx needs a line for it, and without that line it passes on what the client wrote, so everyone can choose their own address:

```nginx
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

No other header is read. If your proxy only sends `X-Real-IP`, let it send `X-Forwarded-For`.

It takes both settings. `TRUSTED_PROXIES` on its own has no effect, and the limiter logs a warning about it. Some platforms do not tell you the address of their proxy, and for them the list can stay empty. Then the header counts from anyone, and the client is its last entry, the one that was added by whoever connected to the app. This is only safe if nobody can reach the app without the proxy, and there is a warning about that too.

uvicorn can do this too, and for a proxy on the same machine it does so by default: it takes the client address of every request from `127.0.0.1` or `::1` from `X-Forwarded-For`, before the limiter sees it. `--forwarded-allow-ips` replaces these two addresses with others. If uvicorn trusts your proxy, the limiter needs neither setting.

If there is no proxy, switch that off with `--no-proxy-headers`, which `fastapi run` and `fastapi dev` take as well. In `uvicorn.run()` it is `proxy_headers=False`, as in [`app.py`](app.py). Otherwise everyone on the same machine gets a new budget with every made-up header, and while you try out your limits, that is you.

### Flood Protection

A limit per client does not help when thousands of clients send a few requests each. `DefenseSettings` adds two limits that all clients share. They are off by default:

```python
from fastapi_420 import DefenseSettings

settings = RateLimiterSettings(
    KEY_PREFIX="myapp",
    defense=DefenseSettings(
        ENABLED=True,
        ENDPOINT_LIMIT_MULTIPLIER=10,
        ENDPOINT_LIMITS={"GET:/search": ["2000/minute"]},
        CIRCUIT_THRESHOLD=50_000,
        CIRCUIT_WINDOW=60,
        CIRCUIT_RECOVERY_TIME=30,
    ),
)
```

**Per endpoint.** All clients together can send `ENDPOINT_LIMIT_MULTIPLIER` times the limit of the route. A login with `3/minute` accepts 30 per minute from everyone. For an endpoint in `ENDPOINT_LIMITS` you set that number yourself, and it is not multiplied. Here `/search` accepts 2,000 per minute from everyone, whatever a single client may send. The keys look like those of [`endpoint_rules`](#scoped-rate-limiters), and one for `GET` applies to `HEAD` here as well. But they always name the route as a whole: `/items/{item_id}` and not `/items/1`, for a mounted app with the path it is mounted at, and without a root path. A route behind a mount [that no key can name](#scoped-rate-limiters) has no entry here either, so the multiplier applies to it.

**For the whole API.** After `CIRCUIT_THRESHOLD` requests within `CIRCUIT_WINDOW` seconds, the circuit opens for `CIRCUIT_RECOVERY_TIME` seconds, and at least until that window ends. `MODE` decides who gets through in the meantime:

| Mode | While the circuit is open |
|------|---------------------------|
| `ADAPTIVE` (default) | Users with a JWT that is valid for `JWT_SECRET`. Without a secret, nobody |
| `LOCKDOWN` | Nobody |
| `DISABLED` | There is no circuit, only the limit per endpoint |

**What a client gets to see.** Whoever is rejected by one of the two gets a 420 with the text `API is under heavy load. Please try again later.` and a `Retry-After` header. There are no `RateLimit-*` headers, because the client is not over a limit of its own.

**With Redis it needs a `KEY_PREFIX`.** All apps with the same prefix count into one circuit, so a flood on one of them would lock out the users of all. As long as you have not set a prefix, `RateLimiter` raises a `ConfigurationError`.

**Without `ENABLED=True` nothing here has an effect.** If you set one of the others and forget that one, the limiter logs a warning.

Choose the numbers before you switch this on. The limits are shared, so a flood also stops people who did nothing wrong, and an API with 170 requests per second reaches the default threshold of 10,000 per minute on a normal day. Only requests that meet a limit are counted and stopped. A route without one, or a path that the middleware excludes, is not covered.

The environment variables start with `RATELIMIT_DEFENSE_`, as in `RATELIMIT_DEFENSE_ENABLED=true`. An attack that fills the network connection of your server has to be stopped before it arrives there, for example by a CDN.

### Rate Limit Rule Format

Rules follow the pattern `count/unit`:

```
"100/minute"    "1000/hour"    "10000/day"    "5/second"
```

Accepted units: `second`, `seconds`, `sec`, `s`, `minute`, `minutes`, `min`, `m`, `hour`, `hours`, `hr`, `h`, `day`, `days`, `d`. Anything else raises a `ValueError` when you create the limit.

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

While workers count in memory, a client can use its limit once with each of them. When Redis is back, what they counted stays in memory until it has expired. If Redis goes away again, they go on with it.

A call to Redis fails after `REDIS_SOCKET_TIMEOUT` (3 seconds). Then the limiter leaves Redis alone for `REDIS_RETRY_INTERVAL` (5 seconds) before one request tries it again, so a Redis that hangs does not slow down every request. The log says when an outage starts and when it is over: `Rate limit storage is unavailable, counting in memory`, followed by the reason, and `Rate limit storage is available again`.

The timeout does not stop while your own code blocks the event loop, for example with a synchronous call in an `async def` endpoint. If that takes longer than the timeout, it looks like an outage. Put such code into a plain `def` endpoint, which runs in a worker thread, or raise the timeout.

### When All Connections Are in Use

Each `RateLimiter` opens up to `REDIS_MAX_CONNECTIONS` (100) connections in each worker. If a request finds all of them in use, it waits for one. When that takes longer than `REDIS_SOCKET_TIMEOUT`, the limiter rejects it with HTTP 420 and the text `API is under heavy load. Please try again later.` Like those of the flood protection, this response has a `Retry-After` header and no `RateLimit-*` headers.

`FALLBACK_TO_MEMORY` and `FAIL_OPEN` do not change that, because Redis is not down. Counted in memory, the request would open a second budget for its client. Allowed without counting, it would let everyone past every limit who sends enough requests at once.

The log tells you about it once per `REDIS_RETRY_INTERVAL`: `Rate limit storage is too busy, rejecting requests that cannot be counted`. Then raise `REDIS_MAX_CONNECTIONS`, or find out why Redis takes so long to answer.

Redis has a maximum of its own. `maxclients` is 10,000 unless somebody changed it, and a managed Redis often allows far fewer. `REDIS_MAX_CONNECTIONS`, times the workers, times the `RateLimiter` objects in each of them, has to stay below that. Redis refuses every connection beyond it, and the limiter cannot tell that from an outage: it counts in memory for a while, although Redis works, and a client can use its limit twice. The reason in the log is a lost connection then, and `redis-cli info stats` shows how often that happened, as `rejected_connections`.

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

See [`app.py`](app.py) in this directory for a complete FastAPI application demonstrating all three integration patterns: a middleware with a limit for every route, and stricter ones for the auth, public, and user endpoint groups.

Run it:

```bash
docker compose -f examples/docker-compose.yml up -d
uv run python examples/app.py
```

It listens on `http://127.0.0.1:42042`. Set `APP_PORT` to use another port.
