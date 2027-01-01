"""
ⒸAngelaMos | 2025
app.py

Example FastAPI app that limits routes by middleware, by decorator and
by dependency

Shows how to wire up fastapi-420 in a real application.
RateLimitMiddleware gives every route a blanket limit, so a route that
nobody thought about has one as well. On top of that come
ScopedRateLimiter for auth endpoints with strict brute-force
protection, the @limiter.limit() decorator for public endpoints,
and RateLimitDep dependency injection for one-off limits. Includes
lifespan setup with init()/close() and Redis storage configuration.
Defines 12 routes across auth, public, user, and admin endpoint
groups, plus a health check.

No proxy runs in front of this app, so uvicorn must not read proxy
headers. By default it takes the client address from X-Forwarded-For
for requests from the same machine, and then anyone who tries the app
locally gets a new limit with every made-up header.

A mistake in a limit of the middleware shows when the server starts
the app. By default uvicorn takes that error for an app without a
lifespan and starts anyway, so the lifespan is set to "on".

Connects to:
  __init__.py - imports RateLimiter, settings, ScopedRateLimiter,
    RateLimitMiddleware
  types.py - imports Algorithm, FingerprintLevel
"""

from __future__ import annotations

import os
import uvicorn
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import (
    Depends,
    FastAPI,
    Form,
    Request,
)
from fastapi_420 import (
    RateLimiter,
    RateLimiterSettings,
    RateLimitMiddleware,
    ScopedRateLimiter,
    FingerprintSettings,
    StorageSettings,
    set_global_limiter,
    RateLimitDep,
)
from fastapi_420.types import Algorithm, FingerprintLevel


APP_PORT = int(os.environ.get("APP_PORT", "42042"))
REDIS_PORT = os.environ.get("REDIS_PORT", "6767")

storage_settings = StorageSettings(
    REDIS_URL = f"redis://localhost:{REDIS_PORT}/0",
    MEMORY_MAX_KEYS = 50_000,
)

fingerprint_settings = FingerprintSettings(
    LEVEL = FingerprintLevel.NORMAL,
)

settings = RateLimiterSettings(
    ALGORITHM = Algorithm.SLIDING_WINDOW,
    KEY_PREFIX = "myapp",
    INCLUDE_HEADERS = True,
    FAIL_OPEN = True,
    LOG_VIOLATIONS = True,
    storage = storage_settings,
    fingerprint = fingerprint_settings,
)

limiter = RateLimiter(settings = settings)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Start the limiter with the app and close it at shutdown
    """
    await limiter.init()
    set_global_limiter(limiter)
    yield
    await limiter.close()


app = FastAPI(
    title = "Rate Limited API",
    description = "Example API demonstrating fastapi_420 rate limiting",
    lifespan = lifespan,
)

app.add_middleware(
    RateLimitMiddleware,
    limiter = limiter,
    default_limit = "200/minute",
    path_limits = {"/admin": "30/minute"},
)

auth_limiter = ScopedRateLimiter(
    prefix = "/auth",
    default_rules = ["5/minute",
                     "20/hour"],
    endpoint_rules = {
        "POST:/auth/login": ["3/minute",
                             "10/hour"],
        "POST:/auth/register": ["2/minute",
                                "5/hour"],
        "POST:/auth/forgot-password": ["2/minute",
                                       "5/hour"],
    },
)

user_limiter = ScopedRateLimiter(
    prefix = "/api",
    default_rules = ["60/minute",
                     "500/hour"],
    endpoint_rules = {
        "POST:/api/upload": ["10/minute"],
        "GET:/api/export": ["5/minute"],
    },
)


@app.post("/auth/login", dependencies = [Depends(auth_limiter)])
async def login(
    username: Annotated[str,
                        Form()],
    password: Annotated[str,
                        Form()],
):
    """
    Strict rate limit: 3/minute, 10/hour
    Prevents brute force attacks
    """
    return {"token": "fake_jwt_token", "user": username}


@app.post("/auth/register", dependencies = [Depends(auth_limiter)])
async def register(
    username: Annotated[str,
                        Form()],
    email: Annotated[str,
                     Form()],
    password: Annotated[str,
                        Form()],
):
    """
    Very strict: 2/minute, 5/hour
    Prevents mass account creation
    """
    return {"user_id": 123, "username": username}


@app.post("/auth/forgot-password", dependencies = [Depends(auth_limiter)])
async def forgot_password(email: Annotated[str, Form()]):
    """
    Very strict: 2/minute, 5/hour
    Prevents email bombing
    """
    return {"message": "If that email exists, we sent a reset link"}


@app.get("/public/products")
@limiter.limit("100/minute")
async def list_products(request: Request):
    """
    Relaxed limit for public browsing
    Uses decorator style
    """
    return {"products": [{"id": 1, "name": "Widget"}]}


@app.get("/public/search")
@limiter.limit("50/minute")
async def search(request: Request, q: str):
    """
    Slightly stricter for search (more expensive)
    """
    return {"results": [], "query": q}


@app.get("/api/me", dependencies = [Depends(user_limiter)])
async def get_current_user():
    """
    Standard user endpoint: 60/minute, shared with /api/dashboard
    """
    return {"user_id": 123, "username": "johndoe"}


@app.get(
    "/api/dashboard",
    dependencies = [Depends(user_limiter)],
)
async def dashboard():
    """
    Standard user endpoint: 60/minute, shared with /api/me
    """
    return {"stats": {"visits": 1000, "conversions": 50}}


@app.post("/api/upload", dependencies = [Depends(user_limiter)])
async def upload_file():
    """
    Stricter for uploads: 10/minute
    """
    return {"file_id": "abc123", "status": "uploaded"}


@app.get("/api/export", dependencies = [Depends(user_limiter)])
async def export_data():
    """
    Very strict for exports: 5/minute
    Expensive operation
    """
    return {"download_url": "/files/export_123.csv"}


@app.get(
    "/api/settings",
    dependencies = [Depends(RateLimitDep("30/minute"))],
)
async def get_settings():
    """
    Using RateLimitDep directly for one off limits
    """
    return {"theme": "dark", "notifications": True}


@app.get("/admin/users")
async def admin_list_users():
    """
    No limit of its own, so the middleware applies its 30/minute for /admin
    In production you would add authentication
    """
    return {"users": [{"id": 1, "username": "admin"}]}


@app.get("/admin/stats")
async def admin_stats():
    """
    Limited by the middleware as well, with a budget of its own
    """
    return {"total_users": 10000, "active_today": 500}


@app.get("/health")
async def health():
    """
    Health check, which the middleware leaves alone by default
    """
    storage_healthy = await limiter._storage.health_check(
    ) if limiter._storage else False
    return {
        "status": "healthy",
        "limiter_initialized": limiter.is_initialized,
        "storage_healthy": storage_healthy,
    }


if __name__ == "__main__":
    uvicorn.run(
        app,
        host = "127.0.0.1",
        port = APP_PORT,
        lifespan = "on",
        proxy_headers = False,
    )
