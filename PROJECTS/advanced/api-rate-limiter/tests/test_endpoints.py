"""
ⒸAngelaMos | 2026
test_endpoints.py

Tests for which endpoint a request counts against

Nearly every test sends real HTTP requests through an app, so the
result covers how the installed FastAPI and Starlette route them.

Tests:
  RateLimitMiddleware - one budget per route template, including
    routes in included routers and mounted apps
  HEAD - uses up the budget of GET, and a key for GET applies to it
  Files - one budget and the same options for a file, however a client
    writes its path
  Health checks - no limit unless an option has the very path
  Path options - which paths path_limits, include_paths and
    exclude_patterns cover, also if a URL ends with a line break
  Separate limits - middleware, decorator, dependency and slow down
    limits on one route do not use up each other, equal ones neither
  ScopedRateLimiter - which endpoint_rules key applies to a route, also
    behind middleware that changes the request, and which routes share
    the default rules
"""
from __future__ import annotations

import os
import re
import threading
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import fastapi.routing
import pytest
import starlette.routing
import time_machine
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.routing import APIRoute
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.exceptions import ExceptionMiddleware
from starlette.responses import PlainTextResponse
from starlette.routing import Host, Mount, Route, Router, compile_path
from starlette.staticfiles import StaticFiles

from fastapi_420.config import RateLimiterSettings
from fastapi_420.dependencies import (
    RateLimitDep,
    ScopedRateLimiter,
    require_rate_limit,
    set_global_limiter,
)
from fastapi_420.exceptions import HTTP_420_ENHANCE_YOUR_CALM
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware, SlowDownMiddleware
from fastapi_420.storage import MemoryStorage, RedisStorage, Storage
from fastapi_420.types import Algorithm

from tests.conftest import (
    FAKE_REDIS_URL,
    RequestFactory,
    get_statuses,
    hide,
    rewrite,
)


pytestmark = pytest.mark.usefixtures("frozen_time")
needs_frontend = pytest.mark.skipif(
    not hasattr(FastAPI,
                "frontend"),
    reason = "needs a FastAPI release that has app.frontend()",
)

LIMIT = 5
ATTEMPTS = 20
ITEM_ROUTES = [Route("/items/{item_id}", PlainTextResponse("ok"))]


def create_limiter(storage: Storage | None = None, **settings: Any) -> RateLimiter:
    """
    Create a limiter, with its own memory storage if it gets no other
    """
    return RateLimiter(
        RateLimiterSettings(LOG_VIOLATIONS = False,
                            **settings),
        storage or MemoryStorage(),
    )


def limit_with_middleware(
    app: Any,
    limit: str = f"{LIMIT}/minute",
    limiter: RateLimiter | None = None,
    **options: Any,
) -> Any:
    """
    Add RateLimitMiddleware to an app
    """
    app.add_middleware(
        RateLimitMiddleware,
        limiter = limiter or create_limiter(),
        default_limit = limit,
        **options,
    )
    return app


def create_item_router(**options: Any) -> APIRouter:
    """
    Create a router with one parameterised route
    """
    router = APIRouter(**options)

    @router.get("/{item_id}")
    async def get_item(item_id: str) -> dict[str, str]:
        return {"id": item_id}

    return router


def numbered(template: str, count: int = ATTEMPTS) -> list[str]:
    """
    Fill a path template with a different value for every request
    """
    return [template.format(i) for i in range(count)]


def as_it_is(app: Any) -> Any:
    """
    Do not wrap an app in anything
    """
    return app


def slow_down(app: Any) -> SlowDownMiddleware:
    """
    Wrap an app in the other middleware of this library
    """
    return SlowDownMiddleware(app, create_limiter(), max_delay_seconds = 0)


async def serve(request: Request) -> dict[str, bool]:
    """
    Endpoint for apps that put more than one limit on a route
    """
    return {"ok": True}


@pytest.fixture
def routes_accept_a_line_break(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Let a route serve its path with a line break behind it as well, which
    older versions of Starlette do
    """
    def compile_leniently(path: str) -> tuple[re.Pattern[str], Any, Any]:
        """
        Compile the path of a route so that it may end before a line break
        """
        pattern, template, convertors = compile_path(path)
        lenient = re.compile(pattern.pattern.replace(r"\Z", "$"), pattern.flags)
        return lenient, template, convertors

    for module in (starlette.routing, fastapi.routing):
        monkeypatch.setattr(module, "compile_path", compile_leniently)


def limit_router_and_route(limiter: RateLimiter, *rules: str) -> FastAPI:
    """
    Limit a router by the first rule and a route in it by all of them
    """
    router = APIRouter(
        prefix = "/v1",
        dependencies = [Depends(RateLimitDep(rules[0],
                                             limiter = limiter))],
    )
    router.add_api_route(
        "/items",
        serve,
        dependencies = [Depends(RateLimitDep(*rules,
                                             limiter = limiter))],
    )
    app = FastAPI()
    app.include_router(router)
    return app


def decorate_twice(limiter: RateLimiter, rule: str) -> FastAPI:
    """
    Put the same decorator on an endpoint twice
    """
    app = FastAPI()
    app.add_api_route("/v1/items", limiter.limit(rule)(limiter.limit(rule)(serve)))
    return app


def scope_twice(limiter: RateLimiter, rule: str) -> FastAPI:
    """
    Use two scoped limiters with the same prefix
    """
    limits = [
        ScopedRateLimiter(prefix = "/v1",
                          default_rules = [rule],
                          limiter = limiter) for _ in range(2)
    ]
    app = FastAPI(dependencies = [Depends(limit) for limit in limits])
    app.add_api_route("/v1/items", serve)
    return app


def limit_app_and_mounted_app(limiter: RateLimiter, rule: str) -> FastAPI:
    """
    Add the same middleware to an app and to one that is mounted in it
    """
    mounted = limit_with_middleware(FastAPI(), rule, limiter)
    mounted.add_api_route("/items", serve)
    app = limit_with_middleware(FastAPI(), rule, limiter)
    app.mount("/v1", mounted)
    return app


class TestMiddlewareEndpoints:
    """
    Tests that one route is one endpoint, whatever its path parameters
    """
    @pytest.mark.asyncio
    async def test_path_parameters_share_one_budget(self) -> None:
        app = limit_with_middleware(FastAPI())
        app.include_router(create_item_router(prefix = "/items"))

        statuses = await get_statuses(app, numbered("/items/{}", 200))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_included_routers_have_their_own_budgets(self) -> None:
        app = limit_with_middleware(FastAPI())
        version = APIRouter()
        version.include_router(create_item_router(), prefix = "/users")
        version.include_router(create_item_router(), prefix = "/orders")
        app.include_router(version, prefix = "/v1")

        users = await get_statuses(app, numbered("/v1/users/{}"))
        orders = await get_statuses(app, numbered("/v1/orders/{}"))

        assert (users.count(200), orders.count(200)) == (LIMIT, LIMIT)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("kind", [FastAPI, APIRouter])
    async def test_mounted_app_shares_one_budget_per_route(
        self,
        kind: type[FastAPI | APIRouter],
    ) -> None:
        app = limit_with_middleware(FastAPI())
        mounted = kind()
        mounted.include_router(create_item_router(prefix = "/items"))
        app.mount("/v1", mounted)

        statuses = await get_statuses(app, numbered("/v1/items/{}"))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "mount",
        [
            Mount("/v1",
                  app = CORSMiddleware(Router(routes = ITEM_ROUTES))),
            Mount("/v1",
                  routes = ITEM_ROUTES,
                  middleware = [Middleware(hide)]),
        ],
        ids = ["around a router",
               "around routes"],
    )
    async def test_middleware_of_a_mount_does_not_hide_its_routes(
        self,
        mount: Mount,
    ) -> None:
        app = limit_with_middleware(Starlette(routes = [mount]))

        statuses = await get_statuses(app, numbered("/v1/items/{}"))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_app_without_routes_is_counted_per_path(self) -> None:
        app = limit_with_middleware(FastAPI())
        app.mount("/raw", PlainTextResponse("ok"))

        many_paths = await get_statuses(app, numbered("/raw/{}"))
        one_path = await get_statuses(app, ["/raw/items"] * ATTEMPTS)

        assert (many_paths.count(200), one_path.count(200)) == (ATTEMPTS, LIMIT)

    @pytest.mark.asyncio
    async def test_mount_parameters_share_one_budget(self) -> None:
        app = limit_with_middleware(FastAPI())
        mounted = FastAPI()
        mounted.include_router(create_item_router(prefix = "/items"))
        app.mount("/tenants/{tenant}", mounted)

        statuses = await get_statuses(app, numbered("/tenants/t{}/items/1"))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_middleware_inside_a_mounted_app_sees_every_route(self) -> None:
        mounted = limit_with_middleware(FastAPI())
        mounted.include_router(create_item_router(prefix = "/items"))
        mounted.include_router(create_item_router(prefix = "/users"))
        app = Starlette(routes = [Mount("/v1", app = mounted)])

        items = await get_statuses(app, numbered("/v1/items/{}"))
        users = await get_statuses(app, numbered("/v1/users/{}"))

        assert (items.count(200), users.count(200)) == (LIMIT, LIMIT)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("prefix", ["", "/v1"])
    @pytest.mark.parametrize(
        "between",
        [[],
         [CORSMiddleware],
         [CORSMiddleware,
          slow_down]],
        ids = ["nothing between",
               "one between",
               "two between"],
    )
    async def test_app_wrapped_by_hand_has_one_budget_per_route(
        self,
        prefix: str,
        between: list[Callable[[Any],
                               Any]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        app: Any = FastAPI()
        app.include_router(create_item_router(prefix = "/items"))
        app.include_router(create_item_router(prefix = "/users"))
        for wrap in between:
            app = wrap(app)
        app = RateLimitMiddleware(app, create_limiter(), f"{LIMIT}/minute")
        if prefix:
            outer = FastAPI()
            outer.mount(prefix, app)
            app = outer

        items = await get_statuses(app, numbered(f"{prefix}/items/{{}}"))
        users = await get_statuses(app, numbered(f"{prefix}/users/{{}}"))

        assert (items.count(200), users.count(200)) == (LIMIT, LIMIT)
        assert caplog.messages == []

    @pytest.mark.asyncio
    async def test_app_with_hidden_routes_is_reported_once(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        app = RateLimitMiddleware(hide(FastAPI()), create_limiter())

        await get_statuses(app, numbered("/items/{}"))

        [message] = caplog.messages
        assert message.startswith("RateLimitMiddleware does not see the routes")

    @pytest.mark.asyncio
    async def test_middleware_that_hides_the_app_does_not_hide_its_routes(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        app = FastAPI()
        app.include_router(create_item_router(prefix = "/items"))
        app.add_middleware(hide)
        limit_with_middleware(app)

        statuses = await get_statuses(app, numbered("/items/{}"))

        assert statuses.count(200) == LIMIT
        assert caplog.messages == []

    @pytest.mark.asyncio
    async def test_app_can_be_a_mock(self) -> None:
        app = AsyncMock()
        middleware = RateLimitMiddleware(app, create_limiter())

        await middleware({"type": "lifespan"}, AsyncMock(), AsyncMock())

        app.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_wrapped_app_in_a_mount_has_one_budget_per_route(
        self,
        tmp_path: Path,
    ) -> None:
        for i in range(ATTEMPTS):
            (tmp_path / f"{i}.js").write_text("export {}")
        mounted = FastAPI()
        mounted.include_router(create_item_router(prefix = "/items"))
        mounted.include_router(create_item_router(prefix = "/users"))
        mounted.mount("/static", StaticFiles(directory = tmp_path))
        app = limit_with_middleware(FastAPI())
        app.mount("/v1", CORSMiddleware(mounted))

        items = await get_statuses(app, numbered("/v1/items/{}"))
        users = await get_statuses(app, numbered("/v1/users/{}"))
        unknown = await get_statuses(app, numbered("/v1/missing/{}"))
        files = await get_statuses(app, numbered("/v1/static/{}.js"))

        assert (items.count(200), users.count(200)) == (LIMIT, LIMIT)
        assert unknown.count(404) == LIMIT
        assert files.count(200) == ATTEMPTS

    @pytest.mark.asyncio
    async def test_host_routes_have_their_own_budgets(self) -> None:
        async def reply(_: Request) -> PlainTextResponse:
            return PlainTextResponse("ok")

        site = Starlette(routes = [Route("/a", reply), Route("/b", reply)])
        app = limit_with_middleware(Starlette(routes = [Host("test", app = site)]))

        first = await get_statuses(app, ["/a"] * ATTEMPTS)
        second = await get_statuses(app, ["/b"] * ATTEMPTS)

        assert (first.count(200), second.count(200)) == (LIMIT, LIMIT)

    @pytest.mark.asyncio
    async def test_host_is_the_one_that_other_middleware_sets(self) -> None:
        limiter = create_limiter()
        site = FastAPI()
        site.add_api_route("/items", serve)

        allowed = []
        for host in (b"shop.test", b"test"):
            app = Starlette(
                routes = [Host("shop.test",
                               app = site),
                          Mount("/",
                                app = site)]
            )
            limit_with_middleware(app, limiter = limiter)
            app.add_middleware(rewrite, headers = [(b"host", host)])
            limit_with_middleware(app, "100/minute", limiter)
            statuses = await get_statuses(app, ["/items"] * ATTEMPTS)
            allowed.append(statuses.count(200))

        assert allowed == [LIMIT, LIMIT]

    @pytest.mark.asyncio
    async def test_unknown_paths_share_one_budget(self) -> None:
        app = limit_with_middleware(FastAPI())

        statuses = await get_statuses(app, numbered("/missing/{}"))

        assert statuses == [404] * LIMIT + [HTTP_420_ENHANCE_YOUR_CALM
                                            ] * (ATTEMPTS - LIMIT)

    @pytest.mark.asyncio
    async def test_unknown_path_of_a_mounted_app_is_no_later_route(self) -> None:
        app = limit_with_middleware(FastAPI())
        app.mount("/v1", FastAPI())
        app.add_api_route("/{path:path}", serve)

        unknown = await get_statuses(app, numbered("/v1/missing/{}"))
        pages = await get_statuses(app, numbered("/pages/{}"))

        assert (unknown.count(404), pages.count(200)) == (LIMIT, LIMIT)

    @pytest.mark.asyncio
    async def test_mounted_app_without_a_start_page_is_an_unknown_path(self) -> None:
        app = limit_with_middleware(FastAPI())
        app.mount("/v1", FastAPI())

        statuses = await get_statuses(app, ["/v1", "/v1/", "/missing"] * LIMIT)

        assert statuses.count(HTTP_420_ENHANCE_YOUR_CALM) == 2 * LIMIT

    @pytest.mark.asyncio
    async def test_wrong_method_shares_the_budget_of_its_route(self) -> None:
        app = limit_with_middleware(FastAPI())
        app.include_router(create_item_router(prefix = "/items"))
        app.include_router(create_item_router(prefix = "/{section}"))

        items = await get_statuses(app, numbered("/items/{}"), method = "DELETE")
        pages = await get_statuses(app, numbered("/pages/{}"), method = "DELETE")

        assert (items.count(405), pages.count(405)) == (LIMIT, LIMIT)

    @pytest.mark.asyncio
    async def test_slash_redirects_have_their_own_budgets(self) -> None:
        app = limit_with_middleware(FastAPI())
        for name in ("users", "orders"):
            router = APIRouter(prefix = f"/{name}")

            @router.get("/")
            async def list_all() -> list[str]:
                return []

            app.include_router(router)

        users = await get_statuses(app, ["/users"] * ATTEMPTS)
        orders = await get_statuses(app, ["/orders"] * ATTEMPTS)
        served = await get_statuses(app, ["/users/"] * ATTEMPTS)

        assert (users.count(307), orders.count(307)) == (LIMIT, LIMIT)
        assert served.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_static_files_have_their_own_budgets(self, tmp_path: Path) -> None:
        for i in range(ATTEMPTS):
            (tmp_path / f"{i}.js").write_text("export {}")
        app = limit_with_middleware(FastAPI())
        app.mount("/static", StaticFiles(directory = tmp_path))

        statuses = await get_statuses(app, numbered("/static/{}.js"))

        assert statuses == [200] * ATTEMPTS

    @pytest.mark.asyncio
    @needs_frontend
    async def test_frontend_files_have_their_own_budgets(self, tmp_path: Path) -> None:
        for i in range(ATTEMPTS):
            (tmp_path / f"{i}.js").write_text("export {}")
        app = limit_with_middleware(FastAPI())
        app.frontend("/", directory = tmp_path)

        statuses = await get_statuses(app, numbered("/{}.js"))

        assert statuses == [200] * ATTEMPTS

    @pytest.mark.asyncio
    @needs_frontend
    @pytest.mark.parametrize("wrap", [as_it_is, slow_down])
    async def test_mounted_frontend_files_have_their_own_budgets(
        self,
        tmp_path: Path,
        wrap: Callable[[Any],
                       Any],
    ) -> None:
        for i in range(ATTEMPTS):
            (tmp_path / f"{i}.js").write_text("export {}")
        shop = FastAPI()
        shop.frontend("/", directory = tmp_path)
        app = limit_with_middleware(FastAPI())
        app.mount("/shop", wrap(shop))

        statuses = await get_statuses(app, numbered("/shop/{}.js"))

        assert statuses == [200] * ATTEMPTS

    @pytest.mark.asyncio
    @pytest.mark.parametrize("path", ["/health%0A", "/health%3Fx", "/health%23x"])
    async def test_encoded_path_is_not_taken_for_an_excluded_one(
        self,
        path: str,
    ) -> None:
        app = limit_with_middleware(FastAPI())
        app.include_router(create_item_router())

        statuses = await get_statuses(app, [path] * ATTEMPTS)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("path",
         "host",
         "allowed"),
        [
            ("/login",
             "test/health?",
             2),
            ("/login",
             "test/other?",
             2),
            ("/lo%0Agin",
             "test",
             LIMIT),
        ],
        ids = ["excluded path in the host",
               "other path in the host",
               "line break"],
    )
    async def test_path_limit_goes_by_the_path_that_is_served(
        self,
        path: str,
        host: str,
        allowed: int,
    ) -> None:
        app = limit_with_middleware(FastAPI(), path_limits = {"/login": "2/minute"})
        app.include_router(create_item_router())

        statuses = await get_statuses(
            app,
            [path] * ATTEMPTS,
            headers = {"Host": host},
        )

        assert statuses.count(200) == allowed


BEHIND_ANOTHER_METHOD = [
    APIRoute("/{name}",
             serve,
             methods = ["DELETE"]),
    APIRoute("/{path:path}",
             serve),
]


class TestHead:
    """
    Tests that a request with HEAD counts as one with GET
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("methods", [("GET", "HEAD"), ("HEAD", "GET")])
    @pytest.mark.parametrize(
        "routes",
        [
            [APIRoute("/items",
                      serve)],
            [APIRoute("/items",
                      serve,
                      methods = ["GET",
                                 "HEAD"])],
            [
                APIRoute("/items",
                         serve),
                APIRoute("/items",
                         serve,
                         methods = ["HEAD"]),
            ],
            [APIRoute("/items",
                      serve),
             APIRoute("/{name}",
                      serve)],
            BEHIND_ANOTHER_METHOD,
            [Mount("/items",
                   app = PlainTextResponse("ok"))],
            [],
        ],
        ids = [
            "route for GET",
            "route for both",
            "route for each",
            "route in front of one that fits as well",
            "route behind one for another method",
            "app without routes",
            "unknown path",
        ],
    )
    async def test_both_use_up_the_same_budget(
        self,
        routes: list[Any],
        methods: tuple[str,
                       str],
    ) -> None:
        app = limit_with_middleware(FastAPI(routes = routes))

        first, second = [
            await get_statuses(app,
                               ["/items"] * LIMIT,
                               method = method) for method in methods
        ]

        assert HTTP_420_ENHANCE_YOUR_CALM not in first
        assert second == [HTTP_420_ENHANCE_YOUR_CALM] * LIMIT

    @pytest.mark.asyncio
    async def test_route_of_an_included_router_can_stand_behind_another_one(
        self,
    ) -> None:
        app = limit_with_middleware(FastAPI())
        app.include_router(APIRouter(routes = BEHIND_ANOTHER_METHOD), prefix = "/v1")

        checks = await get_statuses(app, ["/v1/items"] * LIMIT, method = "HEAD")
        statuses = await get_statuses(app, ["/v1/items/1"] * LIMIT)

        assert HTTP_420_ENHANCE_YOUR_CALM not in checks
        assert statuses == [HTTP_420_ENHANCE_YOUR_CALM] * LIMIT

    @pytest.mark.asyncio
    async def test_other_methods_count_for_the_first_route_that_rejects_them(
        self,
    ) -> None:
        app = limit_with_middleware(FastAPI(routes = BEHIND_ANOTHER_METHOD))

        first = await get_statuses(app, ["/items"] * LIMIT, method = "POST")
        second = await get_statuses(app, ["/items/1"] * LIMIT, method = "POST")

        assert first + second == [405] * LIMIT * 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("create_app", [limit_router_and_route, decorate_twice])
    async def test_route_for_get_does_not_run_more_often_than_its_limit(
        self,
        create_app: Callable[[RateLimiter,
                              str],
                             FastAPI],
    ) -> None:
        app = create_app(create_limiter(), f"{LIMIT}/minute")

        checks = await get_statuses(app, ["/v1/items"] * ATTEMPTS, method = "HEAD")
        statuses = await get_statuses(app, ["/v1/items"] * ATTEMPTS)

        assert [*checks, *statuses].count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("rules",
         "allowed"),
        [
            ({
                "GET:/items/{item_id}": ["2/minute"]
            },
             [2,
              0]),
            ({
                "HEAD:/items/{item_id}": ["2/minute"]
            },
             [2,
              10]),
            (
                {
                    "GET:/items/{item_id}": ["2/minute"],
                    "HEAD:/items/{item_id}": ["3/minute"],
                },
                [3,
                 2],
            ),
            (
                {
                    "GET:/items/1": ["2/minute"],
                    "HEAD:/items/{item_id}": ["3/minute"],
                },
                [2,
                 0],
            ),
        ],
        ids = ["GET",
               "HEAD",
               "both",
               "GET with a path that says more"],
    )
    async def test_key_for_get_covers_head_unless_one_for_head_has_the_same_path(
        self,
        rules: dict[str,
                    list[str]],
        allowed: list[int],
    ) -> None:
        scoped = ScopedRateLimiter(
            default_rules = ["10/minute"],
            endpoint_rules = rules,
            limiter = create_limiter(),
        )
        app = FastAPI(dependencies = [Depends(scoped)])
        app.add_api_route("/items/{item_id}", serve, methods = ["GET", "HEAD"])

        served = []
        for method in ("HEAD", "GET"):
            statuses = await get_statuses(app, ["/items/1"] * ATTEMPTS, method = method)
            served.append(statuses.count(200))

        assert served == allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("method",
         "sent"),
        [("POST",
          "post"),
         ("POST",
          "Post"),
         ("GET",
          "head")],
    )
    async def test_small_letters_open_no_second_budget_in_an_app_that_takes_them(
        self,
        method: str,
        sent: str,
    ) -> None:
        app = limit_with_middleware(FastAPI())
        app.mount("/flask", PlainTextResponse("ok"))

        first = await get_statuses(app, ["/flask/login"] * LIMIT, method = method)
        app = rewrite(app, method = sent)
        second = await get_statuses(app, ["/flask/login"] * LIMIT)

        assert first == [200] * LIMIT
        assert second == [HTTP_420_ENHANCE_YOUR_CALM] * LIMIT


def mount_files(app: FastAPI, path: str, directory: Path) -> None:
    """
    Serve files with StaticFiles
    """
    app.mount(path, StaticFiles(directory = directory, html = True))


def mount_wrapped_files(app: FastAPI, path: str, directory: Path) -> None:
    """
    Serve files with StaticFiles behind other middleware
    """
    app.mount(path, CORSMiddleware(StaticFiles(directory = directory, html = True)))


def add_frontend(app: FastAPI, path: str, directory: Path) -> None:
    """
    Serve files with app.frontend()
    """
    app.frontend(path, directory = directory)


def include_frontend(app: FastAPI, path: str, directory: Path) -> None:
    """
    Serve files with the frontend of an included router
    """
    router = APIRouter()
    router.frontend("/", directory = directory)
    app.include_router(router, prefix = path)


def include_two_frontends(app: FastAPI, path: str, directory: Path) -> None:
    """
    Serve files with an included router whose other frontend has the prefix
    as its path
    """
    router = APIRouter()
    router.frontend("/", directory = directory)
    router.frontend(path, directory = directory.parent / "site")
    app.include_router(router, prefix = path)


SERVES_FILES = [
    mount_files,
    mount_wrapped_files,
    pytest.param(add_frontend,
                 marks = needs_frontend),
    pytest.param(include_frontend,
                 marks = needs_frontend),
]
DETOURS = [
    "/files/big.zip",
    "/files//big.zip",
    "/files///big.zip",
    "/files/%2e/big.zip",
    "/files/%2e/%2e/big.zip",
    "/files/made-up/%2e%2e/big.zip",
    "/files/big.zip/",
]
DETOURS_BY_THE_NAME_OF_THE_DIRECTORY = [
    "/files/%2e%2e/build/big.zip",
    "/files/%2e%2e//build/%2e/big.zip",
]


class TestFiles:
    """
    Tests that a file has one budget and one limit, however a client
    writes its path
    """
    @pytest.fixture
    def directory(self, tmp_path: Path) -> Path:
        """
        Create a few files that can be served
        """
        directory = tmp_path / "build"
        for name in ("big.zip", "small.zip", "index.html", "docs/index.html"):
            path = directory / name
            path.parent.mkdir(exist_ok = True, parents = True)
            path.write_text("content")
        return directory

    @pytest.mark.asyncio
    @pytest.mark.parametrize("serve_files", SERVES_FILES)
    @pytest.mark.parametrize(
        ("options",
         "allowed"),
        [
            ({},
             LIMIT),
            ({
                "path_limits": {
                    "/files/big.zip": "2/minute"
                }
            },
             2),
            ({
                "path_limits": {
                    "/files": "3/minute"
                }
            },
             3),
            ({
                "include_paths": ["/files"]
            },
             LIMIT),
            ({
                "include_paths": ["/files/big.zip"]
            },
             LIMIT),
        ],
        ids = [
            "default limit",
            "path limit",
            "path limit above",
            "included path above",
            "included path",
        ],
    )
    async def test_detours_to_a_file_do_not_avoid_its_limit(
        self,
        directory: Path,
        serve_files: Callable[[FastAPI,
                               str,
                               Path],
                              None],
        options: dict[str,
                      Any],
        allowed: int,
    ) -> None:
        app = limit_with_middleware(FastAPI(), **options)
        serve_files(app, "/files", directory)

        paths = (DETOURS + DETOURS_BY_THE_NAME_OF_THE_DIRECTORY) * 3
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == allowed
        assert set(statuses) == {200, HTTP_420_ENHANCE_YOUR_CALM}

    @pytest.mark.asyncio
    @pytest.mark.parametrize("serve_files", SERVES_FILES)
    async def test_detour_to_an_excluded_file_is_not_limited(
        self,
        directory: Path,
        serve_files: Callable[[FastAPI,
                               str,
                               Path],
                              None],
    ) -> None:
        app = limit_with_middleware(FastAPI(), exclude_paths = ["/files/big.zip"])
        serve_files(app, "/files", directory)

        excluded = await get_statuses(app, ["/files/big.zip", "/files//big.zip"] * 10)
        others = await get_statuses(app, ["/files/small.zip"] * ATTEMPTS)

        assert excluded == [200] * ATTEMPTS
        assert others.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_folder_can_have_a_name_that_begins_with_two_dots(
        self,
        directory: Path,
    ) -> None:
        folder = directory / "..data"
        folder.mkdir()
        (folder / "big.zip").write_text("content")
        app = limit_with_middleware(FastAPI())
        mount_files(app, "/files", directory)

        paths = ["/files/..data/big.zip", "/files/%2e%2e/build/..data/big.zip"]
        statuses = await get_statuses(app, paths * LIMIT)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("follow_symlink",
         "way_back"),
        [
            (False,
             "%2e%2e/build"),
            (False,
             "%2e%2e/latest"),
            (False,
             "%2e%2e/build-links/current"),
            (True,
             "%2e%2e/current"),
        ],
        ids = [
            "target",
            "link next to the target",
            "link in a folder with a similar name",
            "link that is not resolved",
        ],
    )
    async def test_directory_can_have_links_to_it(
        self,
        directory: Path,
        tmp_path: Path,
        follow_symlink: bool,
        way_back: str,
    ) -> None:
        links = tmp_path / "build-links"
        links.mkdir()
        for link in (links / "current", directory.parent / "latest"):
            link.symlink_to(directory)
        files = StaticFiles(
            directory = links / "current",
            follow_symlink = follow_symlink,
        )
        limits = {"/files/big.zip": "2/minute"}
        app = limit_with_middleware(FastAPI(), path_limits = limits)
        app.mount("/files", files)

        paths = ["/files/big.zip", f"/files/{way_back}/big.zip"]
        statuses = await get_statuses(app, paths * LIMIT)

        assert statuses.count(200) == 2
        assert set(statuses) == {200, HTTP_420_ENHANCE_YOUR_CALM}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("path",
         "detour"),
        [
            ("/files/latest.zip",
             "/files/%2e%2e/build/latest.zip"),
            ("/files/docs/index.html",
             "/files/%2e%2e/guides/index.html"),
            ("/files/missing.zip",
             "/files/%2e%2e/build/missing.zip"),
        ],
        ids = [
            "link in the directory",
            "link to a folder in it",
            "file that does not exist",
        ],
    )
    async def test_detour_has_the_name_of_the_direct_path(
        self,
        directory: Path,
        path: str,
        detour: str,
    ) -> None:
        (directory / "latest.zip").symlink_to("big.zip")
        (directory.parent / "guides").symlink_to("build/docs")
        app = limit_with_middleware(FastAPI(), path_limits = {path: "2/minute"})
        app.mount("/files", StaticFiles(directory = directory))

        statuses = await get_statuses(app, [path, detour] * LIMIT)

        rejected = statuses.count(HTTP_420_ENHANCE_YOUR_CALM)
        assert len(statuses) - rejected == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "path",
        [
            "%00/build/big.zip",
            "missing/build/big.zip",
            "file/build/big.zip",
            "build/%00",
        ],
    )
    async def test_way_out_of_the_directory_can_lead_to_nothing(
        self,
        directory: Path,
        path: str,
    ) -> None:
        async def find_nothing(*_: Any) -> PlainTextResponse:
            return PlainTextResponse(status_code = 404)

        (directory.parent / "file").touch()
        files = StaticFiles(directory = directory)
        files.get_response = find_nothing
        app = limit_with_middleware(FastAPI())
        app.mount("/files", files)

        statuses = await get_statuses(app, [f"/files/%2e%2e/{path}"] * ATTEMPTS)

        assert statuses.count(404) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize("folder", ["/made-up", "/loop"])
    async def test_event_loop_does_not_look_up_every_part_of_a_long_detour(
        self,
        directory: Path,
        monkeypatch: pytest.MonkeyPatch,
        folder: str,
    ) -> None:
        (directory.parent / "loop").symlink_to(".")
        app = limit_with_middleware(FastAPI())
        mount_files(app, "/files", directory)
        folders = 500
        looks: list[Any] = []
        lstat = os.lstat

        def look(path: Any, **options: Any) -> os.stat_result:
            """
            Note what is looked up in the file system by the event loop
            """
            if threading.current_thread() is threading.main_thread():
                looks.append(path)
            return lstat(path, **options)

        monkeypatch.setattr(os, "lstat", look)
        statuses = await get_statuses(app, [f"/files/%2e%2e{folder * folders}"])

        assert statuses == [404]
        assert len(looks) < folders

    @pytest.mark.asyncio
    @pytest.mark.parametrize("serve_files", SERVES_FILES)
    @pytest.mark.parametrize("folder", ["/files/", "/files/docs/"])
    async def test_index_file_and_its_folder_share_one_budget(
        self,
        directory: Path,
        serve_files: Callable[[FastAPI,
                               str,
                               Path],
                              None],
        folder: str,
    ) -> None:
        app = limit_with_middleware(FastAPI())
        serve_files(app, "/files", directory)

        statuses = await get_statuses(app, [folder, f"{folder}index.html"] * 10)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_limit_of_a_folder_applies_to_its_index_file(
        self,
        directory: Path,
    ) -> None:
        limits = {"/files/docs": "2/minute"}
        app = limit_with_middleware(FastAPI(), path_limits = limits)
        mount_files(app, "/files", directory)

        paths = ["/files/docs/", "/files/docs/index.html"]
        statuses = await get_statuses(app, paths * LIMIT)

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    async def test_folder_is_excluded_with_the_slash_at_its_end(
        self,
        directory: Path,
    ) -> None:
        app = limit_with_middleware(FastAPI(), exclude_paths = ["/files/docs/"])
        mount_files(app, "/files", directory)

        statuses = await get_statuses(app, ["/files/docs/"] * ATTEMPTS)

        assert statuses == [200] * ATTEMPTS

    @pytest.mark.asyncio
    async def test_parameter_of_a_mount_does_not_open_new_budgets(
        self,
        directory: Path,
    ) -> None:
        app = limit_with_middleware(FastAPI())
        mount_files(app, "/{version}/files", directory)

        statuses = await get_statuses(app, numbered("/v{}/files/big.zip"))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_detours_in_an_app_without_routes_do_not_open_new_budgets(
        self,
        directory: Path,
    ) -> None:
        app = limit_with_middleware(FastAPI())
        app.mount("/files", hide(StaticFiles(directory = directory)))

        statuses = await get_statuses(app, DETOURS * 3)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize("path", ["/big.zip", "/files/big.zip"])
    async def test_middleware_around_the_files_can_name_them_with_the_mount(
        self,
        directory: Path,
        path: str,
    ) -> None:
        files = RateLimitMiddleware(
            StaticFiles(directory = directory),
            create_limiter(),
            f"{LIMIT}/minute",
            path_limits = {path: "2/minute"},
        )
        app = limit_with_middleware(FastAPI(), "100/minute")
        app.mount("/files", files)

        statuses = await get_statuses(app, DETOURS)

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    async def test_index_file_is_like_any_other_without_the_html_mode(
        self,
        directory: Path,
    ) -> None:
        app = limit_with_middleware(FastAPI())
        app.mount("/files", StaticFiles(directory = directory))

        folder = await get_statuses(app, ["/files/"] * ATTEMPTS)
        file = await get_statuses(app, ["/files/index.html"] * ATTEMPTS)

        assert (folder.count(404), file.count(200)) == (LIMIT, LIMIT)

    @pytest.mark.asyncio
    @needs_frontend
    @pytest.mark.parametrize("serve_files", [add_frontend, include_frontend])
    @pytest.mark.parametrize("other_directory", [".", "site"])
    async def test_detours_to_a_file_are_those_of_its_own_frontend(
        self,
        directory: Path,
        serve_files: Callable[[FastAPI,
                               str,
                               Path],
                              None],
        other_directory: str,
    ) -> None:
        other = directory.parent / other_directory
        other.mkdir(exist_ok = True)
        app = limit_with_middleware(FastAPI())
        app.frontend("/", directory = other)
        serve_files(app, "/files", directory)

        paths = DETOURS + DETOURS_BY_THE_NAME_OF_THE_DIRECTORY
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @needs_frontend
    @pytest.mark.parametrize(
        "serve_files",
        [add_frontend,
         include_frontend,
         include_two_frontends],
    )
    async def test_detour_can_lead_through_the_directory_of_another_frontend(
        self,
        directory: Path,
        serve_files: Callable[[FastAPI,
                               str,
                               Path],
                              None],
    ) -> None:
        site = directory.parent / "site"
        site.mkdir()
        (site / "files").symlink_to(directory)
        limits = {"/files/big.zip": "2/minute"}
        app = limit_with_middleware(FastAPI(), path_limits = limits)
        app.frontend("/", directory = site)
        serve_files(app, "/files", directory)

        paths = ["/files/big.zip", "/files/%2e%2e/site/files/big.zip"]
        statuses = await get_statuses(app, paths * LIMIT)

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    @needs_frontend
    async def test_file_of_a_frontend_in_another_one_has_the_name_of_its_own(
        self,
        tmp_path: Path,
    ) -> None:
        site = tmp_path / "site"
        inner = site / "files"
        inner.mkdir(parents = True)
        (inner / "big.zip").write_text("content")
        (tmp_path / "files").symlink_to(inner)
        limits = {"/files/big.zip": "2/minute"}
        app = limit_with_middleware(FastAPI(), path_limits = limits)
        app.frontend("/", directory = site)
        app.frontend("/files", directory = inner)

        paths = ["/files/big.zip", "/files/%2e%2e/files/big.zip"]
        statuses = await get_statuses(app, paths * LIMIT)

        assert statuses.count(200) == 2

    @pytest.fixture
    def package(self, directory: Path, monkeypatch: pytest.MonkeyPatch) -> str:
        """
        Move the files into a package and leave the directory empty
        """
        package = directory.parent / "package_with_files"
        package.mkdir()
        (package / "__init__.py").touch()
        directory.rename(package / "assets")
        directory.mkdir()
        monkeypatch.syspath_prepend(package.parent)
        return package.name

    @pytest.mark.asyncio
    async def test_detours_can_lead_to_the_directory_of_a_package(
        self,
        directory: Path,
        package: str,
    ) -> None:
        files = StaticFiles(directory = directory, packages = [(package, "assets")])
        app = limit_with_middleware(FastAPI())
        app.mount("/files", files)

        statuses = await get_statuses(app, [*DETOURS, "/files/%2e%2e/assets/big.zip"])

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize("order", [1, -1])
    async def test_detour_through_one_directory_can_lead_to_another_one(
        self,
        directory: Path,
        package: str,
        order: int,
    ) -> None:
        static = directory.parent / "app" / "static"
        static.mkdir(parents = True)
        (static / "kit").symlink_to(directory.parent / package / "assets")
        files = StaticFiles(directory = static, packages = [(package, "assets")])
        files.all_directories = files.all_directories[:: order]
        limits = {"/files/big.zip": "2/minute"}
        app = limit_with_middleware(FastAPI(), path_limits = limits)
        app.mount("/files", files)

        detour = "/files/%2e%2e/%2e%2e/app/static/kit/big.zip"
        statuses = await get_statuses(app, ["/files/big.zip", detour] * LIMIT)

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    @needs_frontend
    async def test_unknown_paths_of_a_mounted_app_are_no_files_of_the_outer_one(
        self,
        directory: Path,
    ) -> None:
        mounted = FastAPI()
        mounted.include_router(create_item_router(prefix = "/items"))
        app = limit_with_middleware(FastAPI())
        app.mount("/v1", mounted)
        app.frontend("/", directory = directory)

        statuses = await get_statuses(app, numbered("/v1/missing/{}"))

        assert statuses.count(404) == LIMIT


class TestHealthChecks:
    """
    Tests for the paths that have no limit unless an option names them
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("path", ["/health", "/healthz", "/ready", "/metrics"])
    @pytest.mark.parametrize(
        ("limited",
         "included",
         "excluded",
         "allowed"),
        [
            ([],
             [],
             [],
             ATTEMPTS),
            (["/"],
             [],
             [],
             ATTEMPTS),
            (["{}"],
             [],
             [],
             3),
            (["{}/"],
             [],
             [],
             3),
            ([],
             ["/"],
             [],
             ATTEMPTS),
            ([],
             ["{}"],
             [],
             LIMIT),
            (["{}"],
             ["{}"],
             [],
             3),
            (["{}"],
             [],
             ["{}"],
             ATTEMPTS),
            ([],
             ["{}"],
             ["{}"],
             ATTEMPTS),
        ],
        ids = [
            "no option",
            "limit for all paths",
            "limit",
            "limit with a slash",
            "all paths included",
            "included",
            "limit and included",
            "limit and excluded",
            "included and excluded",
        ],
    )
    async def test_only_an_option_with_the_very_path_limits_one(
        self,
        path: str,
        limited: list[str],
        included: list[str],
        excluded: list[str],
        allowed: int,
    ) -> None:
        app = limit_with_middleware(
            FastAPI(),
            path_limits = {entry.format(path): "3/minute"
                           for entry in limited},
            include_paths = [entry.format(path) for entry in included],
            exclude_paths = [entry.format(path) for entry in excluded],
        )
        app.add_api_route(path, serve)

        statuses = await get_statuses(app, [path] * ATTEMPTS)

        assert statuses.count(200) == allowed


class TestPathOptions:
    """
    Tests for which paths the options of the middleware cover
    """
    @staticmethod
    async def count_allowed(path: str, **options: Any) -> int:
        """
        Request one path of an app that serves every path at 10/minute
        """
        app = limit_with_middleware(FastAPI(), "10/minute", **options)

        @app.get("/{path:path}")
        async def serve(path: str) -> str:
            return path

        return (await get_statuses(app, [path] * ATTEMPTS)).count(200)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("specific_first", [True, False])
    @pytest.mark.parametrize(
        ("path",
         "allowed"),
        [
            ("/api",
             5),
            ("/api/items",
             5),
            ("/api/upload",
             2),
            ("/api/upload/",
             2),
            ("/api/upload/image",
             2),
            ("/api/uploads",
             5),
            ("/apiary",
             10),
            ("/",
             10),
        ],
    )
    async def test_most_specific_path_limit_applies(
        self,
        path: str,
        allowed: int,
        specific_first: bool,
    ) -> None:
        limits = [("/api", "5/minute"), ("/api/upload", "2/minute")]
        path_limits = dict(reversed(limits) if specific_first else limits)

        assert await self.count_allowed(path, path_limits = path_limits) == allowed

    @pytest.mark.asyncio
    async def test_slash_covers_every_path_without_a_limit_of_its_own(self) -> None:
        path_limits = {"/api/": "5/minute", "/": "2/minute"}

        for path, allowed in (("/", 2), ("/about", 2), ("/api/items", 5)):
            assert await self.count_allowed(path, path_limits = path_limits) == allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("options",
         "allowed"),
        [
            ({
                "path_limits": {
                    "/login/": "3/minute"
                }
            },
             3),
            ({
                "path_limits": {
                    "/login": "3/minute",
                    "/login/": "5/minute"
                }
            },
             3),
            ({
                "include_paths": ["/login/"]
            },
             10),
        ],
    )
    async def test_slash_at_the_end_of_an_option_does_not_weaken_a_limit(
        self,
        options: dict[str,
                      Any],
        allowed: int,
    ) -> None:
        assert await self.count_allowed("/login", **options) == allowed

    @pytest.mark.asyncio
    @pytest.mark.usefixtures("routes_accept_a_line_break")
    @pytest.mark.parametrize(
        ("options",
         "allowed"),
        [
            ({
                "path_limits": {
                    "/login": "3/minute"
                }
            },
             3),
            ({
                "include_paths": ["/login"]
            },
             10),
            ({
                "exclude_paths": ["/login"]
            },
             10),
        ],
    )
    async def test_line_break_at_the_end_of_a_url_does_not_avoid_a_limit(
        self,
        options: dict[str,
                      Any],
        allowed: int,
    ) -> None:
        app = limit_with_middleware(FastAPI(), "10/minute", **options)
        app.add_api_route("/login", serve)

        statuses = await get_statuses(app, ["/login%0A"] * ATTEMPTS)

        assert statuses.count(200) == allowed

    @pytest.mark.asyncio
    async def test_redirect_has_the_options_of_the_path_that_was_sent(self) -> None:
        app = limit_with_middleware(FastAPI(), exclude_paths = ["/users"])
        app.add_api_route("/users/", serve)

        redirects = await get_statuses(app, ["/users"] * ATTEMPTS)
        pages = await get_statuses(app, ["/users/"] * ATTEMPTS)

        assert (redirects.count(307), pages.count(200)) == (ATTEMPTS, LIMIT)

    @pytest.mark.asyncio
    async def test_options_of_a_mounted_app_fit_what_is_hidden_in_it(self) -> None:
        limits = {"/raw/items": "2/minute"}
        mounted = limit_with_middleware(FastAPI(), path_limits = limits)
        mounted.mount("/raw", PlainTextResponse("ok"))
        app = FastAPI()
        app.mount("/v1", mounted)

        statuses = await get_statuses(app, ["/v1/raw/items"] * ATTEMPTS)

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    async def test_slash_at_the_end_of_an_option_is_for_what_is_below(self) -> None:
        path_limits = {"/login": "3/minute", "/login/": "5/minute"}

        for path, allowed in (("/login", 3), ("/login/", 5), ("/login/code", 5)):
            assert await self.count_allowed(path, path_limits = path_limits) == allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("path",
         "allowed"),
        [("/admin/users",
          ATTEMPTS),
         ("/api/admin/users",
          10)],
    )
    @pytest.mark.parametrize(
        "pattern",
        [
            r"^/admin/.*",
            re.compile(r"^/admin/"),
            re.compile(r"^/ADMIN/",
                       re.IGNORECASE),
        ],
    )
    async def test_paths_that_match_an_excluded_pattern_are_not_limited(
        self,
        path: str,
        allowed: int,
        pattern: str | re.Pattern[str],
    ) -> None:
        patterns = [pattern]

        assert await self.count_allowed(path, exclude_patterns = patterns) == allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("path",
         "allowed"),
        [
            ("/api",
             10),
            ("/api/items",
             10),
            ("/apiary",
             ATTEMPTS),
            ("/",
             ATTEMPTS),
        ],
    )
    async def test_only_included_paths_are_limited(
        self,
        path: str,
        allowed: int,
    ) -> None:
        assert await self.count_allowed(path, include_paths = ["/api"]) == allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "options",
        [
            {
                "path_limits": {
                    "/public": "10/minute"
                }
            },
            {
                "exclude_paths": ["/public/login"]
            },
            {
                "exclude_patterns": ["^/public/"]
            },
        ],
        ids = ["path limit",
               "excluded path",
               "excluded pattern"],
    )
    async def test_option_for_a_value_of_a_parameter_leaves_the_limit_of_the_route(
        self,
        options: dict[str,
                      Any],
    ) -> None:
        limiter = create_limiter()
        app = limit_with_middleware(FastAPI(), "100/minute", limiter, **options)
        app.add_api_route("/{language}/login", limiter.limit("3/minute")(serve))

        paths = ["/public/login", "/en/login"]
        statuses = await get_statuses(app, paths * ATTEMPTS)

        assert statuses.count(200) == 3


class TestSeparateLimits:
    """
    Tests that every limit on a route counts for itself
    """
    @pytest.mark.asyncio
    async def test_equal_limits_on_one_route_do_not_share(self) -> None:
        rule = f"{LIMIT}/minute"
        limiter = create_limiter(DEFAULT_LIMITS = [rule])
        set_global_limiter(limiter)
        app = limit_with_middleware(FastAPI(), rule, limiter)
        app.add_middleware(
            SlowDownMiddleware,
            limiter = limiter,
            threshold_limit = rule,
            max_delay_seconds = 0,
        )
        dependencies = [
            Depends(require_rate_limit),
            Depends(RateLimitDep(rule,
                                 limiter = limiter)),
            Depends(ScopedRateLimiter(default_rules = [rule],
                                      limiter = limiter)),
        ]

        @app.get("/items", dependencies = dependencies)
        @limiter.limit(rule)
        async def get_items(request: Request) -> dict[str, bool]:
            await limiter.check(request, rule)
            return {"ok": True}

        statuses = await get_statuses(app, ["/items"] * ATTEMPTS)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "create_app",
        [
            limit_router_and_route,
            decorate_twice,
            scope_twice,
            limit_app_and_mounted_app,
        ],
    )
    async def test_equal_limits_from_one_source_do_not_use_up_each_other(
        self,
        create_app: Callable[[RateLimiter,
                              str],
                             FastAPI],
    ) -> None:
        app = create_app(create_limiter(), f"{LIMIT}/minute")

        statuses = await get_statuses(app, ["/v1/items"] * ATTEMPTS)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("second_rule",
         "allowed"),
        [("9/hour",
          LIMIT),
         ("3/hour",
          3)]
    )
    async def test_rule_that_two_limits_have_in_common_counts_once(
        self,
        second_rule: str,
        allowed: int,
    ) -> None:
        app = limit_router_and_route(create_limiter(), f"{LIMIT}/minute", second_rule)

        statuses = await get_statuses(app, ["/v1/items"] * ATTEMPTS)

        assert statuses.count(200) == allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize("logs_in_first", [False, True])
    async def test_limit_counts_every_call_of_the_function_it_belongs_to(
        self,
        logs_in_first: bool,
    ) -> None:
        limiter = create_limiter()
        app = FastAPI()
        sent = []

        @limiter.limit(f"{LIMIT}/minute")
        async def log_in(request: Request) -> None:
            pass

        @limiter.limit(f"{LIMIT}/minute")
        async def send_code(request: Request, number: int) -> None:
            sent.append(number)

        @app.get("/codes")
        async def send_codes(request: Request) -> None:
            if logs_in_first:
                await log_in(request)
            for number in range(ATTEMPTS):
                await send_code(request, number)

        await get_statuses(app, ["/codes"])

        assert len(sent) == LIMIT

    @pytest.mark.asyncio
    async def test_every_manual_check_counts(self) -> None:
        limiter = create_limiter()
        app = FastAPI()

        @app.get("/items")
        async def get_items(request: Request) -> None:
            for _ in range(2):
                await limiter.check(request, "10/minute")

        statuses = await get_statuses(app, ["/items"] * ATTEMPTS)

        assert statuses.count(200) == 5

    @staticmethod
    def create_worker(*storages: Storage) -> FastAPI:
        """
        Create an app with an equal limit in each of the storages
        """
        limits = [
            RateLimitDep(f"{LIMIT}/minute",
                         limiter = create_limiter(storage)) for storage in storages
        ]
        app = FastAPI(dependencies = [Depends(limit) for limit in limits])
        app.add_api_route("/items", serve)
        return app

    @pytest.mark.asyncio
    @pytest.mark.usefixtures("redis_server")
    async def test_two_limiters_on_one_redis_count_a_request_once(self) -> None:
        worker = self.create_worker(
            RedisStorage(url = FAKE_REDIS_URL),
            RedisStorage(url = FAKE_REDIS_URL),
        )

        statuses = await get_statuses(worker, ["/items"] * ATTEMPTS)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.usefixtures("redis_server")
    async def test_equal_limits_in_two_storages_are_both_enforced(self) -> None:
        workers = [
            self.create_worker(MemoryStorage(),
                               RedisStorage(url = FAKE_REDIS_URL)) for _ in range(3)
        ]

        statuses = []
        for worker in workers:
            statuses += await get_statuses(worker, ["/items"] * ATTEMPTS)

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_two_algorithms_on_one_storage_count_for_themselves(
        self,
        frozen_time: time_machine.Traveller,
    ) -> None:
        storage = MemoryStorage()
        limiters = [
            create_limiter(storage,
                           ALGORITHM = algorithm)
            for algorithm in (Algorithm.TOKEN_BUCKET, Algorithm.FIXED_WINDOW)
        ]
        app = FastAPI(
            dependencies = [
                Depends(RateLimitDep(f"{LIMIT}/minute",
                                     limiter = limiter)) for limiter in limiters
            ]
        )
        app.add_api_route("/items", serve)

        burst = await get_statuses(app, ["/items"] * LIMIT)
        frozen_time.shift(30)
        in_the_same_window = await get_statuses(app, ["/items"])

        assert burst == [200] * LIMIT
        assert in_the_same_window == [HTTP_420_ENHANCE_YOUR_CALM]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("route", ["/items", "/items/{item_id}"])
    async def test_decorator_behind_middleware_gets_its_full_limit(
        self,
        route: str,
    ) -> None:
        limiter = create_limiter()
        app = limit_with_middleware(FastAPI(), "100/minute", limiter)

        @app.get(route)
        @limiter.limit("10/minute")
        async def get_item(request: Request) -> dict[str, bool]:
            return {"ok": True}

        paths = numbered(route.replace("{item_id}", "{}"))
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == 10

    @pytest.mark.asyncio
    async def test_dependency_behind_middleware_gets_its_full_limit(self) -> None:
        limiter = create_limiter()
        app = limit_with_middleware(FastAPI(), "100/minute", limiter)
        limit = Depends(RateLimitDep("10/minute", limiter = limiter))
        app.include_router(
            create_item_router(prefix = "/items",
                               dependencies = [limit])
        )

        statuses = await get_statuses(app, numbered("/items/{}"))

        assert statuses.count(200) == 10

    @pytest.mark.asyncio
    async def test_slow_down_does_not_use_up_the_hard_limit(self) -> None:
        limiter = create_limiter()
        app = limit_with_middleware(FastAPI(), limiter = limiter)
        app.include_router(create_item_router(prefix = "/items"))
        app.add_middleware(
            SlowDownMiddleware,
            limiter = limiter,
            threshold_limit = "1000/minute",
        )

        statuses = await get_statuses(app, numbered("/items/{}"))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_rules_with_one_window_count_separately(self) -> None:
        limiter = create_limiter()

        results = [
            await limiter.check(
                RequestFactory.create(),
                "30/minute",
                "20/min",
                raise_on_limit = False,
            ) for _ in range(40)
        ]

        assert sum(result.allowed for result in results) == 20

    @pytest.mark.asyncio
    @pytest.mark.parametrize("wrap", [as_it_is, CORSMiddleware, hide])
    async def test_same_route_in_two_mounted_apps_counts_separately(
        self,
        wrap: Callable[[Any],
                       Any],
    ) -> None:
        limiter = create_limiter()
        app = FastAPI()
        limit = Depends(RateLimitDep("10/minute", limiter = limiter))
        for prefix in ("/a", "/b"):
            mounted = FastAPI(dependencies = [limit])
            mounted.include_router(create_item_router(prefix = "/items"))
            app.mount(prefix, wrap(mounted))

        first = await get_statuses(app, numbered("/a/items/{}"))
        second = await get_statuses(app, numbered("/b/items/{}"))

        assert (first.count(200), second.count(200)) == (10, 10)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("wrap", [CORSMiddleware, hide])
    async def test_wrapped_app_shares_one_budget_across_mount_parameters(
        self,
        wrap: Callable[[Any],
                       Any],
    ) -> None:
        limit = Depends(RateLimitDep(f"{LIMIT}/minute", limiter = create_limiter()))
        mounted = FastAPI(dependencies = [limit])
        mounted.include_router(create_item_router(prefix = "/items"))
        app = FastAPI()
        app.mount("/tenants/{tenant}", wrap(mounted))

        statuses = await get_statuses(app, numbered("/tenants/t{}/items/1"))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize("wrap", [CORSMiddleware, hide])
    async def test_decorated_route_in_a_wrapped_app_shares_one_budget(
        self,
        wrap: Callable[[Any],
                       Any],
    ) -> None:
        mounted = FastAPI()

        @mounted.get("/items/{item_id}")
        @create_limiter().limit(f"{LIMIT}/minute")
        async def get_item(request: Request, item_id: str) -> dict[str, str]:
            return {"id": item_id}

        app = FastAPI()
        app.mount("/v1", wrap(mounted))

        statuses = await get_statuses(app, numbered("/v1/items/{}"))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize("wrap", [RateLimitMiddleware, SlowDownMiddleware])
    async def test_decorated_route_in_a_wrapped_router_shares_one_budget(
        self,
        wrap: Callable[[Any,
                        RateLimiter],
                       Any],
    ) -> None:
        @create_limiter().limit(f"{LIMIT}/minute")
        async def get_item(request: Request) -> PlainTextResponse:
            return PlainTextResponse("ok")

        router = Router(routes = [Route("/items/{item_id}", get_item)])
        app = ExceptionMiddleware(
            wrap(router,
                 create_limiter()),
            handlers = {HTTP_420_ENHANCE_YOUR_CALM: http_exception_handler},
        )

        statuses = await get_statuses(app, numbered("/items/{}"))

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_app_without_routes_does_not_share_with_the_outer_app(self) -> None:
        limiter = create_limiter()

        async def reply(request: Request) -> PlainTextResponse:
            result = await limiter.check(
                request,
                f"{LIMIT}/minute",
                raise_on_limit = False,
            )
            return PlainTextResponse(
                status_code = 200 if result.allowed else HTTP_420_ENHANCE_YOUR_CALM
            )

        async def plain_asgi_app(
            scope: Any,
            receive: Callable[[],
                              Awaitable[Any]],
            send: Callable[[Any],
                           Awaitable[None]],
        ) -> None:
            response = await reply(Request(scope))
            await response(scope, receive, send)

        app = Starlette(
            routes = [Route("/items",
                            reply),
                      Mount("/raw",
                            app = plain_asgi_app)]
        )

        outer = await get_statuses(app, ["/items"] * ATTEMPTS)
        inner = await get_statuses(app, ["/raw/items"] * ATTEMPTS)

        assert (outer.count(200), inner.count(200)) == (LIMIT, LIMIT)


class TestScopedRules:
    """
    Tests for matching endpoint_rules keys to routes
    """
    @staticmethod
    def create_app(
        endpoint_rules: dict[str,
                             list[str]],
        **settings: Any,
    ) -> FastAPI:
        """
        Create an app with a scoped POST /users/{user_id}/reset route
        """
        scoped = ScopedRateLimiter(
            default_rules = ["10/minute"],
            endpoint_rules = endpoint_rules,
            limiter = create_limiter(**settings),
        )
        router = APIRouter(dependencies = [Depends(scoped)])

        @router.post("/{user_id}/reset")
        async def reset(user_id: str) -> dict[str, str]:
            return {"id": user_id}

        app = FastAPI()
        app.include_router(router, prefix = "/users")
        return app

    @pytest.mark.asyncio
    async def test_key_with_a_path_parameter_matches_every_value(self) -> None:
        app = self.create_app({"POST:/users/{user_id}/reset": ["2/minute"]})

        statuses = await get_statuses(app, numbered("/users/{}/reset"), method = "POST")

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("prefix", ["", "/v1"])
    async def test_key_for_a_mounted_app_works_with_and_without_prefix(
        self,
        prefix: str,
    ) -> None:
        app = FastAPI()
        app.mount(
            "/v1",
            self.create_app({f"POST:{prefix}/users/{{user_id}}/reset": ["2/minute"]}),
        )

        statuses = await get_statuses(
            app,
            numbered("/v1/users/{}/reset"),
            method = "POST",
        )

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    async def test_key_with_a_host_is_only_for_the_routes_of_that_host(self) -> None:
        rules = {"POST://shop.test/users/{user_id}/reset": ["2/minute"]}
        hosts = ["shop.test", "blog.test"]
        app = Starlette(
            routes = [Host(host,
                           app = self.create_app(rules)) for host in hosts]
        )

        allowed = []
        for host in hosts:
            statuses = await get_statuses(
                app,
                numbered("/users/{}/reset"),
                method = "POST",
                headers = {"Host": host},
            )
            allowed.append(statuses.count(200))

        assert allowed == [2, 10]

    @pytest.mark.asyncio
    async def test_key_can_be_for_one_value_of_a_host(self) -> None:
        rules = {"POST://acme.shop.test/users/{user_id}/reset": ["2/minute"]}
        shop = Host("{tenant}.shop.test", app = self.create_app(rules))
        app = Starlette(routes = [shop])

        allowed = []
        for host in ("ACME.shop.test", "acme.shop.test:8000", "other.shop.test"):
            statuses = await get_statuses(
                app,
                numbered("/users/{}/reset"),
                method = "POST",
                headers = {"Host": host},
            )
            allowed.append(statuses.count(200))

        assert allowed == [2, 0, 10]

    @pytest.mark.asyncio
    async def test_key_for_one_path_wins_over_the_template(self) -> None:
        app = self.create_app(
            {
                "POST:/users/{user_id}/reset": ["5/minute"],
                "POST:/users/admin/reset": ["2/minute"],
            }
        )

        admin = await get_statuses(
            app,
            ["/users/admin/reset"] * ATTEMPTS,
            method = "POST",
        )
        others = await get_statuses(app, numbered("/users/{}/reset"), method = "POST")

        assert (admin.count(200), others.count(200)) == (2, 5)

    @pytest.mark.asyncio
    @pytest.mark.usefixtures("routes_accept_a_line_break")
    async def test_line_break_at_the_end_of_a_url_does_not_avoid_a_key(self) -> None:
        app = self.create_app(
            {
                "POST:/users/{user_id}/reset": ["5/minute"],
                "POST:/users/admin/reset": ["2/minute"],
            }
        )

        statuses = await get_statuses(
            app,
            ["/users/admin/reset%0A"] * ATTEMPTS,
            method = "POST",
        )

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    async def test_route_without_a_key_uses_the_default_rules(self) -> None:
        app = self.create_app({"POST:/users/{user_id}/delete": ["2/minute"]})

        statuses = await get_statuses(app, numbered("/users/{}/reset"), method = "POST")

        assert statuses.count(200) == 10

    @pytest.mark.asyncio
    async def test_key_for_a_method_of_an_extension_applies_to_it(self) -> None:
        scoped = ScopedRateLimiter(
            default_rules = ["10/minute"],
            endpoint_rules = {"BAN:/pages": ["2/minute"]},
            limiter = create_limiter(),
        )
        app = FastAPI(dependencies = [Depends(scoped)])
        app.add_api_route("/pages", serve, methods = ["BAN", "GET"])

        banned = await get_statuses(app, ["/pages"] * ATTEMPTS, method = "BAN")
        read = await get_statuses(app, ["/pages"] * ATTEMPTS)

        assert (banned.count(200), read.count(200)) == (2, 10)

    @pytest.mark.asyncio
    async def test_hidden_app_finds_its_keys_behind_a_limit_of_the_outer_one(
        self,
    ) -> None:
        limiter = create_limiter()
        scoped = ScopedRateLimiter(
            endpoint_rules = {"GET:/items/{item_id}": ["2/minute"]},
            limiter = limiter,
        )
        hidden = FastAPI(dependencies = [Depends(scoped)])
        hidden.include_router(create_item_router(prefix = "/items"))
        app = Starlette(routes = [Host("test", app = hide(hidden))])
        limit_with_middleware(app, "100/minute", limiter)

        statuses = await get_statuses(app, numbered("/items/{}"))

        assert statuses.count(200) == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("change",
         "key"),
        [({
            "path": "/new"
        },
          "GET:/new"),
         ({
             "method": "POST"
         },
          "POST:/{name}")],
        ids = ["path",
               "method"],
    )
    async def test_key_goes_by_what_other_middleware_makes_of_a_request(
        self,
        change: dict[str,
                     str],
        key: str,
    ) -> None:
        limiter = create_limiter()
        scoped = ScopedRateLimiter(
            endpoint_rules = {key: ["2/minute"]},
            limiter = limiter,
        )
        app = FastAPI(dependencies = [Depends(scoped)])
        for path in ("/old", "/new"):
            app.add_api_route(path, serve)
        app.add_api_route("/{name}", serve, methods = ["POST"])
        app.add_middleware(rewrite, **change)
        limit_with_middleware(app, "100/minute", limiter)

        statuses = await get_statuses(app, ["/old"] * ATTEMPTS)

        assert statuses.count(200) == 2


class TestScopedPrefix:
    """
    Tests for which routes share the default rules of a ScopedRateLimiter
    """
    @staticmethod
    def create_app(
        *paths: str,
        prefix: str = "/auth",
        limiter: RateLimiter | None = None,
        endpoint_rules: dict[str,
                             list[str]] | None = None,
    ) -> FastAPI:
        """
        Create an app with a scoped limit of 4/minute on every path
        """
        scoped = ScopedRateLimiter(
            prefix = prefix,
            default_rules = ["4/minute"],
            endpoint_rules = endpoint_rules,
            limiter = limiter or create_limiter(),
        )
        app = FastAPI(dependencies = [Depends(scoped)])

        async def serve() -> dict[str, bool]:
            return {"ok": True}

        for path in paths:
            app.add_api_route(path, serve, methods = ["GET", "POST"])
        return app

    @pytest.mark.asyncio
    async def test_routes_below_the_prefix_share_one_budget(self) -> None:
        app = self.create_app("/auth", "/auth/login", "/auth/users/{user_id}/reset")
        paths = ["/auth", "/auth/login", "/auth/users/1/reset"]

        statuses = await get_statuses(app, paths * 2)
        posted = await get_statuses(app, paths, method = "POST")

        assert statuses == [200] * 4 + [HTTP_420_ENHANCE_YOUR_CALM] * 2
        assert posted == [HTTP_420_ENHANCE_YOUR_CALM] * 3

    @pytest.mark.asyncio
    async def test_route_with_its_own_rules_leaves_the_shared_budget_alone(
        self,
    ) -> None:
        app = self.create_app(
            "/auth/login",
            "/auth/logout",
            endpoint_rules = {"GET:/auth/login": ["4/minute"]},
        )

        login = await get_statuses(app, ["/auth/login"] * ATTEMPTS)
        logout = await get_statuses(app, ["/auth/logout"] * ATTEMPTS)

        assert (login.count(200), logout.count(200)) == (4, 4)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("path", ["/items", "/authors"])
    async def test_route_outside_of_the_prefix_is_limited_on_its_own(
        self,
        path: str,
    ) -> None:
        app = self.create_app(path, "/auth/login")

        outside = await get_statuses(app, [path] * ATTEMPTS)
        inside = await get_statuses(app, ["/auth/login"] * ATTEMPTS)

        assert (outside.count(200), inside.count(200)) == (4, 4)

    @pytest.mark.asyncio
    async def test_every_route_is_limited_on_its_own_without_a_prefix(self) -> None:
        app = self.create_app("/auth/login", "/auth/logout", prefix = "")

        login = await get_statuses(app, ["/auth/login"] * ATTEMPTS)
        logout = await get_statuses(app, ["/auth/logout"] * ATTEMPTS)

        assert (login.count(200), logout.count(200)) == (4, 4)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("wrap", [as_it_is, CORSMiddleware, hide])
    async def test_mounted_apps_with_the_same_prefix_are_two_groups(
        self,
        wrap: Callable[[Any],
                       Any],
    ) -> None:
        limiter = create_limiter()
        app = FastAPI()
        for name in ("/shop", "/blog"):
            mounted = self.create_app("/auth/login", "/auth/logout", limiter = limiter)
            app.mount(name, wrap(mounted))

        allowed = []
        for name in ("/shop", "/blog"):
            paths = [f"{name}/auth/login", f"{name}/auth/logout"] * ATTEMPTS
            allowed.append((await get_statuses(app, paths)).count(200))

        assert allowed == [4, 4]

    @pytest.mark.asyncio
    @needs_frontend
    async def test_whole_frontend_can_be_one_group(self, tmp_path: Path) -> None:
        (tmp_path / "index.html").write_text("start page")
        (tmp_path / "app.js").write_text("export {}")
        scoped = ScopedRateLimiter("/", ["4/minute"], limiter = create_limiter())
        router = APIRouter(dependencies = [Depends(scoped)])
        router.frontend("/", directory = tmp_path)
        app = FastAPI()
        app.include_router(router)

        paths = ["/", "/app.js", *numbered("/made-up/{}")]
        statuses = await get_statuses(app, paths, headers = {"Accept": "text/html"})

        assert statuses.count(200) == 4

    @pytest.mark.asyncio
    async def test_parameter_of_a_mount_does_not_open_new_groups(self) -> None:
        app = FastAPI()
        app.mount("/{tenant}", self.create_app("/auth/login", "/auth/logout"))

        paths = numbered("/t{}/auth/login") + numbered("/t{}/auth/logout")
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == 4

    @pytest.mark.asyncio
    async def test_prefix_can_include_where_the_app_is_mounted(self) -> None:
        app = FastAPI()
        app.mount(
            "/v1",
            self.create_app("/auth/login",
                            "/auth/logout",
                            prefix = "/v1/auth"),
        )

        paths = ["/v1/auth/login", "/v1/auth/logout"] * ATTEMPTS
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == 4
