"""
ⒸAngelaMos | 2026
test_endpoints.py

Tests for which endpoint a request counts against

Every test sends real HTTP requests through a FastAPI app, so the
result covers how the installed FastAPI and Starlette route them.

Tests:
  RateLimitMiddleware - one budget per route template, including
    routes in included routers and mounted apps
  Path options - which paths path_limits, include_paths and
    exclude_patterns cover
  Separate limits - middleware, decorator, dependency and slow down
    limits on one route do not use up each other, equal ones neither
  ScopedRateLimiter - which endpoint_rules key applies to a route,
    and which routes share the default rules
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import APIRouter, Depends, FastAPI, Request
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import PlainTextResponse
from starlette.routing import Host, Mount, Route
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

from tests.conftest import FAKE_REDIS_URL, RequestFactory, get_statuses


pytestmark = pytest.mark.usefixtures("frozen_time")
needs_frontend = pytest.mark.skipif(
    not hasattr(FastAPI,
                "frontend"),
    reason = "needs a FastAPI release that has app.frontend()",
)

LIMIT = 5
ATTEMPTS = 20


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


def hide(app: Any) -> Any:
    """
    Wrap an app in a function, which does not show what it wraps
    """
    async def wrapper(
        scope: Any,
        receive: Callable[[],
                          Awaitable[Any]],
        send: Callable[[Any],
                       Awaitable[None]],
    ) -> None:
        await app(scope, receive, send)

    return wrapper


async def serve(request: Request) -> dict[str, bool]:
    """
    Endpoint that every app with two equal limits serves at /v1/items
    """
    return {"ok": True}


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
    async def test_unknown_paths_share_one_budget(self) -> None:
        app = limit_with_middleware(FastAPI())

        statuses = await get_statuses(app, numbered("/missing/{}"))

        assert statuses == [404] * LIMIT + [HTTP_420_ENHANCE_YOUR_CALM
                                            ] * (ATTEMPTS - LIMIT)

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
        ("path",
         "allowed"),
        [("/admin/users",
          ATTEMPTS),
         ("/api/admin/users",
          10)],
    )
    async def test_paths_that_match_an_excluded_pattern_are_not_limited(
        self,
        path: str,
        allowed: int,
    ) -> None:
        patterns = [r"^/admin/.*"]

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
        Create an app with a scoped POST /{user_id}/reset route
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
    async def test_route_without_a_key_uses_the_default_rules(self) -> None:
        app = self.create_app({"POST:/users/{user_id}/delete": ["2/minute"]})

        statuses = await get_statuses(app, numbered("/users/{}/reset"), method = "POST")

        assert statuses.count(200) == 10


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
