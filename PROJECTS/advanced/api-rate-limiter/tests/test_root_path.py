"""
ⒸAngelaMos | 2026
test_root_path.py

Tests for apps whose routes do not start at the root of the URL

A server can put a root path in front of every path, FastAPI can be
given one, and an app can be mounted in another one. A client may send
the root path of FastAPI or leave it out, and gets the same route. So a
limit must depend neither on where an app is served nor on what a
client writes in front of the route.

Tests:
  Path options - apply wherever the app is served, and can name a path
    with or without what stands in front of the app with the middleware,
    also the one of a health check
  What cannot be seen - the same if a mount is hidden, or if middleware
    has changed the path
  One budget - a client does not get a second one by leaving out the
    root path
  ScopedRateLimiter - the same for its prefix and its keys
  SlowDownMiddleware - a health check does not wait
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from starlette.applications import Starlette
from starlette.routing import Host, Mount

from fastapi_420.config import RateLimiterSettings
from fastapi_420.dependencies import ScopedRateLimiter
from fastapi_420.exceptions import HTTP_420_ENHANCE_YOUR_CALM
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware, SlowDownMiddleware
from fastapi_420.storage import MemoryStorage

from tests.conftest import get_statuses, hide, rewrite


pytestmark = pytest.mark.usefixtures("frozen_time")
needs_frontend = pytest.mark.skipif(
    not hasattr(FastAPI,
                "frontend"),
    reason = "needs a FastAPI release that has app.frontend()",
)

ROOT_PATH = "/api/v1"
ATTEMPTS = 20
STRICT = "3/minute"
DEFAULT = "10/minute"


@dataclass(frozen = True)
class Deployment:
    """
    A way to serve an app, and what a client writes in front of its paths
    """
    server_root_path: str = ""
    app_root_path: str = ""
    mounted_at: str = ""
    url_prefix: str = ""

    def spell(self, path: str) -> list[str]:
        """
        Write a path as in the route, with the path of the mount in front,
        and with the root path in front of both
        """
        root_path = self.server_root_path.rstrip("/") + self.app_root_path
        mounted = self.mounted_at + path
        return [path, mounted, root_path + mounted]


DEPLOYMENTS = [
    pytest.param(Deployment(),
                 id = "at the root"),
    pytest.param(
        Deployment(server_root_path = ROOT_PATH),
        id = "root path of the server",
    ),
    pytest.param(
        Deployment(server_root_path = f"{ROOT_PATH}/"),
        id = "root path of the server with a slash at the end",
    ),
    pytest.param(
        Deployment(app_root_path = ROOT_PATH,
                   url_prefix = ROOT_PATH),
        id = "root path of the app sent by the client",
    ),
    pytest.param(
        Deployment(app_root_path = ROOT_PATH),
        id = "root path of the app left out by the client",
    ),
    pytest.param(
        Deployment(mounted_at = ROOT_PATH,
                   url_prefix = ROOT_PATH),
        id = "mounted",
    ),
    pytest.param(
        Deployment(
            server_root_path = "/shop",
            mounted_at = ROOT_PATH,
            url_prefix = ROOT_PATH,
        ),
        id = "mounted behind a root path",
    ),
    pytest.param(
        Deployment(
            server_root_path = "/shop/",
            mounted_at = ROOT_PATH,
            url_prefix = ROOT_PATH,
        ),
        id = "mounted behind a root path with a slash at the end",
    ),
]


def create_limiter() -> RateLimiter:
    """
    Create a limiter with its own memory storage
    """
    return RateLimiter(RateLimiterSettings(LOG_VIOLATIONS = False), MemoryStorage())


def create_app(root_path: str = "", **options: Any) -> FastAPI:
    """
    Create an app that serves a few routes
    """
    app = FastAPI(**options)
    app.root_path = root_path

    async def serve() -> dict[str, bool]:
        return {"ok": True}

    for path in ("/health", "/auth/login", "/auth/logout", "/items/{item_id}"):
        app.add_api_route(path, serve)
    return app


def mount(app: Any, deployment: Deployment) -> Any:
    """
    Mount an app in another one, if the deployment says so
    """
    if not deployment.mounted_at:
        return app

    outer = FastAPI()
    outer.mount(deployment.mounted_at, app)
    return outer


def deploy(
    deployment: Deployment,
    by_hand: bool = False,
    middleware: type = RateLimitMiddleware,
    **options: Any,
) -> Any:
    """
    Serve an app behind a middleware
    """
    options["limiter"] = create_limiter()
    app: Any = create_app(deployment.app_root_path)
    if by_hand:
        app = middleware(app, **options)
    else:
        app.add_middleware(middleware, **options)
    return mount(app, deployment)


def deploy_behind_main_app(deployment: Deployment, **options: Any) -> Any:
    """
    Serve an app in one that has the middleware
    """
    app = mount(create_app(), deployment)
    app.add_middleware(RateLimitMiddleware, limiter = create_limiter(), **options)
    return app


async def count_allowed(app: Any, deployment: Deployment, *paths: str) -> list[int]:
    """
    Request each path until every limit is reached, and list how often
    each of them was served
    """
    allowed = []
    for path in paths:
        statuses = await get_statuses(
            app,
            [f"{deployment.url_prefix}{path}"] * ATTEMPTS,
            root_path = deployment.server_root_path,
        )
        allowed.append(statuses.count(200))
    return allowed


@pytest.mark.parametrize("by_hand", [False, True], ids = ["added", "by hand"])
@pytest.mark.parametrize("deployment", DEPLOYMENTS)
class TestPathOptions:
    """
    Tests that the options of the middleware apply wherever an app is served
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("options",
         "allowed"),
        [
            ({
                "path_limits": {
                    "/auth": STRICT
                }
            },
             [3,
              10,
              ATTEMPTS]),
            ({
                "include_paths": ["/auth"]
            },
             [10,
              ATTEMPTS,
              ATTEMPTS]),
            ({
                "exclude_paths": ["/auth/login"]
            },
             [ATTEMPTS,
              10,
              ATTEMPTS]),
            ({
                "exclude_patterns": [r"^/items/"]
            },
             [10,
              ATTEMPTS,
              ATTEMPTS]),
            ({
                "exclude_patterns": [r"^(?!/items/)"]
            },
             [ATTEMPTS,
              10,
              ATTEMPTS]),
        ],
        ids = [
            "path limit",
            "included path",
            "excluded path",
            "excluded pattern",
            "excluded pattern that names what to limit",
        ],
    )
    async def test_paths_are_those_of_the_routes(
        self,
        deployment: Deployment,
        by_hand: bool,
        options: dict[str,
                      Any],
        allowed: list[int],
    ) -> None:
        app = deploy(deployment, by_hand, default_limit = DEFAULT, **options)

        served = await count_allowed(
            app,
            deployment,
            "/auth/login",
            "/items/1",
            "/health",
        )

        assert served == allowed


class TestWhatStandsInFront:
    """
    Tests for options that name the root path or the path of a mount as well
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("spelling", [1, 2], ids = ["mount", "root path"])
    @pytest.mark.parametrize("deployment", DEPLOYMENTS)
    async def test_options_apply_with_it(
        self,
        deployment: Deployment,
        spelling: int,
    ) -> None:
        app = deploy(
            deployment,
            default_limit = DEFAULT,
            path_limits = {deployment.spell("/auth")[spelling]: STRICT},
            include_paths = [deployment.spell("/auth")[spelling]],
            exclude_paths = [deployment.spell("/auth/logout")[spelling]],
        )

        served = await count_allowed(
            app,
            deployment,
            "/auth/login",
            "/auth/logout",
            "/items/1",
        )

        assert served == [3, ATTEMPTS, ATTEMPTS]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("spelling", range(3), ids = ["route", "mount", "root"])
    @pytest.mark.parametrize("deployment", DEPLOYMENTS)
    async def test_health_check_can_have_a_limit(
        self,
        deployment: Deployment,
        spelling: int,
    ) -> None:
        app = deploy(
            deployment,
            default_limit = DEFAULT,
            path_limits = {deployment.spell("/health")[spelling]: STRICT},
        )

        assert await count_allowed(app, deployment, "/health") == [3]

    @pytest.mark.asyncio
    async def test_limit_that_names_more_of_the_route_wins(self) -> None:
        deployment = Deployment(server_root_path = ROOT_PATH)
        app = deploy(
            deployment,
            default_limit = DEFAULT,
            path_limits = {
                ROOT_PATH: "7/minute",
                "/auth": STRICT
            },
        )

        assert await count_allowed(app, deployment, "/auth/login", "/items/1") == [3, 7]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("serve", [deploy, deploy_behind_main_app])
    @pytest.mark.parametrize(
        "options",
        [
            {
                "path_limits": {
                    "/public": "15/minute"
                }
            },
            {
                "exclude_paths": ["/public/auth/login"]
            },
            {
                "include_paths": ["/public"]
            },
        ],
        ids = ["path limit",
               "excluded path",
               "included path"],
    )
    async def test_client_cannot_weaken_a_limit_by_a_parameter_of_the_mount(
        self,
        options: dict[str,
                      Any],
        serve: Callable[...,
                        Any],
    ) -> None:
        deployment = Deployment(mounted_at = "/{language}", url_prefix = "/public")
        app = serve(deployment, default_limit = DEFAULT, **options)

        assert await count_allowed(app, deployment, "/auth/login") == [10]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("limited",
         "allowed"),
        [("/auth",
          10),
         ("/shop/auth",
          3),
         (f"{ROOT_PATH}/shop/auth",
          3)],
    )
    async def test_middleware_of_the_main_app_needs_the_mount(
        self,
        limited: str,
        allowed: int,
    ) -> None:
        deployment = Deployment(ROOT_PATH, mounted_at = "/shop", url_prefix = "/shop")
        limits = {limited: STRICT}
        app = deploy_behind_main_app(
            deployment,
            default_limit = DEFAULT,
            path_limits = limits,
        )

        assert await count_allowed(app, deployment, "/auth/login") == [allowed]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("limited",
         "allowed"),
        [("/shops",
          3),
         ("/shops/a",
          10),
         ("/auth/login",
          3)],
    )
    async def test_part_of_the_mount_in_front_of_a_parameter_can_be_named(
        self,
        limited: str,
        allowed: int,
    ) -> None:
        deployment = Deployment(mounted_at = "/shops/{shop}", url_prefix = "/shops/a")
        app = deploy(
            deployment,
            default_limit = DEFAULT,
            path_limits = {limited: STRICT},
        )

        assert await count_allowed(app, deployment, "/auth/login") == [allowed]


class TestWhatCannotBeSeen:
    """
    Tests for an app with a limit if the way to it does not lead through
    the routes of the outermost app
    """
    @staticmethod
    def mount_in_a_hidden_app(
        path: str,
        app: FastAPI,
        front: str = "/hidden",
    ) -> FastAPI:
        """
        Mount an app in one that hides its routes from the outermost app
        """
        between, outer = FastAPI(), FastAPI()
        between.mount(path, app)
        outer.mount(front, hide(between))
        return outer

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("front",
         "limited",
         "allowed"),
        [
            ("/hidden",
             "/auth",
             3),
            ("/hidden",
             "/shop/auth",
             3),
            ("/hidden",
             "/hidden/shop/auth",
             3),
            ("/{region}",
             "/auth",
             3),
            ("/{region}",
             "/shop/auth",
             10),
        ],
    )
    async def test_hidden_mount_can_be_named_if_no_mount_has_a_parameter(
        self,
        front: str,
        limited: str,
        allowed: int,
    ) -> None:
        options = {"default_limit": DEFAULT, "path_limits": {limited: STRICT}}
        shop = deploy(Deployment(), **options)
        app = self.mount_in_a_hidden_app("/shop", shop, front)

        statuses = await get_statuses(app, ["/hidden/shop/auth/login"] * ATTEMPTS)

        assert statuses.count(200) == allowed

    @pytest.mark.asyncio
    async def test_parameter_of_a_hidden_mount_does_not_open_new_budgets(self) -> None:
        app = deploy(Deployment(), default_limit = DEFAULT)
        app = self.mount_in_a_hidden_app("/{shop}", app)

        paths = [f"/hidden/{number}/auth/login" for number in range(ATTEMPTS)]
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == 10

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("front",
         "mounted_at"),
        [
            ("/hidden",
             "/{language}"),
            ("/hidden",
             "/{item_id}"),
            ("/{region}",
             "/{language}"),
            ("/{region}",
             "/{region}"),
        ],
        ids = [
            "one parameter",
            "name that the route has too",
            "two parameters",
            "name that is used twice",
        ],
    )
    async def test_client_cannot_weaken_a_limit_by_a_parameter_of_a_hidden_mount(
        self,
        front: str,
        mounted_at: str,
    ) -> None:
        limits = {"/public": "15/minute"}
        app = deploy(Deployment(), default_limit = DEFAULT, path_limits = limits)
        app = self.mount_in_a_hidden_app(mounted_at, app, front)

        statuses = await get_statuses(app, ["/hidden/public/items/1"] * ATTEMPTS)

        assert statuses.count(200) == 10

    @pytest.mark.asyncio
    @pytest.mark.parametrize("front", ["/hidden", "/{region}"])
    @pytest.mark.parametrize("prefix", ["/items", "/shop/items", "{}/shop/items"])
    async def test_routes_with_and_without_a_parameter_are_in_one_group(
        self,
        front: str,
        prefix: str,
    ) -> None:
        scoped = ScopedRateLimiter(
            prefix = prefix.format(front),
            default_rules = [DEFAULT],
            limiter = create_limiter(),
        )
        app = create_app(dependencies = [Depends(scoped)])
        app.add_api_route("/items", lambda: None)
        app = self.mount_in_a_hidden_app("/shop", app, front)

        paths = ["/hidden/shop/items", "/hidden/shop/items/1"] * ATTEMPTS
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == 10

    @pytest.mark.asyncio
    @pytest.mark.parametrize("mounted_at", ["/{shop}", "/{item_id}"])
    async def test_parameter_of_a_hidden_mount_does_not_open_a_second_group(
        self,
        mounted_at: str,
    ) -> None:
        scoped = ScopedRateLimiter(
            prefix = "/items",
            default_rules = [DEFAULT],
            limiter = create_limiter(),
        )
        app = create_app(dependencies = [Depends(scoped)])
        app = self.mount_in_a_hidden_app(mounted_at, app)

        paths = ["/hidden/a/items/1", "/hidden/items/items/1"] * ATTEMPTS
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == 10

    @pytest.mark.asyncio
    @pytest.mark.parametrize("limited", ["/auth/login", "/shop/auth/login"])
    async def test_path_that_a_mounted_app_rewrites_is_not_one_of_the_outer_app(
        self,
        limited: str,
    ) -> None:
        options = {"default_limit": DEFAULT, "path_limits": {limited: STRICT}}
        app = deploy(Deployment(), **options)
        app.add_middleware(rewrite, path = "/auth/login")
        outer = create_app()
        outer.mount("/shop", app)

        statuses = await get_statuses(outer, ["/shop/login"] * ATTEMPTS)

        assert statuses.count(200) == 3


class TestOneBudget:
    """
    Tests that a client cannot use a limit twice by changing the URL
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("by_hand", [False, True], ids = ["added", "by hand"])
    @pytest.mark.parametrize("path", ["/items/1", "/missing"])
    async def test_root_path_of_the_app_can_be_left_out(
        self,
        path: str,
        by_hand: bool,
    ) -> None:
        deployment = Deployment(app_root_path = ROOT_PATH)
        app = deploy(deployment, by_hand, default_limit = DEFAULT)

        statuses = await get_statuses(app, deployment.spell(path) * ATTEMPTS)

        rejected = statuses.count(HTTP_420_ENHANCE_YOUR_CALM)
        assert len(statuses) - rejected == 10

    @pytest.mark.asyncio
    @needs_frontend
    async def test_file_is_the_same_with_and_without_the_root_path(
        self,
        tmp_path: Path,
    ) -> None:
        (tmp_path / "app.js").write_text("export {}")
        app = create_app(ROOT_PATH)
        app.frontend("/", directory = tmp_path)
        app.add_middleware(
            RateLimitMiddleware,
            limiter = create_limiter(),
            default_limit = DEFAULT,
        )

        paths = ["/app.js", f"{ROOT_PATH}/app.js"] * ATTEMPTS
        statuses = await get_statuses(app, paths)

        assert statuses.count(200) == 10


class TestScopedRateLimiter:
    """
    Tests that the prefix and the keys work wherever an app is served
    """
    @staticmethod
    def deploy_scoped(deployment: Deployment, **options: Any) -> Any:
        """
        Serve an app with a scoped limit on every route
        """
        scoped = ScopedRateLimiter(
            limiter = create_limiter(),
            default_rules = [DEFAULT],
            **options,
        )
        app = create_app(deployment.app_root_path, dependencies = [Depends(scoped)])
        return mount(app, deployment)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("deployment", DEPLOYMENTS)
    @pytest.mark.parametrize("path", ["/items/{item_id}", "/items/1"])
    async def test_key_applies_with_and_without_what_stands_in_front(
        self,
        deployment: Deployment,
        path: str,
    ) -> None:
        for spelling in deployment.spell(path):
            app = self.deploy_scoped(
                deployment,
                endpoint_rules = {f"GET:{spelling}": [STRICT]},
            )

            assert await count_allowed(app, deployment, "/items/1") == [3]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("deployment", DEPLOYMENTS)
    async def test_key_for_one_path_wins_over_the_template(
        self,
        deployment: Deployment,
    ) -> None:
        app = self.deploy_scoped(
            deployment,
            endpoint_rules = {
                "GET:/items/{item_id}": ["7/minute"],
                "GET:/items/1": [STRICT],
            },
        )

        assert await count_allowed(app, deployment, "/items/1", "/items/2") == [3, 7]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("deployment", DEPLOYMENTS)
    async def test_prefix_applies_with_and_without_what_stands_in_front(
        self,
        deployment: Deployment,
    ) -> None:
        for prefix in deployment.spell("/auth"):
            app = self.deploy_scoped(deployment, prefix = prefix)

            served = await count_allowed(
                app,
                deployment,
                "/auth/login",
                "/auth/logout",
                "/items/1",
            )

            assert served == [10, 0, 10]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "prefix",
        ["/auth",
         "//shop.test/auth",
         f"{ROOT_PATH}/auth"],
    )
    async def test_prefix_applies_to_an_app_behind_a_host(self, prefix: str) -> None:
        shop = self.deploy_scoped(Deployment(), prefix = prefix)
        app = Starlette(routes = [Host("shop.test", app = shop)])

        statuses = await get_statuses(
            app,
            ["/auth/login",
             "/auth/logout"] * ATTEMPTS,
            root_path = ROOT_PATH,
            headers = {"Host": "shop.test"},
        )

        assert statuses.count(200) == 10

    @pytest.mark.asyncio
    @pytest.mark.parametrize("prefix", ["/auth", "/v1/auth", f"{ROOT_PATH}/v1/auth"])
    async def test_apps_of_two_hosts_do_not_share_a_prefix(self, prefix: str) -> None:
        scoped = ScopedRateLimiter(
            prefix = prefix,
            default_rules = [DEFAULT],
            limiter = create_limiter(),
        )
        hosts = ["shop.test", "blog.test"]
        app = Starlette(
            routes = [
                Mount(
                    "/v1",
                    routes = [
                        Host(host,
                             app = create_app(dependencies = [Depends(scoped)]))
                        for host in hosts
                    ],
                )
            ]
        )

        served = []
        for host in hosts:
            statuses = await get_statuses(
                app,
                ["/v1/auth/login"] * ATTEMPTS,
                root_path = ROOT_PATH,
                headers = {"Host": host},
            )
            served.append(statuses.count(200))

        assert served == [10, 10]


class TestSlowDown:
    """
    Tests for the paths that SlowDownMiddleware leaves alone
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("by_hand", [False, True], ids = ["added", "by hand"])
    @pytest.mark.parametrize("deployment", DEPLOYMENTS)
    async def test_health_check_does_not_wait_wherever_an_app_is_served(
        self,
        deployment: Deployment,
        by_hand: bool,
        delays: list[float],
    ) -> None:
        app = deploy(
            deployment,
            by_hand,
            SlowDownMiddleware,
            threshold_limit = "1/minute",
        )

        assert await count_allowed(app, deployment, "/health") == [ATTEMPTS]
        assert delays == []
