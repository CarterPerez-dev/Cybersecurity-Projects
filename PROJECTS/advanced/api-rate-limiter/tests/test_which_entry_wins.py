"""
ⒸAngelaMos | 2026
test_which_entry_wins.py

Tests for the entry of an option that decides if several fit a request

The rule is written down in examples/USAGE.md: the entry that names more
of the route wins, whichever option it stands in. Examples show what
that means. Then sites are put together at random, from root paths,
mounts in mounts, hosts, parameters and static files, with options that
name their routes in every possible way. Site reads the rule segment by
segment, and the limit that a response shows has to be the one that
follows from that.

Tests:
  Examples - two entries that fit the same request, in one option or in
    two, and which of them decides
  Random sites - the options of RateLimitMiddleware, in the app with the
    route or in one around it, and the keys of a ScopedRateLimiter
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from itertools import product
from pathlib import Path
from random import Random
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from httpx import Response
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.routing import Host
from starlette.staticfiles import StaticFiles

from fastapi_420.config import RateLimiterSettings
from fastapi_420.dependencies import ScopedRateLimiter
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware
from fastapi_420.storage import MemoryStorage
from fastapi_420.types import RateLimitResult

from tests.conftest import get_responses, hide


DEFAULT = 99
SEEDS = range(40)
SITES_PER_SEED = 5

ROOT_PATHS = ["", "/api", "/api/", "/auth"]
MOUNTS = ["/shop", "/auth", "/login", "/shops/{shop}", "/{tenant}"]
HOSTS = ["//shop.test", "//{tenant}.test"]
VALUES = ["acme", "auth", "login", "shop"]
ROUTES = ["/login", "/auth/login", "/auth/logout", "/items/{item_id}", "/health"]
FILES = ["/static/big.zip", "/static/docs/a.txt"]
DETOURS = ["/", "//", "/%2e/", "/made-up/%2e%2e/", "/%2e%2e/files/"]


@dataclass(frozen = True)
class Part:
    """
    A part of an address, as a client writes it and as an app does
    """
    sent: str
    template: str

    @property
    def is_host(self) -> bool:
        """
        Check if this is a host, which no path contains
        """
        return self.template.startswith("//")


@dataclass(frozen = True)
class Site:
    """
    What stands in front of an app: a root path, and mounts or a host

    A client can leave out the root path that an app gave itself
    """
    root_path: str
    fronts: list[Part]
    is_set_by_server: bool = True
    is_left_out: bool = False

    @property
    def mount(self) -> Part:
        """
        Put all mounts together to one part, without the hosts
        """
        mounts = [part for part in self.fronts if not part.is_host]
        return Part(
            "".join(part.sent for part in mounts),
            "".join(part.template for part in mounts),
        )

    def build(self, app: Any, wrap: Callable[[Any], Any], wrapped: int) -> Any:
        """
        Put everything in front of an app, and wrap one of the apps on the
        way, which has that many parts in front
        """
        for position in range(len(self.fronts), -1, -1):
            if position == 0 and not self.is_set_by_server:
                app.root_path = self.root_path
            if position == wrapped:
                app = wrap(app)
            if position == 0:
                break

            front, inner = self.fronts[position - 1].template, app
            if front.startswith("//"):
                app = Starlette(routes = [Host(front.removeprefix("//"), app = inner)])
            else:
                app = FastAPI()
                app.mount(front, inner)
        return app

    async def request(self, app: Any, path: str) -> Response:
        """
        Request a path of the innermost app

        Without its root path, a path that begins with the same text would
        lead to another route, and one behind a mount to none
        """
        from_server, from_client = self.root_path, ""
        if not self.is_set_by_server:
            from_server, from_client = "", self.root_path
            not_alone = ("/static", self.root_path.rstrip("/"))
            is_needed = self.mount.sent or path.startswith(not_alone)
            if self.is_left_out and not is_needed:
                from_client = ""

        hosts = [part.sent.removeprefix("//") for part in self.fronts if part.is_host]
        [response] = await get_responses(
            app,
            [f"{from_client}{self.mount.sent}{path}"],
            root_path = from_server,
            headers = {"Host": hosts[0] if hosts else "test"},
        )
        assert response.status_code == 200, (self, path)
        return response

    def read(self, entry: str, path: str, as_sent: bool) -> tuple[int, ...] | None:
        """
        Tell how much of the way to a path an entry names, None if it does
        not fit

        The first number is what it leaves out at the end. Then comes what
        it names in front, and at last if it has the root path. A parameter
        has its name there, unless the path is read as the client sent it
        """
        mounts = [
            part.sent if as_sent else part.template
            for part in self.fronts
            if not part.is_host
        ]
        segments = split(entry)
        readings = []

        for named in range(len(mounts) + 1):
            way = split("".join(mounts[len(mounts) - named :]) + path)
            if way[: len(segments)] == segments:
                readings.append((len(segments) - len(way), named, 0))

            way = split(self.root_path) + way
            if named == len(mounts) and way[: len(segments)] == segments:
                readings.append((len(segments) - len(way), named, 1))

        return max(readings, default = None)

    def expect_limit(self, path: Part, options: dict[str, Any]) -> int | None:
        """
        Get the limit that a middleware gives a path of its app, None if it
        gives none

        Only include_paths goes by what a client sent in place of the
        parameter of a mount, wherever the mount is
        """
        limits, included, excluded = (
            {
                entry: reading
                for entry in options[option]
                if (reading := self.read(entry, spelling, as_sent))
            }
            for option, spelling, as_sent in (
                ("path_limits", path.template, False),
                ("include_paths", path.sent, True),
                ("exclude_paths", path.template, False),
            )
        )
        others = [*limits.values(), *included.values()]
        exclusions = [reading for reading in excluded.values() if reading[0] == 0]

        if options["include_paths"] and not included:
            return None
        if exclusions and all(max(exclusions) >= other for other in others):
            return None
        if path.sent == "/health" and all(other[0] < 0 for other in others):
            return None
        if not limits:
            return DEFAULT
        return int(options["path_limits"][max(limits, key = limits.get)].split("/")[0])

    def list_keys(self, route: Part) -> dict[tuple[Any, ...], str]:
        """
        List every way to write a key for a route, by how much it names

        What it names in front comes first, and then the host. Then a value
        counts more than the name of a parameter, from the front to the
        end. At last comes the root path, which stands in front of it all
        """
        keys = {}
        for named, has_host in product(range(len(self.fronts) + 1), (0, 1)):
            front = self.fronts[len(self.fronts) - named :]
            parts = [part for part in front if has_host or not part.is_host] + [route]
            for has_value in product((0, 1), repeat = len(parts)):
                key = "".join(
                    part.sent if is_value else part.template
                    for part, is_value in zip(parts, has_value, strict = True)
                )
                keys[named, has_host, has_value, 0] = key
                if named == len(self.fronts):
                    whole = self.root_path.rstrip("/") + key
                    keys[named, has_host, has_value, 1] = whole
        return keys

    def expect_key(self, route: Part, limits: dict[str, int]) -> int:
        """
        Get the limit of the key that names the most of the way to a route
        """
        keys = self.list_keys(route)
        fitting = [reading for reading, key in keys.items() if key in limits]
        return limits[keys[max(fitting)]] if fitting else DEFAULT


def split(path: str) -> list[str]:
    """
    List the segments of a path
    """
    return [segment for segment in path.split("/") if segment]


def create_limiter() -> RateLimiter:
    """
    Create a limiter with its own memory storage
    """
    return RateLimiter(RateLimiterSettings(LOG_VIOLATIONS = False), MemoryStorage())


def create_app(scoped: ScopedRateLimiter | None = None) -> FastAPI:
    """
    Create an app whose routes tell what a scoped limit was
    """
    app = FastAPI()

    async def show_limit(result: RateLimitResult = Depends(scoped)) -> int:
        return result.limit

    async def show_nothing() -> None:
        return None

    for route in ROUTES:
        app.add_api_route(route, show_limit if scoped else show_nothing)
    return app


def add_middleware(app: Any, wrapping: str = "added", **options: Any) -> Any:
    """
    Add RateLimitMiddleware to an app or put it around the app by hand
    """
    options["limiter"] = create_limiter()
    options["default_limit"] = f"{DEFAULT}/minute"
    if wrapping == "by hand":
        return RateLimitMiddleware(app, **options)

    app.add_middleware(RateLimitMiddleware, **options)
    return hide(app) if wrapping == "hidden" else app


def read_limit(response: Response) -> int | None:
    """
    Read the limit of a middleware from a response, None if it had none
    """
    limit = response.headers.get("RateLimit-Limit")
    return int(limit) if limit else None


class TestExamples:
    """
    Tests for two entries that fit the same request
    """
    SHOP = Site("/api", [Part("/shop", "/shop")])
    TENANT = Site("/api", [Part("/acme", "/{tenant}")])
    HOST = Site("/api", [Part("//shop.test", "//shop.test")])

    @pytest.mark.asyncio
    @pytest.mark.parametrize("limits", [(3, 8), (8, 3)], ids = ["stricter", "laxer"])
    @pytest.mark.parametrize("winner_first", [True, False])
    @pytest.mark.parametrize(
        ("winner",
         "loser"),
        [
            ("/auth/login",
             "/auth"),
            ("/shop/auth/login",
             "/auth/login"),
            ("/api/shop/auth/login",
             "/shop/auth/login"),
            ("/auth/login",
             "/shop/auth"),
            ("/shop/auth",
             "/auth/"),
            ("/auth",
             "/shop"),
            ("/shop",
             "/"),
            ("/",
             "/api"),
        ],
    )
    async def test_path_limit_that_names_more_wins(
        self,
        winner: str,
        loser: str,
        winner_first: bool,
        limits: tuple[int,
                      int],
    ) -> None:
        entries = [(winner, f"{limits[0]}/minute"), (loser, f"{limits[1]}/minute")]
        path_limits = dict(entries if winner_first else reversed(entries))
        app = add_middleware(create_app(), path_limits = path_limits)

        response = await self.SHOP.request(self.SHOP.build(app, str, -1), "/auth/login")

        assert read_limit(response) == limits[0]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("options",
         "limit"),
        [
            (
                {
                    "exclude_paths": ["/auth/login"],
                    "path_limits": {
                        "/auth": "3/minute"
                    },
                },
                None,
            ),
            (
                {
                    "exclude_paths": ["/auth/login"],
                    "path_limits": {
                        "/auth/login": "3/minute"
                    },
                },
                None,
            ),
            (
                {
                    "exclude_paths": ["/shop/auth/login"],
                    "path_limits": {
                        "/auth/login": "3/minute"
                    },
                },
                None,
            ),
            (
                {
                    "exclude_paths": ["/auth/login"],
                    "path_limits": {
                        "/shop/auth/login": "3/minute"
                    },
                },
                3,
            ),
            (
                {
                    "exclude_paths": ["/auth/login"],
                    "include_paths": ["/shop/auth/login"],
                },
                DEFAULT,
            ),
            (
                {
                    "exclude_patterns": ["^/auth/"],
                    "path_limits": {
                        "/shop/auth/login": "3/minute"
                    },
                },
                None,
            ),
        ],
        ids = [
            "excluded path names more",
            "both name the same",
            "excluded path names the mount",
            "path limit names the mount",
            "included path names the mount",
            "pattern",
        ],
    )
    async def test_rule_holds_across_options(
        self,
        options: dict[str,
                      Any],
        limit: int | None,
    ) -> None:
        app = self.SHOP.build(add_middleware(create_app(), **options), str, -1)

        response = await self.SHOP.request(app, "/auth/login")

        assert read_limit(response) == limit

    @pytest.mark.asyncio
    @pytest.mark.parametrize("limits", [(3, 8), (8, 3)], ids = ["stricter", "laxer"])
    @pytest.mark.parametrize(
        ("site",
         "path",
         "winner",
         "loser"),
        [
            (SHOP,
             "/login",
             "/shop/login",
             "/login"),
            (SHOP,
             "/items/1",
             "/shop/items/{item_id}",
             "/items/1"),
            (SHOP,
             "/items/1",
             "/items/1",
             "/items/{item_id}"),
            (SHOP,
             "/items/1",
             "/shop/items/1",
             "/api/shop/items/{item_id}"),
            (SHOP,
             "/items/1",
             "/api/shop/items/1",
             "/shop/items/1"),
            (TENANT,
             "/login",
             "/{tenant}/login",
             "/login"),
            (TENANT,
             "/login",
             "/acme/login",
             "/{tenant}/login"),
            (TENANT,
             "/items/1",
             "/acme/items/{item_id}",
             "/{tenant}/items/1"),
            (TENANT,
             "/items/1",
             "/{tenant}/items/1",
             "/{tenant}/items/{item_id}"),
            (HOST,
             "/login",
             "//shop.test/login",
             "/login"),
            (HOST,
             "/login",
             "//shop.test/login",
             "/api/login"),
        ],
    )
    async def test_key_that_names_more_wins(
        self,
        site: Site,
        path: str,
        winner: str,
        loser: str,
        limits: tuple[int,
                      int],
    ) -> None:
        rules = {
            f"GET:{winner}": [f"{limits[0]}/minute"],
            f"GET:{loser}": [f"{limits[1]}/minute"],
        }
        scoped = ScopedRateLimiter(limiter = create_limiter(), endpoint_rules = rules)

        response = await site.request(site.build(create_app(scoped), str, -1), path)

        assert response.json() == limits[0]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("key",
         "limit"),
        [("/auth/login",
          8),
         ("/{tenant}/auth/login",
          3)],
    )
    async def test_tenant_can_have_the_name_of_a_part_of_a_route(
        self,
        key: str,
        limit: int,
    ) -> None:
        rules = {f"GET:{key}": ["8/minute"], "GET:/login": ["3/minute"]}
        scoped = ScopedRateLimiter(limiter = create_limiter(), endpoint_rules = rules)
        site = Site("", [Part("/auth", "/{tenant}")])

        response = await site.request(site.build(create_app(scoped), str, -1), "/login")

        assert response.json() == limit


@pytest.mark.parametrize("seed", SEEDS)
class TestRandomSites:
    """
    Tests that compare sites with a reading of the rule
    """
    @pytest.fixture
    def rnd(self, seed: int) -> Random:
        """
        Create a generator that makes the same choices in every run
        """
        return Random(seed)  # noqa: S311 - a test has nothing to keep secret

    @pytest.fixture(scope = "class")
    def directory(self, tmp_path_factory: pytest.TempPathFactory) -> Path:
        """
        Create the files that are served below /static
        """
        directory = tmp_path_factory.mktemp("site") / "files"
        for file in FILES:
            path = directory / file.removeprefix("/static/")
            path.parent.mkdir(parents = True, exist_ok = True)
            path.write_text("content")
        return directory

    @staticmethod
    def fill(rnd: Random, template: str) -> Part:
        """
        Write a part of an address with a value for every parameter
        """
        return Part(re.sub(r"{\w+}", lambda _: rnd.choice(VALUES), template), template)

    def create_site(self, rnd: Random) -> Site:
        """
        Choose what stands in front of an app
        """
        fronts = [self.fill(rnd, rnd.choice(MOUNTS)) for _ in range(rnd.randrange(4))]
        if rnd.random() < 0.3:
            host = self.fill(rnd, rnd.choice(HOSTS))
            fronts.insert(rnd.randint(0, len(fronts)), host)

        only_server = bool(fronts) and fronts[0].is_host
        return Site(
            rnd.choice(ROOT_PATHS),
            fronts,
            is_set_by_server = only_server or rnd.random() < 0.5,
            is_left_out = rnd.random() < 0.5,
        )

    @staticmethod
    def write_path(
        rnd: Random,
        site: Site,
        paths: list[str],
        is_complete: bool = False,
    ) -> str:
        """
        Write a path of an app in one of the possible ways, or only the
        beginning of it
        """
        mounts = [part.sent for part in site.fronts if not part.is_host]
        named = rnd.randint(0, len(mounts))
        path = "".join(mounts[len(mounts) - named :]) + rnd.choice(paths)
        if named == len(mounts) and rnd.random() < 0.4:
            path = site.root_path.rstrip("/") + path

        segments = split(path)
        end = len(segments) if is_complete else rnd.randint(0, len(segments))
        return f"/{'/'.join(segments[: end])}"

    def choose_options(
        self,
        rnd: Random,
        site: Site,
        paths: list[str],
    ) -> dict[str,
              Any]:
        """
        Choose options that name some of the paths, or what is above them
        """
        write = partial(self.write_path, rnd, site, paths)
        limited = [write() for _ in range(4)]
        included = [write() for _ in range(rnd.choice([0, 0, 1, 2]))]
        excluded = [write(is_complete = True) for _ in range(rnd.choice([0, 1, 2]))]
        return {
            "path_limits": {
                path: f"{limit}/minute"
                for limit, path in enumerate(limited, 2)
            },
            "include_paths": included,
            "exclude_paths": excluded,
        }

    @pytest.mark.asyncio
    async def test_middleware_follows_the_rule(
        self,
        rnd: Random,
        directory: Path,
    ) -> None:
        for _ in range(SITES_PER_SEED):
            site = self.create_site(rnd)
            in_front = rnd.randint(0, len(site.fronts))
            outer = Site(site.root_path, site.fronts[: in_front])
            behind = Site("", site.fronts[in_front :]).mount

            paths = [self.fill(rnd, route).sent for route in ROUTES] + FILES
            sent_paths = [behind.sent + path for path in paths]
            options = self.choose_options(rnd, outer, sent_paths)
            wrapping = rnd.choice(["added", "by hand", "hidden"])
            wrap = partial(add_middleware, wrapping = wrapping, **options)

            app = create_app()
            app.mount("/static", StaticFiles(directory = directory))
            app = site.build(app, wrap, in_front)

            for path in paths:
                detour = path.replace("/static/", f"/static{rnd.choice(DETOURS)}", 1)
                response = await site.request(app, detour)

                in_the_app = Part(behind.sent + path, behind.template + path)
                expected = outer.expect_limit(in_the_app, options)
                assert read_limit(response) == expected, (site, in_front, options, path)

    @pytest.mark.asyncio
    async def test_scoped_limiter_follows_the_rule(self, rnd: Random) -> None:
        for _ in range(SITES_PER_SEED):
            site = self.create_site(rnd)
            routes = [self.fill(rnd, route) for route in ROUTES]
            limits = {}
            for limit in range(2, 8):
                keys = site.list_keys(rnd.choice(routes))
                limits[rnd.choice(list(keys.values()))] = limit

            scoped = ScopedRateLimiter(
                limiter = create_limiter(),
                default_rules = [f"{DEFAULT}/minute"],
                endpoint_rules = {
                    f"GET:{key}": [f"{limit}/minute"]
                    for key, limit in limits.items()
                },
            )
            wrap = rnd.choice([lambda app: app, CORSMiddleware, hide])
            app = site.build(create_app(scoped), wrap, len(site.fronts))

            for route in routes:
                response = await site.request(app, route.sent)

                expected = site.expect_key(route, limits)
                assert response.json() == expected, (site, limits, route)
