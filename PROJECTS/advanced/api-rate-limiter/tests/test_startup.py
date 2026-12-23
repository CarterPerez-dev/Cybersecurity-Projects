"""
ⒸAngelaMos | 2026
test_startup.py

Tests for mistakes that have to be found before the first request

A limit with a mistake in it either breaks the route it belongs to or
is weaker than it looks, and only a visitor would notice. So nearly
every test creates a limit and expects an error right there. What may
be right is accepted, with a warning in the log if it has no effect.

Tests:
  Malformed limits - refused by everything that takes a limit, with
    the name of the option, and uvicorn --lifespan on does not start an
    app with one in a middleware
  endpoint_rules - keys that no request can match, and empty lists. A
    method that HTTP does not have is logged
  Paths - an option of the middleware or a prefix that no path or route
    fits, such as one with a wildcard
  Lists - a text in place of a list, and patterns that fit every path or
    none. One that probably fits too much is logged, and so is a path
    that has no limit because of a pattern
  Flood protection - needs a KEY_PREFIX in Redis, and says so if it
    was configured but not switched on
  Settings that need another one - are named in a warning without it
  Global limiter - the message names things that exist
"""
from __future__ import annotations

import re
from collections.abc import Callable
from http import HTTPMethod
from pathlib import PurePosixPath
from typing import Any

import pytest
import uvicorn
from fastapi import FastAPI
from starlette.middleware.cors import ALL_METHODS
from uvicorn.lifespan.on import LifespanOn

import fastapi_420
from fastapi_420 import dependencies
from fastapi_420.config import (
    DefenseSettings,
    FingerprintSettings,
    RateLimiterSettings,
    StorageSettings,
)
from fastapi_420.dependencies import (
    RateLimitDep,
    ScopedRateLimiter,
    create_rate_limit_dep,
    get_limiter,
)
from fastapi_420.exceptions import ConfigurationError
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware, SlowDownMiddleware
from fastapi_420.storage import MemoryStorage, RedisStorage

from tests.conftest import FAKE_REDIS_URL, TEST_JWT_SECRET


ENDPOINT = "GET:/items"
MALFORMED_LIMITS = ["", "5", "5/fortnight", "five/minute", "0/minute", "5/minute/day"]

PATHS = ["/", "/my items", "/c++/$metadata", "/items:batch", "/items(1,2)", "/straße"]
NO_PATHS = [
    "items",
    "GET:/items",
    "",
    "/items/*",
    "/items?page=1",
    "/items#top",
    "/my%20items",
    "/items/<item_id>",
    "/items/:item_id",
    "/items/{item_id",
    "/items/[0-9]",
    "/(items|orders)",
    "/items,/orders",
    "/items ",
]
NO_PATHS_OF_A_URL = [
    *NO_PATHS,
    "/items/{item_id}",
    "/{path:path}",
    "//items",
    PurePosixPath("/items"),
    None,
    5,
]
METHODS_OF_EXTENSIONS = [
    "BASELINE-CONTROL",
    "CHECKIN",
    "LABEL",
    "M-SEARCH",
    "PROPFIND",
    "PURGE",
    "QUERY",
    "UPDATE",
    "VERSION-CONTROL",
]


def create_limiter(**settings: Any) -> RateLimiter:
    """
    Create a limiter that counts in memory
    """
    return RateLimiter(RateLimiterSettings(**settings), MemoryStorage())


TAKES_A_LIMIT = [
    pytest.param(
        "default_limit",
        lambda limit: RateLimitMiddleware(FastAPI(), create_limiter(), limit),
        id = "RateLimitMiddleware(default_limit)",
    ),
    pytest.param(
        "path_limits",
        lambda limit: RateLimitMiddleware(
            FastAPI(), create_limiter(), path_limits = {"/items": limit}
        ),
        id = "RateLimitMiddleware(path_limits)",
    ),
    pytest.param(
        "threshold_limit",
        lambda limit: SlowDownMiddleware(FastAPI(), create_limiter(), limit),
        id = "SlowDownMiddleware(threshold_limit)",
    ),
    pytest.param(
        "default_rules",
        lambda limit: ScopedRateLimiter(default_rules = ["9/hour", limit]),
        id = "ScopedRateLimiter(default_rules)",
    ),
    pytest.param(
        "endpoint_rules",
        lambda limit: ScopedRateLimiter(endpoint_rules = {ENDPOINT: ["9/hour", limit]}),
        id = "ScopedRateLimiter(endpoint_rules)",
    ),
    pytest.param(
        "",
        lambda limit: RateLimitDep("9/hour", limit),
        id = "RateLimitDep()",
    ),
    pytest.param(
        "",
        lambda limit: create_rate_limit_dep("9/hour", limit),
        id = "create_rate_limit_dep()",
    ),
    pytest.param(
        "",
        lambda limit: create_limiter().limit("9/hour", limit),
        id = "limiter.limit()",
    ),
    pytest.param(
        "DEFAULT_LIMIT",
        lambda limit: RateLimiterSettings(DEFAULT_LIMIT = limit),
        id = "DEFAULT_LIMIT",
    ),
    pytest.param(
        "DEFAULT_LIMITS",
        lambda limit: RateLimiterSettings(DEFAULT_LIMITS = ["9/hour", limit]),
        id = "DEFAULT_LIMITS",
    ),
    pytest.param(
        "ENDPOINT_LIMITS",
        lambda limit: DefenseSettings(ENDPOINT_LIMITS = {ENDPOINT: ["9/hour", limit]}),
        id = "ENDPOINT_LIMITS",
    ),
]


class TestMalformedLimits:
    """
    Tests that a limit is parsed when it is created
    """
    @pytest.mark.parametrize("limit", MALFORMED_LIMITS)
    @pytest.mark.parametrize(("option", "create"), TAKES_A_LIMIT)
    def test_every_place_that_takes_a_limit_refuses_it_and_names_the_option(
        self,
        option: str,
        create: Callable[[str],
                         Any],
        limit: str,
    ) -> None:
        with pytest.raises(ValueError) as exc_info:
            create(limit)

        assert re.search("Invalid|Unknown|must be positive", str(exc_info.value))
        assert option in str(exc_info.value)

    @pytest.mark.parametrize("limit", [5, ["5/minute", "9/hour"]])
    @pytest.mark.parametrize(("option", "create"), TAKES_A_LIMIT)
    def test_limit_that_is_no_text_is_refused_like_a_malformed_one(
        self,
        option: str,
        create: Callable[[Any],
                         Any],
        limit: Any,
    ) -> None:
        with pytest.raises(ValueError) as exc_info:
            create(limit)

        assert option in str(exc_info.value)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("middleware",
         "options",
         "starts"),
        [
            (RateLimitMiddleware,
             {
                 "default_limit": "5/minute"
             },
             True),
            (RateLimitMiddleware,
             {
                 "default_limit": "five/minute"
             },
             False),
            (
                RateLimitMiddleware,
                {
                    "path_limits": {
                        "/items": "five/minute"
                    }
                },
                False,
            ),
            (RateLimitMiddleware,
             {
                 "include_paths": ["items"]
             },
             False),
            (SlowDownMiddleware,
             {
                 "threshold_limit": "five/minute"
             },
             False),
        ],
    )
    async def test_server_does_not_start_with_one_in_a_middleware(
        self,
        middleware: type,
        options: dict[str,
                      Any],
        starts: bool,
    ) -> None:
        app = FastAPI()
        app.add_middleware(middleware, limiter = create_limiter(), **options)
        config = uvicorn.Config(app, lifespan = "on", log_config = None)
        server = LifespanOn(config)

        await server.startup()

        assert server.should_exit is not starts


class TestEndpointRules:
    """
    Tests for entries of endpoint_rules that would never apply
    """
    @pytest.mark.parametrize(
        "key",
        [
            *[f"GET:{path}" for path in NO_PATHS],
            "get:/items",
            "Get:/items",
            "GET /items",
            "GET: /items",
            " GET:/items",
            ":/items",
            "/items",
            "",
            "GET,POST:/items",
            "GET|POST:/items",
            "[GET]:/items",
            "*:/items",
            ("GET",
             "/items"),
        ],
    )
    def test_key_that_no_request_can_match_is_refused(self, key: Any) -> None:
        with pytest.raises(ConfigurationError) as exc_info:
            ScopedRateLimiter(endpoint_rules = {key: ["3/minute"]})

        assert repr(key) in str(exc_info.value)
        assert "METHOD:/path" in str(exc_info.value)

    @pytest.mark.parametrize(
        "key",
        [
            *[f"GET:{path}" for path in PATHS],
            "M-SEARCH:/items",
            "PROPFIND:/files/{path:path}",
            "POST:/users/{user_id:int}/reset",
            "GET:/files/{name}.{extension}",
            "GET://{shop}.example.org/items",
            "GET:/v1//shop.example.org/items/{item_id}",
        ],
    )
    def test_key_that_a_request_can_match_is_accepted(self, key: str) -> None:
        scoped = ScopedRateLimiter(endpoint_rules = {key: ["3/minute"]})

        assert list(scoped.endpoint_rules) == [key]

    @pytest.mark.parametrize(
        "method",
        sorted({*HTTPMethod,
                *ALL_METHODS,
                *METHODS_OF_EXTENSIONS}),
    )
    def test_every_method_of_http_is_accepted(
        self,
        method: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        assert ScopedRateLimiter(endpoint_rules = {f"{method}:/items": ["3/minute"]})
        assert caplog.messages == []

    @pytest.mark.parametrize("method", ["ANY", "ALL", "PSOT", "BAN", "X_FLUSH-2"])
    def test_method_that_http_does_not_have_is_accepted_and_logged(
        self,
        method: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        key = f"{method}:/items"

        scoped = ScopedRateLimiter(endpoint_rules = {key: ["3/minute"]})

        assert list(scoped.endpoint_rules) == [key]
        [message] = caplog.messages
        assert message.startswith(f"endpoint_rules has {key!r}")
        assert f"no method {method}." in message

    @pytest.mark.parametrize(
        ("rules",
         "option"),
        [
            ({
                "default_rules": []
            },
             "default_rules"),
            ({
                "endpoint_rules": {
                    ENDPOINT: iter([])
                }
            },
             "endpoint_rules"),
            ({
                "endpoint_rules": {
                    ENDPOINT: []
                }
            },
             ENDPOINT),
        ],
    )
    def test_empty_list_is_refused(self, rules: dict[str, Any], option: str) -> None:
        with pytest.raises(ConfigurationError, match = f"{option}.* is an empty list"):
            ScopedRateLimiter(**rules)


class TestPaths:
    """
    Tests for paths that no request has
    """
    @pytest.mark.parametrize("path", NO_PATHS_OF_A_URL)
    @pytest.mark.parametrize("option", ["include_paths", "exclude_paths"])
    def test_list_of_paths_with_one_is_refused(self, option: str, path: Any) -> None:
        with pytest.raises(ConfigurationError, match = option) as exc_info:
            RateLimitMiddleware(
                FastAPI(),
                create_limiter(),
                **{option: ["/orders",
                            path]},
            )

        assert repr(path) in str(exc_info.value)

    @pytest.mark.parametrize("path", NO_PATHS_OF_A_URL)
    def test_path_limit_for_one_is_refused(self, path: Any) -> None:
        with pytest.raises(ConfigurationError, match = "path_limits"):
            RateLimitMiddleware(
                FastAPI(),
                create_limiter(),
                path_limits = {path: "3/minute"},
            )

    def test_every_path_of_a_url_is_accepted(self) -> None:
        assert RateLimitMiddleware(
            FastAPI(),
            create_limiter(),
            include_paths = PATHS,
            exclude_paths = PATHS,
            path_limits = dict.fromkeys(PATHS,
                                        "3/minute"),
        )

    @pytest.mark.parametrize(
        "prefix",
        [*filter(None,
                 NO_PATHS),
         PurePosixPath("/items")],
    )
    def test_prefix_that_is_one_is_refused(self, prefix: Any) -> None:
        with pytest.raises(ConfigurationError, match = "prefix") as exc_info:
            ScopedRateLimiter(prefix = prefix)

        assert repr(prefix) in str(exc_info.value)

    @pytest.mark.parametrize(
        "prefix",
        [*PATHS,
         "/shops/{shop}/orders",
         "//{shop}.example.org/orders"],
    )
    def test_prefix_is_compared_with_routes_and_can_have_a_parameter(
        self,
        prefix: str,
    ) -> None:
        assert ScopedRateLimiter(prefix = prefix)


class TestLists:
    """
    Tests for options that take a list and get something else
    """
    @pytest.mark.parametrize("option", ["include_paths", "exclude_paths"])
    def test_middleware_refuses_text_in_place_of_paths(self, option: str) -> None:
        with pytest.raises(ConfigurationError, match = f"{option} is not a list"):
            RateLimitMiddleware(FastAPI(), create_limiter(), **{option: "/admin"})

    @pytest.mark.parametrize("collect", [list, tuple, set, iter])
    def test_middleware_takes_paths_from_anything_that_lists_them(
        self,
        collect: Callable[[list[str]],
                          Any],
    ) -> None:
        middleware = RateLimitMiddleware(
            FastAPI(),
            create_limiter(),
            include_paths = collect(["/auth"]),
            exclude_paths = collect(["/auth/logout"]),
        )

        assert middleware.include_paths == {"/auth"}
        assert "/auth/logout" in middleware.exclude_paths

    @pytest.mark.parametrize("nothing", [None, [], iter([])])
    def test_middleware_limits_everything_if_no_path_is_included(
        self,
        nothing: Any,
    ) -> None:
        middleware = RateLimitMiddleware(
            FastAPI(),
            create_limiter(),
            include_paths = nothing,
        )

        assert middleware.include_paths is None

    @pytest.mark.parametrize(
        ("patterns",
         "reason"),
        [
            ("/admin",
             "is not a list"),
            (["^/admin/",
              ""],
             "fits the start of every path"),
            (["/"],
             "fits the start of every path"),
            (["admin/"],
             "starts with a slash"),
            (["^admin/.*"],
             "starts with a slash"),
            (["/admin/*"],
             "any number of slashes"),
            (["^/users/*/avatar"],
             "any number of slashes"),
            (["/static/*.css"],
             "any number of slashes"),
            (["^/("],
             "is no regular expression"),
            (re.compile("^/admin/"),
             "is not a list"),
            ([re.compile("/")],
             "fits the start of every path"),
            ([re.compile("/admin/*")],
             "any number of slashes"),
            ([re.compile(b"^/admin/")],
             "is a text"),
            ([None],
             "is a text"),
        ],
    )
    def test_middleware_refuses_patterns_that_do_not_say_what_to_exclude(
        self,
        patterns: Any,
        reason: str,
    ) -> None:
        with pytest.raises(ConfigurationError, match = f"exclude_patterns .*{reason}"):
            RateLimitMiddleware(
                FastAPI(),
                create_limiter(),
                exclude_patterns = patterns,
            )

    @pytest.mark.parametrize(
        "pattern",
        [
            "^/admin/",
            r"^/admin/.*",
            r"/v\d+/health$",
            "^(?!/api/)",
            "(?i)/docs",
            "^/health/*$",
            "^/docs*$",
            "^/docs*/?$",
            "^/docs*/.*",
            r"^/docs*.*\.css$",
            "admin|/admin",
            "v?/health",
            "^/[^/]",
            "^/[^/]*$",
            r"^/[\w./]*$",
        ],
    )
    def test_middleware_accepts_patterns_that_can_fit_a_path(
        self,
        pattern: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        compiled = re.compile(pattern, re.IGNORECASE)

        middleware = RateLimitMiddleware(
            FastAPI(),
            create_limiter(),
            exclude_patterns = [pattern,
                                compiled],
        )

        assert middleware.exclude_patterns == [re.compile(pattern), compiled]
        assert caplog.messages == []

    @pytest.mark.parametrize(
        ("pattern",
         "fits"),
        [
            ("/docs*",
             "whatever fits '/doc'"),
            ("^/docs*",
             "whatever fits '^/doc'"),
            ("/v1*",
             "whatever fits '/v'"),
            ("/api-*",
             "whatever fits '/api'"),
            ("/docs*|/admin/",
             "whatever fits '/doc'"),
            ("^/docs*.*",
             "whatever fits '^/doc'"),
            ("^/docs*/?",
             "whatever fits '^/doc'"),
            ("^/docs*/?.*$",
             "whatever fits '^/doc'"),
            ("^/(docs|api*)",
             "whatever fits '^/(docs|ap'"),
            ("^/(docs|api*).*",
             "whatever fits '^/(docs|ap'"),
            ("^/(docs|api*.*)",
             "whatever fits '^/(docs|ap'"),
            (re.compile("/docs*"),
             "whatever fits '/doc'"),
            (".*",
             "nothing left to limit"),
            ("^/.*$",
             "nothing left to limit"),
            ("^/admin/|",
             "nothing left to limit"),
            ("|/admin",
             "nothing left to limit"),
            ("/?",
             "nothing left to limit"),
            (r"\/",
             "nothing left to limit"),
        ],
    )
    def test_pattern_that_probably_fits_too_much_is_accepted_and_logged(
        self,
        pattern: str | re.Pattern[str],
        fits: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        assert RateLimitMiddleware(
            FastAPI(),
            create_limiter(),
            exclude_patterns = [pattern],
        )

        [message] = caplog.messages
        assert message.startswith("exclude_patterns has ")
        assert fits in message

    @pytest.mark.parametrize("option", ["path_limits", "include_paths"])
    @pytest.mark.parametrize(
        ("path",
         "pattern",
         "fits"),
        [
            ("/admin/login",
             "^/admin/",
             "/admin/login"),
            ("/admin/login/",
             "^/admin/login$",
             "/admin/login"),
            ("/admin",
             "^/admin/",
             "/admin/"),
            ("/admin",
             "^/admin/$",
             "/admin/"),
            ("/admin",
             "^/admin/[^/]+$",
             "/admin/a"),
            ("/admin",
             "^/admin/[^/]+/",
             "/admin/a/b.c"),
            ("/",
             "^/?$",
             "/"),
        ],
    )
    def test_path_that_a_pattern_takes_the_limit_from_is_logged(
        self,
        option: str,
        path: str,
        pattern: str,
        fits: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        paths = ["/items", path]
        options = {
            "path_limits": dict.fromkeys(paths,
                                         "3/minute"),
            "include_paths": paths,
        }

        assert RateLimitMiddleware(
            FastAPI(),
            create_limiter(),
            exclude_patterns = [pattern,
                                "^/orders/"],
            **{option: options[option]},
        )

        [message] = caplog.messages
        assert message.startswith(
            f"{option} has {path!r}, but {pattern!r} in exclude_patterns fits {fits!r}."
        )

    @pytest.mark.parametrize("path", ["/", "/api", "/api/"])
    @pytest.mark.parametrize(
        "pattern",
        ["^/api/static/",
         r"^/api/\d+$",
         r"^/api/.*\.css$",
         "^/apiary"],
    )
    def test_pattern_for_a_part_of_what_is_below_a_path_is_not_logged(
        self,
        path: str,
        pattern: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        assert RateLimitMiddleware(
            FastAPI(),
            create_limiter(),
            exclude_patterns = [pattern],
            path_limits = {path: "3/minute"},
        )

        assert caplog.messages == []

    @pytest.mark.parametrize(
        ("pattern",
         "path",
         "is_logged"),
        [
            ("^(?!/api/)",
             "/login",
             True),
            ("^(?!/api/)",
             "/",
             False),
            ("^(?!/api/)",
             "/api",
             False),
            ("^(?!/api/public/)",
             "/api",
             False),
            ("^(?!/api/public/)",
             "/api/private",
             True),
            ("^(?!/api|/auth)",
             "/auth/login",
             False),
            ("^(?!/api/|/auth/admin/)",
             "/auth",
             False),
            ("^(?!/(api|auth)/)",
             "/login",
             True),
            ("^(?!/(api|auth)/)",
             "/api",
             False),
            ("^/(?!api/)",
             "/login",
             True),
            ("^/(?!api/)",
             "/",
             False),
        ],
    )
    def test_pattern_that_names_what_to_limit_is_logged_if_it_leaves_nothing_of_a_path(
        self,
        pattern: str,
        path: str,
        is_logged: bool,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        assert RateLimitMiddleware(
            FastAPI(),
            create_limiter(),
            exclude_patterns = [pattern],
            path_limits = {path: "3/minute"},
        )

        assert bool(caplog.messages) is is_logged

    @pytest.mark.parametrize(
        ("option",
         "rules"),
        [
            ("default_rules",
             "5/minute"),
            ("endpoint_rules",
             {
                 ENDPOINT: "5/minute"
             }),
            ("endpoint_rules",
             {
                 ENDPOINT: None
             }),
        ],
    )
    def test_scoped_limiter_refuses_a_single_value_in_place_of_a_list(
        self,
        option: str,
        rules: Any,
    ) -> None:
        with pytest.raises(ConfigurationError, match = f"{option}.* is not a list"):
            ScopedRateLimiter(**{option: rules})


class TestFloodProtection:
    """
    Tests for flood protection that would not do what it was set up for
    """
    @staticmethod
    def create_defended_limiter(in_settings: bool, **settings: Any) -> RateLimiter:
        """
        Create a limiter that counts floods in Redis
        """
        return RateLimiter(
            RateLimiterSettings(
                defense = DefenseSettings(ENABLED = True),
                storage = StorageSettings(
                    REDIS_URL = FAKE_REDIS_URL if in_settings else None,
                ),
                **settings,
            ),
            None if in_settings else RedisStorage(url = FAKE_REDIS_URL),
        )

    @pytest.mark.parametrize("in_settings", [True, False], ids = ["url", "object"])
    def test_app_without_a_name_of_its_own_in_redis_is_refused(
        self,
        in_settings: bool,
    ) -> None:
        with pytest.raises(ConfigurationError, match = "KEY_PREFIX"):
            self.create_defended_limiter(in_settings)

    @pytest.mark.parametrize("in_settings", [True, False], ids = ["url", "object"])
    @pytest.mark.parametrize("prefix", ["shop", "ratelimit"])
    def test_app_that_chose_its_name_is_accepted(
        self,
        in_settings: bool,
        prefix: str,
    ) -> None:
        assert self.create_defended_limiter(in_settings, KEY_PREFIX = prefix)

    def test_name_can_come_from_the_environment(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("RATELIMIT_KEY_PREFIX", "shop")

        assert self.create_defended_limiter(True).settings.KEY_PREFIX == "shop"

    def test_name_can_come_from_a_subclass(self) -> None:
        class ShopSettings(RateLimiterSettings):
            """
            Settings of an app that always has the same name
            """
            KEY_PREFIX: str = "shop"

        settings = ShopSettings(defense = DefenseSettings(ENABLED = True))

        assert RateLimiter(settings, RedisStorage(url = FAKE_REDIS_URL))

    @pytest.mark.parametrize(
        "settings",
        [
            {
                "defense": DefenseSettings(ENABLED = True)
            },
            {
                "storage": StorageSettings(REDIS_URL = FAKE_REDIS_URL)
            },
            {
                "ENABLED": False,
                "defense": DefenseSettings(ENABLED = True),
                "storage": StorageSettings(REDIS_URL = FAKE_REDIS_URL),
            },
        ],
        ids = ["in memory",
               "without flood protection",
               "limiter switched off"],
    )
    def test_nobody_else_needs_a_name(self, settings: dict[str, Any]) -> None:
        assert RateLimiter(RateLimiterSettings(**settings))

    def test_settings_for_one_that_is_off_are_named_in_a_warning(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setenv("RATELIMIT_DEFENSE_CIRCUIT_THRESHOLD", "5000")
        monkeypatch.setenv("RATELIMIT_DEFENSE_ENDPOINT_LIMITS", '{"GET:/a": ["9/day"]}')

        create_limiter()

        [message] = caplog.messages
        assert "CIRCUIT_THRESHOLD, ENDPOINT_LIMITS" in message
        assert "ENABLED" in message

    @pytest.mark.parametrize("enabled", [True, False])
    def test_whoever_decides_about_the_switch_is_not_warned(
        self,
        enabled: bool,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        defense = DefenseSettings(ENABLED = enabled, CIRCUIT_THRESHOLD = 5000)

        create_limiter(defense = defense)

        assert caplog.messages == []


class TestSettingsThatNeedAnother:
    """
    Tests for settings that have no effect while another one is missing
    """
    @pytest.mark.parametrize(
        ("variable",
         "value",
         "missing"),
        [
            ("RATELIMIT_REDIS_MAX_CONNECTIONS",
             "50",
             "REDIS_URL"),
            ("RATELIMIT_FP_JWT_ALGORITHMS",
             '["HS512"]',
             "JWT_SECRET"),
            ("RATELIMIT_FP_LEVEL",
             "strict",
             "IP_LIMIT_MULTIPLIER"),
            ("RATELIMIT_FP_USE_USER_AGENT",
             "false",
             "IP_LIMIT_MULTIPLIER"),
            ("RATELIMIT_DEFENSE_CIRCUIT_WINDOW",
             "30",
             "ENABLED"),
        ],
    )
    def test_warning_names_both(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        variable: str,
        value: str,
        missing: str,
    ) -> None:
        monkeypatch.setenv(variable, value)

        limiter = RateLimiter(RateLimiterSettings())

        assert limiter.settings.ENABLED
        [message] = caplog.messages
        assert variable.endswith(message.rpartition(": ")[2])
        assert missing in message

    @pytest.mark.parametrize(
        ("settings",
         "unused"),
        [
            (
                StorageSettings(REDIS_URL = None,
                                REDIS_MAX_CONNECTIONS = 50),
                ["REDIS_MAX_CONNECTIONS"],
            ),
            (
                FingerprintSettings(JWT_SECRET = "",
                                    JWT_ALGORITHMS = ["HS512"]),
                ["JWT_ALGORITHMS"],
            ),
        ],
        ids = ["address",
               "secret"],
    )
    def test_one_without_a_value_is_missing_too(
        self,
        settings: StorageSettings | FingerprintSettings,
        unused: list[str],
    ) -> None:
        assert settings.unused == unused

    @pytest.mark.parametrize(
        "variables",
        [
            {
                "RATELIMIT_REDIS_URL": FAKE_REDIS_URL,
                "RATELIMIT_REDIS_MAX_CONNECTIONS": "50",
            },
            {
                "RATELIMIT_MEMORY_MAX_KEYS": "500",
            },
            {
                "RATELIMIT_FP_JWT_SECRET": TEST_JWT_SECRET,
                "RATELIMIT_FP_JWT_ALGORITHMS": '["HS512"]',
            },
            {
                "RATELIMIT_FP_IP_LIMIT_MULTIPLIER": "4",
                "RATELIMIT_FP_LEVEL": "strict",
                "RATELIMIT_FP_USE_GEO": "false",
            },
            {
                "RATELIMIT_FP_USE_IP": "false",
                "RATELIMIT_FP_LEVEL": "strict",
            },
            {
                "RATELIMIT_FP_USE_AUTH": "false",
                "RATELIMIT_FP_LEVEL": "normal",
            },
            {
                "RATELIMIT_ENABLED": "false",
                "RATELIMIT_REDIS_MAX_CONNECTIONS": "50",
            },
        ],
        ids = [
            "Redis",
            "memory",
            "secret",
            "several budgets for an address",
            "no budget for an address",
            "no budget for a user",
            "limiter switched off",
        ],
    )
    def test_there_is_none_if_nothing_was_forgotten(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        variables: dict[str,
                        str],
    ) -> None:
        for name, value in variables.items():
            monkeypatch.setenv(name, value)

        RateLimiter(RateLimiterSettings())

        assert "no effect" not in caplog.text

    def test_storage_of_the_app_does_not_need_an_address_in_the_settings(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        settings = RateLimiterSettings(
            storage = StorageSettings(REDIS_RETRY_INTERVAL = 1.0)
        )

        RateLimiter(settings, RedisStorage(url = FAKE_REDIS_URL))

        assert caplog.messages == []


class TestGlobalLimiter:
    """
    Tests for a dependency that has no limiter
    """
    def test_message_names_what_the_package_has(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(dependencies, "_global_limiter", None)

        with pytest.raises(RuntimeError) as exc_info:
            get_limiter()

        named = re.findall(r"(\w+)\(", str(exc_info.value))
        assert named == ["set_global_limiter", "RateLimitDep"]
        assert set(named) <= set(fastapi_420.__all__)
