"""
ⒸAngelaMos | 2026
options.py

Refuses options that would never apply, and logs those that look wrong

A path, a key or a pattern in a form that no request has is not an
error to Python. The limit it belongs to would just never apply, the
route would have a weaker one or none, and nobody would notice. So the
middlewares, ScopedRateLimiter and the settings check here what they
were given, at the moment they are created. Every error names the
option and shows its value.

Only the form is checked. Whether the app has a route with that path
and method is not known yet. What looks like a mistake and can still
be meant that way is accepted, with a warning in the log.

Key exports:
  parse_limit() - parses a limit
  parse_rules() - parses a list of them, which must not be empty
  parse_paths() - refuses a path that no request can have
  compile_patterns() - refuses a pattern that fits no path and the
    usual ones for every path, and logs others that fit too much
  warn_about_excluded() - logs paths that a pattern takes the limit from
  require_prefix() - refuses a prefix that no route can be below
  require_endpoint() - refuses a key without the form METHOD:/path, and
    logs a method that HTTP does not have

Connects to:
  endpoints.py - compares two paths with is_below()
  exceptions.py - raises ConfigurationError
  types.py - parses limits with RateLimitRule
  config.py - checks the keys of ENDPOINT_LIMITS
  dependencies.py - checks the options of ScopedRateLimiter
  middleware.py - checks the options of both middlewares
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from http import HTTPMethod
from itertools import product

from starlette.routing import PARAM_REGEX

from fastapi_420.endpoints import is_below
from fastapi_420.exceptions import ConfigurationError
from fastapi_420.types import RateLimitRule


logger = logging.getLogger("fastapi_420")

ENDPOINT_FORM = (
    "Keys have the form METHOD:/path, such as POST:/users/{user_id}/reset. That is "
    "one method of HTTP in capitals, and the path of one route without wildcards"
)
METHOD = re.compile(r"[A-Z][A-Z0-9_-]*")
METHODS = {
    *HTTPMethod,
    "ACL",
    "BASELINE-CONTROL",
    "BIND",
    "CHECKIN",
    "CHECKOUT",
    "COPY",
    "LABEL",
    "LINK",
    "LOCK",
    "M-SEARCH",
    "MERGE",
    "MKACTIVITY",
    "MKCALENDAR",
    "MKCOL",
    "MKREDIRECTREF",
    "MKWORKSPACE",
    "MOVE",
    "NOTIFY",
    "ORDERPATCH",
    "PRI",
    "PROPFIND",
    "PROPPATCH",
    "PURGE",
    "QUERY",
    "REBIND",
    "REPORT",
    "SEARCH",
    "SOURCE",
    "SUBSCRIBE",
    "UNBIND",
    "UNCHECKOUT",
    "UNLINK",
    "UNLOCK",
    "UNSUBSCRIBE",
    "UPDATE",
    "UPDATEREDIRECTREF",
    "VERSION-CONTROL",
}
NOT_LITERAL = re.compile(r"[*?#%<>{}|\\^\[\]]|/[:/]|[,;:\s]/|\s\Z")
FITS_EVERY_PATH = {"", "^", "/", "^/"}
FITS_NO_PATH = re.compile(r"\^?\w(?![?*{])[^|]*\Z")
MEANT_AS_WILDCARD = re.compile(r"/\*([/.]|\Z)")
LETTER_WITH_STAR = re.compile(
    r"(?<!\\)([^\\/.*+?)\]}|])\*\)*(/\?)?(\.\*\$?)?\)*(\||\Z)"
)
NAMES_WHAT_TO_LIMIT = re.compile(r"\(\?<?!([^()]*)")
UNLIKE_PATHS = ("/", "/0", "/a/b.c", "/~ é")
COVERED_BY_A_PATH = ("", "/", "/a", "/a/b.c")


def parse_limit(option: str, limit: str) -> RateLimitRule:
    """
    Parse a limit, or raise a ValueError that names its option
    """
    try:
        return RateLimitRule.parse(limit)
    except ValueError as error:
        raise ValueError(f"{option} has {limit!r}. {error}") from error


def parse_rules(option: str, rules: list[str]) -> list[RateLimitRule]:
    """
    Parse a list of rules, or raise ConfigurationError if it is empty

    An empty list limits nothing, so another limit would take its place
    """
    _require_list(option, rules)
    parsed = [parse_limit(option, rule) for rule in rules]
    if not parsed:
        raise ConfigurationError(
            f"{option} is an empty list. Give it at least one rule, such as "
            "\"5/minute\", or leave it out"
        )
    return parsed


def compile_patterns(
    option: str,
    patterns: Iterable[str | re.Pattern[str]],
) -> list[re.Pattern[str]]:
    """
    Compile the patterns of paths that have no limit

    A pattern can be compiled already, for example to give it a flag
    """
    _require_list(option, patterns)
    compiled = []
    for entry in patterns:
        pattern = entry.pattern if isinstance(entry, re.Pattern) else entry
        if not isinstance(pattern, str):
            raise ConfigurationError(
                f"{option} has {entry!r}. A pattern is a text, or what re.compile() "
                "makes of one"
            )
        _require_fitting(option, pattern)
        try:
            compiled.append(re.compile(entry))
        except re.error as error:
            raise ConfigurationError(
                f"{option} has {pattern!r}, which is no regular expression: {error}"
            ) from error
        _warn_about_fitting(option, compiled[-1])
    return compiled


def warn_about_excluded(
    option: str,
    paths: Iterable[str],
    patterns: list[re.Pattern[str]],
) -> None:
    """
    Log the paths that have no limit although an option gives them one
    """
    for path, pattern in product(paths, patterns):
        if excluded := _find_excluded(path, pattern):
            logger.warning(
                "%s has %r, but %r in exclude_patterns fits %r. What a pattern fits "
                "has no limit, whatever the other options say",
                option,
                path,
                pattern.pattern,
                excluded,
            )


def parse_paths(option: str, paths: Iterable[str]) -> set[str]:
    """
    Collect paths, or raise ConfigurationError if one of them cannot be
    the path of a request
    """
    _require_list(option, paths)
    collected = list(paths)
    for path in collected:
        if not _is_path(path):
            raise ConfigurationError(
                f"{option} has {path!r}, and no request can match that. A path is "
                "compared as it is, such as /auth/login, so it starts with a slash and "
                "has no method, parameter or wildcard. path_limits and include_paths "
                "cover everything below a path, and exclude_patterns can do so too"
            )
    return set(collected)


def require_prefix(prefix: str) -> None:
    """
    Raise ConfigurationError if no route can be below a prefix
    """
    if not _is_template(prefix):
        raise ConfigurationError(
            f"No route can be below the prefix {prefix!r}. It is written as in the "
            "routes, such as /auth or /shops/{shop}, without a method or a wildcard, "
            "and covers everything below it"
        )


def require_endpoint(option: str, key: str) -> None:
    """
    Raise ConfigurationError if no request can match a key

    A server can pass on methods that HTTP does not have, and an app can
    serve them, so one of these is only logged
    """
    method, _, path = str(key).partition(":")
    if not (METHOD.fullmatch(method) and _is_template(path)):
        raise ConfigurationError(
            f"No request can match {option}[{key!r}]. {ENDPOINT_FORM}"
        )
    if method not in METHODS:
        logger.warning(
            "%s has %r, and HTTP has no method %s. It does not stand for others "
            "either, so this limit only applies to requests with exactly that method",
            option,
            key,
            method,
        )


def _require_list(option: str, entries: object) -> None:
    """
    Raise ConfigurationError if an option is a single value and not a list

    Every letter of a text would count as an entry
    """
    if isinstance(entries, str) or not isinstance(entries, Iterable):
        raise ConfigurationError(
            f"{option} is not a list. Write [{entries!r}] in place of {entries!r}"
        )


def _require_fitting(option: str, pattern: str) -> None:
    """
    Raise ConfigurationError if a pattern can only be a mistake

    A pattern only has to fit the start of a path. So "/" fits every one
    of them, and no limit would be left
    """
    if pattern in FITS_EVERY_PATH:
        raise ConfigurationError(
            f"{option} has {pattern!r}. That fits the start of every path, so "
            "nothing would be limited. Use exclude_paths for a single path"
        )
    if FITS_NO_PATH.match(pattern):
        raise ConfigurationError(
            f"{option} has {pattern!r}, and no path fits that, because every one of "
            "them starts with a slash"
        )
    if MEANT_AS_WILDCARD.search(pattern):
        raise ConfigurationError(
            f"{option} has {pattern!r}. In a regular expression, /* stands for any "
            "number of slashes. Write /admin/ for everything below /admin, and "
            "[^/]+ for any one part of a path"
        )


def _warn_about_fitting(option: str, compiled: re.Pattern[str]) -> None:
    """
    Log a pattern that probably fits more paths than it should

    Whoever lists what to limit, as in ^(?!/api/), wants it to fit all
    the others
    """
    pattern = compiled.pattern
    if star := LETTER_WITH_STAR.search(pattern):
        logger.warning(
            "%s has %r. In a regular expression, the star repeats the %r in front of "
            "it or leaves it out, so whatever fits %r has no limit. A pattern fits "
            "the start of a path, so no star is needed for the rest of it",
            option,
            pattern,
            star[1],
            pattern[: star.start()],
        )
        return

    if NAMES_WHAT_TO_LIMIT.search(pattern):
        return
    if all(map(compiled.match, UNLIKE_PATHS)):
        logger.warning(
            "%s has %r, and that fits paths as different as %r and %r. There may be "
            "nothing left to limit",
            option,
            pattern,
            *UNLIKE_PATHS[1 : 3],
        )


def _find_excluded(path: str, compiled: re.Pattern[str]) -> str | None:
    """
    Find a path that a pattern takes the limit of an entry from, unless
    that is probably meant

    An entry stands for its path, for the one with a slash at its end, and
    for what is below. A pattern can be for a part of what is below. One
    that lists what to limit is a mistake if it leaves nothing of an entry
    """
    covered = [f"{path.rstrip('/')}{end}" or "/" for end in COVERED_BY_A_PATH]
    fitting = [spelling for spelling in covered if compiled.match(spelling)]

    if listed := NAMES_WHAT_TO_LIMIT.findall(compiled.pattern):
        names = [f"/{name.lstrip('/')}" for name in "|".join(listed).split("|")]
        if fitting != covered or any(is_below(name, path) for name in names):
            return None
    return fitting[0] if fitting else None


def _is_template(path: object) -> bool:
    """
    Check if a path can be the one of a route, with parameters and hosts
    """
    if not isinstance(path, str):
        return False
    return _is_path(PARAM_REGEX.sub(r"\1", path).replace("//", "/"))


def _is_path(path: object) -> bool:
    """
    Check if a path can be compared with the one of a request as it is

    What is a wildcard, a parameter, a query or a second path elsewhere
    is nothing but text here, and no request has that text in its path
    """
    if not isinstance(path, str) or NOT_LITERAL.search(path):
        return False
    return path.startswith("/")
