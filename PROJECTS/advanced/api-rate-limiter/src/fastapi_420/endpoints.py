"""
ⒸAngelaMos | 2026
endpoints.py

Finds the route template a request counts against

A limit belongs to a route, not to a URL: /items/1 and /items/2 are
both /items/{item_id}. Middleware runs before the router, so the
template is found here by matching the request against the routes of
the app in the same order as the router will. The path comes from
scope["path"], which is what the router matches. request.url is
assembled from client input and parsed again, so its path can
differ from the one that is served.

Key exports:
  route_templates() - every template that names the route of a request
  find_app() - the app behind the middleware it is wrapped in
  is_below() - whether a path belongs to a prefix

Connects to:
  limiter.py - counts requests per template
  dependencies.py - looks up endpoint_rules and groups by template
  middleware.py - names the app a request is for, and picks path_limits
    and include_paths by prefix
"""

from __future__ import annotations

import functools
from typing import TYPE_CHECKING, Any

from fastapi import routing
from starlette.applications import Starlette
from starlette.routing import Match

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from starlette.requests import Request
    from starlette.types import Scope


type Search = Callable[[], list[str] | None]

UNMATCHED = "<unmatched>"
MAX_LAYERS = 50

_iter_routes: Any = getattr(routing, "iter_route_contexts", iter)


def route_templates(request: Request) -> list[str]:
    """
    List the templates that name the route of a request

    The full template comes first. For a route in a mounted app, the
    template it has inside that app follows. Paths that no route
    serves have one placeholder in common, and a file is its own path.
    """
    scope = request.scope
    root_path = scope.get("root_path", "")
    outermost, app = scope.get("router"), scope.get("app")

    entered = None
    if getattr(app, "router", None) is not outermost:
        entered = functools.partial(_resolve, app, {**scope, "root_path": root_path})

    found: list[str] | None = []
    if outermost is not None:
        base = scope.get("app_root_path", root_path)
        found = _resolve(outermost, {**scope, "root_path": base}, entered)
    if not found and entered:
        found = entered()
    if found:
        return found

    return [UNMATCHED] if found is None else [scope["path"]]


def find_app(wrapped: Any) -> Starlette | None:
    """
    Find the app behind the middleware it is wrapped in

    Nearly all middleware keeps what it wraps in an attribute called
    app. ASGI does not ask for that, so there may be nothing to find.
    The search has an end, because a mock has every attribute.
    """
    for _ in range(MAX_LAYERS):
        if wrapped is None or isinstance(wrapped, Starlette):
            return wrapped
        wrapped = getattr(wrapped, "app", None)

    return None


def is_below(path: str, prefix: str) -> bool:
    """
    Check if a path is the prefix or continues it after a slash

    /auth/login is below /auth, and /authors is not
    """
    return path == prefix or path.startswith(f"{prefix.rstrip('/')}/")


def _resolve(
    router: Any,
    scope: Scope,
    entered: Search | None = None,
) -> list[str] | None:
    """
    Try the routes, then a slash redirect, then frontend files

    Returns an empty list for a path that is served without a template
    """
    found = _match(router.routes, scope, entered)
    if found is not None:
        return found

    other_path = _toggle_slash(scope["path"])
    redirect = _match(router.routes, {**scope, "path": other_path}, entered)
    if redirect is not None:
        return [_toggle_slash(template) for template in redirect]

    return [] if _is_frontend_file(router, scope) else None


def _match(
    routes: Iterable[Any],
    scope: Scope,
    entered: Search | None,
) -> list[str] | None:
    """
    Take the first route that matches, or else the first that only
    rejects the method
    """
    partial: list[str] | None = None

    for route in _iter_routes(routes):
        match, child_scope = route.matches(scope)
        if match is Match.NONE:
            continue

        templates = _describe(route, {**scope, **child_scope}, entered)
        if match is Match.FULL:
            return templates
        if partial is None:
            partial = templates

    return partial


def _describe(
    route: Any,
    scope: Scope,
    entered: Search | None,
) -> list[str] | None:
    """
    List the templates of a matching route, following it into an app

    A mounted app can be wrapped in middleware, which does not show its
    routes, so the app is looked up behind it. If it cannot be found
    there, it is only known once the request is inside of it. Then
    entered() asks the app itself.
    """
    path: str = getattr(route, "path", "") or getattr(route, "host", "")
    nested = getattr(route, "routes", None)

    if nested is None:
        return [path] if path else []

    inner: list[str] | None = []
    if app := find_app(route):
        inner = _resolve(app, scope, entered)
    elif nested:
        inner = _match(nested, scope, entered)
    elif entered:
        inner = entered()
    return [path + inner[0], *inner] if inner else inner


def _toggle_slash(path: str) -> str:
    """
    Add the slash at the end of a path, or remove it
    """
    return path.rstrip("/") if path.endswith("/") else f"{path}/"


def _is_frontend_file(router: Any, scope: Scope) -> bool:
    """
    Check if a build added with app.frontend() serves the path

    FastAPI keeps these routes out of router.routes and has no public
    way to list them. Without the attribute they count as unmatched.
    """
    router = getattr(router, "router", router)
    files: Iterable[Any] = getattr(router, "_iter_low_priority_routes", tuple)()
    return any(route.matches(scope)[0] is Match.FULL for route in files)
