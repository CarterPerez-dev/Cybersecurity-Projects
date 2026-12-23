"""
ⒸAngelaMos | 2026
endpoints.py

Finds the route of a request, and the entry of an option that names it

A limit belongs to a route, not to a URL: /items/1 and /items/2 are
both /items/{item_id}. Middleware runs before the router, so the
route is found here by matching the request against the routes of
the app in the same order as the router will.

A root path, mounts and a host can stand in front of a route, and
every app on the way sees it under another path. An option can name it
by any of these, up to the one in the app that has the option: the app
with the middleware, or the app of the route for a key. If several
entries fit, the one that names more of the route wins, whichever
option it stands in. What counts first is how much an entry leaves out
at the end, then how much it leaves out in front. route_names() and
request_paths() begin with the name that says the most, and
find_entry() goes by that order.

What stands in front is read from the app and not from the URL, because
a client can leave out the root path of an app and gets the same route.
If a mount has a parameter, a client can write anything there, so its
paths are listed with the name of the parameter as well. request.url is
assembled from client input and parsed again, so its path can even
differ from the one that is served.

A file has one name, however a client writes its path. HEAD and GET are
one method, because a route for GET answers both.

Key exports:
  counted_method() - the method a request counts as
  key_methods() - every method in a key for a request
  route_template() - the template a request counts against
  route_names() - every path in a key for a route, the most specific one
    first
  whole_name() - the path in a key that names all of the way to a route
  find_group() - the name that all routes below a prefix share
  request_paths() - every way to write the path of a request
  find_entry() - the entry of an option that names the most of a route
  find_app() - the app behind the middleware it is wrapped in
  is_below() - whether a path is another one or below it

Connects to:
  limiter.py - counts requests per method and template, and lists the
    keys of a request in ENDPOINT_LIMITS
  dependencies.py - looks up endpoint_rules and groups
  middleware.py - names the app a request is for, and compares its
    options with the paths of a request
  options.py - compares the paths of two options with is_below()
"""

from __future__ import annotations

import functools
import os
import posixpath
from contextlib import suppress
from itertools import accumulate, product
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from fastapi import routing
from starlette._utils import get_route_path
from starlette.applications import Starlette
from starlette.routing import PARAM_REGEX, Match, Router
from starlette.staticfiles import StaticFiles

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from starlette.requests import Request
    from starlette.types import Scope


GET = "GET"
HEAD = "HEAD"
UNMATCHED = "<unmatched>"
HIDDEN = "/<hidden>"
INDEX_FILE = "index.html"
FASTAPI_SCOPE = "fastapi"
FRONTEND_PATH = "frontend_path"
FOUND_WAY = "fastapi_420.found_way"
MAX_LAYERS = 50

_iter_routes: Any = getattr(routing, "iter_route_contexts", iter)
_follow_links: Any = functools.partial(os.path.realpath, strict = True)


class Step(NamedTuple):
    """
    A part of the way to a route, as the client sent it and as the app has it

    If an app is mounted at /{tenant}, the steps to its /items/{item_id}
    are (/acme, /{tenant}) and (/items/1, /items/{item_id})
    """
    path: str
    template: str
    is_host: bool = False


class Way(NamedTuple):
    """
    The way of a request to its route

    The steps begin with the outermost app. mounts says how many of them
    are in front of the app that asks, and the root path is in front of all
    """
    root_path: str
    steps: Steps
    mounts: int


class RequestPath(NamedTuple):
    """
    A way to write the path of a request

    A client chooses what it sends in place of a parameter. If a mount on
    the way has one in its path, fixed has the name of the parameter there
    """
    sent: str
    fixed: str


class Entry(NamedTuple):
    """
    An entry of an option that names a route, or the way to it

    left_out says how much it does not name, at the end and in front. The
    smaller it is, the more specific is the entry
    """
    text: str
    left_out: tuple[int, int]


type Steps = list[Step]
type Entrance = Callable[[str], Steps]


def is_below(path: str, prefix: str) -> bool:
    """
    Check if a path is the prefix or continues it after a slash

    /auth/login is below /auth, and /authors is not. A slash at the end
    of the prefix makes no difference. Neither does a line break at the
    end of the path, with which an older Starlette serves the same route
    """
    prefix = prefix.rstrip("/")
    return path.removesuffix("\n") == prefix or path.startswith(f"{prefix}/")


def counted_method(request: Request) -> str:
    """
    Get the method that a request counts as

    A route for GET answers HEAD as well and does the same work for it. So
    HEAD counts as GET, or a client could use every limit twice. Some
    servers pass a method on as it was sent, and a mounted app can take
    post for POST. So small letters make no difference
    """
    method = request.method.upper()
    return GET if method == HEAD else method


def key_methods(request: Request) -> tuple[str, str]:
    """
    List the methods a key for a request can have, the sent one first
    """
    return request.method.upper(), counted_method(request)


def route_template(request: Request) -> str:
    """
    Get the template that names the route of a request

    Paths that no route serves have one placeholder in common. A file is
    its own path, and so is a path in an app that does not show its routes
    """
    steps = _find_way(request).steps
    return UNMATCHED if steps[-1].template == UNMATCHED else _join(steps).template


def route_names(request: Request) -> list[str]:
    """
    List what a key for the route of a request can look like

    Each step can be written as a path or as a template. Of two names with
    the same steps, the one with a path further in front comes first. The
    root path is in front of every route, so it only decides between names
    that are the same without it
    """
    names = []
    for root_path, _, steps in _list_names(request):
        spellings = [dict.fromkeys((step.path, step.template)) for step in steps]
        for parts in product(*spellings):
            name = "".join(parts)
            names += [root_path + name, name]
    return list(dict.fromkeys(names))


def find_group(request: Request, prefix: str) -> str | None:
    """
    Name the group a route belongs to, if it is below the prefix

    Two mounted apps can use the same prefix without being one group, so
    the name includes where the app is mounted. A mount that cannot be
    seen is always in it as a placeholder, also if the prefix names that
    mount. Otherwise a client could get into a second group by the path
    """
    hidden = _name_hidden(request)
    for root_path, left_out, steps in _list_names(request):
        name = _join(steps).template
        for unseen, path in (("", name), (HIDDEN, name.replace(HIDDEN, hidden))):
            if is_below(path, prefix) or is_below(root_path + path, prefix):
                return f"{_join(left_out).template}{unseen}{prefix}"
    return None


def whole_name(request: Request) -> str:
    """
    Get the name of a route with everything that stands in front of it

    Unlike route_template(), this is what an option can say. The root path
    is not a part of it
    """
    name = _join(_find_way(request).steps).template
    return name.replace(HIDDEN, _name_hidden(request))


def request_paths(request: Request) -> list[RequestPath]:
    """
    List how the path of a request can be written

    The last one is the path in the app that asks. Those before it have
    the paths of more and more mounts in front, and the first one has the
    root path as well. Middleware asks before the router. If there is no
    parameter by then, a mount that cannot be seen has none either
    """
    root_path, steps, mounts = _find_way(request)
    if not request.path_params:
        steps = [
            step._replace(template = step.path) if step.template == HIDDEN else step
            for step in steps
        ]

    *inner, route = _leave_out_hosts(steps[mounts :])
    paths = []
    for start in range(mounts + 1):
        front = _join(_leave_out_hosts(steps[start : mounts]) + inner)
        paths.append(RequestPath(front.path + route.path, front.template + route.path))

    return [RequestPath(*(root_path + path for path in paths[0])), *paths]


def find_entry(
    entries: Iterable[str],
    names: list[str],
    fits: Callable[[str,
                    str],
                   bool] = is_below,
) -> Entry | None:
    """
    Find the entry that names the most of a route

    The names begin with the one that says the most. A slash at the end of
    an entry only matters if there is a second one without it: then the
    path itself has the one it is written like, and what is below it the
    one with the slash
    """
    fitting = [
        (
            (len(name) - len(entry.rstrip("/")),
             position),
            entry != name,
            -len(entry),
            entry,
        )
        for position, name in enumerate(names)
        for entry in entries
        if fits(name, entry)
    ]
    if not fitting:
        return None

    left_out, *_, text = min(fitting)
    return Entry(text, left_out)


def find_app(wrapped: Any, *kinds: type) -> Any:
    """
    Find the app of one of these kinds behind the middleware around it

    Nearly all middleware keeps what it wraps in an attribute called
    app. ASGI does not ask for that, so there may be nothing to find.
    The search has an end, because a mock has every attribute
    """
    for _ in range(MAX_LAYERS):
        if wrapped is None or isinstance(wrapped, kinds):
            return wrapped
        wrapped = getattr(wrapped, "app", None)

    return None


def _join(steps: Steps) -> Step:
    """
    Put several steps together to one
    """
    return Step(
        "".join(step.path for step in steps),
        "".join(step.template for step in steps),
    )


def _leave_out_hosts(steps: Steps) -> Steps:
    """
    List the steps that a URL has in its path
    """
    return [step for step in steps if not step.is_host]


def _name_hidden(request: Request) -> str:
    """
    Get what an option can call a mount that cannot be seen

    That is its path, but not if it has a parameter, because then a client
    chooses what the path is. Such a request has a parameter that is in
    none of the steps. One with a name that is used twice goes unnoticed
    """
    steps = _find_way(request).steps
    in_view = {name for name, _ in PARAM_REGEX.findall(_join(steps).template)}
    if not request.path_params.keys() <= in_view:
        return HIDDEN
    return next((step.path for step in steps if step.template == HIDDEN), HIDDEN)


def _list_names(request: Request) -> Iterator[tuple[str, Steps, Steps]]:
    """
    List the names of a route, beginning with the one that says the most

    A name can leave out steps in front, and hosts. The first value is the
    root path if it can stand in front, which takes a name with all mounts.
    Then come the steps that the name leaves out, and those that are in it
    """
    way = _find_way(request)
    for start in range(len(way.steps)):
        named = way.steps[start :]
        for hosts in ([], [step for step in named if step.is_host]):
            left_out = way.steps[: start] + hosts
            root_path = "" if _leave_out_hosts(left_out) else way.root_path
            yield root_path, left_out, _leave_out_hosts(named) if hosts else named


def _find_way(request: Request) -> Way:
    """
    Find the way of a request to its route

    Every limit on a route asks for it. The answer is the same until the
    request is in another app, or something has rewritten it
    """
    scope = request.scope
    place = (
        scope.get("app"),
        scope.get("router"),
        scope.get("root_path"),
        scope["path"],
        scope["method"],
        request.headers.get("host"),
    )
    found: tuple[object, Way] | None = scope.get(FOUND_WAY)
    if found is None or found[0] != place:
        found = (place, _search_way(scope))
        scope[FOUND_WAY] = found
    return found[1]


def _search_way(scope: Scope) -> Way:
    """
    Go from the outermost app to the route of a request
    """
    root_path = scope.get("root_path", "")
    outer_root_path = scope.get("app_root_path", root_path)
    in_front = outer_root_path.rstrip("/")

    asking = getattr(scope.get("app"), "router", None)
    outermost = scope.get("router", asking)
    if outermost is None:
        return Way(in_front, [_name_unknown(get_route_path(scope))], 0)

    is_mounted = asking is not None and asking is not outermost
    enter = functools.partial(_enter, asking if is_mounted else None, scope)
    steps = _walk(
        outermost,
        {
            **scope,
            "root_path": outer_root_path
        },
        enter if is_mounted else None,
    )

    mounted_at = root_path.removeprefix(outer_root_path)
    for mounts in range(len(steps)):
        if _join(_leave_out_hosts(steps[: mounts])).path == mounted_at:
            return Way(in_front, steps, mounts)

    return Way(in_front, enter(outer_root_path), 1)


def _enter(router: Any, scope: Scope, root_path: str) -> Steps:
    """
    Go on in the app that asks, if the way to it cannot be seen

    The root path says how far it can be. What is missing after that is
    a mount, and nobody can tell if it has a parameter. So it has the same
    name in every request, whatever is known about the route by then
    """
    steps = _walk(router, scope) if router else []

    missing = scope.get("root_path", "").removeprefix(root_path)
    mount = Step(missing, HIDDEN if missing else "")
    return [mount, *(steps or _name_unmatched(scope))]


def _walk(router: Any, scope: Scope, enter: Entrance | None = None) -> Steps:
    """
    Try the routes, then a slash redirect, then frontend files

    Returns an empty list if nothing serves the path
    """
    if steps := _match(router.routes, scope, enter):
        return steps

    other_scope = {**scope, "path": _toggle_slash(scope["path"])}
    if steps := _match(router.routes, other_scope, enter):
        path, template, _ = steps.pop()
        if template != UNMATCHED:
            template = _toggle_slash(template)
        return [*steps, Step(_toggle_slash(path), template)]

    return _find_frontend_file(router, scope)


def _match(routes: Iterable[Any], scope: Scope, enter: Entrance | None) -> Steps:
    """
    Take the first route that matches, or else the first that only
    rejects the method

    A route for GET does not match HEAD and answers it all the same. So
    for HEAD it comes before the routes for other methods
    """
    partial: Steps = []
    for_get: Steps = []

    for route in _iter_routes(routes):
        match, child_scope = route.matches(scope)
        if match is Match.NONE:
            continue

        steps = _describe(route, scope, {**scope, **child_scope}, enter)
        if match is Match.FULL:
            return steps

        partial = partial or steps
        if scope["method"] == HEAD and GET in (getattr(route, "methods", None) or ()):
            for_get = for_get or steps

    return for_get or partial


def _describe(
    route: Any,
    scope: Scope,
    inner_scope: Scope,
    enter: Entrance | None,
) -> Steps:
    """
    List the steps of a matching route, following it into an app

    The name of a host starts with two slashes, as in
    //api.example.org/items. A client can write it in capitals
    """
    template: str = getattr(route, "path", "")
    if getattr(route, "routes", None) is None:
        path = get_route_path(scope)
        return [Step(path, template) if template else _name_unknown(path)]

    if host := getattr(route, "host", None):
        sent = route.host_format.format(**inner_scope["path_params"]).lower()
        step = Step(f"//{sent}", f"//{host}", is_host = True)
    else:
        root_path = scope.get("root_path", "")
        step = Step(inner_scope["root_path"].removeprefix(root_path), template)

    return [step, *_follow(route, inner_scope, enter)]


def _follow(route: Any, scope: Scope, enter: Entrance | None) -> Steps:
    """
    List the steps behind a mount or a host

    A mounted app can be wrapped in middleware, which does not show its
    routes, so the app is looked up behind it. If it cannot be found
    there, it is only known once the request is inside of it. Then
    enter() goes on from there
    """
    app = find_app(route, Starlette, Router) or (route.routes and route)
    if app:
        is_asking = app is scope.get("app")
        router = getattr(app, "router", app)
        steps = _walk(router, scope, None if is_asking else enter)
        return steps or _name_unmatched(scope)

    path = get_route_path(scope)
    if files := find_app(route, StaticFiles):
        return [_name_file(path, [files])]
    return enter(scope["root_path"]) if enter else [_name_unknown(path)]


def _find_frontend_file(router: Any, scope: Scope) -> Steps:
    """
    Find a file of a build that was added with app.frontend()

    FastAPI keeps these routes out of router.routes and has no public
    way to list them. Without the attribute they count as unmatched. The
    routes of a router are one group, and each of them can have a build
    """
    path = get_route_path(scope)
    front, group = "", None

    for route in getattr(router, "_iter_low_priority_routes", tuple)():
        match, child_scope = route.matches(scope)
        if match is Match.FULL:
            file = child_scope.get(FASTAPI_SCOPE, {}).get(FRONTEND_PATH, path)
            prefix = path.removesuffix(file).rstrip("/")
            if group is None or len(prefix) > len(front):
                front, group = prefix, route

    if group is None:
        return []

    prefix = getattr(group, "frontend_prefix", "")
    builds = getattr(getattr(group, "original_route", group), "routes", [])
    served_by = [
        build.app for build in builds if f"{prefix}{build.path}".rstrip("/") == front
    ]
    step = _name_file(path.removeprefix(front), served_by)
    return [Step(front + step.path, front + step.template)]


def _name_file(path: str, served_by: list[StaticFiles]) -> Step:
    """
    Name a file by its place in the directory, however a client writes it

    An index file is served for the directory it is in, too
    """
    if not path:
        return Step(path, path)

    name = os.path.normpath(path.strip("/"))
    if _is_outside(name):
        name = _find_way_back(name, served_by)

    name = posixpath.normpath(f"/{name.replace(os.sep, '/')}")
    slash = "/" if path.endswith("/") and name != "/" else ""

    folder, file = posixpath.split(name)
    is_index = file == INDEX_FILE and any(files.html for files in served_by)
    return Step(name + slash, folder if is_index else name)


def _find_way_back(name: str, served_by: list[StaticFiles]) -> str:
    """
    Find the place in a directory to which a path from outside comes back

    StaticFiles takes the first directory in which the whole path leads to
    a file. With follow_symlink it goes by the text of a path, and that
    leads to the same place in each of them. A path that gets into one and
    leads to no file has the name that the file would have. Any other path
    stays as it is
    """
    place = name
    for files in served_by:
        for directory in files.all_directories:
            with suppress(OSError, ValueError):
                if files.follow_symlink:
                    inside = os.path.relpath(Path(directory, name), directory)
                else:
                    inside = _follow_back(name, directory)
                if _is_outside(inside):
                    continue
                place = inside
                file = Path(_follow_links(Path(directory, name)))
                if file.is_relative_to(_follow_links(directory)):
                    return place
    return place


def _follow_back(name: str, directory: str | os.PathLike[str]) -> str:
    """
    Follow a path and the links in it until it is in a directory

    The rest stays as it was sent, like in a path that never leaves the
    directory. A client can send thousands of parts. So the first one that
    does not exist is an OSError, and no place is looked up twice, because
    a link can lead back to where it is
    """
    parts = Path(name).parts
    leaving = parts.count(os.pardir)
    start = _follow_links(Path(directory, *parts[: leaving]))
    go_on = functools.cache(lambda place, part: _follow_links(Path(place, part)))
    places = accumulate(parts[leaving :], go_on, initial = start)

    root = _follow_links(directory).rstrip(os.sep) + os.sep
    for done, place in enumerate(places, leaving):
        if f"{place}{os.sep}".startswith(root):
            return str(Path(os.path.relpath(place, root), *parts[done :]))
    return name


def _is_outside(name: str) -> bool:
    """
    Check if a path leads out of the directory it starts in

    ..data does not, although it begins with two dots
    """
    return name.partition(os.sep)[0] == os.pardir


def _name_unknown(path: str) -> Step:
    """
    Name a path by itself, because nobody can tell what is behind it
    """
    return Step(path, posixpath.normpath(f"/{path.lstrip('/')}"))


def _name_unmatched(scope: Scope) -> Steps:
    """
    Give a path that no route serves the name that all of them have
    """
    return [Step(get_route_path(scope), UNMATCHED)]


def _toggle_slash(path: str) -> str:
    """
    Add the slash at the end of a path, or remove it
    """
    return path.rstrip("/") if path.endswith("/") else f"{path}/"
