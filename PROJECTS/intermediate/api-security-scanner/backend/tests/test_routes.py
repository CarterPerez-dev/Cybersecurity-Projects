"""
©AngelaMos | 2026
test_routes.py

Tests that no route handler blocks the event loop

Handlers and their dependencies wait for the database, or for a whole scan.
FastAPI runs plain functions in a thread pool. An async one that waits would
stop all other requests of the worker, and so would an async generator.

Tests:
  auth.py, scans.py - neither a handler nor a function it depends on is async

Connects to:
  auth.py, scans.py - the routers
  database.py, dependencies.py - what the handlers depend on
"""

import inspect
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute

from core.database import get_db
from routes import auth, scans


ROUTES = [*auth.router.routes, *scans.router.routes]


def find_functions(part: Dependant) -> Iterator[Callable[..., Any]]:
    """
    Walk through a handler and everything it depends on
    """
    if inspect.isfunction(part.call):
        yield part.call
    for dependency in part.dependencies:
        yield from find_functions(dependency)


def is_async(function: Callable[..., Any]) -> bool:
    """
    Check if FastAPI would run a function in the event loop
    """
    return inspect.iscoroutinefunction(function) or inspect.isasyncgenfunction(function)


@pytest.mark.parametrize("route", ROUTES, ids = lambda route: route.name)
def test_handler_and_its_dependencies_leave_the_event_loop_free(
    route: APIRoute,
) -> None:
    functions = list(find_functions(route.dependant))

    assert route.endpoint in functions
    assert get_db in functions
    assert [function.__name__ for function in functions if is_async(function)] == []
