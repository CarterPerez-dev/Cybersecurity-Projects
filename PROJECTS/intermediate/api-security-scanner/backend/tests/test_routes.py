"""
©AngelaMos | 2026
test_routes.py

Tests that no route handler blocks the event loop

Handlers and their dependencies wait for the database, or for a whole scan.
FastAPI runs plain functions in a thread pool. An async one that waits would
stop all other requests of the worker.

Tests:
  auth.py, scans.py - no handler or direct dependency is a coroutine

Connects to:
  auth.py, scans.py - the routers
"""

import inspect

import pytest
from fastapi.routing import APIRoute

from routes import auth, scans


ROUTES = [*auth.router.routes, *scans.router.routes]


@pytest.mark.parametrize("route", ROUTES, ids = lambda route: route.name)
def test_handler_and_its_dependencies_leave_the_event_loop_free(
    route: APIRoute,
) -> None:
    calls = [route.endpoint, *(part.call for part in route.dependant.dependencies)]

    assert not any(inspect.iscoroutinefunction(call) for call in calls)
