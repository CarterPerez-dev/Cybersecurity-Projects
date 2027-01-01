"""
©AngelaMos | 2026
app.py

Builds the FastAPI application

create_app() puts the two stores on app.state, where the routes look for them.
Of the pages on other origins, only those on localhost and 127.0.0.1 may read
the API. A host that installs rveng as a package passes both stores itself: a
package has no challenges folder, and the default progress store would put its
file into the lib folder of the Python environment.

Key exports:
  create_app() - the application, by default over challenges/ and data/
  CHALLENGES_ROOT - the challenges folder of this repository

Connects to:
  routes.py - router, which has every route
  store.py - load_store() and SqliteProgress, the defaults
  limits.py - DEV_ORIGIN_REGEX, the pages that may read the API
  server.py - calls create_app() for uvicorn
"""

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from rveng.api.limits import DEV_ORIGIN_REGEX
from rveng.api.routes import router
from rveng.api.store import (
    ChallengeStore,
    ProgressStore,
    SqliteProgress,
    load_store,
)


CHALLENGES_ROOT = Path(__file__).resolve().parents[3] / "challenges"


def create_app(
    store: ChallengeStore | None = None,
    progress: ProgressStore | None = None
) -> FastAPI:
    """
    Build the rveng API over a challenge store and progress store

    The defaults are folders of this repository, which an installed package
    does not have
    """
    if store is None:
        if not CHALLENGES_ROOT.is_dir():
            raise FileNotFoundError(
                f"no challenges at {CHALLENGES_ROOT}: pass create_app() a store "
                "made with load_store()"
            )
        store = load_store(CHALLENGES_ROOT)
    app = FastAPI(title = "rveng")
    app.state.store = store
    app.state.progress = progress or SqliteProgress()
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex = DEV_ORIGIN_REGEX,
        allow_methods = ["GET",
                         "POST"],
        allow_headers = ["*"],
    )
    app.include_router(router)
    return app
