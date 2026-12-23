"""
©AngelaMos | 2026
app.py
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
