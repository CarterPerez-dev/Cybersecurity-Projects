"""
©AngelaMos | 2026
factory.py

FastAPI application factory with async lifespan managing
database, Redis, pipeline, and ML model initialization

lifespan creates the async SQLAlchemy engine and the
Database with its sessions, applies pending database
migrations, connects Redis, starts GeoIPService, which waits a
moment if it has no city database yet, constructs the
AlertDispatcher, attempts to load the ONNX InferenceEngine
(falling back to rules-only mode), builds the Pipeline with
configured queue sizes, batch size, and ensemble weights,
starts the LogTailer if the nginx log directory exists, and
keeps what the endpoints read on app.state. The engine tries a
connection out before anybody gets it (pool_pre_ping), which
is how the Database notices that PostgreSQL is away. On
shutdown lifespan stops the tailer, the pipeline, the
dispatcher, GeoIP, and Redis, and closes the Database, in
this order: the pipeline still hands events over while it
stops, and the dispatcher stores the last ones in PostgreSQL
or counts them in Redis.
_load_inference_engine lazily imports onnxruntime-backed
InferenceEngine, returning None if the dependency is missing
or no models exist. create_app sets up logging, assembles the
FastAPI instance, mounts all six API routers (health,
ingest, threats, stats, models, websocket), and has
explain_outage answer whoever asks for something that needs
PostgreSQL or Redis while it is away

Connects to:
  config.py                - settings for all config values
  core/ingestion/pipeline  - Pipeline
  core/ingestion/tailer    - LogTailer
  core/detection/rules     - RuleEngine
  core/detection/inference - InferenceEngine (optional)
  core/alerts/dispatcher   - AlertDispatcher
  core/database            - Database, DatabaseOutageError
  core/enrichment/geoip    - GeoIPService
  core/log_config          - configure_logging
  core/migrations          - upgrade_database
  core/redis_manager       - redis_manager, RedisBreaker,
                              RedisUnavailableError
  api/                     - all route modules,
                              explain_outage
"""

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import settings
from app.core.alerts.dispatcher import AlertDispatcher
from app.core.database import Database, DatabaseOutageError
from app.core.detection.rules import RuleEngine
from app.core.enrichment.geoip import GeoIPService
from app.core.ingestion.pipeline import Pipeline
from app.core.ingestion.tailer import LogTailer
from app.core.log_config import configure_logging
from app.core.migrations import upgrade_database
from app.core.redis_manager import (
    RedisBreaker,
    RedisUnavailableError,
    redis_manager,
)

if TYPE_CHECKING:
    from app.core.detection.inference import InferenceEngine


logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    Manage application startup and shutdown lifecycle
    """
    app.state.startup_time = time.monotonic()
    app.state.pipeline_running = False

    engine = create_async_engine(settings.database_url, pool_pre_ping = True)
    database = Database(engine)
    app.state.database = database

    await upgrade_database(engine)
    logger.info("Database schema is up to date")

    await redis_manager.connect()

    geoip = GeoIPService(settings.geoip_db_path, settings.geoip_download_dir)
    await geoip.start()

    redis_client = redis_manager.client
    assert redis_client is not None
    redis_breaker = RedisBreaker()

    dispatcher = AlertDispatcher(
        redis_client = redis_client,
        session_factory = database.session,
        redis_breaker = redis_breaker,
    )

    inference_engine = _load_inference_engine()
    app.state.models_loaded = inference_engine is not None and inference_engine.is_loaded
    app.state.detection_mode = "hybrid" if app.state.models_loaded else "rules"

    pipeline = Pipeline(
        redis_client = redis_client,
        rule_engine = RuleEngine(),
        geoip = geoip,
        on_result = dispatcher.dispatch,
        inference_engine = inference_engine,
        ensemble_weights = settings.ensemble_weights,
        raw_queue_size = settings.raw_queue_size,
        parsed_queue_size = settings.parsed_queue_size,
        feature_queue_size = settings.feature_queue_size,
        alert_queue_size = settings.alert_queue_size,
        batch_size = settings.batch_size,
        redis_breaker = redis_breaker,
    )
    await pipeline.start()

    tailer = None
    log_dir = Path(settings.nginx_log_path).resolve().parent
    if log_dir.is_dir():
        tailer = LogTailer(
            settings.nginx_log_path,
            pipeline.raw_queue,
            position_path = Path(settings.model_dir) / ".tailer_pos.json",
        )
        tailer.start()
    else:
        logger.warning("Log directory %s not found — tailer disabled", log_dir)

    app.state.dispatcher = dispatcher
    app.state.pipeline = pipeline
    app.state.tailer = tailer
    app.state.pipeline_running = True

    logger.info("AngelusVigil started — pipeline active")

    yield

    app.state.pipeline_running = False
    if tailer is not None:
        await tailer.stop()
    await pipeline.stop()
    await dispatcher.stop()
    await geoip.stop()
    await redis_manager.disconnect()
    await database.close()

    logger.info("AngelusVigil shut down cleanly")


def _load_inference_engine() -> InferenceEngine | None:
    """
    Attempt to load the ONNX inference engine from the
    configured model directory, returning None if ML
    dependencies are missing or no models are found
    """
    try:
        from app.core.detection.inference import (
            InferenceEngine,
        )
    except ImportError:
        logger.info("onnxruntime not installed — running in rules-only mode")
        return None

    engine = InferenceEngine(model_dir = settings.model_dir)
    if engine.is_loaded:
        logger.info(
            "ML models loaded from %s",
            settings.model_dir,
        )
        return engine

    logger.info(
        "No ML models found in %s — running in rules-only mode",
        settings.model_dir,
    )
    return None


def create_app() -> FastAPI:
    """
    Build and configure the AngelusVigil FastAPI application
    """
    configure_logging(settings.log_level)

    app = FastAPI(
        title = settings.app_name,
        version = "0.1.0",
        lifespan = lifespan,
    )

    app.state.startup_time = time.monotonic()
    app.state.pipeline_running = False
    app.state.retrain_job = None

    from app.api.errors import explain_outage
    from app.api.health import router as health_router
    from app.api.ingest import router as ingest_router
    from app.api.models_api import router as models_router
    from app.api.stats import router as stats_router
    from app.api.threats import router as threats_router
    from app.api.websocket import router as ws_router

    app.include_router(health_router)
    app.include_router(ingest_router)
    app.include_router(threats_router)
    app.include_router(stats_router)
    app.include_router(models_router)
    app.include_router(ws_router)
    for outage in (DatabaseOutageError, RedisUnavailableError):
        app.add_exception_handler(outage, explain_outage)

    return app
