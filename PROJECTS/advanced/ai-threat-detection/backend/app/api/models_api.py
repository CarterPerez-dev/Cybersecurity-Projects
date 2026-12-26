"""
©AngelaMos | 2026
models_api.py

ML model status and retraining endpoints

GET /models/status returns the models_loaded flag, detection
_mode (hybrid or rules), active model metadata from the
database, and the last retrain with its state, gate result,
and error. POST /models/retrain records a RetrainJob in
app.state and trains in the background, or returns 409 while
a job is running. A job trains on labeled live requests
completed with generated ones, in worker threads so that the
pipeline keeps running, and saves the metadata of the new
models if they passed the quality gates

Connects to:
  config.py                 - settings.model_dir
  core/redis_manager        - client for sampled requests
  models/model_metadata     - ModelMetadata queries
  services/training_service - load_live_vectors
  ml/synthetic              - complete_with_synthetic
  ml/orchestrator           - TrainingOrchestrator
  ml/metadata               - save_model_metadata
"""

import asyncio
import logging
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import require_api_key
from app.config import settings
from app.core.redis_manager import redis_manager
from app.models.model_metadata import ENSEMBLE, ModelMetadata
from app.services.training_service import load_live_vectors


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix = "/models",
    tags = ["models"],
    dependencies = [Depends(require_api_key)],
)


@dataclass
class RetrainJob:
    """
    A retrain and how it ended, kept until the next one starts
    """

    job_id: str
    state: Literal["running", "succeeded", "failed"] = "running"
    passed_gates: bool | None = None
    error: str | None = None


@router.get("/status")
async def model_status(request: Request) -> dict[str, object]:
    """
    Return the status of active ML models and of the last retrain
    """
    models_loaded = getattr(request.app.state, "models_loaded", False)
    detection_mode = getattr(request.app.state, "detection_mode", "rules")

    active_models: list[dict[str, object]] = []
    session_factory = getattr(request.app.state, "session_factory", None)
    if session_factory is not None:
        async with session_factory() as session:
            active_models = await _get_active_models(session)

    job: RetrainJob | None = request.app.state.retrain_job
    return {
        "models_loaded": models_loaded,
        "detection_mode": detection_mode,
        "active_models": active_models,
        "last_retrain": asdict(job) if job is not None else None,
    }


@router.post("/retrain", status_code = 202, response_model = None)
async def retrain(
    request: Request,
    background_tasks: BackgroundTasks,
) -> dict[str,
          object] | Response:
    """
    Start training new models on live and generated requests
    """
    last_job: RetrainJob | None = request.app.state.retrain_job
    if last_job is not None and last_job.state == "running":
        return JSONResponse(
            status_code = 409,
            content = {
                "status": "conflict",
                "job_id": last_job.job_id
            },
        )

    session_factory = getattr(request.app.state, "session_factory", None)
    if session_factory is None:
        return {"status": "error", "job_id": ""}

    job = RetrainJob(job_id = uuid.uuid4().hex)
    request.app.state.retrain_job = job
    background_tasks.add_task(_run_retrain, job, session_factory)
    return {"status": "accepted", "job_id": job.job_id}


async def _run_retrain(
    job: RetrainJob,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """
    Train new models and record in the job how it went
    """
    try:
        job.passed_gates = await _train_from_live_data(job.job_id, session_factory)
        job.state = "succeeded"
    except Exception as exc:
        logger.exception("Retrain job %s failed", job.job_id)
        job.error = f"{type(exc).__name__}: {exc}"
        job.state = "failed"


async def _train_from_live_data(
    job_id: str,
    session_factory: async_sessionmaker[AsyncSession],
) -> bool:
    """
    Train on labeled live requests completed with generated ones, and return
    whether the new models passed the gates. Models that did replace the old
    ones and get metadata
    """
    from ml.metadata import save_model_metadata
    from ml.orchestrator import TrainingOrchestrator
    from ml.synthetic import complete_with_synthetic

    async with session_factory() as session:
        live = await load_live_vectors(session, redis_manager.client)
    logger.info(
        "Retrain job %s: %d ordinary requests and %d attacks from live traffic",
        job_id,
        len(live.normal),
        len(live.attack),
    )

    model_dir = Path(settings.model_dir)
    X, y = await asyncio.to_thread(complete_with_synthetic, live.normal, live.attack)
    result = await asyncio.to_thread(TrainingOrchestrator(model_dir).run, X, y)
    logger.info(
        "Retrain job %s complete: passed_gates=%s",
        job_id,
        result.passed_gates,
    )
    if not result.passed_gates:
        return False

    async with session_factory() as session:
        await save_model_metadata(
            session,
            model_dir,
            training_samples = len(X),
            validation = result.ensemble_metrics,
            mlflow_run_id = result.mlflow_run_id,
            ae_threshold = result.ae_metrics["ae_threshold"],
        )
    return True


async def _get_active_models(
    session: AsyncSession,
) -> list[dict[str,
               object]]:
    """
    Query all active model metadata records, the ensemble first
    """
    query = select(ModelMetadata).where(
        ModelMetadata.is_active == True  # type: ignore[arg-type]  # noqa: E712
    )
    rows = sorted(
        (await session.execute(query)).scalars(),
        key = lambda row: (row.model_type != ENSEMBLE, row.model_type),
    )
    return [
        {
            "model_type": row.model_type,
            "version": row.version,
            "training_samples": row.training_samples,
            "metrics": row.metrics,
            "threshold": row.threshold,
        } for row in rows
    ]
