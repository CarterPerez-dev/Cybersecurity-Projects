"""
©AngelaMos | 2026
models_api.py

ML model status and retraining endpoints

GET /models/status returns the models_loaded flag, detection
_mode (hybrid or rules), active model metadata from the
database, and the last retrain with its state, gate result,
and error. POST /models/retrain records a RetrainJob in
app.state and trains in the background. It answers 202 only
if it has started a job, 409 while another one is running, and
503 while PostgreSQL or Redis cannot be reached, because every
job begins with a question to each of them. A job trains on
labeled live requests completed with generated ones, and saves
the metadata of the new models if they passed the quality
gates. If any step breaks off, the job has failed, and has the
reason

Two calls at the same time must not start two jobs. The wait
for the two servers therefore comes first, and nothing else can
happen between the look at the last job and the new record

The pipeline and the API keep running meanwhile, because a
worker thread generates the requests and trains. _train also
loads the code for that there. PyTorch, scikit-learn, and
MLflow take up to ten seconds the first time, and a backend
that never trains does not need them. Nobody waits for the
events a job reads, so that may take TRAINING_DATA_SECONDS,
which is longer than a request has

Connects to:
  config.py                 - settings.model_dir
  core/database             - Database.session, answers, and
                               the error of an outage
  core/redis_manager        - client for sampled requests,
                               ping, and the error of an
                               outage
  services/model_service    - get_active_models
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
from typing import TYPE_CHECKING, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from fastapi.responses import JSONResponse

from app.api.deps import require_api_key
from app.config import settings
from app.core.database import Database, DatabaseUnavailableError
from app.core.redis_manager import RedisUnavailableError, redis_manager
from app.services.model_service import get_active_models
from app.services.training_service import LiveVectors, load_live_vectors

if TYPE_CHECKING:
    from ml.orchestrator import TrainingResult


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix = "/models",
    tags = ["models"],
    dependencies = [Depends(require_api_key)],
)

TRAINING_DATA_SECONDS = 60.0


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
    database: Database | None = getattr(request.app.state, "database", None)
    if database is not None:
        async with database.session() as session:
            active_models = await get_active_models(session)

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
    database: Database | None = getattr(request.app.state, "database", None)
    if database is None or not await database.answers():
        raise DatabaseUnavailableError
    if not await redis_manager.ping():
        raise RedisUnavailableError

    last_job: RetrainJob | None = request.app.state.retrain_job
    if last_job is not None and last_job.state == "running":
        return JSONResponse(
            status_code = 409,
            content = {
                "status": "conflict",
                "job_id": last_job.job_id
            },
        )

    job = RetrainJob(job_id = uuid.uuid4().hex)
    request.app.state.retrain_job = job
    background_tasks.add_task(_run_retrain, job, database)
    return {"status": "accepted", "job_id": job.job_id}


async def _run_retrain(job: RetrainJob, database: Database) -> None:
    """
    Train new models and record in the job how it went
    """
    try:
        job.passed_gates = await _train_from_live_data(job.job_id, database)
        job.state = "succeeded"
    except Exception as exc:
        logger.exception("Retrain job %s failed", job.job_id)
        job.error = f"{type(exc).__name__}: {exc}"
        job.state = "failed"


async def _train_from_live_data(job_id: str, database: Database) -> bool:
    """
    Train on labeled live requests completed with generated ones, and return
    whether the new models passed the gates. Models that did replace the old
    ones and get metadata
    """
    from ml.metadata import save_model_metadata

    async with database.session(TRAINING_DATA_SECONDS) as session:
        live = await load_live_vectors(session, redis_manager.client)
    logger.info(
        "Retrain job %s: %d ordinary requests and %d attacks from live traffic",
        job_id,
        len(live.normal),
        len(live.attack),
    )

    model_dir = Path(settings.model_dir)
    training_samples, result = await asyncio.to_thread(_train, live, model_dir)
    logger.info(
        "Retrain job %s complete: passed_gates=%s",
        job_id,
        result.passed_gates,
    )
    if not result.passed_gates:
        return False

    try:
        async with database.session() as session:
            await save_model_metadata(
                session,
                model_dir,
                training_samples = training_samples,
                validation = result.ensemble_metrics,
                mlflow_run_id = result.mlflow_run_id,
                ae_threshold = result.ae_metrics["ae_threshold"],
            )
    except Exception as exc:
        raise RuntimeError(
            f"The new models are in place, but have no record: {exc}"
        ) from exc
    return True


def _train(live: LiveVectors, model_dir: Path) -> tuple[int, TrainingResult]:
    """
    Load the training code and train, without holding up the event loop.
    Return the number of samples, and what came of them
    """
    from ml.orchestrator import TrainingOrchestrator
    from ml.synthetic import complete_with_synthetic

    X, y = complete_with_synthetic(live.normal, live.attack)
    return len(X), TrainingOrchestrator(model_dir).run(X, y)
