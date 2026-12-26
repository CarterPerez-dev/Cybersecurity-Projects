"""
©AngelaMos | 2026
main.py

Typer CLI application with serve, train, replay, config,
and health commands

serve launches uvicorn on HOST and PORT, where replay and
health look for a server unless they are given a URL.
train loads CSIC 2010 dataset and/or synthetic data, runs
TrainingOrchestrator, exports ONNX models to MODEL_DIR, where
the backend loads them, and writes metadata to the database
via _write_metadata (creates an async engine, calls
save_model_metadata). Models exported to another directory get
no metadata, because it says which models the backend uses.
train exits with 1 if the models fail the quality gates.
replay sends historical log lines in batches to a running
server's /ingest/batch endpoint via httpx. The server says how
many lines of a batch it queued, and the rest is sent again a
second later. replay exits with 1 if lines are left because
the server refuses them or stays full. config prints all
settings with secrets redacted. Any of them can be a URL with
credentials in it, so _redact_url goes over all values. health
pings /health and displays status, uptime, and pipeline state

Connects to:
  app/config            - settings of every command
  app/core/log_config   - configure_logging for train
  app/core/migrations   - upgrade_database for train
  app/core/redaction    - redact_url for config
  app/main              - uvicorn target "app.main:app"
  ml/orchestrator       - TrainingOrchestrator for train
  ml/data_loader        - load_csic_dataset for CSIC data
  ml/synthetic          - generate_mixed_dataset
  ml/metadata           - save_model_metadata
  api/ingest            - /ingest/batch for replay
"""

import asyncio
import dataclasses
import time
from pathlib import Path

import typer

from app.core.redaction import redact_url


app = typer.Typer(
    name = "vigil",
    help = "AngelusVigil — AI-powered threat detection engine",
    no_args_is_help = True,
)

DEFAULT_EPOCHS = 100
DEFAULT_BATCH_SIZE = 256
DEFAULT_SYNTHETIC_NORMAL = 1000
DEFAULT_SYNTHETIC_ATTACK = 500
DEFAULT_EXPERIMENT_NAME = "angelusvigil-training"
REPLAY_WAIT_SECONDS = 1.0
REPLAY_MAX_REFUSALS = 30


async def _write_metadata(
    model_dir: Path,
    training_samples: int,
    metrics: dict[str,
                  object],
    mlflow_run_id: str | None,
    threshold: float | None,
) -> None:
    """
    Persist training metadata to the database
    """
    from app.config import settings
    from app.core.migrations import upgrade_database
    from ml.metadata import save_model_metadata
    from sqlalchemy.ext.asyncio import (
        AsyncSession,
        async_sessionmaker,
        create_async_engine,
    )

    engine = create_async_engine(settings.database_url)
    try:
        await upgrade_database(engine)

        factory = async_sessionmaker(
            engine,
            class_ = AsyncSession,
            expire_on_commit = False,
        )
        async with factory() as session:
            await save_model_metadata(
                session,
                model_dir = model_dir,
                training_samples = training_samples,
                metrics = metrics,
                mlflow_run_id = mlflow_run_id,
                threshold = threshold,
            )
    finally:
        await engine.dispose()


@app.command()
def serve(
    host: str | None = typer.Option(
        None,
        help = "Bind address, by default HOST in the settings",
    ),
    port: int | None = typer.Option(
        None,
        help = "Bind port, by default PORT in the settings",
    ),
    reload: bool = typer.Option(False,
                                help = "Enable auto-reload for development"),
) -> None:
    """
    Start the AngelusVigil API server
    """
    import uvicorn

    from app.config import settings

    uvicorn.run(
        "app.main:app",
        host = host or settings.host,
        port = port or settings.port,
        reload = reload,
    )


@app.command()
def train(
    csic_dir: Path = typer.Option(
        None,
        help = "Path to CSIC 2010 dataset directory",
    ),
    synthetic_normal: int = typer.Option(
        DEFAULT_SYNTHETIC_NORMAL,
        help = "Number of synthetic normal samples",
    ),
    synthetic_attack: int = typer.Option(
        DEFAULT_SYNTHETIC_ATTACK,
        help = "Number of synthetic attack samples",
    ),
    output_dir: Path | None = typer.Option(
        None,
        help = "Directory to save ONNX models, by default MODEL_DIR in the settings",
    ),
    epochs: int = typer.Option(
        DEFAULT_EPOCHS,
        help = "Autoencoder training epochs",
    ),
    batch_size: int = typer.Option(
        DEFAULT_BATCH_SIZE,
        help = "Training batch size",
    ),
    experiment_name: str = typer.Option(
        DEFAULT_EXPERIMENT_NAME,
        help = "MLflow experiment name",
    ),
) -> None:
    """
    Train all ML models and export to ONNX
    """
    import numpy as np

    from app.config import settings
    from app.core.log_config import configure_logging
    from ml.orchestrator import TrainingOrchestrator

    configure_logging(settings.log_level)

    X_parts: list[np.ndarray] = []
    y_parts: list[np.ndarray] = []

    if csic_dir is not None:
        if not csic_dir.exists():
            typer.echo(
                f"Error: CSIC directory not found"
                f" at {csic_dir}",
                err = True,
            )
            raise typer.Exit(code = 1)

        from ml.data_loader import load_csic_dataset, load_csic_normal

        normal_path = csic_dir / "normalTrafficTraining.txt"
        normal_test_path = csic_dir / "normalTrafficTest.txt"
        attack_path = csic_dir / "anomalousTrafficTest.txt"
        typer.echo(f"Loading CSIC data from {csic_dir}")
        X_csic, y_csic = load_csic_dataset(normal_path, attack_path)
        X_parts.append(X_csic)
        y_parts.append(y_csic)
        typer.echo(f"  CSIC: {len(X_csic)} samples")

        if normal_test_path.exists():
            X_extra, y_extra = load_csic_normal(normal_test_path)
            X_parts.append(X_extra)
            y_parts.append(y_extra)
            typer.echo(f"  CSIC normal test: {len(X_extra)} samples")
        else:
            typer.echo(f"  Warning: {normal_test_path} is missing", err = True)

    if synthetic_normal > 0 or synthetic_attack > 0:
        from ml.synthetic import generate_mixed_dataset

        typer.echo(
            f"Generating synthetic data:"
            f" {synthetic_normal} normal,"
            f" {synthetic_attack} attack"
        )
        X_syn, y_syn = generate_mixed_dataset(synthetic_normal, synthetic_attack)
        X_parts.append(X_syn)
        y_parts.append(y_syn)

    if not X_parts:
        typer.echo(
            "Error: no data sources specified",
            err = True,
        )
        raise typer.Exit(code = 1)

    X = np.vstack(X_parts)
    y = np.concatenate(y_parts)
    typer.echo(
        f"Total: {len(X)} samples"
        f" ({int(np.sum(y == 0))} normal,"
        f" {int(np.sum(y == 1))} attack)"
    )

    model_dir = output_dir or Path(settings.model_dir)
    orch = TrainingOrchestrator(
        output_dir = model_dir,
        experiment_name = experiment_name,
        epochs = epochs,
        batch_size = batch_size,
    )
    result = orch.run(X, y)

    if result.ensemble_metrics is not None:
        typer.echo(f"  Ensemble F1:"
                   f" {result.ensemble_metrics.f1:.4f}")
        typer.echo(f"  Ensemble PR-AUC:"
                   f" {result.ensemble_metrics.pr_auc:.4f}")
    typer.echo(f"  Passed gates: {result.passed_gates}")

    if not result.passed_gates:
        typer.echo(
            f"Error: quality gates failed, models in {model_dir} not replaced",
            err = True,
        )
        raise typer.Exit(code = 1)
    typer.echo(f"Models exported to {model_dir}")

    if model_dir.resolve() != Path(settings.model_dir).resolve():
        typer.echo(
            f"  No metadata saved, the backend loads its models from"
            f" {settings.model_dir}"
        )
        return

    try:
        metrics: dict[str,
                      object] = (
                          dataclasses.asdict(result.ensemble_metrics)
                          if result.ensemble_metrics else {}
                      )
        asyncio.run(
            _write_metadata(
                model_dir,
                int(len(X)),
                metrics,
                result.mlflow_run_id,
                result.ae_metrics.get("ae_threshold"),
            )
        )
        typer.echo("  Model metadata saved to database")
    except Exception as exc:
        typer.echo(
            f"  Warning: could not save metadata to DB: {exc}",
            err = True,
        )


@app.command()
def replay(
    log_file: Path = typer.Option(...,
                                  help = "Path to nginx access log file"),
    url: str | None = typer.Option(
        None,
        help = "Running server URL to send logs to, by default this machine at PORT",
    ),
    batch_size: int = typer.Option(100,
                                   min = 1,
                                   help = "Lines per batch"),
    api_key: str = typer.Option(
        "",
        help = "API key of the server, if it is not the API_KEY in the settings",
    ),
) -> None:
    """
    Replay historical log lines through the pipeline
    """
    import httpx

    from app.config import settings

    if not log_file.exists():
        typer.echo(
            f"Error: log file not found at {log_file}",
            err = True,
        )
        raise typer.Exit(code = 1)

    text = log_file.read_text(encoding = "utf-8", errors = "replace")
    lines = text.strip().splitlines()
    url = url or _local_server()
    typer.echo(f"Replaying {len(lines)} lines to {url}")

    accepted = 0
    refusals = 0
    headers = {"X-API-Key": api_key or settings.api_key}
    try:
        with httpx.Client(timeout = 30.0, headers = headers) as client:
            while accepted < len(lines) and refusals < REPLAY_MAX_REFUSALS:
                batch = lines[accepted : accepted + batch_size]
                response = client.post(f"{url}/ingest/batch", json = {"lines": batch})
                response.raise_for_status()

                queued = response.json()["queued"]
                accepted += queued
                refusals = 0 if queued else refusals + 1
                if queued < len(batch):
                    time.sleep(REPLAY_WAIT_SECONDS)
    except httpx.HTTPStatusError as exc:
        typer.echo(
            f"Error: server returned {exc.response.status_code}",
            err = True,
        )
    except httpx.HTTPError as exc:
        typer.echo(f"Error: cannot reach the server: {exc}", err = True)

    typer.echo(f"Replayed {accepted}/{len(lines)} lines")
    if accepted < len(lines):
        raise typer.Exit(code = 1)


@app.command()
def config() -> None:
    """
    Print the current configuration (secrets redacted)
    """
    from app.config import settings

    safe_fields = {}
    for key, value in settings.model_dump().items():
        if any(secret in key for secret in (
                "key",
                "password",
                "secret",
                "token",)):
            safe_fields[key] = "***REDACTED***"
        else:
            safe_fields[key] = _redact_url(str(value))

    for key, value in sorted(safe_fields.items()):
        typer.echo(f"  {key}: {value}")


@app.command()
def health(
    url: str | None = typer.Option(
        None,
        help = "Base URL of the running server, by default this machine at PORT",
    ),
) -> None:
    """
    Ping the running server's /health endpoint
    """
    import httpx

    url = url or _local_server()
    try:
        response = httpx.get(f"{url}/health", timeout = 5.0)
        response.raise_for_status()
        data = response.json()
        typer.echo(f"  status: {data.get('status', 'unknown')}")
        typer.echo(f"  uptime: {data.get('uptime_seconds', 0):.0f}s")
        typer.echo(
            f"  pipeline: {'running' if data.get('pipeline_running') else 'stopped'}"
        )
    except httpx.HTTPStatusError as exc:
        typer.echo(
            f"Error: server returned {exc.response.status_code}",
            err = True,
        )
        raise typer.Exit(code = 1) from None
    except httpx.HTTPError as exc:
        typer.echo(f"Error: cannot reach the server: {exc}", err = True)
        raise typer.Exit(code = 1) from None
    except ValueError:
        typer.echo(f"Error: {url} is not the address of a backend", err = True)
        raise typer.Exit(code = 1) from None


def _local_server() -> str:
    """
    URL of a server on this machine that has the same settings
    """
    from app.config import settings

    return f"http://localhost:{settings.port}"


def _redact_url(value: str) -> str:
    """
    Mask the user, the password, and credential parameters if the value is a
    URL, and leave it alone otherwise
    """
    scheme, separator, rest = redact_url(value).partition("://")
    _, at, address = rest.rpartition("@")
    return scheme + separator + ("***:***@" if at else "") + address


if __name__ == "__main__":
    app()
