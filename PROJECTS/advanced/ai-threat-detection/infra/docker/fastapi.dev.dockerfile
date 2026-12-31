# ©AngelaMos | 2026
# fastapi.dev.dockerfile
#
# Development Dockerfile for the FastAPI backend
#
# Based on python:3.14-slim with uv from the astral-sh
# image. Installs build-essential, libpq-dev, and curl,
# then installs the dev and ml extras at the versions and
# from the sources in uv.lock into /opt/venv, outside of the
# directories that dev.compose.yml mounts. Copies the backend
# source and entrypoint script, installs the project in
# editable mode, creates the model data directory, and runs
# uvicorn with --reload for live code changes. No command of
# MLflow in here reports to its makers. Connects to
# dev.compose.yml, entrypoint.sh

FROM python:3.14-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MLFLOW_DISABLE_TELEMETRY=true \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    curl && \
    rm -rf /var/lib/apt/lists/*

COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-cache --extra dev --extra ml --no-install-project

COPY backend/ .
COPY infra/docker/entrypoint.sh /entrypoint.sh
RUN uv sync --frozen --no-cache --extra dev --extra ml && \
    chmod +x /entrypoint.sh && \
    mkdir -p /app/data/models

EXPOSE 8000

ENTRYPOINT ["/entrypoint.sh"]
CMD ["uvicorn", "app.factory:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--reload"]
