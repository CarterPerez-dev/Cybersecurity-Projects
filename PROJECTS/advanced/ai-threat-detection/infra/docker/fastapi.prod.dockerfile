# ©AngelaMos | 2026
# fastapi.prod.dockerfile
#
# Multi-stage production Dockerfile for the FastAPI backend
#
# Builder stage: python:3.14-slim with uv, installs the ml
# extra at the versions and from the sources in uv.lock into
# /opt/venv. Runtime stage: python:3.14-slim with libpq5 and
# curl, copies that environment, the backend source and the
# entrypoint, creates the directories that volumes cover,
# because Docker gives a new volume the owner of the
# directory it covers, and runs uvicorn without --reload as
# the non-root appuser. No command of MLflow in here reports to
# its makers. Includes a HEALTHCHECK on /ready,
# which fails when Redis or the database cannot be used.
# Connects to compose.yml, entrypoint.sh

FROM python:3.15-slim AS builder

ENV UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev && \
    rm -rf /var/lib/apt/lists/*

COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-cache --extra ml --no-install-project

FROM python:3.15-slim

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    libpq5 \
    curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -m -u 1000 appuser

COPY --from=builder /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    MLFLOW_DISABLE_TELEMETRY=true

COPY backend/ .
COPY infra/docker/entrypoint.sh /app/entrypoint.sh

RUN mkdir -p /app/data/models /app/data/geoip /app/mlruns && \
    chmod +x /app/entrypoint.sh && \
    chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=600s --retries=3 \
    CMD curl -sS --fail-with-body http://localhost:8000/ready || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["uvicorn", "app.factory:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
