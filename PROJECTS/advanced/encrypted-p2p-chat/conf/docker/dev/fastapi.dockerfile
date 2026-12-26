# ©AngelaMos | 2026
# fastapi.dockerfile

FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy \
    PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-install-project

COPY backend/ .

EXPOSE 8000

# Syncing on every start means a dependency added on the host is there
# after a restart, without rebuilding the image
CMD ["sh", "-c", "uv sync --frozen --no-install-project && alembic upgrade head && exec uvicorn app.factory:create_app --factory --host 0.0.0.0 --port 8000 --reload --reload-dir app"]
