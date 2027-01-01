# ©AngelaMos | 2026
# fastapi.dockerfile
# syntax=docker/dockerfile:1

FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.6 /uv /uvx /bin/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_SYSTEM_PYTHON=1 \
    UV_NO_CACHE=1

WORKDIR /app

COPY backend/pyproject.toml backend/uv.lock ./
RUN uv export --frozen --no-emit-project --no-dev -o /tmp/requirements.txt \
    && uv pip install -r /tmp/requirements.txt

COPY backend/ .

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
