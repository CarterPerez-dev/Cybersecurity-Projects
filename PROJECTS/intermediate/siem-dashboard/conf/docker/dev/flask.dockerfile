# ©AngelaMos | 2026
# flask.dockerfile

FROM python:3.14-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.6 /uv /uvx /bin/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_SYSTEM_PYTHON=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY backend/pyproject.toml backend/uv.lock ./

RUN uv export --frozen --no-emit-project --extra dev -o /tmp/requirements.txt && \
    uv pip install -r /tmp/requirements.txt

COPY backend/ .

RUN uv pip install --no-deps -e .

ENV FLASK_APP=wsgi:app

EXPOSE 5000

CMD ["flask", "run", "--host", "0.0.0.0", "--port", "5000", "--reload"]
