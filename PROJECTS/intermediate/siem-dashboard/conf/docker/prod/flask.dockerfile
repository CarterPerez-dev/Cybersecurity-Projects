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

RUN uv export --frozen --no-emit-project --no-dev -o /tmp/requirements.txt && \
    uv pip install -r /tmp/requirements.txt

COPY backend/ .

RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

ENV FLASK_APP=wsgi:app

EXPOSE 5000

# Threads, because every browser keeps a live stream open and each one
# holds on to a worker for as long as it lasts
CMD ["gunicorn", "wsgi:app", \
     "--worker-class", "gthread", \
     "--workers", "2", \
     "--threads", "32", \
     "--worker-tmp-dir", "/dev/shm", \
     "--bind", "0.0.0.0:5000", \
     "--access-logfile", "-", \
     "--error-logfile", "-"]
