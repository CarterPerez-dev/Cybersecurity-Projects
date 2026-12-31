# AngelusVigil: AI Threat Detection

## What This Is

AngelusVigil is a real-time threat detection engine that analyzes nginx web server logs using a 3-model ML ensemble (autoencoder + random forest + isolation forest) to classify HTTP traffic as benign or malicious. It deploys as a dockerized sidecar alongside any nginx-based infrastructure with zero code changes required. The system processes logs through a 4-stage async pipeline, extracts 35-dimensional feature vectors, scores traffic using both rule-based and ML detection, and surfaces alerts through a React dashboard with live WebSocket updates.

## Why This Matters

Web application firewalls (WAFs) catch known attack patterns, but they miss novel attacks and struggle with behavioral anomalies. In the 2017 Equifax breach, the intrusion detection system had a signature for the Apache Struts vulnerability (CVE-2017-5638), but an expired certificate kept it from reading the encrypted traffic, and nobody noticed the attackers for 76 days ([House Oversight Committee](https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf)). Cloudflare found three attempts to exploit or scan for Log4Shell (CVE-2021-44228) on December 1, 2021, [eight days before the vulnerability was made public](https://blog.cloudflare.com/exploitation-of-cve-2021-44228-before-public-disclosure-and-evolution-of-waf-evasion-patterns/). Its WAF got the [first rule on December 10](https://blog.cloudflare.com/how-cloudflare-security-responded-to-log4j2-vulnerability/). The Capital One breach in 2019 involved a misconfigured WAF that an outsider, a former Amazon employee, used to steal the data of about 100 million people in the United States and 6 million in Canada.

ML-based detection fills these gaps by learning what "normal" looks like for your specific traffic and flagging deviations. This project builds that system from scratch.

**Real world scenarios where this applies:**
- A SaaS platform running nginx as a reverse proxy wants to detect SQL injection, path traversal, and credential stuffing without buying a commercial WAF
- A DevSecOps team needs real time alerting when attack patterns spike against their API endpoints, with enough context (GeoIP, feature vectors, matched rules) to triage quickly
- A security team wants to combine signature based detection (day 0 coverage) with ML models that are retrained on their own production traffic

## What You'll Learn

This project teaches you how ML-powered threat detection works at the infrastructure level. By building it yourself, you'll understand:

**Security Concepts:**
- Anomaly detection using autoencoders trained exclusively on normal traffic, so anything the model can't reconstruct well is suspicious
- Ensemble learning where multiple models vote on whether a request is malicious, reducing false positives from any single model
- Cold-start detection using ModSecurity CRS-inspired rules that provide immediate coverage before ML models are trained
- Feature engineering for HTTP traffic, turning raw log lines into 35-dimensional numeric vectors that capture request structure, behavioral patterns, and temporal signals

**Technical Skills:**
- Building async data pipelines with backpressure using `asyncio.Queue` and poison-pill shutdown propagation
- Training and exporting PyTorch and scikit-learn models to ONNX format for fast CPU inference
- Implementing sliding window aggregation with Redis sorted sets for per-IP behavioral features
- Writing a file tailer that delivers every log line once, through log rotations, restarts, and backlogs

**Tools and Techniques:**
- ONNX Runtime for cross-framework model serving (27% faster than PyTorch on a CPU in [one published test](https://opensource.microsoft.com/blog/2022/04/19/scaling-up-pytorch-inference-serving-billions-of-daily-nlp-inferences-with-onnx-runtime/) with a language model)
- MLflow experiment tracking for model versioning and metric logging
- Redis pub/sub for real-time WebSocket relay across multiple backend workers
- Docker Compose orchestration of a 4-service production stack

## Prerequisites

Before starting, you should understand:

**Required knowledge:**
- Python async/await (you'll work with `asyncio.Queue`, `asyncio.Task`, and async context managers throughout the pipeline)
- Basic machine learning concepts (what training/inference means, what loss functions do, the difference between supervised and unsupervised learning)
- HTTP fundamentals (request methods, status codes, query strings, headers, how nginx access logs are structured)
- Docker and Docker Compose (the entire system runs as containers)

**Tools you'll need:**
- Docker and Docker Compose v2
- Python 3.14+ (uv downloads it if it is missing)
- Node.js 26 and pnpm (for the tests and linters of the React frontend, the dashboard itself runs in Docker)
- just (command runner, like make but better)
- uv (Python package manager)

**Helpful but not required:**
- Experience with FastAPI or any async Python web framework
- Familiarity with PyTorch or scikit-learn
- Understanding of Redis data structures (sorted sets, pub/sub)

## Quick Start

Get the project running locally:

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/advanced/ai-threat-detection

# Install just if it is missing
# https://github.com/casey/just

# One-time setup: install deps and create .env with random secrets
just setup

# Start the dev stack (postgres, redis, backend with hot-reload, frontend)
just dev-up

# In another terminal, start the dev log generator to simulate traffic
just devlog-up

# Generate some mixed traffic (normal + attacks)
just devlog-simulate mixed 200
```

Expected output: Open `http://localhost:46969` in your browser. You should see the dashboard with stat cards showing detected threats, a severity distribution bar, a live alert feed receiving WebSocket events, and ranked lists of top attacker IPs and most targeted paths. The Threats page lists the attacks. Click one to see the request, the scores behind the verdict, and the country, city, and network it came from. The simulated clients have the addresses of public DNS servers, so you can check that `8.8.8.8` really belongs to Google.

The first start trains the models on generated traffic before the backend comes up, which takes a minute or two. From then on the Models page shows hybrid mode and how the ensemble and each of its three models did on requests that were kept out of the training. Generated traffic is easier to tell apart than real traffic, so do not expect numbers this good from your own logs. The models are in a Docker volume, so later starts skip the training. The databases for the locations are in another one. The backend downloads them from DB-IP when it starts for the first time, which needs no account.

To see what the rules catch on their own, start with an empty model volume and without training. Stop the stack first:

```bash
docker compose -f dev.compose.yml down
docker volume rm ai-threat-detection-dev_model_data_dev
SKIP_AUTO_TRAIN=true just dev-up
```

The backend now runs in rules-only mode until you click Retrain on the Models page and restart it, or start the stack without `SKIP_AUTO_TRAIN` again.

## Project Structure

```
ai-threat-detection/
├── backend/
│   ├── app/
│   │   ├── api/               # FastAPI route handlers (health, threats, stats, models, ws)
│   │   ├── core/
│   │   │   ├── alerts/        # AlertDispatcher: store + publish scored events
│   │   │   ├── detection/     # RuleEngine, InferenceEngine, ensemble scoring
│   │   │   ├── enrichment/    # GeoIP lookups, and the databases for them
│   │   │   ├── features/      # Feature extraction, Redis aggregation, encoding
│   │   │   └── ingestion/     # Log tailer, parsers, 4-stage pipeline
│   │   ├── models/            # SQLModel ORM (ThreatEvent, ModelMetadata)
│   │   ├── schemas/           # Pydantic request/response models
│   │   ├── services/          # Queries (threat_service, stats_service, model_service), training data selection (training_service)
│   │   ├── config.py          # Pydantic Settings (env vars, defaults, validation)
│   │   └── factory.py         # App factory with async lifespan
│   ├── ml/                    # Training data (synthetic, sessions, data_loader) and training pipeline (orchestrator, splitting, export, validation)
│   ├── cli/                   # Typer CLI (serve, train, replay, config, health commands)
│   ├── tests/                 # pytest suite (parsers, features, detection, integration)
│   └── alembic/               # Database migrations
├── frontend/
│   ├── src/
│   │   ├── api/               # React Query hooks, Zod schemas, Axios client
│   │   ├── components/        # AlertFeed, LoadError, SeverityBadge, MethodBadge, StatCard, ThreatDetail
│   │   ├── core/              # Router config, shell layout, query client
│   │   └── pages/             # Dashboard, Threats (table + filters), Models
│   └── vite.config.ts
├── dev-log/                   # Synthetic nginx traffic generator for testing
├── infra/                     # Dockerfiles, redis.conf, vigil.conf for nginx
├── compose.yml                # Production 4-service stack
├── certgames.compose.yml      # Attaches it to a site in another Compose stack
├── dev.compose.yml            # Development stack with hot-reload
└── justfile                   # Task runner commands
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn anomaly detection, ensemble methods, and feature engineering for HTTP traffic
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see how the 4-stage pipeline, Redis windowing, and ONNX inference fit together
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for a detailed walkthrough of the ingestion pipeline, rule engine, ML training, and frontend
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas like adding new model types, integrating with SIEM tools, or building an active learning workflow

## Common Issues

**Backend fails to start with "Connection refused"**
```
ConnectionRefusedError: [Errno 111] Connection refused
ERROR:    Application startup failed. Exiting.
```
Solution: Make sure PostgreSQL is running. If using Docker, check `just dev-ps` to verify the postgres container is healthy. The backend depends on `postgres:service_healthy`, so it will wait, but if postgres itself failed to start, check the logs with `just dev-logs postgres`.

**"onnxruntime not installed" at startup**
This is expected if you run the backend outside Docker (`just serve`) without the ML dependencies. The system falls back to rules-only mode automatically. To enable ML detection, run `cd backend && uv sync --extra ml` and then train the models with `just vigil-train`, which writes them to `MODEL_DIR`. That is `backend/data/models` unless you set it, and the backend loads them from there.

**WebSocket alerts not appearing on the dashboard**
Open `http://localhost:36969/ready`. If it says `"redis": "error"`, the backend cannot use Redis, and a `Redis cannot be used` message in its log (`just dev-logs backend`) names the reason. Requests are scored without Redis too, and their events are on the Threats page, but live alerts travel through it. `"log": "error"` means that there is no `access.log` the backend can read, which is normal before the first `just devlog-up`. A `No live alerts for the page at` message in the log means that the backend takes the dashboard for a page of another website. That happens behind a reverse proxy, and `ALLOWED_ORIGINS` in `.env` solves it. If `/ready` is fine, open `http://localhost:36969/health` and look at `pipeline_stats`: `parsed` has to grow while traffic comes in. A LOW request raises no alert, but it is in the backend log like every other scored request.

**"The database cannot be reached" on every page**
PostgreSQL is stopped, hangs, or refuses the backend. A `PostgreSQL cannot be used` message in the backend log names the reason, and `just dev-ps` shows whether the container runs. You don't have to restart anything else. The backend looks for PostgreSQL every two seconds, stores the threats from the meantime when it is back, and the pages load by themselves within half a minute. Until then, new attacks show up in the live alerts on the dashboard.

**The browser shows "This is not an address of the dashboard"**
The proxy in front of the dashboard answers only to `localhost`, `127.0.0.1`, `[::1]`, and the names in `ALLOWED_ORIGINS`, with the status 421 for all others. If you use a name of your own, enter the address in `.env`, for example `ALLOWED_ORIGINS=https://vigil.example.com`, and run `docker compose up -d`. In the dev stack, Vite says `Blocked request` instead. A program that calls the backend by such a name gets `The backend does not know this name`, and the same setting helps.

**A threat has no location**
The details leave the section out if nobody knows where an address is. That is normal for a private address, like the one of Docker's gateway, from which all requests to `http://localhost:58319` reach nginx. The simulator names its clients in a header, but nginx refuses paths such as `/../../etc/passwd` before it has read one. If the section is missing for public addresses too, or only names a network, look for `GeoIP` in the backend log (`just dev-logs backend`). `not downloaded` or `rejected` is followed by the reason. The backend tries again every hour and whenever it starts. Threats that were stored before a database was there stay without a location.

## Related Projects

If you found this interesting, check out:
- [SIEM Dashboard](../../../intermediate/siem-dashboard/) - Build a Security Information and Event Management dashboard with Flask, MongoDB, and Redis Streams for log aggregation and correlation
- [Honeypot Network](../../honeypot-network/) - Deploy deceptive services that generate the kind of attack traffic this project detects
- [API Security Scanner](../../../intermediate/api-security-scanner/) - Active vulnerability scanning that complements this project's passive detection approach
