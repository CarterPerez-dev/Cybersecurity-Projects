# System Architecture

This document breaks down how AngelusVigil is designed and why each architectural decision was made. Read this before diving into the implementation.

## High Level Architecture

```
+----------------------------------------------------------------------+
|                        Docker Compose Stack                          |
|                                                                      |
|  +-----------+    +--------------------------------------------+     |
|  |  nginx    |    |            vigil-backend                   |     |
|  | (external)|    |                                            |     |
|  |           |    |  +--------+  +---------+  +-----------+    |     |
|  | access.log|--->|  | Tailer |->| Pipeline|->| Dispatcher|    |     |
|  |           |    |  +--------+  | (4-stage)|  +-----+----+    |     |
|  +-----------+    |              +-----+----+        |         |     |
|                   |                    |             |         |     |
|                   |              +-----+----+  +-----+------+ |     |
|                   |              |  Redis   |  | PostgreSQL | |     |
|                   |              | (windows |  | (events)   | |     |
|                   |              |  + pub/  |  +------------+ |     |
|                   |              |    sub)  |                  |     |
|                   |              +-----+----+                  |     |
|                   |                    |                       |     |
|                   |              +-----+----+                  |     |
|                   |              | WebSocket|                  |     |
|                   |              |  Relay   |                  |     |
|                   |              +-----+----+                  |     |
|                   |                    |   +---------------+   |     |
|                   |                    |   | FastAPI REST  |   |     |
|                   |                    |   | (6 routers)   |   |     |
|                   +--------------------+---+-------+-------+   |     |
|                                        |           |           |     |
|  +-------------------------------------+-----------+--------+  |     |
|  |        vigil-frontend               |           |        |  |     |
|  |  +-----------+  +----------+        |           |        |  |     |
|  |  | Dashboard |  | Threats  |<-------+<----------+        |  |     |
|  |  | (live)    |  | (table)  | WebSocket   REST API        |  |     |
|  |  +-----------+  +----------+                             |  |     |
|  +----------------------------------------------------------+  |     |
|                                                                 |     |
|  +--------------+  +--------------+                             |     |
|  | GeoIP files  |  | MLflow       |                             |     |
|  | (DB-IP)      |  | (tracking)   |                             |     |
|  +--------------+  +--------------+                             |     |
+----------------------------------------------------------------------+
```

### Component Breakdown

**Log Tailer (tailer.py)**
- Purpose: Watch the nginx access log file for new lines and feed them into the pipeline
- Responsibilities: Follow log rotations, wait while the pipeline is busy, and save the read position, so that the next start continues where this one stopped
- Interface: Puts `str` lines into `Pipeline.raw_queue`

**4-Stage Pipeline (pipeline.py)**
- Purpose: Transform raw log lines into scored threat candidates through four sequential stages
- Responsibilities: Parse log entries, extract and encode features, score via rules + ML, dispatch results
- Interface: Accepts raw lines on `raw_queue`, emits `ScoredRequest` objects via the `on_result` callback

**Rule Engine (rules.py)**
- Purpose: Provide immediate pattern-based detection without ML models
- Responsibilities: Evaluate 10 regex rules, 2 threshold rules, double-encoding and scanner detection against each request. The regexes are in `patterns.py`, and `matcher.py` runs them on the decoded forms of the request
- Interface: `score_request(features, entry) -> RuleResult`

**Inference Engine (inference.py)**
- Purpose: Run the 3-model ONNX ensemble for ML-based scoring
- Responsibilities: Load ONNX sessions, scale the autoencoder's input with the `FeatureScaler` it was trained with, compute its reconstruction error, extract RF probabilities, return raw per-model scores
- Interface: `predict(batch) -> dict[str, list[float]]`

**GeoIP Service (geoip.py, dbip.py)**
- Purpose: Tell where a client is and whose network it uses
- Responsibilities: Look addresses up in a city and an ASN database on the local disk, download both from DB-IP and renew them every month, use the ones of MaxMind instead if somebody keeps them up to date, open a database again when its file changes
- Interface: `lookup(ip) -> GeoResult | None`

**Alert Dispatcher (dispatcher.py)**
- Purpose: Route scored requests to storage, real-time alerts, and logging
- Responsibilities: Log all events as structured JSON, publish JSON alerts for MEDIUM+ events to Redis pub/sub, persist these events to PostgreSQL or keep them until it is back, hold back repeated alerts for the same scan or flood and only count them, keep a sample of LOW requests as training data
- Interface: `dispatch(scored) -> None` (async callback)

**Redis (sliding windows + pub/sub + training samples)**
- Purpose: Windowed feature store, real-time message broker, and home of the ordinary requests a retrain learns from
- Responsibilities: Store per-IP sorted sets for behavioral aggregation, relay alert messages from backend to WebSocket clients, hold the newest 20,000 sampled feature vectors, count the threats that are not stored
- Interface: Sorted sets for `WindowAggregator`, pub/sub for `AlertDispatcher` -> WebSocket relay, a list for `NormalSampler`, hashes for `stats_service`

**PostgreSQL (event storage)**
- Purpose: Persistent storage for threat events and model metadata
- Responsibilities: Store all MEDIUM+ severity events with full context (features, scores, geo, matched rules), store ML model training metadata and artifact paths
- Interface: SQLModel ORM via async SQLAlchemy

**React Frontend**
- Purpose: Visual interface for monitoring and investigation
- Responsibilities: Live dashboard with stats and alert feed, filterable threats table, model status and retraining controls
- Interface: REST API via Axios/React Query, WebSocket for live alerts

## Data Flow

### Primary Flow: Log Line to Alert

Step by step walkthrough of what happens when nginx writes a log line:

```
1. nginx writes to access.log
       │
       ▼
2. LogTailer looks for new lines every 2 seconds
   and reads them from where it stopped
       │
       ▼
3. Raw line put into Pipeline.raw_queue (capacity: 1000)
   If the queue is full, the tailer waits
       │
       ▼
4. Stage 1 (_parse_worker): parse_combined(line)
   Splits on quotes, extracts IP/method/path/status/UA
   Result: ParsedLogEntry
       │
       ▼
5. Stage 2 (_feature_worker):
   5a. GeoIP lookup → country, city, lat, lon, network, publisher
   5b. extract_request_features() → 23 per-request features
   5c. WindowAggregator.record_and_aggregate() → 12 windowed features
       (single Redis pipeline round-trip: 7 ZADD + 7 ZREMRANGEBYSCORE
        + 7 EXPIRE + 5 ZCOUNT + 5 ZREVRANGEBYSCORE with LIMIT 500)
   5d. encode_for_inference() → 35-dim float32 vector
   Result: EnrichedRequest
       │
       ▼
6. Stage 3 (_detection_worker):
   6a. Take the requests waiting in the queue, up to BATCH_SIZE
   6b. If ML models loaded:
       InferenceEngine.predict(batch) → raw {ae, rf, if} scores
       normalize_predictions() → scores in [0, 1] per request
   6c. RuleEngine.score_request() → RuleResult (score + matched rules)
   6d. fuse + blend with rule score, never below the rule score
   Result: ScoredRequest (final_score, detection_mode, ml_scores,
           model_version, and the ID and time for its event)
       |
       v
7. Stage 4 (_dispatch_worker):
   AlertDispatcher.dispatch(scored)
   7a. Log structured event to stdout
   7b. If LOW: offer the feature vector to NormalSampler, done
   7c. If only behavioral rules matched, and they already raised an
       alert for this client in the current 10 minutes: count it for
       the statistics, done
   7d. Publish WebSocketAlert JSON to Redis "alerts" channel
   7e. Put the event on the list of those that wait for PostgreSQL
       A task of its own stores them, while the next request is
       dispatched: create_threat_event() → INSERT into threat_events
       If PostgreSQL is away, they wait until it is back
       If it refuses an event, count it for the statistics
       │
       ▼
8. Redis pub/sub → WebSocket relay → React dashboard AlertFeed
```

### Secondary Flow: Model Retraining

```
1. POST /models/retrain (API key required)
   503 while PostgreSQL or Redis cannot be reached
   409 while another retrain is running
       │
       ▼
2. load_live_vectors()
   Attacks: newest 10,000 stored events, those with a matched
            payload rule or a "true_positive" label
   Normal:  sampled LOW requests from Redis, events labeled
            "false_positive"
       │
       ▼
3. complete_with_synthetic()
   Adds 1,000 generated attacks, and generated normal requests
   until there are two for every attack (2,000 at least)
       │
       ▼
4. TrainingOrchestrator.run(X, y) in a worker thread
   4a. prepare_training_data() → 70% training, 15% validation, and
       15% test data, and SMOTE for the training part
   4b. train_autoencoder() on normal-only data (100 epochs). The
       validation part decides when it stops and sets its threshold
   4c. train_random_forest() on labeled data (200 estimators)
   4d. train_isolation_forest() on normal-only data
       │
       ▼
5. Export to a staging directory, and from there to MLflow:
   ae.onnx, rf.onnx, if.onnx, scaler.json, threshold.json
       │
       ▼
6. validate_ensemble() on test set
   Quality gates: PR-AUC >= 0.85, F1 >= 0.80
       │
       ▼
7. Passed: move the files to MODEL_DIR, save their metadata
   Failed: leave the models in use and their metadata alone
       │
       ▼
8. GET /models/status reports how the retrain ended in last_retrain
   Backend restart loads new ONNX models
   Switches detection_mode from "rules" to "hybrid"
```

**Why the files move last:** Every step before that can break off, because of a full disk, a database that MLflow cannot write to, or a bug. The old models are still in place then, and the retrain is reported as failed, with the error. "Failed the gates" is another result. It means that the validation worked and the new models are worse than allowed. MLflow gets the files before the validation starts, so they can be examined in both cases.

**Why the labels come from rules and not from the final score:** The database only holds requests that alerted, so its lowest score is 0.50. Labeling by score would call every row an attack, and the models would learn that anything from this site is one. An alert that only the models or a behavioral rule raised is left out as well, because training on it would teach the models their own guess.

**Why ordinary requests are sampled over time:** `NormalSampler` keeps at most one LOW request every 30 seconds of log time, which gives a quiet night and a busy noon the same weight. 20,000 of them cover about a week. Requests scoring 0.3 or more are not kept, because they are not clearly ordinary.

## Design Patterns

### Poison-Pill Shutdown

**What it is:**
A shutdown signal propagated through the queue chain. When `Pipeline.stop()` is called, it puts `None` into `raw_queue`. Each worker checks for `None`, forwards it to the next queue, and exits.

**Where we use it:**
All four pipeline stages in `pipeline.py`. The poison pill cascades:
`raw_queue → parsed_queue → feature_queue → alert_queue`

**Why we chose it:**
Clean, deterministic shutdown. Every worker finishes its current item before exiting. No race conditions, no orphaned tasks. The alternative (cancelling `asyncio.Task` objects) leaves work in an inconsistent state if a worker is mid-processing.

**Trade-offs:**
- Pros: Guaranteed drain of in-flight items, simple to implement, no data loss
- Cons: Shutdown isn't instant (must wait for each stage to process its current item)

### Sidecar Deployment

**What it is:**
AngelusVigil runs alongside the target nginx server without modifying it. The backend reads nginx's access log (read-only mount) and the frontend proxies API calls.

**Why we chose it:**
Zero code changes to the monitored application. You set `NGINX_LOG_DIR` to the directory with the nginx logs and start the stack. The monitored application doesn't know it's being watched.

**Trade-offs:**
- Pros: Non-invasive, works with any nginx deployment, can be added and removed without affecting the target
- Cons: Limited to information in the access log (no request bodies, no response bodies, no headers beyond User-Agent and Referer)

### Factory Pattern with Lifespan

**What it is:**
The `create_app()` function constructs the FastAPI application, and the `lifespan` async context manager handles startup/shutdown of all subsystems.

**Where we use it:**
`factory.py` is the single entry point for the application. The lifespan creates the database engine, applies pending migrations, connects Redis, initializes GeoIP, builds the pipeline, starts the tailer, and tears everything down in reverse order on shutdown.

**Why we chose it:**
Centralized resource management. Every connection, file handle, and background task is created in one place and cleaned up in one place. This prevents resource leaks and makes the startup/shutdown sequence explicit and testable.

## Layer Separation

```
+----------------------------------------------+
|  API Layer (api/)                            |
|  - Route handlers, request validation        |
|  - Depends on: Services, Schemas             |
|  - Never touches: Queries, inference         |
+----------------------------------------------+
                    |
                    v
+----------------------------------------------+
|  Service Layer (services/)                   |
|  - Business logic, query building            |
|  - Depends on: Models, SQLAlchemy sessions   |
|  - Never touches: HTTP request objects       |
+----------------------------------------------+
                    |
                    v
+----------------------------------------------+
|  Core Layer (core/)                          |
|  - Detection, ingestion, features, alerts    |
|  - Depends on: Redis, GeoIP, ONNX           |
|  - Never touches: FastAPI, queries           |
+----------------------------------------------+
                    |
                    v
+----------------------------------------------+
|  Model Layer (models/)                       |
|  - SQLModel ORM definitions                  |
|  - Depends on: Nothing (leaf node)           |
|  - Never touches: Business logic             |
+----------------------------------------------+
```

### What Lives Where

**API Layer (api/):**
- Files: `health.py`, `threats.py`, `stats.py`, `models_api.py`, `ingest.py`, `websocket.py`, `deps.py`, `errors.py`
- Imports from: `services/`, `schemas/`, `config`, the Redis client and the database sessions in `core/`, and `ml/` to start a retrain
- Forbidden: Database queries, ML inference. A handler gets a database session or the Redis client and passes it on to a service, which knows what to ask
- Exceptions: `health.py` checks whether PostgreSQL and Redis answer at all, and `websocket.py` relays a Redis channel to the browser. Neither has data that a service could prepare

**Service Layer (services/):**
- Files: `threat_service.py`, `stats_service.py`, `model_service.py`, `training_service.py`
- Imports from: `models/`, `schemas/`, `core/`, SQLAlchemy types, Redis client (training samples, threats that are only counted)
- Forbidden: HTTP request/response handling, WebSocket management

**Core Layer (core/):**
- Files: Everything under `core/ingestion/`, `core/detection/`, `core/features/`, `core/alerts/`, `core/enrichment/`, and the connections to PostgreSQL and Redis, the logging, and the migrations next to them
- Imports from: Redis client, ONNX runtime, GeoIP library
- Forbidden: HTTP framework imports, database queries. The dispatcher uses the service layer. Two files work on the database itself: `database.py` hands out the sessions, and `migrations.py` creates the tables

**Model Layer (models/):**
- Files: `threat_event.py`, `model_metadata.py`, `base.py`
- Imports from: `sqlmodel`, `sqlalchemy`, standard library
- Forbidden: Business logic, dependencies on the other layers

## Data Models

### ThreatEvent

```python
class ThreatEvent(TimestampedModel, table=True):
    __tablename__ = "threat_events"

    requested_at: datetime      # Indexed, the time in the log line
    source_ip: str              # Indexed
    request_method: str
    request_path: str
    query_string: str           # Credentials masked
    status_code: int
    response_size: int
    referer: str                # Credentials masked
    user_agent: str
    threat_score: float         # Indexed, 0.0-1.0
    severity: str               # HIGH or MEDIUM, indexed
    component_scores: dict      # JSON: per-rule and per-model scores
    geo_country: str | None     # ISO code, a feature for the models
    geo_country_name: str | None
    geo_city: str | None
    geo_lat: float | None
    geo_lon: float | None
    geo_asn: int | None         # Number of the network
    geo_org: str | None         # Its owner
    geo_source: str | None      # "DB-IP" or "MaxMind", whom to credit
    feature_vector: list[float] # JSON: full 35-dim vector for retraining
    matched_rules: list[str]    # JSON array of matched rule names
    model_version: str | None   # Which models scored it, None for rules alone
    reviewed: bool = False      # Analyst review flag
    review_label: str | None    # "true_positive" or "false_positive"
```

**Key design decisions:**
- An event has two times. `requested_at` comes from the log line, `created_at` is when the backend detected the threat, also if PostgreSQL was away and the event could only be stored later. They are seconds apart in live traffic, but a backlog after a downtime or a replayed log can be hours or months old. The threats table, the filters, and the statistics use `requested_at`, so old attacks don't look like an ongoing one. nginx logs whole seconds, and `created_at` keeps the events of one second in order
- `model_version` names the three models, for example `ae:3f1c0a9be2d4 rf:77ab01c2de35 if:09fd1e2a4b6c`. Each part is the `version` of a row in `model_metadata`, so you can still look up what an alert was scored with after a retrain has replaced the models
- `feature_vector` is stored as JSON to enable model retraining from historical events without re-extracting features
- `component_scores` stores both rule and ML per-model scores for explainability
- An analyst has to see what was sent to judge an alert, so every text the rules inspect is stored: path, query string, referer, and user agent. The query string and the referer are stored as far as the rules inspect them, so padding can't push a payload out of the record
- Query strings also carry the credentials of legitimate users. `redact_query` in `core/redaction.py` replaces the values of parameters such as `token`, `password`, and `code` with `***`, in the database, in live alerts, and in the log. A payload sent in one of these parameters is masked too. The name of the matched rule is still there, and the full request is in the nginx log
- `geo_source` is stored with every location. Both publishers let you use their databases for free and ask for a link on each page that shows the content. An event keeps the location it got when it was detected, so after a change from one publisher to the other, the page still credits the right one
- `reviewed` and `review_label` are the place for an analyst's verdict. A retrain already uses it, but no endpoint sets it yet (Challenge 4)
- The client picks the method and influences the response size, so `create_threat_event` cuts both to what their columns hold (10 characters, 2,147,483,647 bytes). PostgreSQL refuses a longer value, and an attacker must not be able to keep an attack out of the database by choosing a long method name
- Partial index on `reviewed=FALSE` for efficient querying of unreviewed events

### ModelMetadata

```python
class ModelMetadata(TimestampedModel, table=True):
    __tablename__ = "model_metadata"

    model_type: str             # "ensemble", "autoencoder", "random_forest", "isolation_forest"
    version: str                # Content-addressable hash
    training_samples: int
    metrics: dict               # JSON: measured for this model alone
    artifact_path: str          # Path to ONNX file, for the ensemble their folder
    is_active: bool             # One active per model_type
    mlflow_run_id: str | None
    threshold: float | None     # AE anomaly threshold
    notes: str | None
```

**Key design decisions:**
- `is_active` flag with a unique partial index on `(model_type, is_active=TRUE)` ensures only one version per model type is active at a time
- `version` uses content-addressable hashing so identical model outputs produce the same version string
- The ensemble has a row of its own. Its metrics decide whether a retrain passes the quality gates, and next to them you see what each model would achieve alone, which is the reason to combine them

### Schema Changes

The tables are defined twice: as models, which the code uses, and as Alembic revisions in `backend/alembic/versions`, which build the database. `upgrade_database` in `core/migrations.py` applies the revisions a database doesn't have yet, and the backend calls it at every start. Deploying a new version therefore updates the database, and an empty one gets its tables the same way.

`SQLModel.metadata.create_all` would be shorter, but it only creates what is missing. It never adds a column to a table that exists, so the first schema change would break every running installation.

`tests/test_migrations.py` compares the result of the revisions with the models. If you change a model and forget the revision, it fails. That covers tables, columns, types, defaults, keys, CHECK constraints, and indexes with their conditions. It does not notice a new exclusion constraint, another name of a primary key, or a comment.

Alembic's autogenerate, which writes the revisions, sees less than that. It skips a changed primary key, another condition of an index, and a CHECK constraint without a name. The test asks for those as well, so you can't forget them, but you write them into the revision by hand.

## Security Architecture

### Threat Model

What we're protecting against:
1. **Web application attacks** - SQL injection, XSS, command injection, path traversal, SSRF, and other OWASP Top 10 attack categories targeting the monitored nginx server
2. **Reconnaissance and scanning** - Automated tools (nikto, sqlmap, nmap) probing for vulnerabilities
3. **Behavioral anomalies** - Credential stuffing, application-layer DDoS, and other attacks that look normal on a per-request basis but are anomalous in aggregate

What we're NOT protecting against (out of scope):
- Network-layer attacks (SYN floods, IP spoofing) since we only see HTTP-layer data from access logs
- Encrypted request bodies, since nginx access logs don't contain POST data or non-standard headers
- Insider threats with direct database access to AngelusVigil itself

### Defense Layers

```
Layer 1: Rule Engine (immediate, deterministic)
    Pattern matching against known attack signatures
    Behavioral thresholds from windowed features
    ↓
Layer 2: ML Ensemble (learned, probabilistic)
    Autoencoder anomaly detection (unsupervised)
    Random forest classification (supervised)
    Isolation forest outlier detection (unsupervised)
    ↓
Layer 3: Score Blending + Severity Classification
    30% rule weight + 70% ML weight, never below the rule score
    HIGH/MEDIUM/LOW severity tiers
    ↓
Layer 4: Alert Dispatch + Human Review
    Persistent storage for forensic analysis
    Real-time WebSocket alerts for immediate triage
    Structured log of every request, including the ones below MEDIUM
```

### API Security

- `/threats`, `/stats`, `/models`, and `/ingest` require the `X-API-Key` header. The routers declare it once with `dependencies = [Depends(require_api_key)]`, so an endpoint added to them is protected as well
- Health and readiness probes are unauthenticated (required for Docker healthchecks)
- The WebSocket streams addresses, paths, and queries, so it isn't open either. The usual protection of a browser doesn't apply to it: any website can open a socket to `localhost:46969` in the browser of someone who runs the dashboard, and no CORS preflight asks for permission. What the browser does send is the address of the page, in the `Origin` header, which a script can't change. `require_dashboard_or_api_key` compares it with the `Host` header, the address the socket was opened to, which both proxies pass on with its port. They are the same for the dashboard and differ for a page from anywhere else. A program sends no `Origin` and needs the API key
- A page can make the two equal. Whoever owns `evil.example` can point that name to 127.0.0.1 while you look at their page, which is called DNS rebinding. For the browser, the page and the dashboard are the same site from then on. No preflight is needed, and the page may set any header. What it can't hide is its name, so only names that are known get an answer: `localhost`, `127.0.0.1`, `[::1]`, and the ones in `ALLOWED_ORIGINS`. nginx looks at the name before it serves a file or adds the key, and the Vite dev server does so before it passes a request on
- The backend looks at the name once more. Vite lets a WebSocket through whatever the name is, and in the development stack the backend also has a port of its own. The key alone keeps nobody out there, because the one of the quick start is in the README. `require_own_name` refuses a name it doesn't know with a 421, before `require_api_key` looks at the key. An IP address is always fine, because nobody can point an address to another machine. The two probes answer to every name, since a monitor may know the container by another one. They return counters and states, but no address, path, or query. The pages that describe the API (`/docs`, `/redoc`, `/openapi.json`) answer to every name as well, and are the same in every installation
- Behind a reverse proxy, the dashboard has a name of its own, and you have to enter its address in `ALLOWED_ORIGINS`. nginx, Vite, and the backend all read that variable
- The browser never gets the key. The proxy in front of the API adds it: nginx (`infra/nginx/vigil.conf`) in production, the Vite dev server (`frontend/vite.config.ts`) in development
- The proxy adds the key only to requests that carry `X-Requested-With: vigil-dashboard`, which the dashboard sets on all of its requests. Otherwise any website could post a form to `/api/models/retrain` through the browser of someone who runs the dashboard, and the proxy would sign it. A form can't set that header, and a script on another site can't either without permission from a CORS preflight, which neither proxy grants
- The production backend container mounts the nginx log directory as read-only, preventing any write-back to the monitored system
- Every published port is bound to 127.0.0.1. Docker opens a port without an address on all interfaces, past the firewall of the host, and the development stack has a database with a well-known password and a Redis without one. To reach the dashboard from another machine, use an SSH tunnel or put a reverse proxy with authentication in front of it

## Storage Strategy

### PostgreSQL (Persistent Storage)

**What we store:**
- Threat events (MEDIUM+ severity) with full context for forensic analysis
- Model metadata and training metrics for version tracking

**Why PostgreSQL:**
ACID guarantees for threat event storage. You don't want to lose a detected attack because of a race condition. The JSON column support handles the variable-schema fields (component_scores, matched_rules, feature_vector) without requiring a document database. Async driver (asyncpg) integrates cleanly with the FastAPI async lifecycle.

**Storage estimate:**
A threat event takes 0.9 to 1.0 KB, including the 35-float feature vector, the JSON fields, the location, and its share of the indexes. That was measured on PostgreSQL 18 with the attacks of `dev-log/simulate.py`. At a 1-5% detection rate on moderate traffic (10K requests/hour), 100-500 events arrive per hour, which is about 0.4 GB of storage per month at the upper end.

### Redis (Ephemeral State + Messaging)

**What we store:**
- Per-IP sliding window sorted sets (7 sets per tracked IP, 15-minute TTL)
- Real-time alert pub/sub messages (ephemeral, no persistence needed)
- One key per client, rule, and severity that marks a behavioral alert as raised (10-minute TTL)
- How many threats were detected but not stored, as one hash per day with a number for each minute (30-day TTL)
- Up to 20,000 feature vectors of ordinary requests for the next retrain, about 5 MB

The last two are worth keeping, so both stacks run Redis with an append-only file.

**Why Redis:**
Sorted sets with score-based range queries are perfect for sliding window aggregation. `ZCOUNT key <5min_ago> +inf` runs in O(log N) time. The pipeline feature batches all 7 ZADD + 7 ZREMRANGEBYSCORE + 7 EXPIRE + 5 ZCOUNT + 5 ZREVRANGEBYSCORE operations into a single round-trip.

Pub/sub provides the fan-out mechanism for WebSocket relay. When the backend publishes an alert, every connected WebSocket client receives it regardless of which backend worker processed the original request. This decouples producers (pipeline) from consumers (WebSocket connections).

**Memory estimate:**
Each tracked IP uses 7 sorted sets with a 15-minute TTL. With 50 members per set they take about 15 KB, so 10K unique IPs within 15 minutes need roughly 150 MB of Redis memory.

## Configuration

### Environment Variables

```bash
# Server
HOST=0.0.0.0               # Bind address
PORT=8000                   # Backend port
LOG_LEVEL=INFO              # DEBUG, INFO, WARNING, ERROR. INFO logs every scored request
API_KEY=                    # Required by all endpoints but the probes. Empty turns the check off
ALLOWED_ORIGINS=            # Address of the dashboard behind a reverse proxy, for nginx and Vite as well

# Database
DATABASE_URL=postgresql+asyncpg://vigil:changeme@localhost:5432/angelusvigil

# Redis
REDIS_URL=redis://localhost:6379

# Paths
NGINX_LOG_PATH=/var/log/nginx/access.log
GEOIP_DOWNLOAD_DIR=data/geoip   # Databases the backend downloads from DB-IP
GEOIP_DB_PATH=/usr/share/GeoIP/GeoLite2-City.mmdb   # MaxMind's, if geoipupdate puts them there
MODEL_DIR=data/models

# Pipeline Tuning
RAW_QUEUE_SIZE=1000         # Backpressure capacity for raw log lines
PARSED_QUEUE_SIZE=500       # Capacity after parsing
FEATURE_QUEUE_SIZE=200      # Capacity after feature extraction
ALERT_QUEUE_SIZE=100        # Capacity for scored requests awaiting dispatch
BATCH_SIZE=32               # Most requests scored in one model call

# ML Ensemble
ENSEMBLE_WEIGHT_AE=0.40     # Must sum to 1.0
ENSEMBLE_WEIGHT_RF=0.40
ENSEMBLE_WEIGHT_IF=0.20
AE_THRESHOLD_PERCENTILE=99.5   # Autoencoder anomaly threshold, applies to the next training
TRAINING_THREADS=4          # More of them only wait for each other
MLFLOW_TRACKING_URI=sqlite:///mlruns/mlflow.db
```

### Configuration Strategy

Configuration is managed via Pydantic Settings (`config.py`) which loads from environment variables and `.env` files. A `model_validator` enforces that ensemble weights sum to 1.0 at startup, failing fast rather than silently producing wrong scores at runtime.

Inside a container, only the variables listed in the compose file exist. Both files pass on everything under Pipeline Tuning and ML Ensemble from the project's `.env`, with the defaults of `config.py`. `tests/test_deployment.py` checks that, and also that some code reads every setting and that `.env.example` lists no variable without an effect.

**Development:** The dev stack starts without a `.env`, because every variable has a default in `dev.compose.yml`. It mounts source code volumes for hot-reload and uses shorter healthcheck timeouts. The directories of the backend are mounted one by one. If `backend/` were mounted as a whole, Docker would create the mount points of the volumes for models, MLflow, and GeoIP databases inside it on the host, owned by root, and a backend on the host couldn't write there.

**Production:** All secrets (API_KEY, POSTGRES_PASSWORD, REDIS_PASSWORD) and NGINX_LOG_DIR are required via `${VAR:?error}` syntax in `compose.yml`, forcing explicit configuration rather than falling through to insecure defaults. `just env` creates a `.env` with random values for the secrets. The account for MaxMind is not required, because everything works without it.

## Performance Considerations

### Bottlenecks

Where this system gets slow under load:

1. **Redis round-trips** - Each request needs 7 ZADD + 7 trim + 7 expire + 5 count + 5 range operations. Pipelining reduces this from 31 round-trips to 1, but the feature worker handles one request after another and waits for that round-trip each time. It sets the ceiling of the pipeline.

2. **ML inference** - One model call takes 1.4 ms for a single request and 2.7 ms for 32 of them. Scoring one request per call would cap the pipeline at about 520 req/s.

3. **GeoIP lookups** - The databases are memory-mapped, and an address takes about 13 µs in both of them together. The first time, that can mean waiting for the disk, so the lookup runs in a thread with `asyncio.to_thread()`, which makes it 50 µs. The feature worker waits for that as well, and the ceiling is about a sixth lower than without databases.

### Optimizations

- **Batching** in the detection worker: `_next_batch` takes the requests that are already waiting, up to `BATCH_SIZE`, and scores them in one call. It never waits for a batch to fill, so a lone request is scored at once and batches grow by themselves when traffic does. The call runs in a worker thread, which lets the earlier stages queue up the next batch meanwhile. This raises throughput from about 520 to about 1,600 req/s
- **Single Redis pipeline** per request: All 31 windowed aggregation operations execute in a single pipeline round-trip
- **Bounded reads**: Each of the 5 range operations returns the latest 500 members at most. A client that keeps up 100 req/s has 30,000 requests in its 5-minute window, and reading all of them would take 47 ms per request and hold up every other client. With the limit it takes 0.7 ms
- **ONNX single-threaded execution**: `inter_op_num_threads=1` and `intra_op_num_threads=1` avoids thread contention in the async Python process. ONNX thread pools fight with asyncio's event loop for CPU time

The numbers come from a Core i7-14700KF with Redis 8 on the same machine. Measure your own before relying on them.

### Scalability

**Vertical scaling:**
Single-process throughput ceiling is around 1,600 req/s on that machine. Adding more CPU cores doesn't help much, because everything except inference and GeoIP lookups runs in one asyncio event loop. Memory usage scales linearly with tracked IPs in Redis.

**Horizontal scaling:**
To handle higher throughput, run multiple backend instances each tailing a partition of the log stream (or use a shared log bus like Kafka). Redis pub/sub already fans out alerts to all WebSocket clients regardless of which backend processed the event. PostgreSQL handles concurrent writes from multiple backends without issue.

## Design Decisions

### Why ONNX Instead of Native PyTorch/sklearn

**What we chose:**
Export all three models to ONNX and use ONNX Runtime for inference.

**Alternatives considered:**
- Native PyTorch inference: Works, but requires the full PyTorch dependency in the backend container and tends to be slower on a CPU. In [one published test](https://opensource.microsoft.com/blog/2022/04/19/scaling-up-pytorch-inference-serving-billions-of-daily-nlp-inferences-with-onnx-runtime/) with a language model, ONNX Runtime was 27% faster
- TorchScript: Better than raw PyTorch but still requires the PyTorch runtime. ONNX is framework-agnostic
- TensorFlow Lite: Good inference performance but adds a second ML framework dependency alongside sklearn

**Trade-offs:**
ONNX Runtime is faster, lighter, and framework-agnostic. The export step adds complexity during training, and debugging ONNX models is harder than debugging native PyTorch. But since inference is the hot path and training is rare, optimizing inference latency wins.

### Why Rules + ML Instead of ML-Only

**What we chose:**
A hybrid system that blends rule-based and ML-based scores.

**Alternatives considered:**
- ML-only: Simpler architecture, but useless on day one with no training data
- Rules-only: Proven approach (ModSecurity CRS), but every anomaly needs a rule somebody thought of

**Trade-offs:**
The hybrid approach provides immediate coverage (rules) that can be extended with models trained on your own traffic (ML). The rule score is a floor for the final score, so a match alerts whatever the models say, and the 30/70 blend lets the models raise it. The price of the floor is that the models can't correct a rule that is wrong, which is why the rules have to be precise. The other cost is architectural complexity: two scoring paths that must be normalized and blended.

### Why Redis Sorted Sets for Windowed Features

**What we chose:**
Redis sorted sets with Unix timestamps as scores, trimmed by `ZREMRANGEBYSCORE`.

**Alternatives considered:**
- In-memory sliding windows (Python `deque` with timestamp): Simpler but doesn't survive process restarts and doesn't share state across multiple backend instances
- PostgreSQL window functions: Correct but too slow. Each request would need a database query with a window function over recent events. At 500 req/s, the database becomes the bottleneck
- Redis Streams: Better for ordered event processing but worse for random-access aggregation. Sorted sets support `ZCOUNT` for range counting in O(log N)

**Trade-offs:**
Redis sorted sets give us sub-millisecond windowed queries that survive backend restarts and support horizontal scaling. The cost is operational complexity (another service to run) and the 7-sorted-set-per-IP data model that requires careful key management.

### Why the Backend Downloads Its Own GeoIP Databases

**What we chose:**
The backend fetches the Lite databases of DB-IP in the background, checks them, and replaces the old files.

**Alternatives considered:**
- MaxMind's GeoLite2 for everybody: Updated more often, but a download needs an account and a license key, and nobody should have to register to try the project
- A container of its own for the download: The backend would not need the internet, but it is one more thing to run, and a shell script in a compose file is hard to test. The backend already has an HTTP client, the library that recognizes a broken database, and a log for what went wrong
- Databases inside the image: Works offline, but they would be as old as the image
- A geolocation API: Always current, but it would tell somebody else the address of every visitor, and every request would wait for an answer from the internet

**Trade-offs:**
Every installation downloads 65 MB a month, and a location is less precise than in a database you pay for. People who have a MaxMind account can use GeoLite2 instead. For that, the stack runs MaxMind's own updater, because MaxMind recommends it over downloads by other programs. The two publishers never mix: the one with the newest city database is in use, and each event says which one that was.

## Deployment Architecture

```
+---------------------------------------------+
|       Docker Compose (compose.yml)          |
|                                             |
|  +----------+  +----------+  +-----------+  |
|  | postgres |  |  redis   |  | MaxMind's |  |
|  | :5432    |  |  :6379   |  |  updater  |  |
|  +----+-----+  +----+-----+  | (optional)|  |
|       |             |        +-----------+  |
|       +------+------+                       |
|              |                              |
|       +------+------+                       |
|       |   backend   | :8000 (internal)      |
|       |  (FastAPI)  |                       |
|       +------+------+                       |
|              |                              |
|       +------+------+                       |
|       |  frontend   | :80 (host-mapped)     |
|       |  (nginx +   |                       |
|       |   React)    |                       |
|       +-------------+                       |
+---------------------------------------------+
```

**Services:**
- **postgres** (18-alpine): Persistent volume, healthcheck via `pg_isready`, 30s start period
- **redis** (8-alpine): Custom `redis.conf` for tuning, AOF persistence, protected mode with a password (`REDIS_PASSWORD`). Without a password, protected mode refuses every client outside the container. The healthcheck runs `redis-cli -h redis ping`, which takes the same way as the backend, and looks for `PONG`
- **backend**: Multi-stage Docker build with uv, reads nginx logs via read-only mount, 600s start period (the initial model training takes a minute or two, and longer on a busy machine). The healthcheck asks `/ready`, which fails without Redis or PostgreSQL. The answer also says whether the nginx log can be read. That alone does not make the backend unhealthy, because it still answers the dashboard and scores what is sent to `/ingest/batch`. Docker keeps the answer, so `docker inspect --format '{{json .State.Health}}' vigil-backend` shows which part is missing
- **frontend**: Vite production build served by nginx, proxies `/api` and `/ws` to backend and adds the API key to the dashboard's requests. Answers only to names it knows
- **geoip-updater**: MaxMind's program `geoipupdate`, which refreshes the GeoLite2 databases every 168 hours. The backend looks at the files once a minute and opens them when they are new, also the first ones, which may arrive after the backend has started. The profile `maxmind` makes the service optional. Compose leaves a service alone while its profile is not active, and that includes `docker compose down`. An updater that is still running after somebody has switched the profile off therefore has to be removed by its name

**Networks:**
- `vigil_network`: Internal bridge connecting all services

**Volumes:**
- `postgres_data`, `redis_data`: Persistent state
- `dbip_data`: The databases the backend downloads from DB-IP, so that a new container does not have to do it again
- `geoip_data`: MaxMind's databases, shared between updater and backend. The updater writes as root and the backend as uid 1000. A new volume gets the owner of the directory it covers in the image, and one volume can't have both
- `model_data`: ONNX model artifacts and the position in the nginx log. It starts empty, and an empty one makes the entrypoint train the first models. That is why `.dockerignore` keeps models out of the image: Docker fills a new volume with whatever the image has at the mount point
- `mlflow_data`: MLflow's database and the files of every training run, which are both in `mlruns`

**The nginx logs** come from the host. `NGINX_LOG_DIR` is the directory that holds `access.log`, mounted read-only. It has to be the directory and not the file: a mounted file stays the same file after nginx has moved on to a new one. The backend runs as uid 1000, but Debian and Ubuntu let only root, `www-data`, and the group `adm` read nginx logs. `NGINX_LOG_GID=4` gives the container that group.

**A site in another Compose stack** often logs to a named volume and reaches the dashboard over its own network. Both can be added without touching `compose.yml`. `certgames.compose.yml` does it for CertGames, a site that runs this way: it declares the volume and the network of the other stack as external, and `NGINX_LOG_DIR` then holds the name of the volume. `ALLOWED_ORIGINS` has to have the address of the dashboard, because its nginx turns every other name away.

## Error Handling Strategy

### Error Types

A part that fails costs what it contributes to the score. The request itself goes on, because an attack during an outage is still an attack. `GET /health` returns a counter for each kind of failure in `pipeline_stats`, and the log names each kind once a minute with the number so far.

1. **Parse errors** - Log lines that don't match nginx's combined format. Counted in `parse_errors` and skipped. If this number grows as fast as the traffic, nginx uses a `log_format` of its own, and nothing is being analyzed.

2. **Missing context** - A failed GeoIP lookup leaves the request without a location (`geoip_errors`). A failed Redis command leaves it without the history of its client (`window_errors`): the windowed features then describe the request as if it were the client's first. A server that accepts commands and never answers costs a 2-second timeout per command, and an attack needs up to three of them: for the history of its client, for the search for repeated alerts, and for the live alert. The pipeline and the dispatcher therefore share a circuit breaker, `RedisBreaker` in `core/redis_manager.py`. After a command has failed, neither of them sends another one for 5 seconds. The outage costs a timeout every few seconds, and not several for every attack.

3. **ML inference errors** - ONNX session failures, shape mismatches. The requests of that batch are scored by the rules alone, and the failure is counted in `inference_errors`.

4. **Dispatch errors** - Redis pub/sub publish failures, and events that find no place in memory during an outage of PostgreSQL. Counted in `dispatch_errors`. If publishing fails, or isn't tried because of the breaker, the live feed misses that alert but the event is in the database.

5. **Store errors** - Events that PostgreSQL refuses, for example because a number is too large for its column. Counted in `store_errors`. Such an event is missing from the database, but its live alert has gone out and the statistics count the threat.

6. **PostgreSQL is away** - It is stopped, hangs, or takes no connection. That is no error of the event, so it waits in memory and is stored later. The pages can't wait, because somebody is looking at them. `Database` in `core/database.py` gives a request 3 seconds to get a connection and 10 seconds for everything, which is less than the 15 seconds the dashboard waits and the 30 of nginx. Then the API answers with 503 or 504 and the reason, and the page shows it. Only the first requests of an outage wait at all. As soon as one has failed, a task looks for PostgreSQL every two seconds, and everybody else is refused at once until it is back.

### Recovery Mechanisms

**Continuing after a restart:**
The tailer saves the inode of the file it reads and the offset behind the last line it put into the queue. The next start continues there. If the log was rotated in the meantime, the file with that inode has a new name. The tailer finds it next to the log, finishes it, and moves on to the new one. Only the very first start begins at the end of the log.

Some lines can't be recovered:
- If the file it stopped in was deleted or compressed, the lines after the offset are gone. The tailer logs a warning and reads the new log from its start. If the log was rotated more than once while the backend was down, the files in between are skipped
- `copytruncate` empties the log in place. The tailer notices that the file is shorter than its offset and starts over. If the log has grown past the old offset again by then, there is nothing to notice, and the lines before the offset are lost. The same happens if the file it stopped in was deleted and a new log got the same inode. The usual rotation, which renames the file and tells nginx to open a new one, doesn't have this gap
- A backend that is killed loses the lines in its queues, about 1,800 at most, and the events that wait for PostgreSQL. A normal shutdown finishes the lines first. During a flood of attacks that can take longer than the 10 seconds after which Docker kills a container, so both compose files set `stop_grace_period` to 60 seconds. If PostgreSQL is still away then, the waiting events are only counted for the statistics

**Pipeline backpressure:**
Each queue has a max size (1000/500/200/100). If a downstream stage falls behind, the upstream queue fills up and the `await queue.put()` call blocks the upstream worker. This prevents memory exhaustion and propagates backpressure all the way to the log tailer, which waits as well. The lines are still in the file, so a burst delays alerts but doesn't lose them.

**Events that wait for PostgreSQL:**
A live alert doesn't wait for the database, and neither do the alerts behind it. The dispatcher publishes the alert, puts the event on a list in memory, and goes on with the next request. A task of its own stores the list in its order. Most of the time that takes a few milliseconds, and the list is empty again. If PostgreSQL is away, the task tries again every two seconds until it is back.

The list has room for 1,000 events. Without that limit, an attacker could use up the memory. What a full list means depends on the reason:
- PostgreSQL works, but the attacks come faster than it can store them. The dispatcher then waits for a place, and that is backpressure like between the stages. Alerts are delayed, and nothing gets lost
- PostgreSQL is away. Nobody knows when there will be a place, so the alerts go on. An event without a place is counted for the statistics and in `dispatch_errors`

An attempt can also fail after it has worked: PostgreSQL commits, and the answer gets lost. The dispatcher can't tell, so it tries again, and the event must not be there twice then. Every request gets the ID of its event when it is scored, before anybody tries to store it. A second attempt has the same ID, the primary key refuses it, and the dispatcher takes that for a yes. The time of detection is set in the same moment, so an event that had to wait doesn't look as if it had just happened.

**Graceful degradation:**
If ONNX models aren't available, the system runs in rules-only mode. If PostgreSQL is away, detection and live alerts go on, and the pages say what is missing. If Redis is down, payloads are still detected and stored, but RATE_ANOMALY and HIGH_ERROR_RATE can't fire, because they need the history of the client. The dashboard loses its live feed then and connects again by itself, and `threats_detected` in the statistics falls back to the number of stored threats. Without GeoIP databases, events are stored without a location, and a download that fails leaves the old ones in use. If the nginx log can't be read, the tailer tries again every two seconds and the API stays up. Each subsystem's failure is isolated from the others.

## Extensibility

### Where to Add Features

**Adding a new detection rule:**
Add a `_rule(...)` entry to `PATTERN_RULES` in `core/features/patterns.py` with a name, a regex, and a score. The rule engine evaluates it against every decoded form of a request. No registration or wiring needed. Then add a payload that must match and a few ordinary requests that must not to `tests/test_rule_coverage.py`, and retrain, because the rule also counts for the `has_attack_pattern` feature.

**Adding a new ML model to the ensemble:**
1. Add a training function in `ml/`
2. Add an export function in `ml/export_onnx.py`
3. Load the new ONNX session in `inference.py`
4. Normalize its raw scores in `normalize_predictions` in `ensemble.py`
5. Add its key and weight to `DEFAULT_ENSEMBLE_WEIGHTS` in `ensemble.py` and to `Settings.ensemble_weights` in `config.py`

**Adding a new feature:**
1. Compute the feature in `extractor.py` (per-request) or in `ClientWindow` in `aggregator.py` (windowed). Training rows go through the same code
2. Add the feature name to `FEATURE_ORDER` in `mappings.py`, and to `UNBOUNDED_FEATURES` if it is a count, a size, or a duration
3. Update `encode_for_inference` in `encoder.py` if the feature needs special encoding
4. Retrain all models (the feature vector dimension changes)

**Adding a new API endpoint:**
Create a new router file in `api/` with `dependencies = [Depends(require_api_key)]`, add route handlers, and register it in `create_app()` in `factory.py`.

## Limitations

Current architectural limitations:

1. **Single log file source** - The tailer watches one file. Multi-server deployments would need a log aggregation layer (Fluentd, Filebeat) feeding into a shared bus. Not hard to add, but not built yet.

2. **No request body analysis** - Nginx access logs don't contain POST bodies or custom headers. Attacks hidden there (like the Struts2 exploit for CVE-2017-5638, which sits in the Content-Type header) are invisible. An nginx `log_format` with `$request_body` and `$content_type` would close most of this gap, but `$request_body` stays empty when a body does not fit in nginx's memory buffer (8 KB by default on x86-64). Application-level logs are another way. The error log of nginx is not one, because it normally contains neither.

3. **Retraining requires restart** - After training new models, the backend must restart to load the new ONNX sessions. Hot-reloading ONNX sessions without downtime would require a model registry and version-swap mechanism.

4. **No distributed pipeline** - The 4-stage pipeline runs in a single Python process. For traffic above ~1,600 req/s, you need to partition the log stream. A Kafka-based architecture with consumer groups would remove this ceiling.

These are conscious trade-offs. Fixing them adds operational complexity that isn't justified for the target deployment scale (sidecar for a single nginx instance).

## Comparison to Similar Systems

### vs. ModSecurity + OWASP CRS

ModSecurity is the industry standard WAF engine. It runs inline (as an nginx module) and can block requests in real time. AngelusVigil runs out-of-band (reading logs after the fact) and can only detect, not block.

The trade-off: ModSecurity has zero deployment friction for blocking but is rules-only. AngelusVigil adds ML detection and behavioral analysis at the cost of being detection-only. In practice, many teams run both: ModSecurity for blocking known attacks, and a system like AngelusVigil for detecting what ModSecurity missed.

### vs. Elastic SIEM / Splunk

Elastic SIEM and Splunk are full-featured SIEMs that ingest logs from many sources, correlate events, and provide dashboards. AngelusVigil does one thing: analyze nginx HTTP traffic for threats.

The trade-off: SIEMs are more general but require significant infrastructure and tuning. AngelusVigil is purpose-built for HTTP threat detection with a trained ML ensemble. You'd use AngelusVigil as a specialized detector feeding events into a SIEM for broader correlation.

### vs. AWS WAF / Cloudflare WAF

Cloud WAFs operate at the CDN/load balancer layer and can block traffic before it reaches your server. They use proprietary ML models trained on aggregate traffic from millions of sites.

The trade-off: Cloud WAFs have massive training datasets and zero deployment effort, but they're opaque (you can't inspect the models) and expensive at scale. AngelusVigil is fully transparent, customizable, and free, but requires your own infrastructure and training data.

## Key Files Reference

Quick map of where to find things:

- `backend/app/factory.py` - Application lifecycle (start/stop all subsystems)
- `backend/app/config.py` - All configuration with defaults and validation
- `backend/app/core/ingestion/pipeline.py` - The 4-stage async pipeline
- `backend/app/core/ingestion/tailer.py` - Log file tailer with rotation and restart handling
- `backend/app/core/enrichment/geoip.py` - Locations of addresses, and which databases they come from
- `backend/app/core/enrichment/dbip.py` - Downloads the databases of DB-IP
- `backend/app/core/database.py` - Sessions with a deadline, and what happens while PostgreSQL is away
- `backend/app/core/migrations.py` - Applies the Alembic revisions at startup
- `backend/app/core/detection/rules.py` - Rule engine: pattern rules, behavioral rules, and how they add up
- `backend/app/core/features/patterns.py` - The 10 pattern rules
- `backend/app/core/features/matcher.py` - Matches them against the decoded request
- `backend/app/core/detection/inference.py` - ONNX inference engine (3 models)
- `backend/app/core/detection/ensemble.py` - Score normalization and fusion
- `backend/app/core/features/extractor.py` - 23 per-request features
- `backend/app/core/features/aggregator.py` - 12 Redis-backed windowed features
- `backend/app/services/training_service.py` - Which live requests a retrain learns from
- `backend/ml/sessions.py` - Gives generated and CSIC requests the context of live ones
- `backend/ml/orchestrator.py` - End-to-end training pipeline
- `frontend/src/pages/dashboard/index.tsx` - Dashboard with live alert feed
- `frontend/src/api/hooks/useAlerts.ts` - WebSocket connection with Zustand

## Next Steps

Now that you understand the architecture:
1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for a detailed code walkthrough
2. Try modifying the ensemble weights in `.env` (they have to add up to 1.0), recreate the backend with `just dev-start backend`, and compare the scores of new requests in its log
