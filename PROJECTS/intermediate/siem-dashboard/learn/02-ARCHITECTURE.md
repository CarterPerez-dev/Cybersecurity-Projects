<!-- ©AngelaMos | 2026 -->
<!-- 02-ARCHITECTURE.md -->

# System Architecture

How the SIEM dashboard is designed, why each component exists, and how data moves through the system.

## High Level Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                           Browser                            │
│  React 19 + TypeScript + Zustand + TanStack Query            │
│  Live streams read with fetch                                │
└──────────────┬────────────────────────────┬──────────────────┘
               │ HTTP/JSON                  │ SSE
               v                            v
┌──────────────────────────────────────────────────────────────┐
│                     nginx reverse proxy                      │
│  Rate limits, gzip, static files, security headers           │
│  proxy_buffering off (for the two /stream endpoints)         │
└──────────────┬────────────────────────────┬──────────────────┘
               │                            │
               v                            v
┌──────────────────────────────────────────────────────────────┐
│                         Web process                          │
│  Flask on gunicorn, any number of workers,                   │
│  no detection state                                          │
│                                                              │
│  ┌──────────┐   ┌──────────────┐   ┌──────────────────────┐  │
│  │ Routes   │ > │ Controllers  │ > │ engine/pipeline.py   │  │
│  │ (auth,   │   │ (business    │   │ (normalize, classify,│  │
│  │  logs,   │   │  logic)      │   │  store, publish)     │  │
│  │  alerts, │   │              │   │                      │  │
│  │  rules)  │   │              │   │                      │  │
│  └──────────┘   └──────────────┘   └──────────────────────┘  │
└──────────┬──────────────────────────┬────────────────────────┘
           │                          │
           v                          v
┌────────────────────┐    ┌──────────────────────┐
│     MongoDB 9      │    │       Redis 7        │
│                    │    │                      │
│  log_events        │    │  siem:logs stream    │
│  alerts            │    │  siem:alerts stream  │
│  correlation_rules │    │  rate limit counters │
│  users             │    │                      │
│  scenario_runs     │    │                      │
└──────────┬─────────┘    └───────────┬──────────┘
           │                          │
           └────────────┬─────────────┘
                        │
┌───────────────────────┴──────────────────────────────────────┐
│          Engine process ("flask engine run", one only)       │
│                                                              │
│  ┌──────────────────────────┐  ┌──────────────────────────┐  │
│  │ CorrelationEngine        │  │ Scenario watcher         │  │
│  │ (main thread, XREADGROUP │  │ (one thread, plus one    │  │
│  │  consumer, holds the     │  │  for each scenario that  │  │
│  │  sliding windows)        │  │  is being played)        │  │
│  └──────────────────────────┘  └──────────────────────────┘  │
└──────────────────────────────────────────────────────────────┘
```

The web process and the engine never talk to each other directly. Everything they exchange goes through MongoDB and Redis.

### Component Breakdown

**nginx reverse proxy**
Sits in front of everything. Limits request rates at the edge (the `limit_req_zone` lines in `conf/nginx/nginx.prod.conf`), compresses responses, and in production also sets security headers and serves the built React app as static files. The critical detail is how it treats the live streams. By default nginx collects a response in a buffer before passing it on, so the browser would get nothing until the buffer fills. The location for the `/stream` endpoints in `conf/nginx/prod.nginx` turns this off with `proxy_buffering off` and raises the read timeout to 3600 seconds. nginx listens on plain HTTP. For a public deployment, `cloudflared.compose.yml` adds a Cloudflare tunnel that takes care of TLS.

**Web process**
The application factory in `backend/app/__init__.py` creates the Flask app: logging, MongoDB and Redis connections, error handlers, rate limiting, routes, and CLI commands. In production, gunicorn runs it with two workers of 32 threads each. A web worker keeps nothing in memory that another worker would need, so you can run as many as you like.

**Engine**
The same code base, started with `flask engine run` (the `run_engine` command in `backend/app/cli.py`). It does two jobs: it evaluates detection rules on every event, and it plays the attack scenarios. The sliding windows of the rules live in its memory, so exactly one engine may run. In Compose it's the `engine` service.

**MongoDB**
Primary data store for everything that has to last. MongoEngine maps Python classes to five collections: `log_events`, `alerts`, `correlation_rules`, `users`, and `scenario_runs`. The indexes are defined in the `meta` dict of each model. A sixth collection, `installed`, holds a single marker that says the default rules were already added.

**Redis**
Two roles. First, it carries events between the processes: the Redis Streams `siem:logs` and `siem:alerts` connect log ingestion, the engine, and the SSE endpoints. Second, it backs the rate limiter, so all web workers count against the same limits.

**React Frontend**
Single page app with React 19 and TypeScript. TanStack Query hooks in `frontend/src/api/hooks/` own all data that comes from the server, and Zustand stores in `frontend/src/core/stores/` hold the session and the UI state. Two hooks in `useEventStream.ts` keep the live connections: `useLiveAlerts` on every page, and `useLiveLogs` while the log viewer is open.

## Data Flow

### Log Ingestion Pipeline

This is the core pipeline. Every log event, whether from the scenario player or an external POST, goes through the same function:

```
1. Raw event arrives
   │  POST /v1/logs/ingest, validated by LogIngestRequest
   │  or play() in app/scenarios/runner.py
   │
2. store_event() (app/engine/pipeline.py)
   │
   ├── Normalize (app/engine/normalizer.py)
   │   Picks the normalizer for the source type, keeps the raw event
   │
   ├── Classify severity (app/engine/severity.py)
   │   Event type lookup, then regex patterns, then default to info
   │
   ├── Store in MongoDB (LogEvent.create_event)
   │
   └── Publish to Redis (publish_event in app/core/streaming.py)
       XADD siem:logs {payload: JSON summary}, about 10,000 entries kept
       If Redis can't take it, the event is marked and published later
       │
       ├──> 3a. The engine reads it via XREADGROUP
       │        Loads the full event from MongoDB
       │        Evaluates all enabled rules
       │        If a rule fires: Alert.create_from_rule()
       │        stores the alert and publishes to siem:alerts
       │        ACK once all rules have seen the event
       │
       └──> 3b. Every open log viewer reads it via XREAD
                GET /v1/logs/stream
                The page refreshes its list, at most once per second
```

The stream only carries a summary (ID, time, source type, severity, event type, addresses, hostname, username, scenario run). It's enough to tell a browser that something happened. The engine loads the full event from MongoDB, because a rule may look at any field.

Storing and publishing are two separate steps, in this order. If MongoDB is down, nothing is published and the sender gets a 500 error. If Redis is down, the event is already in MongoDB, so it's accepted with a 201. An error would make the sender try again, and the event would be stored twice.

`store_event()` marks such an event with `is_waiting`, and `publish_waiting_events()` catches up. The engine calls it when it starts, after an error, and every `CORRELATION_SWEEP_SECONDS` (60 by default). It publishes the oldest waiting events first and at most 1,000 at a time (`STREAM_CATCH_UP_COUNT`), because the stream drops its oldest messages when it grows faster than the engine reads.

One gap is left. If the web process dies exactly between the two steps, the event is stored, but it's neither published nor marked. Then only a rule test finds it.

### Alert Lifecycle

An alert has one of five statuses:

```
new -> acknowledged -> investigating -> resolved
                                     -> false_positive
```

This is the usual path. The API doesn't enforce it, so an analyst can mark an obvious false positive right away or reopen an alert.

When a rule fires, `CorrelationEngine._evaluate()` calls `Alert.create_from_rule()`, which saves the alert to MongoDB and publishes it to the `siem:alerts` stream. The alert references the matched event IDs, so analysts can see what triggered it. In the browser it shows up as a toast on whatever page is open, and the alert list and the dashboard refresh. If Redis can't take the alert, it's stored all the same. Then there's no toast, and the alert list shows it with its next regular refresh, at most ten seconds later.

Status changes go through `PATCH /v1/alerts/<id>/status`. `Alert.update_status()` records who acknowledged the alert (`acknowledged_by`, `acknowledged_at`) and when it was closed (`resolved_at`, for both closing statuses).

### Scenario Playback

The API never plays a scenario itself. It writes down what should happen, and the engine follows:

```
Browser                 Web process               Engine
   │                         │                       │
   │  POST /scenarios/start  │                       │
   ├────────────────────────>│                       │
   │                         │  ScenarioRun document │
   │                         │  (running, unclaimed) │
   │                         ├────── MongoDB ───────>│  watch() claims it,
   │                         │                       │  play() sends events
   │  POST /<id>/pause       │                       │  to store_event()
   ├────────────────────────>│                       │
   │                         │  status = paused      │
   │                         ├────── MongoDB ───────>│  _wait() rereads the
   │                         │                       │  document and holds
```

Because the document is the only thing both sides share, start, pause, stop, and speed work no matter which web worker handles the request. The player rereads the document every half second while it waits, so a change takes effect even in the middle of a long delay.

### Authentication Flow

```
Register/Login
    │
    v
POST /v1/auth/register  or  POST /v1/auth/login
    │                           │
    v                           v
hash_password()            verify_password_timing_safe()
(Argon2id)                 (dummy hash for unknown users)
    │                           │
    v                           v
User.create_user()         Account still active?
    │                           │
    └───────┬───────────────────┘
            v
    create_access_token()
    JWT with sub=user_id, username, role, iat, exp
            │
            v
    Return {access_token, token_type: "bearer"}
            │
            v
    Frontend stores it with Zustand (persisted to localStorage)
    Axios interceptor and stream reader send it as a header
```

Each subsequent request hits the `endpoint()` decorator, which takes the Bearer token from the `Authorization` header, decodes the JWT, loads the user from MongoDB, and attaches it to Flask's `g.current_user`. If the account is gone or deactivated, the answer is a 401. The decorator also handles roles: with `roles = ADMIN`, everyone else gets a 403.

### Live Updates

```
followStream()                        stream_response()
(browser)                             (web process)
   │                                       │
   │  GET /v1/alerts/stream                │
   │  Authorization: Bearer ...            │
   ├──────────────────────────────────────>│  session check
   │  : connected                          │  start after the newest message
   │<──────────────────────────────────────┤
   │  id: 1767323045000-0                  │
   │  event: alert                         │  XREAD, waits up to 2 seconds
   │  data: {...}                          │
   │<──────────────────────────────────────┤
   │  : keepalive                          │  nothing new in that time
   │<──────────────────────────────────────┤
   │                                       │
   │  end of response                      │  after 5 minutes
   │<──────────────────────────────────────┤
   │                                       │
   │  GET /v1/alerts/stream                │
   │  Last-Event-ID: 1767323045000-0       │
   ├──────────────────────────────────────>│  session check, then continue
   │                                       │  right after that message
```

The events in the stream only tell the page that something changed. The data itself comes from the normal API: the alert hook refreshes the alert list and the dashboard, and the log hook refreshes the log list. That way there is one copy of the data in the browser, and a page that missed an event is still right after its next refresh.

## Design Patterns

### Application Factory

**Where it lives:** `backend/app/__init__.py`

The `create_app()` function builds the Flask app from scratch every time it's called. This solves real problems: the tests build an app against their own databases, the web process and the engine use the same setup, and nothing connects to a database just because a module was imported.

The order of the steps:

1. Logging, so that everything after it logs in the same format
2. Configuration from the settings
3. `ProxyFix`, so that the client address is the visitor's and not nginx's
4. CORS setup
5. MongoDB and Redis connections
6. Error handlers
7. Rate limiter
8. Blueprint registration
9. CLI commands
10. The `/health` endpoint

The factory starts no detection and no threads of its own. That happens only in the `run_engine` command.

### Decorator Stack Pattern

**Where it lives:** `backend/app/core/decorators/`

Every route handler uses the same decorators in the same order: `@endpoint`, then `@S` if there is input to validate, then `@R`. This is a composable pipeline. From `backend/app/routes/logs.py`:

```python
@logs_bp.post("/ingest")
@limiter.limit(settings.RATELIMIT_INGEST)
@endpoint(auth_required = False)
@S(LogIngestRequest)
@R(status = 201)
def ingest_log() -> Any:
    ...
    return log_ctrl.ingest_log()
```

`@endpoint` handles JWT extraction, user loading, role enforcement, and unexpected errors. `@S` (Schema) validates request data with Pydantic and stores the result on `g.validated`. `@R` (Response) turns the return value into JSON with the right status code. The two stream endpoints leave out `@R`, because they return a finished response.

The decorators execute from the outside in: endpoint runs first (auth check), then S (validation), then the function body, then R (serialization). If auth fails, validation never runs. If validation fails, the controller never executes. This fail-fast approach keeps controller code clean.

**Trade-offs:**
The decorator stack is concise but can be confusing to debug, because a stack trace goes through every wrapper. The order also matters, and nothing warns you if you get it wrong. With `@S` above `@endpoint`, for example, visitors without an account could probe the validation rules.

### Registry Pattern for Normalizers

**Where it lives:** `backend/app/engine/normalizer.py`

Each source type (firewall, IDS, auth, endpoint, DNS, proxy, generic) has its own normalizer function registered via the `@_register` decorator:

```python
def _register(source_type: SourceType) -> Callable[[NormalizerFn], NormalizerFn]:
    ...
    def decorator(fn: NormalizerFn) -> NormalizerFn:
        NORMALIZERS[source_type.value] = fn
        return fn

    return decorator
```

`normalize()` looks up the right function in the `NORMALIZERS` dict and falls back to generic for unknown types. Adding a source type means writing one function and decorating it, and the dispatch logic stays as it is. The correlation engine finds the logic of a rule type the same way, in the `LOGIC` dict in `backend/app/engine/correlation.py`.

### State with a Single Owner

**Where it lives:** `CorrelationState` in `backend/app/engine/correlation.py`

Sliding windows and cooldowns are plain dicts without locks. That's safe because only one thread ever touches them: the main thread of the engine. The rule test in the web process doesn't share this state either. It creates a `CorrelationState` of its own, uses it for one request, and throws it away.

The price is that evaluation can't be spread over several threads or machines. For the throughput this project targets, that's fine.

### A Document as the Remote Control

**Where it lives:** `backend/app/models/ScenarioRun.py`

A scenario run is both the record of a playback and the way to control it. Every change of status or speed goes through `_change_if_active()`, a single conditional update that only applies while the run is running or paused. If a run finishes at the same moment as somebody stops it, exactly one of the two wins. A request that comes too late gets a conflict (409).

## Layer Separation

```
┌──────────────────────────────────────────────────────┐
│    Routes Layer (app/routes/)                        │
│    HTTP concerns only: URL mapping, rate limits      │
│    Does NOT: query databases, process data           │
└──────────────────────────┬───────────────────────────┘
                           v
┌──────────────────────────────────────────────────────┐
│    Controller Layer (app/controllers/)               │
│    Business logic: orchestrate models and engine     │
│    Does NOT: parse requests, format responses        │
└──────────────────────────┬───────────────────────────┘
                           v
┌──────────────────────────────────────────────────────┐
│    Engine Layer (app/engine/, app/scenarios/)        │
│    Domain logic: pipeline, rules, playback           │
│    Does NOT: know about HTTP requests or users       │
└──────────────────────────┬───────────────────────────┘
                           v
┌──────────────────────────────────────────────────────┐
│    Model Layer (app/models/)                         │
│    Data access: MongoEngine documents, queries       │
│    Does NOT: know about HTTP requests or permissions │
└──────────────────────────────────────────────────────┘
```

### What Lives Where

**Routes** (`app/routes/`): Blueprint definitions, URL patterns, decorator stacks. Each route function is a thin wrapper that calls the corresponding controller function. Routes import controllers and schemas. The only thing they take from a model is the `UserRole` constant in `admin.py`.

**Controllers** (`app/controllers/`): Business logic coordination. They read the validated input from `g.validated` and the signed-in user from `g.current_user`. For simple reads they call a model directly. For log ingestion, `log_ctrl.ingest_log()` hands the event to `store_event()`.

**Engine** (`app/engine/`, `app/scenarios/`): The domain logic. `normalizer.py` and `severity.py` don't touch a database, so you can call them on their own. `pipeline.py` connects them to storage and the stream. `correlation.py` reads the stream, loads events, and creates alerts. The scenario player feeds the same pipeline as the API.

**Models** (`app/models/`): MongoEngine document definitions with query methods. `BaseDocument` provides `get_by_id`, `get_or_none`, `paginate`, and an `updated_at` timestamp that every save refreshes. Models can use other models (an alert loads its log events) but never import from routes or controllers. One of them reaches beyond the database: `Alert.create_from_rule()` also publishes to the alert stream, so that no caller can forget it.

## Data Models

### LogEvent

```python
class LogEvent(BaseDocument):
    ...
    timestamp = DateTimeField(
        default = lambda: datetime.now(UTC),
    )
    source_type = StringField(
        required = True,
        choices = [s.value for s in SourceType],
    )
    source_ip = StringField()
    dest_ip = StringField()
    source_port = IntField()
    dest_port = IntField()
    severity = StringField(
        choices = [s.value for s in Severity],
        default = Severity.INFO,
    )
    event_type = StringField()
    raw = JSONField()
    normalized = JSONField()
    metadata = JSONField()
    hostname = StringField()
    username = StringField()
    mitre_tactic = StringField()
    mitre_technique = StringField()
    scenario_run_id = ObjectIdField()
    ...
    is_waiting = BooleanField()
```

**Fields explained:**
- `timestamp`: When the event happened according to its source, or the time it arrived if the source says nothing or names a time in the future. Windows, cooldowns, the timeline, and the rule test all work with this time. `created_at` from `BaseDocument` says when it was stored.
- `raw`: What the source sent, under the source's own names. You can always go back to it if the normalizer missed something.
- `normalized`: The fields specific to the source type, extracted by the normalizer.
- `metadata`: Extra details a source sends in a dict of that name. Like `raw` and `normalized`, it's a `JSONField`, a dict in which MongoEngine doesn't look for documents of its own.
- `scenario_run_id`: Links simulated events to the run that produced them. It's empty for real ones.
- `is_waiting`: Set while an event still has to be published, because Redis couldn't take it. It's empty for all others.

Nine single-field indexes cover the filters of the log viewer, the pivot queries, and the timeline. A tenth one on `is_waiting` is sparse, which means it only contains documents that have the field. Usually that's none, so asking for waiting events is cheap no matter how many events there are. The text search isn't covered. It looks for a substring in five fields, and an index only helps with the beginning of a value, so MongoDB has to go through all of them.

### Alert

```python
class Alert(BaseDocument):
    ...
    rule_id = ObjectIdField(required = True)
    rule_name = StringField(required = True)
    severity = StringField(
        required = True,
        choices = [s.value for s in Severity],
    )
    title = StringField(required = True)
    matched_event_ids = ListField(ObjectIdField())
    matched_event_count = IntField(default = 0)
    group_value = StringField()
    status = StringField(
        required = True,
        default = AlertStatus.NEW,
        choices = [s.value for s in AlertStatus],
    )
    mitre_tactic = StringField()
    mitre_technique = StringField()
    acknowledged_by = StringField()
    acknowledged_at = DateTimeField()
    resolved_at = DateTimeField()
    notes = StringField()
```

Alerts link back to both the rule that generated them (`rule_id`) and the specific events that matched (`matched_event_ids`). The name, severity, and MITRE labels are copied from the rule, so an alert still makes sense after its rule was changed or deleted. `group_value` is what the matched events have in common, for example an IP or a hostname, and it's part of the title: `Brute force login [203.0.113.42]`.

`get_with_events()` loads the referenced events for the detail view. MongoDB doesn't do relational joins, so this is a second query by ID.

### CorrelationRule

```python
class CorrelationRule(BaseDocument):
    ...
    name = StringField(required = True, unique = True)
    description = StringField(default = "")
    rule_type = StringField(
        required = True,
        choices = [t.value for t in RuleType],
    )
    conditions = JSONField(required = True)
    severity = StringField(
        required = True,
        choices = [s.value for s in Severity],
    )
    enabled = BooleanField(default = True)
    mitre_tactic = StringField()
    mitre_technique = StringField()
```

The shape of `conditions` depends on `rule_type`:

```
threshold     event_filter, threshold, window_seconds, group_by
sequence      steps (each with event_filter and count), window_seconds, group_by
aggregation   event_filter, aggregation, aggregation_field, threshold,
              window_seconds, group_by
```

`check_conditions()` in `backend/app/schemas/rule.py` validates them against the Pydantic schema for the rule type, both when a rule is created and when its conditions change. It returns the values converted, so `"threshold": "5"` is stored as the number 5. A threshold can be at most 10,000 and a window at most seven days. An `event_filter` with several fields means that all of them must match, and an empty one matches every event.

### ScenarioRun

```python
class ScenarioRun(BaseDocument):
    ...
    scenario_name = StringField(required = True)
    filename = StringField(required = True)
    claimed = BooleanField(default = False)
    status = StringField(
        required = True,
        default = RunStatus.RUNNING,
        choices = [s.value for s in RunStatus],
    )
    ...
    events_generated = IntField(default = 0)
    speed = FloatField(default = DEFAULT_SPEED)
    error_message = StringField()
```

`claimed` says whether the engine has picked the run up. When an engine starts, it closes the runs an earlier engine had claimed, because their playback ended with that process. Runs nobody has claimed yet are kept and played.

## Security Architecture

### Threat Model

What the platform defends against:

1. **Guessing passwords on the login endpoint.** In production, nginx allows 3 requests per second for login and registration, and Flask allows 10 per minute for each of them, counted per client address. `verify_password_timing_safe()` prevents username enumeration through timing differences.

2. **Unauthorized access to SIEM data.** Every API endpoint needs a valid token, except registration, login, `/v1/logs/ingest`, and `/health`. Role-based access control gates admin operations. The `endpoint()` decorator enforces this in one place, and it checks the account in the database on every request.

3. **Locking everybody out.** `update_role()` in `admin_ctrl.py` checks `User.count_admins()` so that the last admin can't give up the role. Admins also can't deactivate or delete their own accounts.

4. **Tokens in log files.** `extract_bearer_token()` in `app/core/auth.py` accepts the token from the `Authorization` header only. A token in the URL is ignored, also for the streams, because URLs end up in access logs. The application's own error logs leave out local variables, since one of them could be a password (`configure_logging()` in `app/core/logs.py`).

5. **Forged sessions.** Anyone who knows the `SECRET_KEY` can sign a valid token. `Settings.require_a_real_secret_key()` stops production from starting with a key that is shorter than 32 characters or still contains the placeholder `change-me`.

6. **Forged client addresses.** Rate limits count per address, so a client must not be able to choose its own. nginx replaces the `X-Forwarded-For` header instead of appending to it, and only trusts one from its own Docker networks (`conf/nginx/trust-own-network.sh`).

7. **Input that turns into something else.** Search text is escaped before it goes into a MongoDB regex, and a playbook name is looked up in the list of bundled files instead of being used as a path. An event may contain keys like `_cls`, which MongoEngine would read as the name of a class. `JSONField` in `app/models/Base.py` keeps them as plain data. React escapes what it renders, and the Content Security Policy in `conf/nginx/security.conf` allows only the app's own scripts.

8. **Events that can't be stored or shown.** One broken event must not take the others with it. `LogIngestRequest` in `backend/app/schemas/log_event.py` looks for broken Unicode, for more than 20 levels of nesting (`MAX_EVENT_DEPTH`), for times that don't exist in UTC, and for numbers like `1e999`, which would come back as `Infinity` and make the whole answer unreadable for a browser. The sender gets a 422 that says what is wrong with the event.

What's out of scope:

- **Who sends logs.** The ingest endpoint takes events from anyone who can reach it. It limits the rate, the size of a request (64 KB), and the length of the common fields, but it can't tell a real log source from someone who makes up events.
- **Who gets an account.** Registration is open, and every analyst can create, change, and delete rules. Put the dashboard behind your own access control before you use it with real data.
- **The databases.** MongoDB has no password, and Redis has one only in production. In production neither publishes a port, so only containers on the backend network can reach them.

### Defense in Depth

```
nginx Layer (production)
├── Rate limits (10r/s API, 3r/s login and registration)
├── Connection limits (50 per client, and 6 live streams)
├── Security headers (Content-Security-Policy, X-Content-Type-Options, etc.)
└── X-Forwarded-For replaced with the real client address
    │
Flask Layer
├── flask-limiter (moving window, 200/min default, 10/min auth, 600/min ingest)
├── Request size limit (64 KB)
├── Pydantic validation (every body and query string)
├── JWT verification (signature, expiry, required claims)
└── Account and role check against the database
    │
Application Layer
├── Argon2id password hashing
├── Timing-safe password verification
├── Last-admin protection
└── Self-action prevention (can't deactivate your own account)
```

## Storage Strategy

### MongoDB: Persistent State

All documents that need to last: log events, alerts, correlation rules, users, scenario runs. MongoEngine validates them and converts the types.

The `BaseDocument` class (`app/models/Base.py`) adds `created_at` and `updated_at` to every document and overrides `save()` to refresh the timestamp and to turn a violated unique index into a 409 answer. The `paginate()` class method provides the same offset-based pagination for all collections.

`LogEvent` has ten indexes, which is a lot for a collection that is written all the time. Every insert has to update nine of them, all except the one for waiting events. In return, filters and pivots stay fast, and an open log viewer asks for its list every few seconds.

### Redis: Streams and Rate Limits

The two streams are capped at about 10,000 entries each. They're a buffer between the processes, not an archive: the events and alerts themselves are in MongoDB.

Both Compose files start Redis with `--appendonly yes` and a volume. Redis writes every change to a log file and flushes it once per second, so the streams, the consumer group, and its list of unacknowledged messages survive a restart. A crash can cost the last second.

The rate limit counters use the `moving-window` strategy of `flask-limiter`. The key is the client address and the endpoint, so 200 requests to the alert list don't use up the limit of the rule list. If Redis is down, requests pass without a limit (`RATELIMIT_SWALLOW_ERRORS`).

## Configuration

### Environment Variables

All configuration flows through `backend/app/config.py` using Pydantic Settings:

```python
class Settings(BaseSettings):
    ...
    MONGO_URI: str = "mongodb://mongo:27017/siem"
    MONGO_DB: str = "siem"

    REDIS_URL: str = "redis://redis:6379/0"

    DATABASE_TIMEOUT_SECONDS: float = 3.0
    MONGO_QUERY_SECONDS: float = 25.0

    SECRET_KEY: str = INSECURE_SECRET_KEY
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRATION_HOURS: int = 24
    ...
    CORRELATION_COOLDOWN_SECONDS: int = 300
    CORRELATION_RULE_CACHE_SECONDS: int = 30
    ...
    RATELIMIT_DEFAULT: str = "200/minute"
    RATELIMIT_AUTH: str = "10/minute"
    RATELIMIT_INGEST: str = "600/minute"
```

There are 47 settings, and all of them have a default. The one default that isn't good enough for production is the `SECRET_KEY`, and the app refuses to start with it unless `DEBUG` is on. It also refuses to start when the settings contradict each other: waiting for new messages in a stream has to end before `DATABASE_TIMEOUT_SECONDS`, or a quiet stream would look like a server that hangs.

The Compose files pass only a few of these to the containers: `SECRET_KEY`, `MONGO_URI`, `MONGO_DB`, `REDIS_URL`, `LOG_LEVEL`, and `DEBUG`. To change another setting, such as the cooldown, add it to the `environment` section of `x-backend`. The web process and the engine both use that section, so they always agree.

### Development vs Production

**Development** (`dev.compose.yml`): Needs no env file. Flask and Vite reload when a file changes, the engine has to be restarted by hand. Redis has no password. Every service except the engine publishes a port on `127.0.0.1`, so you can connect to the databases with your own tools. nginx has no separate limit for the login.

**Production** (`compose.yml`): Needs `SECRET_KEY` and `REDIS_PASSWORD` in `.env`, which `just env` creates. gunicorn runs two workers with 32 threads each. The frontend is built once and served as static files by nginx, and browsers may cache everything under `/assets/` for a year. nginx adds security headers and the stricter limits, and it's the only service that publishes a port. Every container has CPU and memory limits.

## Performance Considerations

### Bottlenecks

**The engine works on one event at a time.** On one developer machine it got through 2,000 to 4,000 events per second with the six bundled rules, so it needed half a millisecond or less for each. Roughly a third of that went into loading the event from MongoDB, a third into the rules, and a third into acknowledging the event in Redis. The numbers will be different on your machine, but the point stays: the engine spends most of its time talking to the databases. If events arrive faster than it can handle them, the stream turns into a backlog. A challenge in [04-CHALLENGES.md](./04-CHALLENGES.md) is about that.

**A sequence sometimes has to read its whole window.** Most of the time a rule decides from a few counters. One more event costs it less than 0.01 ms then, with 1,000 events in the window as well as with 20,000. But when every step of a sequence has enough events, and the new one is the last step or arrives late, only the order decides. Then `_sequence_met()` walks through the window, which took between 0.2 and 0.6 ms with 20,000 events in it.

**Some dashboard queries read everything.** `severity_breakdown()` and `top_sources()` group all events ever stored, without a time range. With millions of events, they become slow. `timeline_aggregation()` only looks at the period it draws, and the index on `timestamp` helps it.

**Every live stream holds a thread.** Each open tab keeps the alert stream open, and the log viewer adds a second one. A stream occupies a gunicorn thread for as long as it lasts. With two workers of 32 threads there's room for 64 requests at a time, so about 50 open tabs leave little for anything else. nginx allows six streams per client, so one visitor can't use them all up.

### Optimizations Already Present

**Rule caching.** The engine loads the enabled rules at most every `CORRELATION_RULE_CACHE_SECONDS` (30 seconds by default) instead of for every event. See `CorrelationEngine._enabled_rules()`. The price is that a new rule needs up to 30 seconds to take effect.

**Small window entries.** A window doesn't keep events. It keeps the time and the ID of each one, plus its marks: the steps it can stand for in a sequence, or its value in an aggregation, cut to 1,024 characters. A flood of large events can't fill the memory of the engine with their full content.

**A running tally.** Each `Window` counts how many of its events carry each mark and updates the count when an event comes in or drops out. That's how a rule knows that it can't fire yet without looking at the events again.

**Forgetting quiet groups.** Every address that ever sent a matching event gets a window. `CorrelationState.forget_quiet_groups()` runs once a minute. It drops a window when no event arrived in it for `window_seconds`, and a cooldown when it's over and its window is gone too.

**Approximate stream trimming.** `XADD` with `approximate = True` lets Redis trim the stream when it's cheap to do so. The stream can hold slightly more than 10,000 entries, but no write has to wait for an exact cut.

**One refresh for many events.** An attack can produce hundreds of events in a short time. `useLiveLogs` collects them and refreshes the log list at most once per second.

## Deployment Architecture

### Docker Compose Topology

```
                      ┌───────────┐
127.0.0.1:8431 ──────>│   nginx   │  serves the React build
                      └─────┬─────┘
                            │ /api/
                      ┌─────v─────┐
                      │  backend  │  gunicorn, :5000
                      └─────┬─────┘
                            │
              ┌─────────────┴─────────────┐
              │                           │
        ┌─────v─────┐               ┌─────v─────┐
        │  mongo    │               │  redis    │
        │  :27017   │               │  :6379    │
        └─────┬─────┘               └─────┬─────┘
              │                           │
              └─────────────┬─────────────┘
                            │
                      ┌─────┴─────┐
                      │  engine   │  flask engine run, one replica
                      └───────────┘
```

There are two Docker networks. All services are on the `backend` network, and nginx is also on the `frontend` network. In production, only nginx publishes a port, and only on `127.0.0.1`.

Resource limits in production:
- nginx: 1 CPU, 256MB RAM
- backend: 2 CPUs, 1GB RAM
- engine: 1 CPU, 512MB RAM
- mongo: 1 CPU, 512MB RAM
- redis: 0.5 CPU, 256MB RAM

### Health Checks

The backend, MongoDB, and Redis have a health check. The backend's calls `/health`, which asks both databases for a reply and returns `{"mongo": true, "redis": true}`, or status 503 if one of them doesn't answer. Each of them gets three seconds for that (`DATABASE_TIMEOUT_SECONDS`), so one that hangs is noticed just like one that is gone. MongoDB uses `mongosh --eval "db.adminCommand('ping')"`, and Redis uses `redis-cli ping`. The backend and the engine wait for healthy databases before they start, and nginx waits for a healthy backend. nginx has a `/health` of its own that only says nginx is up.

The engine has no health check. If it crashes, Docker restarts it, but nothing notices an engine that runs and falls behind. One of the challenges is about that.

## Design Decisions

### One Engine Process

Detection could run inside the web process, as a background thread. That works until there is a second worker. Then each worker has windows of its own, the events are split between them, and an attacker needs twice as many attempts before anybody notices. With a separate process, the web side can grow while the detection state stays in one place.

Trade-off: the engine is a single point of failure, and one more thing to run and to watch. While it's down, events still get stored and wait in the stream.

### MongoDB over PostgreSQL

MongoDB was chosen because log events are semi-structured. Different source types have different fields (firewall events have `action` and `protocol`, DNS events have `query` and `query_type`), and sources send fields nobody planned for. In a relational schema, that means a wide sparse table, a table per source type, or a JSON column. MongoDB's flexible documents with a `JSONField` for `raw` and `normalized` handle this naturally.

Trade-off: no joins. The alert detail view looks up the matched events by ID in a second query. With PostgreSQL, this would be a single JOIN.

### Redis Streams over Kafka or RabbitMQ

Redis Streams do what this project needs without another piece of infrastructure, since Redis is already there for the rate limits. The consumer group (`XREADGROUP`, `XACK`) gives at-least-once delivery: an event the engine didn't finish is delivered again. The engine recognizes an event it has already counted by its ID. The SSE endpoints use plain `XREAD` (no consumer group) since they're just tailing the stream for display.

At-least-once has one visible effect. The engine stores an alert first and acknowledges the event after that. If it dies in between, it gets the event again after the restart, with empty windows. A rule that fires on a single event, like the bundled one for privilege escalation, then raises its alert a second time. The other way around, the alert could get lost, which is worse.

Trade-off: this setup runs a single Redis server, and the stream holds only about 10,000 entries. A production SIEM would need something that can buffer hours of logs.

### Event Time over Arrival Time

The engine could use its own clock, which is simpler. It would also be wrong whenever events don't arrive the moment they happen, for example after a network problem, and the rule test couldn't work: yesterday's events, replayed within a second, would look like one giant burst.

Trade-off: the engine has to trust the timestamps of its sources. `normalize()` limits the damage of a clock that is ahead by counting future events as happening now. It can't do that for a clock that is behind, because an old time may well be true.

### JWT over Sessions

The token proves who the user is, so there's no session table to maintain. The frontend stores it with Zustand (persisted to localStorage via the `persist` middleware in `frontend/src/core/stores/auth.store.ts`).

The `endpoint()` decorator still loads the account from MongoDB on every request. That costs one query, and it means that deactivating a user or changing their role takes effect at once.

Trade-off: a single token can't be revoked. If one is stolen, it works until it expires or the whole account is deactivated, and changing the password doesn't end sessions that already exist.

### Pydantic for Request Validation

Every endpoint that takes a body or query parameters validates them through a Pydantic schema via the `@S` decorator. This catches bad data at the boundary, before it reaches controller logic, and the answer names each wrong field. The rule schemas are particularly interesting: `RuleCreateRequest` uses a `@model_validator` that validates the conditions according to the `rule_type`.

Trade-off: Pydantic adds a layer of indirection. The valid shape of a request is defined in `schemas/`, away from the route that uses it.

## Error Handling Strategy

### Error Hierarchy

```
backend/app/core/errors.py

AppError (500)
├── NotFoundError (404)
├── ValidationError (422, includes field-level details)
├── AuthenticationError (401)
├── ForbiddenError (403)
└── ConflictError (409)
```

All custom errors extend `AppError`, which carries a `status_code` and `message`. `register_error_handlers()` attaches one handler for all of them, so every error has the same shape: `{"error": "ErrorClassName", "message": "..."}`, plus `details` for validation errors. A second handler does the same for the errors Flask raises itself, such as 404 for an unknown path or 413 for a request that is too large.

The `endpoint()` decorator adds a catch-all for unexpected exceptions. It logs the traceback via structlog and returns a generic 500. This prevents stack traces from leaking to the client.

The engine has its own strategy. A rule that can't be evaluated is logged and left out until the rules are loaded again, so it never stops the others. Any other failure, like a lost database connection, stops the current batch. The engine waits a second and then starts over with the events it hasn't acknowledged. After that it publishes the events that were stored while Redis was away.

### Databases That Don't Answer

A server that was stopped usually refuses a connection at once. One that hangs says nothing, and without a limit every request would hang with it. So every wait has an end:

```
Redis     accept a connection         3 seconds   DATABASE_TIMEOUT_SECONDS
          answer a command            3 seconds   DATABASE_TIMEOUT_SECONDS
          new messages in a stream    2 seconds   STREAM_BLOCK_MS, SSE_BLOCK_MS
MongoDB   be found                    3 seconds   DATABASE_TIMEOUT_SECONDS
          finish an operation        25 seconds   MONGO_QUERY_SECONDS
          answer the health check     3 seconds   DATABASE_TIMEOUT_SECONDS
```

MongoDB gets more time for its work, because a query over millions of events may really need it. It's still less than the 30 seconds nginx waits for the backend (`proxy_read_timeout`), so the backend gets to answer before nginx sends an error page of its own. The limits for Redis come from `redis_options()` in `backend/app/extensions.py`, for the main client as well as for the rate limiter, which has a connection of its own.

While Redis hangs, an event is still accepted, but it takes six seconds: the rate limiter waits for three, gives up, and lets the request pass, and publishing waits for another three. While MongoDB hangs, the backend answers with a 500 after 25 seconds. Both work again as soon as the database does, without a restart.

### Frontend Error Handling

The frontend mirrors this with `ApiError` in `frontend/src/core/lib/errors.ts`. The Axios response interceptor turns HTTP errors into `ApiError` instances with a code like `AUTHENTICATION_ERROR` or `VALIDATION_ERROR` and the message the server wrote. A 401 on a request that carried a token means the session is over, so the interceptor signs the user out. The query cache shows a toast when a background refresh fails.

## Extensibility

### Adding a New Log Source Type

You don't need a new type to store or detect anything. An unknown source type is stored as `generic`, and rules can use every field it sends. A type of its own is worth it for a proper `normalized` section and a filter in the log viewer:

1. Add the source type to the `SourceType` enum in `backend/app/models/LogEvent.py`
2. Write a normalizer function in `backend/app/engine/normalizer.py`. This is the one for DNS:

```python
@_register(SourceType.DNS)
def _normalize_dns(raw: dict[str, Any]) -> dict[str, Any]:
    ...
    return {
        "query": raw.get("query"),
        "query_type": raw.get("query_type"),
        "response": raw.get("response"),
        "response_code": raw.get("response_code"),
    }
```

3. Optionally add severity patterns in `backend/app/engine/severity.py`
4. Add the type to `SOURCE_OPTIONS` in `frontend/src/routes/logs/index.tsx` and to `SourceType` in `frontend/src/api/types/common.types.ts`

### Adding a New Correlation Rule Type

1. Add the type to the `RuleType` enum in `backend/app/models/CorrelationRule.py`
2. Add a Pydantic schema for its conditions in `backend/app/schemas/rule.py` and register it in `CONDITION_SCHEMAS`
3. Write two functions in `backend/app/engine/correlation.py`. The first gets the conditions and the fields of an event and returns its marks, which are what the window should remember about it, or `None` if the rule doesn't care about the event. The second gets the conditions, the window, and the entry that was just added, and returns the matched entries, or `None`. These are the two for aggregations:

```python
def _mark_value(
    conditions: Conditions,
    fields: dict[str,
                 Any],
) -> tuple[Mark,
           ...] | None:
    ...
    if not _matches(fields, conditions["event_filter"]):
        return None
    value = _as_text(fields.get(conditions["aggregation_field"]))
    return () if value is None else (value,
                                     )
...
def _distinct_met(
    conditions: Conditions,
    window: Window,
    _latest: WindowEntry,
) -> list[WindowEntry] | None:
    ...
    return window.entries if len(window.tally) >= conditions["threshold"] else None
```

4. Register the pair as a `RuleLogic` in the `LOGIC` dict
5. Add the type to `RuleType` in `frontend/src/api/types/common.types.ts`, and the option and a template to the form in `frontend/src/routes/rules/index.tsx`

The marks are all that a window knows about an event besides its time and ID, so whatever the second function needs has to be in them. If it can work with `window.tally`, which says how many events carry each mark, it stays fast however full the window is.

The rule test works for the new type without further changes, because it uses the same `evaluate_rule()`.

### Adding a New API Endpoint

1. Create or update a schema in `backend/app/schemas/`
2. Write the controller function in `backend/app/controllers/`
3. Add the route in `backend/app/routes/` with the decorator stack
4. Add the endpoint path to `frontend/src/config.ts`
5. Add the frontend hook in `frontend/src/api/hooks/`

## Limitations

**One engine.** The web workers can be scaled, the engine can't. Its windows live in memory, so a second one would only see part of the events. Fixing this would require splitting the events so that everything belonging to one group reaches the same engine.

**Windows start empty after a restart.** The engine gets back the events it hadn't acknowledged, but not the windows it had built up. A brute force attack that stood at nine attempts needs ten new ones. The same goes for a single rule when its conditions change.

**The stream is a short buffer.** If the engine is down while more than about 10,000 events arrive, Redis drops the oldest before the engine has read them. They're still in MongoDB, and a rule test covers them, but they won't raise an alert.

**Late events have limits.** An event that is older than the window of its group isn't counted once the group has newer events. That can happen when a log source was offline for hours. It can also happen after a long outage of Redis, because the engine publishes at most 1,000 waiting events per minute and new events don't wait for them. A rule test finds those events, because it replays everything in order. Late events from before an alert are ignored as well for as long as its window exists, so none of them can raise the same alert again.

**No event deduplication at the door.** If a log source sends the same event twice, for example after a network timeout, it's stored twice with two IDs and counts twice. A production system would let the source provide an ID or hash the raw event.

**No log retention policy.** Events accumulate in MongoDB forever, and the dashboard aggregations slow down as the collection grows. A TTL index on `timestamp` or a periodic cleanup job would fix this.

## Key Files Reference

Backend core:
- `backend/app/__init__.py` - Application factory
- `backend/app/cli.py` - The engine command and admin creation
- `backend/app/config.py` - All settings via Pydantic
- `backend/app/core/auth.py` - JWT and password operations
- `backend/app/core/streaming.py` - Redis Streams and SSE
- `backend/app/core/decorators/` - endpoint, S, R decorator stack
- `backend/app/engine/pipeline.py` - The path every event takes
- `backend/app/engine/normalizer.py` - Log normalization registry
- `backend/app/engine/severity.py` - Severity classification
- `backend/app/engine/correlation.py` - Rule evaluation and the engine loop
- `backend/app/engine/default_rules.yml` - The six default rules
- `backend/app/scenarios/runner.py` - Scenario playback
- `backend/tests/` - The intended behavior, one test name at a time

Frontend core:
- `frontend/src/config.ts` - API endpoints, query keys, routes
- `frontend/src/core/lib/api.ts` - Axios client with interceptors
- `frontend/src/core/lib/sse.ts` - Reads event streams with fetch
- `frontend/src/core/stores/auth.store.ts` - Auth state with persistence
- `frontend/src/core/stores/stream.store.ts` - Whether the live streams are connected
- `frontend/src/api/hooks/useEventStream.ts` - Turns live events into toasts and refreshes

Infrastructure:
- `dev.compose.yml` - Development Docker setup
- `compose.yml` - Production Docker setup
- `conf/nginx/nginx.prod.conf` - nginx main config with the rate limit zones
- `conf/nginx/prod.nginx` - Production server block with the stream location

## Next Steps

Now that you understand the architecture:
1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for a code-level walkthrough
2. Try adding a normalizer for a new source type and see the registry pattern in action
