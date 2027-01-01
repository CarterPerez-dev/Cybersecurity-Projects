<!-- ©AngelaMos | 2026 -->
<!-- 03-IMPLEMENTATION.md -->

# Implementation Walkthrough

This document walks through the code of the SIEM dashboard. We'll trace how a log event enters the system, gets normalized, classified, stored, published to a stream, checked against rules, and shown as an alert in the browser. After that come authentication, the live streams, scenario playback, and the frontend.

The excerpts are copied from the source. A line with `...` marks where something was left out, usually a docstring. Python paths are relative to `backend/`, TypeScript paths to `frontend/`.

If you haven't read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) yet, do that first. This document assumes you know the components and how data flows between them.

## Application Bootstrap

### The Factory Pattern

`app/__init__.py` contains `create_app()`, the Flask application factory:

```python
def create_app() -> Flask:
    ...
    from app.core.logs import configure_logging
    configure_logging()

    app = Flask(__name__)
    app.config.from_mapping(
        ...
        MAX_CONTENT_LENGTH = settings.MAX_REQUEST_BYTES,
    )

    # nginx is the only hop in front of this app and replaces the header,
    # so the one address in it is the client's and rate limits are per client
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for = 1)  # type: ignore[method-assign]

    CORS(app, origins = settings.CORS_ORIGINS)

    from app.extensions import check_connections, init_mongo, init_redis
    init_mongo(app)
    init_redis(app)

    from app.core.errors import register_error_handlers
    register_error_handlers(app)

    from app.core.rate_limiting import init_limiter, limiter
    init_limiter(app)

    from app.routes import register_blueprints
    register_blueprints(app)

    from app.cli import register_cli
    register_cli(app)
    ...
    return app
```

Three things to notice.

`ProxyFix` matters more than it looks. Without it, every request seems to come from nginx, and all visitors share one rate limit. With `x_for = 1` it takes exactly one address from the `X-Forwarded-For` header, the one nginx wrote.

Most imports sit inside the function. Python runs `app/__init__.py` whenever any module of the package is imported, so with all imports at the top, a script that only wants `app.config` would load the whole application.

And the factory starts no threads of its own. A web worker only answers requests. There's a test for that, `test_a_web_process_leaves_detection_and_scenarios_alone` in `tests/test_engine.py`. With a detection thread in every worker, each would see only part of the events, and you wouldn't notice until an alert is missing.

### Configuration

`app/config.py` uses Pydantic's `BaseSettings` to read the configuration from environment variables:

```python
class Settings(BaseSettings):
    ...
    model_config = SettingsConfigDict(
        env_file = ".env",
        env_file_encoding = "utf-8",
        case_sensitive = False,
        extra = "ignore",
        hide_input_in_errors = True,
    )

    MONGO_URI: str = "mongodb://mongo:27017/siem"

    REDIS_URL: str = "redis://redis:6379/0"

    DATABASE_TIMEOUT_SECONDS: float = 3.0
    REDIS_RETRY_SECONDS: float = 2.0
    MONGO_QUERY_SECONDS: float = 20.0
    MONGO_INDEX_SECONDS: float = 600.0

    SECRET_KEY: str = INSECURE_SECRET_KEY
    ...
    CORRELATION_COOLDOWN_SECONDS: int = 300
    CORRELATION_RULE_CACHE_SECONDS: int = 30
    CORRELATION_SWEEP_SECONDS: int = 60
```

The type annotations do real work: Pydantic converts the text from the environment, and a value that doesn't fit stops the process at startup with a clear message. `hide_input_in_errors` keeps the values out of that message, because one of them is the secret key.

A default that works everywhere would be dangerous for that key, so a validator checks it:

```python
    @model_validator(mode = "after")
    def require_a_real_secret_key(self) -> Self:
        ...
        is_published = "change-me" in self.SECRET_KEY
        is_short = len(self.SECRET_KEY) < SECRET_KEY_MIN_LENGTH
        if not self.DEBUG and (is_published or is_short):
            raise ValueError(
                "Set SECRET_KEY to a random value of at least "
                f"{SECRET_KEY_MIN_LENGTH} characters, for example the output "
                "of: openssl rand -hex 32"
            )
        return self
```

Anyone who knows the key can sign a token for any account. A warning in the log wouldn't be enough here, because nobody reads the log of a system that seems to work. A process that refuses to start gets fixed.

A second validator checks that three settings fit together:

```python
    @model_validator(mode = "after")
    def require_reads_that_end_in_time(self) -> Self:
        ...
        longest = max(self.STREAM_BLOCK_MS, self.SSE_BLOCK_MS) / 1000
        if longest >= self.DATABASE_TIMEOUT_SECONDS:
            raise ValueError(
                "STREAM_BLOCK_MS and SSE_BLOCK_MS have to be shorter than "
                "DATABASE_TIMEOUT_SECONDS"
            )
        return self
```

Whoever reads a stream waits for new messages, and every answer from Redis has a time limit. If the wait lasted as long as the limit, a stream in which nothing happens would look like a server that hangs. Somebody who changes one of these numbers won't think of the others, so the code does.

A third one, `require_a_database_name()`, refuses a `MONGO_URI` that doesn't name a database. MongoEngine would use one called `test` then, and you'd look for your events in the wrong place.

The last line of the file, `settings = Settings()`, creates the one instance that all other modules import.

### Extensions

`app/extensions.py` connects MongoEngine and creates the Redis client:

```python
def init_mongo(app: Flask) -> None:
    ...
    limit = int(settings.DATABASE_TIMEOUT_SECONDS * 1000)
    connect(
        host = app.config["MONGO_URI"],
        alias = "default",
        tz_aware = True,
        serverSelectionTimeoutMS = limit,
        timeoutMS = limit,
    )
```

```python
def init_redis(app: Flask) -> None:
    ...
    global _redis_client
    _redis_client = redis.from_url(
        app.config["REDIS_URL"],
        decode_responses = True,
        **redis_options(),
    )
```

Two of these parameters prevent a class of bugs. MongoDB stores times in UTC, and with `tz_aware = True` they come back with an offset. Without it the API would return times without one, and every browser would read them as local time. `decode_responses = True` makes Redis return strings instead of bytes.

All the others limit how long to wait. The dangerous database isn't the one that refuses a connection, because that's noticed quickly. It's the one that hangs, since it says nothing, and every request that asks it would hang too.

`timeoutMS` is the limit for a whole operation on MongoDB, from finding the server to the last byte of the answer. Watch out for the second one. `serverSelectionTimeoutMS` looks like the setting for a server that is gone, but inside an operation PyMongo ignores it as soon as `timeoutMS` is set. If you raise `timeoutMS` for the sake of slow queries, you also wait that much longer for a server that isn't there. It only counts for the few questions PyMongo asks outside of an operation, and those need a limit too.

So the limit of the connection is the short one, and code that needs longer says so:

```python
                _resolve_auth(effective_auth)
                if roles is not None:
                    _enforce_roles(roles)
                budget = settings.MONGO_QUERY_SECONDS if effective_auth else None
                with pymongo.timeout(budget):
                    return fn(*args, **kwargs)
```

This is the heart of the `endpoint()` decorator in `app/core/decorators/endpoint.py`. Loading the account has three seconds, which is plenty for one document. Everything the route asks after that shares 20 seconds, because a query over many events may really take a while. By then MongoDB has just answered, so the long limit never goes to a server that is gone. `test_every_request_notices_a_missing_database_in_time` in `tests/test_outages.py` measures that with a closed port and with a listener that never says a word.

Neither `init_mongo()` nor `init_redis()` waits for a connection. A web process can start before its databases do, and `/health` tells you whether they answer.

### When Redis Is Away

For Redis, a number isn't enough. redis-py has time limits for connecting and for answers, but both begin when it knows the address of the server, and finding that out can take the longest. A container that was stopped has no address any more, and a slow name server needs many seconds to say so. `socket.getaddrinfo()` has no limit, and nothing can interrupt it. So the app has a connection class of its own in `app/extensions.py`, which leaves that work to a thread:

```python
    def _connect(self) -> socket.socket:
        ...
        attempt: Future[socket.socket] = Future()
        threading.Thread(target = self._try, args = [attempt], daemon = True).start()
        with _on_the_clock() as seconds:
            try:
                return attempt.result(seconds)
            except TimeoutError:
                attempt.add_done_callback(_hang_up)
                raise
```

The thread finds the server and connects to it. The request waits for the result, but for three seconds at most, and then goes on without it. If the thread still makes a connection in the end, `_hang_up()` closes it, because nobody is there to use it.

Where do the `seconds` come from? A request talks to Redis several times, for example eight times when its connections are new. If each answer had three seconds, a Redis that needs two for every one of them would keep the limit and still hold up the request for 16. So the time is counted for the request as a whole:

```python
@contextmanager
def _on_the_clock() -> Iterator[float]:
    ...
    waited = g.get("waited_for_redis", 0.0) if has_request_context() else 0.0
    began = time.monotonic()
    try:
        yield max(settings.DATABASE_TIMEOUT_SECONDS - waited, SHORTEST_WAIT)
    finally:
        if has_request_context():
            g.waited_for_redis = waited + time.monotonic() - began
```

`flask.g` belongs to one request. `read_response()` of the same class uses the clock too, and sets what is left as the timeout of the socket before it waits for an answer. The engine and the live streams have no request, so each of their answers has the full three seconds. They wait for new messages all day long, and that must not add up.

That limits one request. But a hundred requests would each find out for themselves. So before anybody waits, the connection asks whether somebody already knows:

```python
    def connect(self) -> None:
        ...
        if redis_watch.is_away:
            raise RedisConnectionError("Redis is away")
        try:
            super().connect()
        except (RedisConnectionError, RedisTimeoutError) as exc:
            redis_watch.report(exc)
            raise
```

redis-py calls `connect()` before every command, also when the connection is open already. `redis_watch` is the one object in each process that remembers whether Redis was there a moment ago. It hears about every connection that couldn't be made, and from `read_response()` about every answer that didn't come. With the first report, somebody starts to look for Redis:

```python
    def report(self, error: RedisError) -> None:
        ...
        with self._lock:
            if self.is_away:
                return
            logger.warning("redis_lost", error = str(error))
            questions = QUESTIONS_OF_A_REQUEST if has_request_context() else 1
            threading.Thread(
                target = self._look,
                args = [questions],
                daemon = True,
            ).start()
            self.is_away = True

    def _look(self, questions: int) -> None:
        ...
        while not self._answers(questions):
            time.sleep(settings.REDIS_RETRY_SECONDS)
        with self._lock:
            self.is_away = False
            logger.info("redis_back")
```

Nobody waits for this thread, so it may take its time. It asks over an ordinary connection, because one of its own kind would refuse. The lock makes sure that a hundred requests that fail together start one search and write one line.

When is Redis back? The first answer doesn't prove much. Take a Redis that needs half a second for each one. It answers a single question in time. But a request whose connections are new needs seven answers or more, runs out of its three seconds, and loses Redis again. The log would say `redis_lost` and `redis_back` in turn, several times a minute, and each time somebody has waited for nothing. So if it was a request that lost Redis, the thread asks as much as a request does, and all the answers together have to come within three seconds. Outside of a request, every answer has three seconds of its own, so the engine gets along with a slow Redis. There one question is enough, because a Redis that's only slow must not stop the detection.

All of this sits below everybody who uses Redis, so nobody has to think of it: the pipeline, the streams, `/health`, the engine, and the rate limiter, which has a client of its own. `redis_options()` gives the class to both clients:

```python
    is_encrypted = settings.REDIS_URL.startswith("rediss:")
    return {
        "connection_class": WatchedSSLConnection if is_encrypted else WatchedConnection,
        **_time_limits(),
    }
```

Nothing is tried twice. A restart of Redis breaks all open connections, but the pool of redis-py notices that before it sends a command, and replaces them. `test_only_one_request_waits_for_a_redis_that_nobody_can_find` in `tests/test_outages.py` goes through every kind of request with a name server that needs ten seconds, and `test_all_commands_of_a_request_share_one_time_limit` asks a server that is slow with every answer.

The rate limiter is where a missing Redis would hurt the most. Without a limit, a password can be guessed as fast as the network allows. So `SteadyStorage` in `app/core/rate_limiting.py` counts in the memory of its process if Redis fails:

```python
    def count(storage: SteadyStorage, *args: Any, **options: Any) -> Any:
        try:
            counted = getattr(RedisStorage, method)(storage, *args, **options)
        except RedisError as exc:
            storage.outage.failed(exc)
            return getattr(storage.own_memory, method)(*args, **options)
        storage.outage.worked()
        return counted
```

Flask-Limiter has a fallback of its own, but it changes over once for everybody, and the requests that are under way at that moment pass without being counted. Here every count decides for itself. `test_sign_ins_stay_limited_while_redis_is_gone` sends 30 at once and lets exactly ten through.

A missing server isn't the only reason. Redis may still be loading its data after a restart, or have no memory left. Then it's there and answers with an error. `storage.outage` is an `Outage`, which you'll meet again where events are published, and in the engine. It writes one line when the counting moves into memory, `limits_per_process` with the reason, and one when it moves back, `limits_shared`. The methods that only read, for example how many requests somebody has left, follow the last count. A Redis without memory refuses to count but still answers questions, and it would say that nobody has sent anything.

### Starting the Engine

The engine is a Flask CLI command in `app/cli.py`:

```python
@engine_cli.command("run")
def run_engine() -> None:
    ...
    stop = threading.Event()
    for received in (signal.SIGTERM, signal.SIGINT):
        signal.signal(received, lambda *_: stop.set())

    _tidy_up(stop)
    threading.Thread(
        target = watch,
        args = (stop,
                ),
        name = "scenario-watcher",
        daemon = True,
    ).start()
    CorrelationEngine(stop).run()
    logger.info("engine_stopped")
```

`flask engine run` goes through the same `create_app()` as the web process, so both have the same configuration and connections.

The `stop` event is how everything ends cleanly. `docker stop` sends SIGTERM, the handler sets the event, and every loop in the engine checks it. The correlation engine finishes the batch it's working on before it leaves.

Before the loops start, `_tidy_up()` gets the database ready:

```python
    outage = Outage("correlation_interrupted", "correlation_resumed")
    while not stop.is_set():
        try:
            if install_default_rules():
                logger.info("default_rules_installed")
            abandoned = ScenarioRun.stop_abandoned()
        except (PyMongoError, OperationError) as exc:
            outage.failed(exc)
            stop.wait(settings.CORRELATION_ERROR_BACKOFF_SECONDS)
        else:
            outage.worked()
            logger.info("engine_started", abandoned_runs = abandoned)
            return
```

Both steps need MongoDB, and nobody promises that it's there. Compose waits for healthy databases when you start the stack, but Docker doesn't when it brings the containers back after a reboot. An engine that gave up would be restarted again and again, and leave a traceback of a hundred lines each time. This one waits, and the log says so with the same two lines as for an outage later on. "The Main Loop" below has more about them.

`stop_abandoned()` closes scenario runs that an earlier engine was playing when it ended. The rules come from here:

```python
def install_default_rules() -> bool:
    ...
    installed = get_db()[INSTALLED]
    if installed.find_one({"_id": MARKER}) is not None:
        return False

    for definition in yaml.safe_load(DEFAULT_RULES.read_text()):
        rule = RuleCreateRequest.model_validate(definition)
        with contextlib.suppress(ConflictError):
            CorrelationRule(**rule.model_dump()).save()  # type: ignore[no-untyped-call]
    installed.insert_one({"_id": MARKER, "installed_at": datetime.now(UTC)})
    return True
```

This is `app/engine/defaults.py`. The obvious way would be to add the rules whenever the collection is empty or one of them is missing. Then a rule you deleted because it was too noisy would come back with the next restart. The marker document records that the installation happened once, whatever you did with the rules since.

The marker is written last for a reason. If the engine stops after the third rule, there's no marker yet, and the next start goes through the list again. `suppress(ConflictError)` skips the rules that are already there. It also leaves a rule of your own alone if it happens to have the same name.

The definitions in `default_rules.yml` go through `RuleCreateRequest`, the same schema the API uses, so a mistake in the file can't put a broken rule into the database.

## Log Ingestion Pipeline

This is the core pipeline. A raw event enters via HTTP POST, gets checked, transformed, stored, and published. Let's trace the full path.

### Step 1: HTTP Entry Point

`app/routes/logs.py` defines the ingestion endpoint:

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

Each decorator has a specific job. `@limiter.limit` replaces the default of 200 requests per minute with 600, because a log source is busier than a person. `@endpoint(auth_required = False)` lets requests without a token through. `@S(LogIngestRequest)` validates the body. `@R(status = 201)` turns the returned document into JSON and sets the status code. The route itself is one line of delegation.

The endpoint is open on purpose, so that a firewall or a server can ship logs without a user account. In a real deployment you'd give each source a key of its own. [04-CHALLENGES.md](./04-CHALLENGES.md) has a challenge for that.

### Step 2: Schema Validation

`app/schemas/log_event.py` defines what a valid event looks like:

```python
ShortText = Annotated[str, Field(max_length = 256)]
Port = Annotated[int, Field(ge = 0, le = 65_535)]


class LogIngestRequest(Body):
    ...
    source_type: ShortText
    timestamp: datetime | None = None
    event_type: ShortText | None = None
    source_ip: ShortText | None = None
    ...
    message: str | None = None
    metadata: dict[str, Any] | None = None

    model_config = ConfigDict(extra = "allow")
```

Only `source_type` is required, because different sources know different things. A firewall log has `source_ip` and `dest_ip` but no `username`. And `extra = "allow"` accepts fields that aren't listed at all. A DNS event brings its `query`, a proxy its `url`, and an unknown product whatever it likes.

That's an exception. `Body` is the base class of every JSON body in the API, in `app/schemas/common.py`, and it says `extra = "forbid"`. Somebody who sends `{"enabeld": false}` to switch off a rule should hear about the mistake, and not get a 200 for a change that never happened.

`source_type` is a plain string and not limited to the known types. An unknown one is accepted and stored as `generic` later. Losing an event because of an unexpected label would be worse than storing it with less structure.

The length limits are there because the endpoint takes events from anyone. These fields have an index and appear in every list, so each of them should stay a name or an address.

The fields nobody listed need a check too, because JSON can express things that can't be stored, or that can't be given back. `Body` has a validator for that, `require_storable()`. It runs before all others, and it passes the whole event to this function:

```python
def _check_storable(value: Any, depth: int = 0) -> None:
    ...
    if depth > MAX_DEPTH:
        raise ValueError(f"nested more than {MAX_DEPTH} levels deep")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("contains a number that is not finite")
    if isinstance(value, int) and not -MAX_INTEGER <= value <= MAX_INTEGER:
        raise ValueError("contains a number that does not fit into 64 bits")
    if isinstance(value, str):
        try:
            value.encode()
        except UnicodeEncodeError as exc:
            raise ValueError("contains text that is not valid Unicode") from exc
    elif isinstance(value, dict):
        for name, item in value.items():
            _check_storable(require_plain_name(name), depth)
            _check_storable(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_storable(item, depth + 1)
```

MongoDB supports 100 levels of nesting, and 64 KB of JSON has room for thousands. And JSON can contain half a character: `"\ud800"` is the first part of a pair, and without the second part it isn't valid text. A whole number can have any size in JSON and in Python, and MongoDB stops at 64 bits. Python reads all three without a complaint, so without this function the error would only show up while storing the event, as a 500 that tells the sender nothing.

Numbers with a decimal point are trickier, because nothing fails when you store them. `1e999` is valid JSON, but it's too large for a float. Python reads it as infinity and writes it back as `Infinity`, which JSON doesn't have. A browser can't read an answer that contains it, so one such event would make every list it appears in unreadable, with all the good events in it.

`require_plain_name()` refuses names that begin with `$`, at any depth. MongoDB keeps those for itself, and Step 6 shows what one of them can do. It also refuses names with a null character, where MongoDB would see the end of the name.

Then there's the time:

```python
    @field_validator("timestamp")
    @classmethod
    def settle_timestamp(cls, value: datetime | None) -> datetime | None:
        ...
        if value is None:
            return None
        aware = value if value.tzinfo else value.replace(tzinfo = UTC)
        try:
            return aware.astimezone(UTC)
        except OverflowError as exc:
            raise ValueError("this time does not exist in UTC") from exc
```

Pydantic already accepts ISO 8601 text and Unix timestamps. The validator turns all of them into UTC, and a time without an offset counts as UTC. The `except` covers the two ends of the calendar. The first minutes of the year 1 in a time zone ahead of UTC still belong to the year before in UTC, and Python has no such year.

A time in the future passes this step. Step 4 takes care of it.

### Step 3: Controller and Pipeline

The controller in `app/controllers/log_ctrl.py` hands the event over:

```python
def ingest_log() -> LogEvent:
    ...
    return store_event(g.validated.model_dump(exclude_none = True))
```

`exclude_none` leaves out the fields the source didn't fill. There's no error to handle here, because an event that passed Step 2 can be stored.

The real work is in `app/engine/pipeline.py`:

```python
def store_event(raw: dict[str, Any], scenario_run_id: Any = None) -> LogEvent:
    ...
    fields = normalize(raw)
    event = LogEvent.create_event(
        **fields,
        severity = classify(fields),
        scenario_run_id = scenario_run_id,
    )
    if not publish_event(settings.LOG_STREAM_KEY, event.summary()):
        event.update(is_waiting = True)
    return event
```

Normalize, classify, store, publish. The scenario player calls the same function, so a simulated attack is treated exactly like a real one. If it had a pipeline of its own, a rule that works on the playbooks could still fail on real events.

The order matters. The event is in MongoDB before anybody hears about it, so whoever gets the message from the stream can load the full event.

The `if` decides what happens while Redis is away. The event is stored, so for its sender the job is done. An error would only make it send the event again, and then it would be stored twice. So the answer is still a 201, the event is marked as waiting, and the engine publishes it later:

```python
def publish_waiting_events() -> int:
    ...
    waiting = LogEvent.objects(is_waiting = True).order_by("timestamp")  # type: ignore[no-untyped-call]
    published = 0
    with pymongo.timeout(settings.MONGO_QUERY_SECONDS):
        for event in waiting.only(*STREAM_FIELDS).limit(settings.STREAM_CATCH_UP_COUNT):
            if not publish_event(settings.LOG_STREAM_KEY, event.summary()):
                break
            event.update(unset__is_waiting = True)
            published += 1
    return published
```

`only()` loads the fields that go into the message and leaves the rest of the event in MongoDB. After a long outage, a lot of events may be waiting, and MongoDB needs time to find the oldest of them. That's why this function asks for more than the usual three seconds.

If Redis fails again in the middle of this loop, the loop ends, and the events that are left keep their mark. An event loses its mark only after it was published. In the worst case it's published twice, and a sliding window counts it once.

### Step 4: Normalization

`app/engine/normalizer.py` transforms raw events into a consistent structure. The registry pattern here is worth studying:

```python
NORMALIZERS: dict[str, NormalizerFn] = {}


def _register(source_type: SourceType) -> Callable[[NormalizerFn], NormalizerFn]:
    ...
    def decorator(fn: NormalizerFn) -> NormalizerFn:
        NORMALIZERS[source_type.value] = fn
        return fn

    return decorator
```

Each source type gets its own normalizer function:

```python
@_register(SourceType.FIREWALL)
def _normalize_firewall(raw: dict[str, Any]) -> dict[str, Any]:
    ...
    return {
        "action": raw.get("action"),
        "protocol": raw.get("protocol"),
        "bytes_sent": raw.get("bytes_sent"),
        "bytes_received": raw.get("bytes_received"),
        "rule_name": raw.get("rule_name"),
    }
```

The dispatch function ties it together:

```python
def normalize(raw: dict[str, Any]) -> dict[str, Any]:
    ...
    source_type = raw.get("source_type")
    if source_type not in NORMALIZERS:
        source_type = SourceType.GENERIC
    specific = NORMALIZERS[source_type](raw)
    now = datetime.now(UTC)
    return {
        **{
            field: raw.get(field)
            for field in COMMON_FIELDS
        },
        "timestamp": min(raw.get("timestamp") or now,
                         now),
        "source_type": source_type,
        "metadata": raw.get("metadata") or {},
        "raw": raw,
        "normalized": {
            k: v
            for k, v in specific.items()
            if v is not None
        },
    }
```

This pattern makes adding log sources easy. Write a function, decorate it, and the dispatcher finds it in the dict. There's no if/elif chain to extend.

The result has the fields of a `LogEvent` document, which is why `store_event()` can pass it on with `**fields`. For an unknown source type, the event is stored as `generic`, and what the source called itself stays readable in `raw["source_type"]`.

`min(...)` is where the future ends. An event without a time happened now, and so did one that claims to come from next year. Why that matters will be clear once you've seen the sliding windows. The time the source claimed isn't lost: it's still in `raw["timestamp"]`.

### Step 5: Severity Classification

`app/engine/severity.py` assigns a severity level to each event:

```python
EVENT_TYPE_SEVERITY = {
    "c2_communication": Severity.HIGH,
    "firewall_deny": Severity.MEDIUM,
    "ids_alert": Severity.MEDIUM,
}


def classify(normalized: dict[str, Any]) -> str:
    ...
    by_type = EVENT_TYPE_SEVERITY.get(normalized.get("event_type", ""))
    searchable = _build_searchable_text(normalized)

    for severity, patterns in SEVERITY_TIERS:
        if severity == by_type:
            return severity
        if any(pattern.search(searchable) for pattern in patterns):
            return severity

    return Severity.INFO
```

The loop goes through the levels from critical down to low and stops at the first one that fits. The patterns are compiled once when the module is loaded:

```python
CRITICAL_PATTERNS = [
    re.compile(r"privilege.?escalat",
               re.IGNORECASE),
    re.compile(r"root.?compromise",
               re.IGNORECASE),
    re.compile(r"data.?exfiltrat",
               re.IGNORECASE),
```

The text comes from the event type, the message, the signature name, the classification, and the command line. So a `process_execution` event whose message mentions "lateral movement" is rated high, although the event type says nothing.

Most event types need no entry of their own, because their name is part of the text and a pattern knows it: `login_failure` is `medium`, and `privilege_escalation` is `critical`. The dict is for the three whose name matches nothing. For them it's a lower limit. An `ids_alert` with a harmless signature stops the loop at `medium`, but one whose signature mentions malware never gets that far, because the loop comes to `high` first. A dict that was asked before the loop would rate both the same.

The default of `info` is deliberate. Most events in a production environment are routine. And remember that severity only labels events. Whether there's an alert is up to the rules.

### Step 6: Storing the Event

`LogEvent.create_event()` saves the document. Most of its fields hold one value of a known type. But `raw`, `normalized`, and `metadata` hold what the source sent, and in `raw` and `metadata` the source also picked the names. All three have a type of their own, from `app/models/Base.py`:

```python
class JSONField(DictField):  # type: ignore[misc]
    ...
    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.set_auto_dereferencing(False)

    def set_auto_dereferencing(self, _value: bool) -> None:
        ...
        super().set_auto_dereferencing(False)
```

MongoEngine's own `DictField` can do more than hold a dict. It can contain other documents, and it recognizes them by the keys `_cls` and `_ref`. As soon as you read the field, `{"_cls": "User"}` turns into a `User` object, and a name that doesn't exist raises an error. For data the application wrote itself, that's convenient.

An event is written by somebody else. With a plain `DictField`, anyone could send one that contains a field named `_cls`, without an account. It would be stored without a problem, and from then on every list that contains it would fail with a 500, for everybody, until somebody deletes it by hand.

`set_auto_dereferencing(False)` turns the feature off, and the override keeps it off. Calling it in the constructor isn't enough, because MongoEngine switches it back on for every field when it loads a document. The test `test_names_our_database_library_reserves_are_only_data` sends such events and reads them back.

The conditions of a rule are a `JSONField` too. A rule that filters by `_cls` may be a strange one, but it must not keep the engine from loading all the others.

This isn't about MongoEngine alone. PyMongo, one layer below, does the same with `$ref` and `$id`: a dict that has both comes back from the database as a `DBRef`, a reference to another document, and JSON has no form for that. No field type can prevent it, because it happens before MongoEngine sees the data. That's why `require_plain_name()` refuses such names at the door, in events and in the conditions of a rule. `serialize_value()` in `app/core/serialization.py` turns a reference back into a dict, for events that an older version let in.

Names from outside meet a lot of code on their way, and sooner or later one of them means something to somebody. When you add a library that touches such data, find out which names it treats as special.

### Step 7: Publishing to the Redis Stream

`app/core/streaming.py` handles everything around Redis Streams. Publishing is one command:

```python
def publish_event(stream_key: str, data: dict[str, Any]) -> bool:
    ...
    short = {
        name: value[: settings.STREAM_TEXT_LENGTH] if isinstance(value,
                                                                 str) else value
        for name, value in data.items()
    }
    try:
        get_redis().xadd(
            stream_key,
            {PAYLOAD: json.dumps(short,
                                 ensure_ascii = False)},
            maxlen = settings.STREAM_MAXLEN,
            approximate = True,
        )
    except RedisError as exc:
        publishing.failed(exc)
        return False
    publishing.worked()
    return True
```

The data goes into a single field as JSON. Redis Stream fields can only hold strings, so this keeps numbers and missing values intact without a conversion for each field.

`maxlen` keeps the stream from growing without bound. With `approximate = True`, Redis removes old entries in blocks when that's cheap, so the stream may be slightly longer than 10,000 entries for a while.

But `maxlen` counts messages, and the memory of Redis is measured in bytes. That's why each text is cut after 128 characters, and why `ensure_ascii = False` keeps `json.dumps()` from writing one unusual character as six or twelve plain ones. With both, two full streams fit into the 128 MB that the Compose files give Redis, whatever a source sends. The test `test_both_streams_fit_into_redis_when_they_are_full` fills them with the longest messages it can cause and then asks Redis for their size.

What goes into the stream is `LogEvent.summary()`, ten short fields. Browsers only need to know that something happened, and the engine loads the full event from MongoDB.

A Redis that is away, or has no memory left, isn't an error for the caller. Whatever gets published is in MongoDB already, so `publish_event()` says `False` and leaves it to the caller what to do about it. `publishing` is another `Outage`. Hundreds of events can come in every minute, and a line about each of them would fill the log. Two are enough: `publishing_interrupted` with the reason, and `publishing_resumed` when Redis takes the next message.

## Correlation Engine

This is the most complex part of the backend, all in `app/engine/correlation.py`. The engine consumes events from Redis and evaluates them against the rules.

### The Main Loop

```python
    def run(self) -> None:
        ...
        has_unfinished = True
        while not self._stop.is_set():
            try:
                if has_unfinished:
                    ensure_consumer_group(settings.LOG_STREAM_KEY)
                    messages = read_unfinished(settings.LOG_STREAM_KEY)
                    has_unfinished = bool(messages)
                else:
                    messages = read_new(settings.LOG_STREAM_KEY)
                self.process(messages)
                self._sweep()
            except (RedisError, PyMongoError, OperationError) as exc:
                self._outage.failed(exc)
            except Exception:
                logger.exception("correlation_engine_error")
            else:
                self._outage.worked()
                continue
            has_unfinished = True
            self._swept_at = float("-inf")
            self._stop.wait(settings.CORRELATION_ERROR_BACKOFF_SECONDS)
```

The loop has two modes, and `has_unfinished` switches between them.

It starts by asking for unfinished messages: events that were handed to the engine before, but never acknowledged. They're left over when the engine stopped or failed in the middle of a batch. Only when there are none left does it move on to new events.

If anything goes wrong, a lost database connection for example, the loop waits a second and goes back to the first mode. The events of the failed batch weren't acknowledged, so they come again. `self._stop.wait()` instead of `time.sleep()` means that a shutdown doesn't have to sit out the pause.

What the log says about it depends on the reason. A bug gets its traceback every time. But when a database is away for an hour, the loop fails thousands of times for the same reason, and thousands of tracebacks would hide everything else that happens in that hour. So `self._outage` is an `Outage` from `app/core/logs.py`:

```python
    def failed(self, error: Exception) -> None:
        ...
        with self._lock:
            if not self.is_on:
                self.is_on = True
                logger.warning(self._begin, error = str(error))
```

Its counterpart `worked()` writes the other line, after the first time that everything went well again. The two are called `correlation_interrupted` and `correlation_resumed`. If you see the first one without the second, the engine is still waiting.

After every batch comes `_sweep()`, for the work that no new event would remind the engine of. It publishes the events that were stored while Redis was away:

```python
        now = time.monotonic()
        if now - self._swept_at <= settings.CORRELATION_SWEEP_SECONDS:
            return
        self._swept_at = now
        try:
            if published := publish_waiting_events():
                logger.info("waiting_events_published", count = published)
        except (PyMongoError, OperationError) as exc:
            logger.warning("waiting_events_not_published", error = str(exc))
        except Exception:
            logger.exception("waiting_events_not_published")
```

It does something at most once a minute. The exception is right after the start and after an error, when `_swept_at` is minus infinity and the next sweep is due at once. An error often means that Redis was away, and then there may be waiting events that shouldn't have to wait another minute.

The `try` keeps this side job from stopping the main one. Imagine a waiting event that can't be published at all. If its exception went up to the main loop, the loop would start over, sweep again at once, fail at the same event, and never get to a new one.

### Reading from the Stream

The two reads look almost the same in `app/core/streaming.py`:

```python
def read_new(stream_key: str) -> list[StreamMessage]:
    ...
    return _read_group(stream_key, ">", block = settings.STREAM_BLOCK_MS)


def read_unfinished(stream_key: str) -> list[StreamMessage]:
    ...
    return _read_group(stream_key, STREAM_START, block = None)
```

Both end up in `XREADGROUP`, and the ID makes the difference. `>` asks for messages no consumer of the group has received yet. Any other ID, here `0-0`, asks for this consumer's own pending messages. Redis never sends those again unprompted. An engine that only ever reads `>` would silently skip everything it had received and not finished.

The pending list belongs to the consumer name (`CONSUMER_NAME`, "engine-1"). That's why the name is a fixed setting and not a random one per start: a new name would have an empty list.

`read_new` blocks for up to two seconds. The engine sleeps inside Redis until something arrives, instead of asking in a loop.

The group itself has to exist first:

```python
def ensure_consumer_group(stream_key: str) -> None:
    ...
    try:
        get_redis().xgroup_create(
            stream_key,
            settings.CONSUMER_GROUP,
            id = STREAM_START,
            mkstream = True,
        )
    except ResponseError as exc:
        if GROUP_EXISTS not in str(exc):
            raise
```

If the group is already there, Redis answers with a `BUSYGROUP` error, and that's fine. Any other error is a real problem and is raised. `id = STREAM_START` means that a new group begins with the oldest message in the stream, so events that arrived before the first engine started are evaluated too.

### Processing a Batch

```python
    def process(self, messages: list[StreamMessage]) -> None:
        ...
        ids = [payload.get("id") for _, payload in messages]
        stored = LogEvent.objects(id__in = ids)  # type: ignore[no-untyped-call]
        events = {str(event.id): event for event in stored}
        for (message_id, _), event_id in zip(messages, ids, strict = True):
            if event_id in events:
                self._evaluate(events[event_id])
            else:
                logger.warning("event_not_found", event_id = event_id)
            ack_message(settings.LOG_STREAM_KEY, message_id)
```

One query loads all events of the batch (at most `STREAM_READ_COUNT`, 10 by default), and then they're evaluated in the order of the stream. The position of `ack_message` is the important part: it comes after the evaluation. If the engine dies before that line, the event is still pending and comes again. If it acknowledged first, the event would be lost.

An event that's in the stream but not in MongoDB gets a warning and is acknowledged. Otherwise it would come back forever.

### Rule Loading and Caching

```python
    def _enabled_rules(self) -> list[CorrelationRule]:
        ...
        now = time.monotonic()
        if now - self._rules_loaded_at > settings.CORRELATION_RULE_CACHE_SECONDS:
            self._rules = CorrelationRule.get_enabled_rules()
            self._rules_loaded_at = now
        return self._rules
```

Without this, every single event would trigger a query for all enabled rules. The tradeoff: when you create or change a rule, it takes up to 30 seconds to take effect.

`time.monotonic()` is a clock that only goes forward. `time.time()` can jump when the system corrects its clock, and then the cache would be refreshed too early or much too late.

### Evaluating One Rule

`evaluate_rule()` is the heart of the engine:

```python
    conditions = rule.conditions
    logic = LOGIC[RuleType(rule.rule_type)]
    marks = logic.mark(conditions, fields)
    group_value = _as_text(fields.get(conditions["group_by"]))
    if marks is None or group_value is None:
        return None

    at = timestamp.timestamp()
    group = state.group(rule, group_value)
    if group.is_cooling_down(at):
        state.refresh(group)
        return None

    state.record(group, KeptEvent(at, event_id, marks))
    matched = logic.check(conditions, group, group.ends_around(at))
    if matched is None:
        return None
    newest = matched[-MAX_MATCHED_IDS :]
    return EvaluationResult(
        group = group,
        fired_at = matched[-1].timestamp,
        group_value = group_value,
        matched_event_count = len(matched),
        matched_event_ids = [event.event_id for event in newest],
    )
```

Read it from top to bottom and you have the life of an event inside a rule:

1. What does the event mean to this rule? `logic.mark` returns its marks, or `None` if the event matches no filter. Then it's over.
2. Which group does it belong to? An event without the `group_by` field belongs to none and is ignored.
3. Has this group raised an alert around that time? Then stop. The event isn't kept, and all it does is save the group from being forgotten.
4. Keep the event, together with the others of its group.
5. Does the rule fire for a window with this event in it? `logic.check` returns the events that matched, or `None`.

The result says how many events matched and names the newest 100 of them (`MAX_MATCHED_IDS`). An aggregation can collect thousands before it fires, and an alert that lists them all could get too large for MongoDB.

The function takes the state as a parameter and returns a result instead of creating an alert. It doesn't know whether it runs in the engine or in a rule test. That's what makes the rule test trustworthy: both use this exact function.

The `fields` come from `LogEvent.rule_fields()` in `app/models/LogEvent.py`:

```python
        fields: dict[str, Any] = {}
        for source in SOURCE_DICTS:
            if source in event:
                fields |= event[source]
        return fields | {name: event[name] for name in RULE_FIELDS if name in event}
```

Everything the source sent is in one flat dict, so a rule can filter or group by any of it. What comes later in the dict wins. A source that sends a field called `severity` can't override the severity the classifier assigned.

The engine passes a MongoEngine document to this function, and the rule test a plain dict. Both understand `in` and `[]`, so one function does for both.

Values are compared as text:

```python
def _as_text(value: Any) -> str | None:
    ...
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, str | int | float) and value != "":
        return str(value)[: MAX_VALUE_LENGTH]
    return None
```

One source sends the port as `445`, another as `"445"`, and a rule author shouldn't have to know which. Lists and nested objects have no useful text form, so they count as missing.

An empty text counts as missing too, on both sides of the comparison. A filter for an empty username would never match anything, not even an event without a username. A rule like that looks fine and stays silent forever, so `_require_values()` in `app/schemas/rule.py` refuses it when somebody tries to save it.

### The Sliding Window

The engine doesn't keep whole events. It keeps what the rule will ask about them:

```python
@dataclass(frozen = True, slots = True)
class KeptEvent:
    ...
    timestamp: float
    event_id: str
    marks: tuple[Mark, ...]
```

The marks say what the event means to the rule. In a sequence they're the numbers of the steps it can stand for, in an aggregation a hash of its value, and a threshold needs none.

A `Group` has all of its events in one list, in the order in which they happened. `Group.add()` puts a new one in its place:

```python
        end = self._place_after(event.timestamp)
        for place in range(self._place_of(event.timestamp), end):
            if self.events[place].event_id == event.event_id:
                return
        self.events.insert(end, event)
        if self.tally is not None:
            _count(self.tally, event)
```

`_place_of()` and `_place_after()` use `bisect`, which finds a place in a sorted list without looking at every item. So an event goes where its timestamp says, and not to the end. Events that arrive out of order still form a correct picture, and a sequence rule sees the steps in the order they happened. The loop makes repeated delivery harmless: an event that comes twice has the same time and the same ID, and counts once.

The list is all there is. A window isn't stored anywhere. It's a stretch of the list, `window_seconds` long, that ends with an event. Which windows contain the new one? `Group.ends_around()` says where they can end:

```python
        cooldown = settings.CORRELATION_COOLDOWN_SECONDS
        around = self.attacks_around(at)
        silenced = [first - cooldown for first, _ in around if first > at]
        latest = min([at + self.terms.window_seconds, *silenced])
        return range(self._place_after(at) - 1, self._place_after(latest))
```

An event that arrives on time has nothing after it, so there's one window, and the event is its end. An event that arrives late has others after it, and each of them can be the end. Say a rule asks for ten failed logins, nine have arrived, and the missing one happened between the third and the fourth. The window that ends with the late event only has four. The one that ends with the last login has ten. So every event counts that happened up to `window_seconds` later, as long as it isn't silenced by an alert.

Where a window begins is measured from the event at its end, and not from the current time. This is what "event time" means in practice. It also explains why `normalize()` lets no event be in the future. With the time it claims, it would be far away from everything that others report about the same address, and it could never count together with it.

### What to Keep, and How Long

The list can't grow forever. If all events arrived on time, the answer would be simple: whatever is a window older than the newest event will never matter again. But think of two firewalls that report about the same address. One loses its connection for an hour and then sends everything it has collected. Measured from the reports of the other one, all of it is too old, with the ten failed logins in it.

Nobody tells the engine which source an event comes from. All it sees is that events arrive around certain times: now, and an hour ago. Each of these places is a `Front`, the time up to which some source has reported. A group has as many as it needs, sorted by time, and `Group.follow()` finds the one that belongs to an event:

```python
        reach = self.terms.window_seconds
        place = bisect_left(self.fronts, at, key = by_timestamp)
        if place == len(self.fronts) or self.fronts[place].timestamp - at > reach:
            if place > 0 and at - self.fronts[place - 1].timestamp <= reach:
                place -= 1
                self.fronts[place].timestamp = at
            else:
                self.fronts.insert(place, Front(at))
        self._trim(place, coming = 1)
        return self.fronts[place]
```

There are three cases. If the next front is at most one window ahead, the event is only a little late, and that front stays where it is. Otherwise the front behind the event moves along with it. That's what happens to an event on time: no front is ahead of it, so it moves the last one. And if there's none within a window on either side, the event opens a front of its own. The firewall that comes back after an hour gets one like that, and it follows the late reports through the past like the other one follows the present.

Then `_trim()` drops what the front doesn't keep any longer:

```python
        begin, end = 0, len(self.events)
        if place > 0:
            begin = self._place_after(self.fronts[place - 1].timestamp)
        if place < len(self.fronts):
            front = self.fronts[place].timestamp
            end = max(
                self._place_of(front - KEPT_WINDOWS * self.terms.window_seconds),
                self._place_after(front) + coming - MAX_WINDOW_EVENTS,
            )
        if self.tally is not None:
            for event in self.events[begin : end]:
                _discount(self.tally, event)
        del self.events[begin : end]
        if len(self.events) <= self.tallied / 2:
            self.tally = None
```

A front keeps the events of the last two windows (`KEPT_WINDOWS`), and at most 10,000 of them (`MAX_WINDOW_EVENTS`). No rule can ask for more than that, because the schemas accept no higher threshold. What the tally is and why it goes in the end comes further down.

One window is what a rule looks back on. The second one is for sources that are always a bit behind. Say a rule has a window of five minutes, and one server delivers its logs four minutes late. When its failed login from 12:00 arrives, others have already reported about 12:04. The rule wants to look back from 12:00 to 11:55, and that's nine minutes before the newest event. With two windows, a source that is up to one window late counts exactly like one that is on time, and `test_a_source_up_to_a_window_late_counts_like_one_on_time` compares the two.

`begin` protects the others. Whatever happened up to the front before this one belongs to that front, so a busy firewall never throws away what a slow one has reported. `test_a_late_attack_is_found_however_old_it_is` tries one attack at different distances from now, and `test_a_pause_does_not_tear_a_late_attack_apart` lets one stop in the middle while others go on.

`CorrelationState.group()` returns the group in the first place:

```python
        terms = self._terms.get(rule.id)
        if terms is None or terms.conditions != rule.conditions:
            window_seconds = float(rule.conditions["window_seconds"])
            terms = self._terms[rule.id] = Terms(rule.conditions, window_seconds)

        key = hash((rule.id, value))
        group = self._groups.get(key)
        if group is None:
            return Group(key, terms)
        if group.terms is not terms:
            before = group.size
            group.restart(terms)
            self._size += group.size - before
        return group
```

The marks only mean something together with the conditions they were made with. If you edit a sequence, step 1 may be a different step than before. So a group that was built with other conditions forgets its events, and the edited rule starts counting again. The group keeps its alerts, so an edit doesn't repeat the last one.

The first four lines are about memory. The engine loads the rules again every 30 seconds, and each time their conditions are new objects, even if nobody has touched the rule. If each group kept the ones it was created with, a system that runs for weeks would collect thousands of equal copies. Here all groups of a rule share the first one. `_terms` is a `WeakValueDictionary`, which finds things without keeping them alive. When the last group of a deleted rule goes, its conditions go too.

### The Three Rule Types

Each rule type is a pair of functions. The first returns the marks of an event, the second decides whether the rule fires. A dict connects them to the types:

```python
LOGIC: dict[RuleType,
            RuleLogic] = {
                RuleType.THRESHOLD: RuleLogic(_mark_match,
                                              _threshold_met),
                RuleType.SEQUENCE: RuleLogic(_mark_steps,
                                             _sequence_met),
                RuleType.AGGREGATION: RuleLogic(_mark_value,
                                                _distinct_met),
            }
```

A threshold is the simplest. An event matches the filter or it doesn't, so there's nothing to remember about it, and `_mark_match()` returns an empty tuple. `_threshold_met()` doesn't even have to count. The events are in the order of time, so if a rule asks for ten, the only question is how long the last ten took:

```python
    needed = conditions["threshold"]
    for end in reversed(ends):
        first = end + 1 - needed
        if first < 0:
            return None
        took = group.events[end].timestamp - group.events[first].timestamp
        if took <= group.terms.window_seconds:
            return group.window_to(end)
    return None
```

It begins with the last end. If a late event completes several windows, the alert should tell how far the attack has got. And if there aren't ten events up to an end, there are even fewer up to the ones before it, so it can stop there.

An aggregation counts different values, so the mark stands for the value. This is `_mark_value()`:

```python
    if not _matches(fields, conditions["event_filter"]):
        return None
    value = _as_text(fields.get(conditions["aggregation_field"]))
    return () if value is None else (hash(value),
                                     )
```

`hash()` turns the text into a number, so a long one takes no more memory than a short one. Two different texts with the same hash would count as one. With 64 bits that doesn't happen by accident, and nobody can prepare such texts either, because Python mixes a random secret into its hashes at every start.

The tally of a group says how many of its events carry each mark. The same DNS query sent a hundred times is one key with a count of 100. Five different ones are five keys. An event that doesn't have the field gets no mark and doesn't count as a value. So `_distinct_met()` can begin with a question that costs next to nothing:

```python
    needed = conditions["threshold"]
    if len(group.tally_for(needed)) < needed:
        return None
```

For most events that's the end of it. This is the point of the tally: a group with 10,000 events costs hardly more per event than one with ten.

But the tally covers everything the group keeps, and that's more than one window. Enough keys only mean "maybe". Then a window slides over the events, with a tally of its own:

```python
    found = None
    first = begin = group.begin_of(ends.start)
    tally: Tally = {}
    for end, event in enumerate(group.events[first : ends.stop], first):
        _count(tally, event)
        oldest = event.timestamp - group.terms.window_seconds
        while group.events[begin].timestamp < oldest:
            _discount(tally, group.events[begin])
            begin += 1
        if len(tally) >= needed:
            found = end
    return None if found is None else group.window_to(found)
```

Each event comes in once on the right and drops out once on the left. So one pass is enough, however many windows there are.

A sequence marks an event with the numbers of all steps it could stand for, starting at zero:

```python
    return tuple(
        number for number, step in enumerate(conditions["steps"])
        if _matches(fields, step["event_filter"])
    ) or None
```

Then `_sequence_met()` has to find out whether the steps happened in order:

```python
    counts = [step.get("count", 1) for step in conditions["steps"]]
    tally = group.tally_for(sum(counts))
    if any(tally.get(number, 0) < count for number, count in enumerate(counts)):
        return None
    if not any(len(counts) - 1 in group.events[end].marks for end in ends):
        return None
    end = ends.start if len(ends) == 1 else _end_of_sequence(counts, group, ends)
    if end is None:
        return None

    steps = [number for number, count in enumerate(counts) for _ in range(count)]
    matched: list[KeptEvent] = []
    for event in group.window_to(end):
        place = min(len(matched), len(steps) - 1)
        if steps[place] in event.marks:
            matched[place :] = [event]
    return matched if len(matched) == len(steps) else None
```

The two questions at the top answer most cases without reading the window. Does every step have enough events? A thousand failed logins without a success end here. And can one of the possible ends be the last step? An event that comes after all others can't be the missing step in the middle.

Only then does the loop walk through the window. `steps` lists the step for each event the rule asks for. With "five failures, then a success" that's `[0, 0, 0, 0, 0, 1]`, and `matched` fills these places from left to right. An event only counts if it can stand for the step at the next place. A success at the beginning is skipped, because the loop is still waiting for failures. Order is what separates a break-in from somebody who logged in fine and mistyped the password later. The last place can be filled again and again, so in the end it holds the newest event that fits.

That way nothing is reported twice. When the cooldown after an alert is over, the sequence that caused it may still be there, and a failed login that arrives late makes the rule look at it again. But it could only end with the same successful login as before, and `ends_around()` leaves that one out, because it lies inside the cooldown of its own alert. Only another login that succeeds makes it a new sequence.

An event on time has one possible end. A late one can have thousands, and walking through a window for each of them would take far too long. `_end_of_sequence()` finds the last one that works in a single pass. It takes note, step by step, of when a sequence would have to have begun that has got this far:

```python
    begun = [[-math.inf] * count for count in counts]
    first = group.begin_of(ends.start)
    for end, event in enumerate(group.events[first : ends.stop], first):
        for step in reversed(event.marks):
            if step == 0:
                begun[0].append(event.timestamp)
            else:
                begun[step].append(begun[step - 1][-counts[step - 1]])
        if last in event.marks and end >= ends.start:
            took = event.timestamp - begun[last][-counts[last]]
            found = end if took <= group.terms.window_seconds else found
    return found
```

With "five failures, then a success", `begun[0]` collects the times of the failures. The fifth from the end is the latest moment at which a sequence can have begun that is ready for its success. When the success comes, `took` says how long all of it lasted. As long as there are fewer than five failures, the fifth from the end is minus infinity, and nothing fits into any window.

### Raising the Alert

```python
        fields = LogEvent.rule_fields(event)
        for rule in self._enabled_rules():
            try:
                self._apply(rule, event, fields)
            except (PyMongoError, OperationError):
                raise
            except Exception:
                logger.exception("rule_failed", rule_name = rule.name)
                self._rules = [other for other in self._rules if other.id != rule.id]
```

This is the core of `CorrelationEngine._evaluate()`. The two `except` branches answer one question: does it help to try again?

If MongoDB can't be reached, or can't write because its disk is full, it does. Going on makes no sense then. The event stays unacknowledged and comes again until the alert is stored.

Everything else goes wrong the same way every time. That can be a rule with broken conditions, written directly into the database for example, or one with a severity that doesn't exist, so that its alert is refused. If such an event came again, it would come forever, and no other rule would ever see a new one. So the rule is logged and left out until the rules are loaded again. One bad rule must not stop the other five. That's why this branch catches everything: a list of expected errors would only be as good as our imagination.

`_apply()` does the work for one rule:

```python
        result = evaluate_rule(
            rule,
            str(event.id),
            event.timestamp,
            fields,
            self._state,
        )
        if result is None:
            return
        Alert.create_from_rule(rule = rule, result = result)
        self._state.mark_fired(result)
```

`mark_fired()` comes last for a reason. If the cooldown began before the alert was stored and storing failed, the second attempt would find the rule cooling down, and the alert would be lost. The test `test_an_alert_that_could_not_be_stored_is_raised_again` covers exactly this.

`Alert.create_from_rule()` in `app/models/Alert.py` creates the alert with the rule's name, severity, and MITRE labels. The title names the rule and the group:

```python
            title = f"{rule.name} [{result.group_value}]",
```

Then it saves the alert and publishes a summary to the `siem:alerts` stream:

```python
        alert.save()  # type: ignore[no-untyped-call]
        publish_event(settings.ALERT_STREAM_KEY, alert.summary())
        return alert
```

Nobody asks here whether Redis took the message, because the alert is already stored. Now you see why `publish_event()` raises no error when Redis is missing. It would go up to the main loop, and then the event would be evaluated again and the alert stored a second time. All that's lost is the toast. The alert list fetches the alert on its own a few seconds later.

### The Cooldown

```python
        cooldown = settings.CORRELATION_COOLDOWN_SECONDS
        return any(_is_near(attack, at, cooldown) for attack in self.attacks_around(at))
```

This is `Group.is_cooling_down()`. It compares event times, like everything else. During a cooldown, `evaluate_rule()` returns before it keeps the event, so the events of that time aren't counted.

The cooldown counts from `fired_at`, the time of the newest event behind the alert, and not from the one that completed it. Usually that's the same event. But if a late one completes a window, the attack has gone on since, and the next event on time belongs to it as well. With a cooldown that began at the late event, it could raise a second alert right after the first.

The cooldown belongs to the group, and it reaches in both directions. Say two firewalls see the same attack, and the second one reports it a minute later. By then the events of the first one have raised the alert. Those of the second one carry times from just before it, and there are enough of them for another alert about the same attack. So they are left out too. An attack that is further away from the alert than the cooldown is a different one. It gets an alert of its own, even if a source reports it a day late. `test_two_alerts_are_never_closer_together_than_the_cooldown` tries hundreds of attacks with events that arrive in any order.

For that, a group has to remember more than its last alert. An attack that lasts all day raises one after every cooldown, and the source that was offline all day may report the same attack once more. `Group.report()` doesn't note every single alert, though. It notes attacks:

```python
        gap = 2 * settings.CORRELATION_COOLDOWN_SECONDS
        same = [
            attack for attack in self.attacks_around(at) if _is_near(attack, at, gap)
        ]
        times = [at, *chain(*same)]
        others = [attack for attack in self.attacks if attack not in same]
        newest = others[-REMEMBERED_ATTACKS :]
        self.attacks = tuple(sorted((*newest, (min(times), max(times)))))
```

An attack is two times, its first alert and its last. If two alerts are less than two cooldowns apart, one of them silences every moment in between, so nothing is lost when only the ends are kept. A day of failed logins, one every 30 seconds, is remembered in as much room as a single alert, and `test_a_late_source_repeats_no_alert_of_an_attack_that_lasted_all_day` reports one twice.

Other attacks take their time. An infected host that checks in with its control server every four minutes raises an alert every 16 minutes under the bundled C2 rule. The gaps are too long to close, so each of these alerts is an attack of its own, 90 in a day. For every event, the group has to know if one of them is near:

```python
        after = bisect_right(self.attacks, (at, math.inf))
        before = max(after - 1, 0)
        return self.attacks[before : after + 1]
```

This is `attacks_around()`. The attacks are sorted by time and never overlap. So only two of them can reach the event: the last one that began before it, and the next one. `bisect` finds them without a look at the others, and that's why a group can remember 10,000 attacks (`REMEMBERED_ATTACKS`), more than two months of one every ten minutes. After that, the oldest one goes. `newest` makes sure that it's never the one that was just reported. A late source may bring up something older than all of them, and if the alert about it were forgotten at once, every further event would raise it again. `test_a_late_source_repeats_no_alert_of_an_attack_that_took_its_time` reports three days of check-ins twice.

Here's what the cooldown means for a real attack. One failed login per second, for ten minutes, against the bundled brute force rule (10 within 300 seconds):

```
second   0 ......... 9 .................... 309 ...... 318 ........... 600
         counting    alert     cooldown     counting   alert   cooldown
                     (10 events)            again      (10 events)
```

Two alerts instead of roughly 590. If you want fewer, raise `CORRELATION_COOLDOWN_SECONDS`.

### Keeping Memory in Check

Every address that ever sent a matching event is a group. On a busy network that's a lot of addresses, and most of them never come back. Which ones can go?

The tempting answer is to drop a group when nothing has arrived in it for a while. But the engine can't tell a group that is over from one whose next events are late. Take a source that ships its logs every ten minutes: it would find nothing left of the last delivery each time, and an attack that spreads over two deliveries would never add up. The cooldown would be gone too, so a late event could raise an old alert again.

So everything stays for as long as there's room. `CorrelationState.record()` adds an event and counts what the group has gained:

```python
        before = group.size
        front = group.follow(event.timestamp)
        group.add(event)
        self._groups[group.key] = self._fronts[front] = group
        self._fronts.move_to_end(front)
        self._make_room(group.size - before)
```

`_fronts` is an `OrderedDict` with the fronts of all groups, and `move_to_end()` puts the one that was just used behind all others. So the first one is always the one that was quiet the longest, and `_make_room()` finds it without a search and without a clock:

```python
        self._size += places
        while self._size > settings.CORRELATION_MAX_EVENTS and len(self._fronts) > 1:
            self._close_quietest()
```

A front that is closed takes the events along that no other one keeps, and a group goes with its last front. An attack that was reported counts like an event, so the 200,000 places are for everything the engine remembers.

An event that falls into a cooldown isn't kept. But the address behind it isn't quiet either, so `refresh()` puts the newest front of its group behind all others as well. Without that, an engine with a lot of new addresses could forget an attack in the middle of its cooldown and report it once more.

An event takes one place, no matter how many windows contain it. That sounds like a detail, but it's what makes the limit safe. Imagine an engine that gives each window a list of its own. A sender who picks the timestamps with care gets every event into a hundred windows, and fills the memory with a few thousand of them. Here it takes as many events as there are places, and `test_an_event_takes_one_place_whatever_time_it_claims` picks its timestamps like that. A busy address that reports on time doesn't need many places either, because its front moves along with it, and keeps no more than the last two windows and 10,000 events. After a pause that's longer than a window, for example a cooldown, it gets a new front, and the old one stays behind with its few events until somebody else needs their places.

For a limit on the number of events to be a limit on memory, an event must not decide how much space it takes. A `KeptEvent` holds a time, an ID, and the marks. The ID always has 24 characters, and the marks are numbers, at most 20 of them, because the schema accepts no longer sequence. A group is known by a hash of its value for the same reason. So a flood of events with huge texts doesn't fill the memory. `test_an_event_costs_the_same_however_long_its_texts_are` sends such events and measures.

And what is gone has to be gone. A dict in Python keeps its size when its keys are deleted. Think of an address that once asked for thousands of different names and now asks for the same one again and again. Its events have left their places to others, but its tally would stay as large as it ever was. A few hundred addresses like that, and the engine runs out of memory with no more than 200,000 events in it. So `_trim()` gives a tally up once half of the events it has covered are gone (`tallied` is the most there ever were), and `tally_for()` counts anew when the rule asks the next time. That takes one pass over the events that are left, and at least as many had to go before it. `test_a_full_state_leaves_the_engine_most_of_its_memory` fills every place, lets new addresses take all of them over twice, and compares the size with the limit in `compose.yml`.

### Testing a Rule Against the Past

`test_rule()` in `app/controllers/rule_ctrl.py` answers the question every rule author has: what would this have done last night? The work is in `_replay()`:

```python
    state = CorrelationState()
    evaluated = 0
    fired = 0
    is_complete = True
    alerts: list[dict[str, Any]] = []
    for event in LogEvent.walk(since):
        if time.monotonic() > deadline:
            is_complete = False
            break
        evaluated += 1
        state.forget_before(event["timestamp"].timestamp() - remembered)
        result = evaluate_rule(
            rule,
            str(event["_id"]),
            event["timestamp"],
            LogEvent.rule_fields(event),
            state,
        )
        if result is None:
            continue
        state.mark_fired(result)
```

It creates a fresh state, runs the stored events through `evaluate_rule()` in the order of their timestamps, and collects the results without creating alerts. Since windows and cooldowns work in event time, a day of events gives the same result whether it takes a day or a second.

A day can have hundreds of thousands of events, and this runs in a web worker that has other things to do. Three things keep it in bounds.

`LogEvent.walk()` hands out one event after the other and keeps none. Looping over `LogEvent.objects(...)` looks the same, but a MongoEngine query remembers every document it has returned, in case you loop over it again.

`forget_before()` closes fronts that are over. The engine can't do that, as you've just read, because an event may be late. Here the events come in order, so nothing older can follow.

And there's a deadline. After 15 seconds (`RULE_TEST_SECONDS`) the test stops, and `is_complete` says that it didn't get to the newest events. The answer counts all alerts and lists the first 100. Each web worker runs one test at a time. A second one gets a 409 instead of making both slower.

The API lets you go back up to 72 hours (`RULE_TEST_MAX_HOURS`). Two differences from the live engine remain. The test starts with empty windows at the beginning of the period. And it sees all events in perfect order, while the engine has to take them as they arrive.

## Authentication System

### Password Hashing

`app/core/auth.py` implements the auth layer:

```python
password_hasher = PasswordHash.recommended()

DUMMY_HASH = password_hasher.hash("dummy_password_for_timing_attack_prevention")
```

```python
def verify_password_timing_safe(
    plain_password: str,
    hashed_password: str | None,
) -> tuple[bool,
           str | None]:
    ...
    if hashed_password is None:
        verify_password(plain_password, DUMMY_HASH)
        return False, None
    return verify_password(plain_password, hashed_password)
```

`PasswordHash.recommended()` from `pwdlib` uses Argon2id with 64 MiB of memory and three passes, the second of the two parameter sets RFC 9106 recommends.

When the user doesn't exist, the function still performs a full verification against `DUMMY_HASH`. The result is thrown away, but the time it takes is the same. This prevents finding valid usernames by timing.

Both branches call the same function, and that matters as well. `verify_password()` treats a password it can't process as a wrong one. If only one branch did that, some odd input would end in a 401 for an account that exists and in a 500 for one that doesn't, and the status would tell what the timing hides.

The second value in the returned tuple is a new hash. If the recommended parameters change one day, `verify_password()` returns a fresh hash after a successful login, and `login()` in `app/controllers/auth_ctrl.py` stores it. Accounts move to stronger parameters without anybody resetting a password.

### JWT Tokens

```python
    now = datetime.now(UTC)
    payload: dict[str,
                  Any] = {
                      "sub": user_id,
                      "iat": now,
                      "exp": now + timedelta(
                          hours = settings.JWT_EXPIRATION_HOURS,
                      ),
                  }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm = settings.JWT_ALGORITHM,
    )
```

`create_access_token()` puts the user ID into `sub`, and the login adds the username and role as extra claims. The server never relies on those two. It uses the ID to load the account and takes the role from there.

When decoding, the accepted algorithm is spelled out and the claims are required:

```python
    return jwt.decode(  # type: ignore[no-any-return]
        token,
        settings.SECRET_KEY,
        algorithms = [settings.JWT_ALGORITHM],
        options = {"require": ["exp",
                               "sub",
                               "iat"]},
    )
```

Never take the algorithm from the token itself, because then the attacker chooses it. And without `require`, a token that has no expiry date would be valid forever.

### The Endpoint Decorator

`app/core/decorators/endpoint.py` is the auth enforcement point. Its core is `_resolve_auth()`:

```python
    g.current_user = None
    token = extract_bearer_token()
    if not token:
        if required:
            raise AuthenticationError()
        return

    try:
        payload = decode_access_token(token)
    except Exception as exc:
        if required:
            raise AuthenticationError("Invalid or expired token") from exc
        return

    user = User.get_or_none(payload["sub"])
    if user is None or not user.is_active:
        if required:
            raise AuthenticationError("Account is unknown or deactivated")
        return
    g.current_user = user
```

The decorator loads the user from MongoDB on every request. This seems expensive, but the token could be up to 24 hours old, and the account may have been demoted or deactivated since. The query makes sure that the current state decides. `g.current_user` then makes the account available to everything further down.

The token comes from one place only:

```python
def extract_bearer_token() -> str | None:
    ...
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    return token if scheme == "Bearer" and token else None
```

A token in the URL isn't accepted. URLs are written to access logs, stay in the browser history, and get copied into chat messages.

Around all this sits the error boundary. You know the part inside the `try` from [the connections](#extensions). These are its exits:

```python
            except (AppError, HTTPException):
                raise
            except Exception as exc:
                outage = _database_outage(exc)
                if outage is not None:
                    logger.error(
                        "database_unavailable",
                        endpoint = fn.__name__,
                        error = str(exc),
                    )
                    raise outage from exc
                logger.exception(
                    "unhandled_error",
                    endpoint = fn.__name__,
                )
                return jsonify({
                    "error": "InternalServerError",
                    "message": "Internal server error",
                }), 500
```

Errors with a meaning, such as a 404 or a 413, go on to their handlers. A database that is gone or too slow gets a 503 or a 504 with a sentence that a page can show. Everything else is logged with its traceback, and the client learns nothing about the inside.

Which of the two it is depends on the reason, and `_database_outage()` has to look for it:

```python
    reason = exc.__context__ if isinstance(exc, OperationError) else exc
    if isinstance(reason, NetworkTimeout | ExecutionTimeout):
        return TooSlowError()
    if isinstance(reason, ConnectionFailure):
        return UnavailableError()
    return None
```

A query reports the error of PyMongo as it is. But `save()`, `update()`, and `delete()` belong to MongoEngine, which turns an error that MongoDB sends back into an `OperationError` of its own. Python keeps the original in `__context__`. Without the first line, a query that takes too long would be a 504, and a write that takes too long a 500, as if the code were broken.

## The Decorator Stack

The project uses three composable decorators that form a pipeline: `@endpoint`, `@S`, and `@R`. You've just seen the first.

### @S (Schema Validation)

`app/core/decorators/schema.py`:

```python
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            raw = _extract_data(source)
            try:
                g.validated = schema_class.model_validate(raw)
            except PydanticValidationError as exc:
                raise ValidationError(errors = field_errors(exc)) from exc
            return fn(*args, **kwargs)
```

`@S` takes the data from the request body or the query string, validates it against a Pydantic schema, and stores the result on `g.validated`. The controller reads it from there. If validation fails, the controller is never called, and the client gets a 422 with one entry per problem. `field_errors()` in `app/core/errors.py` writes them:

```python
    return [
        {
            "field": ".".join(str(part) for part in error["loc"]),
            "message": error["msg"].removeprefix("Value error, "),
            "type": error["type"],
        } for error in exc.errors()
    ]
```

Pydantic puts "Value error, " in front of every message that comes from a validator of your own. The people who read it in the browser don't need to know that, so it's cut off.

By default the method decides where the data comes from: the query string for GET and DELETE, the body for everything else. Routes with filters say it explicitly with `source = "query"`.

A body has to be JSON, and `_get_body()` says so when it isn't. Without the header `Content-Type: application/json` the answer is a 415, and a body that can't be parsed is a 400. No body at all counts as one without fields, so you can test a rule with a plain `POST`.

### @R (Response Serialization)

`app/core/decorators/response.py`:

```python
    if isinstance(result, Response):
        return result
    if isinstance(result, tuple):
        data, code = result
        return jsonify(auto_serialize(data)), code
    return jsonify(auto_serialize(result)), default_status
```

A controller can return a MongoEngine document, a list of them, or a dict with documents inside. `auto_serialize()` in `app/core/serialization.py` goes through it and turns object IDs into strings and datetimes into ISO 8601. A number JSON has no form for, like infinity, is written as text, so that it can't spoil the rest of the answer. A finished Flask `Response` passes through unchanged.

### Composition Order

When you see a route like this one in `app/routes/rules.py`:

```python
@rules_bp.post("")
@endpoint()
@S(RuleCreateRequest)
@R(status = 201)
def create_rule() -> Any:
    ...
    return rule_ctrl.create_rule()
```

The decorators run from top to bottom, and the response travels back up:
1. `@endpoint` checks auth and sets `g.current_user`
2. `@S` validates the request body
3. `@R` calls the route function and turns what it returns into a response

If auth fails, schema validation never runs. If validation fails, the route function never runs. Each decorator either passes control to the next one or ends the request with an error.

## Streaming and SSE

### Opening a Stream

The routes for `/v1/logs/stream` and `/v1/alerts/stream` have `@endpoint()` and nothing else. Their controllers call `stream_response()` in `app/core/streaming.py`:

```python
def stream_response(stream_key: str, event_type: str) -> Response:
    ...
    try:
        newest = _latest_id(stream_key)
    except RedisError as exc:
        logger.error("sse_unavailable", stream = stream_key, error = str(exc))
        raise UnavailableError("Live updates are not available") from exc
    last_seen = request.headers.get("Last-Event-ID", "")
    start = last_seen if MESSAGE_ID.fullmatch(last_seen) else newest
    return Response(
        _tail(stream_key,
              event_type,
              start),
        mimetype = "text/event-stream",
        headers = {
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
```

The interesting question is where to start. A client that was connected before says so in `Last-Event-ID`, and the stream continues right after that message. The header comes from the client, so it's checked against the format of a Redis message ID first. A new client starts with whatever happens next.

"Whatever happens next" has a trap. Redis has the special ID `$` for "only messages from now on", but it means "from the moment of this command". If you use it in a loop, a message that arrives between two reads is never seen. So the code looks up the ID of the newest message once, before the response begins, and continues from there.

It does that for every client, also for one that says where to continue. The question has a second use: if Redis doesn't answer it, the client gets a 503. Once a stream has begun with a 200, there's no way left to say that.

`X-Accel-Buffering: no` tells nginx to pass this response on without collecting it first.

### The Generator

```python
    yield ": connected\n\n"
    deadline = time.monotonic() + settings.SSE_MAX_SECONDS
    while time.monotonic() < deadline:
        try:
            results = get_redis().xread(
                {stream_key: last_id},
                count = settings.SSE_READ_COUNT,
                block = settings.SSE_BLOCK_MS,
            )
        except RedisError as exc:
            logger.error("sse_interrupted", stream = stream_key, error = str(exc))
            return

        if not results:
            yield ": keepalive\n\n"
            continue
        for _stream, entries in results:
            for message_id, fields in entries:
                last_id = message_id
                yield (
                    f"id: {message_id}\n"
                    f"event: {event_type}\n"
                    f"data: {fields[PAYLOAD]}\n\n"
                )
```

This is `_tail()`. Key details:

`xread` (not `xreadgroup`) is used here. In a consumer group, each message goes to one consumer. But every browser should see every message, and nobody needs to acknowledge anything.

A line that starts with a colon is a comment in the SSE format. The client ignores it, but it keeps the connection from looking idle, and it makes the server notice when the browser is gone: writing to the closed connection fails, and the generator ends.

The first comment goes out before the first look into Redis. The server sends the response headers together with the first piece of the body, so without it, the browser would wait for two seconds on a quiet system before it knows that it is connected.

When Redis fails, the generator ends, and the stream with it. Trying again in here and sending keepalives in the meantime looks friendlier, but then the browser would say "Live" while alerts pass it by. This way it connects again, gets the 503, and says "Connecting...". When Redis is back, it sends the last ID it saw and gets what it missed.

The deadline ends every stream after five minutes. A session is checked when a request begins, and this request would otherwise never end. Reconnecting costs the client nothing, because it continues with the last ID, and it's the moment when an expired or deactivated session is turned away.

### Letting It Through nginx

A proxy that collects responses before passing them on would break all of this. The location in `conf/nginx/prod.nginx` turns that off:

```nginx
    location ~ ^/api/v1/(logs|alerts)/stream$ {
        limit_conn stream_limit 6;

        rewrite ^/api(/.*)$ $1 break;
        include /etc/nginx/proxy.conf;
        proxy_pass http://backend;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }
```

`limit_conn` is there because each open stream holds a gunicorn thread. Without a limit, a single visitor with enough tabs could occupy all of them.

## Scenario Playback System

### YAML Playbooks

The attack scenarios are YAML files in `app/scenarios/playbooks/`. Each one has a name, a description, MITRE labels, and a list of events. This is one of the failed logins in `brute_force_lateral.yml`:

```yaml
  - delay_seconds: 0.2
    source_type: auth
    event_type: login_failure
    source_ip: 203.0.113.42
    dest_ip: 10.1.1.50
    hostname: bastion-01
    username: root
    message: Failed SSH login attempt
    auth_method: password
    result: failure
    failure_reason: invalid_password
    service: sshd
    mitre_tactic: TA0006
    mitre_technique: T1110.001
```

Apart from `delay_seconds`, which is the pause before the event, this is exactly what a log source would send to the ingest endpoint.

### Playbook Parser

`app/scenarios/playbook.py` turns the YAML into dataclasses. The method worth looking at is the one that takes a file name from a request:

```python
    @classmethod
    def find(cls, filename: str) -> Playbook:
        ...
        bundled = {path.name: path for path in _playbook_files()}
        if filename not in bundled:
            raise NotFoundError("Playbook not found")
        return cls.load(bundled[filename])
```

The tempting version is `Path(directory) / filename`, and it's a path traversal vulnerability: with `../../config.py` as the name, it leaves the directory. Here the name is never turned into a path. It's only compared with the names of files that exist.

`load()` uses `yaml.safe_load`. The unsafe variants of PyYAML can create arbitrary Python objects from tags in the file. `safe_load` only knows plain data.

### Runs as Documents

The web process doesn't play anything. `start_scenario()` in `app/controllers/scenario_ctrl.py` checks that the playbook exists and records a run:

```python
def start_scenario() -> ScenarioRun:
    ...
    filename = g.validated.filename
    playbook = Playbook.find(filename)
    return ScenarioRun.request(playbook.name, filename)
```

Pausing, resuming, stopping, and changing the speed are updates of that document. They all end up in one method of `app/models/ScenarioRun.py`:

```python
    def _change_if_active(self, **updates: Any) -> ScenarioRun | None:
        ...
        return type(self).objects(  # type: ignore[no-untyped-call, no-any-return]
            id = self.id,
            status__in = ACTIVE_STATUSES,
        ).modify(
            new = True,
            set__updated_at = datetime.now(UTC),
            **{f"set__{field}": value
               for field, value in updates.items()},
        )
```

The condition and the change are one database operation. Reading the status first and saving afterwards would leave a gap in which the run could finish, and then a stopped run would suddenly be running again. If the condition doesn't hold, nothing changes, and `change()` turns that into a 409.

### The Player

On the engine side, `app/scenarios/runner.py` has a watcher thread that looks for new runs twice per second and starts a thread for each one:

```python
def play(run: ScenarioRun, stop: threading.Event) -> None:
    ...
    try:
        for event in Playbook.find(run.filename).events:
            jitter = random.uniform(1 - JITTER_FACTOR, 1 + JITTER_FACTOR)  # noqa: S311
            if not _wait(run, event.delay_seconds * jitter, stop):
                return
            store_event(event.as_raw(), scenario_run_id = run.id)
            run.count_event()
        run.finish(RunStatus.COMPLETED)
    except Exception as exc:
        logger.error(
            "scenario_failed",
            run_id = str(run.id),
            error = str(exc),
            exc_info = not isinstance(exc,
                                      PyMongoError | OperationError),
        )
        _report_failure(run, stop)
```

The jitter varies every delay by up to 20 percent, so two runs of the same playbook aren't identical.

`exc_info` decides whether the line in the log gets a traceback. If MongoDB is the problem, its message says enough.

`_report_failure()` ends the run with a message for the page. It repeats that until MongoDB takes it, because a missing MongoDB may be the very reason why the playback failed. `GET /v1/scenarios/running` returns a run for another five minutes after its end, which gives somebody the chance to read the message.

All the control is in `_wait()`:

```python
    remaining = seconds
    while True:
        run.reload()  # type: ignore[no-untyped-call]
        if not run.is_active:
            return False
        is_running = run.status == RunStatus.RUNNING
        if is_running and remaining <= 0:
            return True

        pause = settings.SCENARIO_POLL_SECONDS
        if is_running:
            pause = min(pause, remaining / run.speed)
            remaining -= pause * run.speed
        if stop.wait(pause):
            return False
```

Instead of sleeping for the whole delay, it sleeps in steps of at most half a second and rereads the document in between. A stop takes effect in the middle of a ten-second delay. While the run is paused, `remaining` doesn't shrink. And a new speed applies to what is left of the current delay, because `remaining` counts playbook seconds and not real ones.

## Frontend Integration

### Reading a Stream with fetch

`src/core/lib/sse.ts` replaces the browser's `EventSource`, which can't send an `Authorization` header. The connection loop:

```typescript
  let lastId = ''

  while (!signal.aborted) {
    const startedAt = performance.now()
    let endedNormally = false
    try {
      const response = await fetch(url, {
        signal,
        headers: {
          Authorization: `Bearer ${token}`,
          ...(lastId !== '' && { 'Last-Event-ID': lastId }),
        },
      })
      if (response.status === HTTP_STATUS.UNAUTHORIZED) {
        handlers.onSessionEnded()
        return
      }
      if (response.ok && response.body !== null) {
        handlers.onConnected(true)
        for await (const event of readEvents(response.body)) {
          lastId = event.id
          handlers.onEvent(JSON.parse(event.data))
        }
        endedNormally = performance.now() - startedAt > RECONNECT_DELAY
      }
    } catch (error) {
      if (signal.aborted) return
      console.warn('Live updates were interrupted', error)
    }

    if (!endedNormally) {
      handlers.onConnected(false)
      await new Promise((resolve) => setTimeout(resolve, RECONNECT_DELAY))
    }
  }
```

There are three ways out of a connection. A 401 means the session is over, and retrying won't help, so the loop ends and the user is signed out. If a stream lasted longer than three seconds and then ended, the client takes that for the server's five-minute limit, reconnects at once, and the page keeps saying "Live". Everything else is a failure, also the 503 that the backend sends while Redis is away, and the client waits three seconds before it tries again. Without that wait, a server that is down would be hit by every open tab as fast as the browsers can.

`readEvents()` in the same file parses the format. The part that needs care is that the network doesn't respect event boundaries:

```typescript
    buffer += decoder.decode(value, { stream: true })
    const frames = buffer.split('\n\n')
    buffer = frames.pop() ?? ''
```

A chunk can contain three events, or half of one. The last piece after the split is incomplete by definition, so it goes back into the buffer and waits for the rest. `{ stream: true }` does the same for characters that are longer than one byte.

### From Events to Refreshes

`src/api/hooks/useEventStream.ts` connects the stream to React:

```typescript
export function useLiveAlerts(): void {
  const queryClient = useQueryClient()
  const setConnected = useStreamStore((s) => s.setAlertConnected)

  useEventStream(API_ENDPOINTS.ALERTS.STREAM, setConnected, (alert) => {
    if (!isValidStreamAlertEvent(alert)) return
    toast.warning(alert.title, {
      id: alert.id,
      description: `${SEVERITY_LABELS[alert.severity]}, ${alert.matched_event_count} events`,
    })
    void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.ALERTS.ALL })
    void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.DASHBOARD.ALL })
  })
}
```

An alert from the stream isn't added to any list. It shows a toast and tells TanStack Query that the alert and dashboard data is out of date. The queries that are on screen are fetched again. This way there's only one source for the list, and filters, sorting, and pagination keep working without any special code for live data.

`useLiveAlerts` is called in the `Shell` component (`src/core/app/shell.tsx`), which surrounds every page behind the login. That's why a toast appears no matter where you are.

Logs need a brake, because one attack can produce hundreds of events:

```typescript
  useEventStream(API_ENDPOINTS.LOGS.STREAM, setConnected, () => {
    refresh.current ??= setTimeout(() => {
      refresh.current = undefined
      void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.LOGS.LISTS() })
    }, LOG_REFRESH_INTERVAL)
  })
```

The first event starts a timer of one second. All events that arrive while it runs change nothing (`??=` only assigns if there's no timer yet). When it ends, there's one refresh for all of them.

### Zustand Stores

The stores in `src/core/stores/` hold what belongs to the browser and not to the server. `stream.store.ts` keeps two flags, whether the log stream and the alert stream are connected. The header reads one of them to show "Live" or "Connecting...", and the log viewer reads the other and says "Waiting for live updates..." while the stream is missing. A list that looks calm because nothing happens and one that looks calm because it isn't updated are easy to confuse.

`auth.store.ts` holds the user and the token:

```typescript
        login: (user, accessToken) =>
          set({ user, accessToken, isAuthenticated: true }, false, 'auth/login'),

        logout: () =>
          set(
            { user: null, accessToken: null, isAuthenticated: false },
            false,
            'auth/logout'
          ),
```

Zustand's `persist` middleware saves this store to `localStorage` under the key `siem-auth`, so refreshing the page doesn't log you out.

The user in it is a copy, and a copy gets old: an admin may have changed the role in the meantime. `useCurrentUser` in `src/api/hooks/useAuth.ts` loads the account and writes it into the store. The `Shell` calls it, so that happens when the app opens and when somebody comes back to its tab. A changed role reaches the menu without a new sign-in.

### API Client

`src/core/lib/api.ts` creates the Axios instance. A request interceptor attaches the token from the store, and a response interceptor handles the end of a session:

```typescript
  (error: AxiosError): Promise<never> => {
    const status = error.response?.status
    const hadSession = error.config?.headers.Authorization !== undefined
    if (status === HTTP_STATUS.UNAUTHORIZED && hadSession) {
      useAuthStore.getState().logout()
    }
    if (status === HTTP_STATUS.FORBIDDEN) {
      void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.AUTH.ME() })
    }
    return Promise.reject(transformAxiosError(error))
  }
```

`hadSession` separates two kinds of 401. If the request carried a token, the session is over, and `logout()` makes `ProtectedRoute` show the login page. It passes the current address along, so after signing in again the user is back on the page they were on. If the request carried no token, this was a failed login, and the user should see the message and stay where they are.

A 403 means that the page offered something the role doesn't allow, so what it believes about the role may be out of date. Marking the account as such has `useCurrentUser` load it again. For an admin who has just been demoted, the user list closes and its link disappears.

### TanStack Query Hooks

`src/api/hooks/` contains hooks for each API resource. The pattern is consistent:

```typescript
export const useAlerts = (
  params: AlertQueryParams = {}
): UseQueryResult<PaginatedResponse<Alert>, Error> => {
  return useQuery({
    queryKey: alertQueries.list(params),
    queryFn: async () => {
      const response = await apiClient.get<PaginatedResponse<Alert>>(
        API_ENDPOINTS.ALERTS.LIST,
        { params }
      )
      return response.data
    },
    ...QUERY_STRATEGIES.frequent,
  })
}
```

The query key contains all parameters, so each combination of filter and page has a cache entry of its own. If the filter were missing from the key, switching from "New" to "Resolved" would show the wrong list.

`QUERY_STRATEGIES.frequent` from `src/core/lib/query.ts` also polls every ten seconds. The live streams make updates fast, and the polling makes sure they arrive at all.

Changes go through mutations that invalidate what they affect:

```typescript
    onSuccess: (): void => {
      queryClient.invalidateQueries({ queryKey: alertQueries.all() })
      toast.success('Alert status updated')
    },
```

## Dashboard Aggregations

The dashboard page shows a timeline, a severity breakdown, and top sources. These are MongoDB aggregation pipelines in `app/models/LogEvent.py`.

### Timeline Aggregation

`timeline_aggregation()` counts events per time bucket:

```python
            {
                "$group": {
                    "_id": {
                        "$dateTrunc": {
                            "date": "$timestamp",
                            "unit": "minute",
                            "binSize": bucket_minutes,
                        }
                    },
                    "count": {
                        "$sum": 1
                    },
                }
            },
```

`$dateTrunc` rounds each timestamp down to the start of its bucket, 15 minutes by default. A `$match` on the period comes first and uses the `timestamp` index.

The database only returns buckets that contain something. A chart would draw a line straight across a quiet hour, as if there had been activity all along. So the method fills the gaps:

```python
        size = timedelta(minutes = bucket_minutes)
        first = DATE_TRUNC_ORIGIN + (start - DATE_TRUNC_ORIGIN) // size * size
        return [
            {
                "bucket": bucket,
                "count": counts.get(bucket,
                                    0)
            } for bucket in
            (first + index * size for index in range((now - first) // size + 1))
        ]
```

For this to work, Python has to compute the same bucket edges as MongoDB. MongoDB counts its bins from January 1, 2000, so `DATE_TRUNC_ORIGIN` is that date, and the integer division rounds down to the same grid.

`TimelineParams` in `app/schemas/dashboard.py` refuses a combination that would return more than 3,000 buckets, such as 30 days in steps of one minute.

### Search and Pivot Queries

Search looks for a piece of text in five fields:

```python
        contains = {"$regex": re.escape(query), "$options": "i"}
        qs = cls.objects.filter(  # type: ignore[no-untyped-call]
            __raw__ = {"$or": [{field: contains} for field in SEARCH_FIELDS]}
        )
```

`re.escape` is the important part. Without it, the search text would be a regular expression. A search for `CORP\jsmith` would fail, a search for `10.0.0.1` would also find `10a0b0c1`, and an expression built to be slow would keep the database busy.

A pivot is the opposite: an exact match. An analyst sees an alert, takes the source IP, and asks for everything from there. The request names an `ip`, a `username`, a `hostname`, or several of them, and `PivotParams.shared()` in `app/schemas/log_event.py` turns that into the fields the events have in common:

```python
        wanted = {
            "source_ip": self.ip,
            "username": self.username,
            "hostname": self.hostname,
        }
        return {name: value for name, value in wanted.items() if value}
```

A request that names none of them is refused with a 422, because it would return every event there is. `LogEvent.pivot()` does the rest:

```python
        qs = cls.objects(**shared).order_by("-timestamp")  # type: ignore[no-untyped-call]
        return cls.paginate(queryset = qs, page = page, per_page = per_page)
```

Each of the three fields has an index, and the answer is a page like that of any other list. A busy host can have a million events, and nobody wants them in one response.

## Error Handling

### One Shape for All Errors

`app/core/errors.py` defines the exceptions. Each one knows its status code:

```python
class NotFoundError(AppError):
    ...
    status_code = 404
    message = "Resource not found"
```

A single handler turns all of them into JSON:

```python
    @app.errorhandler(AppError)
    def handle_app_error(error: AppError):  # type: ignore[no-untyped-def]
        payload: dict[str,
                      Any] = {
                          "error": type(error).__name__,
                          "message": error.message,
                      }
        if isinstance(error, ValidationError) and error.errors:
            payload["details"] = error.errors
        return jsonify(payload), error.status_code
```

A second handler does the same for the errors Flask raises itself, so an unknown path or a request that is too large is answered in JSON too. The rate limiter has one of its own in `app/core/rate_limiting.py`. Its 429 also says in `retry_after` how many seconds are left until the next request goes through. The frontend can rely on `error` and `message` being there.

Controllers don't build error responses. They raise the exception that says what happened, for example `raise ConflictError("Username already taken")`, and the handler does the rest.

### Logs Without Secrets

`configure_logging()` in `app/core/logs.py` writes one JSON object per line:

```python
        processors = [
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt = "iso"),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
```

`format_exc_info` renders a traceback as plain text. structlog can also print the local variables of every function in the traceback, which is handy until something crashes during a login. One of those variables is the password. The test `test_a_crash_never_logs_the_password` makes sure it stays that way.

### Frontend Error Handling

`transformAxiosError()` in `src/core/lib/errors.ts` converts HTTP errors into an `ApiError` with a code and a message. For a 422, the message names the fields:

```typescript
  return data.details
    .map(({ field, message }) => (field ? `${field}: ${message}` : message))
    .join('; ')
```

So when somebody creates a rule without a name, the toast says `name: String should have at least 1 character`, and not just "Validation failed".

Toasts are for something the user has just done. When a page can't load its data, it has to say so itself, in the place where the data would be. This is from `src/routes/alerts/index.tsx`:

```tsx
        ) : isLoadingError ? (
          <Failure
            title="The alerts could not be loaded"
            error={error}
            onRetry={refetch}
          />
        ) : data.items.length === 0 ? (
          <div className={styles.empty}>No alerts found</div>
        ) : (
```

"There are no alerts" and "I don't know whether there are alerts" look almost the same in code, because in both cases there's nothing to show. In a security tool, the difference is everything. `isLoadingError` from TanStack Query is only true if there's no data at all. When a later refresh fails, the page keeps what it has, and a toast reports the failure.

`Failure` lives in `src/core/app/page-state.tsx`. It shows the title, the reason the server gave, and a button. `PageError` in the same file uses it when the page itself breaks. React Router calls that an error element, and `withPageState()` in `src/core/app/router.tsx` attaches it in two places: around everything, and once more inside the shell, so that the menu stays when a page crashes. Its button reloads the document. The router asks only once for the file of a page and remembers when that failed, and after a new version of the app was deployed, only a fresh document knows the new file names.

## Tests

The backend tests need a real MongoDB and Redis, because most of what can go wrong here depends on how those two behave. They run inside the development stack:

```bash
just dev
just test
just test tests/test_correlation.py
```

`tests/__init__.py` gives them a MongoDB database with a random name and a separate Redis database, so your own data is left alone. It uses the servers that `MONGO_URI` and `REDIS_URL` name, which the development stack sets. Without them the tests refuse to run. They empty their databases before every test, and whatever listens on a default port may belong to another project.

The names of the tests describe the intended behavior, and reading them is a quick way to learn the rules of the system. For the engine, `tests/test_correlation.py` has a small helper called `Replay` that sends events to one rule at chosen moments:

```python
def test_late_events_still_count(rule) -> None:
    replay = Replay(rule(threshold = 3, window_seconds = 60))
    assert replay.send(0) is None
    assert replay.send(40) is None
    assert replay.send(20) is not None
```

No waiting, no clock, no sleep. The third event arrives last but belongs between the other two, and with it the threshold is reached. Tests like this are possible because the engine takes the time from the event.

Even speed can be tested without a clock. `test_one_more_event_does_not_make_a_rule_read_the_whole_window` gives a group with 1,000 events a `Watched` list, which counts how often somebody looks at one of them, and then sends one more event. Fewer than 100 looks have to be enough. A test that measures milliseconds would fail on a busy machine and pass on a fast one.

One test plays all four playbooks through the default rules and compares the alerts with a list: `test_the_bundled_rules_detect_every_bundled_attack` in `tests/test_engine.py`. If you change a default rule, this is the one to watch.

`tests/test_outages.py` is about databases that are gone, hang, or come back. It connects the application to a port where nothing listens, to one that accepts a connection and then says nothing, or to a server that is slow with every answer, and it can make the search for an address take forever. How many seconds a request needs depends on the machine. So the tests count how often somebody asks or waits, or they compare limits that are far apart.

The frontend has tests for the stream reader and the API client (`src/core/lib/sse.test.ts` and `src/core/lib/api.test.ts`), and `src/App.test.tsx` opens the whole application in a simulated browser. Router, stores, and queries are the real ones there, and only the answers of the server are made up. `just frontend-check` runs all of them together with the linters and the type check.

## Common Debugging Scenarios

### "Events aren't showing up in real time"

Check these in order:
1. Does the log page say "Waiting for live updates..."? Then the browser can't open the log stream. In the browser's developer tools, look at the request to `/api/v1/logs/stream` in the network tab. It should stay open. For alerts, the header says "Connecting..." instead of "Live", and the request goes to `/api/v1/alerts/stream`.
2. Is there another proxy in front of nginx that buffers responses?
3. Is Redis running? `docker compose -f dev.compose.yml exec redis redis-cli ping` should return `PONG`. When it goes away or answers too slowly, the backend logs `redis_lost`. From then on it answers the request with a 503, until it logs `redis_back`.
4. Are events being published? `docker compose -f dev.compose.yml exec redis redis-cli XLEN siem:logs` shows the stream length.

### "Correlation rules aren't firing"

1. Is the engine running? `just dev-logs engine` should show `engine_started`, and `alert_generated` for every alert. If there's a `correlation_interrupted` without a `correlation_resumed` after it, the engine is waiting for a database, and `error` says why.
2. Is it keeping up? `docker compose -f dev.compose.yml exec redis redis-cli XINFO GROUPS siem:logs` shows the group `siem-correlation`. `lag` is the number of events it hasn't received yet, and `pending` the number it hasn't acknowledged. Both should be close to zero.
3. Was Redis unreachable or full for a while? Then the backend logged `publishing_interrupted`, and the events it stored after that had to wait. The engine logs `waiting_events_published` when it catches up, within a minute after Redis is back and with at most 1,000 events per minute.
4. Did the engine log `rule_failed`? Then something in that rule is broken, and the traceback says what. The engine leaves it out and tries again when it loads the rules the next time.
5. What does the rule test say? Open the rule and click **Test**. If it finds alerts and the engine doesn't raise them, continue here. If it finds none, the conditions don't match your events. Compare the `event_filter` with the raw event in the log viewer, and check that the events have the `group_by` field.
6. Is the rule in cooldown? After firing, it stays quiet for the same group for 300 seconds of event time.
7. Did only some of the events arrive late? They count together with the others around the same time, but only while the engine still has those. When newer events come in, it lets go of everything that is more than two windows older. Then only the rule test finds the attack. `GET /v1/logs/<id>` returns both times: `timestamp` is when the event happened, and `created_at` when it was stored.
8. Is the rule enabled, and did the engine have 30 seconds to load it?
9. Did the engine restart recently, or did somebody edit the rule? In both cases the windows start empty.

### "Authentication errors on every request"

1. Check the age of the token. It's valid for 24 hours by default (`JWT_EXPIRATION_HOURS` in `app/config.py`).
2. Check that `SECRET_KEY` is the same as when the token was created. If the key changes, all existing tokens become invalid.
3. Check the `Authorization` header. It must be `Bearer <token>`, not just the token, and a token in the URL is ignored.
4. Check that the account is active. A deactivated account gets the message "Account is unknown or deactivated".

## What's Next

Now that you understand how the code works, read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas on extending this project. The challenges range from writing a detection rule (no code at all) to running more than one engine.
