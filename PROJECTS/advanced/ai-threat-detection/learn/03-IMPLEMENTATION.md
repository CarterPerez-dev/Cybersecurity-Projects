# Implementation Guide

This document walks through the actual code. We'll trace how data flows from raw log lines to scored threat alerts, explain each component's implementation, and cover the decisions behind the code.

## File Structure Walkthrough

```
backend/
├── app/
│   ├── api/
│   │   ├── deps.py              # Dependency injection (DB sessions, API key)
│   │   ├── health.py            # GET /health, GET /ready
│   │   ├── ingest.py            # POST /ingest/batch (manual log ingestion)
│   │   ├── models_api.py        # GET /models/status, POST /models/retrain
│   │   ├── stats.py             # GET /stats (time-windowed aggregates)
│   │   ├── threats.py           # GET /threats, GET /threats/{id}
│   │   └── websocket.py         # WS /ws/alerts (real-time alert stream)
│   ├── core/
│   │   ├── alerts/
│   │   │   └── dispatcher.py    # Routes scored events to storage + pub/sub
│   │   ├── detection/
│   │   │   ├── ensemble.py      # Score normalization, fusion, severity
│   │   │   ├── inference.py     # ONNX runtime (3-model inference)
│   │   │   └── rules.py         # ModSecurity-inspired rule engine
│   │   ├── enrichment/
│   │   │   ├── dbip.py          # Downloads the GeoIP databases of DB-IP
│   │   │   └── geoip.py         # Place and network of an address
│   │   ├── features/
│   │   │   ├── aggregator.py    # Redis sorted set windowed features
│   │   │   ├── encoder.py       # Feature dict -> float32 vector
│   │   │   ├── extractor.py     # 23 per-request feature extraction
│   │   │   ├── mappings.py      # Feature order, encoders, constants
│   │   │   ├── matcher.py       # Runs the pattern rules on the decoded request
│   │   │   ├── patterns.py      # Attack pattern rules (name, regex, score)
│   │   │   └── signatures.py    # Bot and scanner UA signatures
│   │   ├── ingestion/
│   │   │   ├── parsers.py       # Nginx log line parser
│   │   │   ├── pipeline.py      # 4-stage async pipeline
│   │   │   └── tailer.py        # Follows the log through rotations and restarts
│   │   ├── log_config.py        # JSON logging to stdout at LOG_LEVEL
│   │   ├── migrations.py        # Applies Alembic revisions at startup
│   │   ├── redaction.py         # Masks credentials in query strings
│   │   └── redis_manager.py     # Redis connection lifecycle, circuit breaker
│   ├── models/
│   │   ├── base.py              # TimestampedModel base class
│   │   ├── model_metadata.py    # ML model version tracking
│   │   └── threat_event.py      # Stored threat events
│   ├── schemas/                 # Pydantic response models
│   ├── services/
│   │   ├── stats_service.py     # Aggregate query builder
│   │   ├── threat_service.py    # CRUD for threat events
│   │   └── training_service.py  # Live requests as training data
│   ├── config.py                # Pydantic Settings
│   └── factory.py               # App factory + lifespan
├── ml/
│   ├── autoencoder.py           # ThreatAutoencoder PyTorch module
│   ├── data_loader.py           # CSIC 2010 dataset
│   ├── download_csic.py         # Fetches that dataset
│   ├── experiment.py            # MLflow experiment wrapper
│   ├── export_onnx.py           # PyTorch/sklearn -> ONNX export
│   ├── metadata.py              # Versions of trained models, in the database
│   ├── orchestrator.py          # End-to-end training pipeline
│   ├── scaler.py                # FeatureScaler (log + standard score)
│   ├── sessions.py              # Gives bare requests clients, times, answers
│   ├── splitting.py             # Stratified split + SMOTE
│   ├── synthetic.py             # Generated attacks and ordinary requests
│   ├── train_autoencoder.py     # AE training with early stopping
│   ├── train_classifiers.py     # RF + IF training
│   └── validation.py            # Ensemble validation + quality gates
├── cli/
│   └── main.py                  # Typer CLI (serve, train, replay, config, health)
├── alembic/versions/            # Database revisions
└── tests/                       # pytest suite
```

## Building the Log Ingestion Pipeline

### Step 1: Parsing Nginx Log Lines

The parser turns raw text into structured data. An nginx combined-format line looks like:

```
93.184.216.34 - - [15/Mar/2026:09:22:31 +0000] "GET /api/users?id=1 HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
```

The `parse_combined` function in `parsers.py` takes a line apart at its quotes:

```python
def parse_combined(line: str) -> ParsedLogEntry | None:
    try:
        prefix, request_line, status_size, referer, _, user_agent, *_ = line.split('"')

        bracket_open = prefix.rindex("[")
        bracket_close = prefix.rindex("]")
        timestamp = datetime.strptime(
            prefix[bracket_open + 1:bracket_close],
            _TIMESTAMP_FMT,
        )
        method, path, query_string = _split_request(request_line)
        status_code, response_size, *_ = status_size.split()
        ...
    except (ValueError, IndexError):
        return None
```

**Why this works:** Nginx combined format always quotes the request line, referer, and user-agent, and nginx writes a quote inside one of them as `\x22`. The parts between the quotes are therefore always the same ones, whatever the client sends.

Two of the parts still need care, because the client decides what they contain. A request the parser can't read is a request nobody looks at, so anyone who can confuse the parser can hide from the detector.

**The username:** The third field of `prefix` is the Basic auth username. nginx logs whatever the client sends there, even if the site has no login. `curl -u 'a [:b'` produces `93.184.216.34 - a [ [15/Mar/2026:09:22:31 +0000]`. The timestamp is always the last thing before the request, so `rindex` finds the right brackets and nothing in front of them matters.

**The request line:** nginx accepts any number of spaces between the method and the URI, and logs them all. Splitting `GET  /index.php HTTP/1.1` at every space gives an empty URI. `_split_request` relies only on what is fixed: the method ends at the first space, and the protocol, if there is one, follows the last:

```python
def _split_request(request_line: str) -> tuple[str, str, str]:
    method, _, target = request_line.partition(" ")
    uri, _, protocol = target.rpartition(" ")
    if not protocol.startswith(_PROTOCOL_PREFIX):
        uri = target
    path, _, query_string = uri.strip().partition("?")
    return method, path, query_string
```

The result is a frozen, slotted `ParsedLogEntry` dataclass. Frozen because parsed entries should never be mutated. Slotted for memory efficiency when processing thousands of entries.

### Step 2: The 4-Stage Pipeline

The `Pipeline` class in `pipeline.py` chains four async workers connected by sized queues:

```
raw_queue (1000) → [parse] → parsed_queue (500) → [features]
→ feature_queue (200) → [detect] → alert_queue (100) → [dispatch]
```

Each queue has a max size that provides backpressure. If the detection stage falls behind, the feature queue fills up, which blocks the feature worker, which backs up the parsed queue, which eventually backs up the raw queue. When the raw queue is full, the tailer waits, and the lines stay in the log file.

The pipeline spawns four `asyncio.Task` objects:

```python
async def start(self) -> None:
    self._tasks = [
        asyncio.create_task(self._parse_worker(), name="parse"),
        asyncio.create_task(self._feature_worker(), name="feature"),
        asyncio.create_task(self._detection_worker(), name="detection"),
        asyncio.create_task(self._dispatch_worker(), name="dispatch"),
    ]
```

Each worker follows the same pattern: pull from input queue, process, push to output queue, loop. Shutdown uses a poison-pill (`None`) that cascades through the chain:

```python
async def stop(self) -> None:
    await self.raw_queue.put(None)
    await asyncio.gather(*self._tasks)
```

When the parse worker sees `None`, it forwards it to the parsed queue and exits. The feature worker sees `None` on the parsed queue, forwards it, and exits. This cascades until all workers have stopped.

A failure inside a stage must not cost the request. `_windowed_features` shows the pattern:

```python
try:
    with self._redis_breaker.guard():
        return await self._aggregator.record_and_aggregate(...)
except RedisError as exc:
    self._report("window_errors", f"Request scored without ...: {exc}")
return ClientWindow.of_one_request(...).features()
```

The rules that look for payloads don't need Redis, so an attack is still detected. `_report` counts every failure and logs one of each kind per minute. Without that limit, an outage would write one traceback per request and push everything else out of the log.

**Why a circuit breaker:** A Redis that is down refuses the connection at once. One that hangs costs a timeout of 2 seconds for each command, and all requests behind the current one wait too. `RedisBreaker` in `redis_manager.py` lets one request find out:

```python
@contextmanager
def guard(self) -> Iterator[None]:
    if time.monotonic() < self._retry_at:
        raise RedisError(self._failure)
    try:
        yield
    except RedisError as exc:
        self._failure = str(exc)
        self._retry_at = time.monotonic() + REDIS_RETRY_SECONDS
        raise
```

For the next 5 seconds, `guard` raises the same error again without sending the command. The code around it only has to handle a failed command, and doesn't notice the difference. `factory.py` hands the same breaker to the pipeline and to the alert dispatcher. With one each, both would have to find out for themselves, again and again.

**Why the features aren't simply zero:** No client in the training data has zero requests, so the models have never seen such a vector. That would be harmless for a while. But attacks stored during the outage become training data. After the next retrain, the random forest would take "all zeros" for the sign of an attack and rate ordinary visitors accordingly in the next outage. The features of a client's first request are values the models know from every client.

### Step 3: Following the Log File

The `LogTailer` in `tailer.py` is one asyncio task that looks for new lines every two seconds. It polls because inotify events don't cross every kind of Docker mount:

```python
async def _follow(self) -> None:
    while True:
        try:
            if not await self._queue_new_lines() and self._open_next():
                await self._queue_new_lines()
            self.is_reading = True
        except OSError as exc:
            self.is_reading = False
            self._warn("Cannot read the log, trying again: %s", exc)
        await asyncio.sleep(POLL_INTERVAL_SECONDS)
```

A missing log or a missing permission is therefore no reason to stop. `/ready` reports `is_reading` as `"log"`.

`_queue_new_lines` reads complete lines from the offset on and puts them into the queue one by one:

```python
while lines := self._read_lines():
    found = True
    try:
        for line in lines:
            if text := line.decode("utf-8", errors="replace").strip("\r\n"):
                await self._queue.put(text)
            self._offset += len(line)
    finally:
        self._save_position()
```

`queue.put` waits while the queue is full, and the offset moves only after a line is in the queue. At any moment the offset therefore says exactly which lines the pipeline has received. `_save_position` writes it to a file together with the inode, also when the task is cancelled in the middle of a batch. A normal restart loses no line and repeats none.

**Why inode tracking matters:** The filename `access.log` can point to different files over time due to rotation. The inode is the file system's identity for the actual file. After a restart, `_resume` looks for the saved inode among `access.log` and its rotated files, because the lines that are still missing may be in `access.log.1`.

**When to switch to the new file:** A rotation is not one event. logrotate renames `access.log`, and nginx goes on writing to the renamed file until it is told to reopen its log. Its worker processes then do that one after another. If the tailer switched as soon as a new `access.log` appears, it would miss the last lines of the old one. `_open_next` is therefore only called after an interval in which the open file has not grown, and it stays with that file as long as the new one is empty.

**Why only a regular file counts as a log:** The nginx image has a link to `/dev/stdout` where its log would be, so that `docker logs` shows the requests. Docker copies that link into a new volume when it creates the nginx container, which can be seconds before nginx starts and writes a log of its own. Followed from the backend's container, the link leads to the output of the backend. `_open` refuses to read it, and the next poll looks again.

**When a read fails:** On a network volume, an open file can stop working for good, because somebody deleted it on the server. `_read_lines` then calls `_resume` as well. It opens the same file again if it can still find it, and the new log if it can't.

**Why the file is read on the event loop:** Blocking calls usually belong in a thread. These lines were written a moment ago, so they come from the page cache. Reading 256 KB takes less time than handing the call to a thread and back.

## Building the Feature Extraction System

### Where a Request Comes From

The first thing the feature stage does with a request is to locate its client. `GeoIPService` in `geoip.py` asks two databases, one of cities and one of networks, and `Databases.find` puts the answers together:

```python
>>> await geoip.lookup("8.8.8.8")
GeoResult(country='US', country_name='United States', city='Mountain View',
          lat=37.422, lon=-122.085, asn=15169, org='Google LLC', source='DB-IP')
```

The country code is a feature for the models. The rest is for the person who looks at the alert: an attack from a hosting provider means something else than one from the network of a phone company.

The databases are files that change every month. `DbIpClient` in `dbip.py` gets a new one while lookups go on, and `_store` makes sure that nothing can go wrong with the old one:

```python
unfinished = path.with_suffix(UNFINISHED_SUFFIX)
unpacker = zlib.decompressobj(GZIP_WINDOW_BITS)
size = 0
try:
    with unfinished.open("wb") as file:
        async for chunk in response.aiter_raw():
            unpacked = unpacker.decompress(chunk)
            size += len(unpacked)
            if size > MAX_DATABASE_BYTES:
                raise ValueError(...)
            file.write(unpacked)
            if unpacker.eof:
                break
        else:
            raise EOFError("the file ends too early")
    open_database(unfinished).close()
    ...
    unfinished.replace(path)
except (httpx.HTTPError, OSError):
    raise
except Exception as exc:
    condition = _any_file_but(response) if size else {}
    return Rejection(f"{type(exc).__name__}: {exc}", condition)
finally:
    unfinished.unlink(missing_ok=True)
```

**Why the file has another name at first:** A download can end in the middle, and a server that is in trouble likes to send an error page with status 200. If the backend wrote straight to `path`, either one would destroy a database that worked. Here the old file is untouched until the new one is complete, matches the checksum that gzip has at its end, and can be opened. `replace` is a single step for the file system. Anybody who opens `path` gets the old database or the new one, and never half of one. `DatabaseFile.load` then opens the new one. The service also calls it once a minute, in case somebody else has replaced a file, so no update needs a restart.

**Why opening it is not enough:** A server can have the wrong file under the right name. geoip2 opens an ASN database as readily as a city database, and refuses each lookup that does not suit it. Such a file would cost every location, and for a whole month, because it is new. `open_database` is therefore `DatabaseFile.open`, which knows what the database is for and tries it once:

```python
reader = Reader(path)
with suppress(AddressNotFoundError):
    self._lookup(reader, SAMPLE_ADDRESS)
return reader
```

**Why a download has limits:** `TIMEOUT_SECONDS` is how long the server may be silent. One that sends a byte every few seconds never exceeds that, and its download would never end, so `download` also puts an `asyncio.timeout` around the whole transfer. The size needs a limit as well: 600 KB of gzip can unpack to 600 MB, on the disk that PostgreSQL writes to. And the loop stops where the gzip data ends, because zlib collects everything behind that in memory.

**Why the file keeps the date of DB-IP:** `_store` sets the time of the file to the `Last-Modified` header of the answer. The age of the file is then the age of the data, and the next request can say `If-Modified-Since`. If there is nothing newer, the server answers 304 and sends no file.

**Why two months are tried:** The name of a file contains its month, and on the first of a month the new one is missing for some hours. A 404 for this month therefore leads to the edition of last month, and only a second 404 is an error. A file of this month that is of no use leads there as well, because the places of last month are better than none.

**Why a rejected file is remembered:** Until DB-IP repairs a broken file, every try would get the same one again, and 60 MB an hour add up to 1.4 GB a day. `DbIpClient` therefore does what a browser does with a page in its cache. It keeps the `ETag` and the `Last-Modified` of a file that `_store` has rejected, sends them as `If-None-Match` and `If-Modified-Since` the next time, and the server answers 304 until there is another file. This is only in memory, so a restart gives every file another chance.

**Why not every failure is remembered:** A broken connection or a full disk says nothing about the file, so `_store` passes such an error on, and the next try starts over. An answer from which nothing can be unpacked is an error page. When the server is all right again, the file it sends is older than that page, and a server that only compares dates would answer 304 for the rest of the month. Asking again costs next to nothing here, because `_store` stops at the first chunk.

**Why the start waits for 15 seconds at most:** Without a city database, the first attacks would be stored without a place for good. `start` therefore gives the first downloads a moment, which is enough for 65 MB at 40 Mbit/s. After that the backend starts without places, and the downloads go on in the background. As soon as there is a city database, however old, no start waits.

### Per-Request Features

The `extract_request_features` function in `extractor.py` computes 23 features from a single `ParsedLogEntry`:

```python
def extract_request_features(
    entry: ParsedLogEntry,
    country_code: str = "",
) -> dict[str, int | float | bool | str]:
    uri = request_uri(entry)
    ua_lower = entry.user_agent.lower()
    non_alnum = sum(1 for c in entry.path if not c.isalnum())
    path_len = len(entry.path)

    _, ext = splitext(entry.path)

    return {
        "http_method": entry.method,
        "path_depth": len([s for s in entry.path.split("/") if s]),
        "path_entropy": _shannon_entropy(entry.path),
        ...
        "is_known_scanner": is_known_scanner(entry.user_agent),
        "has_attack_pattern": bool(matching_rules(entry)),
        ...
    }
```

Each feature is deliberately chosen for a specific detection signal:

- `path_entropy` catches attack payloads that have high randomness compared to normal URL paths
- `special_char_ratio` flags paths with unusual concentrations of non-alphanumeric characters (common in SQL injection and XSS payloads)
- `has_double_encoding` detects evasion techniques where attackers encode their payloads twice to bypass basic URL decoding
- `is_known_scanner` matches User-Agent strings against a curated list of known scanning tools. Several names on it are short, so they only count as whole words: `ZAP/2.14.0` is a scanner, `Zapier` is not
- `has_attack_pattern` is set by the same `matching_rules` that the rule engine uses, described below

### Windowed Aggregation

The `WindowAggregator` in `aggregator.py` computes 12 per-IP behavioral features using Redis sorted sets. The entire operation happens in a single pipelined round-trip:

```python
async def record_and_aggregate(
    self, ip, request_id, path, path_depth,
    method, status_code, user_agent, response_size, timestamp,
) -> dict[str, float]:
    members = {
        "requests": request_id,
        "paths": _hash_member(path),
        "statuses": f"{status_code}:{request_id}",
        ...
    }
    keys = {name: f"ip:{ip}:{name}" for name in members}

    pipe = self._redis.pipeline()
    for name, member in members.items():
        pipe.zadd(keys[name], {member: timestamp})
        pipe.zremrangebyscore(keys[name], "-inf", timestamp - KEY_TTL)
        pipe.expire(keys[name], KEY_TTL)

    pipe.zcount(keys["requests"], timestamp - WINDOW_1M, "+inf")
    ...
    for name in ("statuses", "sizes", "methods", "depths"):
        pipe.zrevrangebyscore(
            keys[name], "+inf", since_5m, start=0, num=MAX_WINDOW_MEMBERS,
        )
    ...

    replies = (await pipe.execute())[-_READS_PER_REQUEST:]
```

The pipeline packs 31 Redis commands into a single round-trip:
- 7 `ZADD` to record the new request across all sorted sets
- 7 `ZREMRANGEBYSCORE` to trim entries older than 15 minutes
- 7 `EXPIRE` to set TTL on all keys
- 5 `ZCOUNT` for request counts at 1m/5m/10m windows and unique counts
- 5 `ZREVRANGEBYSCORE` for the latest members (statuses, sizes, methods, depths, request times)

**Why the reads have a limit:** Without `MAX_WINDOW_MEMBERS`, the replies would grow with the client's request rate. One feature worker serves all clients, so a single fast client could slow the pipeline down for everybody, and alerts would come later and later. `ZREVRANGEBYSCORE` starts at the newest member, so the limit of 500 cuts off the oldest requests. The counts come from `ZCOUNT` and stay exact.

**Why MD5 hashing for some members:** Sorted sets use members as unique identifiers. For paths and user agents, we want to count unique values. Hashing provides a fixed-size member that deduplicates effectively without storing full strings in Redis:

```python
def _hash_member(value: str) -> str:
    return hashlib.md5(value.encode(), usedforsecurity=False).hexdigest()[:16]
```

The `usedforsecurity=False` flag avoids FIPS compliance warnings since we're using MD5 for deduplication, not cryptographic security.

`ClientWindow` holds what came back, and its `features` method turns it into the 12 features. The training code builds the same class from generated requests, so there is one definition of every windowed feature. **Inter-request time statistics**, for example, capture the timing pattern of requests from a single IP:

```python
gaps_ms = [
    (later - earlier) * 1000
    for earlier, later in pairwise(sorted(self.timestamps_10m))
]
return {
    ...
    "inter_request_time_mean": _mean(gaps_ms),
    "inter_request_time_std": math.sqrt(_variance(gaps_ms)),
}
```

Legitimate users have irregular request spacing (reading pages, clicking links). Automated tools have uniform spacing. A low standard deviation relative to the mean is a bot fingerprint.

### Feature Encoding

The `encode_for_inference` function in `encoder.py` transforms the mixed-type feature dictionary into a 35-element `float32` vector:

```python
def encode_for_inference(features):
    vector: list[float] = []

    for name in FEATURE_ORDER:
        raw = features[name]

        if name in BOOLEAN_FEATURES:
            vector.append(1.0 if raw else 0.0)
        elif name in CATEGORICAL_ENCODERS:
            vector.append(float(CATEGORICAL_ENCODERS[name].get(str(raw), 0)))
        elif name == "country_code":
            vector.append(_encode_country(str(raw)))
        else:
            vector.append(float(raw))

    return vector
```

`FEATURE_ORDER` defines the canonical ordering. This ordering must be identical at training and inference time. The `InferenceEngine` validates this by checking the `feature_names` field in `scaler.json` against `FEATURE_ORDER` at model load time.

Country codes use deterministic ordinal encoding (A=1, Z=26, two characters -> 1 to 676). This avoids one-hot encoding which would blow up the feature dimension.

## Building the Detection Engine

### The Rule Engine

The `RuleEngine` in `rules.py` evaluates every request against pattern rules, behavioral rules, and double encoding:

```python
class RuleEngine:
    def score_request(self, features, entry) -> RuleResult:
        payloads = [(rule.name, rule.score) for rule in matching_rules(entry)]
        behavior = self._match_behavior(features, entry)

        matched = payloads + behavior
        if DOUBLE_ENCODED.search(request_uri(entry)):
            matched.append(("DOUBLE_ENCODING", _DOUBLE_ENCODING_SCORE))
```

`matching_rules` in `core/features/matcher.py` runs the regexes of `PATTERN_RULES` over every form of the request:

```python
def matching_rules(entry: ParsedLogEntry) -> list[PatternRule]:
    uri_forms = _decoded_forms(request_uri(entry))
    header_forms = [
        *_decoded_forms(_unescape(entry.user_agent)),
        *_decoded_forms(_unescape(entry.referer)),
    ]

    matched: list[PatternRule] = []
    for rule in PATTERN_RULES:
        texts = uri_forms if rule.decoded else uri_forms[:1]
        if rule.headers:
            texts = texts + header_forms
        if any(rule.pattern.search(text) for text in texts):
            matched.append(rule)
    return matched
```

`request_uri` undoes nginx's `\xHH` escaping, and `_decoded_forms` adds up to two URL-decoded versions. Each form is searched by itself, because a pattern may ask for the end of the text. Only LOG4SHELL has `headers = True`. The other patterns would misfire there, because a Referer is the address of some other page: a visitor who arrives from `https://example.com/login?redirect_uri=https://app.example.com/cb` is not attempting an open redirect.

`_match_behavior` checks the scanner names and the two threshold rules. HIGH_ERROR_RATE has a `min_requests_5m` of 20, because a ratio means nothing before a client has sent a few requests. If only behavioral rules matched, `RuleResult.behavioral` is `True`, and the dispatcher uses it to raise one alert instead of hundreds.

The scoring logic applies a boost for multi-rule matches:

```python
        scores = sorted([s for _, s in matched], reverse=True)
        threat_score = min(
            scores[0] + _BOOST_PER_ADDITIONAL_RULE * (len(scores) - 1),
            1.0,
        )
```

A request matching SQL injection (0.85) + double encoding (0.40) + scanner UA (0.50) scores `0.85 + 0.05 * 2 = 0.95` because the highest rule score (0.85) gets a 0.05 boost per additional match (2 more rules = +0.10).

### ONNX Inference

The `InferenceEngine` in `inference.py` loads three ONNX sessions and runs them in sequence on each batch:

```python
def predict(self, batch: np.ndarray) -> dict[str, list[float]] | None:
    if not self._loaded:
        return None

    ae_input = self._scaler.transform(batch)
    ae_reconstructed = self._ae_session.run(None, {"features": ae_input})[0]
    ae_errors = np.mean((ae_input - ae_reconstructed)**2, axis=1)

    rf_result = self._rf_session.run(None, {"features": batch})
    rf_proba = self._extract_rf_proba(rf_result[1])

    if_scores_raw = self._if_session.run(
        None, {"features": batch}
    )[1].flatten()

    return {
        "ae": ae_errors.tolist(),
        "rf": rf_proba.tolist(),
        "if": if_scores_raw.tolist(),
    }
```

**Why only the autoencoder gets scaled input:** Its reconstruction error is a mean over all features, so each of them has to come in a comparable unit. `self._scaler` is the `FeatureScaler` the autoencoder was trained with, loaded from `scaler.json`. The file holds the mean and the divisor of each feature and the names of the features that are scaled by their logarithm, so a model always gets the preprocessing it was trained with. The random forest and isolation forest split one feature at a time and don't care about units, so they receive the unscaled batch.

**Why single-threaded ONNX sessions:** The backend runs on asyncio's single-threaded event loop. If ONNX Runtime spins up its own thread pool, those threads compete with the event loop for CPU. Setting `inter_op_num_threads=1` and `intra_op_num_threads=1` keeps everything on one core and avoids contention.

### Score Blending in the Pipeline

The detection worker in `pipeline.py` ties rules and ML together:

```python
async def _detection_worker(self) -> None:
    running = True
    while running:
        batch, running = await self._next_batch()
        model_scores = await self._score_with_ml(batch)
        for enriched, per_model in zip(batch, model_scores, strict=True):
            try:
                scored = self._score_request(enriched, per_model)
                await self._alert_queue.put(scored)
                ...
```

`_next_batch` waits for one request and takes along those already queued behind it, up to `BATCH_SIZE`. `_score_with_ml` runs `engine.predict` on the whole batch in a worker thread and returns one dictionary of normalized scores per request, or `None` for each if there are no models or the call fails. `_score_request` puts the two scores together:

```python
rule_result = self._rule_engine.score_request(enriched.features, enriched.entry)
final_score = rule_result.threat_score
if per_model is not None:
    fused = fuse_scores(per_model, self._ensemble_weights)
    final_score = max(final_score, blend_scores(fused, final_score))
```

When ML models are available, the final score is the blend of both, but never less than the rule score. When ML is unavailable (cold start, or a failing model), the rule score becomes the final score directly. The `detection_mode` field on `ScoredRequest` tracks which path was taken.

## Building the ML Training Pipeline

### Training Data That Looks Like Live Traffic

The generators in `ml/synthetic.py` only decide what is requested. `generate_mixed_dataset` hands their requests to `as_sessions`, which spreads them over clients and gives every request a time and an answer, and `vectorize` computes the 35 features the way the pipeline does:

```python
normal = as_sessions(generate_normal_requests(n_normal), NORMAL_UAS)
attacks = [
    *as_sessions(injections, NORMAL_UAS),
    *as_sessions(log4shell, NORMAL_UAS + LOG4SHELL_PAYLOADS),
    *as_sessions(scans, SCANNER_UAS),
]

X = np.array(vectorize(normal) + vectorize(attacks), dtype=np.float32)
```

Payloads are written the way nginx logs them, mostly percent-encoded, and ordinary requests include encoded searches, tokens, and hashed file names. The CSIC loader in `ml/data_loader.py` sends its requests through the same two functions.

`tests/test_training_parity.py` guards this. It writes generated requests as log lines, sends them through the real pipeline, and compares all 35 features of every row with what `vectorize` computed. A second test checks that no context feature separates attacks from normal requests.

### Retraining on Live Traffic

`POST /models/retrain` starts from `load_live_vectors` in `services/training_service.py`:

```python
for vector, matched_rules, reviewed, review_label in events:
    if reviewed and review_label:
        is_attack = review_label == ATTACK_LABEL
    elif _PAYLOAD_RULES.intersection(matched_rules or ()):
        is_attack = True
    else:
        continue
    (attack if is_attack else normal).append(vector)
```

The database holds only requests that alerted, so it can't provide ordinary ones. Those come from `NormalSampler`, to which the dispatcher offers every LOW request. `complete_with_synthetic` then adds generated requests, so that both classes are present however little live data there is.

The endpoint records the job in `app.state.retrain_job` before it answers. From that moment on, a second call gets a 409, and `GET /models/status` reports the job in `last_retrain` with its state, the result of the quality gates, or the error. Data generation and training run in worker threads, so the pipeline and the API keep running meanwhile.

### The Training Orchestrator

`TrainingOrchestrator.run()` in `orchestrator.py` executes the full pipeline:

```python
def run(self, X: np.ndarray, y: np.ndarray) -> TrainingResult:
    self._output_dir.mkdir(parents=True, exist_ok=True)

    split = prepare_training_data(X, y)

    tracked_run = VigilExperiment(
        self._experiment_name,
        tracking_uri=settings.mlflow_tracking_uri,
    )
    with (
        tracked_run as experiment,
        TemporaryDirectory(
            prefix=STAGING_PREFIX, dir=self._output_dir
        ) as staging_name,
    ):
        staging = Path(staging_name)
        experiment.log_params({
            "epochs": self._epochs,
            "batch_size": self._batch_size,
            "n_samples": len(X),
            "n_attack": int(np.sum(y == 1)),
            "n_normal": int(np.sum(y == 0)),
            "n_features": X.shape[1],
        })

        ae_result = self._train_ae(split.X_normal_train)
        rf_result = self._train_rf(split.X_train, split.y_train)
        if_result = self._train_if(split.X_normal_train)

        self._export_models(staging, ae_result, rf_result, if_result)
        ...
        if passed:
            for name in ARTIFACT_FILENAMES:
                (staging / name).replace(self._output_dir / name)
```

Note the training data used by each model:
- Autoencoder: `X_normal_train` (normal traffic only, no attacks)
- Random Forest: `X_train, y_train` (labeled mix of normal + attack, with SMOTE)
- Isolation Forest: `X_normal_train` (normal traffic only)

The autoencoder and isolation forest learn what "normal" looks like. The random forest learns to distinguish normal from attack. This mix of supervised and unsupervised approaches is the core of the ensemble strategy.

### Autoencoder Training

The training loop in `train_autoencoder.py` uses standard PyTorch patterns with a few specific choices:

```python
model = ThreatAutoencoder(input_dim=input_dim)
optimizer = torch.optim.AdamW(
    model.parameters(), lr=lr, weight_decay=1e-5, betas=(0.9, 0.999)
)
scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
    optimizer, mode="min", factor=0.5, patience=5, min_lr=1e-6
)
```

- **AdamW** instead of plain Adam: Weight decay regularization helps prevent the autoencoder from memorizing training data. We want it to learn general patterns of normal traffic, not specific requests.
- **ReduceLROnPlateau**: Halves the learning rate when validation loss plateaus for 5 epochs. This prevents oscillating around a minimum.
- **Gradient clipping** at `max_norm=1.0`: Scaled features are mostly within a few units of 0, but a flag that is rarely set arrives as 5 or 10. Clipping keeps such a row from throwing the weights around.
- **Early stopping** with patience 10: Stops training when validation loss hasn't improved for 10 epochs. Prevents overfitting.

The threshold calibration happens after training completes:

```python
model.eval()
with torch.no_grad():
    val_errors = model.compute_reconstruction_error(val_tensor)
threshold = float(np.percentile(val_errors.numpy(), percentile))
```

With the default `AE_THRESHOLD_PERCENTILE` of 99.5, the 99.5th percentile of reconstruction errors on the validation set becomes the anomaly threshold. Roughly 0.5% of normal traffic then gets an autoencoder score above 0.5. That alone raises no alert, because the other two models and the blend with the rule score come after it.

### Ensemble Validation and Quality Gates

After training, `validate_ensemble` in `validation.py` tests the full ensemble, and then each model alone, against a held-out test set:

```python
def validate_ensemble(
    model_dir, X_test, y_test,
    ensemble_weights=None, pr_auc_gate=0.85, f1_gate=0.80,
) -> ValidationResult:
    engine = InferenceEngine(model_dir=str(model_dir))
    raw_scores = engine.predict(X_test.astype(np.float32))

    normalized = normalize_predictions(raw_scores, engine.threshold)
    fused = np.array([fuse_scores(scores, weights) for scores in normalized])

    metrics = classification_metrics(y_test, fused)
    model_metrics = {
        model: classification_metrics(
            y_test, np.array([scores[model] for scores in normalized])
        )
        for model in raw_scores
    }
    ...
```

`classification_metrics` turns scores into precision, recall, F1, PR-AUC, and ROC-AUC. Only the numbers of the ensemble go through the quality gates. Those of the single models are there for you: the Models page shows them next to each other, so you can see what a model contributes and which one you could do without.

The orchestrator passes the configured ensemble weights as `ensemble_weights`, so the gates judge the ensemble that will score live traffic.

**What a perfect score means here:** Training on generated data alone ends with an F1 of 1.0. Every generated attack matches a pattern rule or names a scanner, so `has_attack_pattern` and `is_known_scanner` already separate the two classes. The gates catch a training run that went wrong. They don't tell you how the models do on an attack that no rule matches.

**Why PR-AUC instead of ROC-AUC as the primary gate:** In threat detection, the class distribution is heavily imbalanced (1-5% attacks vs. 95-99% normal). ROC-AUC can look great even when the model has a high false positive rate because the overwhelming number of true negatives inflates the metric. PR-AUC focuses on precision and recall for the positive class (attacks), making it a more honest metric for imbalanced detection problems.

The quality gates (PR-AUC >= 0.85, F1 >= 0.80) prevent deploying models that would flood analysts with false positives. If either gate fails, `passed_gates` is `False`, and the orchestrator leaves the new models in the staging directory, which is deleted at the end of the run. The files in `MODEL_DIR` and the metadata in the database stay as they are, the retrain endpoint reports the result, and `vigil train` exits with 1.

The rejected models can still be examined. MLflow keeps the five files of every run, and they are all that `InferenceEngine` needs, because `export_autoencoder` writes the weights into `ae.onnx` instead of a second file next to it. The log names the run at the end of a training. In the backend container, this gets its files:

```bash
python -m mlflow artifacts download --run-id <run_id> --dst-path /tmp/rejected
```

**Why a staging directory:** The backend loads whatever is in `MODEL_DIR` at its next start, so nothing unchecked may ever be written there. The staging directory is a subdirectory of it and not somewhere under `/tmp`, because `MODEL_DIR` is a Docker volume. Moving a file within a filesystem is one atomic step. Between two filesystems it isn't possible at all, only copying is.

## Building the Alert System

### Dispatcher

The `AlertDispatcher` in `dispatcher.py` receives `ScoredRequest` objects from the pipeline's dispatch stage:

```python
async def dispatch(self, scored: ScoredRequest) -> None:
    severity = classify_severity(scored.final_score)

    logger.info("threat_event", extra={"fields": {"severity": severity, ...}})

    if severity not in ("HIGH", "MEDIUM"):
        await self._sampler.offer(scored)
        return
    if scored.rule_result.behavioral and await self._is_repeat(scored, severity):
        return

    try:
        await self._store_event(scored)
    finally:
        await self._publish_alert(scored, severity)
```

Every event is logged as one JSON line on stdout, as long as `LOG_LEVEL` is `INFO` or `DEBUG`:

```json
{"time": "2026-12-26T03:22:32.887765+00:00", "level": "INFO", "logger": "app.core.alerts.dispatcher", "message": "threat_event", "severity": "LOW", "score": 0.112, "mode": "hybrid", "rules": [], "ip": "203.0.113.9", "method": "GET", "path": "/search", "query": "q=shoes&token=***", "status": 200, "referer": "", "user_agent": "Mozilla/5.0 (X11; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0"}
```

For a LOW request this line is the only trace, so it's where to look for an attack that the scoring underrated. Query strings carry credentials, so `redact_query` masks the values of parameters such as `token`, `password`, and `code`. Stored events and live alerts go through the same function. The log line and the alert hold the first 2,048 characters of the query string, the stored event as many as the rules inspect. `configure_logging` in `core/log_config.py` sets this up for the project's own loggers. uvicorn only configures its own, and Python drops INFO records of a logger that nobody configured.

Only MEDIUM and HIGH severity events are stored to PostgreSQL and published to the WebSocket channel. This keeps storage bounded while ensuring analysts have full context for non-trivial threats.

**Why `finally`:** The live alert must not depend on the database. If the insert fails, the alert still goes out, and the exception still reaches the dispatch worker, which counts it in `dispatch_errors`.

**Why `_is_repeat`:** A flood makes every request of its client match RATE_ANOMALY. `_is_repeat` sets one Redis key per client, rule, severity, and 10-minute window with `NX`, and only the request that creates a key gets through. The window comes from the timestamp in the log line, so replaying an old log raises the alerts it would have raised live. A request with a payload never takes this path.

The pub/sub publish sends a Pydantic-serialized JSON payload:

```python
async def _publish_alert(self, scored, severity):
    alert = WebSocketAlert(
        timestamp=scored.entry.timestamp,
        source_ip=scored.entry.ip,
        request_method=scored.entry.method,
        request_path=scored.entry.path,
        query_string=redact_query(scored.entry.query_string),
        threat_score=scored.final_score,
        severity=severity,
        component_scores={
            **scored.rule_result.component_scores,
            **(scored.ml_scores or {}),
        },
    )
    with self._redis_breaker.guard():
        await self._redis.publish(ALERTS_CHANNEL, alert.model_dump_json())
```

### WebSocket Relay on the Backend

The backend only learns that a browser has left by reading from the connection. `_relay` in `websocket.py` therefore has a second task that reads while it waits for alerts:

```python
leaving = asyncio.create_task(_drain(websocket))
try:
    while True:
        message = await pubsub.get_message(
            ignore_subscribe_messages = True,
            timeout = MESSAGE_WAIT_SECONDS,
        )
        if leaving.done():
            return
        if message is not None:
            await websocket.send_text(message["data"])
finally:
    leaving.cancel()
```

**Why the second task only reads:** Everything that can fail happens in `_relay`, and `ws_alerts`, which waits for it, catches it: a browser that vanished, or a Redis that is gone. The error of a task that nobody waits for has nowhere to go. asyncio logs it as "Task exception was never retrieved", with a traceback. If sending were such a task, that would happen each time somebody closes the dashboard.

**Why it subscribes before it accepts:** An open connection is then one that alerts arrive on. Without Redis the client is turned away, the dashboard shows that it's not connected, and the backoff below applies.

### WebSocket Relay on the Frontend

The `useAlerts` hook in `useAlerts.ts` manages the WebSocket connection with Zustand state and exponential backoff reconnect:

```typescript
useEffect(() => {
  let ws: WebSocket
  let retryTimer: ReturnType<typeof setTimeout> | undefined
  let retryCount = 0

  function connect() {
    ws = new WebSocket(getWsUrl())

    ws.onmessage = (event) => {
      const parsed = WebSocketAlertSchema.safeParse(JSON.parse(event.data))
      if (parsed.success) {
        alertsReceived += 1
        addAlert({ ...parsed.data, id: String(alertsReceived) })
      }
    }

    ws.onclose = () => {
      setConnected(false)
      scheduleReconnect()
    }
    ...
  }

  function scheduleReconnect() {
    const delay = Math.min(
      ALERTS.RECONNECT_BASE_MS * 2 ** retryCount,
      ALERTS.RECONNECT_MAX_MS
    )
    retryCount += 1
    retryTimer = setTimeout(connect, delay)
  }

  connect()

  return () => {
    clearTimeout(retryTimer)
    ws.onerror = null
    ws.onclose = null
    ws.close()
    clear()
  }
}, [addAlert, setConnected, setError, clear])
```

**Why the cleanup removes the handlers:** `close()` returns at once, and the browser reports the closing later. By then the page is gone, but `onclose` would still schedule a reconnect. The new socket would belong to nobody, stay open, and write every alert into the store once more. React's StrictMode makes this easy to see in development, because it mounts every component twice.

**Why Zod validation:** The WebSocket receives raw JSON from the server. `safeParse` validates the shape matches `WebSocketAlertSchema` before adding it to state. This prevents corrupt or unexpected messages from crashing the UI.

**Why a counter as id:** The feed needs a React key that stays with an alert when newer ones push it down. `crypto.randomUUID()` looks like the obvious choice, but browsers only offer it on HTTPS and on localhost. On a dashboard behind a plain HTTP proxy, every alert would throw.

**Why a ring buffer:** The alert store caps at `ALERTS.MAX_ITEMS` (50). New alerts prepend and old ones are dropped. This bounds memory usage and keeps the feed focused on recent activity.

**Why exponential backoff:** If the backend restarts or the network hiccups, the WebSocket connection drops. Exponential backoff (1s, 2s, 4s, ... capped at 30s) prevents hammering the server during an outage while recovering quickly from brief interruptions.

### Pages Without Data

An empty threats table says "nothing happened". If the API is down, the dashboard must not look the same. React Query keeps the two apart: `data` stays `undefined` until an answer has arrived, whatever the reason. Each page therefore asks for `data` first and for `error` second:

```tsx
if (!stats) {
  return statsError ? (
    <LoadError subject="the statistics" error={statsError} onRetry={refetch} />
  ) : (
    <div className={styles.loading}>Loading dashboard...</div>
  )
}
```

`LoadError` names the reason and offers a retry. Checking `isLoading` would not be enough. It is also `false` after the last failed attempt, and while the browser is offline and the query is paused.

## Application Lifecycle

The `factory.py` lifespan manages startup and shutdown:

```python
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    engine = create_async_engine(settings.database_url)
    app.state.session_factory = async_sessionmaker(engine, ...)

    await upgrade_database(engine)

    await redis_manager.connect()
    redis_client = redis_manager.client
    redis_breaker = RedisBreaker()

    geoip = GeoIPService(settings.geoip_db_path, settings.geoip_download_dir)
    await geoip.start()

    dispatcher = AlertDispatcher(
        redis_client=redis_client,
        session_factory=app.state.session_factory,
        redis_breaker=redis_breaker,
    )

    inference_engine = _load_inference_engine()
    app.state.detection_mode = "hybrid" if inference_engine else "rules"

    pipeline = Pipeline(
        redis_client=redis_client, rule_engine=RuleEngine(),
        geoip=geoip, on_result=dispatcher.dispatch,
        inference_engine=inference_engine,
        redis_breaker=redis_breaker, ...
    )
    await pipeline.start()

    tailer = LogTailer(
        settings.nginx_log_path, pipeline.raw_queue,
        position_path=Path(settings.model_dir) / ".tailer_pos.json",
    )
    tailer.start()

    yield  # Application runs here

    await tailer.stop()
    await pipeline.stop()
    await geoip.stop()
    await redis_manager.disconnect()
    await engine.dispose()
```

The startup order matters: database first (schema migrations), then Redis (pipeline depends on it), then GeoIP, then the pipeline (depends on all three), then the tailer (feeds the pipeline). Shutdown reverses the order: stop input (tailer), drain pipeline, close connections.

The `_load_inference_engine` function attempts to load ONNX models and returns `None` if they don't exist or onnxruntime isn't installed. This graceful fallback is what makes rules-only mode work.

### Changing the Database Schema

`upgrade_database` applies every Alembic revision that the database doesn't have yet. To add a column:

1. Add the field to the model in `app/models/`
2. Start the dev stack and let Alembic write the revision: `just migration "add request id"`. It compares the models with the database and creates a file in `backend/alembic/versions`
3. Read the file. Autogenerate doesn't know what existing rows should hold, so a new column that can't be empty needs a `server_default`
4. Run `just test`. `tests/test_migrations.py` builds a database from the revisions and compares it with the models

The next start of the backend applies the revision, in both stacks. `just db-current` shows which one a running production database is at, and `just rollback` undoes the last one. Do that before you go back to an older version of the code, because it can't know revisions that came after it.

## Configuration Management

Pydantic Settings in `config.py` loads from environment variables and `.env`:

```python
class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    ensemble_weight_ae: float = 0.40
    ensemble_weight_rf: float = 0.40
    ensemble_weight_if: float = 0.20

    @property
    def ensemble_weights(self) -> dict[str, float]:
        return {
            "ae": self.ensemble_weight_ae,
            "rf": self.ensemble_weight_rf,
            "if": self.ensemble_weight_if,
        }

    @model_validator(mode="after")
    def _check_ensemble_weights(self) -> Self:
        total = sum(self.ensemble_weights.values())
        if abs(total - 1.0) > 1e-6:
            raise ValueError(
                f"Ensemble weights must sum to 1.0, got {total:.6f}"
            )
        return self
```

The `model_validator` catches misconfiguration at startup. If someone sets the weights to 0.4/0.4/0.3 (sums to 1.1), the application fails immediately with a clear error instead of silently computing wrong scores. `extra="ignore"` is there because Compose reads the same `.env`, and variables such as `FRONTEND_HOST_PORT` mean nothing to the backend.

In Docker, a variable in `.env` only reaches the backend if the compose file lists it under `environment`. When you add a setting, add it to `config.py`, to both compose files, and to `.env.example`. `tests/test_deployment.py` checks that everything under Pipeline Tuning in `.env.example` reaches the backend in both stacks, and that some code reads every setting.

## Testing Strategy

### Unit Tests

Parser tests include the lines that nginx writes for hostile requests:

```python
@pytest.mark.parametrize("remote_user", ["-", "a b", "[", "]", "a [", "a ]", ...])
def test_parse_any_remote_user(remote_user):
    line = (
        f"127.0.0.1 - {remote_user} [22/Dec/2026:23:11:30 +0000] "
        '"GET /index.php?id=1%27+AND+SLEEP(5)-- HTTP/1.1" 200 20 "-" "Mozilla/5.0"'
    )
    result = parse_combined(line)
    assert result is not None
    assert result.path == "/index.php"
    ...
```

Rule tests need both sides. `tests/test_rule_coverage.py` checks that attack payloads match however the client encodes them, that ordinary URLs, searches, and client names match nothing, and that 8 KB requests built to make regexes backtrack are scored within half a second.

Feature extraction tests verify specific detection signals:

```python
def test_sqli_payload_detected():
    entry = make_entry(path="/search", query_string="q=1' OR '1'='1")
    features = extract_request_features(entry)
    assert features["has_attack_pattern"] is True
    assert features["query_string_length"] > 0
```

### Integration Tests

End-to-end pipeline tests push a log line through all four stages and verify the output:

```python
async def test_pipeline_processes_log_line():
    results = []

    async def collect(scored):
        results.append(scored)

    pipeline = Pipeline(
        redis_client=mock_redis, rule_engine=RuleEngine(), on_result=collect
    )
    await pipeline.start()

    await pipeline.raw_queue.put(SAMPLE_LOG_LINE)
    await pipeline.stop()

    assert len(results) == 1
    assert results[0].final_score >= 0.0
```

### Dashboard Tests

The dashboard tests render whole pages in a simulated browser (jsdom) and look for what a person would read. `serve` in `frontend/src/testing/api.tsx` decides what the API answers, and returns the requests it got. It replaces only the network, so the retries, the cache, and the zod schemas are the real ones:

```tsx
serve(() => ({ status: 500 }))
await open(Page)

const alert = screen.getByRole('alert')
expect(alert.textContent).toContain(`Could not load ${subject}`)
```

The tests use a fake clock, so the pauses between retries and reconnects take no time.

### Running Tests

```bash
just test            # Backend suite
just test-v          # Verbose output
just test-cov        # With coverage report
just test-frontend   # Dashboard suite
```

## Common Implementation Pitfalls

### Pitfall 1: Forgetting to Normalize ML Scores

**Symptom:**
The autoencoder scores are 0.001-0.05 while the random forest scores are 0.0-1.0. The ensemble fusion produces scores dominated by the RF because the AE scores are tiny.

**Cause:**
Raw autoencoder scores are reconstruction errors (MSE), not probabilities. They need normalization against the calibrated threshold.

**Fix:**
Always normalize before fusing. `normalize_predictions` in `ensemble.py` does it for every row of a batch, and both the pipeline and the quality gates call it:
```python
{
    "ae": normalize_ae_score(error, threshold),
    "rf": probability,  # Already a probability
    "if": normalize_if_score(isolation),
}
```

### Pitfall 2: Feature Ordering Mismatch

**Symptom:**
The model produces nonsensical scores. A clearly benign request scores 0.95, an obvious SQL injection scores 0.02.

**Cause:**
The feature vector at inference time is ordered differently than at training time. Feature 0 at training was `http_method`, but at inference it's `path_depth`.

**Fix:**
Both training and inference must use `FEATURE_ORDER` from `mappings.py`. The inference engine validates this at load time by checking the `feature_names` array in `scaler.json`.

### Pitfall 3: Redis Key Bloat

**Symptom:**
Redis memory usage grows indefinitely. The `INFO memory` command shows increasing `used_memory`.

**Cause:**
The `EXPIRE` commands in the aggregator pipeline are failing silently, or the trim boundary calculation is wrong, so old entries never get cleaned up.

**Fix:**
Verify that `KEY_TTL = 900` (15 minutes) is set and that `ZREMRANGEBYSCORE` is trimming entries older than the window. Check Redis key counts with `DBSIZE` and inspect individual keys with `ZCARD`.

## Debugging Tips

### Pipeline Not Processing Logs

**Problem:** The dashboard shows no activity even though nginx is writing logs.

**How to debug:**
1. Check the tailer: `just vigil-health` returns `pipeline_running: true` and stats showing `parsed > 0`. New lines take up to two seconds to appear. The production backend has no port on the host. Ask it through the dashboard, with `curl http://localhost:46969/api/health`
2. Check the format: if `parse_errors` grows instead of `parsed`, nginx doesn't write the `combined` format. Look for a `log_format` in its configuration
3. Check the log file exists: `docker compose exec backend ls -la /var/log/nginx/access.log`. If it doesn't, `NGINX_LOG_DIR` is the wrong directory. If it's a link to `/dev/stdout`, it comes from the image of an nginx that runs in a container and writes to the output of that container. Delete the link and restart that nginx, which then creates a log
4. Check the permissions: `"log": "error"` in the answer of `/ready`, and "Cannot read the log, trying again" with "Permission denied" in the backend log, mean that the container's user may not read the file. Set `NGINX_LOG_GID` to the group of the log, which `stat -c %g /var/log/nginx/access.log` prints on the host
5. Check Redis connectivity: `GET /ready` answers 503 with `"redis": "error"` if the backend can't use Redis. Requests are still scored, but without the history of their clients, and `window_errors` in the stats grows
6. Check the backend log: every scored request leaves a `threat_event` line, LOW ones included. If the lines are there, the requests were scored and simply not suspicious

The very first start begins at the end of the log. To score what was written before that, send the file to the running backend:

```bash
just vigil-replay --log-file /var/log/nginx/access.log                                       # Dev stack
just vigil-replay --log-file /var/log/nginx/access.log --url http://localhost:46969/api      # Production
```

The events keep the time of their requests. Older ones are on the Threats page, but not in the numbers on the dashboard, which cover the last 24 hours.

### Model Training Fails Quality Gates

**Problem:** Training completes but `passed_gates: false`. The retrain endpoint reports failure.

**How to debug:**
1. Check the MLflow metrics: Look at `pr_auc` and `f1` in the training output
2. Check class distribution: If the training data is 99% normal with very few attack samples, the model can't learn to distinguish. Supplement with synthetic attack data
3. Check feature quality: If all features are zero or constant, the models have nothing to learn from. Verify that the feature extraction pipeline produces non-trivial values

### WebSocket Alerts Not Reaching Dashboard

**Problem:** The backend logs threat events but the dashboard alert feed is empty.

**How to debug:**
1. Check the severity in the log lines: only MEDIUM and HIGH events are published, and a scan or a flood only once per 10 minutes
2. Check Redis pub/sub: `docker exec -it vigil-redis-dev redis-cli SUBSCRIBE alerts` in a separate terminal should show messages when threats are detected (`vigil-redis` in production)
3. Check WebSocket connection: The browser dev tools Network tab should show a WebSocket connection to `/ws/alerts`
4. Check the connection status: The `useAlerts` hook exposes `connectionError`, which the dashboard shows below the feed until the connection is back

## Build and Deploy

### Building

```bash
just build            # Build production Docker images
just rebuild          # Force rebuild without cache
```

### Local Development

```bash
just dev-up           # Start dev stack (hot-reload enabled)
just dev-logs backend # Follow backend logs
just devlog-up        # Start the synthetic traffic generator
```

The backend also runs on the host, for example in a debugger. Give it the databases of the dev stack:

```bash
just dev-start postgres redis
just serve
```

`serve`, the `-local` recipes, and the `vigil-` recipes get the addresses and credentials they need from `on-host` in the justfile. It takes them from `.env`, but not the rest of that file, which is meant for the containers. Other settings for a backend on the host go into `backend/.env`, which it reads by itself.

A backend on the host has models of its own. `just vigil-train` writes them to `backend/data/models` and its MLflow history to `backend/mlruns`. It also downloads GeoIP databases of its own, to `backend/data/geoip`. The dev stack keeps all three in Docker volumes, so neither gets in the way of the other.

The backend of the dev stack runs the code in `backend/` and restarts when you change it. `pyproject.toml`, `uv.lock`, and `alembic.ini` are part of the image. After changing one of them, run `just dev-build backend` and `just dev-start backend`.

### Production Deployment

```bash
# Set required environment variables
export POSTGRES_PASSWORD=<strong-password>
export REDIS_PASSWORD=<strong-password>   # letters and digits only
export API_KEY=<generated-api-key>        # letters and digits only
export NGINX_LOG_DIR=<directory-of-access.log>

just start            # Start production stack (detached)
just logs             # Follow all service logs
```

A `.env` file next to `compose.yml` works as well and survives the shell. `just env` creates one with random secrets. If only a certain group may read the log, as on Debian and Ubuntu, set `NGINX_LOG_GID` to that group too.

Key differences from dev:
- No hot-reload (uvicorn runs without `--reload`)
- Multi-stage Docker build (smaller images, no dev dependencies)
- Longer healthcheck start period (180s for initial model training)
- The nginx logs come from `NGINX_LOG_DIR` (not from the dev-log generator)

## Next Steps

You've seen how the code works. Now:

1. **Try the challenges** - [04-CHALLENGES.md](./04-CHALLENGES.md) has extension ideas from easy to expert
2. **Modify the ensemble weights** - Change `ENSEMBLE_WEIGHT_AE/RF/IF` in `.env`, recreate the backend with `just dev-start backend`, and compare the scores of new requests in its log
3. **Add a new detection rule** - Add an entry to `PATTERN_RULES` in `patterns.py`, with test cases in `tests/test_rule_coverage.py`
