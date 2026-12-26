<!-- © AngelaMos | 2026 | 02-ARCHITECTURE.md -->

# Architecture

This document covers the system design. It walks through the request lifecycle for both token creation and token triggering, the schema, the dedup gate, the notification pipeline, and the deployment topology. Read time is roughly 20-25 minutes.

The point is not to recap the code — that's [03 - Implementation](03-IMPLEMENTATION.md) — but to explain *why* each piece exists and why it sits where it does. Architecture decisions only make sense once you understand the constraints they're optimising against.

---

## High-Level Topology

```
                                   ┌────────────────────────────┐
                                   │  Cloudflare Tunnel         │
                                   │  (optional, public ingress)│
                                   └─────────────┬──────────────┘
                                                 │
                                                 ▼
┌─────────────────────────────────────────────────────────────────────┐
│  nginx (reverse proxy)                                              │
│    - Serves /  → frontend static bundle (prod) or Vite (dev)        │
│    - Proxies /api/* → canary backend                                │
│    - Proxies /c/*, /k/*, /healthz, /readyz → canary backend         │
└─────────────────────────────────┬───────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│  canary (Go binary, internal port 8080)                             │
│                                                                     │
│   chi router with middleware chain:                                 │
│     CleanPath → StripSlashes → AnyMethod → Tracing → RequestID →    │
│     Logger → Recovery → SecurityHeaders → (route-specific: CORS,    │
│     rate limit, Turnstile, operator bearer)                         │
│                                                                     │
│   Domains:                                                          │
│     internal/token/     CRUD + trigger handler + generator registry │
│     internal/event/     ingestion service with dedup gate           │
│     internal/notify/    async worker pool                           │
│     internal/admin/     bearer-gated operator endpoints             │
│     internal/health/    /healthz (running) and /readyz (DB + Redis) │
│                                                                     │
│   Background goroutines:                                            │
│     MySQL TCP listener  (bound to MYSQL_FAKE_ADDR, accepts conns)   │
│     Retention loop      (prunes events to a per-token limit)        │
│     GeoIP update loop   (gets the databases of a new month)         │
└──────┬───────────────────────────────────────┬──────────────────────┘
       │                                       │
       ▼                                       ▼
┌──────────────────┐                  ┌───────────────────────────┐
│ PostgreSQL 18    │                  │ Redis 7                   │
│  tokens          │                  │  dedup:trigger:{id}:{net} │
│  events          │                  │  dedup:active:{id}        │
│  goose_db_version│                  │  ratelimit:{scope}:{key}  │
└──────────────────┘                  └───────────────────────────┘
                                                 │
                                                 ▼
                                       ┌───────────────────────┐
                                       │ External destinations │
                                       │  - Telegram Bot API   │
                                       │  - Webhook receivers  │
                                       │  - DB-IP (databases)  │
                                       │  - Jaeger (OTLP/gRPC) │
                                       └───────────────────────┘
```

The shape is conventional for a Go web service: nginx in front, single Go binary in the middle, Postgres and Redis behind. The interesting parts are the dedup gate, the async notification pipeline, and the MySQL listener that lives next to the HTTP server in the same process.

---

## Request Lifecycle 1: Creating a Token

This is the request that runs when the operator clicks "Release specimen" in the web UI.

```
Operator (browser)
  │
  │  POST /api/tokens
  │  Content-Type: application/json
  │  Body: { "type": "envfile", "memo": "team-laptops",
  │           "alert_channel": "telegram",
  │           "telegram_bot": "...", "telegram_chat": "...",
  │           "metadata": { "include_keys": ["aws", "github"] },
  │           "cf_turnstile_response": "..." }
  │
  ▼
nginx → canary:8080
  │
  ▼
chi middleware chain (in order, see mountRouter in backend/cmd/canary/main.go):
  CleanPath, StripSlashes                     normalise URL
  AnyMethod                                   find a route for methods chi doesn't know
  Tracing                                     one span per request, if OTEL_ENABLED
  RequestID                                   attach uuid to ctx
  Logger                                      one slog line when the request is done
  Recovery                                    catch panics → 500 + structured log
  SecurityHeaders                             CSP, HSTS, X-Frame-Options
  CORS (per-route, /api/* only)               allowed origins from config
  RateLimiter (all of /api/*)                 token bucket per client network via Redis (KeyByIP)
  RateLimiter (per-minute, create scope)      separate bucket for token creation
  RateLimiter (per-hour, create scope)        slow-bleed budget for creation
  TurnstileVerify                             POST cf-turnstile-response to Cloudflare siteverify
  │
  ▼
token.Handler.CreateToken
  │
  │  - refuse type=mysql with 400 while the MySQL listener is off
  │  - extract fingerprint = sha256(RealIP + UserAgent)[:16]
  │
  ▼
token.Service.Create
  │
  ├─► drop the blanks around the filename and the channel fields. A field that has
  │      nothing else in it counts as missing, and so does metadata that is null
  │
  ├─► validator/v10 on the CreateRequest DTO, then the metadata: a JSON object
  │      with what the type needs (destination_url, include_keys)
  │
  ├─► webhook.Sender.Validate(webhook_url), the same check the sender runs before
  │      every alert: http or https, no credentials, resolves to a public address
  │
  ├─► generator.Generator(type) → e.g. envfile.Generator
  │      │
  │      └─► Generate(ctx, token, baseURL) → Artifact
  │          (envfile takes the chosen recipes, adds the canary line, shuffles)
  │
  ├─► token.Repository.Insert → PostgreSQL
  │      INSERT INTO tokens (id, manage_id, type, memo, filename,
  │        alert_channel, telegram_bot, telegram_chat, webhook_url,
  │        created_ip, created_fp, metadata, enabled)
  │      VALUES (...)
  │      RETURNING view_id, created_at, trigger_count, last_triggered
  │
  └─► Return the token and its artifact
  │
  ▼
HTTP 201 Created
  Body: {
    "success": true,
    "data": {
      "token": {
        "id": "abc123xyz789",
        "manage_id": "9b1d...",
        "type": "envfile",
        "trigger_url": "https://canary.example.com/c/abc123xyz789",
        "manage_url":  "https://canary.example.com/m/9b1d...",
        ...
      },
      "artifact": {
        "kind": "text",
        "filename": ".env",
        "content_type": "text/plain; charset=utf-8",
        "content": "# Production environment\nNODE_ENV=production\n..."
      }
    }
  }
```

Notes on the chain that aren't obvious from the diagram:

- **Two separate rate limiters on creation.** The general limiter is wide (`RATE_LIMIT_REQUESTS` per `RATE_LIMIT_WINDOW`, by default 100 a minute) and applies to every `/api/*` request — it's there to keep a single tab from hammering the API. The create-min / create-hour limiters are tighter and apply *only* to `POST /api/tokens`. The hour budget exists because a script could happily spread its requests across many minutes and burn through unlimited token IDs if there were no longer-window cap.
- **All three count per client network.** The key is the IPv4 address, or the /64 for IPv6, because a single IPv6 host can usually pick any address in its /64. Nothing else in the request matters, so a script cannot get a fresh budget by changing its User-Agent.
- **Turnstile is verified last in the create chain.** That's so the cheap checks (rate limit) reject obvious abuse before we pay for the Cloudflare round-trip on every request.
- **A failed challenge and a broken check are different answers.** If Cloudflare says that the visitor's challenge is missing, invalid, or expired, that is a 400. If Cloudflare can't be reached, or doesn't know our `TURNSTILE_SECRET`, solving the challenge again won't help. Then the answer is a 503, and the log has a line `turnstile check unavailable` with the reason.
- **Postgres has the last word on what is storable.** It refuses some values that are valid JSON: a NUL character, half of a surrogate pair, a number like `1e400000`. Instead of copying those rules, `Create` lets the INSERT fail and turns a "data exception" (SQLSTATE class 22) into a 400, because the request caused it. Any other database error is a 500.
- **The fingerprint is neither a limit nor a login.** It's `sha256(RealIP + UserAgent)[:16]`, and the User-Agent is whatever the client says it is. It is stored with the token as `created_fp`, and it is the key of the five-minute cache that spares a browser a second Turnstile challenge. Authentication for admin endpoints is a separate concern (constant-time bearer compare).
- **A webhook that can't be delivered to is refused here, not later.** The URL check runs at creation so that a typo or a LAN address shows up in the form instead of as a `failed` alert after the first hit. Private addresses stay blocked by default because strangers can mint tokens on a public instance, and each token would otherwise make the server send requests into your network. `WEBHOOK_ALLOW_PRIVATE_HOSTS=true` turns that off for a deployment where you trust everyone who can create tokens.

---

## Request Lifecycle 2: Triggering a Token

This is the path that runs when an attacker opens the artifact. It's deliberately short: store the hit, queue the alert, answer. The slow part, delivering the alert, is left to a worker.

```
Attacker (or attacker's tool)
  │
  │  GET /c/abc123xyz789    (or any other method, or any path below it)
  │  User-Agent: curl/8.0   (or Acrobat, or LibreOffice, or kubectl, or ...)
  │
  ▼
nginx → canary:8080
  │
  ▼
Middleware chain (NO CORS, NO Turnstile, NO operator bearer — trigger routes are root-mounted)
  │
  ▼
token.Handler.HandleTrigger (backend/internal/token/handler.go)
  │
  │  - Extract tokenID from URL param
  │  - Look up token via Repository.GetByID
  │  - Not found: record nothing, answer with the 1x1 GIF (under /k/ with a
  │    Kubernetes 403), and stop here
  │  - Resolve Generator by Type (under /k/ it is always kubeconfig)
  │
  ▼
generator.Trigger(ctx, token, request) → Event, TriggerResponse, error
  │
  │  Generator-specific behaviour:
  │   webbug       → returns embedded JPEG + cache-control:no-store
  │   pixel-using  → returns embedded 1x1 GIF + cache-control:no-store
  │                  (envfile also puts method, path and query string in `extra`)
  │   slowredirect → renders HTML interstitial; later POST /c/{id}/fingerprint
  │                  attaches fingerprint to the SAME event row's `extra` column
  │   kubeconfig   → returns a Kubernetes 403 Status
  │                  (method, path, query string and User-Agent go into `extra`)
  │   mysql        → error, answered with the 1x1 GIF and not recorded
  │                  (TCP listener handles MySQL triggers)
  │
  │  In every case: returns an Event{ TokenID, SourceIP, UserAgent, Referer, ... }
  │  with no ID yet (DB assigns BIGSERIAL on insert)
  │
  ▼
event.Service.Record (backend/internal/event/service.go)
  │
  │  Has its own 5-second limit instead of the request's context
  │
  ├─► geoip.Lookuper.Lookup(SourceIP) → enriches evt.Geo* fields
  │
  ├─► initialStatus picks evt.NotifyStatus:
  │      token disabled → muted
  │      otherwise dedupGate(tokenID, sourceIP), one Lua script in Redis:
  │         key = "dedup:trigger:{tokenID}:{network}"
  │         SET key 1 NX PX 15min
  │         set:      pending (first hit, will notify)
  │         not set:  deduped (alert is suppressed)
  │                   INCR key
  │                   SADD "dedup:active:{tokenID}" network
  │                   PEXPIRE "dedup:active:{tokenID}" 15min
  │
  ├─► Repository.Insert → PostgreSQL (assigns evt.ID, stores that status)
  │
  ├─► tokens.IncrementTriggerCount(tokenID) → atomic UPDATE
  │
  └─► if pending: notify.Service.Notify(notifyInfo, evt) → enqueue dispatchJob
         (returns immediately; worker pool handles delivery)
  │
  ▼
Handler writes the HTTP response
```

An important subtlety in the codebase: the trigger handler records the event *synchronously* (dedup + DB insert + notify enqueue) before writing the HTTP response. That keeps the code paths simple and means we don't lose events if the process exits between response and DB insert. The bet is that the insert is fast enough (sub-10ms on a healthy Postgres) that the attacker's client doesn't notice the latency.

Hanging up does not get the attacker out of it. Go cancels a request's context as soon as the client closes the connection, and a query that runs with that context fails. So the handler uses a context of its own (`outliveClient` in `backend/internal/token/handler.go`), cut loose from the request and limited to 5 seconds. nginx has the same habit: when the client leaves, it drops the request to the backend as well. The `/c/` and `/k/` locations therefore set `proxy_ignore_client_abort on`.

An unusual method doesn't help either. chi has a fixed list of methods and answers all others with a 405 before it looks at the path, so a WebDAV client's `PROPFIND` or Vault's `LIST` would leave no trace. The `AnyMethod` middleware (`backend/internal/middleware/anymethod.go`) has chi route them like a `TRACE`, which leads to the trigger handler. The request itself stays as it is, so an envfile or kubeconfig event names the method that was really sent. Only what nginx refuses by itself never arrives: `TRACE`, `CONNECT`, and method names that are not written in capitals.

The status is decided before the insert, so a single INSERT writes the row in its first state. If that insert fails, say because the disk is full, the alert still goes out and the error is logged. An alert without a stored event is far better than no alert.

The notification *delivery* is async — `event.Service.Record` only *enqueues* a `dispatchJob` and returns immediately. The actual HTTP call to Telegram or the webhook receiver runs on a worker goroutine, so a slow alert destination cannot stall the trigger response. If you wanted to push event recording onto a background queue as well (to absorb DB latency spikes during a flood), the `notify` package's worker-pool pattern would be the model — apply it to event ingestion.

---

## Request Lifecycle 3: MySQL Trigger (TCP, not HTTP)

The MySQL token is special. The artifact is a connection string, not a URL. When the attacker connects, they speak the MySQL v10 wire protocol, not HTTP. So we run a separate TCP listener inside the same process.

```
Attacker
  │
  │  mysql -h db.canary.example.com -P 33606 \
  │        -u canary_abc123xyz789 -p internal_db
  │
  ▼
TCP listener (backend/internal/token/generators/mysql/server.go)
  │
  │  net.Listen("tcp", cfg.MySQL.Addr)
  │  accept loop spawns a goroutine per connection, 128 at most
  │
  ▼
ConnectionHandler.HandleConnection (10 seconds for the whole connection)
  │
  │  1. Take the next connection ID and draw 20 random 7-bit characters as
  │     auth-plugin-data, because that is what a real server sends
  │
  │  2. Write HandshakeV10 packet
  │     (server version "5.7.40-log", caps 0xf7ff/0x81ff, utf8mb3,
  │      auth plugin "mysql_native_password")
  │
  │  3. Read ClientAuth response
  │     (32-bit caps, 32-bit max-packet, 1-byte charset, 23-byte filler,
  │      null-terminated username, length of the password hash)
  │
  │  4. If the username starts with "canary_", look up the rest as a token ID
  │     - found:      build Event, dispatch via event.Service.Record
  │                   (a disabled token's event is stored as muted, no alert)
  │     - not found:  record nothing
  │
  │  5. Write ERR packet with sql state 28000, whoever tried to log in
  │     "Access denied for user '...'@'attacker-ip' (using password: YES or NO)"
  │
  │  6. Close TCP connection
  │
  ▼
Attacker's terminal:
  ERROR 1045 (28000): Access denied for user 'canary_abc123xyz789'@'1.2.3.4' (using password: YES)
```

A few design notes:

- **Same `event.Service.Record` path.** The MySQL listener doesn't bypass dedup, GeoIP, or notification. It builds the same `event.Event` struct with `extra = {"mysql_username": ..., "mysql_client_capabilities": ..., "mysql_client_charset": ...}` for forensic data, then hands off to the event service. That keeps the trigger logic uniform across all 7 token types.
- **No password verification, ever.** We never try to validate the password (we don't have one to validate against). We always return `Access denied`, to `root` and to `canary_` names without a token as well, because a server that hangs up instead gives itself away. If we *did* accept the connection, the attacker would expect to be able to run SQL, and we'd have to fake an entire MySQL server — out of scope.
- **Bounded.** Anybody can open a TCP connection, and the HTTP canaries live in the same process. So the listener serves 128 connections at a time, gives each of them 10 seconds, and closes any further one at once. When `Accept` itself fails, for example because the process has run out of file descriptors, the loop waits before it tries again: 5 ms at first, then twice as long each time, up to a second.
- **Public vs internal address.** `MYSQL_FAKE_ADDR` is what the listener binds to (e.g. `0.0.0.0:3306` in the container). `MYSQL_PUBLIC_HOST` and `MYSQL_PUBLIC_PORT` are what go into the connection string we hand to the operator (e.g. `db.canary.example.com:33606`). In between, Compose publishes the listener on the host at `MYSQL_BIND_ADDR:MYSQL_HOST_PORT`, which is `127.0.0.1:33606` until you change it, and `MYSQL_PUBLIC_PORT` follows `MYSQL_HOST_PORT` unless you set it. Keeping them apart is what lets a port forwarder in front of the host use yet another port. Cloudflare Tunnel is no help here: a stock MySQL client cannot connect through it.

---

## The Dedup Gate

```
Attacker repeatedly opens /c/abc123xyz789 from IP 1.2.3.4
  │
  │  Hit 1 at T+0s:
  │     SET dedup:trigger:abc123xyz789:1.2.3.4 1 NX PX 900000 → set
  │     → record event, notify operator
  │     event.notify_status = sent
  │
  │  Hit 2 at T+5s:
  │     SET ... NX → not set (key already exists)
  │     INCR dedup:trigger:abc123xyz789:1.2.3.4 → 2
  │     SADD dedup:active:abc123xyz789 1.2.3.4
  │     PEXPIRE dedup:active:abc123xyz789 900000
  │     → record event in DB with notify_status = deduped
  │     → no notification fired
  │
  │  Hit 3..N at T+5s..T+900s:
  │     same as hit 2
  │
  │  Hit at T+901s:
  │     SET ... NX → set again (TTL expired)
  │     → notify operator (fresh alert)
```

The dedup gate has five deliberate properties:

**It fails open.** If Redis is unreachable, `dedupGate` returns `true` and the event notifies. The reasoning: a Redis outage shouldn't suppress real attacker activity. The cost is alert noise during a Redis outage, which is preferable to silent failure. A Redis that accepts the connection and then never answers is given up on after two seconds. `Record` has five in all, so there is time left to store the event.

**Per token and source network, not per token.** Two different attackers hitting the same token from different networks both fire notifications. That matters for shared honeyfile placements (e.g. a wiki page seen by multiple attackers in the same campaign) — you want each attacker to register as a fresh signal, not be suppressed by an earlier one. The network is the same key the rate limiters use: the IPv4 address, or the /64 for IPv6. With single IPv6 addresses, one host could walk through its /64 and send you a new alert for every request.

**Events are still recorded.** The `events` table gets the row regardless of dedup outcome. The dedup gate only affects whether a notification is *fired*. On the manage page such an event has the status `deduped`, and the counter `silenced sources` tells the operator that there is quiet activity to investigate.

**One hit is one atomic step.** The commands above run as a single Lua script (`claimWindow` in `backend/internal/event/service.go`). Sent one by one, they would leave a gap: if the key expired after the `SET` and before the `INCR`, the `INCR` would create it again, this time without an expiry, and that source would never alert again.

**A failed alert reopens the window early.** The first hit claims the window before anybody has been told. If its alert then fails for good, or the full queue drops it, `event.Service.DeliveryFailed` cuts the remaining time of the key to 30 seconds, and the next hit after that sends a new alert. The key is not deleted outright, because a receiver that stays broken would then cost a delivery attempt for every single hit.

The `dedup:active:{tokenID}` Redis Set exists purely for that counter: `event.Service.CountActiveDedup` reads its size via `SCARD`. It holds source networks, so a hundred repeats from one network count as one. Every repeat, from whichever network, gives the whole set another 15 minutes. A network whose own window has ended therefore stays in the count as long as the others keep going.

A disabled token never gets as far as the gate. Its hits are stored as `muted` and leave no key behind, so the first hit after you enable the token again fires an alert.

---

## The Notification Pipeline

```
event.Service.Record (decides to notify)
  │
  ▼
notify.Service.Notify(info, evt)
  │
  │  - increment jobWg
  │  - push onto s.queue, never blocking (one lane per token, 256 waiting jobs in all)
  │  - if that is one too many: drop the newest job of the token with the most
  │    waiting jobs, mark it NotifyFailed, decrement jobWg
  │
  ▼
fairQueue  ◄── 8 worker goroutines consume
  │            (tokens take turns, at most 2 running jobs per token)
  ▼
worker.dispatch
  │
  │  ctx, cancel := context.WithTimeout(s.sendCtx, 30s)
  │
  ├─► sender = s.senders[info.AlertChannel]
  │
  ├─► if not registered: log warn, mark NotifyFailed, return
  │
  ├─► sender.Send(ctx, info, evt):
  │     telegram.Send → POST api.telegram.org/bot{token}/sendMessage
  │     webhook.Send  → POST {webhook_url}  (HMAC-signed if WEBHOOK_HMAC_SECRET set)
  │     both retry via cenkalti/backoff/v5, at most 3 attempts
  │
  ├─► on error: log warn, mark NotifyFailed
  │
  └─► on success: mark NotifySent with notified_at = now

Every NotifyFailed also shortens the dedup window of its source to 30 seconds.
```

The pipeline has three knobs: worker count (8), queue size (256), and per-job timeout (30s). Only the timeout is a setting, `NOTIFY_SEND_TIMEOUT`. The other two are options of `notify.NewService`, sized for a single host with low-to-moderate trigger volume. If you operate a wide canary deployment that fires hundreds of events per minute, pass `notify.WithMaxConcurrent` and `notify.WithQueueSize` in `buildEventStack` (`backend/cmd/canary/main.go`).

The bounded queue is important. An unbounded queue means a slow notification destination (e.g. a webhook receiver that hangs) eventually consumes all process memory. With the bounded queue, a hung sender backs up to the queue cap, then `Notify` starts dropping jobs and marking them `NotifyFailed`. The operator sees those in the manage UI and can decide what to do — typically: repair the broken receiver, or mint a new token with another alert channel.

A cap is not enough when many people share one instance. In a single line, one token with a hanging receiver would soon hold all eight workers and fill the queue, and everybody else's alerts would be dropped along with its own. That is why `backend/internal/notify/queue.go` keeps a lane per token. A token never holds more than two workers, the tokens that have something waiting take turns, and when the queue is full the token with the most waiting jobs pays for it.

The 30-second per-job timeout is what eventually unsticks a hung sender. Even if a webhook receiver TCP-accepts and then never reads, the worker abandons after 30s and moves on. The final status is written with a time limit of its own, so an alert that used up all 30 seconds still ends as `failed`.

A failed attempt is retried when a later one could succeed: network errors, a host name that does not resolve, any 5xx, and the three 4xx codes that mean "not now" (408, 425 and 429). If the receiver names a wait, in `Retry-After` or in Telegram's `retry_after`, the sender keeps to it. When the wait is longer than the time that is left, the alert fails. Every other 4xx, and a webhook URL that points at a blocked address, fails on the first attempt.

Redirects need care too. On a 301, 302 or 303 an HTTP client asks the new address with a `GET` and no body, the receiver answers 200, and an alert that nobody got looks delivered. So the webhook sender follows a redirect only while the request stays a `POST` (307 and 308, five hops at most), and treats the others as a failure.

The log line of a failed alert has the reason in it but not the URL. The bot token is part of Telegram's URL, and for many webhooks the URL is the only secret there is.

---

## Schema

### `tokens`

```sql
CREATE TABLE tokens (
  id              VARCHAR(12) PRIMARY KEY,
  manage_id       UUID UNIQUE NOT NULL,
  view_id         UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
  type            VARCHAR(32) NOT NULL,
  memo            TEXT NOT NULL DEFAULT '',
  filename        TEXT,
  alert_channel   VARCHAR(16) NOT NULL,
  telegram_bot    TEXT,
  telegram_chat   TEXT,
  webhook_url     TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_ip      INET NOT NULL,
  created_fp      CHAR(16) NOT NULL,
  enabled         BOOLEAN NOT NULL DEFAULT TRUE,
  trigger_count   BIGINT NOT NULL DEFAULT 0,
  last_triggered  TIMESTAMPTZ,
  metadata        JSONB NOT NULL DEFAULT '{}'::jsonb
);
```

A few schema decisions worth flagging:

- **`id` is 12 characters from `a-z` and `0-9`, not a UUID.** This is the value that goes into the trigger URL (`/c/{id}`) and the artifact body (e.g. the PDF placeholder substitution). The whole trigger URL has to fit into the 76 bytes of the PDF placeholder. With 12 characters, 61 are left for your `PUBLIC_BASE_URL`; with a UUID's 36 it would be 37. 12 characters out of 36 give 62 bits of entropy — comfortably non-guessable.
- **`manage_id` is a UUID v4.** This is the *operator-facing* identifier, used in `/api/m/{manageId}` for viewing and deleting token + events. Splitting it from `id` means an attacker who triggers a token cannot also enumerate to the manage page from the trigger URL.
- **`view_id` is a second UUID that can only look.** `GET /api/m/{id}` accepts either of the two, `DELETE` accepts only `manage_id`. Alerts link to `view_id`, because more people read an alert than made the token: everybody in the chat, and every service a webhook passes through. With the `manage_id` in that link, any of them could delete the token and all the evidence.
- **`created_ip` is `INET`.** Native Postgres type for IPv4/IPv6. Makes geographic queries via `INET <<= cidr` easy if you want to add them later.
- **`metadata` is `JSONB`.** Type-specific config lives here (e.g. `{"destination_url": "..."}` for slowredirect, `{"include_keys": ["aws","db"]}` for envfile). Keeping it out of typed columns means new token types don't need migrations.

### `events`

```sql
CREATE TABLE events (
  id              BIGSERIAL PRIMARY KEY,
  token_id        VARCHAR(12) NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
  triggered_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  source_ip       INET NOT NULL,
  user_agent      TEXT,
  referer         TEXT,
  geo_country     CHAR(2),
  geo_region      TEXT,
  geo_city        TEXT,
  geo_asn         INT,
  geo_asn_org     TEXT,
  geo_source      TEXT,
  extra           JSONB NOT NULL DEFAULT '{}'::jsonb,
  notify_status   VARCHAR(16) NOT NULL DEFAULT 'pending',
  notified_at     TIMESTAMPTZ
);
```

- **`id` is BIGSERIAL.** Monotonic, dense, and ideal for cursor pagination. The manage page paginates with `WHERE id < cursor ORDER BY id DESC LIMIT N`.
- **`source_ip`, `user_agent` and `referer` hold only what Postgres can store.** An INET column rejects anything that is not an address, and a TEXT column rejects NUL and bytes that are not UTF-8. The attacker chooses most of those bytes, and a rejected row would be a hit nobody can look up. So `RealIP` only returns parsed addresses, and `OptionalHeader` swaps the bad bytes for U+FFFD and cuts each header at 1024 bytes. The three GeoIP names are plain TEXT for the same reason: a long region name must not cost you the event.
- **`geo_source` says who knew the location,** `dbip` or `maxmind`. Both ask for credit wherever their data is shown. A deployment can switch from one to the other, so each event remembers its own source, and the manage page credits the sources of the events it shows.
- **`extra` is JSONB.** Three uses: (a) `slowredirect` token fingerprints get stored here as the JSON object the script sent; (b) envfile and kubeconfig events keep the method, path and query string of the request; (c) MySQL events carry the username and what the client said about itself (`mysql_client_capabilities`, a string like `"0x19bfa28d"`, and `mysql_client_charset`, a number), so investigators can profile the attacking client. Anyone can call the fingerprint endpoint, so its UPDATE accepts nothing but a JSON object, never overwrites a key the server recorded, and stops merging once `extra` has reached 4 KB.
- **`notify_status` ∈ {pending, sent, failed, deduped, muted}.** The state machine: the row is inserted as `pending`, `deduped` (a repeat inside the silence window) or `muted` (the token is disabled) → only a `pending` row goes to a worker → the worker writes `sent` or `failed` on completion. The status is what the manage UI uses to badge each row in the table.

### Indexes (migration `0003_indexes.sql`)

- `tokens.manage_id` and `tokens.view_id` are UNIQUE NOT NULL — implicit unique indexes.
- `events (token_id, triggered_at DESC)` — supports the manage page's `WHERE token_id = $1` filter, and time ranges within one token.
- `events (notify_status) WHERE notify_status = 'pending'` — a partial index. It stays small, because hardly any row is pending for long.
- `events (source_ip)`, and on `tokens` `created_ip`, `created_fp`, `created_at DESC`, `type`, and `trigger_count DESC` (only for tokens that have fired). The admin token list sorts by `created_at`. The others are mostly for questions you ask in `psql`, such as "what else did this address touch?".

---

## Frontend ↔ Backend Contract

The frontend is a single-page React 19 app. It has two routes:

```
/                  Landing page (token creation form, artifact reveal after success)
/m/:manageId       Manage page (token detail + paginated event feed)
```

State management is **TanStack Query only** — there's no Redux, no Zustand. Every server interaction is a query or mutation:

```typescript
useTokenTypes()         // GET /api/tokens/types
useCreateToken()        // POST /api/tokens
useManageToken(id)      // GET /api/m/:id (cursor-paginated)
useLoadManagePage(id)   // the same request for another page, before it is shown
useDeleteToken()        // DELETE /api/m/:id
```

Each hook that gets data back validates the response body against a Zod schema before handing it to the component. That means the frontend types are the *actual* shape the backend returns, not what we hope it returns — Zod throws if the contract drifts.

The API client (`frontend/src/api/client.ts`) is a thin Axios wrapper with three job-specific behaviours:

1. **Turnstile injection.** If the user has completed the Turnstile widget, `POST /api/tokens` automatically gets the response token in the `CF-Turnstile-Response` header. (A client of your own can send it in the JSON body as `cf_turnstile_response` instead; the backend accepts either.)
2. **Error normalisation.** HTTP errors are mapped to typed error codes (`VALIDATION_ERROR`, `RATE_LIMITED`, `TURNSTILE_FAILED`, etc.) before being thrown, so components can branch on `err.code` instead of pattern-matching status codes.
3. **Timeout.** 15 seconds per request. Making an artifact takes less than a millisecond, so nearly all requests are far quicker. The slow case is minting a token while Cloudflare or the DNS server of your webhook host doesn't answer: the backend waits up to 10 seconds for the one and 5 for the other.

Timestamps go over the wire in UTC, whatever time zone the backend runs in. The schemas would take any offset, and the pages always show UTC.

There is no WebSocket and no Server-Sent Events. The manage page polls (via TanStack Query's `refetchInterval`) every 30 seconds. For a low-volume canary deployment, this is plenty — the alert arrives on Telegram or your webhook long before you look at the page. If one of these polls fails, the page keeps what it has and reports the failure in a small message, because the evidence is worth more than an error page.

---

## Deployment Topology

### Production (`compose.yml`)

```
nginx ─┬─→ canary (Go binary)
       │     ├─→ Postgres
       │     └─→ Redis
       │
       │  static assets from frontend build (part of the nginx image)
```

Four services, no Vite, no Air, no Jaeger. The Go binary is built with `CGO_ENABLED=0` and `-trimpath -ldflags="-s -w"`, which makes it a static file that needs nothing from its image. So the image is `gcr.io/distroless/static:nonroot` plus two binaries and `config.yaml`: about 43 MB, 35 of them for the backend itself.

The `canary` container's `/healthz` is wired into the Docker healthcheck via the small `cmd/healthcheck` binary, a statically-linked Go HTTP client of 6 MB. We ship that instead of `curl`, because distroless has neither `curl` nor a shell to run it in. It only says that the process answers. An uptime monitor should ask for `/readyz`, which pings Postgres and Redis and answers 503 when one of them is gone. nginx passes both on to the backend, so they fail when the backend is down. `/health`, without the z, is nginx's own check for its own container.

nginx is published on `127.0.0.1:22784`. That line lives in `compose.override.yml`, a file name Compose looks for by itself and adds to `compose.yml` whenever nobody passes `-f`. Set `NGINX_BIND_ADDR=0.0.0.0` in `.env` to let other machines in directly.

Security headers come from whoever writes the response. The backend sets them on everything it answers, nginx on the files of the frontend, in each `location` block that serves some. A single list at the top of the server block looks tidier, but a `location` inherits `add_header` lines only if it has none of its own. The blocks for the frontend set `Cache-Control`, so they would silently lose the whole list, and another site could put the manage page with its delete button into a frame.

The locations need two databases that are in none of the images, because they take 135 MB and there is a new version every month. The backend downloads them itself, in the background, into the volume `geoip` at `/data`. The dev stack does the same with a volume of its own. The other ways to get them there each cost something. A folder of the host is empty when you deploy to another machine through a Docker context. A container that fetches the files before the backend starts would hold up the start on a slow line, and a stack that runs for months would never renew them. The backend is running anyway, and it can open a file to see whether it is any good before it relies on it. [03 - Implementation](03-IMPLEMENTATION.md#geoip-backendinternalgeoip) shows how.

One detail in `canary.prod.dockerfile` belongs to this: the image has an empty `/data` that is owned by `nonroot`. Docker gives a new volume the owner of the directory it is mounted on. Without that directory it would belong to root, and a backend that doesn't run as root could not write to it.

Two settings are there because of what an attacker or a restart can do to the stack:

- **`logging`** keeps five files of 10 MB per container. nginx and the backend write a line for every request, and the request decides how long that line is: 14.6 KB of User-Agent and as much Referer make 44 KB of logs. Docker keeps all of it by default, so a single loop could fill the disk.
- **`stop_grace_period: 50s`** gives the backend time to finish. After `SIGTERM` it still sends the queued alerts and stores how they went, which can take 45 seconds. Docker's default is to kill a container after 10.

### Production with Cloudflare Tunnel (`cloudflared.compose.yml`)

```
cloudflared (tunnel client) ─→ Cloudflare edge ─→ public internet
       │
       └─→ nginx (internal only, no exposed port)
```

The tunnel overlay adds a `cloudflared` sidecar that maintains an outbound TLS connection to Cloudflare's edge. The instance becomes publicly reachable through `your-tunnel-name.your-domain` without opening any inbound port. That's especially useful for self-hosted deployments on residential connections or behind NAT.

The tunnel recipes name their files with `-f`, so `compose.override.yml` stays out and nginx gets no host port. The overlay depends on that. Behind the tunnel, every visitor seems to come from the `cloudflared` container, and all of them would share one address in the event log and one rate-limit budget. So the overlay also gives nginx four more lines of configuration, the `visitor-address` entry under `configs`. They make nginx take the visitor's address from the `CF-Connecting-IP` header that Cloudflare sets. Anyone who could reach nginx some other way could write that header and pick the address that gets recorded. That is why the lines are added only here, where visitors can arrive through `cloudflared` and no other way.

The MySQL decoy is the exception. It needs a host port of its own (see [Request Lifecycle 3](#request-lifecycle-3-mysql-trigger-tcp-not-http)), with or without the tunnel.

### Development (`dev.compose.yml`)

```
nginx ─┬─→ frontend (Vite HMR)
       │
       └─→ canary (Air-reloaded Go)
             ├─→ Postgres
             ├─→ Redis
             └─→ Jaeger  (OTLP/gRPC + UI at :55441)
```

The dev compose:

- Mounts `frontend/` and `backend/` into the containers so file changes trigger reloads.
- Runs the backend with `air` (https://github.com/air-verse/air) for hot reload on `.go` file changes.
- Boots Jaeger so OpenTelemetry traces from the backend can be inspected at `http://localhost:55441`, under the service `canary-token-generator`. Every request except the health checks is one span, named after its route (`GET /c/{id}`), and the backend's log lines carry the same `trace_id`.
- Uses a separate compose project name (`canary-token-generator-dev`) and its own ports (nginx on `127.0.0.1:58495`) so it doesn't conflict with a running production stack on the same host.
- Publishes every port on `127.0.0.1` only. The dev Postgres has the password `canary` and Redis has none, so on any other address the whole Wi-Fi could read your bot tokens. The admin API needs the `OPERATOR_TOKEN` that `just init` puts into `.env.development`; without one it stays off.

### Why Both Compose Files

A common pitfall is using a single compose file with optional services. The result is fragile: developers have to remember which `--profile` to pass, and CI scripts diverge from local commands. Two files keeps the boundary crisp — `just dev-up` is unambiguously the dev stack, `just up` is unambiguously prod. The `compose.yml` + `cloudflared.compose.yml` override is a separate concern (production with vs without public exposure).

---

## Configuration

The service is configured via `config.yaml` overridden by environment variables, loaded with [koanf](https://github.com/knadh/koanf) (see `backend/internal/config/config.go`). The pattern is:

1. Start with the defaults in `loadDefaults`.
2. Load `config.yaml` over them.
3. Overlay env vars. Each setting has a fixed name in `envKeyMap`, such as `PORT` for `server.port`. A name that isn't in there is ignored, and so is a blank value, which leaves the default in place.
4. Check the result in `validate`. If something can't work (no `DATABASE_URL`, a rate limit or an alert timeout of 0, traces without TLS in production), the backend says so and doesn't start.

Under Compose there is one more step. A container gets only the variables that `compose.yml` or `dev.compose.yml` lists under `environment:`. The ones below are listed, except where the table says otherwise. To use another name from `envKeyMap`, add it there first.

The interesting env vars:

| Variable | Purpose |
|----------|---------|
| `PUBLIC_BASE_URL` | The hostname token URLs are minted against. **This is the thing that goes into your artifacts.** |
| `OPERATOR_TOKEN` | Bearer token for `/api/admin/*`. Unset → admin routes don't register. |
| `TURNSTILE_SECRET` | Cloudflare Turnstile server-side secret. Unset → Turnstile middleware is a no-op. |
| `WEBHOOK_HMAC_SECRET` | Used to sign outbound webhooks with HMAC-SHA256 in `X-Canary-Signature`. `just init` generates one. Unset → webhooks go out unsigned. |
| `WEBHOOK_ALLOW_PRIVATE_HOSTS` | Boolean. If true, webhook URLs may point at private, loopback and link-local addresses. Default false. |
| `MAXMIND_ACCOUNT_ID` / `MAXMIND_LICENSE_KEY` | Optional. With both set, the locations come from MaxMind's GeoLite2 databases instead of DB-IP's Lite ones, once MaxMind has delivered them. |
| `GEOIP_DIR` | Where the backend keeps the databases. The default, `/data`, is where the Compose files mount the volume, so they don't pass this one on. |
| `MYSQL_FAKE_ENABLED` | Boolean. If false, the listener doesn't spawn, `/api/tokens/types` lists the MySQL token type as disabled, and minting one is refused. |
| `MYSQL_FAKE_ADDR` | TCP listener bind address, by default `0.0.0.0:3306`. The Compose files publish that port and don't pass the variable on. |
| `MYSQL_BIND_ADDR` / `MYSQL_HOST_PORT` | Read by Compose, not by the backend: where the listener is published on the host. `dev.compose.yml` always uses `127.0.0.1` and takes only the port. |
| `MYSQL_PUBLIC_HOST` / `MYSQL_PUBLIC_PORT` | What gets baked into the artifact connection string. |
| `NOTIFY_DEDUP_TTL` | Silence window per token and source network. Default 15m, at least 1ms. |
| `NOTIFY_SEND_TIMEOUT` | How long a worker may spend on one alert, retries included. Default 30s, and it has to be above 0. |
| `NOTIFY_RETENTION_LIMIT` | How many events the retention loop, which runs every five minutes, leaves per token. A tenth of that is reserved for the oldest ones, the rest goes to the newest. Default 100, 0 = no pruning. |
| `RATE_LIMIT_REQUESTS` / `RATE_LIMIT_WINDOW` / `RATE_LIMIT_BURST` | How many `/api/*` requests a client network may send in which time, and how many of them at once. Default 100, 1m and 20. In production nginx has a limit of its own in front of that, 10 a second with a burst of 20 (`infra/nginx/nginx.prod.conf` and `prod.nginx`). |
| `OTEL_ENABLED` / `OTEL_EXPORTER_OTLP_ENDPOINT` | Turns OpenTelemetry tracing on, and says where to send the traces: an OTLP/gRPC collector, as `host:port` or as a URL. It takes both. |
| `OTEL_SAMPLE_RATE` | Share of the requests that is traced, above 0 and at most 1. Default 0.1. The dev stack always uses 1. |
| `OTEL_INSECURE` | Boolean. If true, traces go out without TLS. Default false, and the backend refuses to start with it in production. Only `dev.compose.yml` sets it, for Jaeger. |
| `LOG_LEVEL` / `LOG_FORMAT` | `debug`, `info`, `warn` or `error`, and `json` or `text`. The dev stack always uses `debug` and `text`. |
| `TRUSTED_PROXY_CIDRS` | The proxies in front of the backend, for correct `RealIP` extraction. The default covers nginx on the Compose network. |

The `TRUSTED_PROXY_CIDRS` value matters more than people expect. The `RealIP` middleware looks at forwarded headers only if the immediate peer is in the trusted CIDR list. It reads `X-Forwarded-For` from the right, because each proxy appends the address it saw, skips the entries that are trusted proxies, and stops at the first one that is not. Everything further left was written by a client and proves nothing. An entry that is not an IP address is never returned; the peer's own address is the last resort. If you forget to set the list for your reverse proxy, every event will show the proxy's IP as the source IP. If you set it too widely, an attacker can spoof their IP by forging `X-Forwarded-For`.

nginx closes the same hole one step earlier. It overwrites `X-Forwarded-For` and `X-Real-IP` with the address that connected to it and drops `CF-Connecting-IP`, so whatever a client puts in those headers never reaches the backend. The price is that a second proxy in front of nginx hides everyone behind its own address. If you run one, add a file to `/etc/nginx/conf.d` with that proxy's address and header, the way `cloudflared.compose.yml` does for the tunnel.

---

## What Isn't In This Architecture (And Why)

A few omissions are deliberate.

**No multi-tenancy.** A single deployment is one operator's canary deployment. If you want per-team isolation, give each team a deployment on a machine of its own. The Compose files cap the whole stack at about 1.2 GB of memory, so a small VM will do. Two production stacks on one host don't work, because the container names are fixed. Adding multi-tenancy would require auth on token creation, which adds a lot of complexity for a beginner project.

**No alert routing rules.** Every token has a single alert channel chosen at creation. No "if envfile then PagerDuty, else Telegram" routing. That kind of routing is something a real ops team builds on top of the webhook receiver, not in the canary itself.

**No replay or backfill.** If the worker pool drops jobs to `NotifyFailed`, there's no built-in retry loop. The data is in the DB; you can write a one-off script to re-process failed events through a fresh notification call. A cron-style retry job is in `04-CHALLENGES.md` as an extension exercise.

**No clustering.** One process, one host. The dedup gate uses Redis which is shareable, so multi-instance is *possible*, but the MySQL TCP listener and the retention loop aren't designed for leader election. If you genuinely need to scale this past one host, you've outgrown the project's intended audience.

The next document, [03 - Implementation](03-IMPLEMENTATION.md), takes the architecture above and points you at the exact code that implements each piece.
