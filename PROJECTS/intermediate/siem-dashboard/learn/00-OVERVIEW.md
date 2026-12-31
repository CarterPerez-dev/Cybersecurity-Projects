<!-- ©AngelaMos | 2026 -->
<!-- 00-OVERVIEW.md -->

# SIEM Dashboard

## What This Is

A full stack Security Information and Event Management (SIEM) system. It takes in log events from different kinds of sources, normalizes them into a common schema, gives each one a severity, and runs a correlation engine that turns groups of events into alerts. A React dashboard shows the events and alerts, manages the detection rules, and plays back attack scenarios.

The backend is Flask, with MongoDB for storage and Redis Streams to hand events from the web workers to the engine. The engine is a process of its own. The frontend is React with TypeScript, TanStack Query for server data, Zustand for client state, and Server-Sent Events for live updates.

## Why This Matters

Every organization with more than a handful of servers needs centralized log monitoring. Without it, you're blind to attacks until the damage is done. Commercial SIEMs like Splunk and Microsoft Sentinel offer pricing by the amount of data you send them, so the bill grows with your logs. And buying one doesn't save you from alert fatigue, missed correlations, or slow investigations.

Building a SIEM from scratch teaches you how these systems work under the hood. You'll understand why correlation rules matter, how event normalization prevents data silos, and what it takes to get an event from a log source to an analyst's screen within seconds.

**Real world scenarios where this applies:**
- A SOC analyst needs to connect 20 failed SSH logins from one IP with a successful login 30 seconds later. That's a brute force attack that worked, and the bundled rule "Successful login after brute force" detects exactly that pattern.
- An incident responder starts from a suspicious source IP and wants every event that came from it, across firewall, auth, and endpoint logs. The pivot API (`/v1/logs/pivot`) finds them with one query, newest first, and can narrow it down to one username or hostname.
- A security team wants to know how noisy a detection rule is before relying on it. The rule test endpoint (`/v1/rules/<id>/test`) replays stored events through the rule and reports the alerts it would have raised, without creating any.

## What You'll Learn

This project teaches you how SIEM systems process, correlate, and surface security events. By building it yourself, you'll understand:

**Security Concepts:**
- Log normalization across different source formats (firewall, IDS, auth, endpoint, DNS, proxy). Each source type has different fields, and `backend/app/engine/normalizer.py` maps them to a common schema.
- Severity classification by event type and by regex patterns for attack indicators like "brute force", "lateral movement", and "data exfiltration".
- Correlation rules on sliding windows: counting events, recognizing steps in order, and counting distinct values.
- Alert lifecycle management from detection through acknowledgment and investigation to a resolution or a false positive.

**Technical Skills:**
- Building a Flask application factory with MongoEngine, Redis, and structured error handling
- Implementing JWT authentication with Argon2id password hashing and a login that doesn't reveal which usernames exist
- Using Redis Streams with a consumer group, so that a restarted consumer continues where it stopped, and Server-Sent Events for live updates in the browser
- Splitting a system into web workers without state and one engine process that owns the state
- Building a React frontend with TanStack Query for server data, Zustand for client state, and a stream reader based on `fetch`

**Tools and Techniques:**
- Docker Compose for local development with MongoDB, Redis, nginx, Flask, the engine, and Vite running together
- YAML playbooks that simulate MITRE ATT&CK techniques like password guessing (T1110.001) and exfiltration over DNS (T1048.003)
- Pydantic schemas for request validation that report every wrong field by name
- MongoDB aggregation pipelines for the event timeline, the severity breakdown, and the top sources

## Prerequisites

Before starting, you should understand:

**Required knowledge:**
- Python basics including classes, decorators, and type hints. You'll see decorators like `@endpoint(roles = ADMIN)` and `@_register(SourceType.FIREWALL)` throughout the codebase.
- Basic understanding of REST APIs and HTTP. The backend has 38 endpoints under `/v1/`.
- Familiarity with JSON and basic database concepts. MongoDB stores documents as JSON-like structures, and MongoEngine maps them to Python classes.

**Tools you'll need:**
- Docker with the Compose plugin. Everything runs in containers, so this is enough to run the full stack.
- A tool for making HTTP requests (curl, httpie, or Postman) to try the API directly

**Helpful but not required:**
- [`just`](https://github.com/casey/just), which gives the common commands short names. Type `just` to list them.
- Node.js and pnpm, only for `just frontend-check`, which runs the frontend checks on your machine and needs a `pnpm install` in `frontend/` first. The containers use Node.js 26 and Python 3.14.
- Experience with MongoDB queries and aggregation pipelines
- Familiarity with Redis data structures, particularly Streams
- Basic React and TypeScript knowledge for understanding the frontend

## Quick Start

Get the project running locally:

```bash
# Navigate to the project
cd PROJECTS/intermediate/siem-dashboard

# Start the development stack, no configuration needed
docker compose -f dev.compose.yml up --build

# The app is available at http://localhost:8431
# The API is at http://localhost:8431/api/v1/
# Direct backend access at http://localhost:5113
# Direct frontend dev server at http://localhost:3959
```

The first start downloads images and packages. The frontend container installs its packages when it starts, and nginx answers with a 502 error until it is done.

### See it detect something

1. Open `http://localhost:8431` and create an account.
2. Go to **Scenarios** and start "Brute Force with Lateral Movement".
3. Within a few seconds two toasts appear: "Brute force login [203.0.113.42]" and then "Successful login after brute force [203.0.113.42]".
4. Go to **Alerts** and open one of them to see the events that caused it.

The other three playbooks work the same way. Each of them sets off at least one of the six rules the engine installs in a new database.

### Create an admin account

Accounts created in the browser are analysts. Admins can also manage users:

```bash
docker exec -it siem-backend-dev flask admin create \
  --username admin \
  --email admin@example.com
```

It asks for a password, which has to follow the same rules as in the browser, and then prints `Admin account 'admin' created successfully.` If the username or email already belongs to an account, that account becomes an admin and keeps its password. If somebody has deactivated it, it is switched back on, so this is also the way back in when no admin can sign in any more. With `just`, the same command is `just create-admin --username admin --email admin@example.com`.

### Send your own events

```bash
# One failed login
curl -X POST http://localhost:8431/api/v1/logs/ingest \
  -H "Content-Type: application/json" \
  -d '{"source_type":"auth","event_type":"login_failure","source_ip":"10.0.0.1","username":"root"}'
```

The answer has status 201 and contains the event as it was stored, with a severity of `medium` and the original fields under `raw`. Log sources don't need an account, so this endpoint works without a token. Everything else under `/v1/` needs one, except registration and login.

Ten failed logins from one address within five minutes are enough for the "Brute force login" rule:

```bash
for i in $(seq 10); do
  curl -s -o /dev/null -X POST http://localhost:8431/api/v1/logs/ingest \
    -H "Content-Type: application/json" \
    -d '{"source_type":"auth","event_type":"login_failure","source_ip":"10.0.0.1","username":"root"}'
done
```

### Use the API

```bash
# Create an account. The answer contains an access_token
curl -X POST http://localhost:8431/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1","email":"analyst@example.com","password":"testpass123"}'

# Send the token along with every other request
curl http://localhost:8431/api/v1/alerts \
  -H "Authorization: Bearer <access_token>"
```

### Run it in production mode

Production needs two secrets in a file called `.env`. `just env` creates the file from `.env.example` with random values, and does nothing if it already exists:

```bash
just env
just prod-build
```

Without `just`, copy `.env.example` to `.env`, set `SECRET_KEY` and `REDIS_PASSWORD` to the output of `openssl rand -hex 32` (once for each), and run `docker compose up -d --build`.

The app is at `http://localhost:8431` again, so stop the development stack first. To create an admin, use `just prod-create-admin --username admin --email admin@example.com`. The backend container is called `siem-backend` here.

## Project Structure

```
siem-dashboard/
├── backend/
│   ├── app/
│   │   ├── __init__.py           # Flask app factory
│   │   ├── config.py             # Pydantic settings (53 values, all with defaults)
│   │   ├── extensions.py         # MongoDB and Redis connections
│   │   ├── cli.py                # "flask admin create" and "flask engine run"
│   │   ├── core/
│   │   │   ├── auth.py           # JWT and Argon2id authentication
│   │   │   ├── streaming.py      # Redis Streams and SSE
│   │   │   ├── errors.py         # Error hierarchy and handlers
│   │   │   ├── logs.py           # Structured JSON logging
│   │   │   ├── rate_limiting.py  # Flask-Limiter setup
│   │   │   ├── serialization.py  # MongoEngine to JSON conversion
│   │   │   └── decorators/       # @endpoint, @S, @R composable decorators
│   │   ├── engine/
│   │   │   ├── pipeline.py       # The path every event takes
│   │   │   ├── normalizer.py     # One normalizer per source type
│   │   │   ├── severity.py       # Severity by event type and pattern
│   │   │   ├── correlation.py    # Sliding windows, rule types, engine loop
│   │   │   ├── defaults.py       # Installs the default rules once
│   │   │   └── default_rules.yml # The six default rules
│   │   ├── models/               # MongoEngine documents (User, LogEvent, Alert, etc.)
│   │   ├── routes/               # Flask blueprints for each resource
│   │   ├── controllers/          # Business logic handlers
│   │   ├── schemas/              # Pydantic request/response schemas
│   │   └── scenarios/
│   │       ├── playbook.py       # YAML playbook parser
│   │       ├── runner.py         # Plays requested runs inside the engine
│   │       └── playbooks/        # Attack scenario YAML files
│   ├── tests/                    # Tests against a real MongoDB and Redis
│   ├── pyproject.toml            # Python dependencies and tool config
│   └── wsgi.py                   # Entry point for gunicorn and the flask command
├── frontend/
│   ├── src/
│   │   ├── api/hooks/            # TanStack Query hooks and the live streams
│   │   ├── api/types/            # Zod schemas and TypeScript types
│   │   ├── core/app/             # Shell layout, routing, protected routes
│   │   ├── core/lib/             # Axios client, SSE reader, errors, query config
│   │   ├── core/stores/          # Zustand stores (auth, stream, UI)
│   │   ├── core/charts/          # visx chart theme and color constants
│   │   ├── routes/               # Page components (lazy loaded)
│   │   └── config.ts             # API endpoints, query keys, constants
│   └── package.json
├── conf/
│   ├── docker/                   # Dockerfiles for dev and prod
│   └── nginx/                    # nginx configs for proxying and SSE
├── compose.yml                   # Production Docker Compose
├── dev.compose.yml               # Development Docker Compose
├── cloudflared.compose.yml       # Optional Cloudflare tunnel for production
├── .env.example                  # Template for the production secrets
└── justfile                      # Short names for the common commands
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn about log correlation, event normalization, and what makes a detection useful
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see how the web workers, the engine, the streams, and the frontend connect
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for a detailed walkthrough of the pipeline, the correlation engine, and the live updates
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas like a rule for lateral movement, a retention policy, or importing Sigma rules

## Common Issues

**A port is already in use**
```
Bind for 127.0.0.1:8431 failed: port is already allocated
```
Solution: Pick another host port, for example `NGINX_HOST_PORT=48431 docker compose -f dev.compose.yml up`. The other ports of the development stack have variables too: `BACKEND_HOST_PORT`, `FRONTEND_HOST_PORT`, `MONGO_HOST_PORT`, and `REDIS_HOST_PORT`.

**The backend doesn't start because of MongoDB**
```
dependency failed to start: container siem-mongo-dev is unhealthy
```
Solution: The backend and the engine wait until MongoDB answers. On a slow machine the first start can take longer than the health check allows. Look at `docker compose -f dev.compose.yml logs mongo` and run the `up` command again.

**Events arrive, but there are no alerts**

Alerts come from the engine, which is its own container. Check that `siem-engine-dev` is running and look at its log with `just dev-logs engine`. If a rule fired a moment ago, it stays quiet for the same address or host for five minutes. Events that came in while Redis was unreachable are evaluated once it is back, which can take a minute. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) has a longer list of things to check.

**A change to the detection code has no effect**

The web process reloads when a Python file changes. The engine doesn't, so restart it yourself with `just dev-restart engine`. Its sliding windows start empty after that.

**The header says "Connecting..." instead of "Live"**

The browser can't keep the alert stream open. On the log page, "Waiting for live updates..." says the same about the log stream. Both stream endpoints need `proxy_buffering off` and a long read timeout, which `conf/nginx/dev.nginx` and `conf/nginx/prod.nginx` set in the location for `^/api/v1/(logs|alerts)/stream$`. If you put another proxy in front, it needs the same. A stream that ends and reopens every five minutes is normal: the server does that to check the session again. The header says the same while Redis is unreachable. The browser then asks again every three seconds, and gets what it missed once Redis is back.

**A page says that something could not be loaded**

The line below it is the reason the server gave. "The database cannot be reached" means that MongoDB is away: look at `docker compose -f dev.compose.yml ps` and at the log of `siem-mongo-dev`. "The database took too long to answer" means that it has stopped answering, or that a query needed more than 20 seconds. Most pages ask again by themselves every 10 to 15 seconds, and "Try again" does it at once.

**Production refuses to start**
```
Set SECRET_KEY to a random value of at least 32 characters, for example the output of: openssl rand -hex 32
```
Solution: The key signs every session, so the app doesn't accept a short one or one of the placeholders in this repository. Run `just env` before the first start.

**Rate limiting blocks development requests**

Registration, login, and changes to your profile allow 10 requests per minute each, log ingestion 600, and every other endpoint 200, counted per client address. nginx also allows 10 API requests per second with a burst on top. If you need more while testing, create `backend/.env` with a line like `RATELIMIT_AUTH=100/minute` and run `just dev-restart backend`.

## Related Projects

If you found this interesting, check out:
- **API Rate Limiter** (advanced) - Builds the algorithms behind rate limiting from scratch, where this project uses Flask-Limiter
- **Network Traffic Analyzer** (beginner) - Packet level analysis, a layer below the logs this SIEM works with
- **Docker Security Audit** (intermediate) - Checks containers and images for misconfigurations, and could send its findings to the ingest endpoint
