# 00-OVERVIEW.md

# API Security Scanner

## What This Is

A full-stack web application that tests APIs for common security vulnerabilities. Point it at any API endpoint and it'll check for rate limiting weaknesses, authentication bypasses, SQL injection holes, and authorization flaws. Built with FastAPI and React, it's designed to teach you how attackers probe APIs and how to defend against them.

## Why This Matters

APIs are everywhere. Your mobile app talks to an API. Your web dashboard pulls from an API. That third party integration you added last week? API. And they're constantly under attack. In early 2023, Salt Security reported that the number of attackers going after its customers' APIs had grown by 400% in six months. The Optus breach in 2022 exposed 10 million customer records through an unauthenticated API endpoint. T-Mobile's API breach the same year leaked data on 37 million customers.

Most of these breaches come down to a handful of problems that show up repeatedly. Missing rate limits let attackers hammer endpoints. Broken authentication accepts invalid tokens. SQL injection still works because developers concatenate user input into queries. IDOR vulnerabilities let users access each other's data by just changing an ID in the URL.

This project teaches you to find these issues before attackers do.

**Real world scenarios where this applies:**
- Security teams scanning their own APIs before releases
- Bug bounty hunters looking for vulnerabilities in public APIs
- DevOps engineers validating that rate limiting actually works
- Penetration testers checking if JWT validation can be bypassed
- Developers learning what attacks their code needs to defend against

## What You'll Learn

This project teaches you how API security testing works under the hood. By building it yourself, you'll understand:

**Security Concepts:**
- OWASP API Security Top 10 2023 - not just the list, but what each vulnerability looks like in real code and how to detect it automatically
- Rate limiting bypass techniques - how attackers rotate IPs, spoof headers, and manipulate endpoints to evade limits
- JWT vulnerabilities - why the "none" algorithm attack works, what happens when signatures aren't verified, and how to test for weak secrets
- SQL injection detection - error-based, boolean blind, and time-based blind techniques with statistical analysis to reduce false positives
- IDOR/BOLA testing - finding authorization gaps that let users access objects they shouldn't

**Technical Skills:**
- Building security scanners with request throttling, retry logic, and baseline timing analysis (see `make_request` and `get_baseline_timing` in `backend/scanners/base_scanner.py`)
- Implementing layered architecture with repositories, services, and route handlers that keep business logic separate from data access
- JWT authentication flows from password hashing through token creation to validation on protected endpoints
- Rate limiting implementation and detection using both response analysis and header inspection
- Handling concurrent HTTP requests with proper connection pooling, timeouts, and error recovery

**Tools and Techniques:**
- FastAPI running blocking scans in its thread pool, so the API keeps answering while they wait for their targets
- SQLAlchemy for models, relationships, and queries. The tables are created when the backend starts, there are no migrations
- Separate Dockerfiles for development (hot reload) and production (several workers, and a multi-stage build that leaves only static files of the frontend)
- React with TanStack Query for caching server state and loading the list of scans again when one was added or deleted
- Nginx reverse proxy configuration for routing /api to backend and serving static frontend files

## Prerequisites

Before starting, you should understand:

**Required knowledge:**
- Python basics - functions, classes, type hints. You'll be reading code like `def make_request(self, method: str, endpoint: str, *, retry: bool = True, **kwargs: Any)` and need to understand what's happening
- HTTP fundamentals - what GET/POST mean, how headers work, what status codes indicate. The scanners analyze responses to detect vulnerabilities
- SQL basics - SELECT, WHERE clauses, what a JOIN does. You'll see how SQL injection payloads try to manipulate queries
- REST API concepts - endpoints, request/response, authentication. The whole project revolves around testing APIs

**Tools you'll need:**
- Docker with Compose 2.24 or newer (`docker compose version`) - the entire stack runs in containers
- Python 3.13+ and uv - only to run the backend tests and linters outside the containers
- Node.js 26 and pnpm - only to run the frontend tests and linters outside the containers
- PostgreSQL knowledge helpful - data is stored in Postgres with relationships between users, scans, and test results

**Helpful but not required:**
- React and TypeScript - frontend is fully implemented but understanding it helps
- Previous security testing experience - we'll teach the concepts but prior exposure to tools like Burp Suite or OWASP ZAP provides context
- FastAPI familiarity - we use dependency injection and Pydantic validation heavily

## Quick Start

Get the project running locally:

```bash
# From PROJECTS/intermediate of the clone
cd api-security-scanner

# Create the key that signs login tokens, once
echo "SECRET_KEY=$(openssl rand -hex 32)" >> .env

# Start development environment (includes hot reload)
docker compose -f dev.compose.yml up --build

# Wait for all services to be healthy, then visit:
# - Frontend: http://localhost:44380
# - Backend API docs: http://localhost:44800/docs
# - Direct API: http://localhost:44800
```

The development stack also starts without that key and then signs tokens with one that is published in `dev.compose.yml`. The production stack (`docker compose up -d`) refuses to start until you create your own.

Expected output: You should see the login page. Create an account, then you can start scanning. Try scanning `https://httpbin.org/get` with all four tests enabled. It is an open endpoint without rate limits, so expect two findings and two clean results:

| Test | Status | Severity | Details |
|------|--------|----------|---------|
| Authentication | vulnerable | high | Endpoint accessible without authentication |
| SQL Injection | safe | info | No SQL injection vulnerabilities detected in parameter 'id' |
| IDOR/BOLA | safe | info | No IDOR/BOLA vulnerabilities detected |
| Rate Limiting | vulnerable | medium | No rate limit reached |

## Project Structure

```
api-security-scanner/
├── backend/
│   ├── config.py              # Settings with their defaults, read from the environment
│   ├── core/                  # Infrastructure (database, security, rate limits, dependencies)
│   ├── models/                # SQLAlchemy models (User, Scan, TestResult)
│   ├── repositories/          # Data access layer, queries isolated here
│   ├── routes/                # FastAPI endpoints (auth, scans)
│   ├── scanners/              # Security testing logic (SQLi, auth, etc)
│   ├── schemas/               # Pydantic validation schemas
│   ├── services/              # Business logic layer
│   └── tests/                 # pytest suite, needs neither Docker nor network
├── frontend/
│   └── src/
│       ├── components/        # React UI components
│       ├── hooks/             # TanStack Query hooks for API calls
│       ├── services/          # API client functions
│       └── store/             # Zustand state management
├── conf/
│   ├── docker/                # Dockerfiles for dev and prod
│   └── nginx/                 # Nginx reverse proxy configs
└── compose.yml                # Production Docker Compose
└── dev.compose.yml            # Development with volume mounts
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn the security fundamentals behind rate limiting, authentication, SQL injection, and IDOR
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see how the scanner system is designed, why we use the repository pattern, and how data flows through the layers
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for detailed explanation of how each scanner works, with line-by-line breakdowns of the actual code
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas to build on, from adding XSS detection to implementing custom scanner plugins

## Common Issues

**Docker containers fail to start**
```
Error: port is already allocated
```
Solution: Another service is using port 44380, 44432, 44800, or 44173. Check `docker ps` and stop conflicting containers, or set `HOST_NGINX_PORT`, `HOST_DB_PORT`, `HOST_BACKEND_PORT`, or `HOST_FRONTEND_PORT` in `.env` to a free port. The production stack only publishes the first one

**Frontend can't reach backend**
```
Network Error / Failed to fetch
```
Solution: Check `VITE_API_URL` in `.env`. The development stack works without it and calls the backend at `http://localhost:44800`. If you do set it, use that address or `http://localhost:44380/api`, which goes through nginx, and run `docker compose -f dev.compose.yml up -d` again. Restarting the container is not enough, it keeps the old value. After changing `HOST_BACKEND_PORT` you have to set it to the new port

**The backend can't reach the database**
```
sqlalchemy.exc.OperationalError: (psycopg.OperationalError) connection failed: connection to server at "...", port 5432 failed: Connection refused
```
Solution: The backend connects when it starts, to create the tables. The healthcheck of the `db` service makes it wait until Postgres accepts connections, so look at the logs of the database: `docker compose -f dev.compose.yml logs db`

**The backend container keeps restarting**
```
1 validation error for Settings
SECRET_KEY
  Value error, needs at least 32 random characters, create a key with: openssl rand -hex 32
```
Solution: `SECRET_KEY` in `.env` is too short or still an example value. Replace that line with the output of `echo "SECRET_KEY=$(openssl rand -hex 32)"`

**Every test of a scan ends in an error**
```
No verdict: Target answered HTTP 404, nothing was tested
```
Solution: An error means that the test could not reach a verdict, not that the target is safe. The text says why: the URL does not exist, the token was refused, the target is down or limits the scanner, or the test ran into one of its own limits. Every test may send as many requests as the form allows and run for `SCANNER_MAX_SECONDS_PER_TEST` in `config.py`, 40 seconds by default. Try `https://httpbin.org/get` to verify that the scanner itself works

**A scan of your own API ends in an error**
```
No verdict: 192.168.1.20 has no public address. Internal targets can only be scanned with SCANNER_ALLOW_PRIVATE_TARGETS=true
```
Solution: The production stack only scans public addresses. Set `SCANNER_ALLOW_PRIVATE_TARGETS=true` in `.env` and run `docker compose up -d` again, or use the development stack, which allows it. A name that does not exist gets the same message. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) explains why

## Related Projects

If you found this interesting, check out:
- **network-traffic-analyzer** [network-traffic-analyzere](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/network-traffic-analyzer) - Goes deeper into packet analysis and protocol dissection, complements this by showing what's happening at the network layer
- **docker-security-audit** [docker-security-audit](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/docker-security-audit) - Focuses on container security, teaches you to scan Docker images and configurations for vulnerabilities
- **bug-bounty-platform** [bug-bounty-platform](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/bug-bounty-platform) - Full platform for managing security findings, shows how professional security teams track and remediate issues
