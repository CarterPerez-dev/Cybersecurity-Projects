```css
 █████╗ ███╗   ██╗ ██████╗ ███████╗██╗     ██╗   ██╗███████╗
██╔══██╗████╗  ██║██╔════╝ ██╔════╝██║     ██║   ██║██╔════╝
███████║██╔██╗ ██║██║  ███╗█████╗  ██║     ██║   ██║███████╗
██╔══██║██║╚██╗██║██║   ██║██╔══╝  ██║     ██║   ██║╚════██║
██║  ██║██║ ╚████║╚██████╔╝███████╗███████╗╚██████╔╝███████║
╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚══════╝ ╚═════╝ ╚══════╝
██╗   ██╗██╗ ██████╗ ██╗██╗
██║   ██║██║██╔════╝ ██║██║
██║   ██║██║██║  ███╗██║██║
╚██╗ ██╔╝██║██║   ██║██║██║
 ╚████╔╝ ██║╚██████╔╝██║███████╗
  ╚═══╝  ╚═╝ ╚═════╝ ╚═╝╚══════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2317-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/ai-threat-detection)
[![Python](https://img.shields.io/badge/Python-3.14+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker)](https://www.docker.com)
[![PyTorch](https://img.shields.io/badge/PyTorch-EE4C2C?style=flat&logo=pytorch&logoColor=white)](https://pytorch.org)

> AI-powered threat detection engine that analyzes nginx access logs using a 3-model ML ensemble to classify HTTP traffic as benign or malicious in real time.

*This is a quick overview. Security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- 3-model ML ensemble (Autoencoder + Random Forest + Isolation Forest) exported to ONNX for fast CPU inference
- 4-stage async pipeline: parse raw logs, extract 35-dimensional feature vectors, score with rules + ML, dispatch alerts
- Rule engine with ModSecurity CRS-inspired patterns (SQLi, XSS, path traversal, command injection, Log4Shell, SSRF) matched against the URL-decoded request, plus rules for scanners, brute force, and floods
- Real-time WebSocket alert feed with live severity scoring and threat classification
- Shows the country, city, and network an attack came from, with free databases that need no account
- Auto-trains on first deploy with synthetic data, retrains from the dashboard on your own traffic
- Deploys as a Docker sidecar alongside any nginx-based infrastructure with zero code changes

## Quick Start

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/advanced/ai-threat-detection
cp .env.example .env
docker compose -f dev.compose.yml up -d
```

First startup takes ~2 minutes while models train, and downloads the [databases for locations](#locations) (65 MB). After that, both persist to volumes and subsequent starts are instant.

Once healthy, visit `http://localhost:46969` for the dashboard. All ports are bound to 127.0.0.1, so other machines cannot reach this stack.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Simulate Attacks

A built-in dev-log application generates realistic nginx traffic for testing:

```bash
docker compose -f dev-log/compose.yml up -d
python3 dev-log/simulate.py mixed -n 100
```

Attack modes: `normal`, `sqli`, `xss`, `traversal`, `cmdi`, `log4shell`, `ssrf`, `xxe`, `scanner`, `flood`, `mixed`

Every attack payload raises an alert. A flood is more than 300 requests from one address within a minute, so `flood` needs a higher count than the default: `python3 dev-log/simulate.py flood -n 500 -d 0`

The simulated clients have the addresses of public DNS servers in several countries. Click an attack on the Threats page to see where it came from. Only some path traversals have no location, because nginx refuses them before it reads who sent them.

The application listens on port 58319. If something else does already, set `DEVLOG_HOST_PORT` in `.env` and add `--target http://localhost:<port>` to the second command.

## Watch Your Own nginx

The production stack needs a directory with nginx logs in the default `combined` format. Nothing changes on the nginx side.

`just env` creates `.env` with random secrets. If you already have one from the quick start, replace `API_KEY`, `POSTGRES_PASSWORD`, and `REDIS_PASSWORD` in it, because they are placeholders. Then set these:

| Variable | Value |
|----------|-------|
| `NGINX_LOG_DIR` | Directory that holds `access.log`, usually `/var/log/nginx` |
| `NGINX_LOG_GID` | Group that may read the log: `stat -c %g /var/log/nginx/access.log` |

```bash
docker compose -f dev.compose.yml down
docker compose up -d
```

The first command stops the stack from the quick start. The dashboard is at `http://localhost:46969` here as well, so only one of the two stacks can run at a time. `http://localhost:46969/api/ready` says `"log": "ok"` if the backend can read the log.

If the nginx runs in a Compose stack of its own and logs to a volume, see [certgames.compose.yml](certgames.compose.yml).

**To reach the dashboard through a reverse proxy,** set `ALLOWED_ORIGINS` in `.env` to the address that the browser shows, for example `https://vigil.example.com`, and have the proxy pass the `Host` header on. The dashboard answers to `localhost`, `127.0.0.1`, `[::1]`, and the names in that list. Any other name gets a 421, because it could belong to a website that wants to use the dashboard in your browser. The dashboard has no login, so the proxy needs one.

## Locations

Countries, cities, and networks come from the free [City Lite](https://db-ip.com/db/download/ip-to-city-lite) and [ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite) databases of DB-IP. In both stacks, the backend downloads them at its first start and again when they are more than a month old. If that fails, it goes on with the databases it has, or without locations, and tries again every hour and at the next start. The reason is in its log.

DB-IP publishes the databases under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) and asks for a link on every page that shows their content. The dashboard has it below each location.

If you have a MaxMind account, the production stack can use GeoLite2 instead, which is updated more often. Set this in `.env` and run `docker compose up -d`:

```bash
COMPOSE_PROFILES=maxmind
GEOIP_ACCOUNT_ID=<your-account-id>
GEOIP_LICENSE_KEY=<your-license-key>
```

This adds MaxMind's own updater to the stack, which looks for new databases once a week. The backend prefers them to those of DB-IP as long as they are kept up to date. If MaxMind refuses the account, `docker compose logs geoip-updater` says so, and the locations come from DB-IP.

**If your `.env` already has a MaxMind account but no `COMPOSE_PROFILES`,** your stack still runs an older updater, which does not fetch the networks. Add the line and run `docker compose up -d --build` to replace it.

**To change to DB-IP,** make sure that the line is not in `.env`, and remove the updater:

```bash
docker compose rm -sf geoip-updater
```

Without the line, Compose does not start an updater, but it does not stop one that is running either, not even with `docker compose down`. The backend goes on with the last GeoLite2 until that is a month old, and uses DB-IP from then on.

## Stack

**Backend:** FastAPI (async), PostgreSQL 18, Redis 8, ONNX Runtime, PyTorch, scikit-learn, MLflow

**Frontend:** React 19, TypeScript, Vite, Sass, TanStack Query, Zustand

**Infra:** Docker Compose, multi-stage builds, auto-training entrypoint, shared volume log tailing

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        nginx logs                           │
│                     (shared volume)                         │
└──────────────────────────┬──────────────────────────────────┘
                           │
                       LogTailer
                           │
                   ┌───────▼───────┐
                   │   Raw Queue   │
                   └───────┬───────┘
                           │
              ┌────────────▼────────────┐
              │     Stage 1: Parse      │
              │  nginx combined format  │
              └────────────┬────────────┘
                           │
              ┌────────────▼────────────┐
              │   Stage 2: Features     │
              │  35-dim vector + GeoIP  │
              │  + windowed aggregates  │
              └────────────┬────────────┘
                           │
              ┌────────────▼────────────┐
              │   Stage 3: Detection    │
              │  Rules + ML Ensemble    │
              │  AE(40%) RF(40%) IF(20%)│
              └────────────┬────────────┘
                           │
              ┌────────────▼────────────┐
              │   Stage 4: Dispatch     │
              │  PostgreSQL + Redis     │
              │  pub/sub → WebSocket    │
              └─────────────────────────┘
```

Threat scores range from 0.0 to 1.0:

- **HIGH** (0.7 and up) and **MEDIUM** (0.5 to 0.7): stored in PostgreSQL and sent to the dashboard
- **LOW** (below 0.5): written to the backend log, one JSON line per request

A request that matches a rule never scores below that rule, whatever the models say. An attack payload is stored every time it is sent. A scan, a brute force, or a flood makes every request of its client suspicious, so those are stored once per client, rule, and severity every 10 minutes.

## ML Pipeline

Models auto-train on first container startup using synthetic traffic: attack patterns (SQLi, XSS, path traversal, scanners, etc.) and ordinary requests, spread over the sessions of many different clients so that the features look the way they do live. They are exported to ONNX. New models have to reach an F1 of 0.80 and a PR-AUC of 0.85 before they replace the old ones.

The retrain endpoint (`POST /models/retrain`) trains on your own traffic:
- **Attacks** are the stored events in which a payload rule matched
- **Ordinary requests** are samples the backend keeps from LOW traffic, at most one every 30 seconds, and the newest 20,000 of them
- **Reviewed events** count as what their `review_label` says. No endpoint sets that label yet. Building one is Challenge 4 in [learn/04-CHALLENGES.md](learn/04-CHALLENGES.md)
- Synthetic requests are always added, so that both classes are present and ordinary requests outnumber attacks

`GET /models/status` and the Models page show how the last retrain ended, with the error if it failed. Restart the backend to load the new models.

MLflow keeps the history of the trainings on your machine. It would also report each of them to its makers, which this project turns off.

## API

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Health check with pipeline counters |
| `GET /ready` | Readiness check, 503 without PostgreSQL or Redis. Also says whether the nginx log can be read |
| `GET /stats` | How many threats were detected, and of the stored ones the severities, the top clients, and the top paths. `range` is `1h`, `6h`, `24h` (default), `7d`, or `30d` |
| `GET /threats` | Paginated threat events, newest request first. Filters are `severity` (`HIGH` or `MEDIUM`, nothing below is stored), `source_ip`, `since`, and `until` |
| `GET /threats/{id}` | One threat event |
| `GET /models/status` | Active models, detection mode, metrics, last retrain |
| `POST /models/retrain` | Retrain the models on your own traffic |
| `POST /ingest/batch` | Manual log line ingestion |
| `WS /ws/alerts` | Real-time threat alert stream |

All endpoints except `/health` and `/ready` require the `X-API-Key` header with the `API_KEY` from `.env`. The dashboard works without entering it, because the proxy that serves the dashboard adds the key to the dashboard's own requests. Any other client sends it itself:

```bash
curl -H "X-API-Key: changeme-generate-a-real-key" http://localhost:36969/threats
```

The key alone is not enough. The backend answers requests to `localhost`, to an IP address, and to the names from `ALLOWED_ORIGINS` in `.env`. Any other name gets a 421, because a website could have pointed it to your machine.

A browser cannot send that header when it opens a WebSocket, so `/ws/alerts` also accepts the dashboard's own page, which it recognizes by its address. Pages of other websites are refused, and so is a dashboard behind a reverse proxy until `ALLOWED_ORIGINS` has its address.

`source_ip` is the beginning of an address, also if it is a complete one, and can be written in any valid way. `203.0.113.7` finds the threats from `203.0.113.77` too, but those from the address itself come first, and `exact` in the answer says how many they are. A text that no address begins with gets a 422 and not an empty list.

While PostgreSQL cannot be reached, everything that needs it answers with a 503, and with a 504 if a query takes longer than 10 seconds. `detail` has the reason. A retrain needs Redis too, and says so in the same way. Detection and live alerts go on meanwhile, and up to 1,000 threats wait in memory to be stored when PostgreSQL is back.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites, quick start, and common issues |
| [01 - Concepts](learn/01-CONCEPTS.md) | Anomaly detection, ensembles, feature engineering, and detection rules |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | Data flow, storage, failure handling, and design decisions |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough from the log line to the dashboard |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas, from a new rule to a transformer model |

## License

AGPL 3.0. The location databases are not part of this repository and keep the licenses of their publishers.
