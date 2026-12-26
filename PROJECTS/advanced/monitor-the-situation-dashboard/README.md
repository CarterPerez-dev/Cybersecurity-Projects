<!--
©AngelaMos | 2026
README.md
-->

```json
 ██████╗██╗ █████╗
██╔════╝██║██╔══██╗
██║     ██║███████║
██║     ██║██╔══██║
╚██████╗██║██║  ██║
 ╚═════╝╚═╝╚═╝  ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2328-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/monitor-the-situation-dashboard)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Live Demo](https://img.shields.io/badge/Live-iminthewalls.com-green?style=flat&logo=googlechrome)](https://iminthewalls.com/)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker)](https://www.docker.com)

> Operator-grade real-time situational awareness dashboard. Eleven live feeds across cyber, world, and finance — fused into a single 3D-globe SOC view with WebSocket delivery and configurable alerting.

*The Learn docs are here: [learn modules](#learn).*

> The phrase "monitoring the situation" is a Twitter/X meme from June 2025. This is the version that actually monitors the situation.

## What It Does

- Aggregates 11 high-signal data feeds (DShield, Cloudflare Radar, NVD/EPSS, CISA KEV, ransomware.live, Coinbase WS, USGS, NOAA SWPC, Wikipedia ITN, GDELT, ISS) with per-source cadences from sub-second to daily
- WebSocket fan-out from a single Go binary — collectors run as errgroup goroutines, events flow through an in-process bus to all connected clients
- 3D globe with a point for every recent earthquake, for every country with an outage, a BGP hijacker, a ransomware victim or a mass-scan source, and for the current position of the ISS
- CVE panel with hourly publication counts for the last day, recent CVEs ranked by EPSS percentile, and a badge on those in the CISA KEV catalog
- Per-user alert rules delivered to Slack, Discord or Telegram, with AES-256 encryption of webhook secrets at rest, plus an on-page banner for every KEV addition and every M6.5+ earthquake
- BRIN-indexed Postgres time-series storage tuned for append-mostly event streams
- JWT auth (ES256) with single-use refresh tokens in an HttpOnly cookie and the public key at `/.well-known/jwks.json`, public read-only mode, multi-device session management

## Quick Start

```bash
just dev-up
```

The first run creates `.env` from `.env.example`, and the backend creates its database schema when it starts. No API key is required: Cloudflare Radar is the only feed that stays empty without one.

The new `.env` contains a random `NOTIFICATION_ENCRYPTION_KEY`. It encrypts the webhook URLs and bot tokens that you enter in the settings. Without a key the dashboard works but sends no alerts, and the settings page says so. To add one to an existing `.env`, use the output of `openssl rand -base64 32` and run `just dev-restart`.

Visit `http://localhost:8432` or the live demo at [iminthewalls.com](https://iminthewalls.com/). The stack only listens on `127.0.0.1`, so other machines cannot open it.

Registration only creates ordinary accounts. For an admin account, run this while the stack is up:

```bash
just dev-create-admin you@example.com
```

It prints a new password. If the address is already registered, that account becomes an admin, gets the new password, and is logged out everywhere.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Stack

**Backend:** Go 1.26, chi v5, `coder/websocket`, pgx + pgxpool, goose migrations applied at startup, errgroup-driven collectors, Argon2id, JWT (ES256)

**Frontend:** React 19, TypeScript, Vite, TanStack Query v5, Zustand, react-globe.gl (three.js), D3, SCSS Modules

**Data:** PostgreSQL 18 (BRIN time-series indexes), Redis 7

**Infrastructure:** Docker Compose, nginx reverse proxy, Cloudflare Tunnel (prod), multi-stage builds, air for live reload

## Data Sources

| Panel | Source | Cadence | Auth |
|-------|--------|---------|------|
| Mass-scan firehose | DShield (SANS ISC) | 1h | none |
| Internet outages + BGP hijacks | Cloudflare Radar | 5m | `CF_RADAR_TOKEN` |
| CVE velocity + EPSS | NVD CVE 2.0 + FIRST EPSS | 5m / 6h | `NVD_API_KEY` (optional) |
| CISA KEV (in-the-wild) | CISA KEV catalog | 1h | none |
| Ransomware victims | ransomware.live | 15m | none |
| BTC + ETH live ticks | Coinbase Advanced Trade WS | persistent | none |
| Earthquakes (M2.5+) | USGS GeoJSON | 1m | none |
| Space weather (solar wind, Bz, X-rays / Kp) | NOAA SWPC | 1m / 3h | none |
| World events | Wikipedia ITN + GDELT v2 | 5m / 15m | none |
| ISS position | wheretheiss.at | 10s | none |
| Country of a scan source | AbuseIPDB | on demand, kept for 6h | `ABUSEIPDB_API_KEY` (optional) |

Without the AbuseIPDB key, the scan sources are missing from the globe.

## Production (Cloudflare Tunnel)

```bash
cp .env.example.prod .env.prod
```

Fill in these values in `.env.prod`:

| Variable | Value |
|----------|-------|
| `PUBLIC_URL` | Address of the site, such as `https://monitor.example.com`. Telegram webhooks are registered under it |
| `POSTGRES_PASSWORD`, `REDIS_PASSWORD` | One `openssl rand -hex 24` each. They become part of a URL, so characters such as `/` and `#` do not work |
| `CLOUDFLARE_TUNNEL_TOKEN` | Token of a tunnel whose public hostname points at `http://nginx:80` |
| `NOTIFICATION_ENCRYPTION_KEY` | `openssl rand -base64 32`. Without it, alert channels and alerts are turned off |
| `CF_RADAR_TOKEN` | Cloudflare API token for the outage and hijack feeds (optional) |

Then build and start the stack, and create the admin account:

```bash
just redeploy
just create-admin you@example.com
```

Open the site at its `https://` address. In production the session cookie is marked `Secure`, so a browser does not keep anybody logged in over plain `http://`.

### Updating

`just redeploy` also updates a running deployment whose database is from PostgreSQL 18. The backend applies new database migrations when it starts, and nobody is logged out.

- Look at the version of the running database first: `docker exec situation-monitor-prod-postgres postgres --version`. PostgreSQL 18 does not start on the files of an older one, so `just redeploy` would take the site down. In that case, [move the database](#moving-from-postgresql-17) instead.
- Keep the value of `NOTIFICATION_ENCRYPTION_KEY`. With another key the backend cannot read the channels that are already stored.
- The migrations are tracked in the table `goose_db_version`. If your tables were created without goose, the backend stops with `relation "users" already exists`. Record the migrations that the database already has, for example the first five, and start the backend again:

  ```sql
  INSERT INTO goose_db_version (version_id, is_applied)
  SELECT v, true FROM generate_series(1, 5) v;
  ```

  `docker exec -it situation-monitor-prod-postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'` opens a prompt for this.

### Moving from PostgreSQL 17

Do this while the old version is still running. The site is offline until the last step. If a step reports an error, do not go on to the next one.

1. Stop the backend, so that nothing new is stored, and dump the database:

   ```bash
   docker stop situation-monitor-prod-backend
   docker exec situation-monitor-prod-postgres sh -c 'pg_dump -Fc --exclude-table-data=btc_eth_ticks -U "$POSTGRES_USER" "$POSTGRES_DB"' > ~/monitor.dump
   ```

   The table `btc_eth_ticks` can hold many gigabytes of old prices. The update deletes it, so its rows stay out of the dump.

2. Stop the stack and move the old files into a folder of their volume:

   ```bash
   just down
   docker run --rm -v situation-monitor-prod_pgdata:/pgdata postgres:18-alpine sh -c 'mkdir /pgdata/old && find /pgdata -mindepth 1 -maxdepth 1 ! -name old -exec mv {} /pgdata/old \;'
   ```

3. Start PostgreSQL 18 with an empty database, load the dump into it, and start everything else:

   ```bash
   just start --wait postgres
   docker exec -i situation-monitor-prod-postgres sh -c 'pg_restore -1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < ~/monitor.dump
   just redeploy
   ```

When the site works again, delete `~/monitor.dump` and the old files:

```bash
docker exec situation-monitor-prod-postgres rm -r /var/lib/postgresql/old
```

A development database is easier to replace. `just dev-clean` deletes it, and the next `just dev-up` creates an empty one.

## Tests

```bash
just test
cd frontend && pnpm install && pnpm test
```

The backend tests start PostgreSQL and Redis in containers, so Docker has to be running.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Threat intel feeds, BGP hijacks, EPSS, KEV, situational awareness theory |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | Single-binary collector pipeline, in-process event bus, WebSocket fan-out |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough across collectors, snapshot, ws, alerts |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas (additional feeds, custom alerts, deployment) |

## License

AGPL 3.0
