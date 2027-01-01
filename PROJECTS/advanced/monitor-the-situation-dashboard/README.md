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

- Aggregates 11 high-signal data feeds (DShield, IODA or Cloudflare Radar, NVD/EPSS, CISA KEV, ransomware.live, Coinbase WS, USGS, NOAA SWPC, Wikipedia ITN, GDELT, ISS) with per-source cadences from sub-second to daily
- WebSocket fan-out from a single Go binary — collectors run as errgroup goroutines, events flow through an in-process bus to all connected clients
- 3D globe with a point for every recent earthquake, for every country with an outage, a BGP hijacker, a ransomware victim or a mass-scan source, and for the current position of the ISS
- CVE panel with hourly publication counts for the last day, recent CVEs ranked by EPSS percentile, and a badge on those in the CISA KEV catalog
- Per-user alert rules delivered to Slack, Discord or Telegram, with AES-256 encryption of webhook secrets at rest, plus an on-page banner for every KEV addition and every M6.5+ earthquake
- BRIN-indexed Postgres time-series storage tuned for append-mostly event streams
- JWT auth (ES256) with single-use refresh tokens in an HttpOnly cookie and the public key at `/.well-known/jwks.json`, public read-only mode, and a list of the devices on which you are logged in, where you can end one session or all of them

## Quick Start

```bash
just dev-up
```

The first run creates `.env` from `.env.example`, and the backend creates its database schema when it starts. No API key is required. Only the panel for BGP hijacks stays empty without one, and it says which one it needs. See [optional keys](#optional-keys).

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

**Backend:** Go 1.26, chi v5, `coder/websocket`, sqlx on the pgx driver, goose migrations applied at startup, errgroup-driven collectors, Argon2id, JWT (ES256)

**Frontend:** React 19, TypeScript, Vite, TanStack Query v5, Zustand, react-globe.gl (three.js), D3, SCSS Modules

**Data:** PostgreSQL 18 (BRIN time-series indexes), Redis 7

**Infrastructure:** Docker Compose, nginx reverse proxy, Cloudflare Tunnel (prod), multi-stage builds, air for live reload

## Data Sources

| Panel | Source | Cadence | Auth |
|-------|--------|---------|------|
| Mass-scan firehose | DShield (SANS ISC) | 1h | none |
| Internet outages | [IODA](https://ioda.inetintel.cc.gatech.edu/) (Georgia Tech) | 10m | none |
| BGP hijacks | Cloudflare Radar | 5m | `CF_RADAR_TOKEN` |
| CVE velocity + EPSS | NVD CVE 2.0 + FIRST EPSS | 5m / 6h | none |
| CISA KEV (in-the-wild) | CISA KEV catalog | 1h | none |
| Ransomware victims | ransomware.live (RSS) | 30m | none |
| BTC + ETH live ticks | Coinbase Advanced Trade WS | persistent | none |
| Earthquakes (M2.5+) | USGS GeoJSON | 1m | none |
| Space weather (solar wind, Bz, X-rays / Kp) | NOAA SWPC | 1m / 3h | none |
| World events | Wikipedia ITN + files of the [GDELT Project](https://www.gdeltproject.org/) | 5m / 15m | none |
| ISS position | wheretheiss.at | 10s | none |

The outage panel lists a country when at least half of its networks have stopped answering the pings of IODA, and at the same time people have disappeared from Google or routes from the Internet. That happens about twice a week, so the panel can look the same for days. The numbers from Google are late, so an outage appears up to two hours after it began. [What counts as an outage](learn/01-CONCEPTS.md#internet-outages-what-counts-as-one) shows where the limits come from.

The globe marks a scan source in the country where its network is registered, which DShield knows. The machine itself can be somewhere else.

GDELT adds an entry to the ticker when far more articles than usual are about a theme such as `NATURAL_DISASTER`, and a far larger share of all articles. What is usual comes from the 24 hours before. The backend reads the files of that day a few at a time, so a new installation shows no such entry for the first two hours.

The line at the bottom of the page shows how long ago each feed last worked. Its square turns gray after two failed polls, or when a live feed such as Coinbase goes quiet. Old data that a provider only repeats counts as a failure too, except from Cloudflare Radar. [How old is too old](learn/01-CONCEPTS.md#the-eleven-feeds) depends on the feed. `BGP` stays gray while `CF_RADAR_TOKEN` is missing. A phone in landscape only has room for the polled feeds that fail, so the line is missing there while all of those work. The squares of the panels show how the prices and the ISS are doing.

### Optional Keys

Add them to `.env` and run `just dev-restart`. In production, add them to `.env.prod` and run `just redeploy`.

| Variable | What it adds |
|----------|--------------|
| `CF_RADAR_TOKEN` | BGP hijacks, in the panel, on the globe and for the default alert rule. The outages then come from Cloudflare Radar too, with their cause. Any Cloudflare account can create the token: a [custom token](https://developers.cloudflare.com/radar/get-started/first-request/) with the permission `Account > Radar > Read` |
| `NVD_API_KEY` | 50 instead of 5 requests in 30 seconds, so the CVE feed catches up faster after a long break |
| `GREYNOISE_API_KEY` | The tag of a scan source, such as `MALICIOUS` or the name of a known scanner. A free account needs a business e-mail address, because GreyNoise gives no key to accounts with an address from Gmail, Hotmail, ProtonMail or iCloud. It has 50 lookups a week, which searches on the GreyNoise website use up as well |
| `ABUSEIPDB_API_KEY` | The country where AbuseIPDB locates a scan source instead of the one where its network is registered, and the provider of a hijacked prefix. 1,000 lookups a day are free |

What GreyNoise and AbuseIPDB say about an address is kept for a week.

### Showing It to Others

If others can open your dashboard, the terms of these sources matter:

- **Coinbase:** the dashboard has its prices without any setup, but the [market data terms](https://www.coinbase.com/legal/market_data) only allow you to look at them yourself. Ask Coinbase for its consent, or set `COINBASE_ENABLED=false`. The page then leaves out both price panels.
- **IODA:** Georgia Tech reserves all rights to the data and has not published terms for its use. Ask the project at ioda-info@cc.gatech.edu whether you may show the outages, or set `CF_RADAR_TOKEN`. The outages then come from Cloudflare Radar.
- **ransomware.live:** the [terms](https://www.ransomware.live/t&c) exclude commercial use, and the source has to be named with a link, which the panel and the alerts do. They also forbid serving the data to others like an API or a feed. But anybody can open the three addresses from which the page gets the victims: `/v1/intel/ransomware`, `/v1/snapshot` and `/v1/ws`. And everybody who registers can have each new victim sent to Slack, Discord or Telegram. None of this contains more than the panel shows, and the list ends after 100 victims. Still, [ask the project](https://ransomware.live/contact) whether it may stay that way.
- **GreyNoise and AbuseIPDB:** their terms do not allow you to show the answers to others without permission. Leave out both keys.
- **Cloudflare Radar:** the license is [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/), which excludes commercial use.
- **DShield:** the license is [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). DShield also [allows](https://isc.sans.edu/api/) you to protect the network of your own company with the data, but not to resell it.

The question mark at the top of the page opens a dialog that names the licenses.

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
| `COINBASE_ENABLED` | `false`, unless Coinbase allows you to [show its prices to others](#showing-it-to-others) |
| `CF_RADAR_TOKEN` | Cloudflare API token for BGP hijacks and outages ([optional](#optional-keys)). Without it the outages come from IODA, so [ask Georgia Tech first](#showing-it-to-others) |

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
