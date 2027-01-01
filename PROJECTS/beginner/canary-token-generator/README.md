```yaml
 ██████╗ █████╗ ███╗   ██╗ █████╗ ██████╗ ██╗   ██╗
██╔════╝██╔══██╗████╗  ██║██╔══██╗██╔══██╗╚██╗ ██╔╝
██║     ███████║██╔██╗ ██║███████║██████╔╝ ╚████╔╝
██║     ██╔══██║██║╚██╗██║██╔══██║██╔══██╗  ╚██╔╝
╚██████╗██║  ██║██║ ╚████║██║  ██║██║  ██║   ██║
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2332-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/canary-token-generator)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-4169E1?style=flat&logo=postgresql&logoColor=white)](https://www.postgresql.org)
[![Redis](https://img.shields.io/badge/Redis-8-DC382D?style=flat&logo=redis&logoColor=white)](https://redis.io)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker)](https://www.docker.com)
[![MITRE Engage](https://img.shields.io/badge/MITRE-Engage-red?style=flat)](https://engage.mitre.org/)

[![Live Demo](https://img.shields.io/badge/Live-iglowinthedark.com-green?style=flat&logo=googlechrome)](https://iglowinthedark.com/)

> Self-hosted honeytoken generator. Mints seven kinds of tripwire artifacts — web bugs, booby-trapped PDF/DOCX files, fake `.env` and kubeconfig credentials, and a real MySQL wire-protocol decoy — then alerts you on Telegram or a webhook the moment an attacker touches one.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Seven token types, each disguised as something an attacker would actually try to use: `webbug`, `slowredirect`, `pdf`, `docx`, `envfile`, `kubeconfig`, and a real `mysql` listener that speaks the MySQL v10 handshake
- Per-token Telegram or webhook alerts the instant a token fires (HMAC-signed for webhooks, see [Production](#production))
- Async notification worker pool with a 30-second limit per alert, a fair share of the workers for every token, and dedup gating (15-minute Redis silence window per token and source network, so a curious attacker reloading the page doesn't spam you). If an alert cannot be delivered, the window closes after 30 seconds, so the next hit from that network tries again
- Hits outlive an outage of the database: the alert goes out, and the event is stored, once and with the time it happened, as soon as Postgres is back
- GeoIP enrichment (country, region, city, ASN, ASN org) attached to every event, without an account or a key: the backend downloads the free databases of [DB-IP](https://db-ip.com) itself and renews them every month
- Browser fingerprint capture for `slowredirect` tokens: a blank page collects the screen size, time zone, languages, CPU cores, plugins and WebGL renderer with JavaScript, and redirects as soon as they are sent
- Manage URL (UUID-gated) to follow a token without operator credentials. It can also delete the token and its events, so keep it private. The logs and traces leave it out: nginx and the backend name `/api/m` or the route, never the ID, and the Cloudflare Tunnel names no path at all. Every alert carries a second link that opens the same page read-only, and that one is safe to share
- Operator-only admin API (constant-time bearer comparison) for global stats, token listing, and muting a token while its events keep being recorded
- Cloudflare Turnstile on token creation, dual-window rate limiting (per-minute + per-hour) keyed by client network: the IPv4 address or the IPv6 /64
- Optional Cloudflare Tunnel overlay — expose the service publicly without opening a port or maintaining a TLS cert
- Structured logs with slog, `/healthz` liveness, graceful shutdown with load-balancer drain delay, and OpenTelemetry traces of every request except health checks. The dev stack sends them to Jaeger; in production they are off until you set `OTEL_ENABLED`

## Quick Start

```bash
just init       # creates .env and .env.development, generates the passwords, operator tokens and signing secrets
just dev-up     # launches nginx + Vite HMR + Go (Air hot-reload) + Postgres + Redis + Jaeger
```

Open the URL printed by `just init` (`http://localhost:58495` unless you change the port). Mint a token, watch the manage page, then trigger it from another tab and refresh.

Or try the live demo at [iglowinthedark.com](https://iglowinthedark.com/). Whoever runs a server can read everything it stores: the bot token or webhook URL you enter, in plain text, and every hit. Use credentials you can throw away there, and host your own for real use.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see every available recipe grouped by area.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Production

`just init` also writes `.env`, the production settings. Set `PUBLIC_BASE_URL` in it before you mint anything: it is the address written into every artifact.

```bash
just up         # nginx on http://127.0.0.1:22784, for this machine only
just tunnel-up  # or: behind Cloudflare Tunnel (set CLOUDFLARE_TUNNEL_TOKEN), with no nginx port on the host
```

These settings decide what can reach what. `.env.example` describes all of them.

| Setting | Default | Change it when |
|---------|---------|----------------|
| `NGINX_BIND_ADDR` | `127.0.0.1` | Other machines should reach nginx without the tunnel: `0.0.0.0` |
| `MYSQL_FAKE_ENABLED` | `false` | You want the `mysql` token type: `true` |
| `MYSQL_BIND_ADDR` and `MYSQL_PUBLIC_HOST` | `127.0.0.1` and `localhost` | An intruder on another machine should reach the MySQL decoy: `0.0.0.0` and the name that machine uses for this host |
| `WEBHOOK_ALLOW_PRIVATE_HOSTS` | `false` | Your webhook receiver is on a private address: `true` |

**Webhook signatures.** `just init` also generates `WEBHOOK_HMAC_SECRET`, and every webhook alert is signed with it. Copy the value to your receiver and check the `X-Canary-Signature` header there, or anyone who learns the receiver's URL can send you forged alerts. [learn/03](learn/03-IMPLEMENTATION.md#webhook-sender-backendinternalnotifywebhooksendergo) shows how.

**GeoIP.** There is nothing to set up. On its first start the backend downloads the [City](https://db-ip.com/db/download/ip-to-city-lite) and ASN Lite databases of DB-IP, about 65 MB, into a Docker volume. It does so in the background: hits are recorded from the first second on, only without a location until the files are there. A new file replaces the old one once a month, and if a download fails, the old one stays. To use MaxMind's GeoLite2 instead, set `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` in `.env` and run `just up` again. The locations go on coming from DB-IP until MaxMind has delivered both of its databases, and if it refuses the key, the log says so. The manage page credits the source of the locations it shows, which both licenses ask for.

## Token Types

| Type | Artifact | Trigger Mechanism | Where You'd Plant It |
|------|----------|-------------------|----------------------|
| `webbug` | URL to a visible 368x368 JPEG | Any HTTP request to the URL | HTML emails, internal wikis, "do-not-touch" docs |
| `slowredirect` | URL that redirects through a page of ours | Click-through; runs fingerprint JS before redirecting to a real destination | Phishing-bait links in honeyfile chat threads, fake admin panel URLs |
| `pdf` | Patched PDF | Acrobat opens, fires `/AA /O /URI` page-open action | `payroll-q3.pdf` on a shared drive, `vpn-creds.pdf` on a workstation |
| `docx` | Patched Word doc | LibreOffice loads the image linked in the footer on open. The footer also has an `INCLUDEPICTURE` field for Word, which is untested | `customer-list.docx`, `passwords.docx` in `Documents/` |
| `envfile` | Plain-text `.env` | Any HTTP request to the fake `INTERNAL_METRICS_ENDPOINT` baked into the file, or to a path below it | Repository roots, `~/.config/`, container `/app/` directories |
| `kubeconfig` | YAML kubeconfig | Attacker runs `kubectl --kubeconfig=stolen.yaml ...`; our server records the method, path and query of each request and answers `403 Forbidden` like a Kubernetes API | `~/.kube/config`, ops engineer laptops, CI runner home dirs |
| `mysql` | `mysql://...` connection string | Attacker connects with `mysql` CLI; our TCP listener replies with a real MySQL v10 handshake and an `Access denied` packet | `.env` files, `database.yml`, internal wiki snippets |

The `envfile` generator is the densest of the bunch. It takes the recipes you choose (`aws.go`, `db.go`, `github.go`, `stripe.go`), shuffles the resulting sections, and buries a single canary line (`INTERNAL_METRICS_ENDPOINT=https://your-host/c/{tokenID}`) among plausible production config. Only a request to that URL sets off the token. The AWS, Stripe, GitHub and database credentials are random strings that make the file believable. If somebody tries them, this server never hears of it.

## HTTP API

Token creation, manage view, and admin are mounted under `/api/`. Trigger routes live at the root so artifacts can carry short URLs.

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` | `/api/tokens` | Turnstile + rate limit | Mint a new token (`type`, `memo`, `alert_channel`, channel config, type-specific metadata). Refuses a webhook URL it could not deliver to, and a type that is disabled: `mysql` while the listener is off, `pdf` if `PUBLIC_BASE_URL` has more than 61 characters |
| `GET` | `/api/tokens/types` | Public | List the token types: name, description, kind of artifact, and whether this server can mint them |
| `GET` | `/api/m/{manageId}` | Manage UUID, or the view UUID from an alert | Token details + paginated event feed + number of silenced sources |
| `DELETE` | `/api/m/{manageId}` | Manage UUID | Permanently delete the token and every event recorded for it. To silence a token and keep its events, use the admin `disable` route |
| `GET` | `/api/admin/stats` | Bearer | Tokens count, events count, breakdowns by type and alert channel |
| `GET` | `/api/admin/tokens` | Bearer | All tokens (offset paginated) |
| `POST` | `/api/admin/tokens/{id}/disable` | Bearer | Mute any token: hits are still recorded, alerts stop |
| `POST` | `/api/admin/tokens/{id}/enable` | Bearer | Turn its alerts back on |
| `GET` | `/healthz` | Public | Liveness: the backend is running (used by Docker healthchecks). It does not look at Postgres or Redis |
| `GET` | `/readyz` | Public | Readiness: pings Postgres and Redis, answers 503 if either fails and logs the reason. Point an uptime monitor here |
| `*` | `/c/{tokenID}[/*]` | Public | **Trigger route.** Records event, fires notification, returns artifact body (JPEG, GIF, HTML interstitial, etc.) |
| `POST` | `/c/{tokenID}/fingerprint` | Public | Receives the JSON fingerprint object from the `slowredirect` interstitial |
| `*` | `/k/{tokenID}[/*]` | Public | Kubeconfig trigger — matches `kubectl`'s wildcard API paths |

The MySQL listener does not run on HTTP and is off by default (see [Production](#production)). It's a separate TCP server bound to a configurable address; an attacker using the connection string from the artifact will speak the MySQL wire protocol with our `protocol.go` handshake builder before getting denied.

## Stack

**Backend:** Go 1.26, chi router, pgx + sqlx, goose migrations, koanf config, slog, validator/v10, OpenTelemetry, pdfcpu, geoip2-golang with the DB-IP Lite databases, miniredis (tests), testcontainers (integration)

**Frontend:** React 19, TypeScript, Vite, TanStack Query, Zod, Axios, Biome, Stylelint

**Storage:** PostgreSQL 18 (`tokens`, `events` tables; INET + JSONB columns), Redis 8 (dedup gate + rate-limit token buckets)

**Infra:** Docker Compose (dev: nginx + Vite HMR + Air + Postgres + Redis + Jaeger; prod: nginx + Go binary + Postgres + Redis), optional `cloudflared` overlay

## Project Layout

```
canary-token-generator/
├── backend/
│   ├── cmd/canary/                main.go — wiring, signal handling, MySQL listener spawn, retention and GeoIP update loops
│   └── internal/
│       ├── token/                 Service, repository, handler, generator interface
│       │   └── generators/
│       │       ├── webbug/        Embedded JPEG
│       │       ├── pixel/         1x1 GIF, the answer of pdf, docx and envfile tokens and of unknown IDs
│       │       ├── pdf/           Byte-exact PDF placeholder substitution (76-byte URL window)
│       │       ├── docx/          ZIP-aware rewrite of the footer and its image link
│       │       ├── envfile/       Recipe shuffler + canary line injection
│       │       │   └── recipes/   aws.go, db.go, github.go, stripe.go
│       │       ├── kubeconfig/    text/template renderer + wildcard /k/ handler
│       │       ├── mysql/         protocol.go (handshake + auth + err packets), server.go (TCP), handler.go
│       │       └── slowredirect/  HTML page that collects the fingerprint and redirects
│       ├── event/                 Event entity, service (geo enrich → dedup → insert → notify), repository
│       ├── notify/                Worker pool, per-token queue, retry rules, status writer
│       │   ├── webhook/           HMAC-signed POSTs with exponential backoff
│       │   └── telegram/          Bot API client
│       ├── middleware/            anymethod, tracing, request_id, logging, recovery, headers, deadline, realip, fingerprint, ratelimit, turnstile, operator_bearer
│       ├── clientip/              Address parsing and the network key used by rate limits, dedup and the spool
│       ├── geoip/                 City and ASN lookups, and the monthly download of the two databases
│       ├── turnstile/             Cloudflare Turnstile siteverify
│       ├── admin/                 Stats, listing, disable and enable
│       ├── core/                  DB pool, the spool that keeps hits while Postgres is away, Redis client, migrations, telemetry
│       ├── health/                /healthz and /readyz handlers, which answer 503 during a shutdown
│       └── server/                chi router shell with graceful shutdown + drain delay
├── frontend/
│   ├── public/fonts/              Departure Mono, Space Grotesk and Archivo Black with their licenses
│   └── src/
│       ├── pages/landing/         Token creation form (type-aware metadata, Turnstile widget, artifact reveal)
│       └── pages/manage/          Token detail + event table (cursor paginated, GeoIP cells and credit, dedup silence)
├── infra/
│   ├── nginx/                     prod.nginx, dev.nginx (Vite proxy)
│   └── docker/                    Dockerfiles for prod binary, Air hot-reload, Vite HMR
├── compose.yml                    Production stack
├── compose.override.yml           nginx host port, added by Compose except in the tunnel stack
├── dev.compose.yml                Dev stack with Jaeger
├── cloudflared.compose.yml        Tunnel overlay
├── justfile                       Recipes grouped by frontend / backend / lint / compose / tunnel / dev / util
└── learn/                         You are here
```

## Learn

This project includes step-by-step learning materials covering deception theory, token mechanics, system design, and a code walkthrough.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites, quick start, project structure |
| [01 - Concepts](learn/01-CONCEPTS.md) | Honeytokens, deception defense, Thinkst Canary, MITRE Engage, real breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design, request lifecycle, schema, dedup gate, notification pipeline |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough: generators, trigger handler, event service, MySQL protocol |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas — new token types, alert channels, evasion-resistance |

## License

AGPL 3.0

Two things that come with it have licenses of their own. The fonts in `frontend/public/fonts/` are under the SIL Open Font License 1.1, and the text is next to each font. The DB-IP Lite databases, which the backend downloads, are under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
