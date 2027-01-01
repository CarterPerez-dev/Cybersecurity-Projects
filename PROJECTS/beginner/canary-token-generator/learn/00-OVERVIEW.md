<!-- © AngelaMos | 2026 | 00-OVERVIEW.md -->

# Canary Token Generator

## What This Is

A self-hosted honeytoken service. You mint a token through the web UI, drop the resulting artifact somewhere an attacker is likely to find it, and then sit back. The moment the artifact is opened, fetched, or used, the server records the event with IP, GeoIP, user agent, and (for some token types) a browser fingerprint — then fires a Telegram message or webhook to alert you.

It is the open-source spiritual cousin of Thinkst Canary and the Canarytokens.org service. Seven token types ship in the box: a web bug, a slow-redirect link that captures a fingerprint before forwarding the victim onward, booby-trapped PDF and DOCX files, fake `.env` and kubeconfig credentials, and a real MySQL listener that completes the v10 handshake so an attacker's `mysql` CLI shows a plausible "Access denied" error while we log the login.

The backend is Go on chi, with PostgreSQL for tokens and events, Redis for dedup and rate limiting, the free databases of DB-IP for IP geolocation, and an async worker pool for outbound notifications. The frontend is React 19 with TanStack Query.

## Why This Matters

Breaches go unnoticed for a long time: the median in Mandiant's cases of 2023 was 10 days, the average in IBM's study of 2024 was 194 days. The reason is straightforward: defenders watch the obvious signal sources — failed logins, IDS alerts, EDR telemetry — and skilled attackers know to stay out of those. By the time anyone notices, the attacker has been moving laterally for a long time.

Deception flips the asymmetry. A canary token has a false-positive rate close to zero by construction. No legitimate user will ever connect to a database whose connection string only exists in a planted `.env` file. No real employee will open a PDF named `network-diagram-DO-NOT-SHARE.pdf` that nobody told them about. So when one of those events fires, you don't argue with it — you start the incident response clock and you already know the attacker is past your first-line controls.

This is not theoretical. In April 2025, an attacker used a vulnerable GitHub Actions workflow to steal secrets from Grafana Labs. One of them was an AWS key planted as a canary token. When the attacker tested it, the security team got an alert, and by [Grafana's own account](https://grafana.com/blog/canary-tokens-learn-all-about-the-unsung-heroes-of-security-at-grafana-labs/) the intrusion was contained within minutes. MITRE has published the Engage framework — a deliberate counterpart to ATT&CK that catalogues deception techniques and how defenders deploy them in real environments.

If you work on a blue team, this project shows you exactly how the primitives work: how a PDF can be patched byte-exact without breaking it, why the MySQL wire protocol is forgiving enough to fake, how dedup gates prevent a noisy attacker from drowning your alert channel, and how to enrich events with GeoIP and fingerprint data so the triage call goes faster.

## What You'll Learn

**Security Concepts:** Deception-based defense. Honeytoken mechanics across multiple file formats. The MITRE Engage framework and how it complements ATT&CK. Browser fingerprinting (the same technique advertisers use, but pointed at adversaries). Operational security for the canary infrastructure itself — why constant-time bearer comparison matters, why a token ID that does not exist gets the same answer as a real one for most types (enumeration resistance), and why dedup runs against the token and the source network rather than the network alone. Detection patterns from real breach reports.

**Technical Skills:** Idiomatic Go service design — domain layout (`token/`, `event/`, `notify/`), generator interface with seven implementations, repository pattern over pgx/sqlx, slog for structured logging, koanf for layered config, goose for migrations, chi for routing. Async worker pools with bounded queues. Redis as a coordination primitive (dedup in one atomic Lua script, token-bucket rate limiting via `go-redis/redis_rate`). MySQL wire-protocol implementation from the spec. PDF byte-exact patching that preserves cross-reference offsets. DOCX manipulation as a ZIP archive. React 19 with TanStack Query, Zod, and a TypeScript-strict build. Docker Compose multi-service orchestration with health checks, drain delays, and a Cloudflare Tunnel overlay for zero-port-exposure deployments.

**Tools:** chi (router), pgx + sqlx (Postgres), goose (migrations), koanf (config), slog (logging), validator/v10 (request validation), pdfcpu (PDF parsing for the build-template command), geoip2-golang with the DB-IP Lite databases (IP geolocation), Cloudflare Turnstile (bot mitigation on token creation), Cloudflare Tunnel (publication), miniredis + testcontainers (tests), OpenTelemetry + Jaeger (tracing), TanStack Query + Zod + Vite (frontend), Biome + Stylelint (frontend linting), Air (Go hot reload in dev).

## Prerequisites

### Required

- Docker and Docker Compose
- Go 1.26+ and Node.js 22.18+, if you want to run the tests and linters on your own machine. The two stacks bring their own
- A passing familiarity with HTTP, TCP, and the request/response lifecycle

### Required Tools

- **just** as a command runner. Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`. On Windows, run it from Git Bash or WSL
- **pnpm** for the frontend's packages. Install: `npm install -g pnpm@10.29.1`, the version that `frontend/package.json` pins
- **Docker Compose** (bundled with Docker Desktop or installed as a plugin)

### Optional But Useful

- A Telegram bot token + chat ID, or a webhook receiver (e.g. https://webhook.site), so you can see alerts arrive on a real channel
- A Cloudflare Turnstile site key + secret if you want to test the bot-mitigation flow on `POST /api/tokens`
- A Cloudflare Tunnel token if you want to expose your local instance to the public internet through `just tunnel-up`

## Quick Start

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/beginner/canary-token-generator
just init        # creates .env (production) and .env.development, generates the passwords, operator tokens and signing secrets
just dev-up      # nginx → Vite + Air-reloaded Go → Postgres → Redis → Jaeger
```

`just init` prints the URL to open, which is `http://localhost:58495`. If something else on your machine already uses that port, see [Common Issues](#common-issues).

Visit that URL. You'll land on the token creation form. Pick `Web Bug` from the token types, type "test token" in the memo, choose webhook as the alert channel, paste a https://webhook.site URL, then submit. The page renders the trigger URL and a manage URL.

Open the manage URL in a second tab. Open the trigger URL in a third tab — you should see a small photo of a cat, the JPEG that every web bug serves. Refresh the manage tab, or wait: it refreshes itself every 30 seconds. The event log now has one entry with a private IP address (your request came in through Docker's network), your user-agent, no location (private addresses have none), and the status `sent`. It says `pending` until the webhook has answered.

To see a location, send a hit that claims to come from somewhere else. The backend believes such a claim only if a proxy it trusts makes it, and its own container counts as one:

```bash
docker exec canary-token-generator-canary-dev \
    curl -s -o /dev/null -H 'X-Forwarded-For: 1.1.1.1' http://localhost:8080/c/your-token-id
```

Replace `your-token-id` with the last part of the trigger URL. The new event names a city, a region, a country and the network `AS13335 · Cloudflare, Inc.`, and the bottom of the page credits DB-IP, whose free databases know all that. From outside the trick doesn't work, because nginx overwrites the header with the address it sees.

Check webhook.site. You should see a POST with the token ID, timestamp, source IP, user agent, and an HMAC-SHA256 signature in the `X-Canary-Signature` header. The key for that signature is `WEBHOOK_HMAC_SECRET`, which `just init` wrote to `.env.development`; [03 - Implementation](03-IMPLEMENTATION.md#webhook-sender-backendinternalnotifywebhooksendergo) shows how a receiver checks it. The alert also carries a link to the token. Open it: it is the manage page without the delete button, so it does no harm if somebody else reads your alerts.

Try the other token types. The page shows the `.env` and kubeconfig artifacts as text, with a download button. The PDF and DOCX arrive as base64-encoded content the UI converts to file downloads. The `slowredirect` token asks you for a destination URL; trigger it in another tab and you land there almost at once. The blank page in between has run a fingerprinting script. Open the manage tab afterward — under `more details` the event now has what the script found out about your browser.

## Project Structure

```
canary-token-generator/
├── backend/
│   ├── cmd/canary/main.go            Wiring: config → DB → Redis → GeoIP → notify worker pool → router → MySQL listener → retention and GeoIP update loops
│   ├── cmd/buildpdftemplate/         One-shot tool: bakes the PDF placeholder into template.pdf
│   ├── cmd/builddocxtemplate/        One-shot tool: bakes the DOCX placeholder into the footer and its image link
│   ├── cmd/healthcheck/              Tiny Docker HEALTHCHECK binary (no curl needed in the image)
│   └── internal/
│       ├── token/
│       │   ├── entity.go             Token, its types (webbug, pdf, ...) and its alert channels
│       │   ├── repository.go         pgx/sqlx-backed CRUD
│       │   ├── service.go            Validate → generate → persist → return artifact
│       │   ├── handler.go            POST /api/tokens, GET/DELETE /api/m/{manageId}, /c/{id} and /k/{id} triggers, POST /c/{id}/fingerprint
│       │   ├── types.go              What GET /api/tokens/types lists: names, descriptions, enabled or not
│       │   ├── dto.go                Create/Manage request/response shapes + validation tags
│       │   ├── contract.go           Generator interface, Artifact, TriggerResponse, and NotifyInfo (what a sender gets)
│       │   ├── recorder.go           Hands hits over to the event service, which knows no tokens
│       │   ├── pixel.go              The 1x1 GIF as a complete response, also sent for unknown IDs
│       │   └── generators/
│       │       ├── generator.go      Short names for the types in contract.go
│       │       ├── registry/         Map of Type → Generator, and why a type is disabled
│       │       ├── webbug/           Embedded JPEG
│       │       ├── pixel/            The bytes of the 1x1 GIF
│       │       ├── pdf/              Byte-exact placeholder substitution against embedded template.pdf
│       │       ├── docx/             ZIP rewrite of word/footer2.xml and its relationships
│       │       ├── envfile/          Recipe shuffler + canary line injection
│       │       │   └── recipes/      aws.go, db.go, github.go, stripe.go — produce realistic fake secrets
│       │       ├── kubeconfig/       text/template render + wildcard /k/ handler
│       │       ├── mysql/            protocol.go (handshake/auth/err), server.go (TCP), handler.go, generator.go
│       │       └── slowredirect/     HTML page that collects the fingerprint and redirects
│       ├── event/                    Event entity, service, repository, contract
│       ├── notify/                   Async worker pool (per-token queue + dispatcher), retry rules, status writer
│       │   ├── webhook/              HMAC-signed POST with exponential backoff
│       │   └── telegram/             Bot sendMessage client
│       ├── middleware/               anymethod, tracing, request_id, logging, recovery, headers, deadline, realip, fingerprint, ratelimit, turnstile, operator_bearer
│       ├── clientip/                 Address parsing and the network key used by rate limits, dedup and the spool
│       ├── geoip/                    City and ASN lookups, and the monthly download of the two databases
│       ├── turnstile/                Cloudflare siteverify
│       ├── admin/                    Stats, listing, disable and enable
│       ├── core/                     DB pool, the spool that keeps hits while Postgres is away, Redis client, migrations, telemetry
│       ├── health/                   Liveness and readiness
│       └── server/                   chi router shell with drain delay + graceful shutdown
├── frontend/public/fonts/            The three fonts of the page and their licenses
├── frontend/src/
│   ├── api/                          Axios client, hooks, types (Zod schemas)
│   ├── pages/landing/                Token creation form, type-aware metadata, Turnstile widget, artifact reveal
│   └── pages/manage/                 Token detail + event feed (cursor paginated, GeoIP, dedup silence count)
├── infra/
│   ├── nginx/                        prod.nginx, dev.nginx (Vite HMR proxy)
│   └── docker/                       Dockerfiles for prod binary, Air dev, Vite dev
├── compose.yml                       Production stack
├── compose.override.yml              nginx host port, added by Compose except in the tunnel stack
├── dev.compose.yml                   Dev stack with Jaeger
├── cloudflared.compose.yml           Tunnel overlay
├── justfile                          Recipes grouped by frontend / backend / lint / compose / tunnel / dev / util
└── learn/                            You are here
```

## How It Works (Brief)

```
                       ┌──────────────────────────────┐
                       │  Operator (browser)          │
                       │  React 19 + TanStack Query   │
                       └──────────────┬───────────────┘
                                      │
                              POST /api/tokens
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────┐
│  nginx → chi router (Go)                                        │
│  Middleware chain:                                              │
│    tracing → request_id → logger → recovery → SecurityHeaders → │
│    deadline → CORS → per-network rate limits → Turnstile →      │
│    handler                                                      │
└──────────────────────────────┬──────────────────────────────────┘
                               │
                  token.Service.Create()
                               │
              ┌────────────────┼─────────────────┐
              ▼                ▼                 ▼
       generator.Generate   repo.Insert     return Artifact
       (webbug | pdf |     (Postgres)       (URL | file | text |
        docx | envfile |                     connection string)
        kubeconfig |
        slowredirect |
        mysql)

                          --- attacker opens artifact ---

         ┌──────────────────────────────────────────────┐
         │  Any request to /c/{tokenID}  (TCP for mysql)│
         └──────────────────────┬───────────────────────┘
                                │
                  token.Handler.HandleTrigger
                                │
                  generator.Trigger(token, request)
                                │
                  event.Service.Record(notifyInfo, evt)
                                │
                                ▼
                         geo.Lookup(IP)
                         (DB-IP Lite)
                                │
                                ▼
                         token disabled?  ──yes──►  muted
                                │ no
                                ▼
                         Redis SET NX     ──set already──►  deduped
                         dedup:trigger:{id}:{network}
                                │ first hit: pending
                                ▼
                         repo.Insert(evt with that status)
                         (Postgres)
                                │ pending only
                                ▼
                         notify.Notify
                                │
                                ▼
                         worker pool (8) → telegram | webhook
                                │
                                ▼
                         UpdateNotifyStatus(sent | failed)
                                │ failed
                                ▼
                         dedup key expires in 30 s, so the next hit alerts again
```

The flow is deliberately small. The trigger handler does almost no work synchronously — it records the event and hands off to the notification worker pool. That asymmetry matters: a curious attacker auto-fetching the URL from a thousand processes won't slow the response and won't crash the alert path either, because the worker queue is bounded and drops with a `failed` status instead of blocking ingestion.

## Next Steps

- [01 - Concepts](01-CONCEPTS.md): The honeytoken idea, Thinkst Canary's commercial product, the MITRE Engage framework, real breaches that a honeytoken could have shown earlier
- [02 - Architecture](02-ARCHITECTURE.md): Schema, request lifecycle, the dedup gate, the notification pipeline, enumeration resistance, why MySQL gets its own listener
- [03 - Implementation](03-IMPLEMENTATION.md): Walkthroughs of the generators (PDF byte-exact substitution, DOCX ZIP rewrite, MySQL v10 handshake), the trigger handler, the event service, and the worker pool
- [04 - Challenges](04-CHALLENGES.md): New token types (DNS, AWS credentials), a Slack alert channel, TLS fingerprinting, evasion-resistance hardening

## Common Issues

**`just dev-up` says "port is already allocated":** Another program on your machine uses one of the stack's ports. All of them are in `.env.development`: change the one that Docker names and start again. Trigger URLs follow `NGINX_HOST_PORT`. `just ports` picks new random ports for nginx in both stacks and for Vite.

**The Vite dev server logs `optimizing dependencies` forever:** First-run Vite cold start. Wait. Subsequent starts are fast.

**Manage page shows empty GeoIP fields for an IP that's clearly not localhost:** The hit came in before the databases did, or they could not be downloaded. The canary logs (`just logs canary`, `just dev-logs canary` for the dev stack) say which. `geoip database opened` names a file that is there and the month it is from. There are two, one for country, region and city and one for the ASN and its owner, and either works without the other. `geoip download failed` comes with the reason and with the time until the next attempt. Usually the container can't reach `download.db-ip.com`, and the backend tries again every hour. It waits for a day if the download failed after the file had begun to arrive, for example because the connection broke off (`unexpected EOF`), the file is damaged or the disk is full. When you restart it, it tries again right away. `geoip directory unusable` means that the backend can't read the volume at `/data`. A hit that is already stored keeps its empty fields.

**Notification never arrives but `notify_status` says `sent`:** `sent` means that Telegram or your webhook receiver took the alert and answered with a 2xx status, so look on that side: is it the right chat, is it muted, does the receiver drop messages after it has said yes? The canary logs (`just logs canary`, `just dev-logs canary` for the dev stack) won't help here. They only have a line for an alert that failed, `notify: send failed`, with the reason.

**Notification stuck at `pending`:** A receiver that hangs does not cause this: after 30 seconds the alert is marked `failed`. An event that stays `pending` is waiting for a worker behind other alerts, or the backend stopped before it could deliver it, or the result could not be stored. In the last case the canary logs say `notify: status writeback failed`, `lost, nothing but this line is left of it` if Postgres was away until the backend stopped, or `notify: too much was dropped` if more alerts were lost at once than could be noted.

**Nothing can connect to the MySQL decoy:** It is off until you set `MYSQL_FAKE_ENABLED=true`, and until then the API refuses to mint `mysql` tokens. Once it is on, `just up` publishes it on `127.0.0.1:33606`, for this machine only. To let other machines in, set `MYSQL_BIND_ADDR=0.0.0.0` and `MYSQL_PUBLIC_HOST` to the name they use for this host, restart, and mint a new token. If the port is taken, change `MYSQL_HOST_PORT`; new connection strings follow it. Set `MYSQL_PUBLIC_PORT` only when a port forwarder in front of the host uses a different port. The dev stack uses `127.0.0.1:43306`.
