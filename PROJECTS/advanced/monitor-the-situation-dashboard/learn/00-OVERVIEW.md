<!--
©AngelaMos | 2026
00-OVERVIEW.md
-->

# Monitor the Situation Dashboard

## What This Is

A real-time situational awareness dashboard that fuses eleven live intelligence feeds (mass-scan firehose, BGP hijacks, internet outages, fresh CVEs with EPSS scoring, CISA KEV diff, ransomware victim leak posts, M2.5+ earthquakes, NOAA space weather, ISS position, Wikipedia ITN, GDELT spikes, plus BTC/ETH ticks) into a single SOC view. A single Go binary runs every collector as an `errgroup` goroutine, feeds events through an in-process bus, and fans them out to browsers over WebSocket.

The phrase "monitoring the situation" became a Twitter/X meme in mid-2025. This is the build that actually monitors the situation.

## Why This Matters

Most "dashboards" you see are static Grafana charts pointed at one Prometheus job. Real situational awareness, the kind a SOC actually uses, requires fusing wildly different feeds at wildly different cadences and presenting them coherently to a human under stress. That is hard.

Three real incidents show what the feeds of this dashboard are good for:

- **BGP hijack of 1.1.1.1, June 27, 2024.** Eletronet (AS267613) announced 1.1.1.1/32, the address of Cloudflare's public DNS resolver, while another network leaked the route to 1.1.1.0/24. The resolver became unreachable from more than 300 networks in 70 countries ([Cloudflare's report](https://blog.cloudflare.com/cloudflare-1111-incident-on-june-27-2024/)). Whoever used it there saw websites fail for no visible reason. A hijack feed names the prefix and the network that announced it.
- **Log4Shell, December 2021 (CVE-2021-44228).** CISA added it to KEV on December 10, within a day of the public disclosure. Its first EPSS score, on December 11, was 0.16, which was already higher than that of 97% of all scored CVEs. By December 17 it had climbed to 0.92. Ranking by EPSS percentile and watching KEV for additions is how you spot "this one matters" in a flood of CVEs.
- **Power cut in Spain and Portugal, April 28, 2025.** At 10:34 UTC the traffic from Portugal fell by half and the traffic from Spain by about 60% ([Cloudflare's analysis](https://blog.cloudflare.com/how-power-outage-in-portugal-spain-impacted-internet/)). An operator with an outage panel sees that whole countries are affected, and stops looking for the fault in their own network.

The point of this project is to teach how live data infrastructure for security operations actually gets built: the collector pattern, the bus pattern, WebSocket fan-out, and how to keep all of that observable and correct at three orders of magnitude of cadence variation (sub-second to daily).

## What You'll Learn

**Security and operations theory**

- **Threat intel feed economics**: which feeds limit how often you may ask (NVD, GreyNoise, AbuseIPDB, ransomware.live), which need a free key (Cloudflare Radar), which are open to everybody (DShield, IODA, USGS, CISA), which exclude commercial use (Cloudflare Radar, ransomware.live), which do not let you show their data to others (Coinbase, GreyNoise, AbuseIPDB), and which reserve all rights without saying what you may do (IODA). The [README](../README.md#showing-it-to-others) says what that means for a public site. What latency budget each one has.
- **Signal and noise**: what separates an internet outage in a whole country from a measurement that failed, worked out with twelve weeks of real data.
- **EPSS vs CVSS**: why "Critical CVSS 9.8" is not the same as "this will be exploited tomorrow" and why EPSS percentile is the correct prioritization signal for an operator's first 30 minutes of attention.
- **CISA KEV**: what Known Exploited Vulnerabilities actually means, why a KEV diff alert is the loudest single signal a practitioner can subscribe to, and how it correlates (or doesn't) with EPSS.
- **BGP hijacks vs route leaks**: how MOAS (multiple origin AS) detection works, why confidence scoring exists, and what an ASN really represents on the global routing table.
- **Position and orbit are different data**: the ISS on the globe is a position that the backend polls every 10 seconds. A TLE from CelesTrak describes the orbit, and SGP4 computes past and future positions from it. The backend stores the TLE, and one of the challenges is to predict the next pass with it.

**Distributed systems patterns**

- **In-process event bus** as a pragmatic alternative to Kafka or NATS when your scale is "one box, eleven producers, one fan-out". The single-binary architecture is a feature, not a constraint.
- **Backpressure and lossy fan-out**: when to drop events, when to block the producer, and why slow WebSocket subscribers must never block collector goroutines.
- **Snapshot-then-stream protocol**: how a connecting browser gets the current world state via REST and then transitions cleanly to WebSocket without missing or double-counting events.
- **BRIN indexes for append-mostly time-series in Postgres**, and why you reach for them before partitioning.
- **Single-binary `errgroup` orchestration**: how to start eleven heterogeneous workers, propagate cancellation, and clean up on `SIGTERM` without writing a process supervisor.

**Auth and crypto**

- **JWT with ES256**: why asymmetric signing lets other services check a token without being able to create one, and how the public key is published as a `JWKS`. And why the token that lives for 15 minutes and the one that lives for a week are stored in different places.
- **AES-256-GCM at rest** for webhook secrets so a database leak does not become a Discord/Slack/Telegram pwn of every alerted user.
- **Argon2id** for password hashing instead of bcrypt, with the parameter tuning rationale.

**Frontend telemetry**

- A 3D globe (`react-globe.gl`) whose points are computed from the same stores as the panels: one per earthquake, one per affected country, and one for the ISS.
- TanStack Query v5 + Zustand for the snapshot/stream split: REST for cold start, WebSocket pushes into the same store, components subscribe to selectors.

## Prerequisites

**You should be comfortable with:**

- **Go** — goroutines, channels, contexts, `errgroup`, the `context.Context` cancellation model. If you have never written `select { case <-ctx.Done(): ... }` you will be lost.
- **PostgreSQL basics** — `CREATE INDEX`, `EXPLAIN`, JSONB columns. Not advanced query planning, just enough to read a migration.
- **HTTP and WebSocket fundamentals** — how a WS upgrade handshake works, what ping/pong frames are for, what backpressure means.
- **TypeScript and React** — hooks, state management. You do not need three.js or D3 expertise. `react-globe.gl` draws the globe, and D3 only scales the sparkline of the CVE panel.

**Nice to have but not required:**

- BGP and ASN intuition (CIDR, prefix length, "what is AS15169"). Read the [Cloudflare Radar BGP docs](https://developers.cloudflare.com/radar/) if you want a primer.
- SGP4 and TLEs, if you want to predict ISS passes. `propagator.go` in the `iss` package wraps `joshuaferrara/go-satellite`, so you do not have to implement SGP4 yourself.
- CEL (Common Expression Language) for the alert rule predicates. The Google `cel-go` README is the right starting point.

**Tools:**

- Go 1.26+
- Node 20+ and `pnpm`
- Docker and Docker Compose
- `just` ([install](https://github.com/casey/just)) — every recipe is in the `Justfile`
- `openssl`, which the first `just dev-up` needs to create a key
- Optional: a Cloudflare API token (`CF_RADAR_TOKEN`) for the BGP hijacks. The [README](../README.md#optional-keys) lists what this key and three others add.

## Quick Start

```bash
cd PROJECTS/advanced/monitor-the-situation-dashboard

# Bring up postgres, redis, backend, frontend in dev mode.
# The first run creates .env from .env.example, with a random key for the
# webhook URLs and bot tokens in the database
just dev-up
```

The backend creates the database schema when it starts (`RunMigrations` in `internal/core/migrations.go`), and no API key is needed to boot. To add keys later, edit `.env` and run `just dev-restart`.

Visit `http://localhost:8432`. You should see the globe initialize, then panels populate one by one as their first poll cycle returns. The dot on the globe reads `LIVE` within five seconds.

If the dot reads `NO SIGNAL`, the WebSocket is down. Check `just dev-logs backend`. If the line `notifications disabled: NOTIFICATION_ENCRYPTION_KEY not set` is there, your `.env` has no key. That turns off alert channels and alerts, not the dashboard, and the settings page says so. `openssl rand -base64 32` creates a key.

## Expected Output

Within about a minute of `just dev-up`:

- **Globe panel** rotating, with markers for the ISS, the earthquakes, ransomware victims and scan sources of the last day, and the outages of the last week that have not ended. With `CF_RADAR_TOKEN` also for the BGP hijacks of the last day.
- **CVE velocity panel** with what NVD published and changed in the last 24 hours, and from then on every five minutes. It lists the CVEs with the highest EPSS percentile, with a `KEV` badge on those in the CISA catalog, and counts the CVEs published in the last 1, 6 and 24 hours.
- **KEV panel** showing the newest catalog entries. The first poll stores the whole catalog without announcing it. Entries added later raise a banner on the page and an alert.
- **DShield panel** showing the most scanned ports of the day before, and the addresses that have scanned the most targets in the last 30 days and are still at it. The first poll runs at startup, the next ones every hour.
- **BTC/ETH panels** ticking live (Coinbase is the fastest feed, with several prices a second). The `1H` change stays a dash until the backend has collected an hour of prices.
- **Outage panel** with the newest outages, and the share of the country's networks that were down at the worst moment. The first poll takes about half a minute, because it asks IODA for the signals of every country that had a drop in the last four weeks, one request a second. After that the panel changes about twice a week.
- **BGP panel** with the text that it needs a Cloudflare API token. With `CF_RADAR_TOKEN` it lists the newest hijacks.
- **Ticker** at the bottom with the newest headline and ransomware victim, followed by whatever arrives. Theme spikes from GDELT cannot appear before the backend knows how many articles are usual. It reads the files of the day before, eight with each poll, which takes more than two hours.

## Where To Go Next

This file is the orientation. The actual learning material is split across:

| File | Focus | Read time |
|---|---|---|
| [01-CONCEPTS.md](01-CONCEPTS.md) | Threat intel theory: EPSS, KEV, BGP hijacks, mass-scan firehoses, situational awareness as a discipline | 20 min |
| [02-ARCHITECTURE.md](02-ARCHITECTURE.md) | Single-binary collector pipeline, event bus, snapshot store, WebSocket fan-out, BRIN time-series storage | 30 min |
| [03-IMPLEMENTATION.md](03-IMPLEMENTATION.md) | Code walkthrough across collectors, bus, ws, alerts engine, snapshot REST, frontend store wiring | 45 min |
| [04-CHALLENGES.md](04-CHALLENGES.md) | Extension ideas, extra feeds to wire in, alert engine improvements, deployment hardening | 15 min |

Read in order if this is your first encounter with the project. Skip to `03-IMPLEMENTATION` if you have already deployed similar systems and want to compare patterns.
