<!--
©AngelaMos | 2026
04-CHALLENGES.md
-->

# Challenges

You have a working dashboard. The interesting question is what to add to it. This file is a graded list of extensions, from "evening project" to "you should publish a blog post about it". Each entry includes a hint and a real-world reason it would matter.

## Easy

These take a few hours each. The goal is to build muscle memory for the collector + topic + frontend store wiring.

### Add an additional vendor advisory feed

Pick one of: Microsoft Security Response Center (MSRC), Cisco PSIRT, Red Hat Security Advisories, Project Zero. Each publishes RSS or JSON.

**Hint**: copy the `kev` collector layout. You need a `Fetcher` that does HTTP+parse, a `Repository` for upsert, a new topic constant, and a frontend store. The MSRC CVRF feed is a good first pick because it ships JSON, not custom XML.

**Why it matters**: NVD often comes after the vendor. In a [study from 2017](https://www.recordedfuture.com/blog/vulnerability-disclosure-delay), three out of four CVEs were public before NVD listed them, half of those by at least a week. And since April 2026, [NIST](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth) only adds details such as severity scores to the CVEs it gives priority. A direct vendor advisory feed is the single highest-leverage upgrade you can make for a defensive dashboard.

### Add a Tor exit node feed

The Tor Project publishes the addresses of the current exit nodes at `check.torproject.org/torbulkexitlist`. Wire it up as a feed; on the frontend, paint Tor exits with a different color when they appear in the DShield top-IPs panel.

**Hint**: the simplest implementation is a 30-minute poller into a Redis set. The DShield enricher then does an `SISMEMBER` per IP at enrichment time and stamps `is_tor: true` on the payload.

**Why it matters**: Tor exit IPs scanning your edge are categorically different from compromised home routers scanning your edge. Visual differentiation is faster than a tooltip.

### Show the alert history in the settings

The backend records every alert that was due, and `GET /v1/me/alerts/history` returns the newest ones: the rule, the time, the payload, the channels that got it, and the error of each channel that did not. No page shows them yet.

**Hint**: the hook `useAlertHistory` in `api/hooks/useAlerts.ts` already loads the list, so this is a new section in `pages/settings/index.tsx`. The rows contain IDs. Take the names from `useAlertRules` and `useNotificationChannels`, and decide what to show for a channel that was removed since. The endpoint accepts a `limit` of up to 500. For more than that, add a cursor on `fired_at`.

**Why it matters**: when an alert fires and the user did not see it, the first question is "did it actually go to Slack?" Without the page, the answer takes access to the database.

### Try a rule before you need it

"Send test" shows that a channel works. It says nothing about the rules. Add a button that checks a rule against the last event of its topic and shows whether it would have matched, together with the event.

**Hint**: `snapshot.Store` keeps the last event of every topic, except that prices are stored per symbol. `compilePredicate` and `evalPredicate` in the `alerts` package do the rest, including the cost limit. Do not send anything and do not touch the cooldown. A rule can also fail to evaluate, for example because the event has no such field. Show that as a third result next to "matches" and "does not match".

**Why it matters**: a rule with a typo in a field name is stored without complaint and stays silent forever. The owner finds out on the day of the event that it was written for.

## Medium

These are weekend projects. They require touching the bus, the storage layer, or both.

### Predict the next ISS pass

The `iss` collector stores the orbital elements of the station once a day, and `propagator.go` can tell where it will be. Use them to show when the ISS next passes over a place that the user picks.

**Hint**: `TLEStore.Load` returns the two element lines, `LoadTLE` parses them, and `LookAngles` gives the elevation above the horizon for an observer at a given time. Step through the next 24 hours in steps of 30 seconds. A pass starts when the elevation rises above 10 degrees and ends when it drops below. For a city like Berlin or New York, expect about five passes a day of four to seven minutes each. Serve them from a new endpoint and add a row to `ISSPanel`.

**Why it matters**: a polled position can only tell you about now. A model of the orbit turns the feed into a forecast, which is the projection level from the concepts chapter.

### Add MITRE ATT&CK technique tagging to ransomware victims

ransomware.live posts include the threat actor name. Map actor names to known ATT&CK technique sets (CISA publishes mappings; so does MITRE's ATT&CK Navigator). Store the technique IDs on the ransomware row and surface them as small badges on the panel.

**Hint**: the mapping itself is data, not code. Build a `actor_tactics.yaml` and load it at startup. The collector enriches the payload before persistence and emit, so `Victim` in `ransomware/client.go` needs a field for the IDs, and `Recent` in `ransomware/repo.go` has to read it. Bonus: when a previously-unmapped actor appears, log a warning so you remember to extend the mapping.

**Why it matters**: knowing that REvil uses T1486 (Data Encrypted for Impact) and T1078 (Valid Accounts) tells a defender what to check when REvil shows up in the wild. Names are not actionable; techniques are.

### Add a "follow-the-money" Bitcoin ransomware tracker

When a ransomware victim post includes a wallet address (some leak posts do), look it up against Chainalysis-style public sources or use blockchair's API for transaction history. Render the wallet's recent inbound transfers as a sparkline.

**Hint**: this is the only feed in the project that has an unbounded fan-out (one wallet → many tx history calls), so put it behind a per-wallet cache with a long TTL. Do not re-fetch on every page render. The text of a post is in the `description` of its feed entry, which `feedEntry` in `ransomware/client.go` does not read yet. Only take the address from it, because the terms of ransomware.live forbid passing on the text.

**Why it matters**: ransomware payment flows are public information on the blockchain. Surfacing them next to the victim post is unique to the dashboard's "fuse signals" thesis.

### Replace the in-process bus with NATS JetStream

Keep the same `Bus` interface (`Emit`, `Subscribe`, `Run`). Swap the implementation from a Go channel to NATS JetStream. Then every instance of the backend can get every event, which is the first step towards several of them behind a load balancer.

**Hint**: JetStream's per-stream subjects map cleanly to topics. The WebSocket hub of each instance needs all events, so give each instance a consumer of its own for that. The alerts dispatcher needs a single durable consumer for all instances together, because [JetStream then gives each event to only one of them](https://docs.nats.io/learn/jetstream/worker-pool). With one per instance, a rule without a cooldown would send its message as often as there are instances. Keep persistence of the snapshot in Redis, not JetStream — Redis stays as the read-side cache.

The bus is not all that one process keeps to itself. Before a second instance gets visitors, these need an answer as well:

- **Changes to a Telegram bot** wait for each other in the memory of the process (`turns.go` in `notifications`). With two instances, you can remove a bot, register it again and read that it works, while Telegram calls nobody. Both need to see the same locks, one for the user and one for the bot, such as [advisory locks](https://www.postgresql.org/docs/current/explicit-locking.html#ADVISORY-LOCKS) in Postgres.
- **The signing key** is created by each container that finds none, and then a token from one instance is invalid at the other. Give both the same file (`JWT_PRIVATE_KEY_PATH`).
- **The collectors** run in every instance. The price of Bitcoin would come twice, and NVD would get twice the requests. One instance has to run them for all. It is not enough to turn them off in the `config.yaml` of the others: the same settings decide which feeds `GET /v1/collectors` lists, and a backend that starts without Coinbase deletes the last prices from the snapshot.
- **The limits for WebSockets**, per client and in total, count the connections of one process.

**Why it matters**: the natural next step when one operator becomes a small team. The architecture chapter calls the bus the first step and not the only one. The challenge is to find out whether the list above is complete: run two instances on one database and try to tell them apart.

### Add OpenTelemetry traces across the bus

With `OTEL_ENABLED=true`, `core.NewTelemetry` sends traces to the address in `OTEL_EXPORTER_OTLP_ENDPOINT`. So far, each trace is a single span for one request to the API (`middleware/logging.go`). The feeds have none. Start a span for every poll and wire its context through `Bus.Emit` so a single CVE event can be traced from NVD fetch → upsert → bus → snapshot → ws broadcast → frontend ack.

**Hint**: set `OTEL_SAMPLE_RATE=1` while you work on it, because by default only a tenth of the traces is sent. Add a `context.Context` parameter to `Emit` (today it does not take one). Inject the span context into the event payload as a `traceparent` header. The persister and broadcaster pick it up. Frontend logs a `console.debug` with the trace ID so you can correlate in Tempo or Honeycomb.

**Why it matters**: when one panel is "stale" and another is fresh, distributed tracing tells you which collector is slow. Without traces, you read logs and guess.

### Migrate from polling NVD to a CVE event stream

NVD can only be polled. Vulnerability-Lookup, the open source software behind CIRCL's vulnerability database, can [push new and changed CVEs](https://vulnerability.circl.lu/documentation/streaming.html) as server-sent events. CIRCL does not offer that stream to the public, so run an instance of your own. With a streaming subscription in place of the 5-minute CVE poll, a new CVE is on the dashboard within seconds after your instance has it. The collector layout is already prepared for this — `coinbase` is the streaming reference implementation.

**Hint**: model on `internal/collectors/coinbase/`. The hardest part is what you miss while the connection is down. `sequencer.go` only notices a gap, because the next price replaces a lost one anyway. A lost CVE stays lost, so after a gap the collector has to ask the REST API for the changes since the newest one it has stored.

**Why it matters**: if you build dashboards for a SOC, latency is a feature. The team using your tool will notice.

## Hard

These are blog-post-grade projects. Each is a multi-week investment.

### Add a YARA-based malware feed via Malshare or VirusTotal Hunting

Malshare publishes a daily feed of new malware hashes. VirusTotal Hunting has live YARA matches. Wire either in, persist matches with the YARA rule that matched, and surface "this rule fired N times in the last 24h" on a new panel.

**Hint**: VT Hunting requires a paid API key. Start with Malshare. The frontend panel can be a sparkline per rule plus a click-through to the latest matched hash.

**Why it matters**: connecting a YARA hit to a CVE diff to a KEV entry to a ransomware leak is the dashboard's whole pitch. This adds the file-side signal to the network-side and patch-side ones already there.

### Build a "what just changed?" diff replay

Right now every panel shows current state. Add a time-machine slider: drag back, the dashboard reconstructs every panel as of that moment.

**Hint**: this is what BRIN was built for. Every panel store needs an `at(t time.Time)` query against the historical Postgres tables. The frontend needs to disconnect the WebSocket, render from the historical query, and reconnect when the user releases the slider. Watch out for the Coinbase panel — it ticks up to four times a second, but only one bar per minute is stored, and for 90 days. Decide what the panel shows while the slider is between two bars.

**Why it matters**: post-incident review on "what was the dashboard showing 30 minutes before the incident page" is the scariest question to leave unanswered.

### Add MOAS hijack detection from a public BGP collector (not Cloudflare)

CF Radar's hijack detection is closed-source and needs a token. RIPE's RIS Live (`ris-live.ripe.net`) is a free public BGP feed at firehose volume. Implement your own MOAS detector from the raw stream: maintain a sliding window of `(prefix, origin_as)` observations, alert when a prefix has two distinct origin ASNs simultaneously. If it emits `bgp_hijack` events with the fields of `HijackEvent` in `cfradar/client.go`, the globe and the default alert rule for hijacks work without any key. So does the panel, once `BGPHijackPanel` asks for the state of your collector and not for that of `cfradar`.

**Hint**: this is at least a week of work. Start by writing a `client.go` that subscribes to RIS Live's WebSocket. Keep observations in a bounded LRU. Tune confidence by AS-relationships (sibling ASNs are not hijacks, peers might be).

**Why it matters**: building a hijack detector from raw BGP data is the canonical "you understand internet routing now" project. CF Radar is convenient; RIS Live is educational.

### Multi-tenant SaaS-ify the dashboard

Right now there is one user (the operator). Turn it into a hosted SaaS where each customer gets isolated alert rules, channel configs, and rate-limit budgets. Same data feeds (the world is the world), per-tenant alert state.

**Hint**: the `users` table and `auth` package are already most of the way there. The hard part is data partitioning: alert rules and channels are per-tenant; CVE/KEV/ransomware data is shared. The frontend has to gate admin pages by org membership. Stripe billing is its own thing. Plan for at least a month.

**Why it matters**: this is the path from "personal project" to "actual product". Doing it well teaches multi-tenancy patterns that apply to every B2B SaaS.

### Add a WebGL flow visualization on top of the globe

Today the globe only shows points: earthquakes, the ISS, and one per affected country. Draw an arc from the hijacker to each victim of a BGP hijack, and add a WebGL particle system that flows along the arcs, with intensity proportional to the hijack confidence. Then, when an outage is active, render the country in pulsing red with rate proportional to the share of its networks that are down (`networksDownPct`).

**Hint**: `react-globe.gl` has an arc layer (`arcsData`), and `scene()` on its ref returns the three.js scene, where you can add your own particles. A hijack event has the country of the hijacker but only the ASNs of the victims, so look up their countries first. The country shapes are already on the globe with a transparent fill (`polygonCapColor`). Particle counts get expensive fast — cap at ~5000 active particles per frame.

**Why it matters**: this is what makes a screenshot of the dashboard go viral. Pretty matters when a tool's audience is operators who stare at it for 8 hours a day.

## Deployment Hardening

Real production deployments need these. The current Justfile gets you 80% there.

### Run the backend behind a non-Cloudflare proxy as well

`cloudflared.compose.yml` covers Cloudflare Tunnel. Add an alternate `compose.traefik.yml` and `compose.nginx-direct.yml` for self-hosted edge. The configs differ in TLS termination, header forwarding, and WebSocket upgrade rules.

**Hint**: the rate limits and the WebSocket cap need the address of the visitor, and each proxy hides it from the next one. nginx takes it from the header that `real_ip_header` names in `nginx.prod.conf`, and only believes the address in `set_real_ip_from`, which `cloudflared.compose.yml` gives to the tunnel. Both are written for Cloudflare Tunnel: Traefik sends `X-Forwarded-For` and needs a fixed address of its own. nginx then passes on exactly one address, which is why `TRUSTED_PROXY_HOPS` is 1. If you put Traefik in the place of nginx, count the proxies that append to `X-Forwarded-For`. Check the result with two devices: one that floods the API must not lock out the other.

### Add a Postgres read replica for `/v1/intel/*`

The historical query endpoints are read-heavy and tolerant of seconds-of-lag. Open a second connection pool on a streaming replica, and let `intel.Handler` read from it.

**Hint**: `core.NewDatabase` opens a pool for any URL, so this takes a second call and one config knob. `intel.NewHandler` gets its repositories in `cmd/api/main.go`. Build them on the replica. The collectors keep writing to the primary, so the two repositories that they share with the handler today (`cfradarRepo` and `outageRepo`) have to be separate ones.

### Add Prometheus metrics for the bus and hub

`Bus.DroppedCount`, `Bus.SubscriberDroppedCount`, `Hub.SubscriberCount` already exist, but nothing outside the tests reads them, and only the log says that events were dropped. The backend exports no metrics at all, because `core.Telemetry` only sends traces. Add `github.com/prometheus/client_golang`. Wire the two counts of the bus to a `prometheus.NewCounterFunc` each and the subscribers to a `prometheus.NewGaugeFunc`. Then add a latency histogram for the polls of every collector.

**Hint**: serve `promhttp.Handler()` on a port of its own. nginx passes everything below `/api/` on to the backend, so a route next to the others would be public. The rest of the work is naming the metrics consistently and writing the alerting rules (e.g., page on `rate(bus_dropped_total[5m]) > 0`).

### Dependabot, Renovate, and supply-chain pinning

The Go module file already pins by checksum. Add `.github/dependabot.yml` for Go and pnpm. Lock the docker base images by digest, not tag. Fail CI when `go mod download -x` reports any unverified module.

**Hint**: the `bug-bounty-platform` project in this repo has a CI hardening setup worth copying.

### Build SBOMs and attest provenance

`syft` produces SBOMs. `slsa-github-generator` produces SLSA provenance. Add a release workflow that emits both, signs the binary with `cosign`, and pushes signed images to GHCR with attestation.

**Hint**: the SBOM is one `syft packages dir:.` invocation. The provenance is a GitHub-actions reusable workflow. The hard part is shipping `cosign verify` into the deploy pipeline so unsigned images cannot deploy.

## Connections to Other Projects in This Repo

A few extension ideas that pull in code from sibling projects:

- **Honeypot-network** publishes attacker IPs. Pipe them in as another feed and color the DShield panel rows that overlap.
- **API rate limiter** — its sliding-window store would be a drop-in upgrade for the per-IP WebSocket connection cap.
- **Bug bounty platform** — when a CVE on the dashboard maps to an in-scope program, surface the program link on the CVE row.
- **AI threat detection** — wire its anomaly score on attacker IPs into the DShield enricher so high-anomaly IPs render with a different glyph.

## Final Note

The dashboard is not "done". It is an opinionated foundation. Every extension on this list has been sketched, and a few prototyped, in the lifetime of the project. None of them require ripping the architecture apart, because the architecture was specifically chosen to keep the producer-bus-consumer separation clean.

If you build something interesting on top of it, send a PR or open an issue. Especially the hard category — the goal is for this codebase to be the cleanest reference implementation of "real-time security operations dashboard" anyone has published.
