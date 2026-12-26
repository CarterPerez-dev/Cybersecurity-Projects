<!--
©AngelaMos | 2026
01-CONCEPTS.md
-->

# Concepts

Before walking through code, you need to understand the security and operations theory the dashboard is built around. Skip this if you already know what EPSS percentile means, what a BGP hijack actually is, and why a SOC analyst with one screen needs a different feed mix than one with eight.

## Situational Awareness as a Discipline

The military origin of "situational awareness" (Endsley, 1995) breaks the term into three levels:

1. **Perception** — what is happening right now in the environment.
2. **Comprehension** — what those raw observations mean together.
3. **Projection** — what is likely to happen next.

Most security dashboards stop at level 1. They show alerts, traffic graphs, and CVE counts. A useful dashboard has to make level 2 cheap (visual fusion across feeds) and at least nudge toward level 3 (KEV diffs, EPSS climbing curves, ransomware leak posts that can [precede the victim's own breach report by months](https://www.comparitech.com/news/average-data-breach-report-time-ransomware-attack/)).

The eleven feeds in this project are chosen so that no single page-of-screen view requires the operator to mentally cross-reference. The globe spatializes ASN-bound data (outages, hijacks, scan sources) on the same surface as physical events (earthquakes, ISS, ransomware victims by country). The CVE panel shows the EPSS percentile next to a KEV badge so "should I care?" is a visual decision, not a database query.

## The Eleven Feeds

| Feed | What it measures | Update cadence | Latency budget |
|---|---|---|---|
| DShield (SANS Internet Storm Center) | Addresses with the most reports and the most targeted ports | 1h | 5 min |
| Cloudflare Radar — outages | Country-level connectivity drops with ASN attribution | 5 min | 30 sec |
| Cloudflare Radar — BGP hijacks | MOAS prefix anomalies with confidence scoring | 5 min | 30 sec |
| NVD CVE 2.0 | Newly published or modified CVEs | 5 min | 30 min |
| FIRST EPSS | Exploit prediction percentile per CVE | 6h | hours |
| CISA KEV | Officially "exploited in the wild" catalog | 1h | hours |
| ransomware.live | Ransomware leak-site victim posts | 15m | minutes |
| Coinbase WS | BTC/ETH spot ticks | persistent | sub-second |
| USGS GeoJSON | Global earthquakes M2.5+ | 1m | 30 sec |
| NOAA SWPC | Bz GSM, X-ray flux, solar wind speed/density, and the Kp index | 1m / 3h | minutes |
| Wikipedia ITN + GDELT | World news headlines and spikes in the number of articles about a theme | 5m / 15m | minutes |
| ISS position | Subsatellite point, altitude and speed | 10s | seconds |

The cadence column is what the operator sees. The latency budget is how long the system can lag the source before the data is wrong enough to misinform a decision. Coinbase has a sub-second budget because BTC moves; KEV has hours because adding to KEV is itself a slow process. **Building a dashboard means matching every panel's freshness indicator to the right budget**, not just polling everything as fast as possible.

The indicator also has to follow the collector and not its events. A quiet feed and a broken feed look the same from the event stream: nothing arrives. So the dot of a polled panel goes by the collector's last successful poll, and turns stale once that is more than two poll intervals ago.

## EPSS vs CVSS, and Why It Matters

CVSS (Common Vulnerability Scoring System) gives a 0-10 severity number. CVSS is a *risk model* in the worst sense: a static rubric scored once at disclosure that asks "if exploited, how bad?" It does not answer "will it be exploited?"

EPSS (Exploit Prediction Scoring System, run by FIRST.org) answers the second question. It produces, for every CVE in NVD, a probability between 0 and 1 that the CVE will be exploited in the next 30 days, plus a percentile against the rest of the population. The scores are updated daily. The model behind them is trained on observed exploitation and changes rarely.

The practical numbers:

- About 6% of all published CVEs ever get exploited in the wild.
- An EPSS percentile above ~95 is a useful triage threshold for "look at this today".
- KEV catalog membership is binary and hand-curated. KEV is the most expensive evidence (a CVE made it onto KEV because real attacks were observed) and EPSS is the cheapest forward-looking signal. Neither always comes first, as the example below shows.

The CVE panel in this dashboard uses EPSS percentile as the sort key, with a KEV badge as a second visual marker. Of CVSS it shows only the severity.

FIRST publishes new scores once a day, so a CVE often has none yet when NVD lists it. That is why the collector looks up every CVE published in the last 30 days again every six hours. When a percentile rises to 0.95 or more, the CVE is announced again, and the default alert rule for critical CVEs matches it.

**Real example**: CVE-2023-22515 in Atlassian Confluence, which Atlassian rated CVSS 10.0 and disclosed on October 4, 2023, when it was already being exploited.

| Date | EPSS score | Percentile | What happened |
|---|---|---|---|
| October 5 | 0.00045 | 12.5 | CISA adds it to KEV |
| October 6 | 0.00235 | 61.2 | |
| October 10 | 0.00126 | 46.7 | |
| October 11 | 0.93527 | 98.8 | |

A dashboard that asks for the score once, when the CVE is new, says "nothing to worry about" for good. One that asks again sees the score jump from one day to the next. And until that day only KEV had the right answer. That is why the panel shows both. The numbers are from the [archive of the daily EPSS files](https://github.com/empiricalsec/epss_scores), where you can look up any CVE. It begins in April 2021, so nobody can tell what EPSS would have said about an older incident when it happened.

## CISA KEV and Why a Diff Matters

The CISA Known Exploited Vulnerabilities catalog is a hand-maintained list of CVEs for which CISA has [reliable evidence of exploitation in the wild](https://www.cisa.gov/known-exploited-vulnerabilities). Each entry includes a `dateAdded` and a `dueDate` (when federal civilian agencies must patch).

The catalog is small. It had 1,484 entries at the end of 2025, 245 of them added in that year, which is about five a week. The interesting signal is not the snapshot, it is the **diff**. When a CVE is *added* to KEV today, it means CISA just confirmed that it is exploited in the wild and that there is a clear action to take. The exploitation itself was often public before: Atlassian reported it for CVE-2023-22515 a day before CISA added the CVE. That diff is among the loudest single signals an enterprise defender can subscribe to.

The KEV collector polls the catalog, computes the new-since-last-poll set, and emits one `kev_added` event per new CVE. The frontend renders a banner and the alert engine optionally fires Telegram/Discord/Slack notifications.

A diff needs something to compare with. On the first poll the table is empty and every entry would count as new, so the collector stores that first catalog without emitting anything.

## BGP Hijacks and Route Leaks

The internet routes traffic by trusting that ASNs (Autonomous Systems, the entities that run networks) honestly announce which IP prefixes they own. They do not all do this honestly.

A **BGP hijack** is when an ASN announces a prefix it does not own. Two flavors:

- **Origin hijack (MOAS, Multiple Origin AS)**: two ASNs both announce the same prefix. Cloudflare Radar's [confidence scoring](https://blog.cloudflare.com/bgp-hijack-detection/) combines this with RPKI and routing registry records, the relationships between the networks, and the AS path.
- **Path manipulation**: AS announces a more specific prefix or a shorter path so traffic prefers it. This is how the 2018 Amazon Route 53 hijack stole MyEtherWallet credentials.

A **route leak** is similar but usually accidental: a misconfigured router passes routes it learned from one provider or peer on to another, beyond the networks they were meant for ([RFC 7908](https://www.rfc-editor.org/rfc/rfc7908)).

The Radar BGP endpoint returns hijack candidates with `min_hijack_ts`, `duration` in seconds, `confidence_score` (8 and above is high), `hijacker_asn`, `hijacker_country`, `victim_asns` and `prefixes`. The collector only asks for events at or above its `min_confidence` (default 7). `client.go` in the `cfradar` package maps Radar's names onto the ones the dashboard stores, streams and matches in alert rules. The globe marks the country of the hijacker.

**Real incidents to read up on**:

- April 2018, AS10297 (eNet) hijacked Route 53 prefixes for two hours, redirected MyEtherWallet, stole ~$150k of ETH.
- June 27, 2024, AS267613 (Eletronet) announced 1.1.1.1/32, the address of Cloudflare's public DNS resolver. At the same time AS262504 (Nova Rede) leaked the route to 1.1.1.0/24, so this incident was a hijack and a route leak at once. [Cloudflare's report](https://blog.cloudflare.com/cloudflare-1111-incident-on-june-27-2024/) takes it apart minute by minute.
- April 2010, China Telecom (AS23724) announced tens of thousands of prefixes that belonged to other networks, for about 18 minutes.

## Mass-Scan Firehose

DShield, run by SANS Internet Storm Center, aggregates firewall logs from thousands of voluntary submitters. They publish:

- Top sources (the addresses that show up in the most reports).
- Top targeted ports (which TCP/UDP ports got hit hardest).
- A daily summary (how many reports came in, about how many sources and targets).

This is the only feed in the system that gives a global, attacker-side view of "what is being scanned right now". It is *not* an attack feed in the IDS sense; it is the noise floor of the internet. The signal is in the *delta*: when port 7547 (TR-069 / CWMP) jumps to the top of the table, you are likely watching the next Mirai-class IoT botnet ramp up. When port 8291 (MikroTik Winbox) jumps, you are watching MikroTik routers get exploited again.

The DShield collector merges the three lists into a single snapshot blob and emits it as `scan_firehose`.

## Snapshot vs Stream — The Two-Phase Protocol

The dashboard speaks two protocols that have to coexist:

1. **REST snapshot** — a fresh browser asks `GET /v1/snapshot` and gets the latest state of every topic in one JSON blob. Sourced from Redis, populated continuously by the bus. It holds one event per topic, so panels that list many rows load them from `/v1/intel/*`, which reads Postgres.
2. **WebSocket stream** — same browser opens `/v1/ws?topics=cve_new,kev_added,...` and receives events as they happen.

The two have to be sequenced correctly or the browser sees impossible state. If the snapshot was taken a second before an event but arrives after it, it puts the older state back on the screen: the ISS jumps backwards. The frontend handles this with a buffer:

- WS opens. Frontend buffers all messages.
- Snapshot REST returns. Frontend hydrates state.
- Frontend calls `setReady()` on the WS handle. Buffered messages flush into the same state.
- Subsequent messages flow live.

The socket does not replay what was sent while it was closed. So when it opens again after an interruption, the frontend loads the snapshot and the lists a second time, and holds new messages back until the snapshot is there.

This is a classic snapshot+stream pattern (used by Kafka Connect, the Linux kernel, Postgres logical replication). Getting it wrong is the most common cause of "data is missing" bugs in real-time UIs.

## Why an In-Process Bus Instead of Kafka or NATS

A common reflex is "real-time fan-out → broker". For this scale (eleven producers, dozens of WS subscribers, single box) a broker is overkill. The cost calculus:

| Option | Pros | Cons at this scale |
|---|---|---|
| Kafka | Durable, horizontally scalable, replayable | Multi-node operational cost, persistent volumes, ACL system, Zookeeper/KRaft, full week of ops setup |
| NATS | Lighter than Kafka, simpler ops | Still a separate process, still a separate auth surface, still adds a network hop |
| Redis Pub/Sub | Already running Redis | Lossy, no backpressure model, no persistence, blocks on slow subscriber |
| In-process channel | Zero ops, lossy by design (drop-on-full), one-binary deploy | Cannot scale beyond one process |

The dashboard does not need to scale beyond one process. Eleven collectors at the cadences listed above produce well under 100 events/sec peak. A buffered Go channel with size 512 is more than enough. **The "constraint" of single-binary is actually the feature** — operations becomes `docker compose up` and a Justfile.

If you ever do need to scale (e.g., rendering this for a multi-tenant SOC product), you replace the bus with NATS JetStream and keep the rest. Collectors and the frontend do not change.

## Slow-Consumer Handling

A WebSocket subscriber that stops reading is a denial-of-service risk to every other subscriber. If the hub blocks on the slow client's `Write`, latency for everyone goes up. If the hub buffers unbounded, memory grows until OOM.

The pattern in this project: **bounded per-subscriber buffer, drop+disconnect on overflow**. The hub gives each subscriber a 256-message channel. On send, the hub does a non-blocking select. If the channel is full, the hub asynchronously closes the connection with `StatusPolicyViolation: slow consumer`. The client reconnects, gets a fresh snapshot from REST, and continues.

256 is not arbitrary. Heartbeat fires every 5s, Coinbase peaks ~8 ticks/sec, ISS every 10s. A buffer that only holds 16 messages fills during a single browser GC pause and triggers a reconnect loop. 256 absorbs typical jitter without papering over genuinely-stuck clients.

## Time-Series Storage with BRIN

The dashboard's tables are append-mostly: events arrive monotonically by `occurred_at`, and queries almost always filter by a recent time range. This is the workload BRIN (Block Range Index) was built for.

A BRIN index stores per-block-range summaries (min/max of the indexed column) instead of per-row entries. For a column that is naturally correlated with physical row order (which `occurred_at` is, because rows arrive in time order), BRIN is **dozens to hundreds of times smaller than B-tree** with comparable scan-range performance.

Trade-off: BRIN is great for `WHERE ts > now() - interval '24h'` and useless for `WHERE id = ?`. The migrations in this project use B-tree on primary keys and BRIN on time columns:

```sql
CREATE INDEX idx_quakes_time_brin ON earthquakes USING BRIN (occurred_at);
CREATE INDEX idx_quakes_mag       ON earthquakes (mag DESC, occurred_at DESC);
```

The first index serves "show me earthquakes in the last hour". The second serves "show me the strongest earthquakes from the last week".

You should reach for BRIN before considering native partitioning. Partitioning solves problems BRIN does not (per-partition retention via `DROP PARTITION`, parallel pruning), but adds operational complexity. This dataset never gets that large. An hourly job (`internal/retention`) deletes minute bars, scan snapshots and the history of alerts after 90 days, which leaves at most 260,000 rows in `btc_eth_minute`. The other feeds arrive slowly and are kept.

## Auth: Signed Access Tokens and Single-Use Refresh Tokens

JWT signing has two viable shapes for a public-facing dashboard:

- **HS256** (HMAC SHA-256, symmetric). Simple. Same secret signs and verifies. Anything with the secret can mint tokens.
- **ES256** (ECDSA P-256, asymmetric). Private key signs. Public key verifies. You can publish the public key freely (JWKS endpoint) so other services can verify without holding the signing secret.

This project uses ES256. It is easy to confuse with EdDSA (Ed25519), another asymmetric algorithm for tokens: both sign with elliptic curves, but the curves, the signatures and the names in the token header are different. The reasons for an asymmetric algorithm:

- The dashboard exposes `/.well-known/jwks.json`, so a future microservice could verify dashboard tokens without trusting the dashboard's filesystem.
- A verifier finds the key by its ID (`kid`) in that list, so a new key does not have to be distributed by hand.
- Argon2id password hashes plus ES256 tokens means a database leak alone does not let an attacker mint admin sessions.

The backend creates one key pair when it finds none (see `ensureJWTKeys` in `cmd/api/main.go`) and keeps using it. Nothing rotates the keys on a schedule.

A signed token has a weakness: whoever only checks the signature does not notice that it was stolen, so it should not live long. But nobody wants to log in every 15 minutes. The usual answer is two tokens. The **access token** is the signed one. It lives for 15 minutes, and the page keeps it in memory. The **refresh token** is a random string that lives for seven days and only serves to get the next access token. It is worth stealing, so it is stored in a cookie marked `HttpOnly`, which JavaScript cannot read. The API never repeats it in the body of an answer, or a script that was injected into the page could ask for it there.

Each refresh token works once. If the same one turns up a second time, two parties have it, and one of them stole it. The backend cannot tell which, so it ends the whole session. This has a harmless look-alike: two tabs of the same browser share the cookie and may refresh in the same second. So the tabs take turns, and the backend refuses a token that was used less than ten seconds ago without ending the session.

## Webhook Secret Encryption

Configurable alerts (Slack, Discord, Telegram) require storing webhook URLs and bot tokens. These are credentials. A compromised database without encryption gives the attacker every alerted user's webhook, which they can immediately use to spam, phish, or push malicious links into the user's communication channels.

The `notifications` package wraps user-supplied webhook configs with AES-256-GCM. The encryption key is a 32-byte value loaded from `NOTIFICATION_ENCRYPTION_KEY`. Encryption produces `(ciphertext, nonce)`; both are stored, neither is logged. Decryption happens on demand at alert-fire time and the plaintext never persists.

If the env var is not set, the entire alert engine is disabled. **Failing closed** is the correct security posture here: it is better to have no alerts than to have plaintext webhook credentials in your database. But it must not fail silently. A user who enters a webhook and never gets an alert believes that nothing happened, so the settings page shows the reason instead of the forms.

A webhook URL is also a request the backend makes on behalf of a user. If it accepted any URL, everybody who can register could enter `http://postgres:5432/`, press "Send test", and learn from the answer what runs inside the network. This is server-side request forgery. So `validateWebhookURL` only accepts `https` URLs on the hosts that Slack and Discord use for webhooks. The sender checks again before every request and does not follow redirects.

Telegram has the opposite problem: here strangers can write to the backend. A bot has a public name, and Telegram passes on whatever anybody sends to it. If the first message decided which chat gets the alerts, whoever finds the bot first would read them. So the settings page shows a random code, and only the chat that sends `/start <code>` is linked. The code works once. Every other message is ignored, but still answered with 200, because Telegram repeats an update that was refused.

## Testing Your Understanding

Before moving to architecture, you should be able to answer:

1. Why is EPSS percentile a better triage signal than CVSS for an operator's first 30 minutes of attention?
2. What is the difference between an origin BGP hijack (MOAS) and a path manipulation hijack? Which one would a confidence-scored Radar feed catch more reliably?
3. Why does the system buffer WebSocket messages on the client until the snapshot REST returns, instead of just connecting and rendering as events arrive?
4. What is the actual scale ceiling of an in-process Go channel bus, and at what point would you switch to NATS or Kafka?
5. Why is BRIN the right choice for `occurred_at` columns and the wrong choice for primary key columns?
6. What goes wrong if `NOTIFICATION_ENCRYPTION_KEY` is set to a 16-byte value instead of 32?
7. Why does the dashboard close slow WebSocket consumers instead of buffering more aggressively?

If any of these are unclear, re-read the relevant section. If they all make sense, continue to [02-ARCHITECTURE.md](02-ARCHITECTURE.md).
