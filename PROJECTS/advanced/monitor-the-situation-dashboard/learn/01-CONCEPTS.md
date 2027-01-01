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
| DShield (SANS Internet Storm Center) | The most targeted ports, and the addresses that scan the most targets | 1h | 5 min |
| IODA (Georgia Tech) | How many networks of each country answer a ping, with searches on Google and routes as a second opinion | 10 min | an hour |
| Cloudflare Radar, with a token | MOAS prefix anomalies with confidence scoring, and outages with their cause in place of IODA | 5 min | 30 sec |
| NVD CVE 2.0 | Newly published or modified CVEs | 5 min | 30 min |
| FIRST EPSS | Exploit prediction percentile per CVE | 6h | hours |
| CISA KEV | Officially "exploited in the wild" catalog | 1h | hours |
| ransomware.live | Ransomware leak-site victim posts | 30m | hours |
| Coinbase WS | BTC/ETH spot ticks | persistent | sub-second |
| USGS GeoJSON | Global earthquakes M2.5+ | 1m | 30 sec |
| NOAA SWPC | Bz GSM, X-ray flux, solar wind speed/density, and the Kp index | 1m / 3h | minutes |
| Wikipedia ITN + GDELT | World news headlines and spikes in the number of articles about a theme | 5m / 15m | minutes |
| ISS position | Subsatellite point, altitude and speed | 10s | seconds |

The cadence column is what the operator sees. The latency budget is how long the system can lag the source before the data is wrong enough to misinform a decision. Coinbase has a sub-second budget because BTC moves; KEV has hours because adding to KEV is itself a slow process. **Building a dashboard means matching every panel's freshness indicator to the right budget**, not just polling everything as fast as possible.

The indicator also has to follow the collector and not its events. A quiet feed and a broken feed look the same from the event stream: nothing arrives. So the dot of a polled panel goes by the collector's last successful poll, and turns stale once that is more than two poll intervals ago.

And an answer is not yet a success. Providers change their pages and feeds without telling anybody, and what comes back then usually still has the status 200: a page whose headlines are somewhere else now, or a list that gets no new entries anymore. So a poll has to find what must be there. In the news feed, a page without a headline is an error and not a quiet day. A field that gets a new name is harder to notice, because a program easily takes a number that is missing for a zero. A price of $0 or an earthquake of magnitude 0 then looks like a measurement. So a poll also has to check that the numbers it shows were in the answer. Some answers also say from when they are, and then the poll checks that. The newest reading of the solar wind may be half an hour old, the list of earthquakes 15 minutes, and the position of the ISS or a price five. Of the top scan sources, at least one must have been seen since yesterday. An empty list of outages, however, is normal. That is why the outage collector first looks at the United States, for which IODA always has a number. If the newest one is more than two hours old, IODA has stopped measuring, and its list says nothing about today. The two signals that confirm an outage arrive later, so for them the limit is three hours.

How old is too old? A limit that is too short turns a slow week into a failure, and one that is too long hides a real one. The history of a feed shows where to draw the line:

- **KEV:** the catalog says when it was released. Since 2021, CISA has added entries on about two days a week. But between December 15, 2021 and January 10, 2022, nothing was added for 26 days. So a catalog may be 30 days old.
- **NVD:** every CVE has the time of its last change. On December 25, 2026, more than 300 CVEs changed, and from that afternoon to the next, the longest break was two hours. So a whole day without a change means that the feed has stopped, even on a holiday.
- **EPSS:** every score has a date. FIRST publishes new scores once a day, and one missing day is no reason for an alarm. So a score may be four days old.
- **Wikipedia:** every version of a page has a time. The news page gets about five edits a day, and the longest break in 1,500 edits from 2025 and 2026 was less than three days. So a week without an edit means that nobody looks after the page any more.

Cloudflare Radar cannot be checked like this. Its answers do not say how old they are, and a day without a new entry can be a quiet day. If Radar stood still, only the ages of the entries in the panels would show it.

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

Radar needs a token, and none of the sources that do without one can take its place. [GRIP](https://grip.inetintel.cc.gatech.edu/), a project of Georgia Tech, publishes suspicious announcements without asking for an account. But on December 26, 2026, its newest event was 23 days old, and before that, suspicious events had arrived one to three days late. The API answered with an empty list and the status 200 all the same, which looks like a quiet day on a dashboard. GRIP also only allows academic and educational use. So the panel says what it needs. The [last chapter](04-CHALLENGES.md#add-moas-hijack-detection-from-a-public-bgp-collector-not-cloudflare) has the alternative as a challenge: detecting hijacks yourself.

**Real incidents to read up on**:

- April 2018, AS10297 (eNet) hijacked Route 53 prefixes for two hours, redirected MyEtherWallet, stole ~$150k of ETH.
- June 27, 2024, AS267613 (Eletronet) announced 1.1.1.1/32, the address of Cloudflare's public DNS resolver. At the same time AS262504 (Nova Rede) leaked the route to 1.1.1.0/24, so this incident was a hijack and a route leak at once. [Cloudflare's report](https://blog.cloudflare.com/cloudflare-1111-incident-on-june-27-2024/) takes it apart minute by minute.
- April 2010, China Telecom (AS23724) announced tens of thousands of prefixes that belonged to other networks, for about 18 minutes.

## Internet Outages: What Counts as One

A country does not report that it has gone offline. Somebody has to measure it from the outside, and then decide which measurements are an outage.

IODA (Internet Outage Detection and Analysis), a project of Georgia Tech, pings networks all over the world and counts how many /24 networks of each country answer. There is a new number every ten minutes, and it arrives about a quarter of an hour late. When a country falls below 80% of its usual number, IODA puts it on a list.

The list tells you where to look. It does not tell you what happened. Between October 3 and December 26, 2026, it had 338 entries for whole countries, about four a day. This is what is left of them after each question that the collector asks:

| Question | Left |
|---|---|
| What is on the list? | 338 entries |
| Was it IODA itself? On October 18, 188 countries dropped in the same ten minutes, and on October 15, 52 did | 98 entries |
| Were at least half of the networks gone at some moment? | 28 entries |
| Is it still the same outage? The U.S. Virgin Islands had two entries for the night of November 19 | 27 outages |
| Did people or routes disappear as well? In Malaysia on December 1, neither did | 23 outages |

That is about two outages a week. The list is no help with the last three questions. For the first two of them, `findOutages` in `ioda/signal.go` follows the pings of the country itself, for five reasons that all come from the same twelve weeks:

- **The first number is not the worst one.** The list has the number at which the alarm went off. For Paraguay on December 9 that was a loss of 21%. Four hours later it was 82%.
- **The usual number can be wrong.** In Egypt about 5,700 networks answered both before and after a gap of almost four days in IODA's data. But the first counts after the gap were far too high. IODA took 9,700 for the usual number, and put Egypt on the list as soon as the count had fallen to 7,400. The collector works out what is usual itself. It is the median of the two weeks before, which a few wrong counts do not change.
- **Counts after a gap can also be too low.** On October 15 IODA's probes failed for more than an hour. The first count after that found 63,000 networks in the United States, where 800,000 is normal, and 96% of Kazakhstan seemed to be offline. After another failure on October 31, half of Egypt still seemed to be offline an hour later. So `FetchReadings` leaves out the first two hours after a gap.
- **The list misses the end of some drops.** French Polynesia lost more than a quarter of its networks on December 3 and had them back after 70 minutes. On December 26 the entry was still open, and so was Egypt's from November 30. The pings show when a drop was really over.
- **The list also ends too early.** In Tunisia, 2,200 of 6,000 networks stopped answering on December 8 and did not come back. That can be a provider that has begun to ignore pings. After exactly two weeks IODA closed the entry, because the low number was the usual one by then. So the collector follows an outage that it has stored until the signal says that it is over.

An entry that stays open also hides the next one. Guam's began on October 17 and was open until December 2, when the country fell below 80% again. If you ask for a list that goes back to October 17, you see one long entry. Only a list that begins later shows that there was a second drop. So the collector asks for two lists:

- **The last day** shows each new drop, whatever is still open from before.
- **The last 85 days** show which entries are open. The collector reads the pings of these countries with every poll, because IODA can also miss a drop. It expected 154 networks in Cape Verde, where 115 are usual, and regarded the country as down for 26 days. When only 62 answered at one moment of October 15, it reported nothing. The limit is 85 days because a signal goes back 100 days at most, and the two weeks before the drop have to be in there as well.

An outage is over when 80% of the usual number have answered for an hour. A part of the networks can stay away for much longer, so more than half of them for a whole day is enough as well. Paraguay's outage ended that way after 26 hours, although a third of the networks were still missing on the next day.

The limit of a half is a choice too. With a third, about twice as many falls would have reached the last question, and Tunisia's from December 8 would be one of them. That is why `minDownPct` is 50.

The last question is there because networks can stop answering pings while everybody is still online. A provider only has to filter them. On December 1, two thirds of the networks in Malaysia fell silent for 40 minutes. But people searched on Google as much as they usually do at that time of day, and hardly a route to the country was missing. [IODA's own guide](https://inetintel.github.io/IODA-site-files/files/UserResources/Tutorials/UserGuide-PDFforprint.pdf) only speaks of a likely outage if two or more of its signals drop at the same time.

So `isConfirmed` in `ioda/confirm.go` looks at two other signals that IODA has: the number of searches on Google and the number of networks that have a route. An outage counts if one of them falls by a tenth or more within an hour of the pings. In the 23 cases that are left it took half an hour at most. The searches confirm 22 of them and the routes 8.

A fall is easy to see in the routes, because their number hardly ever changes. The number of searches changes all the time. In Paraguay it is more than three times as high in the evening as at night. So `hasFallen` compares every half hour with the median of the same half hour on the 14 days before. For a Sunday or a holiday that is still too much, so the twelve hours before the outage can lower what it expects.

What remains is worth a look. Iraq lost two thirds of its networks on October 4, 6, 8, 10 and 12, each time from 03:30 to 04:10 UTC. That is the pattern of a government that switches the internet off during school exams, which [Iraq is known for](https://blog.cloudflare.com/syria-iraq-algeria-exam-internet-shutdown/).

A rule like this has a price, and you should know it when you look at the panel:

- It is slow. The number of searches in a half hour arrives 60 to 90 minutes after that half hour has begun. The collector would have shown the 23 outages between 40 minutes and two hours after they began. It takes up to two hours longer if IODA's own probes have just failed.
- It believes in coincidences. In 9 of 100 hours without any outage, the searches are a tenth below what is usual all the same. So of eleven falls like the one in Malaysia, one gets through.
- It needs one of the two signals. For about 20 countries and territories, such as North Korea and South Sudan, there are no numbers from Google. Only the routes can confirm an outage there.
- It gets used to a blackout. After more than a week, the low number is the usual one. When the networks come back, another outage goes unnoticed until they have been there for a week.
- It can lose sight of a country. When an entry has been open for more than 85 days, only an alarm from IODA itself shows the next outage there.
- It only sees whole countries. A city without internet does not turn off half of a country's networks.
- Small countries appear more often, and the smallest never. Only 59 networks usually answer in Burundi, so one provider can be half of the country. In the twelve weeks, IODA's list had no country where 50 or fewer usually answer, such as Nauru with 13.

## Mass-Scan Firehose

DShield, run by SANS Internet Storm Center, aggregates firewall logs from thousands of voluntary submitters. The dashboard reads three of its lists:

- Top targeted ports (which TCP/UDP ports got hit hardest on the day before).
- Top sources (which addresses hit the most targets in the last 30 days).
- A daily summary (how many reports came in on the day before, about how many sources and targets).

This is the only feed in the system that gives a global, attacker-side view of "what is being scanned right now". It is *not* an attack feed in the IDS sense; it is the noise floor of the internet. The signal is in the *delta*: when port 7547 (TR-069 / CWMP) jumps to the top of the table, you are likely watching the next Mirai-class IoT botnet ramp up. When port 8291 (MikroTik Winbox) jumps, you are watching MikroTik routers get exploited again.

The sources are ranked by targets and not by reports. The third address by reports on December 27, 2026 had 3.2 million of them, all from a single target. That is one machine with a problem, and not a scan of the internet.

A list can also stop without telling anybody. DShield has a second one of the top addresses, `topips`. On that day it had the same ten addresses with the same numbers as on May 1, with the status 200 and without a date. In `sources`, each address says when it was last seen. So the collector leaves out those that were not seen since yesterday, and if none is left, the poll has failed.

The DShield collector merges the three lists into a single snapshot blob and emits it as `scan_firehose`.

For the globe it needs a country for each source. DShield has one for every address: the country in which the network is registered. That is a statement about paperwork and not about a machine. All 2 million addresses of 13.64.0.0/11 count as the United States, because that is where Microsoft registered them, whichever data center they are used in. Services such as AbuseIPDB estimate where an address really is, and they need a key.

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

If you ever do need to scale (e.g., rendering this for a multi-tenant SOC product), you replace the bus with NATS JetStream. The frontend does not change, but whatever else one process keeps to itself then has to be shared too. The [challenge about the bus](04-CHALLENGES.md#replace-the-in-process-bus-with-nats-jetstream) lists it.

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

You should reach for BRIN before considering native partitioning. Partitioning solves problems BRIN does not (per-partition retention via `DROP PARTITION`, parallel pruning), but adds operational complexity. This dataset never gets that large. An hourly job (`internal/retention`) deletes minute bars, scan snapshots, the article counts of GDELT and the history of alerts after 90 days, which leaves at most 260,000 rows in `btc_eth_minute`. The other feeds arrive slowly and are kept.

## Auth: Signed Access Tokens and Single-Use Refresh Tokens

JWT signing has two viable shapes for a public-facing dashboard:

- **HS256** (HMAC SHA-256, symmetric). Simple. Same secret signs and verifies. Anything with the secret can mint tokens.
- **ES256** (ECDSA P-256, asymmetric). Private key signs. Public key verifies. You can publish the public key freely (JWKS endpoint) so other services can verify without holding the signing secret.

This project uses ES256. It is easy to confuse with EdDSA (Ed25519), another asymmetric algorithm for tokens: both sign with elliptic curves, but the curves, the signatures and the names in the token header are different. The reasons for an asymmetric algorithm:

- The dashboard exposes `/.well-known/jwks.json`, so a future microservice could verify dashboard tokens without trusting the dashboard's filesystem.
- A verifier finds the key by its ID (`kid`) in that list, so a new key does not have to be distributed by hand.
- Argon2id password hashes plus ES256 tokens means a database leak alone does not let an attacker mint admin sessions.

The backend creates a private key when it finds none (see `ensureJWTKey` in `cmd/api/main.go`) and keeps using it. The public key follows from it. Nothing rotates the key on a schedule.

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
8. IODA lists a country as offline. Which four checks do you make before you believe it?

If any of these are unclear, re-read the relevant section. If they all make sense, continue to [02-ARCHITECTURE.md](02-ARCHITECTURE.md).
