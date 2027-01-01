<!--
©AngelaMos | 2026
02-ARCHITECTURE.md
-->

# Architecture

This document covers the runtime shape of the system: how a single Go process orchestrates eleven heterogeneous data feeds, how events get from a collector goroutine to a browser, and how state survives a restart.

## High-Level Picture

```
┌──────────────────────────────────────────────────────────────────────┐
│  External feeds (HTTP / WS, varying cadences)                        │
│  DShield · IODA · NVD · EPSS · KEV · ransomware.live · Coinbase ·    │
│  USGS · NOAA SWPC · Wikipedia · GDELT · CelesTrak · wheretheiss ·    │
│  CF Radar (with a token)                                             │
└───┬──────────────────────────────────────────────────────────────────┘
    │
    │   ▼ each collector is one errgroup goroutine
    ▼
┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐
│  collector   │  │  collector   │  │  collector   │  │  collector   │
│  (cve)       │  │  (kev)       │  │  (cfradar)   │  │  …           │
└──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘
       │                 │                 │                 │
       │  Emit(events.Event{Topic, Source, Timestamp, Payload})
       ▼                 ▼                 ▼                 ▼
       ╔═══════════════════════════════════════════════════════╗
       ║          bus.Bus  (buffered channel, 512)             ║
       ║                                                       ║
       ║   1. Persister.Save(topic, payload) → snapshot store  ║
       ║   2. Broadcaster.Broadcast(topic, payload) → ws.Hub   ║
       ║   3. fanout(ev) → channel subscribers (alerts engine) ║
       ╚═══════════════════════════════════════════════════════╝
                         │              │              │
                         ▼              ▼              ▼
                    ┌─────────┐   ┌──────────┐   ┌─────────────┐
                    │ Redis   │   │ ws.Hub   │   │ alerts.     │
                    │ snapshot│   │ per-conn │   │ Dispatcher  │
                    │ store   │   │ buf 256  │   │ (CEL eval)  │
                    └─────┬───┘   └────┬─────┘   └──────┬──────┘
                          │            │                │
                          ▼            ▼                ▼
                    GET /v1/snapshot   /v1/ws        Telegram /
                    (REST hydrate)     (WS stream)   Discord / Slack

  Append-mostly Postgres tables (BRIN indexed) live alongside Redis
  for historical queries via /v1/intel/* REST endpoints (CVEs, KEV
  entries, hijacks, outages, ransomware victims, earthquakes, news).
```

The bus is the spine. Everything else is either a producer (collector), a consumer (snapshot store, ws hub, alerts dispatcher), or a query path that bypasses the bus entirely (the historical Postgres queries served by the `intel` package).

## The Single-Binary Decision

The whole backend is `cmd/api/main.go` running one binary. There is no scheduler, no separate worker, no message broker. This is intentional and load-bearing.

The orchestration is a single `errgroup.Group`:

```go
collectorGroup, collectorCtx := errgroup.WithContext(ctx)
collectorGroup.Go(func() error { return eventBus.Run(collectorCtx) })
collectorGroup.Go(func() error { return beat.Run(collectorCtx) })

if cfg.Collectors.DShield.Enabled {
    coll := dshield.NewCollector(dshield.CollectorConfig{...})
    collectorGroup.Go(func() error { return coll.Run(collectorCtx) })
}
// ... ten more collectors ...
```

`errgroup.WithContext` gives you two guarantees:

1. **Shared cancellation**. If any goroutine returns an error, every other goroutine's context is cancelled. One collector exploding does not silently leave the others running on a half-broken process.
2. **Wait-for-all teardown**. `collectorGroup.Wait()` blocks until every goroutine has actually returned. Combined with a `signal.NotifyContext(SIGINT, SIGTERM)` parent context and a 5-second drain delay before the HTTP server stops, every event in flight has a chance to be persisted and broadcast before the process exits.

The cost of this design: you cannot horizontally scale a single user's view across multiple processes (there is no shared bus). The benefit: zero distributed-systems failure modes for ~99% of deployments. **If you ever want multi-process, you replace `bus.Bus` with NATS JetStream and keep everything else.**

## The Event Bus

`bus.Bus` is a buffered Go channel with three downstream effects per event. The shape:

```go
type Bus struct {
    ch          chan events.Event   // size 512
    persister   Persister           // redis snapshot store
    broadcaster Broadcaster         // ws hub
    subscribers []chan events.Event // alerts dispatcher etc
}

func (b *Bus) Emit(ev events.Event) {
    select {
    case b.ch <- ev:
    default:
        b.dropped.Add(1)
        b.logger.Warn("event bus full, dropped", ...)
    }
}
```

Three things are non-obvious here:

- **`Emit` is non-blocking**. A backed-up bus drops events instead of stalling collectors. This is the right choice when collectors are time-sensitive (Coinbase, USGS) and would rather miss a tick than fall behind real time.
- **One goroutine drains the channel**, one event after the other. So nothing in its `Run` loop may wait for a database: a Redis that hangs would hold up every browser and every alert. `Persister.Save` only puts the event aside, and another goroutine writes it to Redis.
- **Subscribers are separate from broadcast**. The alerts engine subscribes through `Bus.Subscribe()` which returns a 256-buffered channel. Slow alert evaluation does not back up the bus; events are dropped at the subscriber boundary instead.

The bus is the only place the system tolerates lossiness. Below the bus (Postgres writes inside collector repositories) is durable. Above the bus (snapshot store) is eventually consistent with last-write-wins semantics — a dropped event simply means the next event for that topic overwrites the lost one a few seconds later.

## The Collector Pattern

Every collector implements roughly:

```go
type CollectorConfig struct {
    Interval  time.Duration
    Fetcher   Fetcher       // calls the upstream API
    Repo      Repository    // persists historical rows
    Emitter   Emitter       // bus.Emit
    State     StateRecorder // health/freshness tracking
    Logger    *slog.Logger
}

func (c *Collector) Run(ctx context.Context) error {
    ticker := time.NewTicker(c.cfg.Interval)
    defer ticker.Stop()
    c.tick(ctx)             // immediate first poll
    for {
        select {
        case <-ctx.Done():
            return ctx.Err()
        case <-ticker.C:
            c.tick(ctx)
        }
    }
}
```

The `tick` body is upstream-specific but the structure is the same: fetch, persist to its own table, emit a single event. The fetcher, repository, emitter, and state recorder are interfaces, so a test can replace the upstream and the bus. Where the behavior depends on SQL, the tests use a real Postgres with the real migrations (`internal/testdb`).

Some collectors are weirder than others:

- **CVE** has no fixed window. Each poll asks NVD for everything since the newest change in the database, so a failed poll or a restart leaves no gap.
- **DShield** merges three endpoints into one snapshot and looks up each source address for the globe. `client.go` translates the list of sources into the fields that the page and the alert rules use, and leaves out addresses that have not been seen since yesterday. DShield itself knows the country in which the network is registered. With a key, AbuseIPDB says where the address is instead, and GreyNoise adds what kind of scanner it is. A free GreyNoise account has 50 lookups a week, and the same addresses come up every hour, so `enrich.Cached` keeps each answer in Redis for a week. That includes the answer that a service does not know the address.
- **IODA** lists the countries where fewer networks than usual answer a ping. The collector takes from the list only where to look and since when. Whether there was an outage, how deep it got and when it was over, it reads from the signals of the country, because [the list is often wrong about all three](01-CONCEPTS.md#internet-outages-what-counts-as-one). A poll makes five requests: two for the list, because an entry that stays open hides the drops after it, and three to see whether the pings, the searches and the routes are up to date. Each country with an outage that is not over, or with a drop that is open or has ended in the last hours, takes one more. A new outage takes up to two more, until the searches or the routes confirm it and it is stored. Only the first poll of all looks back four weeks. A country whose signal IODA does not deliver makes the poll fail, but not if its last drop was over long ago.
- **Cloudflare Radar** reports outages too, and names their causes. If there is a token for it, `config.Load` turns IODA off. Both collectors give their outages to `outage.Tracker`, which stores them and announces each when it begins and when it is over. The table remembers the source, and `/v1/intel/outages` only lists the one in use, or the same outage would show up twice after a change.
- **Ransomware** reads the RSS feed of ransomware.live, whose terms may count more than one poll in 30 minutes as a breach. So the collector reserves the next 30 minutes in Redis (`Slot` in `internal/ratelimit`) before each request. While they last, it sends no other, even if the request failed or the backend was restarted. The terms also forbid passing on the records. `Victim` in `ransomware/client.go` therefore only has the four fields that the page shows, and everything that leaves the backend is made from it: the events, the snapshot, `/v1/intel/ransomware` and the alerts.
- **GDELT** publishes a file with the articles in English and their themes every quarter of an hour. The collector counts all articles and those about each theme, keeps the counts in `gdelt_counts`, and `ZScore` in `gdelt/baseline.go` compares them with those of the 24 hours before. A spike needs an unusual number of articles about a theme and an unusual share of all articles. With the number alone, a Monday morning is a spike for almost every theme, because less is published on Sunday. With the share alone, a war becomes one at the weekend, when there is less other news. Most files have about 3 MB. `gdelt/client.go` limits the size before and after unpacking, because a zip file can be a thousand times larger inside. Many files come late, and often it is not GDELT that is late. When somebody asks for a file before it is there, the cache in front of GDELT remembers the 404 and gives it to everybody for an hour. So a poll also reads what is missing from the last hour and a half. If files are missing from the day before, because the backend is new or was down for hours, `fillBaseline` reads up to eight of them with each poll. One that is refused does not hold up the others.
- **USGS** changes the ID of an earthquake when another network takes over. The feed then lists all of its IDs, and the collector stays with the one it has stored. Otherwise the page and the alert rules would take it for a second earthquake.
- **Wikipedia** polls a page whose headlines are edited all the time. Each has several links, and the one in bold names the article that the news is about. A death toll that rises is not another piece of news, so the stored headline gets the new text and keeps its ID, its time and its place in the list. The same goes for a headline that gets another article in bold. The page and the alert rules tell headlines apart by the ID. An article that was gone and comes back with another headline is news again. `StoreRevision` in `wikipedia/repo.go` compares the page with the revision before it, in a single statement. The page does not say how old it is, so each poll also asks for the time of the revision (`FetchEditTime`).
- **Coinbase** is a persistent WebSocket, not a poller. The `coinbase` package decomposes into `client` (raw WS), `readloop` (frame-by-frame read with sequencer), `aggregator` (tick → minute bar), `reconnect` (exponential backoff that starts over after a session of a minute or more), and `collector` (orchestration). A price message that lacks a field or is older than five minutes ends the session and counts as a failure. The next session begins with the current prices. Only the minute bars are stored. The terms of Coinbase do not allow you to show its prices to others. If `COINBASE_ENABLED` is `false`, the collector does not start, the last prices are deleted from the snapshot, and the page leaves out the two panels.
- **ISS** has two cadences: `PositionInterval` (10s) for the position from `wheretheiss.at`, which is what the globe and the panel show, and `TLEInterval` (24h) for the orbital element set from CelesTrak. The elements are only kept in Redis. CelesTrak blocks clients that download the same elements again and again, so the collector reserves its requests in the same way as the one for ransomware. `propagator.go` can compute positions from the elements, but nothing calls it yet.
- **SWPC** has both a fast (1m) and slow (3h) cadence. Kp index updates every 3h; magnetometer Bz updates every minute. One collector handles both, and every event carries the last value of each. When a NOAA feed stops, its last file stays there and is still served with the status 200. So a value that is too old for a working feed is left out and makes the poll an error, and the page shows a dash instead of a reading from hours ago. While there is no current Kp, the collector asks for it every minute.

Every collector that polls uses the HTTP client from `internal/httpx`. It retries a failed request for up to a minute. Only the requests to CelesTrak and ransomware.live get a single attempt (`httpx.OneAttempt`). If an upstream answers 429 and names a longer wait, sleeping would freeze the collector for hours. So the client returns an error at once and does not send another request until that time, or for at most an hour. If the answer names no time, the client waits for five minutes, which is what DShield asks for. If five requests in a row get no answer at all, a circuit breaker opens, and calls fail at once for a minute or two.

The lookups of single addresses at DShield, AbuseIPDB and GreyNoise have stricter limits. A poll can need dozens of them, one after the other, and what it still has to announce waits for them. So a lookup is retried for two seconds at most, and after three requests without an answer the service is left alone for five minutes.

Every collector reports via `state.RecordSuccess` or `state.RecordError` on each tick. A poll whose rows could not be stored is an error, even if the upstream answered. So is an answer that lacks what must be in it, such as a KEV catalog without entries, a news page without a headline, or a ransomware feed without a new victim for a day. The same goes for single fields. Go decodes a number that is not in the answer to 0, so the clients check for the fields without which the page would show a wrong value. An earthquake, a KEV entry or a hijack that lacks one is left out and logged, and if all of them do, the poll is an error (`Complete` in `internal/httpx`). An earthquake without a place or a list of its IDs can still be shown, so only a feed in which no earthquake has one is an error. The page does not show which networks an outage concerns, so an outage from Radar without its list of ASNs gets an empty one.

Some fields that the page uses can also be missing while everything works. If one of them got a new name, no poll would fail:

- **The ratings of NVD.** It also lists CVEs that nobody has rated yet. If one of its lists of ratings got a new name, the CVEs with no other rating would look like those.
- **The country of a hijacker.** The API reference of Cloudflare has a field for it, but the hijacks in its guide lack it. Without it, a hijack has no country in the panel and no point on the globe, unless AbuseIPDB knows the country of the prefix.
- **What GreyNoise and AbuseIPDB say about an address.** Both are optional, so the events go out without it.

An answer that has stood still is an error as well. The pings of IODA may be two hours old, the last file of GDELT one hour, the list of earthquakes 15 minutes, the position of the ISS and a price from Coinbase five minutes, the scores of FIRST four days, and the news page of Wikipedia a week. NVD must have changed a CVE in the last day, and CISA must have released the KEV catalog in the last 30 days. Of the scan sources, at least one must have been seen since yesterday. The [concepts chapter](01-CONCEPTS.md#the-eleven-feeds) explains where such limits come from, and why there is none for Cloudflare Radar.

If only FIRST fails, or its scores are too old, the CVEs are stored without scores, but the poll still counts as failed. So does every poll after a refresh of the scores has failed, until one has worked. The same goes for a scan source whose country could not be looked up. Coinbase has no tick, so it reports every 30 seconds while prices arrive.

The `collector_state` table is the source of truth for `GET /v1/collectors`, which lists every enabled collector with its last success and a `stale` flag. The panels and the status footer take their dots from it. GDELT has no panel, so only the footer shows how it is doing. On a phone in landscape, where the page has the least room, the footer shrinks to the polled feeds that fail. There, only their panels tell how the prices and the ISS are doing. The endpoint is public, so it leaves out the last error, which can quote an upstream response. Such a response can be in any encoding, but Postgres only stores UTF-8 without zero bytes. So `RecordError` replaces everything else, or the failure itself would get lost.

## The Snapshot Store

A new browser must show useful state immediately, before any WebSocket events arrive. The snapshot store solves that.

`snapshot.Store` is a thin Redis wrapper. `snapshot.Persister` fills it. The bus calls its `Save` for every event:

```go
func (p *Persister) Save(topic events.Topic, payload []byte) {
    at := slot{topic: topic}
    ...  // a price also needs its symbol
    p.mu.Lock()
    p.waiting[at] = payload
    p.mu.Unlock()

    select {
    case p.arrived <- struct{}{}:
    default:
    }
}
```

`waiting` has one slot per topic, and a goroutine of its own (`Run`) writes what is in there to Redis. While Redis is slow, a newer event takes the slot of the one before it. That loses nothing, because only the last event counts. A queue would do the opposite: it would fill up with old events and then lose the new ones. What Redis refuses goes back into its slot and is written with the next event.

For most topics, "latest" is one Redis key (`state:cve_new`, `state:kev_added`, etc.) with the raw JSON payload. For Coinbase, where there are multiple symbols, the topic is a Redis hash with one field per symbol so a BTC tick does not stomp on the latest ETH tick. For the same reason, each symbol has a slot of its own.

The serve side, behind `GET /v1/snapshot`, scans `state:*` and returns one merged JSON document. It cuts a ransomware victim down to the fields of `Victim`, because Redis keeps an event across updates of the backend, whatever is in it. The frontend takes the ISS position, the space weather, the scan data and the last prices from it. One event per topic is not enough to fill a list, so the other panels load theirs from `/v1/intel/*`. After that, both catch up via WebSocket.

The store does **not** persist historical data. Postgres does. The store is a cold-start cache, not the system of record. If Redis is wiped, the scan panel stays empty for up to an hour, until the next DShield poll, but no durable data is lost.

## The WebSocket Hub

`ws.Hub` is a fan-out router with bounded per-subscriber buffers and aggressive slow-consumer eviction.

```go
const (
    defaultSubscriberBuf = 256
    defaultPingInterval  = 30 * time.Second
    defaultMaxSubs       = 5000
)

func (h *Hub) Broadcast(topic events.Topic, payload []byte) {
    env, _ := EncodeEnvelope(string(topic), payload)
    h.mu.Lock()
    defer h.mu.Unlock()
    for sub := range h.subs {
        if _, ok := sub.topics[topic]; !ok {
            continue
        }
        select {
        case sub.msgs <- env:
        default:
            go sub.closeSlow()
        }
    }
}
```

Things to notice:

- **Per-subscriber topic filter**. The connecting client sends `?topics=cve_new,kev_added,...` and the hub only sends matching topics. A panel that does not need Coinbase ticks does not pay for them.
- **Non-blocking send**. If the subscriber's 256-message channel is full, the hub does not wait. It schedules a `closeSlow()` goroutine that closes the connection with `StatusPolicyViolation`.
- **Pings every 30s**. A client that does not answer within ten seconds is dropped, so a laptop that went to sleep does not keep its place. The browser has its own signal: a `heartbeat` event every five seconds. The dot on the globe reads `NO SIGNAL` when none has arrived for twelve.
- **Capacity limit**. `MaxSubscribers: 5000` (configurable) protects against connection-flood DoS. Over capacity, new connections get `StatusTryAgainLater`. One client gets at most 25 of them. An IPv6 client counts by its /64 network, because it can use every address in there.

The envelope format is intentionally minimal:

```json
{"ch":"cve_new","data":{...},"ts":"2026-05-08T18:30:12.123456789Z"}
```

`ch` is the topic, `data` is the raw payload, `ts` is the server-side timestamp at fan-out. No protocol versioning, and no auth: the stream only carries what everybody may see.

## The Snapshot+Stream Handshake

The frontend's `createDashboardWS` factory implements the buffer-then-flush pattern:

```ts
return {
  connect() { attach() },
  hold() { ready = false },
  setReady() {
    ready = true
    sendInitIfReady()
    const flush = buffer
    buffer = []
    for (const ev of flush) onEvent(ev)
  },
  ...
}
```

The lifecycle:

1. App boots. `connect()` opens the WebSocket. `ready = false`. Incoming messages go into `buffer`.
2. App fetches `GET /v1/snapshot` via TanStack Query. If that fails, the app asks again every 10 seconds, and messages flow in between.
3. App calls `setReady()`. The buffered messages are replayed through `onEvent`. `ready = true`. Subsequent messages flow live.
4. The connection drops. The client reconnects with a random delay, so that a restarted backend does not get every browser back at the same moment.
5. The socket opens again and `onReconnect` fires. The app loads the snapshot, the lists and the collector states a second time to learn what it missed. It calls `hold()` while the snapshot is loading, then continues at step 3.

The protocol's only client→server message is `{"op":"init"}`, sent by `setReady()`. The server-side hub reads and discards client messages — the protocol is server-push only — but the previous code closed the connection with `StatusPolicyViolation` on receiving any data frame, which turned every client `init` into a forced reconnect. The current `Serve` loop reads-and-discards in a separate goroutine to keep the connection alive.

This handshake is the single most error-prone part of the system. The unit tests in `frontend/src/api/ws.test.ts` and the backend's `ws/hub_test.go` exist specifically because we got it wrong twice during development.

## Storage: Redis + Postgres

The split is deliberate.

**Redis** holds:

- The snapshot store (`state:*`) — one key per topic, last-write-wins.
- TLE for ISS — small JSON, refreshed daily.
- The next request to CelesTrak and to ransomware.live — one key each, which expires when that request is due.
- What DShield, AbuseIPDB and GreyNoise say about an address — one key per service and address, kept for a week.
- Rate limits — one key per client that holds a single timestamp (the GCRA algorithm, from the `redis_rate` package).
- Alert engine cooldowns — per (rule, channel, item) `SET NX EX` keys.
- Access tokens of users who logged out — the ID of the token, until it would have expired.

**Postgres** holds everything that needs to be queryable historically: CVEs, KEV entries, earthquakes, ransomware victims, BTC/ETH minute bars, outage events, BGP hijacks, DShield snapshots, world events, the article counts of GDELT, alert rule definitions, alert fire history. It also holds what must not get lost: user accounts, the hashes of their refresh tokens, and notification channel configs.

Some of these tables grow whether anything happens or not. `internal/retention` runs in the same `errgroup` as the collectors. Once an hour it deletes minute bars, DShield snapshots, GDELT counts and alert history that are older than 90 days, and refresh tokens a day after they expire.

Redis is the hot path. Postgres is the cold path. The two never depend on each other for correctness; if Redis is down, a new browser gets no snapshot, but the `intel` REST endpoints (`/v1/intel/cves`, `/v1/intel/kev`, etc.) still work against Postgres directly.

The Postgres schema uses BRIN on every time column and B-tree on primary keys plus a few selective indexes (severity+lastmod and published for CVE, mag+occurred for earthquakes, confidence+detected for hijacks). All payload columns are `jsonb` because schemas evolve faster than migrations.

## The Alert Engine

The alert engine is an in-process consumer subscribed to the bus. Per event, it looks up rules indexed by topic, evaluates each rule's CEL predicate against the payload, and if matching, dispatches to the user's configured channels.

Indexed by topic so the hot path is `O(rules-for-this-topic)` not `O(all-rules)`, and by user within a topic:

```go
type ruleIndex map[events.Topic]map[string][]compiledRule

e.rules.Store(&index)  // atomic.Pointer[ruleIndex]
```

The pointer swap means rule reloads (every 30s) are lock-free for the eval path. Refresh just compiles every rule's CEL predicate into a `cel.Program` and atomically swaps the index.

One dispatcher goroutine reads the bus for everybody, and anyone can register and write a rule. If the dispatcher evaluated a rule or waited for a webhook itself, one user could stop the alerts of all others. So it only hands each event to a queue per user. What matches goes to the user's outbox (`outbox.go`), which delivers one batch at a time. Both hold 256 entries per user. When one user's is full, only that user loses an alert.

The outbox exists because feeds arrive in bursts. One poll of ransomware.live can bring fifty new victims, and a rule that matches all of them must report all of them, but not in fifty messages. While a delivery is running, further alerts wait. The next batch then takes every waiting alert of a rule at once and sends them as a list with one line each.

An alert takes data outside of the page, so it has to credit the provider as well. `credits` in `message.go` has the name and the address of those that the About dialog credits, and of ransomware.live, whose terms ask for both wherever its data is used.

Cooldowns are per `(rule, channel, item)`:

```go
func cooldownKey(a alert, ch Channel) string {
    return fmt.Sprintf("alert_cooldown:%s:%s:%s:%s",
        a.rule.ID, ch.Type, ch.ID, a.subject)
}
```

`subject.go` says what the item is for each topic: the ID of a CVE, the victim of a leak post, the symbol of a price. A cooldown per rule alone would report the first victim of a poll and drop the rest. Space weather has no entry there, because all of its events are about the same thing.

The key goes to Redis as `SET NX EX`. A user with rules on Slack and Telegram for the same predicate has independent cooldown windows on each — important because Slack and Telegram have different rate limits and a single global cooldown would cause one to mute the other.

The cooldown starts before the send, or two events in quick succession would both go out. A send that fails with a 429, a 5xx or no answer at all is retried for about 15 seconds. If the alert still does not arrive, its cooldown is cut to 30 seconds. The full cooldown would also mute the next alert, although nobody saw this one.

What if Redis is down when an earthquake is reported? Without an answer the engine has two simple choices, and both are bad. If it treats the alert as sent already, nobody hears about the earthquake. If it treats every alert as new, a price below its threshold sends four messages a second. So `RedisCooldown` (`cooldown.go`) continues in memory: the alert goes out once, and its cooldown counts there. The memory is still asked after Redis is back, so nothing is repeated. Only a restart during the outage forgets it.

A Redis that accepts connections and never answers is worse than one that is gone, because a client waits for it. On its own, the Redis client keeps trying for 20 seconds or more. The engine gives it two (`answerTimeout`) and then continues in memory as well.

A channel can also be gone for good. Its owner deleted the webhook, revoked the bot token or blocked the bot. The service then answers with a 401, 403, 404 or 410, depending on the service, and no retry will help. `refusals` in `sender.go` lists these answers. The channel is marked as invalid, gets no more alerts, and the settings page shows it. "Send test" tries it again, and removes the mark if the message gets through.

CEL was chosen over a custom DSL or Lua. Reasons: it is sandboxed by design (no syscalls, no I/O), has a tiny Go binary footprint, and predicate authoring is familiar to anyone who has used IAM conditions, Cloud Armor rules, or Envoy filters.

Sandboxed does not mean cheap. Loops can be nested, and twelve levels of `[0,1,...,9].all(v, ...)` in a short predicate are 10^12 steps. `predicate.go` refuses loops nested deeper than two and leaves out `matches()`, because a regular expression cannot be interrupted. Every evaluation has a cost limit and a 50 millisecond timeout. The API compiles a predicate before it stores the rule, so a broken one is answered with 400 instead of never firing.

## Auth Pipeline

The auth flow is conventional: a short-lived ES256 JWT, and a refresh token that works once.

```
1. POST /v1/auth/register
   → Argon2id(password) → users.password_hash
   → seed default alert rules

2. POST /v1/auth/login
   → verify Argon2id
   → mint access_token (15m, ES256, kid in header) → JSON body
   → mint refresh token (7d, random, only its SHA-256 hash in Postgres)
   → cookie: HttpOnly, SameSite=Strict, and Secure in production

3. Every authenticated request
   → middleware.Authenticator(verifier)
   → verifier checks ES256 signature + revocation list
   → verifier loads the account, which has the current role
   → ctx is populated with user identity

4. POST /v1/auth/refresh, when the access token has expired
   → takes the refresh token from the cookie, and only from there
   → marks it as used, answers like a login

5. Public endpoints get a guest path
   → /v1/snapshot, /v1/ws, /v1/collectors, /v1/intel/* are read-only
     and unauthenticated
   → /v1/me/alerts and /v1/notifications/* require auth

6. Admin endpoints
   → middleware.RequireAdmin checks the role of the account
   → /v1/admin/stats, /v1/admin/users
```

The token does not contain the role. A token stays valid for 15 minutes, and a role written into it would be valid just as long: a demoted admin could use the rest of that time to promote themselves again. The verifier loads the account anyway, to see whether the sessions were revoked, so reading the role there costs nothing.

Nothing a visitor can send makes an account an admin. An email address in a registration proves nothing, because nobody has shown that they own it. The first admin comes from the command line: `just create-admin you@example.com` runs the backend binary with `-create-admin`, which sets the role and a new password and ends all sessions of that account. Admins can then promote others.

The signing key lives at `cfg.JWT.PrivateKeyPath`. If missing on boot, `ensureJWTKeys` generates a fresh ES256 keypair into `keys/`. The public side is exposed at `/.well-known/jwks.json` so any external service can verify dashboard tokens without trusting the dashboard's filesystem.

In production `keys/` is part of the container, so `just redeploy` starts with a new pair. Nobody is logged out by this. The access tokens that are still around become invalid, and each browser gets a new one with its refresh token, which does not depend on the key. If other services verify the tokens, keep the pair: mount a directory that the user of the container (UID 65532) can write to, and point `JWT_PRIVATE_KEY_PATH` and `JWT_PUBLIC_KEY_PATH` at files in it.

Refresh tokens are rotated on every use. `MarkAsUsed` in `auth/repository.go` is a single `UPDATE ... WHERE is_used = false`, so of two requests with the same token only one gets a new one. A token that was used before means that somebody copied it, and `RevokeByFamilyID` ends every token that descends from the same login.

Two tabs of one browser also send the same token twice, when both wake up in the same second. The browser prevents most of that: `api.config.ts` refreshes inside a lock from the Web Locks API, which all tabs of a site share. For the rest, `reuseGrace` in `auth/entity.go` allows ten seconds. A second use within that time is refused, but the session goes on.

## Frontend State Architecture

Roughly the inverse of the backend:

- **TanStack Query v5** — REST. Owns the snapshot fetch, the `/v1/intel/*` historical queries, and any user-action mutations (create rule, delete channel).
- **Zustand stores** — live state. One store per topic family: `prices`, `ticker`, `cve`, `kev`, `bgpHijack`, `outage`, `earthquake`, `ransomware`, `news`, `latest`, `freshness`, `globeEvents`, `heartbeat`, `ui`.
- **Component selectors** — components subscribe to specific store slices via Zustand's selector pattern, so a CVE update does not re-render the BTC panel.

A list panel gets rows from two places: REST on page load and every five minutes, and the WebSocket in between. The list stores come from one factory, `createFeedStore` in `stores/feed.ts`, which sorts by the time of the item itself. A full store drops the rows that have neither changed nor arrived for the longest time. The order of arrival never decides where a row stands, so a list can be loaded again at any time.

A dashboard is a page that stays open for weeks, and in that time rows also disappear. Two earthquakes turn out to be one, or a restart changes the source of the outages. No event says so, but the row is missing in the next list, and then the store drops it. There are two exceptions. A list can be a little older than an event that has just arrived, so that event stays. And a list that was cut off at its limit says nothing about what is older than its last row. That is why a CVE from last week, whose score has risen today, does not disappear again after five minutes.

The WebSocket message handler is a single dispatch table, `HANDLERS` in `pages/dashboard/lifecycle.ts`, that routes incoming `{ch, data}` envelopes into the right store. Its keys are also the topics the socket subscribes to. Adding a new feed on the backend requires adding one entry to this table and one new Zustand store.

The globe (`pages/globe/Globe.tsx`) is the heaviest component. It draws one point per earthquake, per affected country and for the ISS with `react-globe.gl`. `useGlobePoints` in `globeLayers.ts` derives the points from the stores that the panels fill, so the globe is complete as soon as the panels are. All points of a country stand in the same place. So the flatter a type is, the wider it is, and a country with several of them looks like a small tower. Each type has a lifetime: a day for earthquakes, victims, hijacks and scan sources, a week for outages that have not ended, 15 minutes for the ISS.

## Failure Modes the Architecture Survives

| Failure | Effect | Recovery |
|---|---|---|
| Single feed goes down (e.g., USGS 502) | That collector logs error, `RecordError`. After two missed polls the dashboard marks that panel as stale. Other panels unaffected. | Next tick succeeds, freshness recovers. |
| Redis goes down | The snapshot and every request with a token are answered with 500. WS and the intel endpoints still work. Alerts go out, with cooldowns in memory. Nobody is logged out, because a failed token check is not reported as an invalid token. | The browser asks for the snapshot again every 10 seconds. |
| Redis hangs | Open dashboards get every event as usual, and an alert waits two seconds at most. New requests take several seconds, because the rate limiter asks Redis first. | Within seconds after Redis answers, the snapshot has the last event of every topic. |
| Postgres goes down | Collectors that compare an answer with stored rows log errors and send nothing. Prices, space weather, scan data and the ISS position do not depend on stored rows and go on. The intel endpoints answer 500. | Postgres reconnects, collectors resume on next tick and announce what is new. |
| A provider changes the format of its page or feed | The client finds nothing to show, or nothing with the fields that the page needs, which counts as a failed poll. After two of them the dashboard marks the feed as stale. What is stored stays on the page. | Somebody has to adapt the client. |
| A provider only repeats old data | The poll counts as failed, and what is stored stays on the page. After two such polls the dashboard marks the feed as stale. The answers of Cloudflare Radar do not show it. | The next answer that is recent enough counts as a success again. |
| An upstream refuses requests (429) | Calls to that upstream fail at once until the time it named, or for five minutes if it named none. Other collectors are unaffected. If it is a service that describes addresses, the scan data goes out without what it would have said. | The client asks again after that time, or after an hour if it was longer. |
| Bus channel full | `Emit` drops the event, increments counter. Snapshot misses one update. | Next event for that topic overwrites in snapshot. |
| WS subscriber stalls | Hub closes them with `StatusPolicyViolation`. | Browser reconnects, gets fresh snapshot, continues. |
| Process killed mid-write | `errgroup.Wait()` blocks shutdown until in-flight work finishes (within `ShutdownTimeout`). | Restart picks up where it left off, no data loss for durable tables. |

The system is **not** designed to survive losing the host. There is no replication, no leader election, no quorum. It is a single-binary single-host dashboard. If you need HA, you put a second instance behind a load balancer with its own Postgres replica and accept that the two instances will see slightly different live states (because Coinbase WS ticks arrive at different moments). For the original use case — one operator, one screen, one box — that complexity is the wrong trade.

## Where To Go Next

Continue to [03-IMPLEMENTATION.md](03-IMPLEMENTATION.md) for the actual code walkthrough across collectors, bus, ws, alerts, snapshot, and frontend wiring.
