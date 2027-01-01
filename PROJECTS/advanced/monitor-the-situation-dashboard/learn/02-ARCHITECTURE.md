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

The orchestration is one goroutine per job, in three stages. Each stage is an `errgroup.Group` with a context of its own (`cmd/api/stages.go`):

```go
background := newPipeline(eventBus, snapPersister, alertsEngine)
collectors := background.collectors
collectors.run(beat.Run)

if cfg.Collectors.DShield.Enabled {
    coll := dshield.NewCollector(dshield.CollectorConfig{...})
    collectors.run(coll.Run)
}
// ... ten more collectors ...

failure := serveUntilStopped(
    ctx, srv, drainDelay+cfg.Server.ShutdownTimeout,
    background.inOrder()...,
)
```

`newPipeline` starts the bus in the second stage, and the writer of the snapshot and the alerts in the third. `serveUntilStopped` starts the HTTP server and gives you two guarantees:

1. **Nothing breaks in silence**. A feed that is down is no reason to stop. Its collector records the error and tries again later. But if a goroutine ends with an error, or if the HTTP server cannot use its port, the whole process stops with that error, and Docker starts it again. A backend that went on without its event bus would answer every health check, while no browser gets an event any more.
2. **What is on its way arrives**. On SIGINT or SIGTERM, the stages end one after the other. The collectors stop first, so nothing new comes in. Then the bus hands over what is still in its buffer. At last the snapshot is written and the alerts that are due go out. If all of them stopped at once, an alert could be left in a channel that nobody reads any more. Meanwhile the health checks answer 503 for five seconds, so that a load balancer can send new requests elsewhere, and then the running requests may finish. All of it may take five seconds more than `server.shutdown_timeout`, which makes 20. A second signal ends the process at once.

The cost of this design: you cannot horizontally scale a single user's view across multiple processes (there is no shared bus). The benefit: zero distributed-systems failure modes for ~99% of deployments. **If you ever want multi-process, replacing `bus.Bus` with NATS JetStream is the first step, but not the only one.** One process also keeps other things to itself, such as the queues for changes to a Telegram bot and, in a container, the key that signs the access tokens. The [challenge about the bus](04-CHALLENGES.md#replace-the-in-process-bus-with-nats-jetstream) lists them.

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
- **Subscribers are separate from broadcast**. The alerts engine subscribes through `Bus.Subscribe()` which returns a 256-buffered channel. Slow alert evaluation does not back up the bus; events are dropped at the subscriber boundary instead, and the log says once a minute how many.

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

- **CVE** has no fixed window. Each poll asks NVD for everything since the newest change in the database, so a failed poll or a restart leaves no gap. The same rule could also stop the feed. If a single CVE without a date failed the poll, the next poll would ask for that CVE again, and nothing newer would arrive until NVD repairs it. So `readCVE` checks each CVE by itself. Those that cannot be used are left out, with one line in the log for all of a page. A CVE whose change is dated in the future cannot be used either. As the newest change in the database, it would stop the feed without any error, because there would be nothing left to ask for. So `NewestChange` in `cve/repo.go` only looks at dates that have passed.
- **DShield** merges three endpoints into one snapshot and looks up each source address for the globe. `client.go` translates the list of sources into the fields that the page and the alert rules use, and leaves out addresses that have not been seen since yesterday. DShield itself knows the country in which the network is registered. With a key, AbuseIPDB says where the address is instead, and GreyNoise adds what kind of scanner it is. A free GreyNoise account has 50 lookups a week, and the same addresses come up every hour, so `enrich.Cached` keeps each answer in Redis for a week. That includes the answer that a service does not know the address.
- **IODA** lists the countries where fewer networks than usual answer a ping. The collector takes from the list only where to look and since when. Whether there was an outage, how deep it got and when it was over, it reads from the signals of the country, because [the list is often wrong about all three](01-CONCEPTS.md#internet-outages-what-counts-as-one). A poll makes five requests: two for the list, because an entry that stays open hides the drops after it, and three to see whether the pings, the searches and the routes are up to date. Each country with an outage that is not over, or with a drop that is open or has ended in the last hours, takes one more. A new outage takes up to two more, until the searches or the routes confirm it and it is stored. Only the first poll of all looks back four weeks. A country whose signal IODA does not deliver makes the poll fail, but not if its last drop was over long ago.
- **Cloudflare Radar** reports outages too, and names their causes. If there is a token for it, `config.Load` turns IODA off. Both collectors give their outages to `outage.Tracker`, which stores them and announces each when it begins and when it is over. The table remembers the source, and `/v1/intel/outages` only lists the one in use, or the same outage would show up twice after a change.
- **Ransomware** reads the RSS feed of ransomware.live, whose terms may count more than one poll in 30 minutes as a breach. So the collector reserves the next 30 minutes in Redis (`Slot` in `internal/ratelimit`) before each request. While they last, it sends no other, even if the request failed or the backend was restarted. The terms also forbid passing on the records. `Victim` in `ransomware/client.go` therefore only has the four fields that the page shows, and everything that leaves the backend is made from it: the events, the snapshot, `/v1/intel/ransomware` and the alerts.
- **GDELT** publishes a file with the articles in English and their themes every quarter of an hour. The collector counts all articles and those about each theme, keeps the counts in `gdelt_counts`, and `ZScore` in `gdelt/baseline.go` compares them with those of the 24 hours before. A spike needs an unusual number of articles about a theme and an unusual share of all articles. With the number alone, a Monday morning is a spike for almost every theme, because less is published on Sunday. With the share alone, a war becomes one at the weekend, when there is less other news. Most files have about 3 MB, but the largest one so far has 51 MB, and 155 MB unpacked. `gdelt/client.go` limits the size before and after unpacking, because a zip file can be a thousand times larger inside. Both limits are about twice as high as the largest file. The backend has 1 GB of memory, so only the archive is kept there, and the articles are counted while they are unpacked. Many files come late, and often it is not GDELT that is late. When somebody asks for a file before it is there, the cache in front of GDELT remembers the 404 and gives it to everybody for an hour. So a poll also reads what is missing from the last hour and a half. If files are missing from the day before, because the backend is new or was down for hours, `fillBaseline` reads up to eight of them with each poll. One that is refused does not hold up the others.
- **USGS** changes the ID of an earthquake when another network takes over. The feed then lists all of its IDs, and the collector stays with the one it has stored. Otherwise the page and the alert rules would take it for a second earthquake.
- **Wikipedia** polls a page whose headlines are edited all the time. Each has several links, and the one in bold names the article that the news is about. A death toll that rises is not another piece of news, so the stored headline gets the new text and keeps its ID, its time and its place in the list. The same goes for a headline that gets another article in bold. The page and the alert rules tell headlines apart by the ID. An article that was gone and comes back with another headline is news again. `StoreRevision` in `wikipedia/repo.go` compares the page with the revision before it, in a single statement. The page does not say how old it is, so each poll also asks for the time of the revision (`FetchEditTime`).
- **Coinbase** is a persistent WebSocket, not a poller. The `coinbase` package decomposes into `client` (raw WS), `readloop` (frame-by-frame read with sequencer), `aggregator` (tick → minute bar), `reconnect` (exponential backoff that starts over after a session of a minute or more), and `collector` (orchestration). A price message that lacks a field or is older than five minutes ends the session and counts as a failure. The next session begins with the current prices. Only the minute bars are stored. The open bar belongs to the collector and not to the session, so a lost connection does not cut it in two. When the backend stops, the open bar is stored as well, and the rest of its minute is added to it after the restart. The terms of Coinbase do not allow you to show its prices to others. If `COINBASE_ENABLED` is `false`, the collector does not start, the last prices are deleted from the snapshot, and the page leaves out the two panels.
- **ISS** has two cadences: `PositionInterval` (10s) for the position from `wheretheiss.at`, which is what the globe and the panel show, and `TLEInterval` (24h) for the orbital element set from CelesTrak. The elements are only kept in Redis. CelesTrak blocks clients that download the same elements again and again, so the collector reserves its requests in the same way as the one for ransomware. A download that fails is not repeated before the next day. So the orbit has a state of its own, `iss_orbit`, or the next position would hide the error ten seconds later. `propagator.go` can compute positions from the elements, but nothing calls it yet.
- **SWPC** has both a fast (1m) and slow (3h) cadence. Kp index updates every 3h; magnetometer Bz updates every minute. One collector handles both, and every event carries the last value of each. When a NOAA feed stops, its last file stays there and is still served with the status 200. So a value that is too old for a working feed is left out and makes the poll an error, and the page shows a dash instead of a reading from hours ago. While there is no current Kp, the collector asks for it every minute. The class of a flare is [cut off after the first decimal and not rounded](https://data.ngdc.noaa.gov/platforms/solar-space-observing-satellites/goes/goes16/l2/docs/GOES-R_XRS_L2_Data_Users_Guide.pdf), so 4.19e-5 W/m² is M4.1. With a rounded class, about half of all readings would be a tenth too high, and just below the limit of the next class the page would show an M10.0, which does not exist.

Every collector that polls uses the HTTP client from `internal/httpx`. It retries a failed request for up to a minute. Only the requests to CelesTrak and ransomware.live get a single attempt (`httpx.OneAttempt`). If an upstream answers 429 and names a longer wait, sleeping would freeze the collector for hours. So the client returns an error at once and does not send another request until that time, or for at most an hour. If the answer names no time, the client waits for five minutes, which is what DShield asks for. If five requests in a row get no answer at all, a circuit breaker opens, and calls fail at once for a minute or two. Every request also names the size of the largest answer it accepts, which is 16 MiB for the earthquakes and 64 KiB for a single address. A larger answer is an error (`ErrTooLarge`), so a broken provider cannot fill the memory of the backend.

The lookups of single addresses at DShield, AbuseIPDB and GreyNoise have stricter limits. A poll can need dozens of them, one after the other, and what it still has to announce waits for them. So a lookup is retried for two seconds at most, and after three requests without an answer the service is left alone for five minutes. A hijack whose lookup fails is announced without the country and the provider of its prefix. The next polls try again until there is an answer, and store what it says.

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

**Postgres** holds everything that needs to be queryable historically: CVEs, KEV entries, earthquakes, ransomware victims, BTC/ETH minute bars, outage events, BGP hijacks, DShield snapshots, world events, the article counts of GDELT, alert rule definitions, alert fire history. It also holds what must not get lost: user accounts, the hashes of their refresh tokens, and notification channel configs.

Some of these tables grow whether anything happens or not. `internal/retention` runs next to the collectors. Once an hour it deletes minute bars, DShield snapshots, GDELT counts and alert history that are older than 90 days, and refresh tokens a day after they expire.

Redis is the hot path. Postgres is the cold path. The two never depend on each other for correctness; if Redis is down, a new browser gets no snapshot, but the `intel` REST endpoints (`/v1/intel/cves`, `/v1/intel/kev`, etc.) still work against Postgres directly, and so does everything that needs a login.

The Postgres schema uses BRIN on every time column and B-tree on primary keys plus a few selective indexes (severity+lastmod and published for CVE, mag+occurred for earthquakes, confidence+detected for hijacks). All payload columns are `jsonb` because schemas evolve faster than migrations.

## The Alert Engine

The alert engine is an in-process consumer subscribed to the bus. Per event, it looks up rules indexed by topic, evaluates each rule's CEL predicate against the payload, and if matching, dispatches to the user's configured channels.

Indexed by topic so the hot path is `O(rules-for-this-topic)` not `O(all-rules)`, and by user within a topic:

```go
type ruleIndex map[events.Topic]map[string][]compiledRule

e.rules.Store(&index)  // atomic.Pointer[ruleIndex]
```

The pointer swap means rule reloads (every 30s) are lock-free for the eval path. Refresh just compiles every rule's CEL predicate into a `cel.Program` and atomically swaps the index. Only after a start do the events have to wait, until the rules have been loaded for the first time. The feeds start in the same moment, and the first thing they report is what has happened while the backend was down.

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

A Telegram bot gets no alerts before it is linked to a chat. Its owner sends it the code from the settings page, and the bot answers that the chat is linked. The backend sends no request for that. Telegram has just called it with the message, and [the answer to such a call may contain what the bot says](https://core.telegram.org/bots/api#making-requests-when-getting-updates) (`replyInTheChat` in `notifications/handler.go`). A request of its own could hang or fail.

CEL was chosen over a custom DSL or Lua. Reasons: it is sandboxed by design (no syscalls, no I/O), has a tiny Go binary footprint, and predicate authoring is familiar to anyone who has used IAM conditions, Cloud Armor rules, or Envoy filters.

Sandboxed does not mean cheap. Loops can be nested, and twelve levels of `[0,1,...,9].all(v, ...)` in a short predicate are 10^12 steps. `predicate.go` refuses loops nested deeper than two and leaves out `matches()`, because a regular expression cannot be interrupted. Every evaluation has a cost limit and a 50 millisecond timeout. The API compiles a predicate before it stores the rule, so a broken one is answered with 400 instead of never firing.

## Auth Pipeline

The auth flow is conventional: a short-lived ES256 JWT, and a refresh token that works once.

```
1. POST /v1/auth/register
   → Argon2id(password) → users.password_hash
   → seed default alert rules
   → JSON body with the account, no token: the session begins with a login

2. POST /v1/auth/login
   → verify Argon2id
   → seed the default alert rules that the account has not been offered yet
   → mint access_token (15m, ES256, kid in header, session in sid)
     → JSON body
   → mint refresh token (7d, random, only its SHA-256 hash in Postgres)
   → cookie: HttpOnly, SameSite=Strict, only for /api/v1/auth, and Secure in
     production

3. Every authenticated request
   → middleware.Authenticator(verifier)
   → verifier checks the ES256 signature, the issuer, the audience, the type
     and the expiry
   → verifier asks Postgres whether the session is over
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

The 15 minutes and the seven days are the defaults of `jwt` in `config.yaml`. The tokens, the answers and the cookie follow what is set there.

The token does not contain the role. A token stays valid for 15 minutes, and a role written into it would be valid just as long: a demoted admin could use the rest of that time to promote themselves again. So the verifier loads the account for every request and takes the role from there.

For the same reason, the end of a session does not wait until its access token has expired. A session is one login. Every refresh continues it, so all of its refresh tokens have the same `family_id`, and the access token carries that ID as well. A session can end by a logout, in the list of sessions, with a new password, or because its refresh token was copied. The next request of that device then gets a 401. The sessions are in Postgres, which has to answer for the account anyway, so a Redis that is down logs nobody out. `GET /v1/auth/sessions` lists one row for each login, and `DELETE /v1/auth/sessions/{id}` ends it.

Requests can also overlap. Somebody who knows your old password may have a login under way at the moment in which you change it. So `Create` in `auth/repository.go` only stores a refresh token if the account still has the `token_version` that the login has read, and `ReplacePassword` raises that version before it revokes what is stored. For the same reason, a second new password or a new email address comes to nothing if it is still under way with the old password. A refresh that overlaps with the end of its session does not save the session either, because a session is over as soon as one of its tokens is revoked. And admins who change their name at the moment in which they lose their role must not write the old role back. So `Update` in `user/repository.go` only writes the fields that were sent. `Update` in `alerts/repository.go` does the same for two tabs that change one alert rule.

A limit needs more than that. An account can have 25 alert rules. Two requests that both count 24 of them would both add one, and restoring the default rules in two tabs would store each of them twice. So whatever adds rules there first takes the row of the account (`FOR NO KEY UPDATE` in `addRules`). The second request waits at that row, and then it counts the rule of the first one too. It counts in a statement of its own, because in Postgres a statement sees what was stored when it began, not what came while it was waiting.

A login adds rules too. An update can bring a new default rule, so each login offers the account those that it has not been offered yet. The names of the others are in the table `alert_rule_seeds`. Without it, a rule that its owner has removed would come back with the next login. The button that restores missing default rules notes them there as well. If the new rules do not all fit into the 25, none of them is added, and the next login tries again.

A request that waits for another service overlaps with others for as long as the answer takes. When you register or remove a Telegram bot, the backend also tells Telegram, which can take ten seconds. Suppose you remove a bot and register it again while the removal is still under way. If the registration reaches Telegram first, the removal then deletes the webhook that was just set. The page shows a code for the bot, but Telegram calls nobody, so the bot never hears it. Setting the webhook a second time afterwards can fail as well, because Telegram only accepts one new webhook per second for each bot. So the changes that a user makes to their bot take turns (`turns.go` in `notifications`). They also keep their order. Suppose you register a bot with a typo in its token, remove it, and register the right one, while Telegram is slow. If the last two went in any order, the removal could come last, and no bot would be left. A request waits until those before it are done, but not longer than its own time. The queues are in the memory of the backend, so they only hold within one process. Two of them would need a lock that both can see, such as an advisory lock in Postgres.

A request can also be cut off in the middle, when its time is over (see [Postgres hangs](#failure-modes-the-architecture-survives)) or its client leaves. A new password changes the account and then every refresh token. If only the first of that happened, a thief would stay logged in, and the owner would read that the change has failed. So both are one transaction, and so are the two steps of a refresh. All of these transactions begin with the row of the account. A refresh that began with its token could wait for the account, while a new password has the account and waits for that token. Postgres would then have to end one of the two.

No transaction covers Postgres and Telegram together. So a change to a bot goes on when you close the page (`RunToEnd` in `middleware/deadline.go`). If it stopped halfway, the bot would be gone here, and with it the token that is needed to delete its webhook at Telegram. When another bot replaces the first, that webhook has to go as well. But a bot has only one webhook, and somebody else may use the same bot in another account. So the backend first asks Telegram which webhook the bot has, and only deletes its own. Between the question and the deletion, the other account could register the bot again. That is why the calls that change the webhook of one bot take turns as well. A webhook can still be left over, because Telegram cannot be reached at that moment or because somebody deletes their whole account. The next message to that bot is then answered with 410, and when Telegram has got nothing else for 23 hours, it [deletes the webhook itself](https://github.com/tdlib/telegram-bot-api/blob/master/telegram-bot-api/WebhookActor.cpp).

Nothing a visitor can send makes an account an admin. An email address in a registration proves nothing, because nobody has shown that they own it. The first admin comes from the command line: `just create-admin you@example.com` runs the backend binary with `-create-admin`, which sets the role and a new password and ends all sessions of that account. Admins can then promote others.

The signing key lives at `cfg.JWT.PrivateKeyPath`. If missing on boot, `ensureJWTKey` generates a fresh ES256 key there. The public key is computed from it and exposed at `/.well-known/jwks.json` so any external service can verify dashboard tokens without trusting the dashboard's filesystem. Such a service only sees the signature and the expiry. It cannot know that a session is over, so there a token is good until it expires.

In production `keys/` is part of the container, so `just redeploy` starts with a new key. Nobody is logged out by this. The access tokens that are still around become invalid, and each browser gets a new one with its refresh token, which does not depend on the key. If other services verify the tokens, keep the key: mount a directory that the user of the container (UID 65532) can write to, and point `JWT_PRIVATE_KEY_PATH` at a file in it.

Refresh tokens are rotated on every use. `Rotate` in `auth/repository.go` stores the next token and marks the last one with an `UPDATE ... WHERE is_used = false`, so of two requests with the same token only one gets a new one. A token that was used before means that somebody copied it. `endCopiedSession` in `auth/service.go` then ends the session, for the thief as well as for the owner, who has to log in again.

Two tabs of one browser also send the same token twice, when both wake up in the same second. The browser prevents most of that: `api.config.ts` refreshes inside a lock from the Web Locks API, which all tabs of a site share. For the rest, `reuseGrace` in `auth/entity.go` allows ten seconds. A second use within that time is refused, but the session goes on.

## Frontend State Architecture

Roughly the inverse of the backend:

- **TanStack Query v5** — REST. Owns the snapshot fetch, the `/v1/intel/*` historical queries, and any user-action mutations (create rule, delete channel).
- **Zustand stores** — live state. One store per topic family: `prices`, `ticker`, `cve`, `kev`, `bgpHijack`, `outage`, `earthquake`, `ransomware`, `news`, `latest`, `globeEvents`, `heartbeat`, `ui`.
- **Component selectors** — components subscribe to specific store slices via Zustand's selector pattern, so a CVE update does not re-render the BTC panel.

A list panel gets rows from two places: REST on page load and every five minutes, and the WebSocket in between. The list stores come from one factory, `createFeedStore` in `stores/feed.ts`, which sorts by the time of the item itself. A full store drops the rows that have neither changed nor arrived for the longest time. The order of arrival never decides where a row stands, so a list can be loaded again at any time.

A dashboard is a page that stays open for weeks, and in that time rows also disappear. Two earthquakes turn out to be one, or a restart changes the source of the outages. No event says so, but the row is missing in the next list, and then the store drops it. There are two exceptions. A list can be a little older than an event that has just arrived, so that event stays. And a list that was cut off at its limit says nothing about what is older than its last row. That is why a CVE from last week, whose score has risen today, does not disappear again after five minutes.

The WebSocket message handler is a single dispatch table, `HANDLERS` in `pages/dashboard/lifecycle.ts`, that routes incoming `{ch, data}` envelopes into the right store. Its keys are also the topics the socket subscribes to. Adding a new feed on the backend requires adding one entry to this table and one new Zustand store.

The globe (`pages/globe/Globe.tsx`) is the heaviest component. It draws one point per earthquake, per affected country and for the ISS with `react-globe.gl`. `useGlobePoints` in `globeLayers.ts` derives the points from the stores that the panels fill, so the globe is complete as soon as the panels are. All points of a country stand in the same place. So the flatter a type is, the wider it is, and a country with several of them looks like a small tower. Each type has a lifetime: a day for earthquakes, victims, hijacks and scan sources, a week for outages that have not ended, 15 minutes for the ISS.

## Failure Modes the Architecture Survives

| Failure | Effect | Recovery |
|---|---|---|
| Single feed goes down (e.g., USGS 502) | That collector logs error, `RecordError`. After two missed polls the dashboard marks that panel as stale. Other panels unaffected. | Next tick succeeds, freshness recovers. |
| Redis goes down | The snapshot is answered with 500, so a new browser waits for the next events. WS, the intel endpoints and every request with a token still work. Requests are counted in memory, and alerts go out, with cooldowns in memory. | The browser asks for the snapshot again every 10 seconds. |
| Redis hangs | The same as when it is down, but whoever asks it waits first. The rate limiter gives it a second (`RedisDeadline` in `core/redis.go`), so every request takes a second longer, and an alert waits two at most. The snapshot is answered with 503. Open dashboards get every event as usual. | Within seconds after Redis answers, the snapshot has the last event of every topic. |
| Postgres goes down | Collectors that compare an answer with stored rows log errors and send nothing. Prices, space weather, scan data and the ISS position do not depend on stored rows and go on. The intel endpoints answer 500, and so does every request with a token. Nobody is logged out, because a failed token check is not reported as an invalid token. | Postgres reconnects, collectors resume on next tick and announce what is new. |
| Postgres hangs | A request that needs it gets a 503 after 12 seconds. If that cuts off a new password or a refresh, nothing has changed, unless its commit has begun and goes through later. Then the new password counts in spite of the 503, and a browser that was just renewing its token has to log in again. Nobody else is logged out. The prices, the space weather and the ISS position go on, because their collectors give up after five seconds when they record a poll. The other collectors and the alerts wait. A backend that is started meanwhile also ends after five seconds, with an error, and Docker starts it again. | What has waited goes on as soon as Postgres answers. |
| A provider changes the format of its page or feed | The client finds nothing to show, or nothing with the fields that the page needs, which counts as a failed poll. After two of them the dashboard marks the feed as stale. What is stored stays on the page. | Somebody has to adapt the client. |
| A provider only repeats old data | The poll counts as failed, and what is stored stays on the page. After two such polls the dashboard marks the feed as stale. The answers of Cloudflare Radar do not show it. | The next answer that is recent enough counts as a success again. |
| An upstream refuses requests (429) | Calls to that upstream fail at once until the time it named, or for five minutes if it named none. Other collectors are unaffected. If it is a service that describes addresses, the scan data goes out without what it would have said. | The client asks again after that time, or after an hour if it was longer. |
| Bus channel full | `Emit` drops the event, increments counter. Snapshot misses one update. | Next event for that topic overwrites in snapshot. |
| Alert engine falls behind | It misses events, and nothing else waits for it. The log says once a minute how many it has missed. | It goes on with the next event. |
| WS subscriber stalls | Hub closes them with `StatusPolicyViolation`. | Browser reconnects, gets fresh snapshot, continues. |
| A goroutine or the HTTP server fails | The process stops with that error, in the order of the stages. | Docker starts it again. |
| Backend is stopped or updated | Collectors, bus, snapshot and alerts end one after the other and finish what they hold, within 20 seconds. If a webhook does not answer in that time, the alert history says which alerts did not go out. | Browsers reconnect and load what they have missed. |
| Process is killed | What was only in memory is lost, such as an alert that was about to go out. | Restart picks up where it left off, no data loss for durable tables. |

A database that hangs is worse for a visitor than one that is gone. A Postgres that is gone refuses the connection, and the answer is there at once. One that hangs says nothing, so a query without a deadline waits until somebody else gives up. That is why a route that needs one of the databases has 12 seconds at most (`server.request_timeout`). `Deadline` in `middleware/deadline.go` puts them into the context of the request. When they are over, the driver gives up the query and asks Postgres to cancel it. A `statement_timeout` would not replace this: a Postgres that hangs does not look at its own clock either, and one that works would also stop a long migration. The deadline also ends the wait for a password check. Only four passwords are hashed at a time (`argonKey` in `core/security.go`), so many logins at once have to queue. The WebSocket has no deadline, because it is meant to stay open.

The 12 seconds have to fit between others. A message to Telegram may take 10, and the page stops waiting after 15, long before nginx does after 30. The status is 503 and not 504, because Cloudflare replaces a 502 or a 504 with a page of its own. For the same reason, a test message that does not arrive at its channel is answered with 424, or nobody would see why.

The system is **not** designed to survive losing the host. There is no replication, no leader election, no quorum. It is a single-binary single-host dashboard. If you need HA for what everybody may see, you put a second installation on another host, with its own Postgres and Redis, behind the same load balancer. The two see slightly different live states (because Coinbase WS ticks arrive at different moments), and they share nothing, so an account with its alert rules and channels only exists where it was created. For the original use case — one operator, one screen, one box — that complexity is the wrong trade.

## Where To Go Next

Continue to [03-IMPLEMENTATION.md](03-IMPLEMENTATION.md) for the actual code walkthrough across collectors, bus, ws, alerts, snapshot, and frontend wiring.
