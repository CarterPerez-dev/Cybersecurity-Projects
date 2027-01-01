<!--
©AngelaMos | 2026
03-IMPLEMENTATION.md
-->

# Implementation

This is the code-level walkthrough. It is organized by concern, not by file. We follow the path of one event from external API to a pixel on the globe, then loop back to cover the cross-cutting code.

All snippets are excerpts from the actual code. Snippets are intentionally not annotated with line numbers — formatting and small refactors invalidate line numbers in days, and the package + function name is enough to find any block again with `grep`.

## The Event Type

Everything in the system funnels through `events.Event`. It is deliberately tiny.

```go
// internal/events/event.go
package events

import "time"

type Event struct {
    Topic     Topic     `json:"topic"`
    Timestamp time.Time `json:"timestamp"`
    Source    string    `json:"source"`
    Payload   any       `json:"payload"`
}
```

`Payload any` is the interesting choice. We could have made it a sealed union of typed payloads, one per topic. We chose not to. The reasons:

- **Heterogeneous payload shapes.** A KEV add is a single CVE ID with a date. A DShield snapshot is a fused blob from three endpoints. A Coinbase tick is a price plus volume. Forcing them into one Go type tree adds zero runtime safety because the consumers (snapshot store, ws hub, alerts engine) all immediately re-marshal to JSON.
- **The bus is the only typed boundary on the producer side.** Every collector packs its own payload as `json.RawMessage` before emitting, so the JSON shape is committed at the collector. Subscribers pay one `json.Unmarshal` if they need fields.

The trade is real: a typo in a payload field name in a collector will not be caught at compile time. We mitigate with golden-file tests under each collector's `testdata/` directory.

## The Topic Enum

```go
// internal/events/topic.go
type Topic string

const (
    TopicHeartbeat        Topic = "heartbeat"
    TopicScanFirehose     Topic = "scan_firehose"
    TopicInternetOutage   Topic = "internet_outage"
    TopicBGPHijack        Topic = "bgp_hijack"
    TopicCVENew           Topic = "cve_new"
    TopicKEVAdded         Topic = "kev_added"
    TopicRansomwareVictim Topic = "ransomware_victim"
    TopicCoinbasePrice    Topic = "coinbase_price"
    TopicEarthquake       Topic = "earthquake"
    TopicSpaceWeather     Topic = "space_weather"
    TopicWikipediaITN     Topic = "wiki_itn"
    TopicGDELTSpike       Topic = "gdelt_spike"
    TopicISSPosition      Topic = "iss_position"
)

func (t Topic) IsValid() bool { return slices.Contains(AllTopics(), t) }

func AllTopics() []Topic { ... }
```

`AllTopics` is the one list of all topics, and a client that connects without naming any gets all of them. `IsValid` looks a topic up in that list. The WebSocket handler uses it to whitelist the `?topics=` query parameter, and the alert API to refuse a rule that could never fire. Adding a feed means adding one constant and one entry in `AllTopics`. Then a collector emits with the new topic and the WS layer picks it up automatically. The page only asks for topics that it has a handler for, so `HANDLERS` in `pages/dashboard/lifecycle.ts` needs an entry too.

## The Bus

`internal/bus/bus.go` is the spine.

```go
type Bus struct {
    ch          chan events.Event
    persister   Persister
    broadcaster Broadcaster
    logger      *slog.Logger
    dropped     atomic.Uint64

    subsMu      sync.RWMutex
    subscribers []chan events.Event
    subDropped  atomic.Uint64
}

func (b *Bus) Emit(ev events.Event) {
    select {
    case b.ch <- ev:
    default:
        b.dropped.Add(1)
        b.logger.Warn("event bus full, dropped", "topic", ev.Topic, "source", ev.Source)
    }
}
```

`Emit` is the producer-side API. The `select` with a `default` makes it non-blocking — if the buffer is full, we drop and increment the counter rather than block the calling collector goroutine.

The drain side, in `Run`, is the consumer:

```go
func (b *Bus) Run(ctx context.Context) error {
    defer b.closeSubscribers()
    report := time.NewTicker(dropReportInterval)
    defer report.Stop()
    reported := uint64(0)
    for {
        select {
        case <-ctx.Done():
            b.deliverWaiting()
            b.reportDrops(reported)
            return ctx.Err()
        case ev := <-b.ch:
            b.deliver(ev)
        case <-report.C:
            reported = b.reportDrops(reported)
        }
    }
}
...
func (b *Bus) deliver(ev events.Event) {
    payload, err := json.Marshal(ev.Payload)
    if err != nil {
        b.logger.Error("marshal payload failed", "err", err, "topic", ev.Topic)
        return
    }
    if b.persister != nil {
        b.persister.Save(ev.Topic, payload)
    }
    if b.broadcaster != nil {
        b.broadcaster.Broadcast(string(ev.Topic), payload)
    }
    b.fanout(ev)
}
```

What matters here is that none of the three steps of `deliver` waits for anybody. `Save` puts the payload into a map, and `Broadcast` and `fanout` skip a channel that is full. The loop delivers one event after the other, so a single `SET` to a Redis that hangs would hold up every browser and every alert rule. That is why `Save` in the interface `Persister` (`bus/persister.go`) takes no context and returns no error: it must not do anything that could take time or fail.

`fanout` is the second drop site:

```go
func (b *Bus) fanout(ev events.Event) {
    b.subsMu.RLock()
    subs := b.subscribers
    b.subsMu.RUnlock()
    for _, ch := range subs {
        select {
        case ch <- ev:
        default:
            b.subDropped.Add(1)
        }
    }
}
```

A slow alerts engine cannot back up the bus. It just loses alert evaluations, which `SubscriberDroppedCount()` counts and `reportDrops` writes to the log once a minute.

When the server stops, a cancelled context does not mean "drop everything". `deliverWaiting` hands over what is still in the buffer. Then `closeSubscribers` closes the channels, which tells the alerts engine that nothing more will come. This only works in the right order: first the collectors stop, then the bus, then whatever uses its events. `serveUntilStopped` in `cmd/api/stages.go` keeps that order and allows 20 seconds for all of it. Docker would kill the container after ten, so `compose.yml` sets a `stop_grace_period` of 30.

## A Walking Tour of One Collector

Every collector has the same skeleton: poll, fetch, persist row(s), emit event(s), record state. We will use CVE because it is the most representative — pollable HTTP, dependent on a second API (EPSS), with both upsert and per-row event emission.

### CVE Collector — The Poll

```go
// internal/collectors/cve/collector.go
func (c *Collector) poll(ctx context.Context) (int64, error) {
    now := time.Now().UTC()
    newest, err := c.cfg.Repo.NewestChange(ctx, now.Add(-firstWindow))
    if err != nil { return 0, err }
    var scoresErr error
    emitted := int64(0)
    for start := newest.Add(-windowOverlap); start.Before(now); {
        end := start.Add(maxWindow)
        if end.After(now) { end = now }
        n, lookupErr, err := c.readWindow(ctx, start, end)
        emitted += n
        scoresErr = errors.Join(scoresErr, lookupErr)
        if err != nil { return emitted, errors.Join(scoresErr, err) }
        start = end
    }
    return emitted, errors.Join(scoresErr, c.checkSilence(ctx, now))
}
```

NVD answers "what changed between these two times?", so the question is where the next window starts. "Now minus the poll interval" looks right and is wrong: if one poll fails, or the backend is down for ten minutes, no later poll looks at that time again. `NewestChange` reads the newest `last_modified` from `cve_events` instead. The database itself remembers how far the collector got.

The window starts one minute before that, in case NVD adds a change with a slightly older time. An empty table means a new installation, which starts 24 hours back. After a long break the loop reads one week at a time: NVD refuses more than 120 days, and a week keeps each answer small.

A poll that finds nothing new is not an error, because NVD can be quiet for an hour or two. But an NVD that has stopped updating looks the same. So at the end, `checkSilence` asks the table for its newest change once more. If that one is more than a day old (`maxSilence`), the poll has failed.

`readWindow` makes two API calls: NVD for the CVE bodies, EPSS for the scores. They are sequential because EPSS is keyed on the CVE IDs the NVD call just returned. An EPSS error does not abort the poll — a CVE without an EPSS score is still useful, just not as well prioritized. That is why it has a return value of its own, `lookupErr`. `poll` goes on, returns it at the end, and `tick` records the poll as failed. In between, `readWindow` stores the rows:

```go
    slices.SortFunc(rows, func(a, b Row) int {
        return a.LastModified.Compare(b.LastModified)
    })
    ...
    for _, row := range rows {
        if s, ok := scores[row.CveID]; ok {
            row.EPSSScore = &s.Score
            row.EPSSPercentile = &s.Percentile
        }
        c.scores.Lock()
        stored, before, err := c.cfg.Repo.Upsert(ctx, row)
        c.scores.Unlock()
        if err != nil { return emitted, lookupErr, err }
        if isNews(stored, before) {
            c.emit(stored)
            emitted++
        }
    }
```

The order matters. The oldest change is stored first, and the first failure ends the poll. If the loop skipped a row that failed and stored the next one, the newest change in the table would be later than the missing row, and nothing would ask for it again.

Persist-then-emit, per row. What goes out is the row that `Upsert` returns, not the one that went in. The statement keeps the EPSS score a CVE already had when FIRST returned none this time, and it fills `InKEV` by looking the CVE up in `kev_entries`. So an event carries the same score and the same flag as the row from `/v1/intel/cves`.

Most of what NVD modifies in a day is not news. It adds a reference or corrects a description, in CVEs of any age, and an alert about each would bury the ones that matter. So `Upsert` also returns the rating from before, and `isNews` compares. A CVE is announced when it is stored for the first time and was published in the last 30 days, when its CVSS score changes, or when its EPSS percentile rises to 0.95.

The score comes from `PrimarySeverity` in `nvd_client.go`, which prefers CVSS 3.1, then 3.0, then 4.0. Some CVEs only have a 4.0 score, and without the last step they would count as harmless.

`RecordSuccess` updates the row of the collector in `collector_state`. `GET /v1/collectors` reads it, and the status footer shows from it how long ago the last successful poll was.

### CVE Collector — Scores That Come Later

```go
func (c *Collector) refreshScores(ctx context.Context) error {
    ids, err := c.cfg.Repo.PublishedSince(ctx, time.Now().Add(-recentAge))
    if err != nil { return err }
    scores, err := c.cfg.EPSS.LookupBatch(ctx, ids)
    if err != nil { return err }
    c.scores.Lock()
    risen, err := c.cfg.Repo.UpdateEPSS(ctx, scores, AlertPercentile)
    c.scores.Unlock()
    if err != nil { return err }
    for _, row := range risen {
        c.emit(row)
    }
    return nil
}
```

The poll asks for a score minutes after NVD published the CVE, and FIRST often has none by then. So every six hours `refreshScores` looks up everything published in the last 30 days again. `UpdateEPSS` writes all scores in one statement and returns only the CVEs whose percentile rose to 0.95 (`AlertPercentile`) with this update. Only those are emitted, so an alert rule on the percentile does not fire again every six hours.

The refresh runs in its own goroutine next to the poll. A month of CVEs takes dozens of requests, and they must not delay the next NVD poll. Both write scores and compare them with the ones before, which is what the `scores` mutex is for: at the same time, both could see the same rise and announce it twice.

The refresh can fail for hours while every poll works, because a poll looks up a few CVEs and the refresh thousands. So `keepScoresFresh` keeps the error in `refreshErr`, and only a refresh that works clears it. Until then `tick` reports it with every poll, and the refresh is tried again after five minutes instead of six hours. One broken score is not such a failure. `LookupBatch` logs it, leaves it out and returns the others. The same goes for a score that is more than four days old (`maxScoreAge`). Only if none is left is that an error, because then FIRST has probably changed the format or stopped publishing.

### DShield — Multi-Endpoint Fusion

DShield is the cleanest example of the "fuse multiple upstream endpoints into one event" pattern.

```go
// internal/collectors/dshield/collector.go
snaps, err := c.cfg.Fetcher.FetchAll(ctx) // asks 3 endpoints, one after another
...
var failed error
merged := map[string]json.RawMessage{"ts": tsRaw}
for _, s := range snaps {
    payload := s.Payload
    if s.Kind == KindTopIPs {
        enriched, eerr := c.enrichSources(ctx, payload)
        if eerr != nil {
            ...
            failed = eerr
        }
        payload = enriched
    }
    if perr := c.cfg.Persister.PutSnapshot(ctx, now, s.Kind, payload); perr != nil {
        ...
        failed = perr
    }
    merged[s.Kind] = payload
}

body, err := json.Marshal(merged)
...
c.cfg.Emitter.Emit(events.Event{
    Topic:     events.TopicScanFirehose,
    Timestamp: now,
    Source:    Name,
    Payload:   json.RawMessage(body),
})
```

The merged JSON has shape `{ts, topips, topports, dailysummary}`. The frontend's `DShieldPanel` consumes the merged blob in one render pass. The Postgres persistence is per-kind so we can query "show me top IPs from 2026-04-01" without parsing a fused blob. If a kind cannot be stored, the event goes out anyway, but the poll is recorded as an error.

The ports and the daily summary go through as DShield sends them, once `checked` has found the fields of the panel in the first entry. The sources arrive with other field names (`ip`, `count`, `attacks`) and with the day on which each of them was last seen. `sourcesSeenSince` checks that day and translates the rest:

```go
// internal/collectors/dshield/client.go
for _, s := range listed {
    if s.IP == "" || s.Reports == 0 || s.Targets == 0 || s.LastSeen < day {
        continue
    }
    sources = append(sources, RawSource{
        Rank:    len(sources) + 1,
        Source:  s.IP,
        Reports: s.Reports,
        Targets: s.Targets,
    })
}
if len(sources) == 0 {
    return nil, fmt.Errorf("no source seen since %s", day)
}
```

`day` is yesterday, so a list that DShield no longer updates is an error within two days. So is a list in another format: a field that was renamed is empty here, and the poll fails instead of filling the panel with zeros.

`enrichSources` iterates the top-IPs list, looks up each IP, and returns enriched rows with country code, classification, and threat actor name. The `Enricher` behind it is `scanSourceEnricher` in `cmd/api/main.go`. It takes the country from DShield, which needs no key. With a key it asks AbuseIPDB for the country first, and GreyNoise for the other two. `Lookup` returns what it has found, also together with an error. So a row goes out with everything that is known about it, but if the country is missing because DShield did not answer, the poll is recorded as an error.

The lookups go through `enrich.Cached`, which keeps the answer for each address in Redis for a week. The list covers 30 days, so the same scanners stay at the top of it for days, and a free GreyNoise account has only 50 lookups a week. An address that the service does not know is remembered as well. An error is not, so the next poll tries again. The poll waits for each lookup, so all three clients set `MaxRetryElapsed` to two seconds. With the minute that the feeds get, ten lookups at a service that answers everything with a 503 would delay the event by ten minutes.

### IODA — Measuring Instead of Believing

IODA has a list of countries where fewer networks than usual answer, and the [concepts chapter](01-CONCEPTS.md#internet-outages-what-counts-as-one) shows why the list alone is not good enough for an outage panel. So `readCountry` asks for the pings of the country, one number every ten minutes, and `findOutages` walks through them from the oldest to the newest:

```go
// internal/collectors/ioda/signal.go
for _, r := range pings {
    past.forgetBefore(r.At.Add(-usualSpan))
    usual := past.median()
    if current == nil && usual > 0 && !r.At.Before(since) &&
        (isDown || isHalfGone(r.Value, usual)) {
        current = &fall{start: r.At, usual: usual, lowest: usual}
        ...
    }
    if current != nil && current.isOver(r) {
        outages = append(outages, current.outage(country))
        current = nil
    }
    past.add(r)
}
```

`past` holds the readings of the two weeks before, and their median is what is usual. A fall by half begins an outage, `isOver` ends it, and the next fall is another outage. The start is part of the ID. It only depends on the signal, which IODA does not change later, so the next poll finds the same outage and not a second one. That is also why `since` is the start of the country's first drop on the list and not of its latest. A search that begins in the middle of an outage would give it another start.

The loop never looks at the clock. The newest reading is about a quarter of an hour old, so "it has been normal for an hour now" would be a guess about readings that are not there yet. If the guess is wrong, the dashboard announces the end of an outage that goes on. `isOver` therefore counts the hour from one reading to another.

Networks can also stop answering pings while everybody is online. So a new outage needs a second signal, and `isConfirmed` asks for the searches on Google first and then for the routes. `hasFallen` decides for both:

```go
// internal/collectors/ioda/confirm.go
usual := usualAt(values, r.At)
...
share := r.Value / usual
if r.At.Before(from) {
    before = append(before, share)
    level = min(1, median(before))
    continue
}
if share <= (1-minOtherFall)*level {
    return true
}
```

`usualAt` returns the median at the same time of day on the 14 days before, because searches rise and fall with the day. `level` is how the last twelve hours compared with what was usual for them. On a quiet Sunday it is below 1, and the fall has to be a tenth below that. It never goes above 1, or the end of a busy day would look like a fall.

The second signal is not there yet when the pings fall. The searches arrive more than an hour later. So "no" means "not yet", and every poll asks again until the country was read with everything there. This is also why `poll` first checks how old the newest search and the newest route of the United States are. If one of the signals stands still at IODA, the poll counts as failed, and the countries do not count as read. The first poll after it is back finds what was missed.

Which countries to read comes from `countriesToRead`. It asks IODA for two lists:

```go
// internal/collectors/ioda/collector.go
drops, err := c.cfg.Fetcher.FetchDrops(
    ctx, now.Add(-reach), now, maxOutageAge-reach)
...
news, err := c.cfg.Fetcher.FetchDrops(ctx, now.Add(-newsSpan), now, 0)
```

The last argument says how long before the window a drop may have begun, which IODA calls `extendWindow`. The first list has what went on in the last 27 days (`reach`) and began in the last 85 (`maxOutageAge`). But a drop is missing on it if it began while an older entry of the same country was open. The second list covers a day and has no extension. An entry from last week is not on it, so it cannot hide what began today.

Most countries on the list have been fine for weeks and do not have to be read with every poll. `countriesToRead` leaves out those whose last drop ended more than three hours (`maxSignalAge`) before their signals were last read. `readAt` has that time for each country, and after a restart the last successful poll from `collector_state` takes its place. With one time for all, a single country without an answer would make every poll read all of them again. `countriesToRead` then adds the countries with an outage that is stored as active, whether they are on the list or not.

### Coinbase — Persistent WebSocket

Coinbase is the only collector that does not poll. The decomposition into multiple files reflects how messy real WebSocket clients get:

- `client.go` — raw connection, `Dial`, `ReadFrame`. A ticker without a price is an error, or the page would show a price of $0. So is one that was sent more than five minutes ago (`maxTickerAge`), or an old price would look like the current one.
- `readloop.go` — frame loop. It gives every connection a sequencer of its own, because the numbers start over with each one.
- `aggregator.go` — tick-to-minute-bar OHLC.
- `reconnect.go` — exponential backoff on disconnect. The delay starts over at a second after a session that lasted a minute or more. Without that, ten ordinary disconnects in a month would be enough for a minute of frozen prices after each further one.
- `sequencer.go` — gap detection on `sequence_num`. All channels share one row of numbers, so it has to see every frame, not only the tickers. A gap is only logged. Every ticker message carries the whole price, so the next one makes up for a lost one.
- `collector.go` — orchestration.

The aggregator is the most interesting:

```go
// internal/collectors/coinbase/aggregator.go
func (a *Aggregator) Push(t Tick) (*MinuteBar, MinuteBar) {
    minute := t.TS.UTC().Truncate(time.Minute)
    cur, exists := a.open[t.Symbol]

    if !exists {
        cur = MinuteBar{Symbol: t.Symbol, Minute: minute, Open: t.Price, High: t.Price, Low: t.Price, Close: t.Price, Volume24hAtClose: t.Volume24h}
        a.open[t.Symbol] = cur
        return nil, cur
    }

    if minute.After(cur.Minute) {
        closed := cur
        cur = MinuteBar{...}  // start new minute
        a.open[t.Symbol] = cur
        return &closed, cur
    }

    // same minute, update OHLC
    if t.Price.GreaterThan(cur.High) { cur.High = t.Price }
    if t.Price.LessThan(cur.Low)     { cur.Low  = t.Price }
    cur.Close = t.Price
    cur.Volume24hAtClose = t.Volume24h
    a.open[t.Symbol] = cur
    return nil, cur
}
```

Returns `(closed, current)`. When a tick crosses a minute boundary, the previous minute is returned as `closed` and the collector persists it to `btc_eth_minute`. The ticks themselves go to the browser and are not stored. At ten a second they would fill more than 2 GB a month, and nothing in the dashboard asks for them again.

The open bars belong to the collector and not to a connection, so a reconnect does not cut a minute in two. A restart does. `Run` therefore stores the open bars before it returns, and the rest of the minute arrives as a second bar. `UpsertMinute` in `repo.go` makes one of both: it keeps the first open price, takes the higher high and the lower low, and ends with the last close.

The panels also show the change over the last hour, and two of the default alert rules wait for it to reach -5%. `recordPrice` keeps the prices of the last hour in memory, and `changePct1h` compares the newest with the oldest. Two details make sure that `1H` means an hour. The change is left out until the prices go back at least 55 minutes. And `loadPriceHistory` fills the hour from the stored minute bars at startup, so a restart does not blank the panels and the alerts for the next hour.

The volume column of the bars was renamed in migration `0005`: the original column was called `volume` and we documented "per-minute volume", but the Coinbase ticker channel only gives 24-hour rolling volume, not per-trade size. The rename to `volume_24h_at_close` makes the actual semantic visible in the schema.

### ISS — A Position and an Orbit

```go
// cmd/api/main.go
coll := iss.NewCollector(iss.CollectorConfig{
    PositionInterval: cfg.Collectors.ISS.PositionInterval,  // 10s
    TLEInterval:      cfg.Collectors.ISS.TLEInterval,       // 24h
    Fetcher:          iss.NewClient(iss.ClientConfig{}),
    TLEStore:         iss.NewTLEStore(redis.Client),
    ...
})
```

The ISS collector polls `wheretheiss.at` every 10 seconds and emits the position. That is all the dashboard shows: a point on the globe, and the coordinates, altitude and speed in the panel.

It also downloads the TLE (Two-Line Element set) from CelesTrak every 24 hours and keeps it in Redis under `iss:tle`. The poll answers "where is it now?", while a TLE describes the orbit and answers "where will it be?". `propagator.go` does the math with SGP4: `Propagate` returns the point below the station and its altitude for any time, and `LookAngles` returns where an observer on the ground has to look. Nothing calls them outside the tests yet. The challenges suggest a use: the next pass over your city.

A TLE is an old format: two lines with fixed columns, each with a checksum at its end. The library behind `propagator.go` checks nothing of this, and it ends the whole process at a number that it cannot read. So `parseTLE` in `tle.go` looks at the columns, the checksums and the date before `FetchTLE` returns the elements, and again before the library gets them.

CelesTrak blocks clients that ask for the same elements again and again. A timer of 24 hours is not enough to prevent that, because it starts over with every restart, and a backend that crashes in a loop restarts often. So `tickTLE` calls `Reserve` before each download:

```go
// internal/ratelimit/slot.go
isFree, err := s.rdb.SetNX(ctx, key, "1", interval).Result()
```

`SET NX` only succeeds if the key does not exist yet, and the key expires after the interval. As long as it is there, nothing is downloaded, even if the last request failed. The ransomware collector uses the same `Slot`. The terms of ransomware.live may count more than one request in 30 minutes as a breach, and in development the backend restarts whenever you save a Go file.

The elements themselves have no expiry. They get less accurate by the day, but old ones are better than none, and `FetchedAt` tells when they were downloaded.

The orbit has a state of its own, `iss_orbit` in `/v1/collectors`. The position is polled every ten seconds. Under one name, its next success would replace the record of a failed download that is not repeated before the next day.

## The WebSocket Hub

`internal/ws/hub.go`:

```go
const (
    defaultSubscriberBuf = 256
    defaultPingInterval  = 30 * time.Second
    defaultPingTimeout   = 10 * time.Second
    defaultWriteTimeout  = 5 * time.Second
    defaultMaxSubs       = 5000
)

func (h *Hub) Broadcast(topic events.Topic, payload []byte) {
    env, err := EncodeEnvelope(string(topic), payload)
    if err != nil {
        h.logger.Error("encode envelope", "err", err, "topic", topic)
        return
    }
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

The lock spans the whole iteration. This is fine because the iteration is fast (just a non-blocking channel send per sub) and the lock serializes against `add`/`remove`, which are the only other writers to `h.subs`. The connection close happens in a separate goroutine to avoid holding the lock through any I/O.

`defaultSubscriberBuf` decides how patient the hub is with a browser. The buffer has to hold everything that arrives while the browser does not read, for example during a garbage collection. The prices alone are up to eight messages a second, the heartbeat and the ISS add one every few seconds, and a poll can bring a burst of CVEs or ransomware victims. If the buffer took only 16 messages, two seconds of prices or one such burst would fill it. The hub would close the connection, and the page would have to connect again and reload the snapshot and all lists. So there is room for 256.

### Serve Loop

```go
// internal/ws/hub.go
func (h *Hub) Serve(ctx context.Context, c *cdrws.Conn, topics []events.Topic) error {
    sub := newSubscriber(topics, h.bufSize, func() {
        _ = c.Close(cdrws.StatusPolicyViolation, "slow consumer")
    })
    if !h.add(sub) {
        _ = c.Close(cdrws.StatusTryAgainLater, "server at capacity")
        return ErrAtCapacity
    }
    defer h.remove(sub)

    connCtx, cancelRead := context.WithCancel(ctx)
    defer cancelRead()
    go func() {
        for {
            if _, _, err := c.Read(connCtx); err != nil {
                cancelRead()
                return
            }
        }
    }()
    pingT := time.NewTicker(h.pingInterval)
    defer pingT.Stop()

    for {
        select {
        case msg := <-sub.msgs:
            wctx, cancel := context.WithTimeout(connCtx, h.writeTimeout)
            err := c.Write(wctx, cdrws.MessageText, msg)
            cancel()
            if err != nil { return err }
        case <-pingT.C:
            pctx, cancel := context.WithTimeout(connCtx, h.pingTimeout)
            err := c.Ping(pctx)
            cancel()
            if err != nil { return err }
        case <-connCtx.Done():
            _ = c.Close(cdrws.StatusNormalClosure, "")
            return connCtx.Err()
        }
    }
}
```

The dedicated read goroutine is the post-mortem of a real bug. The `coder/websocket` library has a helper `c.CloseRead(ctx)` that auto-closes the connection on any received frame. We used it. The frontend's `setReady()` sends `{"op":"init"}` after snapshot hydration. That message tripped `CloseRead`'s "received unexpected data" path, killing the connection with `StatusPolicyViolation`. The user saw a reconnect loop.

The fix: drain client→server messages explicitly with `c.Read(connCtx)` and discard them. Connection stays alive; ping/pong frames still get handled by the library.

### Envelope

```go
// internal/ws/envelope.go
func EncodeEnvelope(channel string, payload []byte) ([]byte, error) {
    var buf bytes.Buffer
    buf.WriteString(`{"ch":`)
    chRaw, err := json.Marshal(channel)
    if err != nil { return nil, err }
    buf.Write(chRaw)
    buf.WriteString(`,"data":`)
    if len(payload) == 0 {
        buf.WriteString("null")
    } else {
        buf.Write(payload)
    }
    buf.WriteString(`,"ts":`)
    tsRaw, err := json.Marshal(time.Now().UTC().Format(time.RFC3339Nano))
    if err != nil { return nil, err }
    buf.Write(tsRaw)
    buf.WriteByte('}')
    return buf.Bytes(), nil
}
```

Built by hand, not via `json.Marshal` of a struct. Reason: the `data` field is already-encoded JSON. A struct with `Data json.RawMessage` works too, but the encoder reads every byte of that field again to check it and to leave out white space. Here the payload is only copied. `Broadcast` builds the envelope once for each event, and all connections get the same bytes.

## The Snapshot Store

```go
// internal/snapshot/store.go
const (
    keyPrefix       = "state:"
    scanCount       = 100
    wrongTypeMarker = "WRONGTYPE"
)
...
func (s *Store) PutLatest(ctx context.Context, topic events.Topic, payload json.RawMessage) error {
    if err := s.rdb.Set(ctx, keyPrefix+string(topic), []byte(payload), 0).Err(); err != nil {
        return fmt.Errorf("redis set %s: %w", topic, err)
    }
    return nil
}

func (s *Store) MergeSymbolMap(ctx context.Context, topic events.Topic, symbol string, payload json.RawMessage) error {
    key := keyPrefix + string(topic)
    err := s.rdb.HSet(ctx, key, symbol, []byte(payload)).Err()
    if err == nil { return nil }
    if !isWrongType(err) { return fmt.Errorf("redis hset %s/%s: %w", topic, symbol, err) }
    if delErr := s.rdb.Del(ctx, key).Err(); delErr != nil { ... }
    // retry as hash
    if err := s.rdb.HSet(ctx, key, symbol, []byte(payload)).Err(); err != nil { ... }
    return nil
}
```

`MergeSymbolMap` has a self-healing migration path: if the key exists as a string (legacy format) and `HSet` fails with `WRONGTYPE`, we delete and retry as a hash. This means a developer who upgraded mid-tick does not have to manually `redis-cli del`.

Both are called by `Persister`, on a goroutine of its own:

```go
// internal/snapshot/persister.go
func (p *Persister) writeWaiting(ctx context.Context) {
    p.mu.Lock()
    batch := p.waiting
    p.waiting = map[slot]json.RawMessage{}
    p.mu.Unlock()

    for at, payload := range batch {
        if err := p.write(ctx, at, payload); err != nil {
            ...
            break
        }
        delete(batch, at)
    }

    p.mu.Lock()
    defer p.mu.Unlock()
    maps.Copy(batch, p.waiting)
    p.waiting = batch
}
```

The lock is never held during a write, so `Save` returns at once even if a write takes seconds. The last three lines put back what was not written. `maps.Copy` lets an event that arrived in the meantime win over the older one.

`GetAll` uses `SCAN` rather than `KEYS`. `KEYS *` is O(n) blocking on the Redis main thread; `SCAN` is incremental. For a snapshot store with a dozen keys this is overkill, but the habit is the right one — `KEYS` in any production code path is a foot-gun.

```go
func (s *Store) readKey(ctx context.Context, key string) (json.RawMessage, error) {
    t, err := s.rdb.Type(ctx, key).Result()
    if err != nil { return nil, err }
    switch t {
    case "string":
        v, err := s.rdb.Get(ctx, key).Bytes()
        if err != nil { return nil, err }
        return json.RawMessage(v), nil
    case "hash":
        fields, err := s.rdb.HGetAll(ctx, key).Result()
        if err != nil { return nil, err }
        m := make(map[string]json.RawMessage, len(fields))
        for k, v := range fields {
            m[k] = json.RawMessage(v)
        }
        merged, err := json.Marshal(m)
        if err != nil { return nil, fmt.Errorf("%w: %w", errUnreadable, err) }
        return merged, nil
    }
    return nil, fmt.Errorf("%w: type %q", errUnreadable, t)
}
```

Type-aware deserialization, with two kinds of failure. A key that holds something else is `errUnreadable`, and `GetAll` leaves it out. But if Redis stops answering in the middle, `GetAll` returns the error and none of the topics. A page could not tell half a snapshot from a whole one.

The snapshot HTTP handler is dumb — `core.OK(w, all)` and a no-cache header — because almost all the work happens in the store. The one exception is `keepPublicFields`. Which fields of a ransomware victim may leave the backend is a rule for the public answer and not for the storage, so the handler enforces it.

## The Alert Engine

`internal/alerts/engine.go` is the most complex part of the system because it has to compile predicates, refresh them, and dispatch with cooldowns and parallel delivery, all without letting one user's rules hold up another's.

### Compile and Refresh

```go
func (e *Engine) reload(ctx context.Context) error {
    all, err := e.repo.ListAll(ctx)
    if err != nil { return err }
    index := ruleIndex{}
    for _, r := range all {
        program, err := compilePredicate(r.Predicate)
        if err != nil {
            e.logger.Warn("alerts: skipping rule with bad predicate",
                "rule_id", r.ID, "topic", r.Topic, "err", err)
            continue
        }
        topic := events.Topic(r.Topic)
        if index[topic] == nil {
            index[topic] = map[string][]compiledRule{}
        }
        index[topic][r.UserID] = append(index[topic][r.UserID], compiledRule{rule: r, program: program})
    }
    e.rules.Store(&index)
    return nil
}
```

`atomic.Pointer[ruleIndex]` gives a lock-free read path. The map itself is never mutated after `Store`; reload always builds a fresh map and swaps the pointer. Readers grab the pointer once and operate on a stable map.

Compile errors do not fail the whole reload — a single bad rule predicate is logged and skipped. The API stops them earlier: `create` and `update` in `handler.go` call the same `compilePredicate` and answer 400. A user who sends `event.severity = "high"` (assignment instead of comparison) learns about it at once.

`compilePredicate` also decides how much work a rule may cause:

```go
// internal/alerts/predicate.go
    return env.Program(
        ast,
        cel.CostLimit(predicateCostLimit),
        cel.InterruptCheckFrequency(predicateInterruptEvery),
    )
```

The cost limit ends an evaluation after 5,000 units of work. The interrupt check makes loops notice the 50 millisecond timeout that `evalPredicate` sets.

### Evaluate

```go
func (e *Engine) Evaluate(ctx context.Context, ev events.Event) {
    owners := (*e.rules.Load())[ev.Topic]
    if len(owners) == 0 { return }

    payload, err := normalizePayload(ev.Payload)
    if err != nil {
        e.logger.Warn("alerts: payload normalize failed", ...)
        return
    }

    for userID, rules := range owners {
        if !e.evaluations.submit(userID, func() {
            e.evaluateRules(ctx, rules, ev, payload)
        }) {
            e.logger.Warn("alerts: user queue full, event skipped", ...)
        }
    }
}
```

`Evaluate` runs on the only dispatcher goroutine, so it never evaluates a rule itself. `evaluations` is a `userQueue` (`queue.go`): one goroutine for each user who has work, and at most 256 waiting jobs per user. An account can have 25 rules. If all of them are expensive, their owner waits and nobody else does.

`normalizePayload` handles the `any` type discipline. The bus carries `Payload any`; CEL needs a `map[string]any` for field access. The function tries the cheap path (already a map), then `json.RawMessage` (unmarshal once), then full round-trip via `json.Marshal`+`Unmarshal`. The bulk of events come in as `json.RawMessage` because that is what the collectors produce.

### Collect and Deliver

`evaluateRules` puts every match into the outbox of the user.

```go
// internal/alerts/outbox.go
func (o *outbox) work(ctx context.Context, userID string) {
    for batch := o.take(userID); batch != nil; batch = o.take(userID) {
        o.deliver(ctx, batch)
    }
}
```

`take` returns the oldest alert and all others that wait for the same rule. There is no timer that collects alerts for a while. A single alert goes out at once, and whatever arrives while it is being sent becomes the next batch. A poll that brings fifty ransomware victims usually sends the first one alone and the rest as a list.

```go
// internal/alerts/engine.go
func (e *Engine) deliver(ctx context.Context, batch []alert) {
    rule := batch[0].rule
    channels, err := e.loadChannels(ctx, rule.UserID)
    if err != nil { ... return }

    outcomes := make([]map[string]error, len(channels))
    ...  // outcomes[i] = e.notify(ctx, channels[i], batch) for up to four channels at a time

    recordCtx, cancelRecord := settling(ctx)
    defer cancelRecord()
    undelivered := []string{}
    for _, a := range batch {
        delivered := []string{}
        deliveryErrs := map[string]string{}
        for i, ch := range channels {
            outcome, due := outcomes[i][a.subject]
            switch {
            case !due:
            case outcome == nil:
                delivered = append(delivered, ch.ID)
            default:
                deliveryErrs[ch.ID] = outcome.Error()
                undelivered = append(undelivered, cooldownKey(a, ch))
            }
        }
        if len(delivered)+len(deliveryErrs) > 0 {
            e.record(recordCtx, a, delivered, deliveryErrs)
        }
    }

    cooldownCtx, cancelCooldown := settling(ctx)
    defer cancelCooldown()
    e.cooldowns.Shorten(cooldownCtx, undelivered, failureCooldown)
}
```

`settling` gives a step five seconds, also when the server is already stopping: what was sent should be noted. The history is in Postgres and the cooldowns are in Redis, so each step has its own five seconds. If one of the two databases hangs, the other still gets its update. `loadChannels` asks again with such a context if the stop interrupts it. Without the channels, the history could not say which alerts did not go out.

`notify` serves one channel. It drops the alerts that are on cooldown there (`offCooldown`), turns the rest into messages (`compose` in `message.go`) and sends them. The cooldown check is not cut off when the server stops either. An unanswered check looks like a Redis that is down, and then alerts that were sent long ago would be recorded as failed.

Seven things worth pointing at:

- **A cooldown per item via Redis `SET NX EX`**. The key names the rule, the channel and the subject of the alert, such as the CVE ID. The second victim of a poll is not muted by the first. A price that stays below its threshold is, because its subject is the symbol. `RedisCooldown.TryAcquire` asks for the whole batch in a single round-trip and the TTL ensures the keys auto-clean.
- **A Redis outage does not stop alerts**. When the round-trip fails or takes longer than two seconds, `TryAcquire` keeps the cooldowns of the batch in memory and lets its alerts go out. It asks the memory first on every later call, so the same alert is not sent again, neither during the outage nor after it. Asking for the batch at once matters here too: a dead Redis costs one timeout and not one per alert.
- **Lists**. A single alert is sent with its whole payload. Several alerts of a rule become a list with one line each. `compose` starts another message when the text would exceed 2,000 characters, because Discord refuses longer ones. Punctuation counts twice, because on the way to Discord it gets [a backslash](#text-from-strangers). Each message has a header with the rule, the topic and the time, and with the source if its provider is one of the `credits`.
- **Retries**. `send` repeats a failed send with exponential backoff for about 15 seconds. `Bridge.SendAlert` decides what is worth repeating: a 429, a 5xx, or no answer. Anything else, such as the 404 of a deleted webhook, comes back as a `backoff.Permanent` error. If the answer means that the channel is gone, `updateInvalid` in `service.go` also marks it, and `LoadChannels` leaves it out from then on.
- **A lost alert does not mute the next one**. `offCooldown` has started the full cooldown by the time a send fails. `Shorten` cuts it to 30 seconds for every channel that got nothing. It does not remove it, because a price rule matches up to four times a second and would hammer a webhook that is down.
- **Parallel delivery**. Telegram is slow (2-5s for a botless rate-limited send), Slack is fast (~200ms). Sequential delivery would pace everything to the slowest, so up to four channels of a user are served at the same time, and 32 in the whole process.
- **One history row per alert that was due**. `delivered` lists which channels succeeded; `deliveryErrs` maps channel ID to error text, which is what you need to debug an integration. An alert that is on cooldown everywhere leaves no row. While Bitcoin stays 5% down, its rule matches up to four times a second, and a row for each would bury the one alert that was sent.

## Webhook Encryption

```go
// internal/notifications/crypto.go
func (e *Encryptor) Encrypt(plaintext []byte) (ciphertext, nonce []byte, err error) {
    block, err := aes.NewCipher(e.key)
    if err != nil { ... }
    gcm, err := cipher.NewGCM(block)
    if err != nil { ... }
    nonce = make([]byte, gcm.NonceSize())
    if _, err := io.ReadFull(rand.Reader, nonce); err != nil { ... }
    ciphertext = gcm.Seal(nil, nonce, plaintext, nil)
    return ciphertext, nonce, nil
}
```

Standard library AES-256-GCM. The key is base64-decoded from `NOTIFICATION_ENCRYPTION_KEY` and validated to be exactly 32 bytes at startup:

```go
func NewEncryptor(b64Key string) (*Encryptor, error) {
    key, err := base64.StdEncoding.DecodeString(b64Key)
    if err != nil { ... }
    if len(key) != 32 {
        return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(key))
    }
    return &Encryptor{key: key}, nil
}
```

If the key is missing or `NewEncryptor` returns an error, the entire alert engine is disabled for the lifetime of the process: `notifSvc` stays nil, and the check in `cmd/api/main.go` skips the engine setup. This is **fail-closed** behaviour: misconfiguration disables the feature rather than running it with broken/no encryption.

The routes are registered all the same. `NewHandler(nil)` answers every request below `/v1/notifications/channels` and `/v1/notifications/telegram` with 503 and the code `NOTIFICATIONS_DISABLED`. If they were missing, the answer would be a 404, and the frontend could not tell a server without a key from a mistake in the URL. `NotificationSections` in the settings page looks for the code and shows the reason instead of forms that cannot work.

### Webhook Targets

```go
// internal/notifications/webhook.go
func validateWebhookURL(channelType, raw string) error {
    hosts := webhookHosts[channelType]
    u, err := url.Parse(raw)
    if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" ||
        !slices.Contains(hosts, strings.ToLower(u.Hostname())) {
        return core.ValidationError(...)
    }
    return nil
}
```

The backend sends the request, so it reaches everything the backend can reach. A list of allowed hosts is stricter than a list of forbidden addresses, which misses the next internal name or a DNS record that points inside. `CreateChannel` calls the function for a new channel, and `postWebhook` calls it again before every send, which also covers rows that were stored some other way.

### Secrets in Errors

```go
// internal/notifications/sender.go
func withoutURL(err error) error {
    var failure *url.Error
    if errors.As(err, &failure) {
        return failure.Err
    }
    return err
}
```

Encryption at rest does not help if the secret leaves through another door. When a request fails, the error of `http.Client` quotes the URL: `Post "https://api.telegram.org/bot<token>/sendMessage": i/o timeout`. The engine writes the errors of a delivery to `alert_history` and to the log, and there the token would be in plain text. So `post` removes the address from every error before anybody else sees it.

The engine never has the credentials in the first place. `LoadChannels` gives it IDs and types, and `Bridge.SendAlert` decrypts one webhook URL or bot token for the moment of the send.

### Text from Strangers

An alert quotes text that somebody else has written. The title of a ransomware post even comes from the criminals. On Discord, a title such as `[invoice](https://evil.example)` would arrive as a link with a harmless name. So `escapeForDiscord` in `sender.go` puts a backslash in front of every punctuation character. A URL would not survive that, so it goes into angle brackets, which show Discord where it ends. Slack writes its links in angle brackets, which `slackEscaper` replaces, and `"mrkdwn": false` turns off the rest of the formatting. Telegram formats nothing unless it is told to.

## Frontend Wiring

### The WebSocket Driver

`frontend/src/api/ws.ts`:

```ts
export function createDashboardWS(opts: CreateDashboardWSOpts): DashboardWS {
  const backoff = opts.backoff ?? DEFAULT_BACKOFF
  const onEvent = opts.onEvent ?? (() => undefined)
  const onReconnect = opts.onReconnect ?? (() => undefined)

  let driver: WSDriver | null = null
  let ready = false
  let opened = false
  let interrupted = false
  let closed = false
  let buffer: WSEvent[] = []
  let nextDelay = backoff.initialMs
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null

  function sendInitIfReady() {
    if (ready && opened && driver) {
      driver.send(INIT_OP)
    }
  }

  function attach() {
    if (closed) return
    const d = opts.driver()
    driver = d
    opened = false
    d.onOpen = () => {
      nextDelay = backoff.initialMs
      opened = true
      sendInitIfReady()
      if (interrupted) onReconnect()
      interrupted = false
    }
    d.onMessage = (data) => {
      let parsed: WSEvent
      try { parsed = JSON.parse(data) as WSEvent } catch { return }
      if (ready) { onEvent(parsed) } else { buffer.push(parsed) }
    }
    d.onClose = () => {
      driver = null
      opened = false
      if (closed) return
      interrupted = true
      reconnectTimer = setTimeout(attach, withJitter(nextDelay))
      nextDelay = Math.min(nextDelay * 2, backoff.maxMs)
    }
  }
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
    disconnect() { ... },
  }
}
```

The factory takes a `driver` thunk so tests can inject a fake. `browserDriver` is the production implementation that wraps the platform `WebSocket`. The buffer-flush in `setReady` is the snapshot+stream handshake on the client side.

Reconnect uses exponential backoff with `nextDelay * 2` capped at `maxMs` (default 30s). `withJitter` picks a random delay between half of `nextDelay` and all of it. A restarted backend loses every client at the same moment, and without the jitter they would all come back, and load everything, at the same moment too. On a clean open, `nextDelay` resets so a reconnect after long uptime starts at 1s again.

The server does not repeat what it sent while the socket was closed. `onReconnect` tells the app that there was a gap.

### Store Routing

The boot sequence in `useDashboardLifecycle` (`pages/dashboard/lifecycle.ts`), paraphrased:

1. Open the WebSocket via `createDashboardWS`. Its `onEvent` looks up `ev.ch` in the `HANDLERS` table, and the handler puts the event into the right store.
2. Fetch `/v1/snapshot` and, in the panels, the `/v1/intel/*` lists. Until the snapshot is there, events are buffered.
3. Call `ws.setReady()`. Buffered events flush through `onEvent`.
4. After a reconnect, invalidate the snapshot, the lists and the collector states so that TanStack Query fetches them again, and hold events back while the snapshot is loading.

The last step only works because of the `Cache-Control` header on `/v1/intel/*`: `public, max-age=0, s-maxage=30`. A shared cache may keep a list for 30 seconds, but a browser may not, or the second request would be answered from its own cache and still miss the gap.

Stores are flat by topic. For example, `stores/cve.ts` holds the recent CVE list:

```ts
export const useCveStore = createFeedStore<CveEvent>({
  keyOf: (cve) => cve.CveID,
  timeOf: (cve) => timestamp(cve.LastModified),
  cap: CVE_CAP,
})
```

`push` adds one event, and `load` takes the list of a REST response:

```ts
// stores/feed.ts
load: ({ rows, isWhole, requestedAt }) =>
  set(({ items, arrivals }) => {
    const later = arrivals
      .filter(({ at }) => at >= requestedAt - SHARED_CACHE_MS)
      .map(({ item }) => item)
    const oldest = Math.min(...rows.map(timeOf))
    const older = isWhole ? [] : items.filter((item) => timeOf(item) < oldest)
    return { items: mostRecent([...later, ...rows, ...older], arrivals) }
  }),
```

`mostRecent` keeps the first of several rows with the same key, which is why the events come before the list. If there are more rows than `cap`, it drops those that the store has not heard of for the longest time. What counts is the time of the row itself or, if that is later, the time when it arrived as an event. So a CVE from last week stays if its score has risen today. Only then the rest is sorted by `timeOf`, and a response that lists the newest row first and events that arrive oldest first end up in the same order.

Components subscribe via `useCveStore((s) => s.items)` so a Coinbase tick does not re-render the CVE panel.

The list replaces what was there, because a row that is missing in it is gone from the database as well. `later` has the events that the list may not know yet. They arrived after it was requested, or up to 30 seconds before, because a list from a shared cache can be that old. `older` has the rows from before the end of a list that was cut off. `useFeed` compares the length of the answer with the limit it asked for, and sets `isWhole` if there was nothing to cut off.

The key has to stay the same as long as the item does. The article of a headline looks like a good one, but editors change it. So the key is the ID of the headline in the database.

Topics where only the last event counts (ISS position, space weather, scan data) go into `stores/latest.ts`. An event always takes the place of the one before. `useLatest` puts the value from the snapshot into the same store, but that one only counts if the backend sent it later than the last event. After a gap it is the newer one. If Redis was down for a while, it can also be older than what the page already shows.

The ticker shows the same headlines, victims, hijacks and CVEs as the panels, so it follows their stores. `followInTicker` in `lifecycle.ts` subscribes to the four of them and passes their rows on to `stores/ticker.ts`. An item that is in the ticker gets the text of its row, such as the rating that a CVE has received in the meantime. The snapshot would be the wrong source, because it only has the last event of a topic. A headline that gets a new text while the socket is closed would keep the old one in the ticker, next to a panel with the new one.

The newest headline, victim and hijack of the lists also enter the ticker, for example when the page opens and no event has arrived yet. That must happen only once. The lists are loaded again every five minutes, and a headline can stay the newest for a day. By then 50 later items have pushed it out, and with the next list it would come back to the end, behind items that are hours younger. So `load` remembers in `newestFrom` how new the last row from each source was, and only takes one that is newer. A CVE does not enter this way at all, because most rows of its list are old CVEs with a small change, and the backend announces those that are news.

### The Globe

`useGlobePoints` in `frontend/src/pages/globe/globeLayers.ts` computes the points of the globe from the stores of the panels: earthquakes, ransomware victims, outages and BGP hijacks, plus the scan data and the ISS position. There is no separate store for them, so the globe shows on page load what the panels show, and a point disappears when it is older than the lifetime of its type. Victims, outages, hijacks and scan sources only have a country, so each of these types gets one point per country, at the centroid from `lib/countryCentroids.ts`. A point is a bar that stands on the globe, and those of a country stand inside each other. `ALTITUDE_BY_TYPE` and `RADIUS_BY_TYPE` give the lower bar the larger radius, or the higher one would hide it.

`stores/globeEvents.ts` only holds the rings that pulse once around a new earthquake.

The ISS is a single point from the 10-second poll of `wheretheiss.at`.

### The Login

`core/lib/auth.store.ts` keeps the account in `localStorage`, so that the page still knows after a reload that somebody is logged in. But that is only what was true the last time. The session may have been ended on another device since, and an admin may have changed the role. So `ProtectedRoute` (`core/app/protected-route.tsx`) asks `/v1/auth/me` and shows a protected page only after the first answer. `fetchCurrentUser` in `useAuth.ts` puts that answer into the store. Nobody gains anything by editing `localStorage`: it decides which page is drawn, and the backend checks every request itself.

That answer can also come too late. If somebody saves a new name while an older `/v1/auth/me` is still on its way, its answer would bring the old name back. So `showChange` in `useUsers.ts` cancels the query before it stores the new name. `fetchCurrentUser` passes the `signal` of the query on to the request, and a request that was cancelled never reaches the store. The beginning and the end of a login cancel all queries, or the page could still show the account of the user before.

If a session has ended, the refresh is refused. `api.config.ts` then logs the user out in the store, and `ProtectedRoute` leads to the login page with the address of the page in `state.from`:

```tsx
// pages/login/index.tsx
const PATH_OF_THIS_APP = /^\/\w/

function pageAfterLogin(state: { from?: unknown } | null): string {
  const from = state?.from
  return typeof from === 'string' && PATH_OF_THIS_APP.test(from)
    ? from
    : ROUTES.DASHBOARD
}
```

The check looks for a slash with a letter behind it. `//evil.example` begins with a slash as well, and a browser takes it for another site. A login page that follows such an address sends people from the real site to a fake one, which is called an open redirect.

The next login can begin while answers for the last one are still on their way. Anna signs out, the lists of her settings come back with a 401, and when a slow refresh for them is refused, Bob has already logged in. So a request belongs to the login that it was sent in. Once that is over, `api.config.ts` starts no refresh for it, and a refused refresh only ends the login that it was sent for. The same goes for answers that end a login, such as the one to a new password. To compare the users would not be enough: whoever has just changed the password is the most likely one to log in next. So the auth store counts the logins, and `useEndLogin` in `useAuth.ts` compares the number of the login that asked with the number of the one that is on now.

Two tabs share one cookie, but each has an access token of its own. If Bob logs in in the second tab, the first one still shows Anna, and as soon as it needs a new access token, it gets one for Bob. With that token, the new name that Anna has just entered would end up in Bob's account. The answer of the refresh says whose token it is. If it is somebody else's, `continueLogin` changes the page to that account and loads everything again, and the request of Anna fails with the reason instead of being sent again. The only request that is sent again for anybody is the sign-out. It is meant for the browser: its answer deletes the cookie, whoever that belongs to.

The settings list where the account is logged in. A session is one login, and its ID stays the same when the token is refreshed. The access token has the same ID in its claim `sid`. `sessionIdOf` in `lib/sessions.ts` reads it there, and the page marks that session as the one of this browser. It does not check the signature, because nothing but the mark depends on it.

## Common Pitfalls

A short list of mistakes we made and you might too.

**Forgetting to add a topic to `AllTopics`.** Adding a topic constant is not enough. The WebSocket handler ignores a topic in `?topics=` that is not in the list, and nobody gets it by default either. Your new topic silently never reaches the browser.

**Putting expensive work in `Bus.Run`.** The drain loop is single-goroutine. If you add a synchronous DB write before the broadcast, you cap the entire system's broadcast rate at the DB write rate. When the database hangs, nobody gets anything. Move expensive work to a goroutine of its own, with a subscriber channel if it needs every event, or with one slot per topic if only the last event counts.

**Expecting go-redis to respect a deadline.** A context with a timeout does not end a command that is waiting for an answer, unless the client was created with `ContextTimeoutEnabled` (`NewRedis` in `core/redis.go`). Without it, the client waits for its own read timeout and tries again. The context of an HTTP request has a deadline too, but its 12 seconds are meant for the whole answer (`Deadline` in `middleware/deadline.go`). So whatever can do without an answer, such as the rate limiter, asks with `RedisDeadline`, which allows one second.

**Using `c.CloseRead` on `coder/websocket`.** It looks helpful. It closes the connection on any received frame, including the client `init` op the dashboard uses. Either drain reads explicitly or design a strict server-push protocol with close-on-receive semantics — pick one.

**Not validating the encryption key length at startup.** AES-256 silently accepts a 16-byte key as AES-128 if you do not check. The `NewEncryptor` constructor must enforce `len(key) == 32`.

**Returning `*MinuteBar` from the aggregator and forgetting to nil-check.** The `Push` return signature `(*MinuteBar, MinuteBar)` puts the closed bar behind a pointer. Persisting `*closed` without a nil check is the most common bug we caught in code review on the Coinbase package.

**B-tree on time columns at scale.** Tempting because it's the default. For tens of millions of append-mostly rows, BRIN is dozens of times smaller and just as fast for range scans. If you use B-tree on `occurred_at`, your index is bigger than the table within months.

**Keying alert cooldowns by rule alone.** A user with Telegram and Slack wants an independent cooldown on each, or the channel that fires first mutes the other. And a rule can match several things in one poll, such as five critical CVEs. Without the CVE in the key, only the first is reported.

**Rate limiting by the address of the proxy.** Behind Cloudflare Tunnel, every visitor reaches nginx from the address of the tunnel container. `limit_req` on that address puts all visitors into one bucket, and a few people who open the page at the same moment lock everybody else out. `nginx.prod.conf` therefore takes the address from `CF-Connecting-IP`. It believes the header only when the request comes from the tunnel container, or any client could write its own. That is why `cloudflared.compose.yml` gives the tunnel a fixed address, the one in `set_real_ip_from`. The whole network of the tunnel would be too wide, because requests on the host port reach nginx through the same network. For the same reason `prod.nginx` replaces `X-Forwarded-For` with the address it determined, and does not append to what the client sent.

**Rate limiting by the full IPv6 address.** An IPv4 customer usually has one address. An IPv6 customer has a /64 network or a larger one. That is at least 18 quintillion addresses, and a script can use a new one for every request, so a limit per address never triggers. `ClientKey` in `middleware/clientip.go` cuts an IPv6 address down to its /64 network, for the request limit and for the WebSocket limit. The `map` in `nginx.prod.conf` does the same with the first 8 of the 16 bytes.

**Setting a header in an nginx location.** `add_header` is inherited from the server block only by locations that have no `add_header` of their own. One line with `Cache-Control` in `location /` is enough to remove `X-Frame-Options` and all the others from every page, and nothing warns you. So `security-headers.conf` is a separate file, and every location that serves files includes it. Check the headers of the finished site with `curl -I`, not the configuration.

**Hashing passwords without a limit.** Argon2id is meant to be expensive: every hash takes 64 MiB. Twenty logins at the same moment need 1.3 GB, which is more than the container has, and the kernel kills the whole backend. An unknown email address costs the same, because the login hashes anyway to answer in the same time. `argonKey` in `core/security.go` lets four hashes run at once and makes the others wait a few hundred milliseconds.

**Reporting a broken dependency as an invalid token.** If the token check cannot reach Postgres, the token is not invalid, it is unchecked. A 401 makes every client refresh, fail again and log its user out. `handleAuthError` in `middleware/auth.go` answers 500, or 503 after a timeout, for anything that is not an expired, revoked or invalid token. The client is just as careful: `api.config.ts` ends the session only when the refresh endpoint itself answers 400 or 401.

**Computing an age only when the data changes.** Three hours pass without an event, and the list still says `1m`, because the component that shows it had no reason to render. `useNow` in `lib/useNow.ts` gives it one. It renders the component that calls it every second or every minute, and returns the time of that render. Call it as far down as you can: the dot on the globe is a component of its own, so that the globe around it does not render every second.

**Comparing the clocks of two computers.** `Date.now()` minus the time in an event is its age only if the browser and the server agree on the time. On a computer whose clock is 90 seconds fast, a price that arrives every second would look stale. So the prices and the position of the ISS carry `seenAt`, the time of their arrival on the clock of the browser. A value from the snapshot has not arrived as an event. `laterOf` in `stores/latest.ts` takes the two times that the backend has put into this value and into the last event, and adds the difference to the arrival of that event. Only before the first event there is nothing to go by but the time of the value itself.

**Comparing two readings of a clock that can be set.** "The snapshot was loaded at 13:00 and this event has arrived at 12:01, so the snapshot is newer" sounds safe, because both times come from the same clock. But if that clock was an hour fast and has been set right in between, the page ignores every event for the next hour, and the ISS stands still. So `stores/latest.ts` does not ask the clock of the browser which value is newer. An event counts because it is the last thing that has arrived, and the snapshot has to have a later time from the backend. The lists in `stores/feed.ts` cannot do without that clock, because an event of the last 30 seconds wins over a list. Nobody can set `performance.now()`, but except on Windows it stands still while the computer sleeps, and that happens far more often than a correction of the clock.

**Forgetting the tabs that are older than the deployment.** Every page is a file of its own with a hash in its name, and `just redeploy` replaces these files. A dashboard that has been open for a week then asks for a settings page that is gone, and React Router answers with a screen that is meant for developers. `RouteError` in `core/app/route-error.tsx` takes its place and offers to reload the tab. It only speaks of an update if a file could not be loaded, which `pageFile` marks where the pages are imported. For any other error it names the error, because a wrong reason is worse than none.

**Losing the page to something that it can do without.** An error while a component is drawn removes everything up to the next error boundary, and that can be the whole page. The globe needs WebGL, which is missing in many virtual machines and in a browser without graphics acceleration. `GlobeBoundary` in `pages/globe/Globe.tsx` keeps this error at the globe, and the twelve panels go on. `localStorage` is another example. In a browser that blocks the data of websites, reading it throws, so `presentationMode.ts` can live without it.

**Expecting an error for a CSS variable that nobody defines.** With a typo such as `border: 1px solid var(--fg1)`, the declaration has no effect. The button has no border, or no focus ring, and neither the browser nor Sass nor Stylelint says a word. `styles/tokens.test.ts` collects the variables that the stylesheets and components use, and compares them with those that are defined.

## Where To Go Next

Continue to [04-CHALLENGES.md](04-CHALLENGES.md) for extension ideas, harder feature work, and deployment hardening.
