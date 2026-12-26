<!-- ©AngelaMos | 2026 -->
<!-- 02-ARCHITECTURE.md -->

# Nadezhda: Architecture

This document is the map. It shows the pipeline end to end, the package that owns each stage, the data model underneath, and the design decisions that shaped all of it. Read [01-CONCEPTS.md](./01-CONCEPTS.md) first for the *why* of each stage; this file is the *how it fits together*.

## The pipeline

Everything flows one direction, from a list of feeds to a ranked set of surfaces.

```
             sources.yaml (embedded default, or a user file)
                    │
                    ▼
   ┌───────────────────────────────────┐
   │ fetch   N workers, per-host rate   │   internal/fetch
   │         limit, conditional GET     │
   │         (ETag / Last-Modified)     │
   └───────────────┬───────────────────┘
                   │ raw bytes + fetch_state
                   ▼
   ┌───────────────────────────────────┐
   │ parse   RSS / Atom (gofeed),       │   internal/parse
   │         publish dates              │
   └───────────────┬───────────────────┘
                   │ raw items
                   ▼
   ┌───────────────────────────────────┐
   │ normalize  canonical URL, strip    │   internal/normalize
   │            HTML and control chars  │
   └───────────────┬───────────────────┘
                   │
                   ▼
   ┌───────────────────────────────────┐
   │ ingest   fan-out, dedup, store     │   internal/ingest
   └───────┬───────────────────┬───────┘
           │                   │
   CVE extract (regex)   cluster (union-find)   internal/cluster
           │                   │
           ▼                   ▼
   ┌───────────────────────────────────┐
   │ enrich   CVE list / KEV / EPSS     │   internal/enrich + internal/cve
   │          cached, keyless           │
   └───────────────┬───────────────────┘
                   │
                   ▼
   ┌───────────────────────────────────┐
   │ rank   deterministic weighted      │   internal/rank
   │        score, news first           │
   └───────────────┬───────────────────┘
                   │ ordered clusters
      ┌────────────┼────────────┬────────────┐
      ▼            ▼            ▼            ▼
   digest        tui          ai          watch
  (export)    (browse)    (ideation)    (daemon)
```

A single Go module owns all of it. There is no service boundary, no message queue, and no external database. The `scrape` command runs the whole left to right flow once; the `watch` daemon runs it on a timer.

## Packages and responsibilities

Each `internal` package has one job and a small exported surface.

| Package | Responsibility |
|---|---|
| `config` | Defaults, the config file, and validation. Every tunable lives here. |
| `source` | The source registry: the embedded list of feeds, or your own file. |
| `fetch` | Concurrent HTTP: worker pool, per host rate limit, conditional GET, retry with backoff. |
| `parse` | RSS and Atom via gofeed, publish date parsing. |
| `normalize` | Canonical URL, HTML stripping, control character removal, and the hashes of URL and title. |
| `ingest` | The fan out orchestrator. Fail soft per source, dedup on insert. |
| `cluster` | Union find clustering by title similarity and shared CVE. |
| `cve` | The keyless CVE clients: CVE list, KEV, EPSS, and the optional NVD. |
| `enrich` | Enrichment orchestration and the TTL cache. |
| `rank` | The pure, deterministic scoring model. |
| `store` | SQLite: connection, migrations, and every typed query. |
| `ai` | The opt in ideation layer: a shared OpenAI compatible client plus a bespoke Anthropic client. |
| `setup` | The in binary credential wizard, and where the credentials and the database live. |
| `watch` | The daemon scheduler, decoupled from the work it runs. |
| `tui` | The bubbletea terminal browser. |
| `export` | Markdown and JSON digest renderers. |

Orchestration does not live inside any leaf package. It lives in `cmd/nadezhda`, and the shared core of it is one function, `ingestAndCluster` in `pipeline.go`, which both `scrape` and `watch` call. That is the seam that keeps the two commands from drifting: when a step is added to the pipeline, both paths get it because there is only one place to add it.

## Design decisions

### A single static binary

The store is `modernc.org/sqlite`, a SQLite implementation written in pure Go. There is no CGO, so cross compilation is trivial and the release binaries for four platforms fall out of one build. There is no database server to run, no connection string to configure, and no container required for the core tool. The database is a file. This is the same tradeoff the ja3-ja4 project makes for its intelligence store, and it is the right one for a tool a person runs on their own machine.

A pure Go driver does not make the binary static on its own. When a C compiler is installed, Go's `net` and `os/user` packages link against the libc of the machine, and the result does not start in an Alpine container. `just build`, `install.sh`, and the release builds set `CGO_ENABLED=0`, which selects the pure Go version of both packages.

`DatabasePath` in `internal/setup` decides where that file is: `nadezhda/nadezhda.db` in `$XDG_DATA_HOME`, or in `~/.local/share` if that is not set. A tool you run by name must not depend on the directory you happen to be in, because a scrape in one directory and a digest in another would then see two different stores. A `nadezhda.db` in the current directory is still used when there is one, which keeps a project specific store possible without a flag.

### Keyless enrichment, folded into scrape

The NVD API without a key is rate limited to five requests per thirty seconds, and you do not want that throttle on the news path. The CVE Program's cvelistV5 records need no key, and the client asks for up to fifteen of them per second, which is fast enough to fold enrichment directly into `scrape`. The default flow is one command, `scrape`, then `tui`. The records are plain files on GitHub, and GitHub limits how much one address can download without signing in, so a lookup can still be refused and the code has to expect that.

Enrichment inside `scrape` runs best effort under a five minute timeout, and its errors are non fatal. If the CVE list endpoint is down, the news still ingests, clusters, and ranks; you simply get less CVE detail that run. The news path never blocks or fails on enrichment, because the news is the product.

The three sources go stale in different ways, so each has its own rule and writes only its own columns:

- **KEV** is compared with every stored CVE on every run, because a CVE can be listed months after its record was cached. The catalog is one download, and only the rows that changed are written. If the download fails, enrichment stops there and every flag stays as it was.
- **EPSS** scores are asked for in batches of a hundred and carry their own timestamp, `epss_at`. A batch that fails is due again in the next run, and the other batches are not affected.
- **CVE records** are fetched one at a time. CVEs that were never looked up go first, then the ones with the oldest data, so when the five minutes run out the next run continues where this one stopped.

A failed lookup leaves that one CVE due and never erases what the store already has. The command prints how many lookups failed and the first error, so a source that refuses everything does not look like a quiet day.

### The daemon knows nothing about the work

The `watch` package is a pure scheduler. It defines two interfaces, a `Ticker` and a `Notifier`, and it takes the pipeline as an injected function:

```go
type Options struct {
    Interval   time.Duration
    RunAtStart bool
    Cycle      func(context.Context) (Report, error)
    Notifier   Notifier
    NewTicker  func(time.Duration) Ticker
    Out        io.Writer
}
```

`internal/watch` imports nothing from `store`, `ingest`, or `enrich`. The command in `cmd/nadezhda/watch.go` builds the concrete `Cycle` closure that runs the real pipeline, and hands it to the scheduler. The payoff is testability: the scheduler is unit tested with a fake ticker whose channel a test drives by hand and a fake cycle that just counts, so the loop, the graceful shutdown, and the fail soft behavior are all verified with no clock, no network, and no database. This is the same discipline as splitting an engine from its I/O so the engine can be tested in isolation.

### Fetch time, not publish time, for alerts

The watch daemon posts a webhook when new, high signal stories appear. Defining "new" is where a subtle bug lives. A cluster's timestamps are derived from article *publish* time. But an advisory published last week and fetched for the first time today is new *to you*, even though its publish time is old. Filtering alerts by publish time would silently drop it.

So the daemon has a dedicated store query, `NewlyFetchedClusters`, that filters on `articles.fetched_at`. A duplicate article never updates `fetched_at`, so the column always says when you first had the article. The query asks for everything fetched since the daemon first ran with a webhook, a moment that `watch_state` remembers. Stories that were in the store before it never alert. A story that a manual `scrape` stored between two cycles does, and so does one that arrived right before a restart.

### An alert waits for the webhook

Everything fetched since the daemon first ran is a growing set, so something has to remember what was sent. That is the `watch_alerts` table, and it works like an outbox:

1. A story that qualifies is written to the table as pending, before any request is made.
2. Each cycle posts up to `watch.notify_max_items` pending stories, split into several messages when the text would be longer than the 2000 characters Discord accepts.
3. A message the webhook answers with a 2xx status marks its stories as sent. Anything else leaves them pending, and the next cycle tries again.

Because the decision is stored, a story that has to wait is not lost when its score drops below the threshold in the meantime. The price is that a crash between the webhook's answer and the write sends the same alert twice. Delivery is at least once, which is the right way to fail for an alert.

The wait ends with the lookback. Alerts are built from clusters, and a story leaves the clusters once its newest article was first fetched more than `cluster.lookback_hours` ago, a week by default. An alert that is still pending at that moment expires, and the next cycle logs how many did. You see that line when the webhook has been down for a week, or when more stories qualify than `watch.notify_max_items` lets through. Raise the lookback to keep them longer, or the cap to send more of them in each cycle.

A story is sent once, however many outlets pick it up later. The exception is a CVE that lands on the KEV catalog after its story was sent: with `notify_on_kev` set, the story is sent a second time, now marked as exploited.

## The data model

```
sources(id, name, title, url, type, weight, tags, enabled)
fetch_state(source_id, etag, last_modified, last_fetched, last_status)
articles(id, source_id,
         canonical_url  UNIQUE,      -- the dedup key
         content_hash   UNIQUE,      -- SHA-256 of canonical_url
         title_hash,                 -- SHA-256 of the title, tells bulletins on one page apart
         title, summary, body, author, published_at, fetched_at)
cves(id TEXT PRIMARY KEY,
     description,
     cvss_score, cvss_version, cvss_severity, cvss_vector,   -- score nullable
     cwe, is_kev, kev_date_added, kev_ransomware,
     epss, epss_percentile, epss_at, nvd_published, nvd_modified,
     enriched_at, enrich_status)
article_cves(article_id, cve_id)                             -- many to many
clusters(id, cluster_key, first_seen, last_seen, size)       -- rebuilt by every scrape
cluster_members(cluster_id, article_id)
ai_notes(article_id, provider, summary, why, angles_json, format, created_at)
watch_state(id, started_at)                                  -- one row
watch_alerts(article_id, pending, kev)
schema_migrations(version, applied_at)
```

Five design points matter here.

First, deduplication is enforced by the database, not by application logic. An article is unique on its canonical URL, so re-ingesting the same item is a constraint violation the code catches and treats as a normal "already have it" outcome, not an error. `content_hash` repeats the same rule, because it is a hash of the URL and not of the text. An article that a publisher moves to a second URL is therefore stored a second time. A key made from the text would err the other way: CISA has given two different advisories the same title, and in a feed that ships no body nothing else in the text tells them apart.

Second, clusters are derived data. Every scrape deletes and rebuilds them, so a cluster ID means nothing after the next run. Whatever has to outlive a scrape is keyed by article and finds its story through `cluster_members`. An AI note hangs on the newest article of its story, which is the last one to leave the clustering window, and so does an alert that still waits. An alert that was sent is recorded for every article that joins the story, so the story is not sent again when its first article ages out.

Third, a feed is stored in one transaction: its new articles, their CVE links, and the `ETag` for the next request. If any write fails, none of it is kept, the source is reported as failed, and the next scrape reads the feed again. Saving the `ETag` on its own would turn a failed write into a permanent gap, because the server would answer `304` from then on. The `ETag` also belongs to one address, so `UpsertSource` deletes it when the URL of a source changes. Some sites use one `ETag` for all their feeds and would answer `304` for a feed you have never read.

Fourth, `published_at` is never later than `fetched_at`. Recency only starts to fade when a story is in the past, so an item with a mistyped year would otherwise stay near the top of the ranking until that date.

Fifth, migrations are versioned and forward only, applied automatically when the store opens. A schema version mismatch on an existing database is a loud error, never a silent wipe. Everything that is missing is applied in one transaction, and that transaction reads the version again after it has the write lock. When a restarted daemon and a command open an old store at the same moment, the second one waits and then finds nothing left to do.

The store opens in WAL mode with a busy timeout, so the TUI or a dashboard can read while a scrape writes. Transactions that write take the write lock when they begin. One that reads first and writes later would fail at once, busy timeout or not, if another process had written in between.

A digest needs four queries: clusters, articles, CVEs, and notes. They run in one read only transaction and see a single state of the database. Every rebuild hands out the same small cluster IDs again, so a rebuild that commits between two separate queries would put the articles of one story under the cluster of another.

## A story from feed to dossier

Trace one item end to end.

1. `fetch` requests BleepingComputer's feed with the ETag it saved last time. The server returns 200 with new content (a 304 would end the story here, cheaply).
2. `parse` turns the RSS into items. `normalize` canonicalizes each URL, strips tracking parameters, and turns the HTML of the summary into text.
3. `ingest` inserts the new article. A CVE regex finds `CVE-2025-5777` in the title and links it. The insert of a second outlet's article about the same flaw succeeds as its own row.
4. `cluster` rebuilds. `CVE-2025-5777` is the only CVE that either article names, so they join one cluster. Its size is 2, and its `last_seen` advances.
5. `enrich` downloads the KEV catalog (listed, ransomware "Known"), sees that `CVE-2025-5777` has no score and no record yet, and asks for both: its EPSS score, then its cvelistV5 record, whose vendor container holds the CVSS 4.0 score of 9.3. The score and the record are cached with a TTL.
6. `rank` scores the cluster. Two outlets plus a fresh publish time plus a KEV listing plus a high CVSS put it near the top.
7. `tui` renders it: a colored row with a rank, two outlet dots, a CRITICAL severity marker, and a KEV chip. Pressing enter opens the dossier with both source links and the full CVE card.

## Performance and security considerations

- **Politeness is enforced, not optional.** Every fetch is rate limited per host, uses conditional GET so an unchanged feed costs one cheap 304, and carries an honest User-Agent. A retry honors `Retry-After` and never retries a timeout or a cancellation.
- **Credentials are handled carefully.** The AI wizard writes keys to `~/.config/nadezhda/credentials` with `0600` permissions, using a temp file and atomic rename so an existing file's permissions are tightened rather than left as they were. A shell exported key always wins over the file, and the file loader only accepts key names on an allowlist, which blocks a tampered credentials file from injecting something like `LD_PRELOAD` into the process environment.
- **The webhook address is a secret.** Whoever knows the address of a Slack or Discord webhook can post to its channel. Go puts the full URL into every `url.Error`, so `WithoutURL` in `internal/watch` takes it out before the error reaches the log, and the messages about an invalid `webhook_url` do not repeat the value.
- **Work is bounded.** A response is read up to 16 MiB and a feed up to its newest 1,000 items. Clustering compares every pair of articles, so without a limit one oversized feed would keep every scrape of the week busy. Storing and clustering also stop when the context is cancelled, which is what makes Ctrl-C work in the middle of a run.
- **Text from outside is cleaned before it is stored.** Feed titles, authors, and summaries, CVE records, and AI answers lose their control characters and bidirectional overrides on the way in. Without that, a headline could carry an escape sequence that rewrites your screen or your clipboard the moment `list` prints it.
- **The AI clients and the webhook client do not follow redirects.** A redirect could leak an `x-api-key` header to an unintended host. For the webhook the risk is a false success: Go repeats a redirected POST as a GET after a 301, 302, or 303, and the page at the other end would answer 200 to an alert it never received.
- **Subprocess environments are sanitized.** The "open in browser" action in the TUI launches a child process with a scrubbed environment, not the full one, so a secret in the parent process is not handed to the browser launcher.
- **Failure is soft where it should be and loud where it must be.** One broken feed does not abort a scrape. A failing enrichment does not block the news. But a scrape without a single working feed exits with an error, and a corrupt database or a failed migration stops the program, because continuing past those would silently corrupt your results.
