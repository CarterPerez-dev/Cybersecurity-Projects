<!-- ©AngelaMos | 2026 -->
<!-- 03-IMPLEMENTATION.md -->

# Nadezhda: Implementation

This is the code walkthrough. It follows the same left to right order as the pipeline in [02-ARCHITECTURE.md](./02-ARCHITECTURE.md), naming the real functions so you can open each one as you read. Code is referenced by package and function, never by line number, because line numbers rot the moment anyone edits a file.

## Where to start reading

Open `cmd/nadezhda/scrape.go` and find `runScrape`. It is the whole tool in miniature: load config, load sources, open the store, build a fetch client, run the pipeline, print the summary, enrich. The one line that does the real work is:

```go
summary, cstats, err := ingestAndCluster(ctx, fc, st, cfg, targets, now)
```

`ingestAndCluster` lives in `pipeline.go`, and it is the shared seam that `watch` also calls. Everything below is what happens inside it and after it.

## Fetching politely

`internal/fetch` is a worker pool over `net/http`. The interesting behavior is conditional GET. On the first fetch of a source it stores the `ETag` and `Last-Modified` response headers in the `fetch_state` table. On the next fetch it sends them back as `If-None-Match` and `If-Modified-Since`. An unchanged feed answers `304 Not Modified` with no body, which costs almost nothing, and the source's row in the scrape summary shows `304` instead of a parse count.

The retry logic is deliberately conservative. It honors a `Retry-After` header when the server sends one, and it does *not* retry a timeout or a cancelled context, because retrying a timeout usually just means waiting for the same timeout again. A server can stall before it answers, in the middle of the body, or during the TLS handshake, and Go reports the last one with an error that is not a `context.DeadlineExceeded`. `worthRetrying` therefore asks the error itself, through the `Timeout` method of `net.Error`. The CVE clients follow the same rule. Per host rate limiting uses `golang.org/x/time/rate`, so two feeds on the same domain do not hammer it in parallel.

## Parsing and normalizing

`internal/parse` uses `gofeed`, which handles RSS and Atom and most of their real world deviations. One lesson worth internalizing lives in the time parsing: feeds do not agree on date formats. CISA's feed uses RFC822 with a numeric zone, which is easy to mistake for RFC1123Z: the only difference is a year with two digits. The parser carries a list of fallback layouts and tries them in order, because a feed that fails to parse its dates silently loses its recency signal.

Titles differ as well. Dark Reading puts HTML into a CDATA section, so the XML parser hands over `Attackers &amp; Defenders`. `decodeLine` decodes the entities first and removes control characters afterwards. The order matters: `&#27;` is harmless text until it is decoded, and an escape character after that.

`internal/normalize` does four small but load bearing things. It canonicalizes URLs, stripping tracking parameters like `utm_*` and `fbclid`, so the same article shared with different tracking tails deduplicates correctly. It hashes the canonical URL and the title. Deduplication runs on the URL, `content_hash` is only a second copy of it, and the title hash has one small job that the next section describes. The other two are less obvious.

`StripHTML` turns the HTML of a summary into text. It reads the tokens of `golang.org/x/net/html` in order and never builds a document tree, so it stays cheap for a huge item and has no opinion about elements that are nested in odd ways. It puts a space around every element that is not part of a running line, such as a table cell or a line break. Without the space, a table row with `CVE-2026-1234` in one cell and `9` in the next becomes `CVE-2026-12349`, a well formed ID of a different vulnerability.

Inline elements get no space, because `CVE-2026-<b>1234</b>` is one ID. That leaves a case nobody can decide: in `<span>CVE-2026-1234</span><span>9.8</span>` the number may end with the first element or go on in the second. So `StripHTML` puts `MarkupEdge`, an invisible character, between two digits that only markup separates. `<wbr>` is the exception, because it only says where a long word may wrap. `Extract` in `internal/cve` reads over the mark inside an ID, but drops an ID that could already end there. It also drops one with more than seven digits after the year. A wrong CVE is worse than a missing one. The marks are meant for `Extract` alone, so `feedItem` takes them out of the text it stores, and `list --keyword` finds the number again.

`CleanText` removes control characters and the invisible characters that change the direction of text, and `CleanLine` also collapses whitespace. A feed title ends up in your terminal, and a terminal obeys escape sequences whoever wrote them. Every string that comes from a feed, a CVE record, or a language model passes through one of the two before it is stored.

## Ingesting, fail soft

`internal/ingest`'s `Run` fans out across sources with an `errgroup`, but with a twist: the per source goroutines always return `nil`. A source's error is recorded in its result struct, not propagated up, so one broken feed never cancels the group and aborts every other source. The command sums the results and reports failures at the end. This is why you can lose The Register to a timeout and still get a full scrape from the other six. If every source failed, `Summary.Err` returns an error and `scrape` exits with it, because a cron job that never fetches anything should not look healthy.

Two steps prepare the items of a feed. `newest` keeps the 1,000 most recent ones and the command says so below the table when it had to cut. `articleURLs` decides which address each item is stored under. `CanonicalURL` drops the `#fragment`, because `story#comments` is the same article as `story`. But some vendors keep all their bulletins on one page and link every item to its own anchor, so when one feed links to several anchors of the same page, the anchor becomes part of the address.

A feed can also show such bulletins one at a time, and then a single download gives nothing away. For a link with an anchor, `StoreFeed` therefore looks at what is stored: if the page already holds an article with a different title, or the address with the anchor is taken, the item goes under the address with the anchor. The title is the only evidence, and that sets the limits. Two bulletins with the same title count as one until a download lists both. The first bulletin of a page can end up stored twice, and so can a story whose link has an anchor and whose headline was edited later.

Dedup happens at the database. `store.InsertArticle` is a plain `INSERT`, and when the unique constraint on `canonical_url` fires, it returns a sentinel:

```go
if errors.As(err, &se) && se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
    return 0, ErrDuplicate
}
```

The caller, `StoreFeed`, treats `ErrDuplicate` as a normal "already have this" and increments the duplicate counter. There is no read before write race, because the database is the single source of truth for what exists. The one lookup that does come before an insert, the title check for links with an anchor, runs in the same transaction, which holds the write lock from its start.

`StoreFeed` writes everything one feed brought, the articles, their CVE links, and the new `fetch_state`, inside one transaction. Suppose the articles and the `ETag` were separate writes, and an article failed because another process held the database. The `ETag` would still be saved, the server would answer the next scrape with `304 Not Modified`, and the article would be missing until the feed changed again. With one transaction the failure takes the `ETag` with it, and the next scrape gets the full feed. An item that can never be stored, because it has no usable link, is counted under `ERR` and does not hold the rest of the feed back.

## Clustering with union find

`internal/cluster` implements connected components. `Compute` takes the candidate items, tokenizes each title, and runs a `unionFind` over every pair inside the time window. Two items union when they share most of their CVEs, or when they come from different sources and their title token sets have Jaccard overlap at or above the threshold:

```go
sameCVEs := shareMost(prepared[i].cves, prepared[j].cves)
crossSource := prepared[i].item.SourceID != prepared[j].item.SourceID
titleMatch := crossSource &&
    jaccard(prepared[i].tokens, prepared[j].tokens) >= jaccardThreshold
if sameCVEs || titleMatch {
    uf.union(i, j)
}
```

`shareMost` is one comparison:

```go
return 2*countShared(a, b) > max(len(a), len(b))
```

Union find makes a loose condition dangerous. Joins are transitive, so if one bulletin joins story A and also joins story B, then A and B are the same cluster even though they have nothing in common. More than half of the longer list is a condition one bulletin cannot meet for two stories with different CVEs.

`buildCluster` then derives the cluster's `FirstSeen` and `LastSeen` from the earliest and latest member times and its `SourceCount` from the distinct sources. `Rebuild` is the entry point the pipeline calls: it pulls candidate articles with `ClusterCandidates`, runs `Compute`, and writes the result with `ReplaceClusters`, which clears and rewrites the cluster tables in a single transaction so the operation is idempotent. Re-running a scrape never produces drifting or duplicated clusters. Comparing every pair takes a while when there are many articles, so `Compute` checks the context in its outer loop. An interrupted run leaves the clusters of the last one in place.

Two details of `ClusterCandidates` are worth a look. The first is its timestamp expression:

```sql
COALESCE(NULLIF(published_at, 0), fetched_at)
```

An item with no publish time falls back to its fetch time, so a feed that omits dates still clusters within the window instead of collapsing to the epoch. `list` and `cve` sort by the same expression. An item dated in the future is no problem here, because `feedItem` has already replaced that date with the fetch time.

The second is its filter:

```sql
WHERE published_at >= ? OR fetched_at >= ?
```

The cut is `cluster.lookback_hours` ago, a week by default, and an article counts if it was published or first fetched since then. Some outlets keep weeks of posts in their feed. With the publish time alone, the older ones would be stored by your first scrape and then never appear in a cluster, a digest, or an alert.

## The keyless CVE clients

`internal/cve` holds three clients behind a common interface. The keyless CVE core, in the CVE list client, is where the research paid off. It parses the cvelistV5 record, which has a `containers.cna` block from the vendor and zero or more `containers.adp` blocks from authorized data publishers like CISA. It collects every CVSS metric from both, then applies the version precedence: prefer v4.0, then v3.1, then v3.0, then v2.0. This two place search is what correctly reads Log4Shell's 10.0 score out of the CISA-ADP container when the vendor container holds only a placeholder.

The KEV client downloads the catalog and builds a membership map. It maps the ransomware field explicitly, because the source ships a string:

```go
ransomware := entry.KnownRansomwareCampaignUse == "Known"
```

The client remembers the last catalog and its `ETag` or `Last-Modified`, so a daemon that asks every hour can be told `304 Not Modified` instead of downloading the same file again. It also rejects an answer that has no list of vulnerabilities in it, because to the rest of the code that would look like an empty catalog.

The EPSS client parses the score and percentile with `ParseFloat`, because the API returns them as quoted strings. Read them as JSON numbers and they decode to zero with no error, which is the quiet kind of bug that survives to production.

## Enriching with a cache

`internal/enrich`'s `Run` refreshes the three sources in turn, and each step asks the store its own question.

`KEVStatuses` returns the KEV columns of every stored CVE. `changedStatuses` compares them with the catalog and `UpdateKEV` writes the rows that differ, in both directions: a CVE that CISA added is flagged, and one that CISA withdrew is cleared. There is no TTL here. A CVE enriched an hour ago has a fresh record, but that says nothing about whether it is being exploited now.

`CVEsNeedingEPSS` returns the CVEs that EPSS was never asked about and the ones whose answer is too old, and the client asks for them a hundred at a time. `UpdateEPSS` sets `epss_at` only for a batch that was answered, so a refused batch is due again in the next run. If the service does not answer at all, the run stops asking and moves on to the records, because each further batch would cost another timeout.

`CVEsNeedingEnrichment` returns any CVE never enriched, or one whose positive result is older than the cache TTL, or one whose negative result (not found) is older than the shorter negative TTL. The negative cache is what stops the tool from hammering the CVE source every run for a CVE that does not exist yet. A CVE that is not found keeps the data it has; only its status and its timestamp change.

KEV failure is fatal to the enrichment run by design. Without a catalog the code cannot tell "not listed" from "do not know", so it writes nothing and returns the error. A wrong `is_kev = false` would silently hide an exploited vulnerability from the ranking and from the alerts. Failures of the other two sources are soft: `Stats` counts them and keeps the first error, the command prints the count and that error, and the next run picks up what is missing.

## Ranking, purely

`internal/rank`'s `Score` is a pure function of a `Signals` struct and the config weights. `recency` is the exponential half life decay. `velocity` divides the number of distinct outlets by the hours between the first and the latest article, and returns zero for a story that only one outlet carries, however often that outlet comes back to it. The decay is one line:

```go
func recency(ageHours float64, halfLifeHours int) float64 {
    return math.Exp(-math.Ln2 * ageHours / float64(halfLifeHours))
}
```

`signalsFor` builds the signal struct for a cluster, walking its CVEs to take the maximum CVSS, the maximum EPSS, and whether any is KEV listed. `Rank` scores every cluster and stable sorts descending, breaking ties by the freshest `LastSeen`. Because it is pure, the golden order tests can assert an exact ordering from fixed inputs.

The keyword signal comes from `matchesWatchlist`, which looks for each term in the titles and CVE IDs of the cluster. `mentions` accepts a term only where a word starts, and never inside a longer number: `sap` must not match WhatsApp, and `CVE-2026-1234` must not match `CVE-2026-12345`. The word rule covers Latin, Greek, and Cyrillic letters. A script like Japanese has no spaces to go by, so there a term matches anywhere.

## The store queries that matter

`internal/store` hides all SQL. Two queries are worth knowing by name. `DigestClusters(since)` filters `WHERE last_seen >= ?`, which is publish time based, and it feeds the TUI and the digest. `NewlyFetchedClusters(sinceFetched)` filters `WHERE a.fetched_at >= ?`, which is fetch time based, and it feeds only the watch daemon's alerts. They exist as two separate queries on purpose, for the fetch time versus publish time reason explained in the architecture doc, and a store test asserts the distinction directly so nobody collapses them later.

Both return each cluster complete with its articles, CVEs, and AI notes, so a caller never has to ask again by cluster ID. A scrape that finishes in between hands out new IDs, and the second query would then return another story's data. For the same reason, `digest` runs the four queries behind each of them in one read only transaction.

## The watch daemon

`internal/watch`'s `Run` is the loop:

```go
for {
    select {
    case <-ctx.Done():
        return shutdown(out)
    case <-ticker.C():
        if stop, err := cycleAndNotify(ctx, opts, out); stop {
            return shutdown(out)
        } else if err != nil {
            fmt.Fprintf(out, "watch: cycle error: %v\n", err)
        }
    }
}
```

A cycle error is logged and the loop continues, which is the fail soft contract for a long running daemon. `ctx.Done()` returns `nil`, so Ctrl-C or SIGTERM is a clean exit, not an error. `Once` runs the same `cycleAndNotify` a single time for cron use and returns the error, so a refused alert is a failed job. So is a cycle in which every source failed. That error travels in `Report.Err` and is returned last, because alerts that are still waiting should go out even when no feed answers.

The concrete cycle lives in `cmd/nadezhda/watch.go`. After running `ingestAndCluster` and enrichment, it calls `buildNotable`, which pulls `NewlyFetchedClusters`, ranks them, and keeps the stories that `alertDue` selects:

```go
func alertDue(sc rank.Scored, alerts map[int64]store.Alert, w config.Watch) bool {
    for _, a := range sc.Cluster.Articles {
        if alert, known := alerts[a.ID]; known {
            return alert.Pending || (w.NotifyOnKEV && !alert.KEV && listedInKEV(sc.Cluster))
        }
    }
    return isNotable(sc, w)
}
```

A story that `watch_alerts` already knows is due if it still waits for delivery, or if one of its CVEs reached the KEV catalog after it was sent. The first known article decides, because `ReplaceClusters` makes sure that the known articles of a story agree. Any other story has to pass `isNotable`: its score clears the threshold or, when `notify_on_kev` is set, it contains a KEV listed CVE. `representativeArticle` picks the highest trust outlet's headline to represent the cluster in the alert.

`queueAlerts` saves every due story as pending and cuts the list to the configured cap. `WebhookNotifier` then posts the list and calls its `Delivered` function after each message the webhook accepted, and the command passes `markSent` for it. That keeps `internal/watch` free of the store and still records a delivery the moment it happens.

`queueAlerts` also calls `DropExpiredAlerts`. It deletes the waiting alerts whose article is in no cluster any more, and the log says how many there were. Counting works because `keepOneWaitingAlertPerStory` leaves a waiting alert on a single article, the newest one of its story, which is the last to leave the clustering window. With a copy on every article, the first one to age out would look like an expired alert while its story is still waiting to be sent.

## The AI layer

`internal/ai` defines one `Provider` interface with a `Generate` method. Three providers (qwen, openai, gemini) share one OpenAI compatible client, and Anthropic gets its own client, written against raw `net/http`, because it differs on auth header, system prompt placement, and response shape. Keys are read from the environment only. A model like a local Qwen tends to wrap its JSON in prose, so the result parser extracts JSON by scanning balanced braces and trying each candidate object rather than assuming the whole response is JSON.

`ideate` and the TUI store a result with `saveNote`, which attaches it to the newest article of the story. Both still hold the story they asked about when the answer arrives. A scrape can rebuild every cluster while a model is thinking, and the note ends up with the right story all the same.

## The setup wizard

`internal/setup` is the seamless install story. `nadezhda ai` runs an interactive, re-runnable wizard. It writes keys to a `0600` file with a temp file and atomic rename so it tightens an existing file's permissions instead of trusting them. `Load` runs on every command and accepts only allowlisted key names, so a tampered file cannot inject arbitrary environment variables into the process. It sets a saved API key into the environment only if the variable is unset, so a shell variable always wins. Without a config directory, as in a system service that has no `$HOME`, nothing can have been saved, so `Load` returns nothing and no error. Only `Save` needs the directory.

For Ollama, the wizard looks where the compose file puts it: `composeURL` reads the same `OLLAMA_HOST_PORT` as `ollama.compose.yml`. `WriteCompose` creates that file only if there is none, so your changes to it survive a second run.

The saved provider, Ollama address, and NVD key can also be set in the config file, so `Load` returns them instead of exporting them, and `loadConfig` in `cmd/nadezhda/root.go` applies the layers in order: defaults, the saved choice, the config file, exported variables, flags. If the saved choice went into the environment, it would be indistinguishable from a variable you exported yourself and would override the file you wrote by hand.

## Common pitfalls

These are the mistakes you are most likely to make when you change this code.

- **Parsing EPSS or KEV fields with the wrong type.** EPSS scores are strings; the ransomware flag is a string. Both decode wrong silently.
- **Reading CVSS from only the vendor container.** You will report "no score" for exactly the most important CVEs.
- **Using publish time for alerts.** A backfilled advisory fetched today has an old publish time. Alert on fetch time.
- **Writing `is_kev = false` when the KEV fetch failed.** No catalog is not an empty catalog. Fail the run instead.
- **Letting one broken feed abort the scrape.** Fan out fail soft, record the error per source.
- **Saving a feed's `ETag` before its articles are safe.** The next `304` hides whatever was not stored. Commit both together.
- **Keying anything by cluster ID.** The next scrape deletes it or gives the ID to another story. Key it by article.
- **Marking an alert as sent before the webhook answered.** A refused request then loses it. Mark it after the 2xx.
- **Logging a webhook error as it is.** Go's `url.Error` contains the full address, and for Slack and Discord the address is the password. Take it out first, as `WithoutURL` does.

## Debugging tips

- Run `nadezhda scrape` twice. The second run should show every source as `304` or all duplicates, proving idempotency. If it shows new articles both times, dedup is broken.
- Take a CVE ID from `nadezhda digest`, run `nadezhda cve` on it, and compare the score with the record on cve.org. If only yours is missing, your container search is the suspect. `TestCVEListParsesLog4Shell` in `internal/cve` is a known answer to debug against: CVSS 10.0 and CWE-502.
- For the daemon, run `nadezhda watch --once --db /tmp/scratch.db` and read the one line cycle report. It prints new, duplicate, cluster, enriched, KEV, and notable counts, which tells you which stage is misbehaving. Extra lines name the sources that failed or were cut to their newest items, the items without a usable link, the lookups that failed, the stories that wait for the next cycle, and the alerts that expired while they waited.
