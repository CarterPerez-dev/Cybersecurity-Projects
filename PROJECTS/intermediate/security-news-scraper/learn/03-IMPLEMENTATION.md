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

The retry logic is deliberately conservative. It honors a `Retry-After` header when the server sends one, for up to a minute, and it does *not* retry a timeout or a cancelled context, because retrying a timeout usually just means waiting for the same timeout again. A server can stall before it answers, in the middle of the body, or during the TLS handshake, and Go reports the last one with an error that is not a `context.DeadlineExceeded`. `worthRetrying` therefore asks the error itself, through the `Timeout` method of `net.Error`. An error page is not read at all. Its status says enough, and a server that stalls in the middle of the page would cost a full timeout on every attempt. The CVE clients do not repeat a timeout or read an error page either. Per host rate limiting uses `golang.org/x/time/rate`, so two feeds on the same domain do not hammer it in parallel.

## Parsing and normalizing

`internal/parse` uses `gofeed`, which handles RSS and Atom and most of their real world deviations. One lesson worth internalizing lives in the time parsing: feeds do not agree on date formats. CISA's feed uses RFC822 with a numeric zone, which is easy to mistake for RFC1123Z: the only difference is a year with two digits. The parser carries a list of fallback layouts and tries them in order, because a feed that fails to parse its dates silently loses its recency signal.

`gofeed` also reads JSON feeds, and it is generous there: any JSON object is a feed to it, `{"error":"an API key is required"}` included. That one has no items, so the source would look like a site that has published nothing. `isFeed` closes the gap. A feed with items passes. A feed without items has to name itself, with the version of the JSON feed format or, in RSS and Atom, with a title, a link, or a description. Anything else is reported as `the answer is not a feed`, and the source counts as failed.

A store that a release without this check has filled can hold the `ETag` of such an answer. The server would go on answering `304` to it, and the check would never see the body. So the upgrade forgets every stored `ETag` and `Last-Modified` once, and the first scrape after it reads each feed in full.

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

`internal/cluster` implements connected components. `Compute` takes the candidate items, reads their headlines, and runs a `unionFind` over every pair inside the time window. Two items union when they share most of their CVEs, or when they come from different sources and their headlines tell the same story:

```go
sameCVEs := shareMost(prepared[i].cves, prepared[j].cves)
crossSource := prepared[i].item.SourceID != prepared[j].item.SourceID
titleMatch := crossSource &&
    prepared[i].title.sameStory(prepared[j].title, titleThreshold)
if sameCVEs || titleMatch {
    uf.union(i, j)
}
```

`shareMost` counts the shared IDs and compares them with the longer list:

```go
return 2*countShared(a, b) > max(len(a), len(b))
```

Union find makes a loose condition dangerous. Joins are transitive, so if one bulletin joins story A and also joins story B, then A and B are the same cluster even though they have nothing in common. More than half of the longer list is a condition one bulletin cannot meet for two stories with different CVEs.

Everything about headlines is in two files, and both can be read without knowing the rest. `vocabulary.go` decides what kind of word it is looking at, and `headline.go` compares two headlines. [01-CONCEPTS.md](./01-CONCEPTS.md#when-two-headlines-tell-one-story) has the rule in words.

`classify` brings a word into a common form and looks it up in the four lists. `stem` cuts off the endings -s, -ing, -ed, and -e and one of two equal consonants before them, so `exploits` and `exploited` become `exploit`, and `submitted` becomes `submit`. At least three letters have to remain, which keeps `iOS` whole. That is why `commonForm` takes off a possessive before it calls `stem`: `UK's` has to become `UK`. The result does not have to be a real word, only the same one on both sides: `Coinbase` becomes `coinbas`. The words of the lists go through the same steps when the program starts, so one form of a regular word is usually enough for a list. `campus` is an exception: it becomes `campu`, while `campuses` becomes `campus`.

Two things about a list entry matter. Words joined by `=` are read as the first of them: `flaw=bug=hole=vuln=vulnerability`, because outlets use these words interchangeably, and `China=Chinese=Beijing=PRC`. And an entry with a capital letter is only found when the headline writes the word with one, too. That tells the product `Exchange` from a crypto exchange and the country `US` from the pronoun, at least in outlets that do not capitalize every word.

`readHeadline` runs `classify` over the first 100 words of a title and remembers the kind of each one and, in `neighbours`, which word comes right after which. It also remembers which names the title lists, with a comma, an `and`, an `or`, or one of the signs `/`, `&`, and `+` between them, and whether the title looks like a roundup, which means a colon with at least two commas after it. That happens once per headline.

`sameStory` then compares two prepared headlines. `isRoundupFor` rejects a roundup unless the other headline has one of the names before its colon, but a background name does not count there. The interesting part is `agreesOnNames`:

```go
inBoth := shared.countNames(upTo)
here, there := h.otherNames(upTo, shared), other.otherNames(upTo, shared)
if h.sharesOnlyItsList(upTo, shared) || other.sharesOnlyItsList(upTo, shared) {
    return inBoth > max(here, there)
}
return inBoth > min(here, there) && inBoth >= max(here, there)
```

`inBoth` counts the names that the headlines share, and `here` and `there` the names that only one of them has. `countNames` takes names that stand side by side for one, such as `Louis Vuitton`. `upTo` says which names count: only those that are in no list or, if the headlines share none of those, the famous and background names as well. `Microsoft patches critical Exchange zero-day flaw` and `Microsoft patches critical Office zero-day flaw` share 6 points. But they have only one name in common, and each has another one that the other lacks, so they stay apart.

The stricter condition is for bulletins. If every name that the headlines share is an item of a list, the list may tell several stories. If they also share a name or a famous name outside the list, the list belongs to that one story, and `otherNames` counts the rest of it as one name. A background name outside the list is enough only if `upTo` lets background names count. `sharesOnlyItsList` tells the two cases apart.

`points` adds up the shared words. Famous and background names only count as long as the headlines share no other name, so that `Google` cannot confirm `Chrome`. A word that stands on the same side of a name in both headlines, with nothing but spaces, periods, and hyphens in between, belongs to that name and brings no points of its own, which `isPartOfName` finds out. So `Red Hat` counts 4 points and not 5, although `red` is an everyday word in other headlines. This is why the pairs in `neighbours` are ordered: `Voya breach` in one headline and `breach Voya` in the other are two different pairs, so `breach` counts.

`sameStory` gets two headlines and a threshold and nothing else. That makes it easy to test, and it means that a cluster cannot fall apart because more news comes in. `TestMoreHeadlinesNeverSplitAGroup` checks that with the recorded headlines, twelve more at a time.

The lists and the points come from measuring, not from taste. `stories_test.go` reads the hand-sorted headlines in `testdata/headlines` and fails when unrelated ones share a cluster or when fewer pairs are found. If you change something, run `go test -v -run TwoWeeks ./internal/cluster` and read which pairs it lists.

`buildCluster` then derives the cluster's `FirstSeen` and `LastSeen` from the earliest and latest member times and its `SourceCount` from the distinct sources. `Rebuild` is the entry point the pipeline calls: it pulls candidate articles with `ClusterCandidates`, runs `Compute`, and writes the result with `ReplaceClusters`, which clears and rewrites the cluster tables in a single transaction so the operation is idempotent. Re-running a scrape never produces drifting or duplicated clusters. Comparing every pair takes a while when there are many articles, so `Compute` skips two articles that are in the same group already and checks the context in its outer loop. An interrupted run leaves the clusters of the last one in place.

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

`internal/cve` holds three clients, one per source. The CVE list client is where the research paid off. It parses the cvelistV5 record, which has a `containers.cna` block from the vendor and zero or more `containers.adp` blocks from authorized data publishers like CISA. It collects every CVSS metric from both, then applies the version precedence: prefer v4.0, then v3.1, then v3.0, then v2.0. This two place search is what correctly reads Log4Shell's 10.0 score out of the CISA-ADP container when the vendor container holds only a placeholder.

The KEV client downloads the catalog and builds a membership map. It maps the ransomware field explicitly, because the source ships a string:

```go
ransomware := entry.KnownRansomwareCampaignUse == "Known"
```

The client remembers the last catalog and its `ETag` or `Last-Modified`, so a daemon that asks every hour can be told `304 Not Modified` instead of downloading the same file again. It also rejects an answer without a list, with an empty one, or with a list in which no entry has a CVE ID, because the rest of the code would take that for a catalog from which CISA has withdrawn everything.

The EPSS client parses the score and percentile with `ParseFloat`, because the API returns them as quoted strings. With a field of type `float64`, Go's JSON decoder would leave a zero and return an error, and the whole batch would count as failed.

An empty list of scores is a valid answer, because EPSS has nothing to say about a CVE that was published an hour ago. A missing list is not, and neither is a list in which no entry has both a CVE ID and a score that can be read. The JSON decoder makes that distinction for free: `"data": []` gives an empty slice, and an answer without `data` gives a nil one. An error message can still come with an empty list, so the client also reads the `status-code` that EPSS puts into every answer. Any code but 200 is a failure, and an answer without a code has to contain scores.

The CVE list client compares the ID in the record with the one it asked for. A record without a description or a score passes, since the vendor may not have written them yet.

It is also the only one of the three that repeats a request within a run, up to twice. `retriable` decides when that makes sense: after a 429, after a server error, when the connection breaks, and after any refusal that says when to come back. It makes no sense if the next answer will be the same, as with a complete document that is not the record, or one over 32 MiB.

A refusal that says when to come back has a `Retry-After` header, and the client waits that long before it asks for anything else, this record or the next one. So a server that allows ten requests per second costs a run a few seconds and no record. The header also tells you what a 403 means. [GitHub's API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) may send one when you ask too much, and the status alone looks like a refusal for good. If the breaks for one record add up to more than a minute, `Fetch` gives up with an error that `NeedsBreak` recognizes, and the run stops asking. With that limit, the breaks of three failures in a row still fit into the five minutes that a scrape has for its lookups. `RetryAfter` in `internal/fetch` reads the header for the feeds as well. It holds a number of seconds or a date, and a date in the past means that there is nothing to wait for. A date like the end of the year 9999 means never. `RetryAfter` returns the longest `Duration` for it, about 292 years, and one second more would be a negative number. So `Fetch` compares each break with what is left of the minute before it adds it to the others.

## Enriching with a cache

`internal/enrich`'s `Run` refreshes the three sources in turn, and each step asks the store its own question.

`KEVStatuses` returns the KEV columns of every stored CVE. `changedStatuses` compares them with the catalog and `UpdateKEV` writes the rows that differ, in both directions: a CVE that CISA added is flagged, and one that CISA withdrew is cleared. There is no TTL here. A CVE enriched an hour ago has a fresh record, but that says nothing about whether it is being exploited now.

`CVEsNeedingEPSS` returns the CVEs that EPSS was never asked about and the ones whose answer is too old, and `epssBatches` turns them into requests for a hundred CVEs each. The CVEs whose last batch failed come behind the others and are grouped by the run in which they failed. Each group is split into ten batches, or into batches of a hundred if it has more than a thousand CVEs. So a CVE that spoils every batch it is in ends up alone, however many of that kind there are, and it never shares a batch with a new CVE. `UpdateEPSS` sets `epss_at` for a batch that was answered, and `MarkEPSSFailed` sets `epss_failed_at` for one that was not. After a timeout the run moves on to the records, because each further batch could cost another one. It does the same when EPSS asks for a break of more than a minute.

`CVEsNeedingEnrichment` returns any CVE never enriched, or one whose positive result is older than the cache TTL, or one whose negative result (not found) is older than the shorter negative TTL. The negative cache is what stops the tool from hammering the CVE source every run for a CVE that does not exist yet. A CVE that is not found keeps the data it has; only its status and its timestamps change.

The order of this queue is one line of SQL:

```sql
ORDER BY MAX(enriched_at, lookup_failed_at), lookup_failed_at, id DESC
```

The first term is the time of the last lookup, whether it brought an answer or not. It is zero for a CVE that was never looked up, so those go first. The second term puts the CVEs that failed behind the ones that were answered in the same run, and the third one breaks the ties that are left. IDs are compared as text, so the newest year comes first, but `CVE-2026-9999` comes before `CVE-2026-142748`. It looks simpler to put everything that failed at the very end, but that has a flaw. A scrape ends its lookups after five minutes, and if more CVEs are due than fit into that time, it never gets to the end of the queue. A CVE that failed once by accident would not get a second chance.

After three failures in a row, `refreshRecords` looks at the last of them:

```go
if !next.FailedBefore() {
    return nil
}
due = slices.DeleteFunc(due, store.DueCVE.FailedBefore)
progress.inARow = 0
```

A CVE that had not failed before is a sign that the CVE List is down, so the run ends. One that had is no such sign, so the run goes on without the others like it. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md#one-bad-record-does-not-hold-up-the-others) explains what this prevents.

A lookup that ends with `NeedsBreak` ends the run as well, and it marks its CVE as failed like any other. You could object that the answer says something about the server and nothing about this CVE. But the run cannot be sure of that. If one record always brought this answer and kept its place at the head of the queue, every run would end right there.

KEV failure is fatal to the enrichment run by design. Without a catalog the code cannot tell "not listed" from "do not know", so it writes nothing and returns the error. A wrong `is_kev = false` would silently hide an exploited vulnerability from the ranking and from the alerts. Failures of the other two sources are soft. `Stats` has a `Progress` for each of them, with the number of CVEs that were due and that got an answer, the failures, and the last error. A run gives up on a source right after a failure, so the last error is always the reason for it. The commands print what is left, and the next run picks it up. A write that the store refuses is not soft: `Run` returns the error at once, because it could not save the next answer either.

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

The saved provider and Ollama address can also be set in the config file, so `Load` returns them instead of exporting them, and `loadConfig` in `cmd/nadezhda/root.go` applies the layers in order: defaults, the saved choice, the config file, exported variables, flags. If the saved choice went into the environment, it would be indistinguishable from a variable you exported yourself and would override the file you wrote by hand.

## Common pitfalls

These are the mistakes you are most likely to make when you change this code.

- **Parsing EPSS or KEV fields with the wrong type.** EPSS scores are strings; the ransomware flag is a string. A `float64` or a `bool` in their place stays at zero or false, and the error that the decoder returns is the only sign of it.
- **Taking a 200 for an answer.** An API that starts to ask for a key may say so with status 200, and the message decodes into an empty struct without an error. Check that what you asked for is there.
- **Starting every run with what failed in the last one.** A few records that can never be read then hold up all the others. Remember the failure, and let the others go first.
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
- If a cluster holds two unrelated stories, look for the names that their headlines share. A vendor or platform that comes up in all kinds of stories belongs in `famous_names.txt`, a place in `background_names.txt`, and an ordinary word that was taken for a name in `common_words.txt`. Add the two headlines to the table of `TestHeadlinesOfDifferentStoriesStayApart` in `internal/cluster` first and watch the test fail, then add the word, and check with `-run TwoWeeks` that no story got lost.
- Take a CVE ID from `nadezhda digest`, run `nadezhda cve` on it, and compare the score with the record on cve.org. If only yours is missing, your container search is the suspect. `TestCVEListParsesLog4Shell` in `internal/cve` is a known answer to debug against: CVSS 10.0 and CWE-502.
- For the daemon, run `nadezhda watch --once --db /tmp/scratch.db` and read the one line cycle report. It prints new, duplicate, cluster, enriched, KEV, and notable counts, which tells you which stage is misbehaving. Extra lines name the sources that failed or were cut to their newest items, the items without a usable link, the CVE records and EPSS scores that are still missing after a failed lookup, the stories that wait for the next cycle, and the alerts that expired while they waited.
